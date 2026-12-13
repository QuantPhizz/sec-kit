//! Repo, CI, and IaC auto-remediators (Spec 09 §3 Add #2).
//!
//! Every remediator here is unified-diff and rollback-snapshot gated, and every
//! transform is a *narrow, deterministic* edit. Anything ambiguous returns
//! `Ok(None)` so the finding stays manual rather than risking a broken build.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::diff::unified_diff;
use anyhow::{Context, Result};
use sec_kit_core::{Finding, Profile};

use crate::snapshot::SnapshotTransaction;
use crate::{PlannedAction, Remediator, display_path, safe_diff};

/// Audited `uses:` ref → immutable commit SHA table.
///
/// Entries are captured from `git ls-remote --tags https://github.com/<owner>/<repo> refs/tags/<ref>`
/// (or `refs/heads/<ref>` for branch-pinned actions) and must be refreshed
/// deliberately when bumping a major version. An unknown ref is never guessed:
/// the action is reported as a manual pin instead.
///
/// Format: `("<owner>/<repo>", "<ref>") => "<40-char-sha>"`.
pub const ACTION_PIN_TABLE: &[(&str, &str, &str)] = &[
    (
        "actions/checkout",
        "v4",
        "11d5960a326750d5838078e36cf38b85af677262",
    ),
    (
        "actions/setup-node",
        "v4",
        "49933ea5288caeca8642d1e84afbd3f7d6820020",
    ),
    (
        "actions/setup-python",
        "v5",
        "a26af69be951a213d495a4c3e4e4022e16d87065",
    ),
    (
        "actions/upload-artifact",
        "v4",
        "ea165f8d65b6e75b540449e92b4886f43607fa02",
    ),
    (
        "actions/download-artifact",
        "v4",
        "d3f86a106a0bac45b974a628896c90dbdf5c8093",
    ),
    (
        "actions/cache",
        "v4",
        "0057852bfaa89a56745cba8c7296529d2fc39830",
    ),
    (
        "actions/setup-go",
        "v5",
        "40f1582b2485089dde7abd97c1529aa768e1baff",
    ),
    (
        "actions/setup-java",
        "v4",
        "cf277c60eb25467037889841efdb72551f06f6c3",
    ),
    (
        "actions/github-script",
        "v7",
        "f28e40c7f34bde8b3046d885e986cb6290c5673b",
    ),
    (
        "actions/attest-build-provenance",
        "v2",
        "96b4a1ef7235a096b17240c259729fdd70c83d45",
    ),
    (
        "Swatinem/rust-cache",
        "v2",
        "e9d7b9f1e587218970671bac74e5511ed9506e6a",
    ),
    (
        "docker/setup-buildx-action",
        "v3",
        "8d2750c68a42422c14e847fe6c8ac0403b4cbd6f",
    ),
    (
        "docker/build-push-action",
        "v6",
        "10e90e3645eae34f1e60eeb005ba3a3d33f178e8",
    ),
    (
        "sigstore/cosign-installer",
        "v3",
        "f713795cb21599bc4e5c4b58cbad1da852d7eeb9",
    ),
    (
        "softprops/action-gh-release",
        "v2",
        "3bb12739c298aeb8a4eeaf626c5b8d85266b0e65",
    ),
    // `dtolnay/rust-toolchain` publishes `stable`/`nightly` as *branches*.
    (
        "dtolnay/rust-toolchain",
        "stable",
        "e3de266d830a87de7ef0d2a8fd0427848d6e58f1",
    ),
];

/// A resolved pin map: `owner/repo@ref` → SHA.
#[derive(Debug, Clone, Default)]
pub struct PinMap {
    entries: BTreeMap<String, String>,
}

impl PinMap {
    /// Load the built-in audited table plus any user-supplied overrides.
    pub fn with_builtin() -> Self {
        let mut entries = BTreeMap::new();
        for (repo, reference, sha) in ACTION_PIN_TABLE {
            entries.insert(format!("{repo}@{reference}"), (*sha).to_owned());
        }
        Self { entries }
    }

    /// Overlay a user-supplied `--pin-map` file (TOML `key = "sha"` lines or
    /// JSON `{"owner/repo@ref": "sha"}`).
    pub fn load_overrides(&mut self, path: &Path) -> Result<()> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read pin map {}", path.display()))?;
        if text.trim_start().starts_with('{') {
            let value: serde_json::Value = serde_json::from_str(&text)
                .with_context(|| format!("pin map {} is not valid JSON", path.display()))?;
            let object = value
                .as_object()
                .context("pin map JSON must be an object of `owner/repo@ref` keys")?;
            for (key, sha) in object {
                if let Some(sha) = sha.as_str() {
                    self.insert(key, sha)?;
                }
            }
        } else {
            for (index, raw) in text.lines().enumerate() {
                let line = raw.split('#').next().unwrap_or("").trim();
                if line.is_empty() {
                    continue;
                }
                let (key, sha) = line.split_once('=').with_context(|| {
                    format!(
                        "{}:{} expected `owner/repo@ref = \"<sha>\"`",
                        path.display(),
                        index + 1
                    )
                })?;
                self.insert(key.trim().trim_matches('"'), sha.trim().trim_matches('"'))?;
            }
        }
        Ok(())
    }

    fn insert(&mut self, key: &str, sha: &str) -> Result<()> {
        if !is_full_sha(sha) {
            anyhow::bail!("pin map entry `{key}` is not a 40-character commit SHA");
        }
        self.entries
            .insert(key.to_owned(), sha.to_ascii_lowercase());
        Ok(())
    }

    pub fn resolve(&self, repo: &str, reference: &str) -> Option<&str> {
        self.entries
            .get(&format!("{repo}@{reference}"))
            .map(String::as_str)
    }
}

fn is_full_sha(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A single-line `uses:` occurrence in a workflow file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsesRef {
    pub line_index: usize,
    pub owner_repo: String,
    pub reference: String,
}

/// Find every `uses: <owner>/<repo>@<ref>` line, ignoring comments and already
/// pinned (40-hex) references.
pub fn find_uses_refs(contents: &str) -> Vec<UsesRef> {
    let mut found = Vec::new();
    for (line_index, raw) in contents.lines().enumerate() {
        let trimmed = raw.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        // Steps are YAML sequence entries: `- uses: ...`.
        let trimmed = trimmed.strip_prefix("- ").unwrap_or(trimmed).trim_start();
        let Some(rest) = trimmed.strip_prefix("uses:") else {
            continue;
        };
        let value = rest.trim();
        if value.is_empty() || value.starts_with('"') || value.contains(char::is_whitespace) {
            continue;
        }
        let Some((target, reference)) = value.split_once('@') else {
            continue;
        };
        let reference = reference.trim();
        if is_full_sha(reference) || reference.is_empty() {
            continue;
        }
        // Local composite actions (`./path`) have no upstream to pin.
        if target.starts_with('.') {
            continue;
        }
        found.push(UsesRef {
            line_index,
            owner_repo: target.to_owned(),
            reference: reference.to_owned(),
        });
    }
    found
}

/// Result of pinning a workflow.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PinOutcome {
    pub rewritten: String,
    pub pinned: usize,
    /// `owner/repo@ref` entries with no known SHA. Reported, never guessed.
    pub manual: Vec<String>,
}

/// Rewrite `uses:` refs to immutable SHAs, appending the original ref as a comment.
///
/// Byte-for-byte identical apart from the rewritten `uses:` lines, so exact
/// indentation, quoting, and inline comments are preserved.
pub fn pin_action_refs(contents: &str, pins: &PinMap) -> PinOutcome {
    let mut outcome = PinOutcome::default();
    let mut lines: Vec<String> = contents.lines().map(str::to_owned).collect();

    for reference in find_uses_refs(contents) {
        let Some(sha) = pins.resolve(&reference.owner_repo, &reference.reference) else {
            outcome
                .manual
                .push(format!("{}@{}", reference.owner_repo, reference.reference));
            continue;
        };
        let Some(line) = lines.get_mut(reference.line_index) else {
            continue;
        };
        let Some(position) = line.find("uses:") else {
            continue;
        };
        let prefix = &line[..position + "uses:".len()];
        let spacing = line[position + "uses:".len()..]
            .chars()
            .take_while(|c| *c == ' ')
            .collect::<String>();
        let spacing = if spacing.is_empty() {
            " ".to_owned()
        } else {
            spacing
        };
        *line = format!(
            "{prefix}{spacing}{}@{sha} # {}",
            reference.owner_repo, reference.reference
        );
        outcome.pinned += 1;
    }

    outcome.rewritten = if contents.ends_with('\n') {
        format!("{}\n", lines.join("\n"))
    } else {
        lines.join("\n")
    };
    outcome
}

/// Pins mutable GitHub Actions tags to immutable commit SHAs.
pub struct ActionShaPinningRemediator {
    pub workspace: PathBuf,
    pub pins: PinMap,
}

impl ActionShaPinningRemediator {
    pub fn new(workspace: impl Into<PathBuf>) -> Self {
        Self {
            workspace: workspace.into(),
            pins: PinMap::with_builtin(),
        }
    }

    pub fn with_pin_map(mut self, path: &Path) -> Result<Self> {
        self.pins.load_overrides(path)?;
        Ok(self)
    }

    /// Every workflow file under `.github/workflows` in the workspace.
    pub fn workflow_files(&self) -> Vec<PathBuf> {
        let directory = self.workspace.join(".github/workflows");
        let Ok(entries) = std::fs::read_dir(&directory) else {
            return Vec::new();
        };
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| {
                        ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml")
                    })
            })
            .collect();
        files.sort();
        files
    }
}

impl Remediator for ActionShaPinningRemediator {
    fn id(&self) -> &'static str {
        "action-sha-pinning"
    }

    fn min_profile(&self) -> Profile {
        Profile::Pro
    }

    fn can_handle(&self, finding: &Finding) -> bool {
        finding.rule_id == "CI-001" && finding.auto_fixable
    }

    fn plan(&self, finding: &Finding) -> Result<Option<PlannedAction>> {
        if !self.can_handle(finding) {
            return Ok(None);
        }
        // Prefer the exact file the finding points at; fall back to any workflow
        // that actually has a pinnable ref, so a stale path cannot hide the fix.
        let mut targets: Vec<PathBuf> = Vec::new();
        if let Some(location) = finding.location.as_deref() {
            let relative = location.split(':').next().unwrap_or(location);
            let candidate = self.workspace.join(relative);
            if candidate.is_file() {
                targets.push(candidate);
            }
        }
        targets.extend(self.workflow_files());
        targets.dedup();

        for target in targets {
            let Ok(current) = std::fs::read_to_string(&target) else {
                continue;
            };
            let outcome = pin_action_refs(&current, &self.pins);
            if outcome.pinned == 0 {
                continue;
            }
            // Surface unpinnable refs so the operator knows work remains.
            let manual = if outcome.manual.is_empty() {
                String::new()
            } else {
                format!(" Manual pins still required: {}", outcome.manual.join(", "))
            };
            let diff = unified_diff(&current, &outcome.rewritten, &display_path(&target), 3);
            if diff.is_empty() {
                continue;
            }
            return Ok(Some(PlannedAction {
                action_id: self.id().to_owned(),
                finding_id: finding.rule_id.clone(),
                profile: Profile::Pro,
                description: format!(
                    "Pin {} action reference(s) to immutable commit SHAs in {}.{}",
                    outcome.pinned,
                    display_path(&target),
                    manual
                ),
                target_path: Some(target),
                unified_diff: safe_diff(diff),
                requires_elevation: false,
            }));
        }
        Ok(None)
    }

    fn apply(&self, action: &PlannedAction, tx: &mut SnapshotTransaction) -> Result<()> {
        let target = action
            .target_path
            .as_ref()
            .context("action-sha-pinning action has no target path")?;
        let current = std::fs::read_to_string(target)?;
        let outcome = pin_action_refs(&current, &self.pins);
        if outcome.pinned == 0 {
            return Ok(());
        }
        tx.capture(target)?;
        crate::snapshot::atomic_write_owner_only(target, outcome.rewritten.as_bytes())?;
        tx.record_post(target)?;
        Ok(())
    }
}

// ------------------------------------------------------------ Dockerfile

/// A parsed Dockerfile instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    pub line_index: usize,
    pub keyword: String,
    pub arguments: String,
}

/// Parse Dockerfile instructions, joining backslash continuations into the line
/// index of their first physical line.
pub fn parse_instructions(contents: &str) -> Vec<Instruction> {
    let mut instructions = Vec::new();
    let mut pending: Option<(usize, String)> = None;

    for (line_index, raw) in contents.lines().enumerate() {
        let trimmed = raw.trim();
        let continued = trimmed.ends_with('\\');
        let body = trimmed.trim_end_matches('\\').trim();

        match pending.as_mut() {
            Some((_, buffer)) => {
                buffer.push(' ');
                buffer.push_str(body);
                if !continued && let Some((start, full)) = pending.take() {
                    push_instruction(&mut instructions, start, &full);
                }
            }
            None => {
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if continued {
                    pending = Some((line_index, body.to_owned()));
                } else {
                    push_instruction(&mut instructions, line_index, body);
                }
            }
        }
    }

    if let Some((start, full)) = pending {
        push_instruction(&mut instructions, start, &full);
    }
    instructions
}

fn push_instruction(out: &mut Vec<Instruction>, line_index: usize, text: &str) {
    let mut parts = text.splitn(2, char::is_whitespace);
    let keyword = parts.next().unwrap_or("").to_ascii_uppercase();
    if keyword.is_empty() {
        return;
    }
    out.push(Instruction {
        line_index,
        keyword,
        arguments: parts.next().unwrap_or("").trim().to_owned(),
    });
}

/// Stages of a Dockerfile, each with its instruction range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage {
    /// Index into `parse_instructions` output where the `FROM` sits.
    pub start: usize,
    pub instructions: Vec<Instruction>,
}

/// Split a Dockerfile into stages at each `FROM`.
pub fn split_stages(instructions: &[Instruction]) -> Vec<Stage> {
    let mut stages: Vec<Stage> = Vec::new();
    for (index, instruction) in instructions.iter().enumerate() {
        if instruction.keyword == "FROM" {
            stages.push(Stage {
                start: index,
                instructions: Vec::new(),
            });
        }
        if let Some(stage) = stages.last_mut() {
            stage.instructions.push(instruction.clone());
        }
    }
    stages
}

fn is_root_user(user: &str) -> bool {
    let base = user.split(':').next().unwrap_or(user).trim();
    base.eq_ignore_ascii_case("root") || base == "0"
}

/// A safe `USER` value: a namespace like `<path>A9x2f7Yw`. Kept small, so it does not shift the size gate.
fn default_user_value() -> &'static str {
    "10001:10001"
}

/// Insert or replace the final-stage `USER` instruction.
///
/// Returns the rewritten Dockerfile plus a description of what changed.
pub fn harden_dockerfile(contents: &str) -> Option<(String, String)> {
    let instructions = parse_instructions(contents);
    let stages = split_stages(&instructions);
    let final_stage = stages.last()?;

    let mut lines: Vec<String> = contents.lines().map(str::to_owned).collect();

    // A `USER` already present in the final stage: rewrite only if it is root.
    let existing_user = final_stage
        .instructions
        .iter()
        .rev()
        .find(|instruction| instruction.keyword == "USER");

    if let Some(user) = existing_user {
        if !is_root_user(&user.arguments) {
            return None;
        }
        let line = lines.get_mut(user.line_index)?;
        let indent: String = line.chars().take_while(|c| c.is_whitespace()).collect();
        *line = format!("{indent}USER {}", default_user_value());
        let rewritten = if contents.ends_with('\n') {
            format!("{}\n", lines.join("\n"))
        } else {
            lines.join("\n")
        };
        return Some((
            rewritten,
            format!("Replaced root USER on line {}", user.line_index + 1),
        ));
    }

    // No `USER` at all: insert before the first ENTRYPOINT/CMD of the final
    // stage, or append at EOF when neither exists.
    let anchor = final_stage
        .instructions
        .iter()
        .find(|instruction| instruction.keyword == "ENTRYPOINT" || instruction.keyword == "CMD")
        .map(|instruction| instruction.line_index);

    let insertion = match anchor {
        Some(line_index) => line_index,
        None => lines.len(),
    };
    lines.insert(insertion, format!("USER {}", default_user_value()));

    let rewritten = format!("{}\n", lines.join("\n"));
    Some((
        rewritten,
        format!(
            "Added `USER {}` on line {}",
            default_user_value(),
            insertion + 1
        ),
    ))
}

/// Adds a non-root `USER` to the final Dockerfile stage.
pub struct DockerfileHardener {
    pub workspace: PathBuf,
}

impl DockerfileHardener {
    pub fn new(workspace: impl Into<PathBuf>) -> Self {
        Self {
            workspace: workspace.into(),
        }
    }

    fn target_for(&self, finding: &Finding) -> Option<PathBuf> {
        let location = finding.location.as_deref()?;
        let relative = location.split(':').next().unwrap_or(location);
        let candidate = self.workspace.join(relative);
        candidate.is_file().then_some(candidate)
    }
}

impl Remediator for DockerfileHardener {
    fn id(&self) -> &'static str {
        "dockerfile-hardener"
    }

    fn min_profile(&self) -> Profile {
        Profile::Pro
    }

    fn can_handle(&self, finding: &Finding) -> bool {
        // Only the deterministic USER-related sub-findings; `curl | sh` and
        // unpinned base images stay manual.
        finding.rule_id == "INFRA-001"
            && finding.auto_fixable
            && (finding.technical_detail.contains("USER")
                || finding.title.contains("USER")
                || finding.title.contains("root"))
    }

    fn plan(&self, finding: &Finding) -> Result<Option<PlannedAction>> {
        if !self.can_handle(finding) {
            return Ok(None);
        }
        let Some(target) = self.target_for(finding) else {
            return Ok(None);
        };
        let Ok(current) = std::fs::read_to_string(&target) else {
            return Ok(None);
        };
        let Some((rewritten, description)) = harden_dockerfile(&current) else {
            return Ok(None);
        };
        let diff = unified_diff(&current, &rewritten, &display_path(&target), 3);
        if diff.is_empty() {
            return Ok(None);
        }
        Ok(Some(PlannedAction {
            action_id: self.id().to_owned(),
            finding_id: finding.rule_id.clone(),
            profile: Profile::Pro,
            description: format!(
                "{description} in {} (final stage only)",
                display_path(&target)
            ),
            target_path: Some(target),
            unified_diff: safe_diff(diff),
            requires_elevation: false,
        }))
    }

    fn apply(&self, action: &PlannedAction, tx: &mut SnapshotTransaction) -> Result<()> {
        let target = action
            .target_path
            .as_ref()
            .context("dockerfile-hardener action has no target path")?;
        let current = std::fs::read_to_string(target)?;
        let Some((rewritten, _)) = harden_dockerfile(&current) else {
            return Ok(());
        };
        tx.capture(target)?;
        crate::snapshot::atomic_write_owner_only(target, rewritten.as_bytes())?;
        tx.record_post(target)?;
        Ok(())
    }
}

// ------------------------------------------------------- TLS verification

/// Re-exported from `sec-kit-core` so detection and remediation cannot drift.
pub use sec_kit_core::TLS_VERIFICATION_FLIPS as TLS_FLIPS;

/// Paths that are test fixtures. Flipping them would break test harnesses that
/// deliberately exercise insecure paths.
pub fn is_test_fixture(relative: &Path) -> bool {
    let text = relative.to_string_lossy().to_ascii_lowercase();
    text.contains("/tests/")
        || text.starts_with("tests/")
        || text.contains("/test/")
        || text.starts_with("test/")
        || text.contains("_test.")
        || text.contains(".spec.")
        || text.contains(".test.")
        || text.ends_with("_test.rs")
}

/// Apply every conservative TLS literal flip to `contents`.
pub use sec_kit_core::flip_tls_verification;

/// Enables TLS certificate verification for literal opt-outs.
pub struct TlsVerifyFixRemediator {
    pub workspace: PathBuf,
    pub include_tests: bool,
}

impl TlsVerifyFixRemediator {
    pub fn new(workspace: impl Into<PathBuf>) -> Self {
        Self {
            workspace: workspace.into(),
            include_tests: false,
        }
    }

    fn target_for(&self, finding: &Finding) -> Option<PathBuf> {
        let location = finding.location.as_deref()?;
        let relative = location.split(':').next().unwrap_or(location);
        let path = Path::new(relative);
        if !self.include_tests && is_test_fixture(path) {
            return None;
        }
        let candidate = self.workspace.join(relative);
        candidate.is_file().then_some(candidate)
    }
}

impl Remediator for TlsVerifyFixRemediator {
    fn id(&self) -> &'static str {
        "tls-verify-fix"
    }

    fn min_profile(&self) -> Profile {
        Profile::Pro
    }

    fn can_handle(&self, finding: &Finding) -> bool {
        finding.rule_id == "PQ-009" && finding.auto_fixable
    }

    fn plan(&self, finding: &Finding) -> Result<Option<PlannedAction>> {
        if !self.can_handle(finding) {
            return Ok(None);
        }
        let Some(target) = self.target_for(finding) else {
            return Ok(None);
        };
        let Ok(current) = std::fs::read_to_string(&target) else {
            return Ok(None);
        };
        let (rewritten, count) = flip_tls_verification(&current);
        if count == 0 {
            return Ok(None);
        }
        let diff = unified_diff(&current, &rewritten, &display_path(&target), 3);
        if diff.is_empty() {
            return Ok(None);
        }
        Ok(Some(PlannedAction {
            action_id: self.id().to_owned(),
            finding_id: finding.rule_id.clone(),
            profile: Profile::Pro,
            description: format!(
                "Enable TLS certificate verification ({count} literal flip(s)) in {}",
                display_path(&target)
            ),
            target_path: Some(target),
            unified_diff: safe_diff(diff),
            requires_elevation: false,
        }))
    }

    fn apply(&self, action: &PlannedAction, tx: &mut SnapshotTransaction) -> Result<()> {
        let target = action
            .target_path
            .as_ref()
            .context("tls-verify-fix action has no target path")?;
        let current = std::fs::read_to_string(target)?;
        let (rewritten, count) = flip_tls_verification(&current);
        if count == 0 {
            return Ok(());
        }
        tx.capture(target)?;
        crate::snapshot::atomic_write_owner_only(target, rewritten.as_bytes())?;
        tx.record_post(target)?;
        Ok(())
    }
}

// -------------------------------------------------- config permissions

/// Render the mode-only diff that keeps `PlannedAction::is_noop()` false when
/// file bytes never change.
pub fn mode_only_diff(display_path: &str, before: u32, after: u32) -> String {
    format!("--- a/{display_path} (mode {before:04o})\n+++ b/{display_path} (mode {after:04o})\n")
}

/// Tightens group/world-readable sensitive files to owner-only `0600`.
///
/// Unix only: on Windows this remediator reports nothing rather than guessing at
/// an ACL model it cannot snapshot and roll back.
pub struct ConfigPermissionHardener {
    pub workspace: PathBuf,
}

impl ConfigPermissionHardener {
    pub fn new(workspace: impl Into<PathBuf>) -> Self {
        Self {
            workspace: workspace.into(),
        }
    }
}

impl Remediator for ConfigPermissionHardener {
    fn id(&self) -> &'static str {
        "config-permission-hardener"
    }

    fn min_profile(&self) -> Profile {
        Profile::Starter
    }

    fn can_handle(&self, finding: &Finding) -> bool {
        if !cfg!(unix) {
            return false;
        }
        matches!(
            finding.rule_id.as_str(),
            "SECRET-001" | "SECRET-002" | "SECRET-003" | "SECRET-004"
        ) && finding.auto_fixable
    }

    fn plan(&self, finding: &Finding) -> Result<Option<PlannedAction>> {
        if !self.can_handle(finding) {
            return Ok(None);
        }
        let Some(location) = finding.location.as_deref() else {
            return Ok(None);
        };
        let relative = location.split(':').next().unwrap_or(location);
        let target = self.workspace.join(relative);
        let Ok(metadata) = std::fs::metadata(&target) else {
            return Ok(None);
        };
        if !metadata.is_file() {
            return Ok(None);
        }
        let Some(mode) = crate::snapshot::file_mode(&target) else {
            return Ok(None);
        };
        if mode & 0o077 == 0 {
            return Ok(None);
        }
        let diff = mode_only_diff(&display_path(&target), mode, 0o600);
        Ok(Some(PlannedAction {
            action_id: self.id().to_owned(),
            finding_id: finding.rule_id.clone(),
            profile: Profile::Starter,
            description: format!(
                "Restrict {} from mode {:04o} to 0600 (owner-only)",
                display_path(&target),
                mode
            ),
            target_path: Some(target),
            // Already a plain mode-change diff, and already scrubbed by
            // construction (it carries only a path and numeric modes).
            unified_diff: diff,
            requires_elevation: false,
        }))
    }

    fn apply(&self, action: &PlannedAction, tx: &mut SnapshotTransaction) -> Result<()> {
        let target = action
            .target_path
            .as_ref()
            .context("config-permission-hardener action has no target path")?;
        let metadata = std::fs::metadata(target)?;
        if !metadata.is_file() {
            return Ok(());
        }
        // Capture first so `posix_mode` records the original permission bits.
        tx.capture(target)?;
        crate::snapshot::set_mode(target, 0o600)?;
        tx.record_post(target)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pins() -> PinMap {
        PinMap::with_builtin()
    }

    #[test]
    fn pin_table_entries_are_well_formed() {
        assert!(ACTION_PIN_TABLE.len() >= 12);
        for (repo, reference, sha) in ACTION_PIN_TABLE {
            assert!(repo.contains('/'), "malformed repo: {repo}");
            assert!(!reference.is_empty(), "empty ref for {repo}");
            assert!(
                is_full_sha(sha),
                "{repo}@{reference} has a non-SHA pin: {sha}"
            );
        }
    }

    #[test]
    fn pinning_rewrites_only_uses_lines_and_preserves_comment() {
        let workflow = "\
name: ci
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-node@v4
      # - uses: actions/cache@v4
";
        let outcome = pin_action_refs(workflow, &pins());
        assert_eq!(outcome.pinned, 2);
        assert!(
            outcome
                .rewritten
                .contains("actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4"),
            "{}",
            outcome.rewritten
        );
        assert!(outcome.rewritten.contains("fetch-depth: 0"));
        // A commented-out action is never rewritten.
        assert!(outcome.rewritten.contains("# - uses: actions/cache@v4"));
        assert_eq!(outcome.rewritten.lines().count(), workflow.lines().count());
    }

    #[test]
    fn already_pinned_and_unknown_actions_are_left_alone() {
        let sha = "0".repeat(40);
        let workflow =
            format!("steps:\n  - uses: actions/checkout@{sha}\n  - uses: some/third-party@v1\n");
        let outcome = pin_action_refs(&workflow, &pins());
        assert_eq!(outcome.pinned, 0);
        assert_eq!(outcome.manual, vec!["some/third-party@v1".to_owned()]);
        assert_eq!(outcome.rewritten, workflow);
    }

    #[test]
    fn local_composite_actions_are_skipped() {
        let workflow = "steps:\n  - uses: ./.github/actions/local\n";
        let outcome = pin_action_refs(workflow, &pins());
        assert_eq!(outcome.pinned, 0);
        assert!(outcome.manual.is_empty());
    }

    #[test]
    fn pin_map_overrides_reject_a_non_sha_value() {
        let dir = std::env::temp_dir().join(format!("sec-kit-pinmap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bad = dir.join("pin.toml");
        std::fs::write(&bad, "actions/checkout@v4 = \"v4\"\n").unwrap();
        let mut map = PinMap::with_builtin();
        assert!(map.load_overrides(&bad).is_err());

        let good = dir.join("ok.json");
        let sha = "a".repeat(40);
        std::fs::write(&good, format!("{{\"acme/action@v1\": \"{sha}\"}}")).unwrap();
        map.load_overrides(&good).unwrap();
        assert_eq!(map.resolve("acme/action", "v1"), Some(sha.as_str()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_stage_dockerfile_gets_user_only_in_final_stage() {
        let dockerfile = "\
FROM rust:1.83 AS builder
WORKDIR /src
COPY . .
RUN cargo build --release

FROM debian:12-slim
COPY --from=builder /src/target/release/app /usr/bin/app
ENTRYPOINT [\"/usr/bin/app\"]
";
        let (rewritten, description) = harden_dockerfile(dockerfile).expect("should harden");
        assert!(description.starts_with("Added `USER"), "{description}");
        let lines: Vec<&str> = rewritten.lines().collect();
        let user_index = lines.iter().position(|l| l.starts_with("USER ")).unwrap();
        let entry_index = lines
            .iter()
            .position(|l| l.starts_with("ENTRYPOINT"))
            .unwrap();
        assert!(user_index < entry_index, "USER must precede ENTRYPOINT");
        assert_eq!(lines.iter().filter(|l| l.starts_with("USER ")).count(), 1);
        // The builder stage must not have gained a USER line.
        let builder_end = lines
            .iter()
            .position(|l| l.starts_with("FROM debian"))
            .unwrap();
        assert!(!lines[..builder_end].iter().any(|l| l.starts_with("USER ")));
    }

    #[test]
    fn root_user_is_replaced_but_a_named_user_is_untouched() {
        let root = "FROM alpine:3.20\nUSER root\nCMD [\"sh\"]\n";
        let (rewritten, description) = harden_dockerfile(root).expect("root should be replaced");
        assert!(!rewritten.contains("USER root"), "{rewritten}");
        assert!(description.starts_with("Replaced root USER"));

        let named = "FROM alpine:3.20\nUSER app\nCMD [\"sh\"]\n";
        assert!(harden_dockerfile(named).is_none());
    }

    #[test]
    fn dockerfile_continuations_are_parsed_as_one_instruction() {
        let dockerfile =
            "FROM alpine AS base\nRUN apk add --no-cache \\\n    curl \\\n    git\nUSER app\n";
        let instructions = parse_instructions(dockerfile);
        let keywords: Vec<&str> = instructions.iter().map(|i| i.keyword.as_str()).collect();
        assert_eq!(keywords, vec!["FROM", "RUN", "USER"]);
        assert_eq!(instructions[1].line_index, 1);
        assert!(instructions[1].arguments.contains("git"));
    }

    #[test]
    fn tls_flips_are_conservative_and_keep_chained_calls() {
        let source = "\
let client = reqwest::Client::builder()
    .danger_accept_invalid_certs(true)  // TODO remove
    .build();
requests.get(url, verify=False, timeout=5)
https.request({ rejectUnauthorized: false })
tls.Config{InsecureSkipVerify: true}
";
        let (flipped, count) = flip_tls_verification(source);
        assert_eq!(count, 4);
        assert!(flipped.contains(".danger_accept_invalid_certs(false)"));
        assert!(flipped.contains("// TODO remove"));
        assert!(flipped.contains("verify=True, timeout=5"));
        assert!(flipped.contains("rejectUnauthorized: true"));
        assert!(flipped.contains("InsecureSkipVerify: false"));
        assert_eq!(flipped.lines().count(), source.lines().count());
    }

    #[test]
    fn test_fixtures_are_excluded_from_tls_flips() {
        for path in [
            "src/tests/client.rs",
            "tests/e2e.spec.ts",
            "src/http_test.rs",
            "app.spec.js",
        ] {
            assert!(
                is_test_fixture(Path::new(path)),
                "{path} should be a fixture"
            );
        }
        for path in ["src/main.rs", "src/client.ts"] {
            assert!(
                !is_test_fixture(Path::new(path)),
                "{path} is production code"
            );
        }
    }

    /// Shared harness: create a sandbox workspace plus an isolated snapshot root.
    fn sandbox(label: &str) -> (PathBuf, PathBuf) {
        let root =
            std::env::temp_dir().join(format!("sec-kit-codefix-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let workspace = root.join("workspace");
        let snaps = root.join("snaps");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::create_dir_all(&snaps).unwrap();
        (workspace, snaps)
    }

    fn finding_for(rule: &str, title: &str, detail: &str, location: &str) -> Finding {
        Finding::new(
            rule,
            title,
            sec_kit_core::Severity::High,
            sec_kit_core::Domain::CodeSecurity,
        )
        .with_technical_detail(detail)
        .with_location(location)
        .auto_fixable()
    }

    #[test]
    fn action_sha_pinning_round_trip_restores_the_original_workflow() {
        let (workspace, snaps) = sandbox("pin");
        let workflows = workspace.join(".github/workflows");
        std::fs::create_dir_all(&workflows).unwrap();
        let target = workflows.join("ci.yml");
        let original = "name: ci
on: push
jobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-node@v4\n        with:\n          node-version: 22\n";
        std::fs::write(&target, original).unwrap();

        let remediator = ActionShaPinningRemediator::new(&workspace);
        let finding = finding_for(
            "CI-001",
            "mutable tag",
            "2 unpinned action(s)",
            ".github/workflows/ci.yml:7",
        );

        // plan() must not write.
        let action = remediator.plan(&finding).unwrap().expect("should plan");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), original);
        assert!(action.unified_diff.contains("actions/checkout@"));
        assert!(
            !action
                .unified_diff
                .contains("11d5960a326750d5838078e36cf38b85af677262 @")
        );
        assert!(!PlannedAction::is_noop(&action));

        let remediators: Vec<Box<dyn Remediator>> =
            vec![Box::new(ActionShaPinningRemediator::new(&workspace))];
        let directory =
            crate::apply_all_at(&snaps, &remediators, std::slice::from_ref(&action)).unwrap();
        let snapshot_id = directory
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let pinned = std::fs::read_to_string(&target).unwrap();
        assert!(pinned.contains("# v4"), "{pinned}");

        crate::snapshot::undo_at(&snaps, &snapshot_id, false).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), original);

        let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
    }

    #[test]
    fn dockerfile_hardener_round_trip_restores_the_original_stages() {
        let (workspace, snaps) = sandbox("docker");
        let target = workspace.join("Dockerfile");
        let original = "FROM rust:1.83 AS builder\nRUN cargo build --release\n\nFROM debian:12-slim\nCOPY --from=builder /app /usr/bin/app\nENTRYPOINT [\"/usr/bin/app\"]\n";
        std::fs::write(&target, original).unwrap();

        let remediator = DockerfileHardener::new(&workspace);
        let finding = finding_for(
            "INFRA-001",
            "Dockerfile does not switch to a non-root USER",
            "No non-root USER instruction found in final stage",
            "Dockerfile",
        );
        let action = remediator.plan(&finding).unwrap().expect("should plan");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), original);

        let remediators: Vec<Box<dyn Remediator>> =
            vec![Box::new(DockerfileHardener::new(&workspace))];
        let directory =
            crate::apply_all_at(&snaps, &remediators, std::slice::from_ref(&action)).unwrap();
        let snapshot_id = directory
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            std::fs::read_to_string(&target)
                .unwrap()
                .contains("USER 10001:10001")
        );

        crate::snapshot::undo_at(&snaps, &snapshot_id, false).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), original);

        let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
    }

    #[test]
    fn tls_verify_fix_round_trip_and_test_fixture_skip() {
        let (workspace, snaps) = sandbox("tls");
        let target = workspace.join("client.rs");
        let original =
            "let c = reqwest::Client::builder().danger_accept_invalid_certs(true).build();\n";
        std::fs::write(&target, original).unwrap();

        let fixture_dir = workspace.join("tests");
        std::fs::create_dir_all(&fixture_dir).unwrap();
        let fixture = fixture_dir.join("insecure_test.rs");
        std::fs::write(&fixture, original).unwrap();

        let remediator = TlsVerifyFixRemediator::new(&workspace);
        let finding = finding_for("PQ-009", "TLS disabled", "", "client.rs:1");
        let action = remediator.plan(&finding).unwrap().expect("should plan");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), original);

        // A test fixture is never rewritten, even with an identical finding.
        let fixture_finding = finding_for("PQ-009", "TLS disabled", "", "tests/insecure_test.rs:1");
        assert!(remediator.plan(&fixture_finding).unwrap().is_none());
        assert_eq!(std::fs::read_to_string(&fixture).unwrap(), original);

        let remediators: Vec<Box<dyn Remediator>> =
            vec![Box::new(TlsVerifyFixRemediator::new(&workspace))];
        let directory =
            crate::apply_all_at(&snaps, &remediators, std::slice::from_ref(&action)).unwrap();
        let snapshot_id = directory
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            std::fs::read_to_string(&target)
                .unwrap()
                .contains(".danger_accept_invalid_certs(false)")
        );

        crate::snapshot::undo_at(&snaps, &snapshot_id, false).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), original);

        let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn config_permission_hardener_round_trips_0644_to_0600_and_back() {
        use std::os::unix::fs::PermissionsExt;

        let (workspace, snaps) = sandbox("mode");
        let target = workspace.join(".env");
        std::fs::write(&target, "PUBLIC_URL=https://example.com\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();

        let remediator = ConfigPermissionHardener::new(&workspace);
        let finding = finding_for("SECRET-004", "unignored .env", "", ".env");
        let action = remediator.plan(&finding).unwrap().expect("should plan");

        // A mode-only change must still produce a non-empty, reviewable diff.
        assert!(
            !PlannedAction::is_noop(&action),
            "mode-only diffs must not be dropped"
        );
        assert!(
            action.unified_diff.contains("(mode 0644)"),
            "{}",
            action.unified_diff
        );
        assert!(
            action.unified_diff.contains("(mode 0600)"),
            "{}",
            action.unified_diff
        );
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o644,
            "plan() must not chmod"
        );

        let remediators: Vec<Box<dyn Remediator>> =
            vec![Box::new(ConfigPermissionHardener::new(&workspace))];
        let directory =
            crate::apply_all_at(&snaps, &remediators, std::slice::from_ref(&action)).unwrap();
        let snapshot_id = directory
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );

        crate::snapshot::undo_at(&snaps, &snapshot_id, false).unwrap();
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o644,
            "undo must restore the original mode"
        );
        // Bytes were never part of the transaction.
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "PUBLIC_URL=https://example.com\n"
        );

        let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
    }

    #[test]
    fn already_owner_only_files_produce_no_permission_action() {
        let (workspace, _snaps) = sandbox("mode-noop");
        let target = workspace.join(".env");
        std::fs::write(&target, "A=1\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let remediator = ConfigPermissionHardener::new(&workspace);
        let finding = finding_for("SECRET-004", "unignored .env", "", ".env");
        assert!(remediator.plan(&finding).unwrap().is_none());
        let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
    }

    #[test]
    fn waiver_manager_appends_a_validated_block_and_undo_removes_it() {
        let (workspace, snaps) = sandbox("waiver");
        let draft = WaiverDraft {
            rule_id: "PQ-008".to_owned(),
            location_glob: None,
            reason: "legacy partner signature".to_owned(),
            owner: "platform".to_owned(),
            expires_on: "2099-01-01".to_owned(),
        };
        let remediator = WaiverManager::new(&workspace, draft);
        let finding = finding_for("PQ-008", "sha1", "", "a.rs:1");
        let action = remediator.plan(&finding).unwrap().expect("should plan");

        // The policy file does not exist yet; plan() must not create it.
        assert!(!workspace.join(sec_kit_core::POLICY_FILENAME).exists());

        let remediators: Vec<Box<dyn Remediator>> = vec![Box::new(WaiverManager::new(
            &workspace,
            remediator.draft.clone(),
        ))];
        let directory =
            crate::apply_all_at(&snaps, &remediators, std::slice::from_ref(&action)).unwrap();
        let snapshot_id = directory
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let written =
            std::fs::read_to_string(workspace.join(sec_kit_core::POLICY_FILENAME)).unwrap();
        let parsed = sec_kit_core::PolicyConfig::parse_toml(&written).expect("must parse");
        assert_eq!(parsed.waivers.len(), 1);
        assert_eq!(parsed.waivers[0].rule_id, "PQ-008");
        assert_eq!(parsed.waivers[0].owner, "platform");

        crate::snapshot::undo_at(&snaps, &snapshot_id, false).unwrap();
        assert!(
            !workspace.join(sec_kit_core::POLICY_FILENAME).exists(),
            "undo must remove a policy file the transaction created"
        );

        let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
    }

    #[test]
    fn waiver_manager_rejects_a_past_expiry_and_a_missing_owner() {
        let (workspace, _snaps) = sandbox("waiver-bad");
        let finding = finding_for("PQ-008", "sha1", "", "a.rs:1");

        for draft in [
            WaiverDraft {
                rule_id: "PQ-008".to_owned(),
                location_glob: None,
                reason: "expired".to_owned(),
                owner: "platform".to_owned(),
                expires_on: "2000-01-01".to_owned(),
            },
            WaiverDraft {
                rule_id: "PQ-008".to_owned(),
                location_glob: None,
                reason: "no owner".to_owned(),
                owner: String::new(),
                expires_on: "2099-01-01".to_owned(),
            },
        ] {
            let remediator = WaiverManager::new(&workspace, draft.clone());
            assert!(
                remediator.plan(&finding).is_err(),
                "draft {draft:?} must be rejected"
            );
        }

        let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
    }

    #[test]
    fn waiver_manager_ignores_rules_it_was_not_drafted_for() {
        let (workspace, _snaps) = sandbox("waiver-other");
        let draft = WaiverDraft {
            rule_id: "PQ-008".to_owned(),
            location_glob: None,
            reason: "scope".to_owned(),
            owner: "platform".to_owned(),
            expires_on: "2099-01-01".to_owned(),
        };
        let remediator = WaiverManager::new(&workspace, draft);
        let other = finding_for("PQ-001", "rsa1024", "", "a.rs:1");
        assert!(remediator.plan(&other).unwrap().is_none());
        let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
    }

    #[test]
    fn mode_only_diff_is_non_empty_so_the_action_is_not_dropped() {
        let diff = mode_only_diff("~/app/.env", 0o644, 0o600);
        assert!(!diff.trim().is_empty());
        assert!(diff.contains("(mode 0644)"));
        assert!(diff.contains("(mode 0600)"));
    }
}

// -------------------------------------------------------- waiver manager

/// A proposed risk acceptance, captured from the Desktop waiver manager.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WaiverDraft {
    pub rule_id: String,
    #[serde(default)]
    pub location_glob: Option<String>,
    pub reason: String,
    pub owner: String,
    /// ISO-8601 `YYYY-MM-DD`. Must be in the future.
    pub expires_on: String,
}

impl WaiverDraft {
    /// Validate a *new* risk acceptance.
    ///
    /// `Waiver::validate` only checks the date's format, because an already
    /// expired waiver must still parse (it becomes a `POLICY-001` alarm). A
    /// freshly drafted waiver with a past date is an operator mistake, so it is
    /// rejected here at draft time rather than silently accepted as expired.
    fn validate(&self) -> Result<sec_kit_core::Waiver> {
        let waiver = self.to_waiver();
        let expiry = waiver.validate().map_err(anyhow::Error::msg)?;
        let today = jiff::Timestamp::now()
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .date();
        if expiry < today {
            anyhow::bail!(
                "a new waiver must expire in the future (got {}, today is {})",
                waiver.expires_on,
                today
            );
        }
        Ok(waiver)
    }

    fn to_waiver(&self) -> sec_kit_core::Waiver {
        sec_kit_core::Waiver {
            rule_id: self.rule_id.trim().to_owned(),
            location_glob: self.location_glob.clone(),
            reason: self.reason.trim().to_owned(),
            owner: self.owner.trim().to_owned(),
            expires_on: self.expires_on.trim().to_owned(),
        }
    }
}

/// Appends a validated, expiring `[[waiver]]` block to `.sec-kit.toml`.
///
/// Routed through the snapshot transaction like every other remediator, so a
/// risk acceptance is revertible: an accidental waiver is as undoable as an
/// accidental fix. The draft goes through `Waiver::validate`, which enforces a
/// future expiry, a non-empty reason, and an owner.
pub struct WaiverManager {
    pub workspace: PathBuf,
    pub draft: WaiverDraft,
}

impl WaiverManager {
    pub fn new(workspace: impl Into<PathBuf>, draft: WaiverDraft) -> Self {
        Self {
            workspace: workspace.into(),
            draft,
        }
    }

    fn target(&self) -> PathBuf {
        self.workspace.join(sec_kit_core::POLICY_FILENAME)
    }
}

impl Remediator for WaiverManager {
    fn id(&self) -> &'static str {
        "waiver-manager"
    }

    fn min_profile(&self) -> Profile {
        Profile::Starter
    }

    fn can_handle(&self, finding: &Finding) -> bool {
        // Only the rule the operator explicitly drafted.
        finding
            .rule_id
            .eq_ignore_ascii_case(self.draft.rule_id.trim())
    }

    fn plan(&self, finding: &Finding) -> Result<Option<PlannedAction>> {
        if !self.can_handle(finding) {
            return Ok(None);
        }
        let waiver = self.draft.validate()?;

        let target = self.target();
        let existing = std::fs::read_to_string(&target).unwrap_or_default();
        let updated = sec_kit_core::PolicyConfig::append_waiver_toml(&existing, &waiver)
            .map_err(anyhow::Error::msg)?;
        let diff = unified_diff(&existing, &updated, &display_path(&target), 3);
        if diff.is_empty() {
            return Ok(None);
        }
        Ok(Some(PlannedAction {
            action_id: self.id().to_owned(),
            finding_id: finding.rule_id.clone(),
            profile: Profile::Starter,
            description: format!(
                "Record a risk acceptance for {} until {} (owner: {})",
                waiver.rule_id, waiver.expires_on, waiver.owner
            ),
            target_path: Some(target),
            unified_diff: safe_diff(diff),
            requires_elevation: false,
        }))
    }

    fn apply(&self, action: &PlannedAction, tx: &mut SnapshotTransaction) -> Result<()> {
        let target = action
            .target_path
            .as_ref()
            .context("waiver-manager action has no target path")?;
        let waiver = self.draft.validate()?;

        let existing = std::fs::read_to_string(target).unwrap_or_default();
        let updated = sec_kit_core::PolicyConfig::append_waiver_toml(&existing, &waiver)
            .map_err(anyhow::Error::msg)?;

        tx.capture_or_create(target)?;
        crate::snapshot::atomic_write_owner_only(target, updated.as_bytes())?;
        tx.record_post(target)?;
        Ok(())
    }
}
