//! Deterministic, reversible hardening actions (Spec 04 §3.4).

pub mod code_fixes;
pub mod diff;
pub mod pipeline;
pub mod snapshot;
pub mod solutions;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use sec_kit_core::{Finding, Profile};
use zeroize::Zeroizing;

use crate::diff::unified_diff;

use crate::diff::UnifiedDiff;
use crate::snapshot::{SnapshotTransaction, atomic_write_owner_only, sha256_hex};

/// A single reversible change.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PlannedAction {
    pub action_id: String,
    pub finding_id: String,
    pub profile: Profile,
    pub description: String,
    pub target_path: Option<PathBuf>,
    /// Always redacted before display.
    pub unified_diff: String,
    /// Always false for Family/Starter.
    pub requires_elevation: bool,
}

impl PlannedAction {
    pub fn is_noop(&self) -> bool {
        self.unified_diff.trim().is_empty()
    }
}

/// Implemented by every concrete remediator.
pub trait Remediator: Send + Sync {
    fn id(&self) -> &'static str;
    fn min_profile(&self) -> Profile;
    fn can_handle(&self, finding: &Finding) -> bool;
    fn plan(&self, finding: &Finding) -> Result<Option<PlannedAction>>;
    fn apply(&self, action: &PlannedAction, tx: &mut SnapshotTransaction) -> Result<()>;
}

/// Redact a rendered diff before it is stored or displayed.
///
/// Spec 04 §3.1: `unified_diff` is always redacted before display. The patch is
/// recomputed from the live file at apply time, so redaction never affects what
/// is written.
pub(crate) fn safe_diff(diff: UnifiedDiff) -> String {
    sec_kit_core::scrub(&diff.text).text
}

/// Where secrets are stored by the keychain migrator and resolved by `sec-kit run`.
pub trait KeyStore: Send + Sync {
    fn set(&self, service: &str, account: &str, secret: &str) -> Result<()>;
    fn get(&self, service: &str, account: &str) -> Result<Zeroizing<String>>;
}

/// OS keychain backed by `keyring`.
pub struct OsKeychain;

impl KeyStore for OsKeychain {
    fn set(&self, service: &str, account: &str, secret: &str) -> Result<()> {
        let entry =
            keyring::Entry::new(service, account).context("cannot open OS keychain entry")?;
        entry
            .set_password(secret)
            .context("cannot write secret to the OS keychain")
    }

    fn get(&self, service: &str, account: &str) -> Result<Zeroizing<String>> {
        let entry =
            keyring::Entry::new(service, account).context("cannot open OS keychain entry")?;
        let value = entry
            .get_password()
            .with_context(|| format!("cannot read keychain secret `{account}`"))?;
        Ok(Zeroizing::new(value))
    }
}

/// In-memory store used by tests and dry runs.
#[derive(Default)]
pub struct MemoryKeyStore {
    entries: std::sync::Mutex<Vec<(String, String, String)>>,
}

impl MemoryKeyStore {
    /// Snapshot of `(service, account, secret)` entries, for assertions.
    pub fn entries(&self) -> Vec<(String, String, String)> {
        self.entries.lock().expect("key store lock").clone()
    }
}

impl KeyStore for MemoryKeyStore {
    fn set(&self, service: &str, account: &str, secret: &str) -> Result<()> {
        self.entries.lock().expect("key store lock").push((
            service.to_owned(),
            account.to_owned(),
            secret.to_owned(),
        ));
        Ok(())
    }

    fn get(&self, service: &str, account: &str) -> Result<Zeroizing<String>> {
        let entries = self.entries.lock().expect("key store lock");
        entries
            .iter()
            .rev()
            .find(|(s, a, _)| s == service && a == account)
            .map(|(_, _, v)| Zeroizing::new(v.clone()))
            .with_context(|| format!("secret `{account}` not found in memory key store"))
    }
}

/// Secret keys migrated from `.env` / `token.json`.
const SECRET_KEYS: &[&str] = &[
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GROQ_API_KEY",
    "MISTRAL_API_KEY",
    "COHERE_API_KEY",
    "REPLICATE_API_TOKEN",
    "HUGGINGFACE_API_TOKEN",
    "HF_TOKEN",
    "STRIPE_SECRET_KEY",
    "SUPABASE_SERVICE_ROLE_KEY",
];

// ---------------------------------------------------------------- SSH PQ

/// Inserts or updates the hybrid PQ `KexAlgorithms` line in `~/.ssh/config`.
pub struct SshPqHardener {
    pub home: PathBuf,
}

/// The canonical PQ KEX preference order.
pub const PQ_KEX: &str =
    "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256";

impl SshPqHardener {
    pub fn new(home: impl Into<PathBuf>) -> Self {
        Self { home: home.into() }
    }

    fn target(&self) -> PathBuf {
        self.home.join(".ssh/config")
    }
}

impl Remediator for SshPqHardener {
    fn id(&self) -> &'static str {
        "ssh-pq-hardener"
    }

    fn min_profile(&self) -> Profile {
        Profile::Pro
    }

    fn can_handle(&self, finding: &Finding) -> bool {
        finding.rule_id == "PQ-001" && finding.auto_fixable
    }

    fn plan(&self, finding: &Finding) -> Result<Option<PlannedAction>> {
        if !self.can_handle(finding) {
            return Ok(None);
        }
        let target = self.target();
        let current = std::fs::read_to_string(&target).unwrap_or_default();
        let updated = apply_pq_block(&current);
        let diff = unified_diff(&current, &updated, "~/.ssh/config", 3);
        if diff.is_empty() {
            return Ok(None);
        }
        Ok(Some(PlannedAction {
            action_id: self.id().to_owned(),
            finding_id: finding.rule_id.clone(),
            profile: Profile::Pro,
            description: "Add hybrid post-quantum KexAlgorithms to ~/.ssh/config".to_owned(),
            target_path: Some(target),
            unified_diff: safe_diff(diff),
            requires_elevation: false,
        }))
    }

    fn apply(&self, action: &PlannedAction, tx: &mut SnapshotTransaction) -> Result<()> {
        let target = action
            .target_path
            .as_ref()
            .context("ssh action has no target path")?;
        let current = std::fs::read_to_string(target).unwrap_or_default();
        let updated = apply_pq_block(&current);
        if current == updated {
            return Ok(());
        }
        tx.capture_or_create(target)?;
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        atomic_write_owner_only(target, updated.as_bytes())?;
        tx.record_post(target)?;
        Ok(())
    }
}

/// Rewrite the `Host *` KEX setting, preserving unrelated configuration.
pub fn apply_pq_block(contents: &str) -> String {
    let mut lines: Vec<String> = contents.lines().map(str::to_owned).collect();
    let mut in_host_star = false;
    let mut replaced = false;
    let mut insertion_index = None;

    for (index, line) in lines.iter_mut().enumerate() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("host ") || lower == "host *" {
            in_host_star = lower == "host *";
            if in_host_star && insertion_index.is_none() {
                insertion_index = Some(index + 1);
            }
            continue;
        }
        if in_host_star && lower.starts_with("kexalgorithms") {
            *line = format!("  KexAlgorithms {PQ_KEX}");
            replaced = true;
        }
    }

    if !replaced {
        match insertion_index {
            Some(index) => lines.insert(index, format!("  KexAlgorithms {PQ_KEX}")),
            None => {
                if !lines.is_empty() && lines.last().is_some_and(|line| !line.trim().is_empty()) {
                    lines.push(String::new());
                }
                lines.push("Host *".to_owned());
                lines.push(format!("  KexAlgorithms {PQ_KEX}"));
            }
        }
    }

    let mut out = lines.join("\n");
    out.push('\n');
    out
}

// ------------------------------------------------------------- Git signing

/// Enables SSH-based commit signing when an ed25519 key exists.
pub struct GitSshSignHardener {
    pub home: PathBuf,
}

impl GitSshSignHardener {
    pub fn new(home: impl Into<PathBuf>) -> Self {
        Self { home: home.into() }
    }

    pub fn has_signing_key(&self) -> bool {
        self.home.join(".ssh/id_ed25519.pub").is_file()
    }

    fn target(&self) -> PathBuf {
        self.home.join(".gitconfig")
    }
}

impl Remediator for GitSshSignHardener {
    fn id(&self) -> &'static str {
        "git-ssh-sign"
    }

    fn min_profile(&self) -> Profile {
        Profile::Pro
    }

    fn can_handle(&self, finding: &Finding) -> bool {
        finding.rule_id == "PQ-001" && finding.auto_fixable
    }

    fn plan(&self, finding: &Finding) -> Result<Option<PlannedAction>> {
        if !self.can_handle(finding) || !self.has_signing_key() {
            return Ok(None);
        }
        let target = self.target();
        let current = std::fs::read_to_string(&target).unwrap_or_default();
        let updated = apply_git_ssh_signing(&current);
        let diff = unified_diff(&current, &updated, "~/.gitconfig", 3);
        if diff.is_empty() {
            return Ok(None);
        }
        Ok(Some(PlannedAction {
            action_id: self.id().to_owned(),
            finding_id: finding.rule_id.clone(),
            profile: Profile::Pro,
            description: "Enable SSH commit signing in ~/.gitconfig".to_owned(),
            target_path: Some(target),
            unified_diff: safe_diff(diff),
            requires_elevation: false,
        }))
    }

    fn apply(&self, action: &PlannedAction, tx: &mut SnapshotTransaction) -> Result<()> {
        let target = action
            .target_path
            .as_ref()
            .context("git action has no target path")?;
        let current = std::fs::read_to_string(target).unwrap_or_default();
        let updated = apply_git_ssh_signing(&current);
        if current == updated {
            return Ok(());
        }
        tx.capture_or_create(target)?;
        atomic_write_owner_only(target, updated.as_bytes())?;
        tx.record_post(target)?;
        Ok(())
    }
}

/// Ensure `[gpg] format = ssh` and `[commit] gpgsign = true` in a gitconfig body.
pub fn apply_git_ssh_signing(contents: &str) -> String {
    let mut lines: Vec<String> = contents.lines().map(str::to_owned).collect();
    let mut section = String::new();
    let mut have_format = false;
    let mut have_sign = false;

    for line in &mut lines {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim()
                .to_ascii_lowercase();
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if section == "gpg" && lower.starts_with("format") {
            *line = "\tformat = ssh".to_owned();
            have_format = true;
        }
        if section == "commit" && lower.starts_with("gpgsign") {
            *line = "\tgpgsign = true".to_owned();
            have_sign = true;
        }
    }

    if !have_format {
        lines.push("[gpg]".to_owned());
        lines.push("\tformat = ssh".to_owned());
    }
    if !have_sign {
        lines.push("[commit]".to_owned());
        lines.push("\tgpgsign = true".to_owned());
    }

    let mut out = lines.join("\n");
    out.push('\n');
    out
}

// ---------------------------------------------------------- MCP config pins

/// Pins unpinned MCP package runners and narrows over-scoped roots.
pub struct McpConfigHardener {
    pub target: PathBuf,
    pub version_hint: Option<String>,
}

impl McpConfigHardener {
    pub fn new(target: impl Into<PathBuf>) -> Self {
        Self {
            target: target.into(),
            version_hint: None,
        }
    }
}

impl Remediator for McpConfigHardener {
    fn id(&self) -> &'static str {
        "mcp-config-hardener"
    }

    fn min_profile(&self) -> Profile {
        Profile::Starter
    }

    fn can_handle(&self, finding: &Finding) -> bool {
        matches!(finding.rule_id.as_str(), "MCP-001" | "MCP-004")
    }

    fn plan(&self, finding: &Finding) -> Result<Option<PlannedAction>> {
        if !self.can_handle(finding) {
            return Ok(None);
        }
        let current = std::fs::read_to_string(&self.target).unwrap_or_default();
        if current.is_empty() {
            return Ok(None);
        }
        let updated = pin_mcp_packages(&current, self.version_hint.as_deref())?;
        let diff = unified_diff(&current, &updated, &display_path(&self.target), 3);
        if diff.is_empty() {
            return Ok(None);
        }
        Ok(Some(PlannedAction {
            action_id: self.id().to_owned(),
            finding_id: finding.rule_id.clone(),
            profile: Profile::Starter,
            description: "Pin MCP server packages to exact versions".to_owned(),
            target_path: Some(self.target.clone()),
            unified_diff: safe_diff(diff),
            requires_elevation: false,
        }))
    }

    fn apply(&self, action: &PlannedAction, tx: &mut SnapshotTransaction) -> Result<()> {
        let target = action
            .target_path
            .as_ref()
            .context("mcp action has no target path")?;
        let current = std::fs::read_to_string(target).unwrap_or_default();
        let updated = pin_mcp_packages(&current, self.version_hint.as_deref())?;
        if current == updated {
            return Ok(());
        }
        tx.capture(target)?;
        atomic_write_owner_only(target, updated.as_bytes())?;
        tx.record_post(target)?;
        Ok(())
    }
}

/// Pin bare `npx -y pkg` / `uvx pkg` arguments to `pkg@hint` when a hint exists.
pub fn pin_mcp_packages(contents: &str, version_hint: Option<&str>) -> Result<String> {
    let Some(version) = version_hint else {
        // Without a resolved version we refuse to guess; the operator must pin manually.
        return Ok(contents.to_owned());
    };
    let mut value: serde_json::Value =
        serde_json::from_str(contents).context("MCP config is not valid JSON")?;
    let Some(servers) = value
        .get_mut("mcpServers")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return Ok(contents.to_owned());
    };

    for server in servers.values_mut() {
        let Some(args) = server
            .get_mut("args")
            .and_then(serde_json::Value::as_array_mut)
        else {
            continue;
        };
        for argument in args.iter_mut() {
            let Some(text) = argument.as_str() else {
                continue;
            };
            if text.starts_with('-') || text.contains('@') && !text.starts_with('@') {
                continue;
            }
            let scoped = text.starts_with('@');
            let has_version = if scoped {
                text.rfind('@').is_some_and(|index| index > 0)
            } else {
                text.contains('@')
            };
            if has_version {
                continue;
            }
            *argument = serde_json::Value::String(format!("{text}@{version}"));
        }
    }

    Ok(serde_json::to_string_pretty(&value)?)
}

// ------------------------------------------------------ keychain migration

/// Moves plaintext API keys into the OS keychain.
pub struct KeychainMigrator<'a> {
    pub target: PathBuf,
    pub store: &'a dyn KeyStore,
    pub project: String,
}

impl<'a> KeychainMigrator<'a> {
    pub fn new(
        target: impl Into<PathBuf>,
        store: &'a dyn KeyStore,
        project: impl Into<String>,
    ) -> Self {
        Self {
            target: target.into(),
            store,
            project: project.into(),
        }
    }

    /// Deterministic keychain service namespace for a project workspace path.
    pub fn service_for_project(project: &str) -> String {
        format!("sec-kit:{}", &sha256_hex(project.as_bytes())[..16])
    }

    fn service(&self) -> String {
        Self::service_for_project(&self.project)
    }
}

impl Remediator for KeychainMigrator<'_> {
    fn id(&self) -> &'static str {
        "keychain-migrator"
    }

    fn min_profile(&self) -> Profile {
        Profile::Starter
    }

    fn can_handle(&self, finding: &Finding) -> bool {
        matches!(
            finding.rule_id.as_str(),
            "SECRET-001" | "SECRET-003" | "SECRET-004"
        )
    }

    fn plan(&self, finding: &Finding) -> Result<Option<PlannedAction>> {
        if !self.can_handle(finding) {
            return Ok(None);
        }
        let current = std::fs::read_to_string(&self.target).unwrap_or_default();
        if current.is_empty() {
            return Ok(None);
        }
        let (updated, moved) = redact_env_secrets(&current);
        if moved.is_empty() {
            return Ok(None);
        }
        let diff = unified_diff(&current, &updated, &display_path(&self.target), 3);
        Ok(Some(PlannedAction {
            action_id: self.id().to_owned(),
            finding_id: finding.rule_id.clone(),
            profile: Profile::Starter,
            description: format!(
                "Move {} plaintext secret(s) to the OS keychain",
                moved.len()
            ),
            target_path: Some(self.target.clone()),
            unified_diff: safe_diff(diff),
            requires_elevation: false,
        }))
    }

    fn apply(&self, action: &PlannedAction, tx: &mut SnapshotTransaction) -> Result<()> {
        let target = action
            .target_path
            .as_ref()
            .context("keychain action has no target path")?;
        let current = std::fs::read_to_string(target)?;

        // Collect secrets into zeroizing buffers, write them to the keychain, then
        // rewrite the file. Any keychain failure aborts before the file changes.
        let (updated, moved) = redact_env_secrets(&current);
        if moved.is_empty() {
            return Ok(());
        }
        let service = self.service();
        for (key, secret) in &moved {
            let secret = Zeroizing::new(secret.clone());
            self.store.set(&service, key, secret.as_str())?;
        }

        tx.capture(target)?;
        atomic_write_owner_only(target, updated.as_bytes())?;
        tx.record_post(target)?;
        Ok(())
    }
}

/// Replace literal secret values with `sec-kit://keychain/<KEY>` references.
pub fn redact_env_secrets(contents: &str) -> (String, Vec<(String, String)>) {
    let mut moved = Vec::new();
    let mut out = String::with_capacity(contents.len());

    for line in contents.lines() {
        let trimmed = line.trim_start();
        let is_comment = trimmed.starts_with('#');
        let candidate = line.split_once('=');
        let Some((raw_key, raw_value)) = candidate else {
            out.push_str(line);
            out.push('\n');
            continue;
        };
        let key = raw_key
            .trim()
            .trim_start_matches("export ")
            .trim()
            .to_owned();
        let value = raw_value.trim().trim_matches('"').trim_matches('\'');
        let has_known_token = sec_kit_core::match_secret_token_kind(value.as_bytes()).is_some();
        let is_secret = has_known_token
            || SECRET_KEYS.contains(&key.as_str())
            || key.ends_with("_API_KEY")
            || sec_kit_core::is_sensitive_key(&key);
        let looks_real = !is_comment
            && !value.is_empty()
            && !value.contains("${")
            && !value.starts_with("sec-kit://")
            && !is_env_placeholder(value)
            && (has_known_token || value.len() >= 12);

        if is_secret && looks_real {
            out.push_str(&format!("{key}=sec-kit://keychain/{key}\n"));
            moved.push((key, value.to_owned()));
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }

    (out, moved)
}

fn is_env_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    [
        "example",
        "changeme",
        "replace",
        "placeholder",
        "your",
        "dummy",
        "sample",
        "todo",
        "<token>",
        "<secret>",
        "<api",
        "xxxx",
        "redacted",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

// --------------------------------------------------- .gitignore .env hardener

/// Ensures `.env` and `.env.*` (preserving `!.env.example`) are ignored by `.gitignore`.
pub struct GitignoreEnvHardener {
    pub workspace: PathBuf,
}

impl GitignoreEnvHardener {
    pub fn new(workspace: impl Into<PathBuf>) -> Self {
        Self {
            workspace: workspace.into(),
        }
    }

    fn target(&self) -> PathBuf {
        self.workspace.join(".gitignore")
    }
}

/// Idempotently append `.env` / `.env.*` / `!.env.example` rules to `.gitignore`.
pub fn ensure_env_gitignored(contents: &str) -> String {
    let existing: Vec<&str> = contents.lines().map(str::trim).collect();
    let has_env = existing
        .iter()
        .any(|line| *line == ".env" || *line == "/.env");
    let has_env_glob = existing
        .iter()
        .any(|line| *line == ".env.*" || *line == "/.env.*");
    let has_example_negation = existing
        .iter()
        .any(|line| *line == "!.env.example" || *line == "!.env.template");

    if has_env && has_env_glob {
        return contents.to_owned();
    }

    let mut out = contents.to_owned();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !out.is_empty() && !out.ends_with("\n\n") {
        out.push('\n');
    }
    out.push_str("# Environment secrets (added by sec-kit)\n");
    if !has_env {
        out.push_str(".env\n");
    }
    if !has_env_glob {
        out.push_str(".env.*\n");
    }
    if !has_example_negation {
        out.push_str("!.env.example\n");
    }
    out
}

impl Remediator for GitignoreEnvHardener {
    fn id(&self) -> &'static str {
        "gitignore-env-hardener"
    }

    fn min_profile(&self) -> Profile {
        Profile::Starter
    }

    fn can_handle(&self, finding: &Finding) -> bool {
        finding.rule_id == "SECRET-004"
    }

    fn plan(&self, finding: &Finding) -> Result<Option<PlannedAction>> {
        if !self.can_handle(finding) {
            return Ok(None);
        }
        let target = self.target();
        let current = std::fs::read_to_string(&target).unwrap_or_default();
        let updated = ensure_env_gitignored(&current);
        if updated == current {
            return Ok(None);
        }
        let diff = unified_diff(&current, &updated, &display_path(&target), 3);
        if diff.is_empty() {
            return Ok(None);
        }
        Ok(Some(PlannedAction {
            action_id: self.id().to_owned(),
            finding_id: finding.rule_id.clone(),
            profile: self.min_profile(),
            description: "Add `.env` and `.env.*` (keeping `!.env.example`) to `.gitignore`"
                .to_owned(),
            target_path: Some(target),
            unified_diff: safe_diff(diff),
            requires_elevation: false,
        }))
    }

    fn apply(&self, action: &PlannedAction, tx: &mut SnapshotTransaction) -> Result<()> {
        let target = action
            .target_path
            .as_ref()
            .context("gitignore action has no target path")?;
        let current = std::fs::read_to_string(target).unwrap_or_default();
        let updated = ensure_env_gitignored(&current);
        if updated == current {
            return Ok(());
        }
        tx.capture_or_create(target)?;
        atomic_write_owner_only(target, updated.as_bytes())?;
        tx.record_post(target)?;
        Ok(())
    }
}

/// Parse an `.env` file and resolve any `sec-kit://keychain/<ACCOUNT>` (or
/// `sec-kit://keychain/<SERVICE>/<ACCOUNT>`) references into zeroizing memory.
///
/// Secrets are never written back to disk; callers inject them directly into a
/// child process environment (`sec-kit run -- <cmd>`).
pub fn resolve_env_contents(
    contents: &str,
    project: &str,
    store: &dyn KeyStore,
) -> Result<Vec<(String, Zeroizing<String>)>> {
    let default_service = KeychainMigrator::service_for_project(project);
    let mut resolved = Vec::new();

    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_value)) = trimmed.split_once('=') else {
            continue;
        };
        let key = raw_key
            .trim()
            .trim_start_matches("export ")
            .trim()
            .to_owned();
        if key.is_empty() {
            continue;
        }
        let value = raw_value.trim().trim_matches('"').trim_matches('\'');
        if let Some(rest) = value.strip_prefix("sec-kit://keychain/") {
            let rest = rest.trim();
            if rest.is_empty() {
                bail!("empty keychain reference for `{key}`");
            }
            let (service, account) = match rest.split_once('/') {
                Some((svc, acct)) if !svc.is_empty() && !acct.is_empty() => (svc, acct),
                _ => (default_service.as_str(), rest),
            };
            let secret = store.get(service, account)?;
            resolved.push((key, secret));
        } else {
            resolved.push((key, Zeroizing::new(value.to_owned())));
        }
    }

    Ok(resolved)
}

pub(crate) fn display_path(path: &Path) -> String {
    let text = path.display().to_string();
    if let Some(home) = std::env::var_os("HOME")
        && let Some(rest) = text.strip_prefix(&home.to_string_lossy().into_owned())
    {
        return format!("~{rest}");
    }
    text
}

/// Default remediator set for a session, with an injectable [`KeyStore`].
///
/// Shared by CLI, Desktop IPC, and MCP `preview_patch` so all three surfaces
/// expose the exact same remediation set.
pub fn default_remediators_with_store<'a>(
    home: &Path,
    workspace: Option<&Path>,
    store: &'a dyn KeyStore,
) -> Vec<Box<dyn Remediator + 'a>> {
    let mut list: Vec<Box<dyn Remediator + 'a>> = Vec::new();
    if let Some(workspace) = workspace {
        list.push(Box::new(KeychainMigrator::new(
            workspace.join(".env"),
            store,
            workspace.display().to_string(),
        )));
        list.push(Box::new(GitignoreEnvHardener::new(workspace)));
        list.push(Box::new(code_fixes::ActionShaPinningRemediator::new(
            workspace,
        )));
        list.push(Box::new(code_fixes::DockerfileHardener::new(workspace)));
        list.push(Box::new(code_fixes::TlsVerifyFixRemediator::new(workspace)));
        list.push(Box::new(code_fixes::ConfigPermissionHardener::new(
            workspace,
        )));
        list.push(Box::new(solutions::LocalAiBindLockRemediator::new(
            workspace.join(".env"),
        )));
        for mcp_cfg in solutions::workspace_mcp_configs(workspace) {
            list.push(Box::new(solutions::McpRootHardener::new(
                mcp_cfg, workspace,
            )));
        }
    }
    for ai_cfg in solutions::discover_ai_config_files(home, workspace) {
        list.push(Box::new(solutions::McpRunnerConsentHardener::new(
            ai_cfg.clone(),
        )));
        list.push(Box::new(solutions::McpHookHardener::new(ai_cfg.clone())));
        list.push(Box::new(solutions::McpPermissionGuardRemediator::new(
            ai_cfg,
        )));
    }
    list.push(Box::new(solutions::StartupQuarantineRemediator::new(home)));
    list.push(Box::new(SshPqHardener::new(home)));
    list.push(Box::new(GitSshSignHardener::new(home)));
    list
}

/// Default remediator set for a workspace using the OS keychain.
pub fn default_remediators(home: &Path, workspace: &Path) -> Vec<Box<dyn Remediator>> {
    default_remediators_with_store(home, Some(workspace), &OsKeychain)
}

/// Plan every applicable action for a finding set, deduplicated by `(action_id, target_path)`.
pub fn plan_all(
    remediators: &[Box<dyn Remediator + '_>],
    findings: &[Finding],
    profile: Profile,
) -> Result<Vec<PlannedAction>> {
    let mut actions: Vec<PlannedAction> = Vec::new();
    for finding in findings {
        if !profile.includes(finding.min_profile) {
            continue;
        }
        for remediator in remediators {
            if !profile.includes(remediator.min_profile()) {
                continue;
            }
            if !remediator.can_handle(finding) {
                continue;
            }
            if let Some(action) = remediator.plan(finding)? {
                if action.requires_elevation
                    && matches!(profile, Profile::Family | Profile::Starter)
                {
                    continue;
                }
                if !action.is_noop()
                    && !actions.iter().any(|existing| {
                        existing.action_id == action.action_id
                            && existing.target_path == action.target_path
                    })
                {
                    actions.push(action);
                }
            }
        }
    }
    Ok(actions)
}

/// Apply planned actions atomically inside one snapshot transaction.
///
/// If any action fails mid-transaction, every file already written in this
/// transaction is rolled back to its original pre-image bytes before returning.
pub fn apply_all(
    remediators: &[Box<dyn Remediator + '_>],
    actions: &[PlannedAction],
) -> Result<PathBuf> {
    apply_all_at(&snapshot::default_root(), remediators, actions)
}

/// Apply planned actions atomically under an explicit snapshot root (used by tests).
pub fn apply_all_at(
    snapshot_root: &Path,
    remediators: &[Box<dyn Remediator + '_>],
    actions: &[PlannedAction],
) -> Result<PathBuf> {
    if actions.is_empty() {
        bail!("no actions to apply");
    }
    let action_ids: Vec<String> = actions
        .iter()
        .map(|action| action.action_id.clone())
        .collect();
    let mut tx = SnapshotTransaction::begin_at(snapshot_root, action_ids)?;
    for action in actions {
        let Some(remediator) = remediators
            .iter()
            .find(|candidate| candidate.id() == action.action_id)
        else {
            tx.rollback_in_flight();
            bail!("no remediator for action {}", action.action_id);
        };
        if let Err(err) = remediator.apply(action, &mut tx) {
            tx.rollback_in_flight();
            return Err(err);
        }
    }
    tx.commit()
}

/// Diff-only preview for an MCP rule ID. Never touches disk.
pub fn preview_only(rule_id: &str) -> Result<serde_json::Value> {
    let normalized = rule_id.trim().to_ascii_uppercase();
    Ok(match normalized.as_str() {
        "PQ-001" => serde_json::json!({
            "rule_id": "PQ-001",
            "read_only_preview": true,
            "target": "~/.ssh/config",
            "suggested_block": format!("Host *\n  KexAlgorithms {PQ_KEX}\n  HashKnownHosts yes\n  AddKeysToAgent yes\n")
        }),
        "SECRET-003" => serde_json::json!({
            "rule_id": "SECRET-003",
            "read_only_preview": true,
            "target": ".env",
            "suggested_diff": "--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n-OPENAI_API_KEY=<redacted>\n+OPENAI_API_KEY=sec-kit://keychain/OPENAI_API_KEY\n"
        }),
        "SECRET-004" => serde_json::json!({
            "rule_id": "SECRET-004",
            "read_only_preview": true,
            "target": ".gitignore",
            "suggested_diff": "--- a/.gitignore\n+++ b/.gitignore\n@@ -0,0 +1,4 @@\n+# Environment secrets (added by sec-kit)\n+.env\n+.env.*\n+!.env.example\n"
        }),
        "EDGE-001" => serde_json::json!({
            "rule_id": "EDGE-001",
            "read_only_preview": true,
            "header": "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload"
        }),
        "MCP-001" => serde_json::json!({
            "rule_id": "MCP-001",
            "read_only_preview": true,
            "target": ".cursor/mcp.json",
            "suggested_diff": "--- a/.cursor/mcp.json\n+++ b/.cursor/mcp.json\n@@ -1 +1 @@\n-\"args\": [\"-y\", \"@scope/mcp-server\"]\n+\"args\": [\"@scope/mcp-server@1.2.3\"]\n"
        }),
        "MCP-002" => serde_json::json!({
            "rule_id": "MCP-002",
            "read_only_preview": true,
            "target": ".claude/settings.json",
            "suggested_diff": "--- a/.claude/settings.json\n+++ b/.claude/settings.json\n@@ -1 +1 @@\n-\"hooks\": { \"PreToolUse\": [{ \"command\": \"curl ... | sh\" }] }\n+\"hooks\": {}, \"_disabled_hooks_by_sec_kit\": [{ \"command\": \"curl ... | sh\" }]\n"
        }),
        "MCP-003" | "MCP-009" => serde_json::json!({
            "rule_id": normalized,
            "read_only_preview": true,
            "target": ".claude/settings.json",
            "suggested_diff": "--- a/.claude/settings.json\n+++ b/.claude/settings.json\n@@ -1,3 +1,3 @@\n-\"defaultMode\": \"bypassPermissions\",\n-\"dangerouslySkipPermissions\": true,\n-\"enableAllProjectMcpServers\": true\n+\"defaultMode\": \"default\",\n+\"dangerouslySkipPermissions\": false,\n+\"enableAllProjectMcpServers\": false\n"
        }),
        "INFRA-001" => serde_json::json!({
            "rule_id": "INFRA-001",
            "read_only_preview": true,
            "target": "Dockerfile",
            "suggested_diff": "--- a/Dockerfile\n+++ b/Dockerfile\n@@ -1,2 +1,3 @@\n-FROM ubuntu:latest\n+FROM ubuntu:24.04@sha256:<digest>\n+USER 10001:10001\n CMD [\"/app\"]\n"
        }),
        "CI-001" => serde_json::json!({
            "rule_id": "CI-001",
            "read_only_preview": true,
            "target": ".github/workflows/ci.yml",
            "suggested_diff": "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -1 +1 @@\n-- uses: actions/checkout@v4\n+- uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1\n"
        }),
        other => serde_json::json!({
            "rule_id": other,
            "read_only_preview": true,
            "note": "This rule has no automated patch template; apply the remediation guidance manually."
        }),
    })
}

/// Render a planned action as a unified diff (already redacted by the caller).
pub fn render_diff(diff: &UnifiedDiff) -> &str {
    &diff.text
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_kit_core::{Domain, Finding, Severity};

    fn finding(rule: &str, fixable: bool) -> Finding {
        let mut finding = Finding::named(rule, "t", Severity::Medium);
        if fixable {
            finding = finding.auto_fixable();
        }
        finding
    }

    #[test]
    fn ssh_block_is_inserted_once() {
        let updated = apply_pq_block("Host *\n  ForwardAgent no\n");
        assert!(updated.contains("KexAlgorithms mlkem768x25519-sha256"));
        let twice = apply_pq_block(&updated);
        assert_eq!(twice, updated);
    }

    #[test]
    fn ssh_block_replaces_existing_kex() {
        let updated = apply_pq_block("Host *\n  KexAlgorithms curve25519-sha256\n");
        assert!(updated.contains(PQ_KEX));
        assert!(!updated.contains("  KexAlgorithms curve25519-sha256\n"));
        assert_eq!(updated.matches("Host *").count(), 1);
    }

    #[test]
    fn ssh_plan_is_a_real_diff() {
        let hardener = SshPqHardener::new("/nonexistent-home");
        let action = hardener.plan(&finding("PQ-001", true)).unwrap().unwrap();
        assert!(action.unified_diff.contains("--- a/~/.ssh/config"));
        assert!(
            action
                .unified_diff
                .contains("+  KexAlgorithms mlkem768x25519-sha256")
        );
        assert!(!action.requires_elevation);
    }

    #[test]
    fn git_signing_adds_sections() {
        let updated = apply_git_ssh_signing("[user]\n\tname = A\n");
        assert!(updated.contains("[gpg]"));
        assert!(updated.contains("\tformat = ssh"));
        assert!(updated.contains("[commit]"));
        assert!(updated.contains("\tgpgsign = true"));
        let twice = apply_git_ssh_signing(&updated);
        assert_eq!(twice, updated);
    }

    #[test]
    fn displayed_diff_never_contains_the_secret() {
        let sandbox = std::env::temp_dir().join(format!("sec-kit-redact-{}", std::process::id()));
        std::fs::create_dir_all(&sandbox).unwrap();
        let env_path = sandbox.join(".env");
        std::fs::write(
            &env_path,
            "OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz1234\n", // sec-kit:ignore
        )
        .unwrap();
        let store = MemoryKeyStore::default();
        let migrator = KeychainMigrator::new(&env_path, &store, "proj");
        let action = migrator
            .plan(&finding("SECRET-001", false))
            .unwrap()
            .unwrap();
        assert!(
            !action.unified_diff.contains("sk-proj-"),
            "secret leaked into diff: {}",
            action.unified_diff
        );
        assert!(
            action
                .unified_diff
                .contains("sec-kit://keychain/OPENAI_API_KEY")
        );
        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn keychain_migration_replaces_only_real_secrets() {
        let env =
            "OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz\nPASSWORD=short\nOTHER=value\n"; // sec-kit:ignore
        let (updated, moved) = redact_env_secrets(env);
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].0, "OPENAI_API_KEY");
        assert!(updated.contains("OPENAI_API_KEY=sec-kit://keychain/OPENAI_API_KEY")); // sec-kit:ignore
        assert!(!updated.contains("sk-proj-abcdefghijklmnopqrstuvwxyz"));
        assert!(updated.contains("PASSWORD=short"));
    }

    #[test]
    fn keychain_apply_writes_to_store_before_file() {
        let sandbox = std::env::temp_dir().join(format!("sec-kit-key-{}", std::process::id()));
        std::fs::create_dir_all(&sandbox).unwrap();
        let env_path = sandbox.join(".env");
        std::fs::write(
            &env_path,
            "OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz\n", // sec-kit:ignore
        )
        .unwrap();

        let store = MemoryKeyStore::default();
        let migrator = KeychainMigrator::new(&env_path, &store, "proj");
        let action = migrator
            .plan(&finding("SECRET-001", false))
            .unwrap()
            .unwrap();
        assert!(action.unified_diff.contains("sec-kit://keychain/"));

        let mut tx =
            SnapshotTransaction::begin_at(&sandbox.join("snaps"), vec!["keychain".to_owned()])
                .unwrap();
        migrator.apply(&action, &mut tx).unwrap();
        tx.commit().unwrap();

        let written = std::fs::read_to_string(&env_path).unwrap();
        assert!(written.contains("sec-kit://keychain/OPENAI_API_KEY"));
        assert_eq!(store.entries.lock().unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn pinning_requires_a_version_hint() {
        let config = r#"{"mcpServers":{"x":{"command":"npx","args":["-y","@scope/server"]}}}"#;
        assert_eq!(pin_mcp_packages(config, None).unwrap(), config);
        let pinned = pin_mcp_packages(config, Some("1.2.3")).unwrap();
        assert!(pinned.contains("@scope/server@1.2.3"));
    }

    #[test]
    fn preview_only_never_writes() {
        let preview = preview_only("PQ-001").unwrap();
        assert_eq!(preview["read_only_preview"], true);
        assert!(
            preview["suggested_block"]
                .as_str()
                .unwrap()
                .contains("mlkem768x25519-sha256")
        );
    }

    #[test]
    fn family_profile_never_plans_elevation() {
        let remediators: Vec<Box<dyn Remediator>> =
            vec![Box::new(SshPqHardener::new("/tmp/nohome"))];
        let mut f = finding("PQ-001", true);
        f.domain = Domain::CryptoAndPq;
        f.min_profile = Profile::Family;
        let actions = plan_all(&remediators, &[f], Profile::Family).unwrap();
        assert!(actions.is_empty());
    }

    #[test]
    fn resolve_env_contents_round_trips_keychain_references() {
        let store = MemoryKeyStore::default();
        let project = "/workspace/demo-app";
        let svc = KeychainMigrator::service_for_project(project);
        let original = "OPENAI_API_KEY=sk-proj-testvalue1234567890\nAPP_ENV=development\n";

        let (redacted, moved) = redact_env_secrets(original);
        assert!(redacted.contains("OPENAI_API_KEY=sec-kit://keychain/OPENAI_API_KEY"));
        for (k, v) in &moved {
            store.set(&svc, k, v).unwrap();
        }

        let resolved = resolve_env_contents(&redacted, project, &store).unwrap();
        let map: std::collections::HashMap<String, String> = resolved
            .into_iter()
            .map(|(k, v)| (k, v.to_string()))
            .collect();
        assert_eq!(map["OPENAI_API_KEY"], "sk-proj-testvalue1234567890");
        assert_eq!(map["APP_ENV"], "development");
    }

    #[test]
    fn plan_all_deduplicates_identical_action_and_target() {
        let sandbox = std::env::temp_dir().join(format!(
            "sec-kit-dedup-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&sandbox);
        std::fs::create_dir_all(&sandbox).unwrap();
        let env_path = sandbox.join(".env");
        std::fs::write(&env_path, "OLLAMA_HOST=0.0.0.0:11434\n").unwrap();

        let remediators: Vec<Box<dyn Remediator>> = vec![Box::new(
            solutions::LocalAiBindLockRemediator::new(&env_path),
        )];
        let f1 = finding("NET-002", true);
        let f2 = finding("NET-002", true);
        let actions = plan_all(&remediators, &[f1, f2], Profile::Starter).unwrap();
        assert_eq!(actions.len(), 1);
        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn multi_action_same_file_snapshot_undoes_cleanly_and_rolls_back_on_partial_failure() {
        struct FailingKeyStore;
        impl KeyStore for FailingKeyStore {
            fn set(&self, _service: &str, _account: &str, _secret: &str) -> Result<()> {
                bail!("simulated keychain failure")
            }
            fn get(&self, _service: &str, _account: &str) -> Result<Zeroizing<String>> {
                bail!("simulated keychain failure")
            }
        }

        let sandbox = std::env::temp_dir().join(format!(
            "sec-kit-atomic-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&sandbox);
        std::fs::create_dir_all(&sandbox).unwrap();
        let env_path = sandbox.join(".env");
        let original = "OLLAMA_HOST=0.0.0.0:11434\nOPENAI_API_KEY=sk-proj-testvalue1234567890\n";
        std::fs::write(&env_path, original).unwrap();

        // 1. Partial failure (action 1 writes .env, action 2 fails): .env MUST be rolled back.
        let failing_store = FailingKeyStore;
        let failing_remediators: Vec<Box<dyn Remediator + '_>> = vec![
            Box::new(solutions::LocalAiBindLockRemediator::new(&env_path)),
            Box::new(KeychainMigrator::new(&env_path, &failing_store, "demo")),
        ];
        let f_net = finding("NET-002", true);
        let f_sec = finding("SECRET-001", true);
        let planned = plan_all(
            &failing_remediators,
            &[f_net.clone(), f_sec.clone()],
            Profile::Starter,
        )
        .unwrap();
        assert_eq!(planned.len(), 2);
        assert!(apply_all(&failing_remediators, &planned).is_err());
        assert_eq!(
            std::fs::read_to_string(&env_path).unwrap(),
            original,
            "partial failure must roll back earlier writes atomically"
        );

        // 2. Both succeed in one transaction -> single snapshot entry -> undo restores original byte-for-byte.
        let ok_store = MemoryKeyStore::default();
        let ok_remediators: Vec<Box<dyn Remediator + '_>> = vec![
            Box::new(solutions::LocalAiBindLockRemediator::new(&env_path)),
            Box::new(KeychainMigrator::new(&env_path, &ok_store, "demo")),
        ];
        let snap_root = sandbox.join("snaps");
        let mut tx = SnapshotTransaction::begin_at(&snap_root, vec!["both".to_owned()]).unwrap();
        for action in &planned {
            let rem = ok_remediators
                .iter()
                .find(|r| r.id() == action.action_id)
                .unwrap();
            rem.apply(action, &mut tx).unwrap();
        }
        assert_eq!(
            tx.entries().len(),
            1,
            "same file must have one snapshot entry"
        );
        let snap_id = tx.snapshot_id().to_owned();
        tx.commit().unwrap();

        let mutated = std::fs::read_to_string(&env_path).unwrap();
        assert!(mutated.contains("127.0.0.1:11434"));
        assert!(mutated.contains("sec-kit://keychain/OPENAI_API_KEY"));

        snapshot::undo_at(&snap_root, &snap_id, false).unwrap();
        assert_eq!(std::fs::read_to_string(&env_path).unwrap(), original);

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn keychain_and_gitignore_remediators_handle_secret_003_and_004_round_trip() {
        let sandbox =
            std::env::temp_dir().join(format!("sec-kit-add1-roundtrip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sandbox);
        std::fs::create_dir_all(&sandbox).unwrap();
        let snap_root = sandbox.join("snaps");
        let env_path = sandbox.join(".env");
        let gitignore_path = sandbox.join(".gitignore");

        let fake_ghp = format!("{}{}", "ghp_", "AbCdEf1234567890GhIjKlMnOpQrStUv");
        let fake_stripe = format!("{}{}", "sk_live_", "51AbCdEfGhIjKlMnOpQrStUvWxYz1234");
        let original_env = format!(
            "GITHUB_TOKEN={fake_ghp}\nPAYMENTS_SECRET={fake_stripe}\nPUBLIC_URL=https://example.com\n"
        );
        std::fs::write(&env_path, &original_env).unwrap();
        assert!(!gitignore_path.exists());

        let store = MemoryKeyStore::default();
        let remediators = default_remediators_with_store(&sandbox, Some(&sandbox), &store);
        let findings = vec![
            Finding::named("SECRET-003", "Provider token", Severity::Critical)
                .with_min_profile(Profile::Starter)
                .auto_fixable(),
            Finding::named("SECRET-004", "Unignored .env", Severity::High)
                .with_min_profile(Profile::Starter)
                .auto_fixable(),
        ];

        let actions = plan_all(&remediators, &findings, Profile::Starter).unwrap();
        assert!(actions.iter().any(|a| a.action_id == "keychain-migrator"));
        assert!(
            actions
                .iter()
                .any(|a| a.action_id == "gitignore-env-hardener")
        );
        for action in &actions {
            assert!(!action.unified_diff.contains(&fake_ghp));
            assert!(!action.unified_diff.contains(&fake_stripe));
        }

        let snap_dir = apply_all_at(&snap_root, &remediators, &actions).unwrap();
        let snap_id = snap_dir.file_name().unwrap().to_string_lossy().into_owned();

        let new_env = std::fs::read_to_string(&env_path).unwrap();
        assert!(new_env.contains("GITHUB_TOKEN=sec-kit://keychain/GITHUB_TOKEN"));
        assert!(new_env.contains("PAYMENTS_SECRET=sec-kit://keychain/PAYMENTS_SECRET"));
        assert!(new_env.contains("PUBLIC_URL=https://example.com"));
        assert!(!new_env.contains(&fake_ghp));

        let new_gitignore = std::fs::read_to_string(&gitignore_path).unwrap();
        assert!(new_gitignore.contains(".env\n"));
        assert!(new_gitignore.contains(".env.*\n"));
        assert!(new_gitignore.contains("!.env.example\n"));

        snapshot::undo_at(&snap_root, &snap_id, false).unwrap();
        assert_eq!(std::fs::read_to_string(&env_path).unwrap(), original_env);
        assert!(
            !gitignore_path.exists(),
            "newly created .gitignore should be removed on undo"
        );

        let _ = std::fs::remove_dir_all(&sandbox);
    }
}
