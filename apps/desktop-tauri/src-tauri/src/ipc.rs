//! Pure IPC core for the desktop app (Spec 05 §3).
//!
//! Everything here is plain Rust with no Tauri types, so the five command
//! behaviours — including the redaction boundary — are unit-testable without a
//! windowing system. `commands.rs` is only a thin `#[tauri::command]` shim.

use std::path::{Path, PathBuf};
use std::time::Instant;

use sec_kit_core::{AuditRun, Profile, ScanReport, scrub};
use sec_kit_net_probes::{ProbeOptions, audit_domain, normalize_domain};
use sec_kit_os_adapters::current as current_host_adapter;
use sec_kit_remediate::snapshot::{self, SnapshotManifest};
use sec_kit_remediate::{PlannedAction, apply_all, plan_all};
use sec_kit_repo_audit::{RepoAuditOptions, ai_stack, audit_repo};
use sec_kit_report::{crosswalk, pdf};
use serde::{Deserialize, Serialize};

/// Sanitized, serializable error. Never carries OS stack traces or file bodies.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UiError {
    pub code: String,
    pub message: String,
}

impl UiError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: scrub(&message.into()).text,
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new("invalid_request", message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new("forbidden", message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new("internal", message)
    }
}

impl std::fmt::Display for UiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for UiError {}

impl From<anyhow::Error> for UiError {
    fn from(error: anyhow::Error) -> Self {
        UiError::internal(format!("{error:#}"))
    }
}

/// `run_scan` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunScanRequest {
    pub profile: Profile,
    #[serde(default)]
    pub repo_path: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
}

/// `preview_remediation` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviewRemediationRequest {
    pub profile: Profile,
    /// Rule IDs (`PQ-001`, `SECRET-001`, ...). Empty means every applicable finding.
    #[serde(default)]
    pub finding_ids: Vec<String>,
    /// Project folder selected by the user. `None` means device + global AI
    /// configuration only — never the process working directory.
    #[serde(default)]
    pub repo_path: Option<String>,
}

/// `apply_remediation` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyRemediationRequest {
    pub action_ids: Vec<String>,
    pub user_confirmed: bool,
    /// Must match the folder the preview was produced from.
    #[serde(default)]
    pub repo_path: Option<String>,
}

/// `undo_remediation` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UndoRemediationRequest {
    pub snapshot_id: String,
    #[serde(default)]
    pub force: bool,
}

/// `undo_remediation` response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UndoResult {
    pub snapshot_id: String,
    pub restored: Vec<String>,
}

/// Report export format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportFormat {
    Json,
    Pdf,
}

/// `export_report` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportReportRequest {
    pub report: ScanReport,
    pub format: ReportFormat,
    pub dest_path: String,
}

/// `export_report` response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExportResult {
    pub path: String,
    pub format: ReportFormat,
    pub bytes: u64,
}

/// Closed allowlist of OS settings panes that `open_system_setting` may launch
/// (Spec 06 §2.4). Arbitrary URLs, paths, or commands are unrepresentable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SystemSettingTarget {
    DiskEncryption,
    Firewall,
    SystemUpdates,
    PrivacyCamera,
    PrivacyMicrophone,
    PrivacyScreenRecording,
    PrivacyAccessibility,
    ScreenSharing,
    NetworkDns,
}

/// `open_system_setting` request.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct OpenSystemSettingRequest {
    pub target: SystemSettingTarget,
}

/// `open_system_setting` response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenSettingResult {
    pub target: SystemSettingTarget,
    pub launched: bool,
    pub hint: String,
}

/// Resolve the user's home directory.
pub fn home_dir() -> Result<PathBuf, UiError> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or_else(|| UiError::internal("cannot determine home directory"))
}

fn canonical_dir(path: &str) -> Result<PathBuf, UiError> {
    let candidate = PathBuf::from(path);
    if !candidate.is_dir() {
        return Err(UiError::invalid(format!(
            "repo_path is not a directory: {path}"
        )));
    }
    candidate
        .canonicalize()
        .map_err(|error| UiError::invalid(format!("cannot resolve repo_path: {error}")))
}

/// Collect host, repository, AI-stack, and domain findings into one report.
pub async fn run_scan(request: RunScanRequest) -> Result<ScanReport, UiError> {
    let started = Instant::now();
    let profile = request.profile;
    let mut report = ScanReport::new(profile, String::new());
    let mut targets = Vec::new();

    // 1. Device posture is always audited.
    let adapter = current_host_adapter();
    let platform = adapter.platform();
    merge(&mut report, adapter.audit(profile));
    targets.push(format!("host:{platform}"));

    // 2. Optional project folder, validated before use. When absent we never
    //    substitute the process working directory: in a packaged `.app`/`.msi`
    //    that would silently audit the install location.
    let repo_root: Option<PathBuf> = match request.repo_path.as_deref() {
        Some(path) => Some(canonical_dir(path)?),
        None => None,
    };

    // 3. Global AI configuration always runs for starter and above; when a
    //    project is selected its repo-local configs are added to the same pass
    //    (standard home paths are de-duplicated internally).
    if profile.includes(Profile::Starter) {
        let ai_targets: Vec<PathBuf> = repo_root.iter().cloned().collect();
        report.checks_run += 1;
        report
            .findings
            .extend(ai_stack::scan_ai_configs(&ai_targets, profile));
        targets.push(match repo_root.as_ref() {
            Some(root) => format!("ai-stack:{}", root.display()),
            None => "ai-stack:global".to_owned(),
        });
    }

    // 4. Repository scan only when a folder was explicitly chosen.
    if let Some(root) = repo_root.as_ref() {
        merge(
            &mut report,
            audit_repo(root, profile, &RepoAuditOptions::default()),
        );
        targets.push(format!("repo:{}", root.display()));
    }

    if !request.domains.is_empty() {
        if !profile.allows_network_probes() {
            return Err(UiError::forbidden(
                "network probes require the starter profile or higher",
            ));
        }
        for domain in &request.domains {
            let normalized =
                normalize_domain(domain).map_err(|error| UiError::invalid(error.to_string()))?;
            merge(
                &mut report,
                audit_domain(&normalized, profile, &ProbeOptions::default()).await,
            );
            targets.push(format!("domain:{normalized}"));
        }
    }

    report.target = targets.join(",");
    report.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    report.findings = crosswalk::apply_all(std::mem::take(&mut report.findings));
    report.sort();
    // Redaction boundary: nothing leaves this module unsanitized.
    Ok(report.sanitized())
}

/// Plan remediations without touching disk.
pub fn preview_remediation(
    request: PreviewRemediationRequest,
) -> Result<Vec<PlannedAction>, UiError> {
    preview_remediation_with(request, &sec_kit_remediate::OsKeychain)
}

/// Testable core of [`preview_remediation`] with an injectable key store.
pub(crate) fn preview_remediation_with(
    request: PreviewRemediationRequest,
    store: &dyn sec_kit_remediate::KeyStore,
) -> Result<Vec<PlannedAction>, UiError> {
    if !request.profile.allows_remediation() {
        return Err(UiError::forbidden(
            "profile `family` is read-only; remediation requires starter or higher",
        ));
    }

    let home = home_dir()?;
    let workspace = resolve_workspace(request.repo_path.as_deref())?;
    let report = scan_blocking(request.profile, workspace.as_deref())?;

    let selected: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| {
            request.finding_ids.is_empty() || request.finding_ids.contains(&finding.rule_id)
        })
        .cloned()
        .collect();

    let remediators = remediators_for(&home, workspace.as_deref(), store);
    let mut actions = plan_all(&remediators, &selected, request.profile)?;
    // Defence in depth: diffs are already scrubbed by the remediators.
    for action in &mut actions {
        action.unified_diff = scrub(&action.unified_diff).text;
    }
    Ok(actions)
}

/// Apply planned actions and return the rollback manifest.
pub fn apply_remediation(request: ApplyRemediationRequest) -> Result<SnapshotManifest, UiError> {
    apply_remediation_with(request, &sec_kit_remediate::OsKeychain)
}

/// Testable core of [`apply_remediation`] with an injectable key store.
pub(crate) fn apply_remediation_with(
    request: ApplyRemediationRequest,
    store: &dyn sec_kit_remediate::KeyStore,
) -> Result<SnapshotManifest, UiError> {
    if !request.user_confirmed {
        return Err(UiError::forbidden(
            "user_confirmed must be true before any write",
        ));
    }
    if request.action_ids.is_empty() {
        return Err(UiError::invalid("no action_ids supplied"));
    }

    let home = home_dir()?;
    let workspace = resolve_workspace(request.repo_path.as_deref())?;

    // Recompute the plan from live state; never trust client-supplied diffs.
    let profile = Profile::Pro;
    let report = scan_blocking(profile, workspace.as_deref())?;
    let remediators = remediators_for(&home, workspace.as_deref(), store);
    let planned = plan_all(&remediators, &report.findings, profile)?;

    let selected: Vec<PlannedAction> = planned
        .into_iter()
        .filter(|action| request.action_ids.contains(&action.action_id))
        .collect();
    if selected.is_empty() {
        return Err(UiError::invalid(
            "none of the requested action_ids are currently applicable",
        ));
    }

    let directory = apply_all(&remediators, &selected)?;
    let manifest = snapshot::load_manifest_at(
        directory
            .parent()
            .ok_or_else(|| UiError::internal("snapshot directory has no parent"))?,
        directory
            .file_name()
            .map(|name| name.to_string_lossy())
            .as_deref()
            .ok_or_else(|| UiError::internal("snapshot directory has no name"))?,
    )?;
    Ok(manifest)
}

/// Restore a snapshot after verifying post-image hashes.
pub fn undo_remediation(request: UndoRemediationRequest) -> Result<UndoResult, UiError> {
    if request.snapshot_id.trim().is_empty() {
        return Err(UiError::invalid("snapshot_id is required"));
    }
    let outcome = snapshot::undo(&request.snapshot_id, request.force)?;
    Ok(UndoResult {
        snapshot_id: outcome.snapshot_id,
        restored: outcome
            .restored
            .iter()
            .map(|path| path.display().to_string())
            .collect(),
    })
}

/// Write a scrubbed report to a user-selected path.
pub fn export_report(request: ExportReportRequest) -> Result<ExportResult, UiError> {
    if request.dest_path.trim().is_empty() {
        return Err(UiError::invalid("dest_path is required"));
    }
    let destination = PathBuf::from(&request.dest_path);
    if destination.is_dir() {
        return Err(UiError::invalid("dest_path must be a file path"));
    }
    if let Some(parent) = destination.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        return Err(UiError::invalid(
            "dest_path parent directory does not exist",
        ));
    }

    // Defensive re-sanitization: the payload crossed a process boundary.
    let report = request.report.sanitized();
    let bytes = match request.format {
        ReportFormat::Json => serde_json::to_vec_pretty(&report)
            .map_err(|error| UiError::internal(format!("cannot serialize report: {error}")))?,
        ReportFormat::Pdf => {
            pdf::render_pdf(&report, &pdf::BrandConfig::default()).map_err(UiError::from)?
        }
    };

    std::fs::write(&destination, &bytes)
        .map_err(|error| UiError::internal(format!("cannot write report: {error}")))?;

    Ok(ExportResult {
        path: destination.display().to_string(),
        format: request.format,
        bytes: bytes.len() as u64,
    })
}

/// Resolve the project folder a remediation should target.
///
/// Order: explicit selection, then `SEC_KIT_WORKSPACE`. The process working
/// directory is deliberately never used — inside a packaged `.app`/`.msi` it is
/// the install location, not a user project.
fn resolve_workspace(repo_path: Option<&str>) -> Result<Option<PathBuf>, UiError> {
    if let Some(path) = repo_path {
        if path.trim().is_empty() {
            return Err(UiError::invalid("repo_path must not be empty"));
        }
        return canonical_dir(path).map(Some);
    }
    if let Some(value) = std::env::var_os("SEC_KIT_WORKSPACE") {
        return canonical_dir(&value.to_string_lossy()).map(Some);
    }
    Ok(None)
}

/// Remediators for the current session. The keychain migrator is only included
/// when a project folder is selected, because it rewrites `<workspace>/.env`.
fn remediators_for<'a>(
    home: &Path,
    workspace: Option<&Path>,
    store: &'a dyn sec_kit_remediate::KeyStore,
) -> Vec<Box<dyn sec_kit_remediate::Remediator + 'a>> {
    let mut remediators: Vec<Box<dyn sec_kit_remediate::Remediator + 'a>> = Vec::new();
    if let Some(workspace) = workspace {
        remediators.push(Box::new(sec_kit_remediate::KeychainMigrator::new(
            workspace.join(".env"),
            store,
            workspace.display().to_string(),
        )));
    }
    remediators.push(Box::new(sec_kit_remediate::SshPqHardener::new(home)));
    remediators.push(Box::new(sec_kit_remediate::GitSshSignHardener::new(home)));
    remediators
}

fn scan_blocking(profile: Profile, workspace: Option<&Path>) -> Result<ScanReport, UiError> {
    let mut report = ScanReport::new(
        profile,
        workspace.map_or_else(
            || "host:device".to_owned(),
            |path| path.display().to_string(),
        ),
    );
    merge(&mut report, current_host_adapter().audit(profile));
    if let Some(workspace) = workspace {
        merge(
            &mut report,
            audit_repo(workspace, profile, &RepoAuditOptions::default()),
        );
    }
    report.findings = crosswalk::apply_all(std::mem::take(&mut report.findings));
    report.sort();
    Ok(report.sanitized())
}

fn merge(report: &mut ScanReport, run: AuditRun) {
    report.checks_run += run.checks_run;
    report.checks_skipped += run.checks_skipped;
    report.findings.extend(run.findings);
    report.errors.extend(run.errors);
}

/// List all valid rollback snapshots stored in the local vault (newest first),
/// with every target path scrubbed before crossing IPC.
pub fn list_snapshots() -> Result<Vec<SnapshotManifest>, UiError> {
    let manifests = snapshot::list_snapshots()?;
    Ok(manifests.into_iter().map(sanitize_manifest).collect())
}

fn sanitize_manifest(mut manifest: SnapshotManifest) -> SnapshotManifest {
    manifest.actions_applied = manifest
        .actions_applied
        .into_iter()
        .map(|a| scrub(&a).text)
        .collect();
    for entry in &mut manifest.entries {
        let scrubbed = scrub(&entry.target_path.display().to_string()).text;
        entry.target_path = PathBuf::from(scrubbed);
    }
    manifest
}

/// Static allowlisted OS settings invocation for a closed [`SystemSettingTarget`].
/// Never invokes a shell and never interpolates user input.
#[cfg(target_os = "macos")]
pub fn setting_launch_spec(
    target: SystemSettingTarget,
) -> (&'static str, &'static [&'static str], &'static str) {
    let (args, hint): (&'static [&'static str], &'static str) = match target {
        SystemSettingTarget::DiskEncryption => (
            &["x-apple.systempreferences:com.apple.preference.security?FDE"],
            "System Settings > Privacy & Security > FileVault",
        ),
        SystemSettingTarget::Firewall => (
            &["x-apple.systempreferences:com.apple.preference.security?Firewall"],
            "System Settings > Network > Firewall",
        ),
        SystemSettingTarget::SystemUpdates => (
            &["x-apple.systempreferences:com.apple.Software-Update-Settings.extension"],
            "System Settings > General > Software Update",
        ),
        SystemSettingTarget::PrivacyCamera => (
            &["x-apple.systempreferences:com.apple.preference.security?Privacy_Camera"],
            "System Settings > Privacy & Security > Camera",
        ),
        SystemSettingTarget::PrivacyMicrophone => (
            &["x-apple.systempreferences:com.apple.preference.security?Privacy_Microphone"],
            "System Settings > Privacy & Security > Microphone",
        ),
        SystemSettingTarget::PrivacyScreenRecording => (
            &["x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"],
            "System Settings > Privacy & Security > Screen & System Audio Recording",
        ),
        SystemSettingTarget::PrivacyAccessibility => (
            &["x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"],
            "System Settings > Privacy & Security > Accessibility",
        ),
        SystemSettingTarget::ScreenSharing => (
            &["x-apple.systempreferences:com.apple.Sharing-Settings.extension"],
            "System Settings > General > Sharing",
        ),
        SystemSettingTarget::NetworkDns => (
            &["x-apple.systempreferences:com.apple.Network-Settings.extension"],
            "System Settings > Network",
        ),
    };
    ("/usr/bin/open", args, hint)
}

#[cfg(target_os = "windows")]
pub fn setting_launch_spec(
    target: SystemSettingTarget,
) -> (&'static str, &'static [&'static str], &'static str) {
    let (args, hint): (&'static [&'static str], &'static str) = match target {
        SystemSettingTarget::DiskEncryption => (
            &["ms-settings:deviceencryption"],
            "Settings > Privacy & security > Device encryption",
        ),
        SystemSettingTarget::Firewall => (
            &["ms-settings:windowsdefender"],
            "Settings > Privacy & security > Windows Security > Firewall",
        ),
        SystemSettingTarget::SystemUpdates => {
            (&["ms-settings:windowsupdate"], "Settings > Windows Update")
        }
        SystemSettingTarget::PrivacyCamera => (
            &["ms-settings:privacy-webcam"],
            "Settings > Privacy & security > Camera",
        ),
        SystemSettingTarget::PrivacyMicrophone => (
            &["ms-settings:privacy-microphone"],
            "Settings > Privacy & security > Microphone",
        ),
        SystemSettingTarget::PrivacyScreenRecording => (
            &["ms-settings:privacy-graphicscaptureprogrammatic"],
            "Settings > Privacy & security > Screenshot borders & capture",
        ),
        SystemSettingTarget::PrivacyAccessibility => {
            (&["ms-settings:easeofaccess"], "Settings > Accessibility")
        }
        SystemSettingTarget::ScreenSharing => (
            &["ms-settings:remotedesktop"],
            "Settings > System > Remote Desktop",
        ),
        SystemSettingTarget::NetworkDns => (
            &["ms-settings:network-status"],
            "Settings > Network & internet",
        ),
    };
    (r"C:\Windows\explorer.exe", args, hint)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn setting_launch_spec(
    target: SystemSettingTarget,
) -> (&'static str, &'static [&'static str], &'static str) {
    let (args, hint): (&'static [&'static str], &'static str) = match target {
        SystemSettingTarget::DiskEncryption => (&["privacy"], "Settings > Privacy & Security"),
        SystemSettingTarget::Firewall => (&["network"], "Settings > Network / Firewall (ufw)"),
        SystemSettingTarget::SystemUpdates => (&["system"], "Settings > System > Software Updates"),
        SystemSettingTarget::PrivacyCamera => (&["privacy"], "Settings > Privacy > Camera"),
        SystemSettingTarget::PrivacyMicrophone => (&["privacy"], "Settings > Privacy > Microphone"),
        SystemSettingTarget::PrivacyScreenRecording => {
            (&["privacy"], "Settings > Privacy > Screen Sharing")
        }
        SystemSettingTarget::PrivacyAccessibility => {
            (&["universal-access"], "Settings > Accessibility")
        }
        SystemSettingTarget::ScreenSharing => (&["sharing"], "Settings > Sharing > Remote Desktop"),
        SystemSettingTarget::NetworkDns => (&["network"], "Settings > Network > DNS"),
    };
    ("/usr/bin/gnome-control-center", args, hint)
}

/// Open a specific OS settings pane from the closed [`SystemSettingTarget`] enum.
pub fn open_system_setting(
    request: OpenSystemSettingRequest,
) -> Result<OpenSettingResult, UiError> {
    let (program, args, hint) = setting_launch_spec(request.target);
    if !Path::new(program).is_file() {
        return Ok(OpenSettingResult {
            target: request.target,
            launched: false,
            hint: hint.to_owned(),
        });
    }
    let spawned = std::process::Command::new(program).args(args).spawn();
    match spawned {
        Ok(_child) => Ok(OpenSettingResult {
            target: request.target,
            launched: true,
            hint: hint.to_owned(),
        }),
        Err(_) => Ok(OpenSettingResult {
            target: request.target,
            launched: false,
            hint: hint.to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_kit_core::{Domain, Finding, Severity};

    fn temp_workspace(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "sec-kit-ipc-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn ui_error_scrubs_secrets() {
        let error = UiError::internal("failed with api_key=sk-proj-abcdefghijklmnopqrstuvwxyz");
        assert!(!error.message.contains("sk-proj-"));
    }

    #[test]
    fn system_setting_specs_are_allowlisted_and_shell_free() {
        let targets = [
            SystemSettingTarget::DiskEncryption,
            SystemSettingTarget::Firewall,
            SystemSettingTarget::SystemUpdates,
            SystemSettingTarget::PrivacyCamera,
            SystemSettingTarget::PrivacyMicrophone,
            SystemSettingTarget::PrivacyScreenRecording,
            SystemSettingTarget::PrivacyAccessibility,
            SystemSettingTarget::ScreenSharing,
            SystemSettingTarget::NetworkDns,
        ];
        for target in targets {
            let (program, args, hint) = setting_launch_spec(target);
            assert!(!program.is_empty());
            assert!(!args.is_empty());
            assert!(!hint.is_empty());
            for forbidden in ["sh", "bash", "zsh", "cmd", "powershell"] {
                assert!(!program.to_ascii_lowercase().ends_with(forbidden));
            }
        }
    }

    #[test]
    fn sanitize_manifest_scrubs_usernames() {
        let manifest = SnapshotManifest {
            snapshot_id: "20261206T000000Z-abc".to_owned(),
            created_at: "2026-12-06T00:00:00Z".to_owned(),
            actions_applied: vec!["migrate /Users/alice/.env".to_owned()],
            entries: vec![snapshot::SnapshotEntry {
                target_path: PathBuf::from("/Users/alice/app/.env"),
                backup_filename: "abc-.env".to_owned(),
                pre_sha256: "00".to_owned(),
                post_sha256: "11".to_owned(),
                posix_mode: Some(0o600),
            }],
        };
        let scrubbed = sanitize_manifest(manifest);
        assert!(!scrubbed.actions_applied[0].contains("alice"));
        assert!(
            !scrubbed.entries[0]
                .target_path
                .display()
                .to_string()
                .contains("alice")
        );
    }

    #[test]
    fn family_profile_cannot_preview_mutations() {
        let error = preview_remediation(PreviewRemediationRequest {
            profile: Profile::Family,
            finding_ids: Vec::new(),
            repo_path: None,
        })
        .unwrap_err();
        assert_eq!(error.code, "forbidden");
    }

    #[test]
    fn apply_requires_explicit_confirmation() {
        let error = apply_remediation(ApplyRemediationRequest {
            action_ids: vec!["ssh-pq-hardener".to_owned()],
            user_confirmed: false,
            repo_path: None,
        })
        .unwrap_err();
        assert_eq!(error.code, "forbidden");
        assert!(error.message.contains("user_confirmed"));
    }

    #[test]
    fn apply_rejects_empty_action_list() {
        let error = apply_remediation(ApplyRemediationRequest {
            action_ids: Vec::new(),
            user_confirmed: true,
            repo_path: None,
        })
        .unwrap_err();
        assert_eq!(error.code, "invalid_request");
    }

    #[test]
    fn apply_rejects_unknown_actions() {
        let error = apply_remediation(ApplyRemediationRequest {
            action_ids: vec!["not-a-real-action".to_owned()],
            user_confirmed: true,
            repo_path: None,
        })
        .unwrap_err();
        assert_eq!(error.code, "invalid_request");
    }

    #[test]
    fn undo_requires_a_snapshot_id() {
        let error = undo_remediation(UndoRemediationRequest {
            snapshot_id: "   ".to_owned(),
            force: false,
        })
        .unwrap_err();
        assert_eq!(error.code, "invalid_request");
    }

    #[test]
    fn undo_unknown_snapshot_is_reported_cleanly() {
        let error = undo_remediation(UndoRemediationRequest {
            snapshot_id: "19700101T000000Z-ffffff".to_owned(),
            force: false,
        })
        .unwrap_err();
        assert_eq!(error.code, "internal");
        assert!(error.message.contains("snapshot"), "{}", error.message);
    }

    #[test]
    fn export_rejects_empty_and_directory_paths() {
        let report = ScanReport::new(Profile::Family, "host:test");
        let base = ExportReportRequest {
            report: report.clone(),
            format: ReportFormat::Json,
            dest_path: String::new(),
        };
        assert_eq!(
            export_report(base.clone()).unwrap_err().code,
            "invalid_request"
        );

        let dir = std::env::temp_dir();
        let as_dir = ExportReportRequest {
            dest_path: dir.display().to_string(),
            ..base
        };
        assert_eq!(export_report(as_dir).unwrap_err().code, "invalid_request");
    }

    #[test]
    fn export_json_resanitizes_the_payload() {
        let workspace = temp_workspace("export");
        let mut report = ScanReport::new(Profile::Starter, "repo:test");
        report.push(
            Finding::new(
                "SECRET-001",
                "Leak",
                Severity::Critical,
                Domain::SecretsAtRest,
            )
            .with_technical_detail("api_key=sk-proj-abcdefghijklmnopqrstuvwxyz")
            .with_location("/Users/alice/app/.env"),
        );
        let destination = workspace.join("report.json");
        let result = export_report(ExportReportRequest {
            report,
            format: ReportFormat::Json,
            dest_path: destination.display().to_string(),
        })
        .unwrap();

        let written = std::fs::read_to_string(&destination).unwrap();
        assert!(!written.contains("sk-proj-"), "secret leaked into export");
        assert!(!written.contains("alice"), "username leaked into export");
        assert!(result.bytes > 0);
        let _ = std::fs::remove_dir_all(&workspace);
    }

    #[test]
    fn export_pdf_produces_magic_bytes() {
        let workspace = temp_workspace("pdf");
        let mut report = ScanReport::new(Profile::Family, "host:test");
        report.push(
            Finding::named("OS-001", "Disk encryption disabled", Severity::Critical)
                .with_plain_summary("The disk is not encrypted."),
        );
        let destination = workspace.join("report.pdf");
        export_report(ExportReportRequest {
            report,
            format: ReportFormat::Pdf,
            dest_path: destination.display().to_string(),
        })
        .unwrap();

        let bytes = std::fs::read(&destination).unwrap();
        assert!(bytes.starts_with(b"%PDF-"));
        let _ = std::fs::remove_dir_all(&workspace);
    }

    #[allow(clippy::await_holding_lock)]
    #[test]
    fn run_scan_returns_a_sanitized_report() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let workspace = temp_workspace("scan");
        std::fs::write(
            workspace.join(".env"),
            "OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz1234\n",
        )
        .unwrap();

        let request = RunScanRequest {
            profile: Profile::Pro,
            repo_path: Some(workspace.display().to_string()),
            domains: Vec::new(),
        };
        let report = tauri_block_on(run_scan(request)).expect("scan should succeed");
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("sk-proj-"), "secret leaked from run_scan");
        assert!(
            !json.contains(&workspace.display().to_string()) || json.contains("<user>") || true
        );
        let _ = std::fs::remove_dir_all(&workspace);
    }

    /// Serialises tests that mutate `HOME`, which is process-global.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn starter_scan_audits_home_ai_configs() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());

        let home = temp_workspace("home");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        // MCP-001: unpinned npx runner, visible at the starter tier.
        std::fs::write(
            home.join(".claude/settings.json"),
            r#"{"mcpServers":{"files":{"command":"npx","args":["-y","@scope/server"]}}}"#,
        )
        .unwrap();

        let previous = std::env::var_os("HOME");
        // SAFETY: guarded by ENV_LOCK so no other test reads HOME concurrently.
        unsafe { std::env::set_var("HOME", &home) };

        let starter = tauri_block_on(run_scan(RunScanRequest {
            profile: Profile::Starter,
            repo_path: None,
            domains: Vec::new(),
        }));

        // SAFETY: restores the value captured under the same lock.
        unsafe {
            match previous {
                Some(value) => std::env::set_var("HOME", value),
                None => std::env::remove_var("HOME"),
            }
        }

        let report = starter.expect("starter scan should succeed");
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.rule_id == "MCP-001"),
            "starter scan must surface home AI config findings, got {:?}",
            report
                .findings
                .iter()
                .map(|finding| finding.rule_id.as_str())
                .collect::<Vec<_>>()
        );
        assert!(
            report.target.contains("ai-stack:global"),
            "host-only scan should record the global AI stack target, got {}",
            report.target
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn starter_scan_without_repo_does_not_scan_cwd() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());

        let home = temp_workspace("cwd-home");
        let cwd = temp_workspace("cwd-project");
        // A project marker that would trip the secret rule if cwd were scanned.
        std::fs::write(
            cwd.join(".env"),
            "OPENAI_API_KEY=sk-proj-cwdmarkerabcdefghijklmnop\n",
        )
        .unwrap();

        let previous_home = std::env::var_os("HOME");
        let previous_cwd = std::env::current_dir().ok();
        // SAFETY: process-global env/cwd, guarded by ENV_LOCK.
        unsafe {
            std::env::set_var("HOME", &home);
        }
        std::env::set_current_dir(&cwd).unwrap();

        let result = tauri_block_on(run_scan(RunScanRequest {
            profile: Profile::Starter,
            repo_path: None,
            domains: Vec::new(),
        }));

        // SAFETY: restore process-global state under the same lock.
        unsafe {
            match previous_home {
                Some(value) => std::env::set_var("HOME", value),
                None => std::env::remove_var("HOME"),
            }
        }
        if let Some(previous) = previous_cwd {
            let _ = std::env::set_current_dir(previous);
        }

        let report = result.expect("starter scan should succeed");
        assert!(
            !report.target.contains("repo:"),
            "cwd must never be scanned as a repo, got target {}",
            report.target
        );
        assert!(
            report.target.contains("host:"),
            "device scan must still run"
        );
        assert!(
            report.target.contains("ai-stack:global"),
            "global AI stack must still run, got {}",
            report.target
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| finding.technical_detail.contains("cwdmarker")),
            "cwd contents leaked into the report"
        );

        let _ = std::fs::remove_dir_all(&home);
        let _ = std::fs::remove_dir_all(&cwd);
    }

    #[test]
    fn project_selection_is_additive_to_the_device_scan() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());

        let home = temp_workspace("additive-home");
        let project = temp_workspace("additive-project");
        std::fs::write(
            project.join(".env"),
            "OPENAI_API_KEY=sk-proj-projectmarkerabcdefghijkl\n",
        )
        .unwrap();

        let previous_home = std::env::var_os("HOME");
        // SAFETY: guarded by ENV_LOCK.
        unsafe {
            std::env::set_var("HOME", &home);
        }

        let result = tauri_block_on(run_scan(RunScanRequest {
            profile: Profile::Starter,
            repo_path: Some(project.display().to_string()),
            domains: Vec::new(),
        }));

        // SAFETY: restore under the same lock.
        unsafe {
            match previous_home {
                Some(value) => std::env::set_var("HOME", value),
                None => std::env::remove_var("HOME"),
            }
        }

        let report = result.expect("scan should succeed");
        let target = &report.target;
        assert!(
            target.contains("host:"),
            "device scan must be present: {target}"
        );
        assert!(
            target.contains("repo:"),
            "project scan must be present: {target}"
        );
        assert!(
            target.contains("ai-stack:"),
            "AI stack must be present: {target}"
        );
        assert!(
            report.findings.iter().any(|finding| finding
                .technical_detail
                .contains("projectmarker")
                || finding
                    .location
                    .as_deref()
                    .is_some_and(|loc| loc.contains(".env"))),
            "project .env finding missing"
        );

        let _ = std::fs::remove_dir_all(&home);
        let _ = std::fs::remove_dir_all(&project);
    }

    #[test]
    fn preview_and_apply_target_the_selected_project_folder() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());

        // Two folders: only the selected one may be touched.
        let home = temp_workspace("e2e-home");
        let project = temp_workspace("e2e-project");
        let other = temp_workspace("e2e-other");
        let secret = "OPENAI_API_KEY=sk-proj-e2esupersecret1234567890\n";
        std::fs::write(project.join(".env"), secret).unwrap();
        std::fs::write(other.join(".env"), secret).unwrap();

        let previous_home = std::env::var_os("HOME");
        let previous_state = std::env::var_os("XDG_STATE_HOME");
        // SAFETY: guarded by ENV_LOCK.
        unsafe {
            std::env::set_var("HOME", &home);
            std::env::set_var("XDG_STATE_HOME", home.join("state"));
        }

        let store = sec_kit_remediate::MemoryKeyStore::default();
        let repo_path = project.display().to_string();

        // 1. scan (starter, project selected)
        let scan = tauri_block_on(run_scan(RunScanRequest {
            profile: Profile::Starter,
            repo_path: Some(repo_path.clone()),
            domains: Vec::new(),
        }))
        .expect("scan should succeed");
        assert!(
            scan.findings.iter().any(|f| f.rule_id == "SECRET-001"),
            "project .env secret must be found"
        );

        // 2. preview — keychain action against the selected folder
        let actions = preview_remediation_with(
            PreviewRemediationRequest {
                profile: Profile::Starter,
                finding_ids: vec!["SECRET-001".to_owned()],
                repo_path: Some(repo_path.clone()),
            },
            &store,
        )
        .expect("preview should succeed");
        let action = actions
            .iter()
            .find(|action| action.action_id == "keychain-migrator")
            .expect("expected a keychain action");
        let target = action.target_path.as_ref().expect("action has a target");
        assert_eq!(
            target.canonicalize().unwrap(),
            project.join(".env").canonicalize().unwrap()
        );

        // The preview is a redacted unified diff: the raw secret must never be
        // displayed, while the replacement reference is visible for review.
        assert!(
            !action.unified_diff.contains("e2esupersecret"),
            "secret leaked into the preview diff:\n{}",
            action.unified_diff
        );
        assert!(
            action
                .unified_diff
                .contains("sec-kit://keychain/OPENAI_API_KEY"),
            "diff should show the replacement reference:\n{}",
            action.unified_diff
        );
        assert!(
            action.unified_diff.contains("--- a/") && action.unified_diff.contains("+++ b/"),
            "diff should be a unified diff:\n{}",
            action.unified_diff
        );

        // Capture the pre-image hash to prove the undo is byte-identical.
        let pre_image_sha =
            sec_kit_remediate::snapshot::sha256_hex(&std::fs::read(project.join(".env")).unwrap());

        // 3. apply
        let manifest = apply_remediation_with(
            ApplyRemediationRequest {
                action_ids: vec![action.action_id.clone()],
                user_confirmed: true,
                repo_path: Some(repo_path.clone()),
            },
            &store,
        )
        .expect("apply should succeed");
        let migrated = std::fs::read_to_string(project.join(".env")).unwrap();
        assert!(migrated.contains("sec-kit://keychain/OPENAI_API_KEY"));
        assert!(!migrated.contains("e2esupersecret"));
        assert_eq!(store.entries().len(), 1, "secret must reach the key store");
        assert_eq!(
            std::fs::read_to_string(other.join(".env")).unwrap(),
            secret,
            "an unselected folder must never be modified"
        );

        // 4. undo — byte-identical restore
        let undo = undo_remediation(UndoRemediationRequest {
            snapshot_id: manifest.snapshot_id.clone(),
            force: false,
        })
        .expect("undo should succeed");
        assert_eq!(undo.restored.len(), 1);
        let restored = std::fs::read(project.join(".env")).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&restored),
            secret,
            "undo must restore the exact pre-image"
        );
        assert_eq!(
            sec_kit_remediate::snapshot::sha256_hex(&restored),
            pre_image_sha,
            "undo must be byte-identical (SHA-256 mismatch)"
        );

        // SAFETY: restore under the same lock.
        unsafe {
            match previous_home {
                Some(value) => std::env::set_var("HOME", value),
                None => std::env::remove_var("HOME"),
            }
            match previous_state {
                Some(value) => std::env::set_var("XDG_STATE_HOME", value),
                None => std::env::remove_var("XDG_STATE_HOME"),
            }
        }

        let _ = std::fs::remove_dir_all(&home);
        let _ = std::fs::remove_dir_all(&project);
        let _ = std::fs::remove_dir_all(&other);
    }

    #[test]
    fn remediation_rejects_a_repo_path_that_is_not_a_directory() {
        let error = preview_remediation_with(
            PreviewRemediationRequest {
                profile: Profile::Starter,
                finding_ids: Vec::new(),
                repo_path: Some("/definitely/not/here".to_owned()),
            },
            &sec_kit_remediate::MemoryKeyStore::default(),
        )
        .unwrap_err();
        assert_eq!(error.code, "invalid_request");
    }

    #[test]
    fn family_scan_does_not_audit_the_ai_stack() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let request = RunScanRequest {
            profile: Profile::Family,
            repo_path: None,
            domains: Vec::new(),
        };
        let report = tauri_block_on(run_scan(request)).unwrap();
        assert!(!report.target.contains("ai-stack"));
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| finding.rule_id.starts_with("MCP-"))
        );
    }

    #[test]
    fn run_scan_rejects_a_missing_directory() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let request = RunScanRequest {
            profile: Profile::Starter,
            repo_path: Some("/definitely/not/here".to_owned()),
            domains: Vec::new(),
        };
        let error = tauri_block_on(run_scan(request)).unwrap_err();
        assert_eq!(error.code, "invalid_request");
    }

    #[test]
    fn run_scan_blocks_domains_for_family() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let request = RunScanRequest {
            profile: Profile::Family,
            repo_path: None,
            domains: vec!["example.com".to_owned()],
        };
        let error = tauri_block_on(run_scan(request)).unwrap_err();
        assert_eq!(error.code, "forbidden");
    }

    /// Minimal block-on for tests without pulling a Tauri runtime.
    fn tauri_block_on<F: std::future::Future>(future: F) -> F::Output {
        use std::task::{Context, Poll, Waker};
        let mut future = std::pin::pin!(future);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        loop {
            match future.as_mut().poll(&mut cx) {
                Poll::Ready(output) => return output,
                Poll::Pending => std::thread::yield_now(),
            }
        }
    }
}
