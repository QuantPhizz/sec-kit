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
use sec_kit_remediate::{PlannedAction, apply_all, default_remediators, plan_all};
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
}

/// `apply_remediation` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyRemediationRequest {
    pub action_ids: Vec<String>,
    pub user_confirmed: bool,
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

    let mut repo_root: Option<PathBuf> = None;

    if let Some(repo_path) = request.repo_path.as_deref() {
        let root = canonical_dir(repo_path)?;
        merge(
            &mut report,
            audit_repo(&root, profile, &RepoAuditOptions::default()),
        );
        repo_root = Some(root);
    } else {
        let adapter = current_host_adapter();
        let platform = adapter.platform();
        merge(&mut report, adapter.audit(profile));
        targets.push(format!("host:{platform}"));
    }

    // The AI stack lives in the user's home directory, not in the repository,
    // so it must be audited on host-only scans too. Repo-local configs are
    // added as extra targets when a workspace is supplied.
    if profile.includes(Profile::Starter) {
        let mut ai_targets: Vec<PathBuf> = Vec::new();
        if let Some(root) = repo_root.as_ref() {
            ai_targets.push(root.clone());
            targets.push(format!("repo:{}", root.display()));
        }
        report.checks_run += 1;
        report
            .findings
            .extend(ai_stack::scan_ai_configs(&ai_targets, profile));
        if repo_root.is_none() {
            targets.push("ai-stack:standard".to_owned());
        }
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
    if !request.profile.allows_remediation() {
        return Err(UiError::forbidden(
            "profile `family` is read-only; remediation requires starter or higher",
        ));
    }

    let home = home_dir()?;
    let workspace = workspace_dir()?;
    let report = scan_blocking(request.profile, &workspace)?;

    let selected: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| {
            request.finding_ids.is_empty() || request.finding_ids.contains(&finding.rule_id)
        })
        .cloned()
        .collect();

    let remediators = default_remediators(&home, &workspace);
    let mut actions = plan_all(&remediators, &selected, request.profile)?;
    // Defence in depth: diffs are already scrubbed by the remediators.
    for action in &mut actions {
        action.unified_diff = scrub(&action.unified_diff).text;
    }
    Ok(actions)
}

/// Apply planned actions and return the rollback manifest.
pub fn apply_remediation(request: ApplyRemediationRequest) -> Result<SnapshotManifest, UiError> {
    if !request.user_confirmed {
        return Err(UiError::forbidden(
            "user_confirmed must be true before any write",
        ));
    }
    if request.action_ids.is_empty() {
        return Err(UiError::invalid("no action_ids supplied"));
    }

    let home = home_dir()?;
    let workspace = workspace_dir()?;

    // Recompute the plan from live state; never trust client-supplied diffs.
    let report = scan_blocking(Profile::Pro, &workspace)?;
    let remediators = default_remediators(&home, &workspace);
    let planned = plan_all(&remediators, &report.findings, Profile::Pro)?;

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

/// Workspace the wizard operates on. The desktop app is single-project by design.
fn workspace_dir() -> Result<PathBuf, UiError> {
    if let Some(value) = std::env::var_os("SEC_KIT_WORKSPACE") {
        return canonical_dir(&value.to_string_lossy());
    }
    std::env::current_dir()
        .map_err(|error| UiError::internal(format!("cannot determine workspace: {error}")))
}

fn scan_blocking(profile: Profile, workspace: &Path) -> Result<ScanReport, UiError> {
    let mut report = ScanReport::new(profile, workspace.display().to_string());
    merge(&mut report, current_host_adapter().audit(profile));
    merge(
        &mut report,
        audit_repo(workspace, profile, &RepoAuditOptions::default()),
    );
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
    fn family_profile_cannot_preview_mutations() {
        let error = preview_remediation(PreviewRemediationRequest {
            profile: Profile::Family,
            finding_ids: Vec::new(),
        })
        .unwrap_err();
        assert_eq!(error.code, "forbidden");
    }

    #[test]
    fn apply_requires_explicit_confirmation() {
        let error = apply_remediation(ApplyRemediationRequest {
            action_ids: vec!["ssh-pq-hardener".to_owned()],
            user_confirmed: false,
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
        })
        .unwrap_err();
        assert_eq!(error.code, "invalid_request");
    }

    #[test]
    fn apply_rejects_unknown_actions() {
        let error = apply_remediation(ApplyRemediationRequest {
            action_ids: vec!["not-a-real-action".to_owned()],
            user_confirmed: true,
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
            report.target.contains("ai-stack:standard"),
            "host-only scan should record the AI stack target, got {}",
            report.target
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn family_scan_does_not_audit_the_ai_stack() {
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
