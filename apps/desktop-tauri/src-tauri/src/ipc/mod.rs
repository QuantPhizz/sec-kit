//! Pure IPC core for the desktop app (Spec 05 §3).
//!
//! Everything here is plain Rust with no Tauri types, so the command
//! behaviours — including the redaction boundary — are unit-testable without a
//! windowing system. `commands.rs` is only a thin `#[tauri::command]` shim.

mod export;
mod insights;
mod remediate;
mod scan;
mod types;

#[cfg(test)]
mod tests;

use std::path::PathBuf;

use sec_kit_core::{AuditRun, ScanReport};

pub use export::export_report;
pub use insights::{get_posture_insights, manage_guard, open_system_setting, setting_launch_spec};
pub use remediate::{apply_remediation, list_snapshots, preview_remediation, undo_remediation};
pub use scan::{guided_report, run_scan};
pub use sec_kit_net_probes::releases::is_newer_semver;
pub use types::{
    ApplyRemediationRequest, ApplyRemediationResult, BrandInput, DriftSummary, ExportReportRequest,
    ExportResult, GuardAction, GuardActionResult, ManageGuardRequest, OpenSettingResult,
    OpenSystemSettingRequest, PostureInsights, PostureInsightsRequest, PreviewRemediationRequest,
    ReportFormat, RunScanRequest, SystemSettingTarget, UiError, UndoRemediationRequest, UndoResult,
    UpdateCheckResult, VerificationSummary,
};

/// Resolve the user's home directory.
pub fn home_dir() -> Result<PathBuf, UiError> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or_else(|| UiError::internal("cannot determine home directory"))
}

pub(super) fn canonical_dir(path: &str) -> Result<PathBuf, UiError> {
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

/// Resolve the project folder a remediation should target.
///
/// Order: explicit selection, then `SEC_KIT_WORKSPACE`. The process working
/// directory is deliberately never used — inside a packaged `.app`/`.msi` it is
/// the install location, not a user project.
pub(super) fn resolve_workspace(repo_path: Option<&str>) -> Result<Option<PathBuf>, UiError> {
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

pub(super) fn merge(report: &mut ScanReport, run: AuditRun) {
    report.checks_run += run.checks_run;
    report.checks_skipped += run.checks_skipped;
    report.findings.extend(run.findings);
    report.errors.extend(run.errors);
}
