//! The nine audited typed IPC commands (Spec 05 §3 + Spec 06 Waves 5A–5C).
//!
//! This file is a thin `#[tauri::command]` shim: every command delegates to
//! [`crate::ipc`], which is plain Rust and independently tested. No command
//! accepts an arbitrary file path for reading, runs a shell, or returns raw OS errors.

use crate::ipc::{
    ApplyRemediationRequest, ApplyRemediationResult, ExportReportRequest, ExportResult,
    GuardActionResult, ManageGuardRequest, OpenSettingResult, OpenSystemSettingRequest,
    PostureInsights, PostureInsightsRequest, PreviewRemediationRequest, RunScanRequest, UiError,
    UndoRemediationRequest, UndoResult,
};
use sec_kit_remediate::snapshot::SnapshotManifest;

/// Run a read-only scan and return a sanitized report.
#[tauri::command]
pub async fn run_scan(request: RunScanRequest) -> Result<sec_kit_core::ScanReport, UiError> {
    crate::ipc::run_scan(request).await
}

/// Preview remediations as redacted unified diffs. Never writes to disk.
#[tauri::command]
pub async fn preview_remediation(
    request: PreviewRemediationRequest,
) -> Result<Vec<sec_kit_remediate::PlannedAction>, UiError> {
    blocking(move || crate::ipc::preview_remediation(request)).await
}

/// Apply confirmed actions inside an atomic rollback snapshot.
#[tauri::command]
pub async fn apply_remediation(
    request: ApplyRemediationRequest,
) -> Result<ApplyRemediationResult, UiError> {
    blocking(move || crate::ipc::apply_remediation(request)).await
}

/// Restore a snapshot after verifying post-image hashes.
#[tauri::command]
pub async fn undo_remediation(request: UndoRemediationRequest) -> Result<UndoResult, UiError> {
    blocking(move || crate::ipc::undo_remediation(request)).await
}

/// Write a scrubbed JSON, Blueprint PDF, Remediation Proof PDF, or CI workflow file.
#[tauri::command]
pub async fn export_report(request: ExportReportRequest) -> Result<ExportResult, UiError> {
    blocking(move || crate::ipc::export_report(request)).await
}

/// List rollback snapshots stored in the local vault (sanitized, newest first).
#[tauri::command]
pub async fn list_snapshots() -> Result<Vec<SnapshotManifest>, UiError> {
    blocking(crate::ipc::list_snapshots).await
}

/// Open an allowlisted OS settings pane via a closed enum (zero arbitrary URLs or shell).
#[tauri::command]
pub async fn open_system_setting(
    request: OpenSystemSettingRequest,
) -> Result<OpenSettingResult, UiError> {
    blocking(move || crate::ipc::open_system_setting(request)).await
}

/// Return local posture history, drift deltas, Edge/DNS fix snippets, CI template, and guard status.
#[tauri::command]
pub async fn get_posture_insights(
    request: PostureInsightsRequest,
) -> Result<PostureInsights, UiError> {
    blocking(move || crate::ipc::get_posture_insights(request)).await
}

/// Manage the opt-in weekly local guard or run a manual Rust-only update check.
#[tauri::command]
pub async fn manage_guard(request: ManageGuardRequest) -> Result<GuardActionResult, UiError> {
    crate::ipc::manage_guard(request).await
}

/// Offload synchronous filesystem work to the blocking pool.
async fn blocking<T, F>(work: F) -> Result<T, UiError>
where
    F: FnOnce() -> Result<T, UiError> + Send + 'static,
    T: Send + 'static,
{
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|error| UiError::internal(format!("worker task failed: {error}")))?
}

/// The complete handler list. Exactly nine audited commands are registered.
pub fn handler<R: tauri::Runtime>() -> impl Fn(tauri::ipc::Invoke<R>) -> bool + Send + Sync + 'static
{
    tauri::generate_handler![
        run_scan,
        preview_remediation,
        apply_remediation,
        undo_remediation,
        export_report,
        list_snapshots,
        open_system_setting,
        get_posture_insights,
        manage_guard
    ]
}
