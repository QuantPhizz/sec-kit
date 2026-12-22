use sec_kit_core::{Finding, Profile, ScanReport, scrub};
use sec_kit_os_adapters::guard::GuardStatus;
use sec_kit_remediate::snapshot::SnapshotManifest;
use sec_kit_remediate::solutions::FixSnippet;
use sec_kit_report::history;
#[cfg(feature = "pdf")]
use sec_kit_report::pdf;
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
    /// Additional project directories for Agency Multi-Repo Portfolio scans.
    #[serde(default)]
    pub repo_paths: Vec<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    /// Re-run only the host adapter. Used by an OS/extension card's
    /// "Re-check Now" so a single click never re-walks a 20k-file repository or
    /// probes external domains.
    #[serde(default)]
    pub host_only: Option<bool>,
    /// Opt-in git history depth for `SECRET-005` deleted-secret scanning (Pro+ only).
    #[serde(default)]
    pub history_depth: Option<usize>,
    /// Opt-in OSV vulnerability query for `SUPPLY-003` (Starter+ only; sends package names/versions).
    #[serde(default)]
    pub check_advisories: Option<bool>,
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
    /// Profile the preview was planned at. Defaults to `Starter`; `Family` is
    /// rejected because it is read-only by contract.
    #[serde(default)]
    pub profile: Option<Profile>,
    /// Re-scan after applying and return a before/after grade summary.
    #[serde(default)]
    pub verify: Option<bool>,
    /// A risk acceptance to record instead of (or alongside) fixes. Routed
    /// through the same snapshot transaction, so it is revertible.
    #[serde(default)]
    pub waiver_draft: Option<sec_kit_remediate::code_fixes::WaiverDraft>,
}

/// Before/after summary returned when `verify` is requested.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationSummary {
    pub before_grade: String,
    pub after_grade: String,
    pub resolved_count: usize,
    pub remaining_count: usize,
    /// Always sanitized before it crosses IPC.
    pub post_report: ScanReport,
    /// Sanitized pre-fix report so "Export Proof PDF" diffs the exact before/after pair.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_report: Option<ScanReport>,
}

/// `apply_remediation` result: the rollback manifest plus optional verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyRemediationResult {
    pub manifest: SnapshotManifest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<VerificationSummary>,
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
#[serde(rename_all = "kebab-case")]
pub enum ReportFormat {
    Json,
    Pdf,
    ProofPdf,
    Html,
    CiWorkflow,
}

/// Optional white-label branding inputs supplied from the Agency Audit UI.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BrandInput {
    #[serde(default)]
    pub agency_name: String,
    #[serde(default)]
    pub client_name: String,
    #[serde(default)]
    pub engagement_id: String,
    #[serde(default)]
    pub primary_color: String,
    #[serde(default)]
    pub accent_color: String,
}

#[cfg(feature = "pdf")]
impl BrandInput {
    pub(super) fn into_brand_config(self) -> pdf::BrandConfig {
        let mut cfg = pdf::BrandConfig::default();
        if !self.agency_name.trim().is_empty() {
            cfg.agency_name = scrub(self.agency_name.trim()).text;
        }
        if !self.client_name.trim().is_empty() {
            cfg.client_name = scrub(self.client_name.trim()).text;
        }
        if !self.engagement_id.trim().is_empty() {
            cfg.engagement_id = scrub(self.engagement_id.trim()).text;
        }
        if !self.primary_color.trim().is_empty() {
            cfg.primary_color = pdf::sanitize_hex_color(&self.primary_color, &cfg.primary_color);
        }
        if !self.accent_color.trim().is_empty() {
            cfg.accent_color = pdf::sanitize_hex_color(&self.accent_color, &cfg.accent_color);
        }
        cfg
    }
}

/// `export_report` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportReportRequest {
    pub report: ScanReport,
    pub format: ReportFormat,
    pub dest_path: String,
    #[serde(default)]
    pub brand: Option<BrandInput>,
    #[serde(default)]
    pub baseline_report: Option<ScanReport>,
    /// Optional recorded local history snapshot ID to use as the baseline for
    /// Proof PDF / HTML drift when `baseline_report` is not explicitly supplied.
    #[serde(default)]
    pub baseline_id: Option<String>,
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

/// `get_posture_insights` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostureInsightsRequest {
    pub profile: Profile,
    #[serde(default)]
    pub current_report: Option<ScanReport>,
    /// Optional local history snapshot ID to compute drift against instead of the latest prior scan.
    #[serde(default)]
    pub baseline_id: Option<String>,
}

/// Compact drift summary between the current scan and the previous recorded scan,
/// including sanitized finding lists for the interactive side-by-side Drift Diff HUD.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriftSummary {
    pub previous_grade: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_at: Option<String>,
    pub new_count: usize,
    pub resolved_count: usize,
    pub unchanged_count: usize,
    #[serde(default)]
    pub unscanned_count: usize,
    pub has_baseline_for_proof: bool,
    #[serde(default)]
    pub new_findings: Vec<Finding>,
    #[serde(default)]
    pub resolved_findings: Vec<Finding>,
}

/// Aggregated Wave 5B/5C insights for the desktop HUD.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostureInsights {
    pub history: Vec<history::HistoryPoint>,
    pub drift: Option<DriftSummary>,
    pub fix_snippets: Vec<FixSnippet>,
    pub ci_workflow: String,
    pub guard: GuardStatus,
    /// A three-step OS-specific guide for every finding that has one, keyed by
    /// rule id. Rides on this existing read-only command so the frozen 9-command
    /// IPC surface is preserved. Hidden on `Family` (no copy-only commands).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guides: Vec<sec_kit_os_adapters::guides::OsGuide>,
}

/// Closed allowlist of actions for `manage_guard` (Spec 06 Wave 5C).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuardAction {
    Status,
    EnableWeekly,
    Disable,
    CheckUpdate,
}

/// `manage_guard` request.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ManageGuardRequest {
    pub action: GuardAction,
}

/// Result of a manual, Rust-only GitHub Release update check.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub has_checksums: bool,
    pub release_url: String,
    pub message: String,
}

/// `manage_guard` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardActionResult {
    pub guard: GuardStatus,
    pub update: Option<UpdateCheckResult>,
}
