//! Pure IPC core for the desktop app (Spec 05 §3).
//!
//! Everything here is plain Rust with no Tauri types, so the five command
//! behaviours — including the redaction boundary — are unit-testable without a
//! windowing system. `commands.rs` is only a thin `#[tauri::command]` shim.

use std::path::{Path, PathBuf};
use std::time::Instant;

use sec_kit_core::{AuditRun, Finding, PolicyConfig, Profile, ScanReport, scrub};
use sec_kit_net_probes::{ProbeOptions, audit_domain, normalize_domain};
use sec_kit_os_adapters::current as current_host_adapter;
use sec_kit_os_adapters::guard::{self, GuardStatus};
use sec_kit_remediate::snapshot::{self, SnapshotManifest};
use sec_kit_remediate::solutions::{self, FixSnippet};
use sec_kit_remediate::{PlannedAction, apply_all, plan_all};
use sec_kit_repo_audit::{
    RepoAuditOptions, advisories, ai_stack, audit_repo, history as git_history,
};
#[cfg(feature = "pdf")]
use sec_kit_report::pdf;
use sec_kit_report::{crosswalk, drift, grade_for, history};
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
    fn into_brand_config(self) -> pdf::BrandConfig {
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

/// Pair each guided finding with the three-step guide for this machine.
///
/// Pure and read-only: it takes an already-sanitized report, so guides can be
/// computed after the IPC redaction boundary without re-running a scan.
pub fn guided_report(
    report: &ScanReport,
    profile: Profile,
) -> Vec<(Finding, Option<sec_kit_os_adapters::guides::OsGuide>)> {
    let platform = sec_kit_os_adapters::guides::current_platform();
    report
        .findings
        .iter()
        .map(|finding| {
            (
                finding.clone(),
                sec_kit_os_adapters::guides::guide_for(&finding.rule_id, platform, profile),
            )
        })
        .collect()
}

/// Collect host, repository, AI-stack, and domain findings into one report.
pub async fn run_scan(request: RunScanRequest) -> Result<ScanReport, UiError> {
    let started = Instant::now();
    let profile = request.profile;

    // Validate opt-in deep-scan tier boundaries before doing any work.
    if request.history_depth.is_some() && !profile.includes(Profile::Pro) {
        return Err(UiError::forbidden(
            "git history secret scanning requires the pro profile or higher",
        ));
    }
    let check_advisories = request.check_advisories.unwrap_or(false);
    if check_advisories && !profile.allows_network_probes() {
        return Err(UiError::forbidden(
            "OSV advisory checks are refused for the family profile",
        ));
    }

    // "Re-check Now" path: the host adapter alone. Deliberately returns before
    // any repository walk or domain probe so a UI refresh stays fast and offline.
    if request.host_only.unwrap_or(false) {
        let mut report = ScanReport::new(profile, format!("host:{}", std::env::consts::OS));
        let run = current_host_adapter().audit(profile);
        report.checks_run += run.checks_run;
        report.checks_skipped += run.checks_skipped;
        let mut findings = run.findings;
        if profile.includes(Profile::Starter) {
            // Passive socket-table read only (`probe = false`) to stay fast and offline.
            findings
                .extend(sec_kit_remediate::pipeline::local_ai_surface_async(profile, false).await);
        }
        report.findings = sec_kit_core::catalog::apply_all(crosswalk::apply_all(findings));
        report.errors = run.errors;
        report.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        report.sort();
        return Ok(report.sanitized());
    }

    let mut report = ScanReport::new(profile, String::new());
    let mut targets = Vec::new();

    // 1. Device posture is always audited.
    let adapter = current_host_adapter();
    let platform = adapter.platform();
    merge(&mut report, adapter.audit(profile));
    if profile.includes(Profile::Starter) {
        report.checks_run += 1;
        report
            .findings
            .extend(sec_kit_remediate::pipeline::local_ai_surface_async(profile, true).await);
    }
    targets.push(format!("host:{platform}"));

    // 2. Optional project folder(s), validated before use. When absent we never
    //    substitute the process working directory: in a packaged `.app`/`.msi`
    //    that would silently audit the install location.
    let mut repo_roots: Vec<PathBuf> = Vec::new();
    if let Some(path) = request.repo_path.as_deref() {
        repo_roots.push(canonical_dir(path)?);
    }
    for path in &request.repo_paths {
        let canonical = canonical_dir(path)?;
        if !repo_roots.contains(&canonical) {
            repo_roots.push(canonical);
        }
    }

    // 3. Global AI configuration always runs for starter and above; when one or
    //    more projects are selected their repo-local configs are added too.
    if profile.includes(Profile::Starter) {
        report.checks_run += 1;
        report
            .findings
            .extend(ai_stack::scan_ai_configs(&repo_roots, profile));
        targets.push(match repo_roots.as_slice() {
            [] => "ai-stack:global".to_owned(),
            [only] => format!("ai-stack:{}", only.display()),
            many => format!("ai-stack:portfolio({})", many.len()),
        });
    }

    // 4. Repository scan(s) only when folder(s) were explicitly chosen.
    for root in &repo_roots {
        merge(
            &mut report,
            audit_repo(root, profile, &RepoAuditOptions::default()),
        );

        // Opt-in SECRET-005: bounded deleted-secret git history scan (Pro+ only).
        if let Some(raw_depth) = request.history_depth {
            let depth = raw_depth.clamp(1, 500);
            if let Some(scan) = git_history::scan_history(root, depth) {
                report.checks_run += 1;
                if scan.truncated {
                    report.push_error(format!(
                        "git history for {} was truncated at the 16 MiB diff cap",
                        root.display()
                    ));
                }
                let active: std::collections::BTreeSet<String> = report
                    .findings
                    .iter()
                    .filter(|finding| {
                        matches!(
                            finding.rule_id.as_str(),
                            "SECRET-001" | "SECRET-002" | "SECRET-003" | "SECRET-004"
                        )
                    })
                    .filter_map(|finding| finding.location.as_deref())
                    .map(|loc| loc.split(':').next().unwrap_or(loc).to_owned())
                    .collect();
                report
                    .findings
                    .extend(git_history::findings_from_scan(&scan, &active));
            }
        }

        // Opt-in SUPPLY-003: Rust-only OSV batch advisory query (Starter+ only).
        if check_advisories {
            report.checks_run += 1;
            let packages = advisories::collect_packages(root);
            if !packages.is_empty() {
                match query_osv_desktop(&packages).await {
                    Ok(matches) => report
                        .findings
                        .extend(advisories::findings_from_matches(&matches)),
                    Err(error) => report.push_error(format!("advisories: {error}")),
                }
            }
        }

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
    let findings = crosswalk::apply_all(std::mem::take(&mut report.findings));
    report.findings = sec_kit_core::catalog::apply_all(findings);
    for root in &repo_roots {
        match PolicyConfig::discover(root) {
            Ok(Some(policy)) => {
                policy.apply_today(&mut report);
            }
            Ok(None) => {}
            Err(error) => report.push_error(error),
        }
    }
    report.sort();
    // Redaction boundary: nothing leaves this module unsanitized.
    let sanitized = report.sanitized();
    let _ = history::record_scan(&sanitized);
    Ok(sanitized)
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
    let report = scan_for_remediation(request.profile, workspace.as_deref())?;

    let selected: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| {
            request.finding_ids.is_empty() || request.finding_ids.contains(&finding.rule_id)
        })
        .cloned()
        .collect();

    let remediators =
        sec_kit_remediate::default_remediators_with_store(&home, workspace.as_deref(), store);
    let mut actions = plan_all(&remediators, &selected, request.profile)?;
    // Defence in depth: diffs are already scrubbed by the remediators.
    for action in &mut actions {
        action.unified_diff = scrub(&action.unified_diff).text;
    }
    Ok(actions)
}

/// Apply planned actions and return the rollback manifest.
pub fn apply_remediation(
    request: ApplyRemediationRequest,
) -> Result<ApplyRemediationResult, UiError> {
    apply_remediation_with(request, &sec_kit_remediate::OsKeychain)
}

/// Testable core of [`apply_remediation`] with an injectable key store.
pub(crate) fn apply_remediation_with(
    request: ApplyRemediationRequest,
    store: &dyn sec_kit_remediate::KeyStore,
) -> Result<ApplyRemediationResult, UiError> {
    if !request.user_confirmed {
        return Err(UiError::forbidden(
            "user_confirmed must be true before any write",
        ));
    }
    if request.action_ids.is_empty() {
        return Err(UiError::invalid("no action_ids supplied"));
    }

    // Profile enforcement: `Family` is read-only by contract, and an omitted
    // profile must default to the least-privileged writing tier.
    let profile = request.profile.unwrap_or(Profile::Starter);
    if matches!(profile, Profile::Family) {
        return Err(UiError::forbidden(
            "the family profile is read-only and cannot apply remediations",
        ));
    }
    let verify = request.verify.unwrap_or(false);

    // A risk acceptance is a policy write, so it needs the same confirmed,
    // non-family context as a mutation.
    let waiver_draft = request.waiver_draft.clone();
    if waiver_draft.is_some()
        && !matches!(profile, Profile::Starter | Profile::Pro | Profile::Agency)
    {
        return Err(UiError::forbidden(
            "this profile cannot record risk acceptances",
        ));
    }

    let home = home_dir()?;
    let workspace = resolve_workspace(request.repo_path.as_deref())?;

    // Recompute the plan from live state; never trust client-supplied diffs.
    let before = scan_for_remediation(profile, workspace.as_deref())?;
    let mut remediators =
        sec_kit_remediate::default_remediators_with_store(&home, workspace.as_deref(), store);
    if let (Some(draft), Some(workspace)) = (waiver_draft, workspace.as_deref()) {
        remediators.push(Box::new(sec_kit_remediate::code_fixes::WaiverManager::new(
            workspace, draft,
        )));
    }
    let planned = plan_all(&remediators, &before.findings, profile)?;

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
    let manifest = sanitize_manifest(snapshot::load_manifest_at(
        directory
            .parent()
            .ok_or_else(|| UiError::internal("snapshot directory has no parent"))?,
        directory
            .file_name()
            .map(|name| name.to_string_lossy())
            .as_deref()
            .ok_or_else(|| UiError::internal("snapshot directory has no name"))?,
    )?);

    let verification = if verify {
        let after = scan_for_remediation(profile, workspace.as_deref())?;
        Some(verification_summary(&before, &after))
    } else {
        None
    };

    Ok(ApplyRemediationResult {
        manifest,
        verification,
    })
}

/// Build the sanitized before/after summary and pair both reports in history so
/// "Export Remediation Proof PDF" has the exact baseline to diff against.
fn verification_summary(before: &ScanReport, after: &ScanReport) -> VerificationSummary {
    let before_clean = before.sanitized();
    let after_clean = after.sanitized();
    let result = drift::drift(&after_clean, &before_clean);

    // Best-effort: proof export must not fail because history is unavailable.
    let _ = history::record_scan(&before_clean);
    let _ = history::record_scan(&after_clean);

    VerificationSummary {
        before_grade: grade_for(&before_clean.counts()).to_owned(),
        after_grade: grade_for(&after_clean.counts()).to_owned(),
        resolved_count: result.resolved_findings.len(),
        remaining_count: after_clean
            .findings
            .iter()
            .filter(|finding| finding.auto_fixable)
            .count(),
        post_report: after_clean,
        before_report: Some(before_clean),
    }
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
        #[cfg(feature = "pdf")]
        ReportFormat::Pdf => {
            let brand = request
                .brand
                .map(BrandInput::into_brand_config)
                .unwrap_or_default();
            pdf::render_pdf(&report, &brand).map_err(UiError::from)?
        }
        ReportFormat::Html => {
            let brand = request
                .brand
                .map(BrandInput::into_brand_config)
                .unwrap_or_default();
            let baseline = resolve_export_baseline(
                &report,
                request.baseline_report,
                request.baseline_id.as_deref(),
                false,
            )?;
            let drift = baseline.as_ref().map(|base| drift::drift(&report, base));
            sec_kit_report::to_html(&report, &brand, drift.as_ref()).into_bytes()
        }
        #[cfg(feature = "pdf")]
        ReportFormat::ProofPdf => {
            let brand = request
                .brand
                .map(BrandInput::into_brand_config)
                .unwrap_or_default();
            let baseline = resolve_export_baseline(
                &report,
                request.baseline_report,
                request.baseline_id.as_deref(),
                true,
            )?
            .unwrap_or_else(|| report.clone());
            pdf::render_proof_pdf(&baseline, &report, &brand).map_err(UiError::from)?
        }
        #[cfg(not(feature = "pdf"))]
        ReportFormat::Pdf | ReportFormat::ProofPdf => {
            let _ = (&request.brand, &request.baseline_report);
            return Err(UiError::internal(
                "PDF export requires building sec-kit-desktop with the `pdf` feature",
            ));
        }
        ReportFormat::CiWorkflow => {
            solutions::generate_github_actions_gate(report.profile).into_bytes()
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

/// Resolve an export baseline in strict priority order:
/// 1. Explicit `baseline_report` passed by the caller (e.g. from `Apply & Verify`),
/// 2. Explicit `baseline_id` selected in the Baseline Picker (validated against traversal),
/// 3. Optional auto-fallback to earliest matching-target scan in local history.
fn resolve_export_baseline(
    report: &ScanReport,
    explicit: Option<ScanReport>,
    baseline_id: Option<&str>,
    fallback_to_history: bool,
) -> Result<Option<ScanReport>, UiError> {
    if let Some(base) = explicit {
        return Ok(Some(base.sanitized()));
    }
    if let Some(raw_id) = baseline_id.map(str::trim).filter(|s| !s.is_empty()) {
        if !history::is_valid_history_id(raw_id) {
            return Err(UiError::invalid("invalid baseline_id"));
        }
        let loaded = history::load_report_by_id(report.profile, raw_id)
            .map_err(UiError::from)?
            .ok_or_else(|| UiError::invalid("requested baseline_id was not found"))?;
        return Ok(Some(loaded.sanitized()));
    }
    if fallback_to_history {
        let cur_ts = report.generated_at.to_string();
        let (_, base) = history::load_previous_and_baseline_for_target(
            report.profile,
            &report.target,
            Some(&cur_ts),
        )
        .unwrap_or((None, None));
        return Ok(base);
    }
    Ok(None)
}

/// Rust-only OSV `querybatch` helper invoked only when the user opts into
/// `check_advisories` on `Starter+` profiles (never from WebView).
async fn query_osv_desktop(
    packages: &[advisories::AdvisoryPackage],
) -> anyhow::Result<Vec<advisories::AdvisoryMatch>> {
    let client = reqwest::Client::builder()
        .user_agent(concat!("sec-kit/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(10))
        .build()?;
    let mut matches = Vec::new();
    for chunk in packages.chunks(advisories::MAX_BATCH) {
        let body = advisories::batch_request(chunk);
        let payload = serde_json::to_string(&body)?;
        let response = client
            .post(advisories::OSV_BATCH_URL)
            .header("Content-Type", "application/json")
            .body(payload)
            .send()
            .await?;
        if !response.status().is_success() {
            anyhow::bail!("OSV returned HTTP {}", response.status());
        }
        let text = response.text().await?;
        let value: serde_json::Value = serde_json::from_str(&text)?;
        matches.extend(advisories::parse_osv_response(chunk, &value));
    }
    Ok(matches)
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

/// Internal unsanitized scan used solely by remediation planners/appliers so
/// local remediators (e.g. `StartupQuarantineRemediator`) see real paths
/// before outputs are scrubbed at the IPC return boundary.
///
/// Delegates to the shared pipeline so Desktop plans against exactly the same
/// finding set as CLI and MCP, including AI-stack configs and `.sec-kit.toml`
/// waivers.
fn scan_for_remediation(profile: Profile, workspace: Option<&Path>) -> Result<ScanReport, UiError> {
    Ok(sec_kit_remediate::pipeline::remediation_scan(
        profile,
        workspace,
        sec_kit_remediate::pipeline::ScanSurface::Desktop,
        &sec_kit_remediate::pipeline::RemediationScanOptions::default(),
    ))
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

/// Return local posture history, drift deltas, copy-paste Edge/DNS fixes,
/// GitHub Actions CI workflow template, and weekly guard status.
pub fn get_posture_insights(request: PostureInsightsRequest) -> Result<PostureInsights, UiError> {
    let history_points = history::load_points(request.profile).unwrap_or_default();
    let current = request.current_report.map(|r| r.sanitized());

    let drift_summary = if let Some(ref cur) = current {
        let cur_ts = cur.generated_at.to_string();
        let (prev, base) = history::load_previous_and_baseline_for_target(
            request.profile,
            &cur.target,
            Some(&cur_ts),
        )
        .unwrap_or((None, None));
        let explicit_baseline = request
            .baseline_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .and_then(|id| {
                history::load_report_by_id(request.profile, id)
                    .ok()
                    .flatten()
            });
        let compare_target = explicit_baseline.or(prev);
        compare_target.map(|previous| {
            let d = drift::drift(cur, &previous);
            let (new_count, resolved_count, unchanged_count) = d.counts();
            let unscanned_count = d.unscanned_findings.len();
            DriftSummary {
                previous_grade: grade_for(&previous.counts()).to_owned(),
                baseline_at: Some(
                    previous
                        .generated_at
                        .strftime("%Y-%m-%d %H:%M UTC")
                        .to_string(),
                ),
                new_count,
                resolved_count,
                unchanged_count,
                unscanned_count,
                has_baseline_for_proof: base.is_some() || request.baseline_id.is_some(),
                new_findings: d
                    .new_findings
                    .into_iter()
                    .take(50)
                    .map(|f| f.sanitized())
                    .collect(),
                resolved_findings: d
                    .resolved_findings
                    .into_iter()
                    .take(50)
                    .map(|f| f.sanitized())
                    .collect(),
            }
        })
    } else {
        None
    };

    let fix_snippets = current
        .as_ref()
        .map(solutions::generate_edge_dns_fixes)
        .unwrap_or_default();

    // One guide per distinct rule id that has one; a client can join by rule_id.
    let mut guides: Vec<sec_kit_os_adapters::guides::OsGuide> = Vec::new();
    if let Some(report) = current.as_ref() {
        let platform = sec_kit_os_adapters::guides::current_platform();
        let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for finding in &report.findings {
            if !seen.insert(finding.rule_id.clone()) {
                continue;
            }
            if let Some(guide) =
                sec_kit_os_adapters::guides::guide_for(&finding.rule_id, platform, request.profile)
            {
                guides.push(guide);
            }
        }
    }

    Ok(PostureInsights {
        history: history_points,
        drift: drift_summary,
        fix_snippets,
        ci_workflow: solutions::generate_github_actions_gate(request.profile),
        guard: guard::status(),
        guides,
    })
}

/// Manage the opt-in local Scheduled Posture Guard or perform a manual
/// Rust-only update check against GitHub Releases (never from WebView).
pub async fn manage_guard(request: ManageGuardRequest) -> Result<GuardActionResult, UiError> {
    match request.action {
        GuardAction::Status => Ok(GuardActionResult {
            guard: guard::status(),
            update: None,
        }),
        GuardAction::EnableWeekly => {
            let status = guard::enable_weekly().map_err(UiError::from)?;
            Ok(GuardActionResult {
                guard: status,
                update: None,
            })
        }
        GuardAction::Disable => {
            let status = guard::disable().map_err(UiError::from)?;
            Ok(GuardActionResult {
                guard: status,
                update: None,
            })
        }
        GuardAction::CheckUpdate => {
            let update = check_latest_release().await;
            Ok(GuardActionResult {
                guard: guard::status(),
                update: Some(update),
            })
        }
    }
}

/// Query GitHub Releases over Rust TLS (`webpki-roots`) for the latest version.
async fn check_latest_release() -> UpdateCheckResult {
    let current = env!("CARGO_PKG_VERSION").to_owned();
    let release_url = "https://github.com/QuantPhizz/sec-kit/releases".to_owned();
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(6))
        .user_agent(format!("sec-kit/{current}"))
        .build()
    {
        Ok(c) => c,
        Err(_) => {
            return UpdateCheckResult {
                current_version: current,
                latest_version: None,
                update_available: false,
                has_checksums: false,
                release_url,
                message: "Could not initialize TLS client for update check.".to_owned(),
            };
        }
    };

    let api_url = "https://api.github.com/repos/QuantPhizz/sec-kit/releases?per_page=10";
    let resp = match client.get(api_url).send().await {
        Ok(r) if r.status().is_success() => r,
        _ => {
            return UpdateCheckResult {
                current_version: current,
                latest_version: None,
                update_available: false,
                has_checksums: false,
                release_url,
                message: "Offline or GitHub unreachable — no update check performed.".to_owned(),
            };
        }
    };

    let Ok(body) = resp.text().await else {
        return UpdateCheckResult {
            current_version: current,
            latest_version: None,
            update_available: false,
            has_checksums: false,
            release_url,
            message: "Failed to read update check response.".to_owned(),
        };
    };
    let Ok(releases) = serde_json::from_str::<Vec<serde_json::Value>>(&body) else {
        return UpdateCheckResult {
            current_version: current,
            latest_version: None,
            update_available: false,
            has_checksums: false,
            release_url,
            message: "Unexpected release response format.".to_owned(),
        };
    };

    // Only notify on published stable releases (ignore drafts and `-rc.*` prereleases).
    let Some(latest) = releases.iter().find(|r| {
        !r["draft"].as_bool().unwrap_or(false) && !r["prerelease"].as_bool().unwrap_or(false)
    }) else {
        return UpdateCheckResult {
            current_version: current.clone(),
            latest_version: None,
            update_available: false,
            has_checksums: false,
            release_url,
            message: format!("Up to date on v{current} (no newer stable release published)."),
        };
    };

    let tag = latest["tag_name"]
        .as_str()
        .unwrap_or("")
        .trim_start_matches('v');
    let html_url = latest["html_url"]
        .as_str()
        .unwrap_or(&release_url)
        .to_owned();
    let has_checksums = latest["assets"].as_array().is_some_and(|arr| {
        arr.iter()
            .any(|a| a["name"].as_str() == Some("SHA256SUMS.txt"))
    });
    let update_available = is_newer_semver(tag, &current);
    let message = if update_available {
        format!(
            "Version {tag} is available ({}). Verify SHA256SUMS.txt or run `brew upgrade sec-kit` / `winget upgrade QuantPhizz.SecKit`.",
            if has_checksums {
                "SHA256SUMS.txt attached"
            } else {
                "check release notes"
            }
        )
    } else {
        format!("Up to date on v{current}.")
    };

    UpdateCheckResult {
        current_version: current,
        latest_version: if tag.is_empty() {
            None
        } else {
            Some(tag.to_owned())
        },
        update_available,
        has_checksums,
        release_url: html_url,
        message,
    }
}

/// Strict stable `major.minor.patch` comparison (`candidate > current`).
/// Rejects prerelease tags containing `-` so `-rc.*` never overrides a stable release.
pub fn is_newer_semver(candidate: &str, current: &str) -> bool {
    if candidate.contains('-') {
        return false;
    }
    let parse = |s: &str| -> Option<(u64, u64, u64)> {
        let base = s.trim().trim_start_matches('v').split('-').next()?;
        let mut parts = base.split('.');
        let maj = parts.next()?.parse::<u64>().ok()?;
        let min = parts.next()?.parse::<u64>().ok()?;
        let pat = parts.next()?.parse::<u64>().ok()?;
        Some((maj, min, pat))
    };
    match (parse(candidate), parse(current)) {
        (Some(cand), Some(cur)) => cand > cur,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_kit_core::{Domain, Finding, Severity};

    #[test]
    fn semver_update_check_ignores_prereleases_and_same_version() {
        assert!(!is_newer_semver("0.3.0-rc.1", "0.3.0"));
        assert!(!is_newer_semver("0.3.0", "0.3.0"));
        assert!(!is_newer_semver("0.2.9", "0.3.0"));
        assert!(is_newer_semver("0.3.1", "0.3.0"));
        assert!(is_newer_semver("1.0.0", "0.3.0"));
    }

    #[cfg(feature = "pdf")]
    #[test]
    fn brand_input_preserves_hex_colors_and_special_characters() {
        let cfg = BrandInput {
            agency_name: "Acme \"Red\" #1 Security".to_owned(),
            client_name: "Northwind".to_owned(),
            engagement_id: "ENG-2026-01".to_owned(),
            primary_color: "#1e293b".to_owned(),
            accent_color: "#dc2626".to_owned(),
        }
        .into_brand_config();
        assert_eq!(cfg.agency_name, "Acme \"Red\" #1 Security");
        assert_eq!(cfg.primary_color, "#1E293B");
        assert_eq!(cfg.accent_color, "#DC2626");
    }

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
                post_posix_mode: None,
                existed_before: true,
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
            profile: None,
            verify: None,
            waiver_draft: None,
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
            profile: None,
            verify: None,
            waiver_draft: None,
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
            profile: None,
            verify: None,
            waiver_draft: None,
        })
        .unwrap_err();
        assert_eq!(error.code, "invalid_request");
    }

    #[test]
    fn host_only_rescan_never_touches_the_repository() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let project = temp_workspace("host-only");
        // A file that would definitely produce a repository finding.
        std::fs::write(project.join("weak.rs"), "let h = \"sha1\";\n").unwrap();
        std::fs::write(project.join(".env"), "PUBLIC_URL=x\n").unwrap();

        let report = tauri_block_on(run_scan(RunScanRequest {
            profile: Profile::Pro,
            repo_path: Some(project.display().to_string()),
            repo_paths: Vec::new(),
            domains: Vec::new(),
            host_only: Some(true),
            history_depth: None,
            check_advisories: None,
        }))
        .expect("host-only scan should succeed");

        assert!(
            report.target.starts_with("host:"),
            "a host-only scan must report a host target, got {}",
            report.target
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|f| matches!(f.rule_id.as_str(), "PQ-008" | "SECRET-004" | "SECRET-003")),
            "host-only must never walk the repository: {:?}",
            report
                .findings
                .iter()
                .map(|f| &f.rule_id)
                .collect::<Vec<_>>()
        );

        let _ = std::fs::remove_dir_all(&project);
    }

    #[test]
    fn posture_insights_carry_one_guide_per_guided_rule() {
        let mut report = ScanReport::new(Profile::Pro, "host:device");
        report.push(Finding::new(
            "OS-001",
            "Screen lock is disabled",
            Severity::High,
            Domain::OsHygiene,
        ));
        report.push(Finding::new(
            "PERSIST-001",
            "Unknown login item",
            Severity::Medium,
            Domain::Persistence,
        ));
        // Two findings of the same rule must not duplicate the guide.
        report.push(Finding::new(
            "OS-001",
            "Screen lock is disabled (second host)",
            Severity::High,
            Domain::OsHygiene,
        ));
        // An unguided rule contributes nothing.
        report.push(Finding::new(
            "SECRET-001",
            "literal secret",
            Severity::Critical,
            Domain::SecretsAtRest,
        ));

        let guides = guided_report(&report, Profile::Pro);
        assert_eq!(guides.len(), 4);
        let with_guides: Vec<&str> = guides
            .iter()
            .filter(|(_, guide)| guide.is_some())
            .map(|(finding, _)| finding.rule_id.as_str())
            .collect();
        assert_eq!(with_guides, vec!["OS-001", "PERSIST-001", "OS-001"]);
    }

    #[test]
    fn family_guides_never_include_a_copy_only_command() {
        let mut report = ScanReport::new(Profile::Family, "host:device");
        report.push(Finding::new(
            "OS-002",
            "Firewall is off",
            Severity::High,
            Domain::OsHygiene,
        ));
        for (_, guide) in guided_report(&report, Profile::Family) {
            if let Some(guide) = guide {
                for step in guide.steps {
                    assert!(step.command.is_none(), "family must not get a command");
                }
            }
        }
    }

    #[test]
    fn apply_records_a_waiver_draft_through_the_snapshot_vault() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let project = temp_workspace("waiver-project");
        let home = temp_workspace("waiver-home");
        std::fs::write(project.join("weak.rs"), "let h = \"sha1\";\n").unwrap();

        let previous_home = std::env::var_os("HOME");
        // SAFETY: guarded by ENV_LOCK.
        unsafe {
            std::env::set_var("HOME", &home);
            std::env::set_var("XDG_STATE_HOME", home.join("state"));
        }

        let store = sec_kit_remediate::MemoryKeyStore::default();
        let result = apply_remediation_with(
            ApplyRemediationRequest {
                action_ids: vec!["waiver-manager".to_owned()],
                user_confirmed: true,
                repo_path: Some(project.display().to_string()),
                profile: Some(Profile::Pro),
                verify: None,
                waiver_draft: Some(sec_kit_remediate::code_fixes::WaiverDraft {
                    rule_id: "PQ-008".to_owned(),
                    location_glob: None,
                    reason: "legacy partner only signs with SHA-1".to_owned(),
                    owner: "platform".to_owned(),
                    expires_on: "2099-01-01".to_owned(),
                }),
            },
            &store,
        )
        .expect("waiver apply should succeed");

        let written = std::fs::read_to_string(project.join(sec_kit_core::POLICY_FILENAME)).unwrap();
        let parsed = sec_kit_core::PolicyConfig::parse_toml(&written).expect("must parse");
        assert_eq!(parsed.waivers.len(), 1);
        assert_eq!(parsed.waivers[0].rule_id, "PQ-008");
        assert!(!result.manifest.entries.is_empty());

        // SAFETY: restore under ENV_LOCK.
        unsafe {
            match previous_home {
                Some(value) => std::env::set_var("HOME", value),
                None => std::env::remove_var("HOME"),
            }
        }
        let _ = std::fs::remove_dir_all(&project);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn a_waiver_draft_with_a_past_expiry_is_rejected() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let project = temp_workspace("waiver-past");
        std::fs::write(project.join("weak.rs"), "let h = \"sha1\";\n").unwrap();

        let store = sec_kit_remediate::MemoryKeyStore::default();
        let error = apply_remediation_with(
            ApplyRemediationRequest {
                action_ids: vec!["waiver-manager".to_owned()],
                user_confirmed: true,
                repo_path: Some(project.display().to_string()),
                profile: Some(Profile::Pro),
                verify: None,
                waiver_draft: Some(sec_kit_remediate::code_fixes::WaiverDraft {
                    rule_id: "PQ-008".to_owned(),
                    location_glob: None,
                    reason: "stale".to_owned(),
                    owner: "platform".to_owned(),
                    expires_on: "2000-01-01".to_owned(),
                }),
            },
            &store,
        )
        .unwrap_err();

        assert!(
            error.message.contains("expire in the future"),
            "unexpected: {}",
            error.message
        );
        assert!(!project.join(sec_kit_core::POLICY_FILENAME).exists());

        let _ = std::fs::remove_dir_all(&project);
    }

    #[test]
    fn apply_rejects_the_read_only_family_profile() {
        let error = apply_remediation(ApplyRemediationRequest {
            action_ids: vec!["gitignore-env-hardener".to_owned()],
            user_confirmed: true,
            repo_path: None,
            profile: Some(Profile::Family),
            verify: None,
            waiver_draft: None,
        })
        .unwrap_err();
        assert_eq!(error.code, "forbidden");
        assert!(
            error.message.contains("family"),
            "unexpected message: {}",
            error.message
        );
    }

    #[test]
    fn apply_verify_returns_a_sanitized_post_report_and_accurate_resolved_count() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let project = temp_workspace("apply-verify-project");
        let home = temp_workspace("apply-verify-home");
        std::fs::write(project.join(".env"), "PUBLIC_URL=https://example.com\n").unwrap();

        let previous_home = std::env::var_os("HOME");
        let previous_state = std::env::var_os("XDG_STATE_HOME");
        // SAFETY: guarded by ENV_LOCK.
        unsafe {
            std::env::set_var("HOME", &home);
            std::env::set_var("XDG_STATE_HOME", home.join("state"));
        }

        let store = sec_kit_remediate::MemoryKeyStore::default();
        let result = apply_remediation_with(
            ApplyRemediationRequest {
                action_ids: vec!["gitignore-env-hardener".to_owned()],
                user_confirmed: true,
                repo_path: Some(project.display().to_string()),
                profile: Some(Profile::Starter),
                verify: Some(true),
                waiver_draft: None,
            },
            &store,
        )
        .expect("apply with verify should succeed");

        let verification = result.verification.expect("verify: true needs a summary");
        assert!(
            verification.resolved_count >= 1,
            "resolved_count should reflect the fixed SECRET-004: {verification:?}"
        );
        // The host adapter contributes environment-dependent findings, so the
        // absolute grade is not deterministic here; assert the contract instead.
        for grade in [&verification.before_grade, &verification.after_grade] {
            assert!(
                matches!(grade.as_str(), "A" | "B" | "C" | "D" | "F"),
                "unexpected grade letter: {grade}"
            );
        }
        assert!(
            !verification
                .post_report
                .findings
                .iter()
                .any(|finding| finding.rule_id == "SECRET-004"),
            "the hardened .gitignore should clear SECRET-004 from the post report"
        );

        // The post report crosses IPC, so it must already be scrubbed.
        let rendered = serde_json::to_string(&verification.post_report).unwrap();
        assert!(!rendered.contains(&home.display().to_string()));
        assert!(!rendered.contains("alice"));

        assert!(project.join(".gitignore").exists());

        // SAFETY: restore under ENV_LOCK.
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

        let _ = std::fs::remove_dir_all(&project);
        let _ = std::fs::remove_dir_all(&home);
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
            brand: None,
            baseline_report: None,
            baseline_id: None,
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
            brand: None,
            baseline_report: None,
            baseline_id: None,
        })
        .unwrap();

        let written = std::fs::read_to_string(&destination).unwrap();
        assert!(!written.contains("sk-proj-"), "secret leaked into export");
        assert!(!written.contains("alice"), "username leaked into export");
        assert!(result.bytes > 0);
        let _ = std::fs::remove_dir_all(&workspace);
    }

    #[cfg(feature = "pdf")]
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
            brand: None,
            baseline_report: None,
            baseline_id: None,
        })
        .unwrap();

        let bytes = std::fs::read(&destination).unwrap();
        assert!(bytes.starts_with(b"%PDF-"));
        let _ = std::fs::remove_dir_all(&workspace);
    }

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
            repo_paths: Vec::new(),
            domains: Vec::new(),
            host_only: None,
            history_depth: None,
            check_advisories: None,
        };
        let report = tauri_block_on(run_scan(request)).expect("scan should succeed");
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("sk-proj-"), "secret leaked from run_scan");
        if let Ok(user) = std::env::var("USER")
            && !user.is_empty()
        {
            assert!(
                !json.contains(&format!("/Users/{user}/"))
                    && !json.contains(&format!("/home/{user}/")),
                "raw home username leaked from run_scan"
            );
        }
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
            repo_paths: Vec::new(),
            domains: Vec::new(),
            host_only: None,
            history_depth: None,
            check_advisories: None,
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
            repo_paths: Vec::new(),
            domains: Vec::new(),
            host_only: None,
            history_depth: None,
            check_advisories: None,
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
            repo_paths: Vec::new(),
            domains: Vec::new(),
            host_only: None,
            history_depth: None,
            check_advisories: None,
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
            repo_paths: Vec::new(),
            domains: Vec::new(),
            host_only: None,
            history_depth: None,
            check_advisories: None,
        }))
        .expect("scan should succeed");
        assert!(
            scan.findings
                .iter()
                .any(|f| f.rule_id == "SECRET-001" || f.rule_id == "SECRET-003"),
            "project .env secret must be found"
        );

        // 2. preview — keychain action against the selected folder
        let actions = preview_remediation_with(
            PreviewRemediationRequest {
                profile: Profile::Starter,
                finding_ids: vec!["SECRET-003".to_owned()],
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
                profile: None,
                verify: None,
                waiver_draft: None,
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
            snapshot_id: manifest.manifest.snapshot_id.clone(),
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
            repo_paths: Vec::new(),
            domains: Vec::new(),
            host_only: None,
            history_depth: None,
            check_advisories: None,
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
            repo_paths: Vec::new(),
            domains: Vec::new(),
            host_only: None,
            history_depth: None,
            check_advisories: None,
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
            repo_paths: Vec::new(),
            domains: vec!["example.com".to_owned()],
            host_only: None,
            history_depth: None,
            check_advisories: None,
        };
        let error = tauri_block_on(run_scan(request)).unwrap_err();
        assert_eq!(error.code, "forbidden");
    }

    #[test]
    fn run_scan_enforces_tier_gates_for_history_and_advisories() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let starter_history = RunScanRequest {
            profile: Profile::Starter,
            repo_path: None,
            repo_paths: Vec::new(),
            domains: Vec::new(),
            host_only: None,
            history_depth: Some(50),
            check_advisories: None,
        };
        assert_eq!(
            tauri_block_on(run_scan(starter_history)).unwrap_err().code,
            "forbidden"
        );

        let family_advisories = RunScanRequest {
            profile: Profile::Family,
            repo_path: None,
            repo_paths: Vec::new(),
            domains: Vec::new(),
            host_only: None,
            history_depth: None,
            check_advisories: Some(true),
        };
        assert_eq!(
            tauri_block_on(run_scan(family_advisories))
                .unwrap_err()
                .code,
            "forbidden"
        );
    }

    #[test]
    fn export_report_rejects_path_traversal_in_baseline_id() {
        let workspace = temp_workspace("baseline-traversal");
        let dest = workspace.join("out.html");
        let report = ScanReport::new(Profile::Pro, "host:macos");
        let err = export_report(ExportReportRequest {
            report,
            format: ReportFormat::Html,
            dest_path: dest.display().to_string(),
            brand: None,
            baseline_report: None,
            baseline_id: Some("../secret".to_owned()),
        })
        .unwrap_err();
        assert_eq!(err.code, "invalid_request");
        let _ = std::fs::remove_dir_all(&workspace);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn desktop_remediation_quarantines_user_launch_agent_under_users_path() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let root = temp_workspace("launchagent-ipc");
        // Include `/Users/alice` so any accidental pre-plan scrubbing breaks matching.
        let home = root.join("Users/alice");
        let agents_dir = home.join("Library/LaunchAgents");
        let state_home = root.join("state");
        std::fs::create_dir_all(&agents_dir).unwrap();
        std::fs::create_dir_all(&state_home).unwrap();

        let plist_path = agents_dir.join("com.seckit.qa.unsigned.plist");
        let plist_body = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.seckit.qa.unsigned</string>
	<key>ProgramArguments</key>
	<array>
		<string>/tmp/seckit-nonexistent-unsigned-agent.sh</string>
	</array>
</dict>
</plist>
"#;
        std::fs::write(&plist_path, plist_body).unwrap();

        let previous_home = std::env::var_os("HOME");
        let previous_state = std::env::var_os("XDG_STATE_HOME");
        // SAFETY: guarded by ENV_LOCK.
        unsafe {
            std::env::set_var("HOME", &home);
            std::env::set_var("XDG_STATE_HOME", &state_home);
        }

        let store = sec_kit_remediate::MemoryKeyStore::default();
        let actions = preview_remediation_with(
            PreviewRemediationRequest {
                profile: Profile::Starter,
                finding_ids: vec!["PERSIST-001".to_owned()],
                repo_path: None,
            },
            &store,
        )
        .expect("preview should succeed");

        let quarantine = actions
            .iter()
            .find(|a| a.action_id == "startup-quarantine")
            .expect("expected startup-quarantine action for user LaunchAgent");
        assert_eq!(
            quarantine.target_path.as_deref(),
            Some(plist_path.as_path())
        );

        let manifest = apply_remediation_with(
            ApplyRemediationRequest {
                action_ids: vec!["startup-quarantine".to_owned()],
                user_confirmed: true,
                repo_path: None,
                profile: None,
                verify: None,
                waiver_draft: None,
            },
            &store,
        )
        .expect("apply should succeed");
        let disabled = std::fs::read_to_string(&plist_path).unwrap();
        assert!(disabled.contains("<key>Disabled</key>"));
        assert!(disabled.contains("<true/>"));
        // Manifest returned over IPC must scrub usernames.
        assert!(
            manifest.manifest.entries.iter().all(|e| !e
                .target_path
                .display()
                .to_string()
                .contains("alice"))
        );

        let undo = undo_remediation(UndoRemediationRequest {
            snapshot_id: manifest.manifest.snapshot_id,
            force: false,
        })
        .expect("undo should succeed");
        assert_eq!(undo.restored.len(), 1);
        assert_eq!(std::fs::read_to_string(&plist_path).unwrap(), plist_body);

        // SAFETY: restore under ENV_LOCK.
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
        let _ = std::fs::remove_dir_all(&root);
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
