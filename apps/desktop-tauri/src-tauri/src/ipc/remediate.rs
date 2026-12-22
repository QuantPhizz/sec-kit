use sec_kit_core::{Profile, ScanReport, scrub};
use sec_kit_remediate::snapshot::{self, SnapshotManifest};
use sec_kit_remediate::{PlannedAction, apply_all, plan_all};
use sec_kit_report::{drift, grade_for, history};

use std::path::PathBuf;

use super::scan::scan_for_remediation;
use super::types::{
    ApplyRemediationRequest, ApplyRemediationResult, PreviewRemediationRequest, UiError,
    UndoRemediationRequest, UndoResult, VerificationSummary,
};
use super::{home_dir, resolve_workspace};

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

/// List all valid rollback snapshots stored in the local vault (newest first),
/// with every target path scrubbed before crossing IPC.
pub fn list_snapshots() -> Result<Vec<SnapshotManifest>, UiError> {
    let manifests = snapshot::list_snapshots()?;
    Ok(manifests.into_iter().map(sanitize_manifest).collect())
}

pub(super) fn sanitize_manifest(mut manifest: SnapshotManifest) -> SnapshotManifest {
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
