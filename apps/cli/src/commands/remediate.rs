use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use sec_kit_core::{POLICY_FILENAME, PolicyConfig, Profile, Waiver};
use sec_kit_remediate::pipeline::{
    RemediationScanOptions, ScanSurface, remediation_findings, remediation_scan,
};
use sec_kit_remediate::{
    PlannedAction, Remediator, apply_all, default_remediators, plan_all, snapshot,
};
use sec_kit_report::{drift as drift_report, grade_for, history};

use super::reports::write_proof_pdf;
use super::{home_dir, parse_profile};
use crate::{ApplyArgs, FixArgs, PlanArgs, RunCmdArgs, SnapshotsArgs, UndoArgs, WaiveArgs};

pub(crate) fn diff(args: PlanArgs) -> Result<bool> {
    let profile = parse_profile(&args.profile)?;
    let workspace = args
        .path
        .canonicalize()
        .with_context(|| format!("cannot resolve {}", args.path.display()))?;
    let home = home_dir()?;

    let (_, findings) = remediation_findings(profile, Some(&workspace), ScanSurface::Cli);
    let remediators = default_remediators(&home, &workspace);
    let actions = plan_all(&remediators, &findings, profile)?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&actions)?);
        return Ok(false);
    }

    if actions.is_empty() {
        println!(
            "No applicable remediations for profile={} at {}",
            profile,
            workspace.display()
        );
        return Ok(false);
    }

    for action in &actions {
        println!(
            "# {} — {} ({})\n{}",
            action.finding_id, action.description, action.action_id, action.unified_diff
        );
    }
    if !actions.iter().any(|action| action.requires_elevation) {
        println!("# dry run: no files were modified. Apply with `sec-kit apply --yes`.");
    }
    Ok(false)
}

/// Remediators plus the actions they planned for one workspace.
type WorkspacePlan = (Vec<Box<dyn Remediator>>, Vec<PlannedAction>);

/// Plan every safe fix for a workspace through the shared pipeline.
fn plan_workspace(profile: Profile, workspace: &Path) -> Result<WorkspacePlan> {
    let home = home_dir()?;
    let (_, findings) = remediation_findings(profile, Some(workspace), ScanSurface::Cli);
    let remediators = default_remediators(&home, workspace);
    let actions = plan_all(&remediators, &findings, profile)?;
    Ok((remediators, actions))
}

pub(crate) fn apply(args: ApplyArgs) -> Result<bool> {
    if args.proof_out.is_some() && !args.verify {
        bail!("--proof-out requires --verify so the proof pairs real before/after reports");
    }
    let profile = parse_profile(&args.profile)?;
    let workspace = args
        .path
        .canonicalize()
        .with_context(|| format!("cannot resolve {}", args.path.display()))?;

    let (remediators, actions) = plan_workspace(profile, &workspace)?;

    if actions.is_empty() {
        println!(
            "No applicable remediations for profile={} at {}",
            profile,
            workspace.display()
        );
        return Ok(false);
    }

    if !args.yes {
        println!("Planned actions (dry run — nothing written):");
        for action in &actions {
            println!("  {} — {}", action.finding_id, action.description);
        }
        println!("\nRe-run with `--yes` to apply.");
        return Ok(false);
    }

    // Pre-apply sanitized baseline, captured before any file is touched.
    // Both scans share one option set with active probing disabled: the grade
    // delta must reflect the fix, not a runtime that restarted mid-command.
    let before = if args.verify {
        Some(remediation_scan(
            profile,
            Some(&workspace),
            ScanSurface::Cli,
            &RemediationScanOptions::offline(),
        ))
    } else {
        None
    };

    let directory = apply_all(&remediators, &actions)?;
    let snapshot_id = directory
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    println!(
        "Applied {} action(s). Snapshot: {snapshot_id}",
        actions.len()
    );

    if let Some(before) = before {
        let after = remediation_scan(
            profile,
            Some(&workspace),
            ScanSurface::Cli,
            &RemediationScanOptions::offline(),
        );
        let before = before.sanitized();
        let after = after.sanitized();
        let result = drift_report::drift(&after, &before);
        let before_grade = grade_for(&before.counts());
        let after_grade = grade_for(&after.counts());
        let resolved = result.resolved_findings.len();
        let remaining = after.findings.iter().filter(|f| f.auto_fixable).count();

        // Best-effort history so the proof PDF can pair the exact reports later.
        for report in [&before, &after] {
            let _ = history::record_scan(report);
        }

        println!("Grade: {before_grade} → {after_grade}");
        println!("Resolved: {resolved} finding(s); {remaining} actionable remaining.");

        if let Some(path) = args.proof_out.as_deref() {
            write_proof_pdf(&before, &after, path)?;
            println!("Proof written to {}", path.display());
        }
    }

    println!("Roll back with `sec-kit undo {snapshot_id}`.");
    Ok(false)
}

/// `sec-kit fix` — preview, confirm, then `apply --verify` in one step.
pub(crate) fn fix(args: FixArgs) -> Result<bool> {
    let profile = parse_profile(&args.profile)?;
    let workspace = args
        .path
        .canonicalize()
        .with_context(|| format!("cannot resolve {}", args.path.display()))?;

    let (_, actions) = plan_workspace(profile, &workspace)?;
    if actions.is_empty() {
        println!(
            "No applicable remediations for profile={} at {}",
            profile,
            workspace.display()
        );
        return Ok(false);
    }

    println!("Planned actions:");
    for action in &actions {
        println!("  {} — {}", action.finding_id, action.description);
    }

    if !args.yes {
        // Fail closed: never assume consent from a non-interactive shell.
        if !std::io::stdin().is_terminal() {
            bail!("stdin is not interactive; re-run `sec-kit fix` with `--yes` to apply");
        }
        print!("\nApply {} action(s)? [y/N] ", actions.len());
        io::stdout().flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("Aborted; nothing was written.");
            return Ok(false);
        }
    }

    apply(ApplyArgs {
        profile: args.profile,
        path: workspace,
        yes: true,
        verify: true,
        proof_out: args.proof_out,
    })
}

pub(crate) fn undo(args: UndoArgs) -> Result<bool> {
    let outcome = snapshot::undo(&args.snapshot_id, args.force)?;
    println!(
        "Restored {} file(s) from snapshot {}:",
        outcome.restored.len(),
        outcome.snapshot_id
    );
    for path in &outcome.restored {
        println!("  {}", path.display());
    }
    Ok(false)
}

pub(crate) fn snapshots_cmd(args: SnapshotsArgs) -> Result<bool> {
    let manifests = snapshot::list_snapshots()?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&manifests)?);
        return Ok(false);
    }
    if manifests.is_empty() {
        println!("no rollback snapshots found.");
        return Ok(false);
    }
    println!(
        "Rollback Vault ({} snapshot(s), newest first):",
        manifests.len()
    );
    for manifest in &manifests {
        println!(
            "  {}  {}  ({} file(s), {} action(s))",
            manifest.snapshot_id,
            manifest.created_at,
            manifest.entries.len(),
            manifest.actions_applied.len()
        );
    }
    println!("\nRestore any snapshot with: sec-kit undo <SNAPSHOT_ID>");
    Ok(false)
}

pub(crate) fn run_with_keychain(args: RunCmdArgs) -> Result<ExitCode> {
    let env_path = args
        .env_file
        .canonicalize()
        .with_context(|| format!("cannot find env file: {}", args.env_file.display()))?;
    let project_dir = env_path
        .parent()
        .context("env file has no parent directory")?
        .display()
        .to_string();
    let contents = std::fs::read_to_string(&env_path)
        .with_context(|| format!("cannot read {}", env_path.display()))?;
    let resolved = sec_kit_remediate::resolve_env_contents(
        &contents,
        &project_dir,
        &sec_kit_remediate::OsKeychain,
    )?;

    let (program, rest) = args
        .command
        .split_first()
        .context("missing command after `--`")?;

    let mut cmd = std::process::Command::new(program);
    cmd.args(rest);
    for (key, value) in &resolved {
        cmd.env(key, value.as_str());
    }

    let status = cmd
        .status()
        .with_context(|| format!("failed to launch `{program}`"))?;
    let code = status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(1);
    Ok(ExitCode::from(code))
}

pub(crate) fn waive_cmd(args: WaiveArgs) -> Result<bool> {
    if !args.path.is_dir() {
        bail!("--path is not a directory: {}", args.path.display());
    }
    let waiver = Waiver {
        rule_id: args.rule,
        location_glob: args.location,
        reason: args.reason,
        owner: args.owner,
        expires_on: args.expires,
    };
    let policy_path = args.path.join(POLICY_FILENAME);
    let existing = if policy_path.is_file() {
        std::fs::read_to_string(&policy_path)
            .with_context(|| format!("cannot read {}", policy_path.display()))?
    } else {
        "# sec-kit audited risk acceptances (auto-expire on expires_on)\n".to_owned()
    };
    let updated =
        PolicyConfig::append_waiver_toml(&existing, &waiver).map_err(|e| anyhow::anyhow!(e))?;
    snapshot::atomic_write_owner_only(&policy_path, updated.as_bytes())?;
    println!(
        "Recorded waiver for {} (expires {}) in {}",
        waiver.rule_id,
        waiver.expires_on,
        policy_path.display()
    );
    Ok(false)
}
