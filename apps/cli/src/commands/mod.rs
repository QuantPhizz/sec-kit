mod remediate;
mod reports;
mod scan;

pub(crate) use remediate::{apply, diff, fix, run_with_keychain, snapshots_cmd, undo, waive_cmd};
pub(crate) use reports::{
    ci_gate_cmd, fleet_cmd, guard_cmd, policy_cmd, report, sbom_cmd, update_cli,
};
#[cfg(test)]
pub(crate) use scan::checks_report;
pub(crate) use scan::{print_checks, scan};

use std::path::PathBuf;

use anyhow::{Context, Result};
use sec_kit_core::{AuditRun, Profile, ScanReport};
use sec_kit_report::BrandConfig;

pub(super) fn parse_profile(value: &str) -> Result<Profile> {
    value
        .parse::<Profile>()
        .map_err(|error| anyhow::anyhow!(error))
}

pub(super) fn merge(report: &mut ScanReport, run: AuditRun) {
    report.checks_run += run.checks_run;
    report.checks_skipped += run.checks_skipped;
    report.findings.extend(run.findings);
    report.errors.extend(run.errors);
}

/// Load branding from `--brand-config`, or the defaults.
pub(super) fn load_brand(path: Option<&std::path::Path>) -> Result<BrandConfig> {
    match path {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("cannot read {}", path.display()))?;
            Ok(BrandConfig::parse_toml(&text))
        }
        None => Ok(BrandConfig::default()),
    }
}

/// Branding for a scan run (defaults; `scan` has no `--brand-config` flag).
pub(super) fn brand_config() -> BrandConfig {
    BrandConfig::default()
}

pub(super) fn emit(rendered: &str, out: Option<&std::path::Path>, quiet: bool) -> Result<()> {
    match out {
        Some(path) => {
            std::fs::write(path, format!("{rendered}\n"))
                .with_context(|| format!("failed to write {}", path.display()))?;
            if !quiet {
                eprintln!("report written to {}", path.display());
            }
        }
        None => println!("{rendered}"),
    }
    Ok(())
}

pub(super) fn home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .context("cannot determine home directory")
}
