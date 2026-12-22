mod commands;
mod update;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use sec_kit_core::FLEET_FILENAME;

#[derive(Debug, Parser)]
#[command(
    name = "sec-kit",
    version,
    about = "Read-only-first cybersecurity hardening, PQ readiness, AI/MCP safety, and FinOps audit toolkit",
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run host, repository, AI-stack, and domain audits.
    Scan(ScanArgs),
    /// Execute a declarative multi-repo / multi-domain fleet audit from `.sec-kit-fleet.toml`.
    Fleet(FleetArgs),
    /// Generate an offline CycloneDX 1.5 JSON SBOM from repository lockfiles.
    Sbom(SbomArgs),
    /// Preview safe remediations as unified diffs. Never writes to disk.
    Diff(PlanArgs),
    /// Apply approved remediations with an atomic rollback snapshot.
    Apply(ApplyArgs),
    /// Preview, confirm, and apply every safe fix in one step.
    Fix(FixArgs),
    /// Verify hashes and roll back a snapshot.
    Undo(UndoArgs),
    /// List rollback snapshots stored in the local vault.
    Snapshots(SnapshotsArgs),
    /// Run a command with `sec-kit://keychain/...` entries from `.env` injected into memory.
    Run(RunCmdArgs),
    /// Manage the opt-in local weekly posture guard.
    Guard {
        #[command(subcommand)]
        action: GuardCmd,
    },
    /// Emit a drop-in GitHub Actions SARIF PR security gate workflow.
    CiGate(CiGateArgs),
    /// Add an audited, expiring risk waiver to `.sec-kit.toml`.
    Waive(WaiveArgs),
    /// Scaffold or inspect a `.sec-kit.toml` policy preset.
    Policy {
        #[command(subcommand)]
        action: PolicyCmd,
    },
    /// Render a saved scan report as JSON, SARIF, or PDF.
    Report(ReportArgs),
    /// List the read-only checks this build can run.
    Checks,
    /// Check for or install a cryptographically verified release.
    Update(UpdateArgs),
    /// Model Context Protocol server (read-only, diff-only).
    Mcp {
        #[command(subcommand)]
        action: McpAction,
    },
}

#[derive(Debug, clap::Args)]
pub(crate) struct ScanArgs {
    /// Capability tier: family, starter, pro, agency.
    #[arg(long, default_value = "starter")]
    profile: String,
    /// Repository directory to audit. Repeat for several repositories.
    #[arg(long)]
    path: Vec<PathBuf>,
    /// Hostname to probe. Repeat for several domains.
    #[arg(long)]
    domain: Vec<String>,
    /// Skip all network probes.
    #[arg(long)]
    offline: bool,
    /// Compare against a previous JSON report and report drift.
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Explicit `.sec-kit.toml` policy file (auto-discovered in `--path` roots by default).
    #[arg(long)]
    policy: Option<PathBuf>,
    /// Scan git history for deleted secrets. Requires the pro profile or higher.
    #[arg(long, value_name = "COMMITS", default_missing_value = "200", num_args = 0..=1)]
    history_depth: Option<usize>,
    /// Match lockfile dependencies against a local directory of OSV JSON files.
    #[arg(long, value_name = "DIR")]
    advisory_db: Option<PathBuf>,
    /// Batch-query OSV for lockfile advisories. Refused with --offline or family.
    #[arg(long)]
    check_advisories: bool,
    /// Output format.
    #[arg(long, value_enum, default_value = "text")]
    format: OutputFormat,
    /// Write output to a file instead of stdout.
    #[arg(long = "out", alias = "output")]
    out: Option<PathBuf>,
    /// Exit 1 when a finding at or above this severity exists (default: high).
    #[arg(long)]
    fail_on: Option<String>,
    /// Suppress human-readable status lines.
    #[arg(long)]
    quiet: bool,
}

#[derive(Debug, clap::Args)]
pub(crate) struct PlanArgs {
    /// Capability tier: starter, pro, or agency. Family is read-only.
    #[arg(long, default_value = "starter")]
    profile: String,
    /// Workspace whose `.env` and configs are considered.
    #[arg(long, default_value = ".")]
    path: PathBuf,
    /// Emit JSON instead of unified diffs.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
pub(crate) struct ApplyArgs {
    #[arg(long, default_value = "starter")]
    profile: String,
    #[arg(long, default_value = ".")]
    path: PathBuf,
    /// Confirm the mutation. Without this flag nothing is written.
    #[arg(long)]
    yes: bool,
    /// Capture a pre-apply baseline, re-scan after applying, and report drift.
    #[arg(long)]
    verify: bool,
    /// Write a Before→After Remediation Proof PDF. Requires `--verify`.
    #[arg(long, value_name = "PATH")]
    proof_out: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
pub(crate) struct UpdateArgs {
    /// Report the available version without downloading anything.
    #[arg(long)]
    check: bool,
    /// Consider prerelease tags (for example `v0.6.0-rc.1`).
    #[arg(long)]
    prerelease: bool,
    /// Refuse all network access.
    #[arg(long)]
    offline: bool,
    /// Require keyless Sigstore provenance verification (`cosign verify-blob`)
    /// on `SHA256SUMS.txt.sigstore.json` pinned to GitHub Actions OIDC.
    #[arg(long)]
    verify_provenance: bool,
}

#[derive(Debug, clap::Args)]
pub(crate) struct FixArgs {
    #[arg(long, default_value = "starter")]
    profile: String,
    #[arg(long, default_value = ".")]
    path: PathBuf,
    /// Skip the interactive confirmation prompt.
    #[arg(long)]
    yes: bool,
    /// Also write a Before→After Remediation Proof PDF.
    #[arg(long, value_name = "PATH")]
    proof_out: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
pub(crate) struct UndoArgs {
    /// Snapshot ID to restore.
    snapshot_id: String,
    /// Overwrite locally modified targets.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, clap::Args)]
pub(crate) struct SnapshotsArgs {
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
pub(crate) struct RunCmdArgs {
    /// Path to the `.env` file containing `sec-kit://keychain/...` references.
    #[arg(long, default_value = ".env")]
    env_file: PathBuf,
    /// Command and arguments to execute (after `--`).
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

#[derive(Debug, clap::Args)]
pub(crate) struct ReportArgs {
    /// Saved scan report (JSON).
    #[arg(long)]
    input: PathBuf,
    /// Optional earlier baseline JSON report (required for `proof-pdf`).
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value = "pdf")]
    format: ReportFormat,
    /// Agency branding file (`brand.toml`).
    #[arg(long)]
    brand_config: Option<PathBuf>,
    #[arg(long = "out", alias = "output")]
    out: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum GuardCmd {
    /// Show whether the weekly local posture guard is enabled.
    Status,
    /// Enable the weekly local offline scan schedule (no sudo required).
    Enable,
    /// Disable and remove the weekly local scan schedule.
    Disable,
}

#[derive(Debug, clap::Args)]
pub(crate) struct CiGateArgs {
    /// Profile for the generated GitHub Actions workflow (`starter`, `pro`, or `agency`).
    #[arg(long, default_value = "pro")]
    profile: String,
    /// Optional destination file (prints to stdout when omitted).
    #[arg(long = "out", alias = "output")]
    out: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum PolicyCmd {
    /// List the built-in policy presets.
    Presets,
    /// Write a preset to `.sec-kit.toml` (or stdout with --stdout).
    Init(PolicyInitArgs),
}

#[derive(Debug, clap::Args)]
pub(crate) struct PolicyInitArgs {
    /// Preset id: soc2, nist-pqc, ai-agents, or minimal.
    #[arg(long)]
    preset: String,
    /// Directory that receives `.sec-kit.toml`. Defaults to the current directory.
    #[arg(long, default_value = ".")]
    path: PathBuf,
    /// Overwrite an existing `.sec-kit.toml`.
    #[arg(long)]
    force: bool,
    /// Print the generated policy instead of writing a file.
    #[arg(long)]
    stdout: bool,
    /// Waiver expiry in days for the generated placeholders (1-365).
    #[arg(long, default_value_t = 90)]
    waiver_days: u16,
}

#[derive(Debug, clap::Args)]
pub(crate) struct WaiveArgs {
    /// Rule ID to waive (e.g., `NET-002`, `PERSIST-002`, `CODE-002`).
    #[arg(long)]
    rule: String,
    /// Optional wildcard glob matched against location, title, or detail.
    #[arg(long)]
    location: Option<String>,
    /// Audited justification shown in JSON, SARIF suppressions, and PDF reports.
    #[arg(long)]
    reason: String,
    /// Responsible owner or team handle.
    #[arg(long)]
    owner: String,
    /// Expiry date (`YYYY-MM-DD`); expired waivers automatically re-activate + emit `POLICY-001`.
    #[arg(long)]
    expires: String,
    /// Repository directory containing `.sec-kit.toml` (defaults to current directory).
    #[arg(long, default_value = ".")]
    path: PathBuf,
}

#[derive(Debug, clap::Args)]
pub(crate) struct FleetArgs {
    /// Path to `.sec-kit-fleet.toml` manifest.
    #[arg(long, default_value = FLEET_FILENAME)]
    manifest: PathBuf,
    /// Skip live domain probes (offline repository/host audit only).
    #[arg(long)]
    offline: bool,
    /// Output format (`text`, `json`, `sarif`, `markdown`, or `pdf`).
    #[arg(long, value_enum, default_value = "markdown")]
    format: FleetOutputFormat,
    /// Optional destination file (required for `pdf`; prints to stdout otherwise).
    #[arg(long = "out", alias = "output")]
    out: Option<PathBuf>,
    /// Exit non-zero if any finding is at or above this severity.
    #[arg(long, default_value = "high")]
    fail_on: String,
    /// Suppress progress output on stderr.
    #[arg(long)]
    quiet: bool,
}

#[derive(Debug, clap::Args)]
pub(crate) struct SbomArgs {
    /// Repository directory to inventory lockfiles from.
    #[arg(long, default_value = ".")]
    path: PathBuf,
    /// Optional output path for CycloneDX 1.5 JSON (stdout when omitted).
    #[arg(long = "out", alias = "output")]
    out: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum FleetOutputFormat {
    Text,
    Json,
    Sarif,
    Markdown,
    Pdf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum OutputFormat {
    Text,
    Json,
    Sarif,
    Markdown,
    Html,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum ReportFormat {
    Json,
    Sarif,
    Markdown,
    Html,
    Pdf,
    ProofPdf,
}

#[derive(Debug, Subcommand)]
pub(crate) enum McpAction {
    /// Serve MCP over stdio. Read-only tools only; logs go to stderr.
    Serve,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Command::Run(args) = cli.command {
        return match commands::run_with_keychain(args) {
            Ok(code) => code,
            Err(error) => {
                eprintln!("error: {error:#}");
                ExitCode::from(2)
            }
        };
    }
    match run(cli).await {
        // 0 = no High/Critical findings.
        Ok(false) => ExitCode::SUCCESS,
        // 1 = High or Critical findings / regressions present (CI gate).
        Ok(true) => ExitCode::from(1),
        // 2 = runtime/CLI error.
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::from(2)
        }
    }
}

async fn run(cli: Cli) -> Result<bool> {
    match cli.command {
        Command::Scan(args) => commands::scan(args).await,
        Command::Fleet(args) => commands::fleet_cmd(args).await,
        Command::Sbom(args) => commands::sbom_cmd(args),
        Command::Diff(args) => commands::diff(args),
        Command::Apply(args) => commands::apply(args),
        Command::Fix(args) => commands::fix(args),
        Command::Update(args) => commands::update_cli(args).await,
        Command::Undo(args) => commands::undo(args),
        Command::Snapshots(args) => commands::snapshots_cmd(args),
        Command::Run(_) => unreachable!("handled in main"),
        Command::Guard { action } => commands::guard_cmd(action),
        Command::CiGate(args) => commands::ci_gate_cmd(args),
        Command::Waive(args) => commands::waive_cmd(args),
        Command::Policy { action } => commands::policy_cmd(action),
        Command::Report(args) => commands::report(args),
        Command::Checks => {
            commands::print_checks();
            Ok(false)
        }
        Command::Mcp { action } => match action {
            McpAction::Serve => {
                sec_kit_mcp_server::serve_stdio().await?;
                Ok(false)
            }
        },
    }
}

#[cfg(test)]
mod checks_tests {
    use super::*;

    /// Expand a `PREFIX-NNN..PREFIX-MMM` or `PREFIX-NNN` token into rule ids.
    fn expand(token: &str) -> Vec<String> {
        let token = token.trim_end_matches(',');
        match token.split_once("..") {
            Some((left, right)) => {
                let prefix = left.rsplit_once('-').map(|(p, _)| p).unwrap_or("");
                let start: u32 = left
                    .rsplit_once('-')
                    .and_then(|(_, n)| n.parse().ok())
                    .unwrap_or(0);
                // The right half may omit the prefix (`PERSIST-001..004`).
                let end: u32 = right
                    .rsplit_once('-')
                    .map_or_else(|| right.parse().ok(), |(_, n)| n.parse().ok())
                    .unwrap_or(0);
                (start..=end).map(|n| format!("{prefix}-{n:03}")).collect()
            }
            None => vec![token.to_owned()],
        }
    }

    /// Every rule id the CLI reports must actually appear in `sec-kit checks`,
    /// either literally or inside a reported range. This test is the reason the
    /// listing cannot drift again: adding a rule to `ALL_RULE_IDS` without
    /// surfacing it here fails the build.
    #[test]
    fn checks_output_covers_every_rule_id() {
        let report = commands::checks_report();
        let mut covered: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for token in report.split_whitespace() {
            if token.contains('-') && token.chars().any(|c| c.is_ascii_digit()) {
                covered.extend(expand(token));
            }
        }
        for rule_id in sec_kit_core::ALL_RULE_IDS {
            assert!(
                covered.contains(*rule_id),
                "{rule_id} is implemented but missing from `sec-kit checks`"
            );
        }
    }

    #[test]
    fn checks_output_reports_no_rule_the_binary_cannot_emit() {
        let report = commands::checks_report();
        let mut claimed: Vec<String> = Vec::new();
        for token in report.split_whitespace() {
            let token = token.trim_end_matches(',');
            if token.contains('-')
                && token
                    .rsplit_once('-')
                    .is_some_and(|(_, n)| n.chars().all(|c| c.is_ascii_digit()) && n.len() == 3)
            {
                claimed.extend(expand(token));
            }
        }
        for rule_id in claimed {
            assert!(
                sec_kit_core::ALL_RULE_IDS.contains(&rule_id.as_str()),
                "`sec-kit checks` claims {rule_id}, which no code path emits"
            );
        }
    }

    #[test]
    fn checks_output_documents_the_new_commands_and_flags() {
        let report = commands::checks_report();
        for needle in [
            "sec-kit fix",
            "--verify",
            "--proof-out",
            "policy init",
            "policy presets",
            "--history-depth",
            "--advisory-db",
            "--check-advisories",
            "sec-kit update",
            "html",
            "sarif",
        ] {
            assert!(
                report.contains(needle),
                "`sec-kit checks` should mention {needle}"
            );
        }
    }
}
