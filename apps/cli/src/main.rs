mod update;

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use sec_kit_core::{
    AssetScorecard, AuditRun, FLEET_FILENAME, FleetManifest, POLICY_FILENAME, PolicyConfig,
    Profile, ScanConfig, ScanReport, Severity, Waiver, presets,
};
use sec_kit_net_probes::{ProbeOptions, audit_domain};
use sec_kit_os_adapters::current as current_host_adapter;
use sec_kit_remediate::pipeline::{
    RemediationScanOptions, ScanSurface, remediation_findings, remediation_scan,
};
use sec_kit_remediate::{
    PlannedAction, Remediator, apply_all, default_remediators, plan_all, snapshot,
};
use sec_kit_repo_audit::{
    RepoAuditOptions, advisories, ai_stack, audit_repo, history as git_history, sbom,
};
#[cfg(feature = "pdf")]
use sec_kit_report::pdf;
use sec_kit_report::{
    BrandConfig, crosswalk, drift as drift_report, grade_for, history, html, markdown, sarif,
};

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
struct ScanArgs {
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
struct PlanArgs {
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
struct ApplyArgs {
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
struct UpdateArgs {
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
struct FixArgs {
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
struct UndoArgs {
    /// Snapshot ID to restore.
    snapshot_id: String,
    /// Overwrite locally modified targets.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, clap::Args)]
struct SnapshotsArgs {
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct RunCmdArgs {
    /// Path to the `.env` file containing `sec-kit://keychain/...` references.
    #[arg(long, default_value = ".env")]
    env_file: PathBuf,
    /// Command and arguments to execute (after `--`).
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

#[derive(Debug, clap::Args)]
struct ReportArgs {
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
enum GuardCmd {
    /// Show whether the weekly local posture guard is enabled.
    Status,
    /// Enable the weekly local offline scan schedule (no sudo required).
    Enable,
    /// Disable and remove the weekly local scan schedule.
    Disable,
}

#[derive(Debug, clap::Args)]
struct CiGateArgs {
    /// Profile for the generated GitHub Actions workflow (`starter`, `pro`, or `agency`).
    #[arg(long, default_value = "pro")]
    profile: String,
    /// Optional destination file (prints to stdout when omitted).
    #[arg(long = "out", alias = "output")]
    out: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum PolicyCmd {
    /// List the built-in policy presets.
    Presets,
    /// Write a preset to `.sec-kit.toml` (or stdout with --stdout).
    Init(PolicyInitArgs),
}

#[derive(Debug, clap::Args)]
struct PolicyInitArgs {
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
struct WaiveArgs {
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
struct FleetArgs {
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
struct SbomArgs {
    /// Repository directory to inventory lockfiles from.
    #[arg(long, default_value = ".")]
    path: PathBuf,
    /// Optional output path for CycloneDX 1.5 JSON (stdout when omitted).
    #[arg(long = "out", alias = "output")]
    out: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FleetOutputFormat {
    Text,
    Json,
    Sarif,
    Markdown,
    Pdf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
    Markdown,
    Html,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ReportFormat {
    Json,
    Sarif,
    Markdown,
    Html,
    Pdf,
    ProofPdf,
}

#[derive(Debug, Subcommand)]
enum McpAction {
    /// Serve MCP over stdio. Read-only tools only; logs go to stderr.
    Serve,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Command::Run(args) = cli.command {
        return match run_with_keychain(args) {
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
        Command::Scan(args) => scan(args).await,
        Command::Fleet(args) => fleet_cmd(args).await,
        Command::Sbom(args) => sbom_cmd(args),
        Command::Diff(args) => diff(args),
        Command::Apply(args) => apply(args),
        Command::Fix(args) => fix(args),
        Command::Update(args) => update_cli(args).await,
        Command::Undo(args) => undo(args),
        Command::Snapshots(args) => snapshots_cmd(args),
        Command::Run(_) => unreachable!("handled in main"),
        Command::Guard { action } => guard_cmd(action),
        Command::CiGate(args) => ci_gate_cmd(args),
        Command::Waive(args) => waive_cmd(args),
        Command::Policy { action } => policy_cmd(action),
        Command::Report(args) => report(args),
        Command::Checks => {
            print_checks();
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

fn parse_profile(value: &str) -> Result<Profile> {
    value
        .parse::<Profile>()
        .map_err(|error| anyhow::anyhow!(error))
}

async fn scan(args: ScanArgs) -> Result<bool> {
    let started = Instant::now();
    let profile = parse_profile(&args.profile)?;
    let fail_on = match args.fail_on.as_deref() {
        Some(value) => value
            .parse::<Severity>()
            .map_err(|error| anyhow::anyhow!(error))?,
        None => Severity::High,
    };

    let config = ScanConfig {
        profile,
        target_paths: args.path.clone(),
        target_domains: args.domain.clone(),
        offline_only: args.offline,
    };

    // Opt-in network/compute features are validated up front so an unusable
    // combination fails before any work is done.
    if args.history_depth.is_some() && !profile.includes(Profile::Pro) {
        bail!("--history-depth requires the pro profile or higher");
    }
    if args.check_advisories {
        if config.offline_only {
            bail!("--check-advisories cannot be combined with --offline");
        }
        if matches!(profile, Profile::Family) {
            bail!("--check-advisories is refused for the family profile");
        }
    }
    if args.advisory_db.is_some() && args.check_advisories {
        bail!("--advisory-db and --check-advisories are mutually exclusive");
    }

    let mut report = ScanReport::new(profile, String::new());
    let mut targets: Vec<String> = Vec::new();
    let host_only = config.target_paths.is_empty() && config.target_domains.is_empty();

    if host_only {
        let adapter = current_host_adapter();
        let platform = adapter.platform();
        merge(&mut report, adapter.audit(profile));
        if profile.includes(Profile::Starter) {
            report.checks_run += 1;
            report.findings.extend(
                sec_kit_remediate::pipeline::local_ai_surface_async(profile, !config.offline_only)
                    .await,
            );
        }
        targets.push(format!("host:{platform}"));
    }

    for path in &config.target_paths {
        if !path.is_dir() {
            bail!("--path is not a directory: {}", path.display());
        }
        let root = path
            .canonicalize()
            .with_context(|| format!("cannot resolve {}", path.display()))?;
        merge(
            &mut report,
            audit_repo(&root, profile, &RepoAuditOptions::default()),
        );
        report.checks_run += 1;
        report.findings.extend(ai_stack::scan_ai_configs(
            std::slice::from_ref(&root),
            profile,
        ));

        // SECRET-005: bounded deleted-secret history scan (pro+).
        if let Some(depth) = args.history_depth
            && let Some(scan) = git_history::scan_history(&root, depth)
        {
            report.checks_run += 1;
            if scan.truncated {
                report.push_error(format!(
                    "git history for {} was truncated at the 16 MiB diff cap",
                    root.display()
                ));
            }
            // Suppress history hits whose path still has a live secret
            // finding: rotate the on-disk key first.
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

        // SUPPLY-003: only ever on an explicit flag, because querying reveals
        // every dependency name and version.
        if args.advisory_db.is_some() || args.check_advisories {
            report.checks_run += 1;
            let packages = advisories::collect_packages(&root);
            if !packages.is_empty() {
                let outcome = if let Some(db) = args.advisory_db.as_deref() {
                    advisories::match_offline(db, &packages).map_err(anyhow::Error::msg)
                } else {
                    query_osv(&packages).await
                };
                match outcome {
                    Ok(matches) => report
                        .findings
                        .extend(advisories::findings_from_matches(&matches)),
                    Err(error) => report.push_error(format!("advisories: {error}")),
                }
            }
        }

        targets.push(format!("repo:{}", root.display()));
    }

    if !config.target_domains.is_empty() {
        if config.offline_only {
            bail!("--offline cannot be combined with --domain");
        }
        if !profile.allows_network_probes() {
            bail!("network probes require the starter profile or higher");
        }
        for domain in &config.target_domains {
            merge(
                &mut report,
                audit_domain(domain, profile, &ProbeOptions::default()).await,
            );
            targets.push(format!("domain:{domain}"));
        }
    }

    report.target = targets.join(",");
    report.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    // Compliance tags and plain-English impact copy travel together, so a
    // finding can never reach a report with one but not the other.
    let findings = crosswalk::apply_all(std::mem::take(&mut report.findings));
    report.findings = sec_kit_core::catalog::apply_all(findings);

    // Apply explicit `--policy` or auto-discovered `<repo>/.sec-kit.toml` waivers.
    if let Some(policy_path) = &args.policy {
        let policy =
            PolicyConfig::load_from_file(policy_path).map_err(|error| anyhow::anyhow!(error))?;
        policy.apply_today(&mut report);
    } else {
        for path in &config.target_paths {
            match PolicyConfig::discover(path) {
                Ok(Some(policy)) => {
                    policy.apply_today(&mut report);
                }
                Ok(None) => {}
                Err(error) => report.push_error(error),
            }
        }
    }

    report.sort();
    let report = report.sanitized();

    // Baseline drift (Spec 04 §5.2).
    let mut regression = false;
    let drift = match &args.baseline {
        Some(path) => {
            let baseline = drift_report::load_baseline(path)?;
            let result = drift_report::drift(&report, &baseline);
            regression = result.has_new_at_or_above(fail_on);
            Some(result)
        }
        None => None,
    };

    let rendered = match args.format {
        OutputFormat::Text => {
            let mut text = render_text(&report);
            if let Some(drift) = &drift {
                text.push_str(&render_drift(drift));
            }
            text
        }
        OutputFormat::Json => {
            let mut value = serde_json::to_value(&report)?;
            if let Some(drift) = &drift {
                value["drift"] = serde_json::to_value(drift)?;
            }
            serde_json::to_string_pretty(&value)?
        }
        OutputFormat::Sarif => {
            let mut value = sarif::to_sarif(&report);
            if let Some(drift) = &drift {
                value["runs"][0]["properties"]["drift"] = serde_json::to_value(drift)?;
            }
            serde_json::to_string_pretty(&value)?
        }
        OutputFormat::Markdown => markdown::to_markdown(&report),
        OutputFormat::Html => html::to_html(&report, &brand_config(), drift.as_ref()),
    };

    emit(&rendered, args.out.as_deref(), args.quiet)?;

    // GitHub Actions job summary: a reviewer should not have to expand logs to
    // see posture. Writing is best-effort and never affects the exit code.
    write_github_step_summary(&report);

    Ok(report.has_at_or_above(fail_on) || regression)
}

fn diff(args: PlanArgs) -> Result<bool> {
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

/// Post one batched `querybatch` to OSV. Only ever called behind an explicit
/// `--check-advisories` flag.
async fn query_osv(
    packages: &[advisories::AdvisoryPackage],
) -> Result<Vec<advisories::AdvisoryMatch>> {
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
            .await
            .context("cannot reach the OSV advisory API")?;
        if !response.status().is_success() {
            bail!("OSV returned HTTP {}", response.status());
        }
        let text = response.text().await?;
        let value: serde_json::Value =
            serde_json::from_str(&text).context("OSV returned an unexpected response body")?;
        matches.extend(advisories::parse_osv_response(chunk, &value));
    }
    Ok(matches)
}

/// `sec-kit update` — check for, or install, a verified release.
async fn update_cli(args: UpdateArgs) -> Result<bool> {
    let current = env!("CARGO_PKG_VERSION");

    if args.offline {
        bail!(
            "--offline refuses network access, so no update check ran. Re-run without --offline to contact {}",
            update::REPO
        );
    }

    let releases = update::fetch_releases().await?;
    match update::select_candidate(&releases, current, args.prerelease) {
        update::UpdateCheck::UpToDate { latest, .. } => {
            match latest {
                Some(latest) => {
                    println!("sec-kit {current} is up to date (latest published: {latest}).");
                }
                None => {
                    println!(
                        "sec-kit {current} is newer than every published release.\n\
                         No stable release has been published yet, so there is nothing to \
                         upgrade to. Use --prerelease to consider prerelease tags."
                    );
                }
            }
            Ok(false)
        }
        update::UpdateCheck::NoRelease { .. } => {
            bail!(
                "a newer release exists but publishes no CLI build for {}/{}; see https://github.com/{}/releases",
                std::env::consts::OS,
                std::env::consts::ARCH,
                update::REPO
            );
        }
        update::UpdateCheck::Available(candidate) => {
            println!(
                "Update available: {current} → {} ({})",
                candidate.version, candidate.html_url
            );
            if args.check {
                println!("Asset: {}", candidate.asset_name);
                if args.verify_provenance {
                    println!(
                        "Provenance bundle: {}",
                        if candidate.sigstore_url.is_some() {
                            "SHA256SUMS.txt.sigstore.json attached"
                        } else {
                            "missing on this release"
                        }
                    );
                    println!(
                        "Local cosign: {}",
                        if update::cosign_available() {
                            "available on PATH"
                        } else {
                            "NOT installed (required when running with --verify-provenance)"
                        }
                    );
                }
                println!("Re-run `sec-kit update` without --check to install.");
                return Ok(false);
            }

            if args.verify_provenance {
                if candidate.sigstore_url.is_none() {
                    bail!(
                        "--verify-provenance requested, but release {} has no SHA256SUMS.txt.sigstore.json bundle. Nothing was changed.",
                        candidate.tag
                    );
                }
                if !update::cosign_available() {
                    bail!(
                        "--verify-provenance requires `cosign` on PATH, but it was not found. \
                         Install cosign (e.g. `brew install cosign`) or re-run without --verify-provenance."
                    );
                }
            }

            let staging = update::private_staging_dir()?;
            let archive = staging.join(&candidate.asset_name);
            let sums_path = staging.join("SHA256SUMS.txt");

            println!("Downloading {}", candidate.asset_name);
            update::download(&candidate.asset_url, &archive).await?;
            update::download(&candidate.sums_url, &sums_path).await?;

            // 0. Optional keyless Sigstore provenance verification on SHA256SUMS.txt
            //    before trusting the checksums inside it.
            let provenance_report = if args.verify_provenance {
                let bundle_url = candidate
                    .sigstore_url
                    .as_deref()
                    .context("missing Sigstore bundle URL")?;
                let bundle_path = staging.join("SHA256SUMS.txt.sigstore.json");
                update::download(bundle_url, &bundle_path).await?;
                Some(update::verify_sigstore_provenance(
                    &sums_path,
                    &bundle_path,
                )?)
            } else {
                None
            };

            // 1. Authenticate the bytes against the published checksum.
            let sums = std::fs::read_to_string(&sums_path)?;
            let expected =
                update::expected_sha256(&sums, &candidate.asset_name).with_context(|| {
                    format!(
                        "{} does not list a checksum for {}",
                        candidate.sums_url, candidate.asset_name
                    )
                })?;
            update::verify_digest(&archive, &expected)?;
            println!("SHA-256 verified: {expected}");

            // 2. Extract exactly one member, rejecting any unsafe archive layout.
            let extracted = update::extract_single_member(
                &archive,
                update::binary_member_name(),
                &staging.join("extracted"),
            )?;

            // 3. Platform signature, after the digest check.
            let signature = update::verify_platform_signature(&extracted)?;
            if let Some(prov) = provenance_report {
                update::report_signature_assurance(&prov);
                println!("Platform check: {}", signature.detail);
            } else {
                update::report_signature_assurance(&signature);
            }

            // 4. Atomic swap next to the running executable.
            let current_exe =
                std::env::current_exe().context("cannot locate the running binary")?;
            update::atomic_swap(&extracted, &current_exe)?;
            println!(
                "Updated {} to {}.",
                current_exe.display(),
                candidate.version
            );
            let _ = std::fs::remove_dir_all(&staging);
            Ok(false)
        }
    }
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

fn apply(args: ApplyArgs) -> Result<bool> {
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

#[cfg(feature = "pdf")]
fn write_proof_pdf(before: &ScanReport, after: &ScanReport, path: &Path) -> Result<()> {
    let bytes = pdf::render_proof_pdf(before, after, &pdf::BrandConfig::default())?;
    std::fs::write(path, bytes)
        .with_context(|| format!("cannot write proof PDF to {}", path.display()))?;
    Ok(())
}

#[cfg(not(feature = "pdf"))]
fn write_proof_pdf(_before: &ScanReport, _after: &ScanReport, _path: &Path) -> Result<()> {
    bail!(
        "this build was compiled without PDF support; rebuild with `--features pdf` to use --proof-out"
    )
}

/// `sec-kit fix` — preview, confirm, then `apply --verify` in one step.
fn fix(args: FixArgs) -> Result<bool> {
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

fn undo(args: UndoArgs) -> Result<bool> {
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

/// Append a compact posture table to `$GITHUB_STEP_SUMMARY` when running in
/// GitHub Actions. Silently does nothing elsewhere.
fn write_github_step_summary(report: &ScanReport) {
    let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") else {
        return;
    };
    let counts = report.counts();
    // Report data is attacker-influenced (file names, titles), so every cell is
    // escaped for Markdown table safety.
    let cell = |text: &str| -> String {
        text.replace('|', "\\|")
            .replace(['\n', '\r'], " ")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };

    let mut summary = String::new();
    summary.push_str("### sec-kit posture\n\n");
    summary.push_str(&format!(
        "| Grade | Critical | High | Medium | Low | Waived |\n|---|---|---|---|---|---|\n| **{}** | {} | {} | {} | {} | {} |\n\n",
        grade_for(&counts),
        counts.critical,
        counts.high,
        counts.medium,
        counts.low,
        report.waived.len()
    ));

    // Only the highest-severity findings, capped, so the summary stays readable.
    let mut top: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| finding.severity >= Severity::High)
        .collect();
    top.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    if top.is_empty() {
        summary.push_str("No High or Critical findings.\n");
    } else {
        summary.push_str("| Severity | Rule | Finding |\n|---|---|---|\n");
        for finding in top.iter().take(20) {
            summary.push_str(&format!(
                "| {} | {} | {} |\n",
                finding.severity.as_str(),
                cell(&finding.rule_id),
                cell(&finding.title)
            ));
        }
        if top.len() > 20 {
            summary.push_str(&format!("\n_{} more not shown._\n", top.len() - 20));
        }
    }

    // Best effort: a failure to write the summary must never mask the gate.
    if let Some(path) = std::path::Path::new(&path).to_str() {
        use std::io::Write as _;
        if let Ok(mut handle) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = handle.write_all(summary.as_bytes());
        }
    }
}

fn policy_cmd(action: PolicyCmd) -> Result<bool> {
    match action {
        PolicyCmd::Presets => {
            print!("{}", presets::listing());
            Ok(false)
        }
        PolicyCmd::Init(args) => {
            if !(1..=365).contains(&args.waiver_days) {
                bail!("--waiver-days must be 1-365");
            }
            let preset = presets::preset(&args.preset).with_context(|| {
                format!("unknown preset `{}`.\n{}", args.preset, presets::listing())
            })?;
            let body = presets::render(preset, args.waiver_days);
            // Never emit a file that would fail validation on first run.
            presets::validate(&body).map_err(anyhow::Error::msg)?;

            if args.stdout {
                print!("{body}");
                return Ok(false);
            }

            let directory = args
                .path
                .canonicalize()
                .with_context(|| format!("cannot resolve {}", args.path.display()))?;
            if !directory.is_dir() {
                bail!("--path is not a directory: {}", directory.display());
            }
            let target = directory.join(POLICY_FILENAME);
            if target.exists() && !args.force {
                bail!(
                    "{} already exists; re-run with --force to overwrite it",
                    target.display()
                );
            }
            std::fs::write(&target, body.as_bytes())
                .with_context(|| format!("cannot write {}", target.display()))?;
            println!(
                "Wrote {} (preset: {}).\nReview the waivers, then run `sec-kit scan --profile pro --path .`.",
                target.display(),
                preset.id
            );
            Ok(false)
        }
    }
}

fn report(args: ReportArgs) -> Result<bool> {
    let raw = std::fs::read_to_string(&args.input)
        .with_context(|| format!("cannot read {}", args.input.display()))?;
    let report: ScanReport = serde_json::from_str(&raw)
        .with_context(|| format!("{} is not a scan report", args.input.display()))?;

    match args.format {
        ReportFormat::Json => {
            let text = serde_json::to_string_pretty(&report.sanitized())?;
            emit(&text, args.out.as_deref(), false)?;
        }
        ReportFormat::Sarif => {
            let text = serde_json::to_string_pretty(&sarif::to_sarif(&report))?;
            emit(&text, args.out.as_deref(), false)?;
        }
        ReportFormat::Markdown => {
            let text = markdown::to_markdown(&report);
            emit(&text, args.out.as_deref(), false)?;
        }
        ReportFormat::Html => {
            let drift = match args.baseline.as_deref() {
                Some(path) => Some(drift_report::drift(
                    &report,
                    &drift_report::load_baseline(path)?,
                )),
                None => None,
            };
            let text = html::to_html(
                &report,
                &load_brand(args.brand_config.as_deref())?,
                drift.as_ref(),
            );
            emit(&text, args.out.as_deref(), false)?;
        }
        ReportFormat::Pdf | ReportFormat::ProofPdf => {
            #[cfg(not(feature = "pdf"))]
            {
                let _ = &args;
                bail!("PDF export requires building sec-kit-cli with the `pdf` feature");
            }
            #[cfg(feature = "pdf")]
            {
                let brand = match &args.brand_config {
                    Some(path) => {
                        let text = std::fs::read_to_string(path)
                            .with_context(|| format!("cannot read {}", path.display()))?;
                        pdf::BrandConfig::parse_toml(&text)
                    }
                    None => pdf::BrandConfig::default(),
                };
                let bytes = if matches!(args.format, ReportFormat::ProofPdf) {
                    let baseline_path = args
                        .baseline
                        .as_deref()
                        .context("--baseline <OLD.json> is required for --format proof-pdf")?;
                    let baseline = drift_report::load_baseline(baseline_path)?;
                    pdf::render_proof_pdf(&baseline, &report, &brand)?
                } else {
                    pdf::render_pdf(&report, &brand)?
                };
                match args.out {
                    Some(path) => {
                        std::fs::write(&path, &bytes)
                            .with_context(|| format!("cannot write {}", path.display()))?;
                        eprintln!("wrote {} ({} bytes)", path.display(), bytes.len());
                    }
                    None => {
                        bail!("--out is required for PDF output (binary stdout is not supported)")
                    }
                }
            }
        }
    }
    Ok(false)
}

fn merge(report: &mut ScanReport, run: AuditRun) {
    report.checks_run += run.checks_run;
    report.checks_skipped += run.checks_skipped;
    report.findings.extend(run.findings);
    report.errors.extend(run.errors);
}

/// Load branding from `--brand-config`, or the defaults.
fn load_brand(path: Option<&std::path::Path>) -> Result<BrandConfig> {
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
fn brand_config() -> BrandConfig {
    BrandConfig::default()
}

fn emit(rendered: &str, out: Option<&std::path::Path>, quiet: bool) -> Result<()> {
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

fn home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .context("cannot determine home directory")
}

fn render_drift(drift: &drift_report::DriftReport) -> String {
    let (new, resolved, unchanged) = drift.counts();
    let unscanned = drift.unscanned_findings.len();
    let mut out = if unscanned > 0 {
        format!(
            "\ndrift vs baseline: {new} new, {resolved} resolved, {unchanged} unchanged, {unscanned} out of scope\n"
        )
    } else {
        format!("\ndrift vs baseline: {new} new, {resolved} resolved, {unchanged} unchanged\n")
    };
    for finding in &drift.new_findings {
        out.push_str(&format!(
            "  + [{}] {}\n",
            finding.severity.as_str().to_uppercase(),
            finding.rule_id
        ));
    }
    for finding in &drift.resolved_findings {
        out.push_str(&format!("  - {}\n", finding.rule_id));
    }
    for finding in &drift.unscanned_findings {
        out.push_str(&format!("  ? {} (out of scope)\n", finding.rule_id));
    }
    out
}

fn render_text(report: &ScanReport) -> String {
    let counts = report.counts();
    let mut out = String::new();
    out.push_str(&format!(
        "sec-kit {} · profile={} · target={}\n",
        report.tool.version, report.profile, report.target
    ));
    out.push_str(&format!(
        "checks: {} run, {} skipped · findings: {} ({} critical, {} high, {} medium, {} low, {} info)\n",
        report.checks_run,
        report.checks_skipped,
        counts.total(),
        counts.critical,
        counts.high,
        counts.medium,
        counts.low,
        counts.info
    ));

    for finding in &report.findings {
        out.push_str(&format!(
            "\n[{:<8}] {}  {}\n",
            finding.severity.as_str().to_uppercase(),
            finding.rule_id,
            finding.title
        ));
        if let Some(location) = &finding.location {
            out.push_str(&format!("  at: {location}\n"));
        }
        if !finding.plain_summary.is_empty() {
            out.push_str(&format!("  {}\n", finding.plain_summary));
        }
        if !finding.technical_detail.is_empty() {
            out.push_str(&format!("  evidence: {}\n", finding.technical_detail));
        }
        if !finding.remediation.is_empty() {
            out.push_str(&format!("  fix: {}\n", finding.remediation));
        }
        if !finding.compliance_tags.is_empty() {
            out.push_str(&format!(
                "  controls: {}\n",
                finding.compliance_tags.join(", ")
            ));
        }
        if finding.auto_fixable {
            out.push_str("  fixable: yes\n");
        }
    }

    if !report.waived.is_empty() {
        out.push_str(&format!(
            "\n{} waived (active unexpired .sec-kit.toml waivers):\n",
            report.waived.len()
        ));
        for waived in &report.waived {
            out.push_str(&format!(
                "  [WAIVED] {} — {} (owner: {}, expires: {}): {}\n",
                waived.finding.rule_id,
                waived.finding.title,
                waived.owner,
                waived.expires_on,
                waived.reason
            ));
        }
    }

    if !report.errors.is_empty() {
        out.push_str(&format!("\n{} error(s):\n", report.errors.len()));
        for error in &report.errors {
            out.push_str(&format!("  - {error}\n"));
        }
    }

    out
}

/// One taxonomy row: rule-id prefix, domain label, and human highlights.
///
/// The ID *ranges* are never written here: they are derived from
/// [`sec_kit_core::ALL_RULE_IDS`] so this listing cannot drift from the rules the
/// binary actually emits.
const TAXONOMY: &[(&str, &str, &str)] = &[
    (
        "OS-",
        "os hygiene",
        "disk encryption, firewall, integrity, updates, login, DoH",
    ),
    (
        "PRIV-",
        "privacy sensors",
        "camera, screen recording, microphone, accessibility",
    ),
    (
        "PERSIST-",
        "persistence",
        "unsigned/temp startup, remote-access tool, browser extension, hosts override",
    ),
    ("EXT-", "browser bridge", "risky native messaging host"),
    ("POLICY-", "risk waivers", "expired .sec-kit.toml waiver"),
    (
        "NET-",
        "local exposure",
        "AI/dev port on 0.0.0.0, wildcard listener",
    ),
    (
        "SECRET-",
        "secrets at rest",
        "plaintext key, argv secret, provider token, tracked .env, git history",
    ),
    (
        "PQ-",
        "crypto & PQ",
        "SSH KEX, TLS hybrid, downgrade, ECH, cert expiry, weak crypto, TLS verification",
    ),
    (
        "EDGE-",
        "edge & TLS",
        "HSTS, CSP, baseline headers, redirect",
    ),
    ("DNS-", "DNS security", "DNSSEC, CAA, DMARC, SPF"),
    (
        "MCP-",
        "AI & MCP safety",
        "MCP config/tools, Unicode smuggling, unauth SSE, local AI exposure, agentic payloads",
    ),
    (
        "CODE-",
        "static code",
        "injection, authz, container escapes",
    ),
    (
        "SUPPLY-",
        "supply chain",
        "risky npm install hooks, unpinned deps, lockfile advisories",
    ),
    (
        "INFRA-",
        "containers & IaC",
        "Dockerfile, Compose/K8s, Terraform/IAM",
    ),
    (
        "CI-",
        "GitHub Actions",
        "unpinned SHA, pwn-request/injection, write-all",
    ),
    (
        "FINOPS-",
        "cost leaks",
        "idle, oversized, storage growth, unbounded wait",
    ),
];

/// Render the check catalog.
///
/// Returned as a `String` (rather than printed directly) so the drift test can
/// inspect exactly what a user sees.
fn checks_report() -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    out.push_str("Read-only check catalog (Spec 01 §4 taxonomy)\n\n");
    for (prefix, label, highlights) in TAXONOMY {
        let range = sec_kit_core::rule_range(prefix);
        let _ = writeln!(out, "{prefix:<10}{label:<20}{range}");
        let _ = writeln!(out, "{:<30}{highlights}", "");
    }
    let _ = writeln!(
        out,
        "{:<30}{} checks across {} domains",
        "",
        sec_kit_core::ALL_RULE_IDS.len(),
        TAXONOMY.len()
    );

    out.push('\n');
    out.push_str(
        "Remediation (Spec 04 §3): sec-kit diff | apply --yes | undo <snapshot> | snapshots\n",
    );
    out.push_str(
        "Complete fix loop (Spec 09): sec-kit fix [--yes] [--proof-out proof.pdf] | apply --verify\n",
    );
    out.push_str(
        "Policy (Spec 07/09): sec-kit waive --rule <ID> --reason <TEXT> --owner <NAME> --expires YYYY-MM-DD\n",
    );
    out.push_str("                     sec-kit policy presets | policy init --preset <soc2|nist-pqc|ai-agents|minimal>\n");
    out.push_str(
        "Fleet & SBOM (Spec 08):   sec-kit fleet --manifest .sec-kit-fleet.toml | sec-kit sbom --path .\n",
    );
    out.push_str(
        "Keychain runtime (Spec 06): sec-kit run [--env-file .env] -- <command> [args...]\n",
    );
    out.push_str("Opt-in depth (Spec 09):   scan --history-depth [N] | --advisory-db <DIR> | --check-advisories\n");
    out.push_str("Self-update (Spec 09):    sec-kit update [--check] [--prerelease] [--offline]\n");
    out.push_str("Output formats:           --format text|json|sarif|markdown|html\n");
    out
}

fn print_checks() {
    print!("{}", checks_report());
}

fn snapshots_cmd(args: SnapshotsArgs) -> Result<bool> {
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

fn run_with_keychain(args: RunCmdArgs) -> Result<ExitCode> {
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

fn guard_cmd(action: GuardCmd) -> Result<bool> {
    let status = match action {
        GuardCmd::Status => sec_kit_os_adapters::guard::status(),
        GuardCmd::Enable => sec_kit_os_adapters::guard::enable_weekly()?,
        GuardCmd::Disable => sec_kit_os_adapters::guard::disable()?,
    };
    println!(
        "Scheduled Posture Guard ({}): {}",
        status.platform,
        if status.enabled {
            "ENABLED"
        } else {
            "disabled"
        }
    );
    println!("  schedule: {}", status.schedule);
    if let Some(path) = status.config_path {
        println!("  config:   {path}");
    }
    Ok(false)
}

fn ci_gate_cmd(args: CiGateArgs) -> Result<bool> {
    let profile = parse_profile(&args.profile)?;
    let workflow = sec_kit_remediate::solutions::generate_github_actions_gate(profile);
    emit(&workflow, args.out.as_deref(), false)?;
    Ok(false)
}

fn waive_cmd(args: WaiveArgs) -> Result<bool> {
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

async fn fleet_cmd(args: FleetArgs) -> Result<bool> {
    let manifest =
        FleetManifest::load_from_file(&args.manifest).map_err(|error| anyhow::anyhow!(error))?;
    let fail_on = args
        .fail_on
        .parse::<Severity>()
        .map_err(|error| anyhow::anyhow!(error))?;
    let shared_policy = match &manifest.policy {
        Some(path) => {
            Some(PolicyConfig::load_from_file(path).map_err(|error| anyhow::anyhow!(error))?)
        }
        None => None,
    };

    let started = Instant::now();
    let mut combined = ScanReport::new(manifest.profile, format!("fleet:{}", manifest.name));
    let mut scorecards: Vec<AssetScorecard> = Vec::new();

    if manifest.include_host {
        let adapter = current_host_adapter();
        let mut sub = ScanReport::new(manifest.profile, format!("host:{}", adapter.platform()));
        merge(&mut sub, adapter.audit(manifest.profile));
        let findings = crosswalk::apply_all(std::mem::take(&mut sub.findings));
        sub.findings = sec_kit_core::catalog::apply_all(findings);
        if let Some(policy) = &shared_policy {
            policy.apply_today(&mut sub);
        }
        scorecards.push(AssetScorecard::from_counts(
            format!("host:{}", adapter.platform()),
            "host",
            sub.counts(),
            sub.waived.len(),
        ));
        combined.checks_run += sub.checks_run;
        combined.checks_skipped += sub.checks_skipped;
        combined.findings.extend(sub.findings);
        combined.waived.extend(sub.waived);
        combined.errors.extend(sub.errors);
    }

    for repo in &manifest.repos {
        let mut sub = ScanReport::new(manifest.profile, repo.name.clone());
        let run = audit_repo(&repo.path, manifest.profile, &RepoAuditOptions::default());
        merge(&mut sub, run);
        for finding in ai_stack::scan_ai_configs(std::slice::from_ref(&repo.path), manifest.profile)
        {
            sub.checks_run += 1;
            sub.push(finding);
        }
        let findings = crosswalk::apply_all(std::mem::take(&mut sub.findings));
        sub.findings = sec_kit_core::catalog::apply_all(findings);
        if let Some(policy) = &shared_policy {
            policy.apply_today(&mut sub);
        } else if let Ok(Some(local_policy)) = PolicyConfig::discover(&repo.path) {
            local_policy.apply_today(&mut sub);
        }
        scorecards.push(AssetScorecard::from_counts(
            &repo.name,
            "repo",
            sub.counts(),
            sub.waived.len(),
        ));
        combined.checks_run += sub.checks_run;
        combined.checks_skipped += sub.checks_skipped;
        combined.findings.extend(sub.findings);
        combined.waived.extend(sub.waived);
        combined.errors.extend(sub.errors);
    }

    if !args.offline {
        let probe_opts = ProbeOptions::default();
        for domain in &manifest.domains {
            let mut sub = ScanReport::new(manifest.profile, domain.host.clone());
            merge(
                &mut sub,
                audit_domain(&domain.host, manifest.profile, &probe_opts).await,
            );
            let findings = crosswalk::apply_all(std::mem::take(&mut sub.findings));
            sub.findings = sec_kit_core::catalog::apply_all(findings);
            if let Some(policy) = &shared_policy {
                policy.apply_today(&mut sub);
            }
            scorecards.push(AssetScorecard::from_counts(
                &domain.name,
                "domain",
                sub.counts(),
                sub.waived.len(),
            ));
            combined.checks_run += sub.checks_run;
            combined.checks_skipped += sub.checks_skipped;
            combined.findings.extend(sub.findings);
            combined.waived.extend(sub.waived);
            combined.errors.extend(sub.errors);
        }
    }

    combined.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    combined.sort();
    let combined = combined.sanitized();

    match args.format {
        FleetOutputFormat::Text => {
            let mut text = render_text(&combined);
            text.push_str("\nfleet scorecards:\n");
            for card in &scorecards {
                text.push_str(&format!(
                    "  [{}] {} ({}) — crit={} high={} med={} low={} waived={}\n",
                    card.grade,
                    card.asset,
                    card.kind,
                    card.counts.critical,
                    card.counts.high,
                    card.counts.medium,
                    card.counts.low,
                    card.waived
                ));
            }
            emit(&text, args.out.as_deref(), args.quiet)?;
        }
        FleetOutputFormat::Json => {
            let mut value = serde_json::to_value(&combined)?;
            value["fleet_name"] = serde_json::Value::String(manifest.name.clone());
            value["scorecards"] = serde_json::to_value(&scorecards)?;
            emit(
                &serde_json::to_string_pretty(&value)?,
                args.out.as_deref(),
                args.quiet,
            )?;
        }
        FleetOutputFormat::Sarif => {
            let mut value = sarif::to_sarif(&combined);
            value["runs"][0]["properties"]["scorecards"] = serde_json::to_value(&scorecards)?;
            emit(
                &serde_json::to_string_pretty(&value)?,
                args.out.as_deref(),
                args.quiet,
            )?;
        }
        FleetOutputFormat::Markdown => {
            let md = markdown::to_fleet_markdown(&combined, Some(&manifest.name), &scorecards);
            emit(&md, args.out.as_deref(), args.quiet)?;
        }
        FleetOutputFormat::Pdf => {
            #[cfg(not(feature = "pdf"))]
            {
                let _ = (&manifest, &combined);
                bail!("PDF export requires building sec-kit-cli with the `pdf` feature");
            }
            #[cfg(feature = "pdf")]
            {
                let brand = match &manifest.brand {
                    Some(path) => {
                        let text = std::fs::read_to_string(path).with_context(|| {
                            format!("cannot read brand file {}", path.display())
                        })?;
                        pdf::BrandConfig::parse_toml(&text)
                    }
                    None => pdf::BrandConfig::default(),
                };
                let bytes = pdf::render_pdf(&combined, &brand)?;
                match args.out {
                    Some(path) => {
                        std::fs::write(&path, &bytes)
                            .with_context(|| format!("cannot write {}", path.display()))?;
                        if !args.quiet {
                            eprintln!("wrote {} ({} bytes)", path.display(), bytes.len());
                        }
                    }
                    None => {
                        bail!("--out is required for PDF output (binary stdout is not supported)")
                    }
                }
            }
        }
    }

    Ok(combined.has_at_or_above(fail_on))
}

fn sbom_cmd(args: SbomArgs) -> Result<bool> {
    let bom = sbom::generate_sbom(&args.path).map_err(|error| anyhow::anyhow!(error))?;
    let rendered = serde_json::to_string_pretty(&bom)?;
    emit(&rendered, args.out.as_deref(), false)?;
    Ok(false)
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
        let report = checks_report();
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
        let report = checks_report();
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
        let report = checks_report();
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
