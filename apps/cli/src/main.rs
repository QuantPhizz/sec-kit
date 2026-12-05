use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use sec_kit_core::{AuditRun, Profile, ScanReport, Severity};
use sec_kit_net_probes::{ProbeOptions, audit_domain};
use sec_kit_os_adapters::current as current_host_adapter;
use sec_kit_repo_audit::{RepoAuditOptions, audit_repo};

#[derive(Debug, Parser)]
#[command(
    name = "sec-kit",
    version,
    about = "Read-only cybersecurity hardening, PQ readiness, AI/MCP safety, and FinOps audit toolkit",
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run host, repository, and domain audits.
    Scan(ScanArgs),
    /// List the read-only checks this build can run.
    Checks,
    /// Model Context Protocol server (read-only).
    Mcp {
        #[command(subcommand)]
        action: McpAction,
    },
}

#[derive(Debug, clap::Args)]
struct ScanArgs {
    /// What to audit.
    #[arg(long, value_enum, default_value = "host")]
    target: ScanTarget,
    /// Repository path for `--target repo` (defaults to the current directory).
    #[arg(long)]
    path: Option<PathBuf>,
    /// Hostname for `--target domain` or `--target all`.
    #[arg(long)]
    domain: Option<String>,
    /// Capability tier: family, starter, pro, agency.
    #[arg(long)]
    profile: Option<String>,
    /// Output format.
    #[arg(long, value_enum, default_value = "text")]
    format: OutputFormat,
    /// Write the report to a file instead of stdout.
    #[arg(long)]
    output: Option<PathBuf>,
    /// Exit with status 2 when a finding at or above this severity exists.
    #[arg(long)]
    fail_on: Option<String>,
    /// Suppress the human-readable summary (JSON still prints).
    #[arg(long)]
    quiet: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ScanTarget {
    Host,
    Repo,
    Domain,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Debug, Subcommand)]
enum McpAction {
    /// Serve MCP over stdio. Read-only tools only; logs go to stderr.
    Serve,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::from(1)
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Command::Scan(args) => scan(args).await,
        Command::Checks => {
            print_checks();
            Ok(ExitCode::SUCCESS)
        }
        Command::Mcp { action } => match action {
            McpAction::Serve => {
                sec_kit_mcp_server::serve_stdio().await?;
                Ok(ExitCode::SUCCESS)
            }
        },
    }
}

async fn scan(args: ScanArgs) -> Result<ExitCode> {
    let started = Instant::now();
    let profile = resolve_profile(&args)?;
    let fail_on = args
        .fail_on
        .as_deref()
        .map(str::parse::<Severity>)
        .transpose()
        .map_err(|error| anyhow::anyhow!(error))?;

    let mut report = ScanReport::new(profile, String::new());
    let mut targets = Vec::new();

    if matches!(args.target, ScanTarget::Host | ScanTarget::All) {
        let adapter = current_host_adapter();
        let platform = adapter.platform();
        let run = adapter.audit(profile);
        merge(&mut report, run);
        targets.push(format!("host:{platform}"));
    }

    if matches!(args.target, ScanTarget::Repo | ScanTarget::All) {
        let path = args
            .path
            .clone()
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let run = audit_repo(&path, profile, &RepoAuditOptions::default());
        merge(&mut report, run);
        targets.push(format!("repo:{}", path.display()));
    }

    if matches!(args.target, ScanTarget::Domain | ScanTarget::All) {
        let domain = args
            .domain
            .as_deref()
            .context("--domain is required for domain scans")?;
        let run = audit_domain(domain, profile, &ProbeOptions::default()).await;
        merge(&mut report, run);
        targets.push(format!("domain:{domain}"));
    }

    if targets.is_empty() {
        bail!("no scan target selected");
    }
    report.target = targets.join(",");
    report.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    report.sort();
    let report = report.sanitized();

    let rendered = match args.format {
        OutputFormat::Text => render_text(&report),
        OutputFormat::Json => serde_json::to_string_pretty(&report)?,
    };

    match args.output {
        Some(path) => {
            std::fs::write(&path, format!("{rendered}\n"))
                .with_context(|| format!("failed to write {}", path.display()))?;
            if !args.quiet {
                eprintln!("report written to {}", path.display());
            }
        }
        None => println!("{rendered}"),
    }

    if let Some(threshold) = fail_on
        && report.has_at_or_above(threshold)
    {
        return Ok(ExitCode::from(2));
    }
    Ok(ExitCode::SUCCESS)
}

fn resolve_profile(args: &ScanArgs) -> Result<Profile> {
    if let Some(value) = &args.profile {
        return value
            .parse::<Profile>()
            .map_err(|error| anyhow::anyhow!(error));
    }
    let default = match args.target {
        ScanTarget::Host => Profile::Family,
        ScanTarget::Repo | ScanTarget::Domain | ScanTarget::All => Profile::Starter,
    };
    Ok(default)
}

fn merge(report: &mut ScanReport, run: AuditRun) {
    report.checks_run += run.checks_run;
    report.checks_skipped += run.checks_skipped;
    report.findings.extend(run.findings);
    report.errors.extend(run.errors);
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
            finding.id,
            finding.title
        ));
        if let Some(location) = &finding.location {
            out.push_str(&format!("  at: {location}\n"));
        }
        if !finding.summary.is_empty() {
            out.push_str(&format!("  {}\n", finding.summary));
        }
        if let Some(evidence) = &finding.evidence {
            out.push_str(&format!("  evidence: {evidence}\n"));
        }
        if let Some(remediation) = &finding.remediation {
            out.push_str(&format!("  fix: {remediation}\n"));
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

fn print_checks() {
    println!("Read-only check catalog");
    println!();
    println!("Host (macOS/Linux/Windows):");
    println!("  OS-*-FILEVAULT/LUKS/BITLOCKER  disk encryption");
    println!("  OS-*-SIP/UAC/BOOT             platform integrity");
    println!("  OS-*-FW                        host firewall and stealth mode");
    println!("  OS-*-UPDATES                   automatic security updates");
    println!("  OS-*-SSH/RDP/VNC               remote access services");
    println!("  OS-*-LISTEN                    services bound to all interfaces");
    println!("  OS-*-HOSTS/PERM                tampering and permissions");
    println!();
    println!("Network:");
    println!("  PQ-TLS-001..006                PQ key exchange, TLS floor, certificate expiry");
    println!("  WEB-HSTS/CSP/XCTO/FRAME        browser hardening headers");
    println!("  WEB-HTTP/REFERRER/PERMISSIONS  transport and policy headers");
    println!("  DNS-DNSSEC/CAA/SPF/DMARC/ECH   DNS and email authentication");
    println!();
    println!("Repository:");
    for rule in sec_kit_repo_audit::rules::RULES {
        println!(
            "  {:<12} {:<10} {}",
            rule.id,
            rule.severity.as_str(),
            rule.title
        );
    }
    println!("  AUTH-001     critical   literal credential is hardcoded");
    println!("  AI-CFG-001   low        malformed AI configuration");
    println!(
        "  AI-MCP-001..007           MCP server execution, pinning, secrets, scope, transport"
    );
    println!(
        "  AI-CLAUDE-001..005        Claude Code permission bypass, wildcards, hooks, secrets"
    );
}
