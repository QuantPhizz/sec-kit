use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use sec_kit_core::{AuditRun, Profile, ScanConfig, ScanReport, Severity};
use sec_kit_net_probes::{ProbeOptions, audit_domain};
use sec_kit_os_adapters::current as current_host_adapter;
use sec_kit_repo_audit::{RepoAuditOptions, ai_stack, audit_repo};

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
    /// Run host, repository, AI-stack, and domain audits.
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
    /// Output format.
    #[arg(long, value_enum, default_value = "text")]
    format: OutputFormat,
    /// Write the report to a file instead of stdout.
    #[arg(long)]
    output: Option<PathBuf>,
    /// Suppress human-readable status lines.
    #[arg(long)]
    quiet: bool,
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
        // 0 = no High/Critical findings.
        Ok(false) => ExitCode::SUCCESS,
        // 1 = High or Critical findings present (CI gate).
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

async fn scan(args: ScanArgs) -> Result<bool> {
    let started = Instant::now();
    let profile = args
        .profile
        .parse::<Profile>()
        .map_err(|error| anyhow::anyhow!(error))?;

    let config = ScanConfig {
        profile,
        target_paths: args.path.clone(),
        target_domains: args.domain.clone(),
        offline_only: args.offline,
    };

    let mut report = ScanReport::new(profile, String::new());
    let mut targets: Vec<String> = Vec::new();
    let host_only = config.target_paths.is_empty() && config.target_domains.is_empty();

    if host_only {
        let adapter = current_host_adapter();
        let platform = adapter.platform();
        merge(&mut report, adapter.audit(profile));
        targets.push(format!("host:{platform}"));
    }

    for path in &config.target_paths {
        if !path.is_dir() {
            anyhow::bail!("--path is not a directory: {}", path.display());
        }
        let root = path
            .canonicalize()
            .with_context(|| format!("cannot resolve {}", path.display()))?;
        merge(
            &mut report,
            audit_repo(&root, profile, &RepoAuditOptions::default()),
        );
        let ai_findings = ai_stack::scan_ai_configs(std::slice::from_ref(&root), profile);
        report.checks_run += 1;
        report.findings.extend(ai_findings);
        targets.push(format!("repo:{}", root.display()));
    }

    if !config.target_domains.is_empty() {
        if config.offline_only {
            anyhow::bail!("--offline cannot be combined with --domain");
        }
        if !profile.allows_network_probes() {
            anyhow::bail!("network probes require the starter profile or higher");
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

    Ok(report.has_at_or_above(Severity::High))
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
        if finding.auto_fixable {
            out.push_str("  fixable: yes\n");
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
    println!("Read-only check catalog (Spec 01 §4 taxonomy)");
    println!();
    println!(
        "OS-       os hygiene          OS-001 disk encryption, OS-002 firewall, OS-003/004 integrity,"
    );
    println!(
        "                             OS-005 updates, OS-006 login, OS-007 remote access, OS-008 DoH"
    );
    println!(
        "PERSIST-  persistence         PERSIST-001 unsigned/temp startup, PERSIST-002 remote-access tool,"
    );
    println!(
        "                             PERSIST-003 browser extension, PERSIST-004 hosts override"
    );
    println!(
        "NET-      local exposure      NET-001 local AI/dev port on 0.0.0.0, NET-002 wildcard listener"
    );
    println!("SECRET-   secrets at rest     SECRET-001 plaintext key, SECRET-002 argv secret");
    println!(
        "PQ-       crypto & PQ         PQ-001 SSH KEX/ACLs, PQ-002 TLS hybrid, PQ-003 downgrade,"
    );
    println!(
        "                             PQ-004 ECH, PQ-005/006 certificate expiry, PQ-007..010 weak crypto"
    );
    println!(
        "EDGE-     edge & TLS          EDGE-001 HSTS, EDGE-002 CSP, EDGE-003 baseline headers, EDGE-004 redirect"
    );
    println!(
        "DNS-      DNS security        DNS-001 DNSSEC, DNS-002 CAA, DNS-003 DMARC, DNS-004 SPF"
    );
    println!("MCP-      AI & MCP safety     MCP-001..009");
    println!("CODE-     static code         CODE-001..010");
    println!("FINOPS-   cost leaks          FINOPS-001..004");
}
