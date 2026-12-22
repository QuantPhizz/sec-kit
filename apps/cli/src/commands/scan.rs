use std::time::Instant;

use anyhow::{Context, Result, bail};
use sec_kit_core::{PolicyConfig, Profile, ScanConfig, ScanReport, Severity};
use sec_kit_net_probes::{ProbeOptions, audit_domain};
use sec_kit_os_adapters::current as current_host_adapter;
use sec_kit_repo_audit::{
    RepoAuditOptions, advisories, ai_stack, audit_repo, history as git_history,
};
use sec_kit_report::{crosswalk, drift as drift_report, grade_for, html, markdown, sarif};

use super::{brand_config, emit, merge, parse_profile};
use crate::{OutputFormat, ScanArgs};

pub(crate) async fn scan(args: ScanArgs) -> Result<bool> {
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

/// Append a compact posture table to `$GITHUB_STEP_SUMMARY` when running in
/// GitHub Actions. Silently does nothing elsewhere.
pub(crate) fn write_github_step_summary(report: &ScanReport) {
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

pub(crate) fn render_drift(drift: &drift_report::DriftReport) -> String {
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

pub(crate) fn render_text(report: &ScanReport) -> String {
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
pub(crate) fn checks_report() -> String {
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

pub(crate) fn print_checks() {
    print!("{}", checks_report());
}

/// Post one batched `querybatch` to OSV. Only ever called behind an explicit
/// `--check-advisories` flag.
pub(crate) async fn query_osv(
    packages: &[advisories::AdvisoryPackage],
) -> Result<Vec<advisories::AdvisoryMatch>> {
    let mut matches = Vec::new();
    for chunk in packages.chunks(advisories::MAX_BATCH) {
        let body = advisories::batch_request(chunk);
        let value = sec_kit_net_probes::osv::query_batch(&body)
            .await
            .map_err(anyhow::Error::msg)?;
        matches.extend(advisories::parse_osv_response(chunk, &value));
    }
    Ok(matches)
}
