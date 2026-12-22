use std::path::{Path, PathBuf};
use std::time::Instant;

use sec_kit_core::{Finding, PolicyConfig, Profile, ScanReport};
use sec_kit_net_probes::{ProbeOptions, audit_domain, normalize_domain};
use sec_kit_os_adapters::current as current_host_adapter;
use sec_kit_repo_audit::{
    RepoAuditOptions, advisories, ai_stack, audit_repo, history as git_history,
};
use sec_kit_report::{crosswalk, history};

use super::types::{RunScanRequest, UiError};
use super::{canonical_dir, merge};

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

/// Internal unsanitized scan used solely by remediation planners/appliers so
/// local remediators (e.g. `StartupQuarantineRemediator`) see real paths
/// before outputs are scrubbed at the IPC return boundary.
///
/// Delegates to the shared pipeline so Desktop plans against exactly the same
/// finding set as CLI and MCP, including AI-stack configs and `.sec-kit.toml`
/// waivers.
pub(super) fn scan_for_remediation(
    profile: Profile,
    workspace: Option<&Path>,
) -> Result<ScanReport, UiError> {
    Ok(sec_kit_remediate::pipeline::remediation_scan(
        profile,
        workspace,
        sec_kit_remediate::pipeline::ScanSurface::Desktop,
        &sec_kit_remediate::pipeline::RemediationScanOptions::default(),
    ))
}

/// Rust-only OSV `querybatch` helper invoked only when the user opts into
/// `check_advisories` on `Starter+` profiles (never from WebView).
async fn query_osv_desktop(
    packages: &[advisories::AdvisoryPackage],
) -> anyhow::Result<Vec<advisories::AdvisoryMatch>> {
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
