use std::path::Path;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use sec_kit_core::{
    AssetScorecard, FleetManifest, POLICY_FILENAME, PolicyConfig, ScanReport, Severity, presets,
};
use sec_kit_net_probes::{ProbeOptions, audit_domain};
use sec_kit_os_adapters::current as current_host_adapter;
use sec_kit_repo_audit::{RepoAuditOptions, ai_stack, audit_repo, sbom};
#[cfg(feature = "pdf")]
use sec_kit_report::pdf;
use sec_kit_report::{crosswalk, drift as drift_report, html, markdown, sarif};

use super::scan::render_text;
use super::{emit, load_brand, merge, parse_profile};
use crate::{
    CiGateArgs, FleetArgs, FleetOutputFormat, GuardCmd, PolicyCmd, ReportArgs, ReportFormat,
    SbomArgs, UpdateArgs, update,
};

/// `sec-kit update` — check for, or install, a verified release.
pub(crate) async fn update_cli(args: UpdateArgs) -> Result<bool> {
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

#[cfg(feature = "pdf")]
pub(crate) fn write_proof_pdf(before: &ScanReport, after: &ScanReport, path: &Path) -> Result<()> {
    let bytes = pdf::render_proof_pdf(before, after, &pdf::BrandConfig::default())?;
    std::fs::write(path, bytes)
        .with_context(|| format!("cannot write proof PDF to {}", path.display()))?;
    Ok(())
}

#[cfg(not(feature = "pdf"))]
pub(crate) fn write_proof_pdf(
    _before: &ScanReport,
    _after: &ScanReport,
    _path: &Path,
) -> Result<()> {
    bail!(
        "this build was compiled without PDF support; rebuild with `--features pdf` to use --proof-out"
    )
}

pub(crate) fn policy_cmd(action: PolicyCmd) -> Result<bool> {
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

pub(crate) fn report(args: ReportArgs) -> Result<bool> {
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

pub(crate) fn guard_cmd(action: GuardCmd) -> Result<bool> {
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

pub(crate) fn ci_gate_cmd(args: CiGateArgs) -> Result<bool> {
    let profile = parse_profile(&args.profile)?;
    let workflow = sec_kit_remediate::solutions::generate_github_actions_gate(profile);
    emit(&workflow, args.out.as_deref(), false)?;
    Ok(false)
}

pub(crate) async fn fleet_cmd(args: FleetArgs) -> Result<bool> {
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

pub(crate) fn sbom_cmd(args: SbomArgs) -> Result<bool> {
    let bom = sbom::generate_sbom(&args.path).map_err(|error| anyhow::anyhow!(error))?;
    let rendered = serde_json::to_string_pretty(&bom)?;
    emit(&rendered, args.out.as_deref(), false)?;
    Ok(false)
}
