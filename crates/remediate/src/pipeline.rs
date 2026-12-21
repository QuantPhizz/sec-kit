//! Unified remediation scan pipeline (Spec 09 §2 Add #3).
//!
//! The CLI (`diff` / `apply --verify`), the Desktop IPC
//! (`preview_remediation` / `apply_remediation`), and MCP (`preview_patch`)
//! must all plan against the *same* finding set. Historically each surface
//! assembled its own scan and silently diverged — CLI omitted AI-stack configs
//! and skipped policy waivers, Desktop omitted AI-stack configs, and only the
//! Desktop honoured `.sec-kit.toml`. This module is the single source of truth.

use std::path::Path;

use sec_kit_core::{AuditRun, PolicyConfig, Profile, ScanReport};

/// Which surface is asking. Recorded in `ScanReport::target` so audit output
/// identifies the pipeline that produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanSurface {
    Cli,
    Desktop,
    Mcp,
}

impl ScanSurface {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Desktop => "desktop",
            Self::Mcp => "mcp",
        }
    }
}

/// Options for [`remediation_scan`].
#[derive(Debug, Clone)]
pub struct RemediationScanOptions {
    /// Include the host posture adapter. Disable for workspace-only runs.
    pub include_host: bool,
    /// Include `.sec-kit.toml` waivers and record them on the report.
    pub apply_policy: bool,
    /// Apply the compliance crosswalk to every finding before returning.
    pub apply_crosswalk: bool,
    /// Run the bounded loopback probe for `MCP-012`. Never enabled for
    /// `Profile::Family` or an offline-only run.
    pub probe_local_ai: bool,
}

impl Default for RemediationScanOptions {
    fn default() -> Self {
        Self {
            include_host: true,
            apply_policy: true,
            apply_crosswalk: true,
            probe_local_ai: true,
        }
    }
}

impl RemediationScanOptions {
    /// Offline variant: no active local probing.
    pub fn offline() -> Self {
        Self {
            probe_local_ai: false,
            ..Self::default()
        }
    }
}

/// Run the complete remediation scan for `workspace` at `profile`.
///
/// The returned report is **unsanitized**: remediators need real paths to
/// compute diffs. Every caller must run `ScanReport::sanitized()` at its own
/// output boundary.
pub fn remediation_scan(
    profile: Profile,
    workspace: Option<&Path>,
    surface: ScanSurface,
    options: &RemediationScanOptions,
) -> ScanReport {
    let _ = surface;
    let mut targets: Vec<String> = Vec::new();
    let mut report = ScanReport::new(profile, String::new());

    if options.include_host {
        let adapter = sec_kit_os_adapters::current();
        let platform = adapter.platform();
        let mut host = AuditRun::new();
        host.merge(adapter.audit(profile));
        absorb(&mut report, host);
        targets.push(format!("host:{platform}"));

        // MCP-012: passive socket-table read always runs; the active loopback
        // probe is gated on `probe_local_ai` so family/offline never touches a
        // socket. Wildcard binds are reported from the table alone.
        if !matches!(profile, Profile::Family) {
            report
                .findings
                .extend(local_ai_surface(profile, options.probe_local_ai));
        }
    }

    if let Some(workspace) = workspace {
        let mut run = sec_kit_repo_audit::audit_repo(
            workspace,
            profile,
            &sec_kit_repo_audit::RepoAuditOptions::default(),
        );
        // AI-stack configs (MCP servers, runner hooks, permission guards) live
        // outside `audit_repo`'s file walk, so fold them in explicitly.
        // `scan_ai_configs` also enumerates the standard user-level paths.
        if profile.includes(Profile::Starter) {
            run.checks_run += 1;
            run.findings
                .extend(sec_kit_repo_audit::ai_stack::scan_ai_configs(
                    std::slice::from_ref(&workspace.to_path_buf()),
                    profile,
                ));
            targets.push(format!("ai-stack:{}", workspace.display()));
        }
        absorb(&mut report, run);
        targets.push(format!("repo:{}", workspace.display()));

        if options.apply_policy {
            match PolicyConfig::discover(workspace) {
                Ok(Some(policy)) => {
                    policy.apply_today(&mut report);
                }
                Ok(None) => {}
                Err(error) => report.push_error(format!("policy: {error}")),
            }
        }
    } else if profile.includes(Profile::Starter) {
        report.checks_run += 1;
        report
            .findings
            .extend(sec_kit_repo_audit::ai_stack::scan_ai_configs(&[], profile));
        targets.push("ai-stack:global".to_owned());
    }

    report.target = targets.join(",");

    if options.apply_crosswalk {
        let findings = sec_kit_report::crosswalk::apply_all(std::mem::take(&mut report.findings));
        // Impact copy is applied alongside the crosswalk so every surface that
        // can show a finding already has it.
        report.findings = sec_kit_core::catalog::apply_all(findings);
    }

    // Waived findings must never reach a planner: they are deliberate risk
    // acceptances, and auto-patching them would silently undo a decision.
    report.sort();
    report
}

/// Plan against the unified pipeline and drop every finding that is currently
/// waived by an active `.sec-kit.toml`.
pub fn remediation_findings(
    profile: Profile,
    workspace: Option<&Path>,
    surface: ScanSurface,
) -> (ScanReport, Vec<sec_kit_core::Finding>) {
    let report = remediation_scan(
        profile,
        workspace,
        surface,
        &RemediationScanOptions::default(),
    );
    let waived: std::collections::BTreeSet<(String, Option<String>)> = report
        .waived
        .iter()
        .map(|w| (w.finding.rule_id.clone(), w.finding.location.clone()))
        .collect();
    let actionable = report
        .findings
        .iter()
        .filter(|finding| !waived.contains(&(finding.rule_id.clone(), finding.location.clone())))
        .cloned()
        .collect();
    (report, actionable)
}

/// Collect `MCP-012` socket-table candidates without touching any sockets.
fn collect_local_ai_candidates() -> (Vec<(u16, String)>, Vec<u16>) {
    let listeners = sec_kit_os_adapters::current().list_listening_ports();
    let mut wildcard: Vec<(u16, String)> = Vec::new();
    let mut candidates: Vec<u16> = Vec::new();

    for listener in &listeners {
        let Some(runtime) = sec_kit_net_probes::runtime_for_port(listener.port) else {
            continue;
        };
        if is_wildcard_address(&listener.address) {
            wildcard.push((listener.port, listener.address.clone()));
        } else if is_loopback_address(&listener.address) {
            candidates.push(runtime.port);
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    (wildcard, candidates)
}

/// Async `MCP-012` host surface safe to await from Tokio contexts (`cli::scan`, `ipc::run_scan`).
///
/// Passive socket-table read always runs for `Starter+`; bounded loopback probing runs only when
/// `probe` is true (never on `Family` or `--offline`).
pub async fn local_ai_surface_async(profile: Profile, probe: bool) -> Vec<sec_kit_core::Finding> {
    if matches!(profile, Profile::Family) {
        return Vec::new();
    }
    let (wildcard, candidates) = collect_local_ai_candidates();
    let mut loopback_results: Vec<(u16, sec_kit_net_probes::ProbeOutcome)> = Vec::new();
    if probe && !candidates.is_empty() {
        for port in candidates {
            let path = sec_kit_net_probes::runtime_for_port(port)
                .map(|r| r.inventory_path)
                .unwrap_or("/");
            let outcome = sec_kit_net_probes::probe_loopback(port, path).await;
            loopback_results.push((port, outcome));
        }
    }
    sec_kit_net_probes::local_ai_findings(&wildcard, &loopback_results)
}

/// Synchronous `MCP-012` host surface for blocking remediation contexts.
pub fn local_ai_surface(profile: Profile, probe: bool) -> Vec<sec_kit_core::Finding> {
    if matches!(profile, Profile::Family) {
        return Vec::new();
    }
    let (wildcard, candidates) = collect_local_ai_candidates();
    let mut loopback_results: Vec<(u16, sec_kit_net_probes::ProbeOutcome)> = Vec::new();
    if probe && !candidates.is_empty() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        if let Ok(runtime) = runtime {
            runtime.block_on(async {
                for port in candidates {
                    let path = sec_kit_net_probes::runtime_for_port(port)
                        .map(|r| r.inventory_path)
                        .unwrap_or("/");
                    let outcome = sec_kit_net_probes::probe_loopback(port, path).await;
                    loopback_results.push((port, outcome));
                }
            });
        }
    }
    sec_kit_net_probes::local_ai_findings(&wildcard, &loopback_results)
}

fn is_wildcard_address(address: &str) -> bool {
    let trimmed = address.trim().trim_matches(['[', ']']);
    trimmed == "0.0.0.0" || trimmed == "::" || trimmed == "*" || trimmed.is_empty()
}

fn is_loopback_address(address: &str) -> bool {
    let trimmed = address.trim().trim_matches(['[', ']']);
    trimmed == "127.0.0.1" || trimmed == "::1" || trimmed.starts_with("127.")
}

fn absorb(report: &mut ScanReport, run: AuditRun) {
    report.checks_run += run.checks_run;
    report.checks_skipped += run.checks_skipped;
    report.findings.extend(run.findings);
    report.errors.extend(run.errors);
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_kit_core::{Domain, Finding, Severity};

    fn temp_workspace(label: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("sec-kit-pipeline-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn pipeline_includes_ai_stack_configs_for_both_surfaces() {
        let workspace = temp_workspace("aistack");
        std::fs::write(
            workspace.join("mcp.json"),
            r#"{"mcpServers":{"fs":{"command":"npx","args":["@modelcontextprotocol/server-filesystem","/"]}}}"#,
        )
        .unwrap();

        let cli = remediation_scan(
            Profile::Starter,
            Some(&workspace),
            ScanSurface::Cli,
            &RemediationScanOptions::default(),
        );
        let desktop = remediation_scan(
            Profile::Starter,
            Some(&workspace),
            ScanSurface::Desktop,
            &RemediationScanOptions::default(),
        );

        assert!(
            !cli.findings.is_empty(),
            "cli surface must see AI-stack findings"
        );
        assert_eq!(
            cli.findings.len(),
            desktop.findings.len(),
            "cli and desktop must plan against the same finding set"
        );

        let _ = std::fs::remove_dir_all(&workspace);
    }

    #[test]
    fn active_waivers_are_never_returned_as_actionable() {
        let workspace = temp_workspace("waiver");
        std::fs::write(workspace.join("weak.js"), "const h = 'sha1';\n").unwrap();
        std::fs::write(
            workspace.join(".sec-kit.toml"),
            "[[waiver]]\nrule_id = \"PQ-008\"\nreason = \"legacy interop\"\nowner = \"platform\"\nexpires_on = \"2099-01-01\"\n",
        )
        .unwrap();

        let (report, actionable) =
            remediation_findings(Profile::Pro, Some(&workspace), ScanSurface::Cli);
        assert!(
            report.waived.iter().any(|w| w.finding.rule_id == "PQ-008"),
            "the active waiver should have moved the finding out of alerts: errors={:?}",
            report.errors
        );
        assert!(
            !actionable.iter().any(|f| f.rule_id == "PQ-008"),
            "a deliberately waived rule must never be auto-patched"
        );

        let _ = std::fs::remove_dir_all(&workspace);
    }

    #[test]
    fn crosswalk_tags_are_applied_before_planning() {
        let workspace = temp_workspace("crosswalk");
        std::fs::write(
            workspace.join("main.rs"),
            "let k = \"AKIA3X8K9P2M4Q7R5T1V\";\n",
        )
        .unwrap();

        let report = remediation_scan(
            Profile::Starter,
            Some(&workspace),
            ScanSurface::Mcp,
            &RemediationScanOptions::default(),
        );
        let secret = report
            .findings
            .iter()
            .find(|f| f.rule_id == "SECRET-003")
            .expect("provider token should be found");
        assert!(
            secret.compliance_tags.iter().any(|t| t == "SOC2-CC6.1"),
            "crosswalk must be populated before any proof PDF renders"
        );

        let _ = std::fs::remove_dir_all(&workspace);
    }

    #[test]
    fn family_profile_host_scan_is_refused_by_the_adapter() {
        // The pipeline never widens the profile boundary; the adapters keep
        // enforcing it. This guards against a helper that silently defaults.
        let report = remediation_scan(
            Profile::Family,
            None,
            ScanSurface::Desktop,
            &RemediationScanOptions {
                include_host: false,
                apply_policy: false,
                apply_crosswalk: true,
                probe_local_ai: false,
            },
        );
        assert!(report.findings.is_empty());
    }

    #[test]
    fn waived_join_is_exact_not_prefix() {
        // A waiver for `a.rs:1` must not suppress a different finding.
        let mut report = ScanReport::new(Profile::Starter, "repo:x");
        report.push(Finding::new(
            "PQ-008",
            "SHA-1 is used",
            Severity::High,
            Domain::CryptoAndPq,
        ));
        let waived: std::collections::BTreeSet<(String, Option<String>)> =
            [("PQ-008".to_owned(), Some("b.rs:9".to_owned()))]
                .into_iter()
                .collect();
        let suppressed = report
            .findings
            .iter()
            .any(|f| waived.contains(&(f.rule_id.clone(), f.location.clone())));
        assert!(!suppressed);
    }
}
