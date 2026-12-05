//! Strictly read-only MCP server.
//!
//! Invariants enforced here:
//! * only inspection and report tools are exposed; no apply/undo/write/exec;
//! * every response is sanitized through the core redaction boundary;
//! * all tracing is written to stderr so stdout stays pure JSON-RPC framing.

use std::path::PathBuf;
use std::time::Instant;

use anyhow::Result;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{ServerCapabilities, ServerConfig};
use rmcp::{ServerHandler, ServiceExt, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use sec_kit_core::{AuditRun, Profile, ScanReport, scrub};
use sec_kit_net_probes::{ProbeOptions, audit_domain, normalize_domain};
use sec_kit_os_adapters::current as current_host_adapter;
use sec_kit_repo_audit::RepoAuditOptions;
use serde::Deserialize;

/// The complete tool surface. Anything not listed here must not exist.
pub const TOOL_NAMES: &[&str] = &["host_audit", "repo_audit", "audit_domain"];

/// Read-only audit server.
#[derive(Debug, Clone, Default)]
pub struct SecKitServer;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct HostAuditRequest {
    /// Profile tier: family, starter, pro, or agency. Defaults to family.
    #[serde(default)]
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RepoAuditRequest {
    /// Directory to audit. Defaults to the current working directory.
    #[serde(default)]
    pub path: Option<String>,
    /// Profile tier: starter, pro, or agency. Defaults to starter.
    #[serde(default)]
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DomainAuditRequest {
    /// Fully qualified hostname, without a path.
    pub domain: String,
}

impl SecKitServer {
    pub fn new() -> Self {
        Self
    }
}

#[tool_router]
impl SecKitServer {
    #[tool(
        description = "Run read-only host hardening checks (disk encryption, firewall, SIP, updates, listeners)."
    )]
    async fn host_audit(
        &self,
        Parameters(request): Parameters<HostAuditRequest>,
    ) -> std::result::Result<String, String> {
        let profile = parse_profile(request.profile.as_deref(), Profile::Family)?;
        let started = Instant::now();
        let adapter = current_host_adapter();
        let platform = adapter.platform().to_owned();
        let run = adapter.audit(profile);
        Ok(json_report(build_report(
            profile,
            format!("host:{platform}"),
            run,
            started,
        )))
    }

    #[tool(
        description = "Run a read-only audit of AI/MCP configuration, secrets, weak crypto, auth, and sandbox settings in a repository."
    )]
    async fn repo_audit(
        &self,
        Parameters(request): Parameters<RepoAuditRequest>,
    ) -> std::result::Result<String, String> {
        let profile = parse_profile(request.profile.as_deref(), Profile::Starter)?;
        if !profile.includes(Profile::Starter) {
            return Err(tool_error(
                "repository audit requires the starter profile or higher",
            ));
        }
        let path = resolve_path(request.path.as_deref())?;
        let target = path.display().to_string();
        let started = Instant::now();
        let run = sec_kit_repo_audit::audit_repo(&path, profile, &RepoAuditOptions::default());
        Ok(json_report(build_report(profile, target, run, started)))
    }

    #[tool(
        description = "Probe a hostname for post-quantum TLS readiness, HTTPS security headers, and DNS hygiene (DNSSEC, CAA, SPF, DMARC, ECH)."
    )]
    async fn audit_domain(
        &self,
        Parameters(request): Parameters<DomainAuditRequest>,
    ) -> std::result::Result<String, String> {
        let domain =
            normalize_domain(&request.domain).map_err(|error| tool_error(&error.to_string()))?;
        let profile = Profile::Pro;
        let started = Instant::now();
        let run = audit_domain(&domain, profile, &ProbeOptions::default()).await;
        Ok(json_report(build_report(profile, domain, run, started)))
    }
}

#[tool_handler]
impl ServerHandler for SecKitServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "sec-kit is a read-only security audit server. It never writes files, changes configuration, or executes remediation. All output is sanitized before it leaves the process.",
        )
    }
}

fn parse_profile(value: Option<&str>, default: Profile) -> std::result::Result<Profile, String> {
    match value {
        None => Ok(default),
        Some(value) => value
            .parse::<Profile>()
            .map_err(|error| tool_error(&error.to_string())),
    }
}

fn resolve_path(value: Option<&str>) -> std::result::Result<PathBuf, String> {
    let path = match value {
        Some(value) => PathBuf::from(value),
        None => std::env::current_dir().map_err(|error| tool_error(&error.to_string()))?,
    };
    let canonical = path
        .canonicalize()
        .map_err(|error| tool_error(&format!("cannot resolve {}: {error}", path.display())))?;
    if !canonical.is_dir() {
        return Err(tool_error("path must be a directory"));
    }
    Ok(canonical)
}

fn build_report(profile: Profile, target: String, run: AuditRun, started: Instant) -> ScanReport {
    let mut report = ScanReport::new(profile, target);
    report.findings = run.findings;
    report.checks_run = run.checks_run;
    report.checks_skipped = run.checks_skipped;
    report.errors = run.errors;
    report.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    report.sort();
    // Redaction boundary: nothing leaves this module unsanitized.
    report.sanitized()
}

fn json_report(report: ScanReport) -> String {
    serde_json::to_string_pretty(&report).unwrap_or_else(|_| {
        r#"{"schema_version":"1.0","findings":[],"errors":["report serialization failed"]}"#
            .to_owned()
    })
}

fn tool_error(message: &str) -> String {
    scrub(message).text
}

/// Configure tracing with a stderr-only writer.
pub fn init_stderr_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("sec_kit=info,warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_target(true)
        .try_init();
}

/// Serve MCP over stdio until the peer disconnects.
pub async fn serve_stdio() -> Result<()> {
    init_stderr_tracing();
    tracing::info!("sec-kit MCP server starting (read-only surface)");
    let service = SecKitServer::new().serve(rmcp::transport::stdio()).await?;
    service.waiting().await?;
    tracing::info!("sec-kit MCP server stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surface_contains_no_mutation_tools() {
        for name in TOOL_NAMES {
            assert!(
                !name.contains("apply")
                    && !name.contains("undo")
                    && !name.contains("write")
                    && !name.contains("exec")
                    && !name.contains("remediate"),
                "read-only surface violated by {name}"
            );
        }
        assert_eq!(TOOL_NAMES.len(), 3);
    }

    #[test]
    fn report_builder_sanitizes_and_sorts() {
        use sec_kit_core::{Category, Finding, Severity};

        let mut run = AuditRun::new();
        run.checks_run = 3;
        run.findings.push(
            Finding::new("B", "b", Severity::Low, Category::Network)
                .with_evidence("token=sk-proj-abcdefghijklmnopqrstuvwxyz"),
        );
        run.findings.push(Finding::new(
            "A",
            "a",
            Severity::Critical,
            Category::Cryptography,
        ));
        run.errors.push("failed for /Users/alice/app".to_owned());

        let report = build_report(Profile::Starter, "host".to_owned(), run, Instant::now());
        assert_eq!(report.findings[0].id, "A");
        assert!(!format!("{report:?}").contains("sk-proj-"));
        assert!(!format!("{report:?}").contains("alice"));
    }

    #[test]
    fn profile_parsing_defaults_and_rejects() {
        assert_eq!(
            parse_profile(None, Profile::Family).unwrap(),
            Profile::Family
        );
        assert!(parse_profile(Some("agency"), Profile::Family).is_ok());
        assert!(parse_profile(Some("root"), Profile::Family).is_err());
    }
}
