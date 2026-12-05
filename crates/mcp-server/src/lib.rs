//! Strictly read-only MCP server (Spec 03).
//!
//! Invariants enforced here:
//! * exactly five inspection/diff-preview tools;
//! * no apply/undo/write/credential/exec tool exists;
//! * every response is sanitized through the core redaction boundary;
//! * all tracing goes to stderr so stdout stays pure JSON-RPC framing.

use std::path::PathBuf;

use anyhow::Result;
use rmcp::ErrorData as McpError;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{ServerCapabilities, ServerConfig};
use rmcp::{ServerHandler, ServiceExt, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use sec_kit_core::{AuditRun, Finding, Profile, ScanReport, scrub};
use sec_kit_net_probes::{ProbeOptions, audit_domain, normalize_domain};
use sec_kit_os_adapters::current as current_host_adapter;
use sec_kit_repo_audit::{RepoAuditOptions, ai_stack};
use serde::Deserialize;

/// The complete tool surface. Anything not listed here must not exist.
pub const TOOL_NAMES: &[&str] = &[
    "audit_host",
    "probe_edge",
    "audit_ai_stack",
    "scan_repo",
    "preview_patch",
];

/// Read-only audit server.
#[derive(Debug, Clone, Default)]
pub struct SecKitMcpServer;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AuditHostParams {
    /// Security tier profile: "family", "starter", "pro", or "agency".
    #[serde(default)]
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProbeEdgeParams {
    /// Target hostname or URL (e.g., "example.com").
    pub domain: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AuditAiStackParams {
    /// Security tier profile: "starter", "pro", or "agency".
    #[serde(default)]
    pub profile: Option<String>,
    /// Optional repository paths to also inspect for .cursor/mcp.json or .claude/settings.json.
    #[serde(default)]
    pub repo_paths: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScanRepoParams {
    /// Absolute or relative path to the local repository directory.
    pub repo_path: String,
    /// Security tier profile: "starter", "pro", or "agency".
    #[serde(default)]
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PreviewPatchParams {
    /// Auto-fixable rule ID (e.g., "PQ-001", "EDGE-001").
    pub rule_id: String,
}

/// Tool result type: JSON text on success, JSON-RPC error on bad input.
type ToolResult = std::result::Result<String, McpError>;

fn invalid_params(message: impl Into<String>) -> McpError {
    McpError::invalid_params(scrub(&message.into()).text, None)
}

impl SecKitMcpServer {
    pub fn new() -> Self {
        Self
    }

    fn json_result<T: serde::Serialize>(value: &T) -> ToolResult {
        let sanitized = serde_json::to_value(value)
            .map_err(|error| McpError::internal_error(scrub(&error.to_string()).text, None))?;
        serde_json::to_string_pretty(&sanitize_value(sanitized))
            .map_err(|error| McpError::internal_error(scrub(&error.to_string()).text, None))
    }
}

/// Recursively scrub every string in a JSON value.
fn sanitize_value(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::String(text) => serde_json::Value::String(scrub(&text).text),
        serde_json::Value::Array(values) => {
            serde_json::Value::Array(values.into_iter().map(sanitize_value).collect())
        }
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.into_iter()
                .map(|(key, value)| (key, sanitize_value(value)))
                .collect(),
        ),
        other => other,
    }
}

fn parse_profile(value: Option<&str>, default: Profile) -> std::result::Result<Profile, McpError> {
    match value {
        None => Ok(default),
        Some(value) => value
            .parse::<Profile>()
            .map_err(|error| invalid_params(error.to_string())),
    }
}

fn report(
    profile: Profile,
    target: String,
    run: AuditRun,
    started: std::time::Instant,
) -> ScanReport {
    let mut report = ScanReport::new(profile, target);
    report.findings = run.findings;
    report.checks_run = run.checks_run;
    report.checks_skipped = run.checks_skipped;
    report.errors = run.errors;
    report.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    report.sort();
    report.sanitized()
}

fn findings_report(
    profile: Profile,
    target: String,
    findings: Vec<Finding>,
    started: std::time::Instant,
) -> ScanReport {
    let mut run = AuditRun::new();
    run.checks_run = 1;
    run.findings = findings;
    report(profile, target, run, started)
}

#[tool_router]
impl SecKitMcpServer {
    #[tool(
        description = "Run a read-only local host security audit (disk encryption, firewall, persistence, local AI ports, SSH PQ KEX)."
    )]
    async fn audit_host(&self, Parameters(params): Parameters<AuditHostParams>) -> ToolResult {
        let profile = parse_profile(params.profile.as_deref(), Profile::Family)?;
        let started = std::time::Instant::now();
        let adapter = current_host_adapter();
        let target = format!("host:{}", adapter.platform());
        let run = adapter.audit(profile);
        Self::json_result(&report(profile, target, run, started))
    }

    #[tool(
        description = "Probe a live domain for Post-Quantum TLS 1.3 (X25519MLKEM768), TLS 1.2 downgrade, HSTS, CSP, DNSSEC, CAA, DMARC, SPF, and ECH."
    )]
    async fn probe_edge(&self, Parameters(params): Parameters<ProbeEdgeParams>) -> ToolResult {
        let domain =
            normalize_domain(&params.domain).map_err(|error| invalid_params(error.to_string()))?;
        let started = std::time::Instant::now();
        let run = audit_domain(&domain, Profile::Pro, &ProbeOptions::default()).await;
        Self::json_result(&report(Profile::Pro, domain, run, started))
    }

    #[tool(
        description = "Audit standard Claude Desktop, Claude Code, and Cursor MCP/hook configurations for unpinned remote packages, env-var hook injection, and over-scoped roots."
    )]
    async fn audit_ai_stack(
        &self,
        Parameters(params): Parameters<AuditAiStackParams>,
    ) -> ToolResult {
        let profile = parse_profile(params.profile.as_deref(), Profile::Starter)?;
        let started = std::time::Instant::now();

        let mut paths = Vec::new();
        for path in &params.repo_paths {
            let candidate = PathBuf::from(path);
            let canonical = candidate
                .canonicalize()
                .map_err(|error| invalid_params(format!("repo_path is not accessible: {error}")))?;
            if !canonical.is_dir() {
                return Err(invalid_params("repo_path is not an existing directory"));
            }
            paths.push(canonical);
        }

        let findings = ai_stack::scan_ai_configs(&paths, profile);
        let target = if params.repo_paths.is_empty() {
            "ai-stack:standard".to_owned()
        } else {
            format!("ai-stack:{}", params.repo_paths.join(","))
        };
        Self::json_result(&findings_report(profile, target, findings, started))
    }

    #[tool(
        description = "Run a read-only static security and FinOps audit on a local repository directory."
    )]
    async fn scan_repo(&self, Parameters(params): Parameters<ScanRepoParams>) -> ToolResult {
        let profile = parse_profile(params.profile.as_deref(), Profile::Starter)?;
        if !profile.includes(Profile::Starter) {
            return Err(invalid_params(
                "scan_repo requires the starter profile or higher",
            ));
        }

        let path = PathBuf::from(&params.repo_path);
        if !path.is_dir() {
            return Err(invalid_params(format!(
                "repo_path is not an existing directory: {}",
                params.repo_path
            )));
        }
        let canonical = path
            .canonicalize()
            .map_err(|error| invalid_params(format!("repo_path is not accessible: {error}")))?;

        let started = std::time::Instant::now();
        let run = sec_kit_repo_audit::audit_repo(&canonical, profile, &RepoAuditOptions::default());
        Self::json_result(&report(
            profile,
            canonical.display().to_string(),
            run,
            started,
        ))
    }

    #[tool(
        description = "Preview a read-only unified diff template for an auto-fixable rule ID. Never writes to disk."
    )]
    async fn preview_patch(
        &self,
        Parameters(params): Parameters<PreviewPatchParams>,
    ) -> ToolResult {
        let preview = match params.rule_id.as_str() {
            "PQ-001" => serde_json::json!({
                "rule_id": "PQ-001",
                "read_only_preview": true,
                "target": "~/.ssh/config",
                "suggested_block": "Host *\n  KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n  HashKnownHosts yes\n  AddKeysToAgent yes\n"
            }),
            "EDGE-001" => serde_json::json!({
                "rule_id": "EDGE-001",
                "read_only_preview": true,
                "header": "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload"
            }),
            other => serde_json::json!({
                "rule_id": scrub(other).text,
                "read_only_preview": true,
                "note": "Automated diff templates for additional rules ship in Milestone 2 (crates/remediate)."
            }),
        };
        Self::json_result(&preview)
    }
}

#[tool_handler]
impl ServerHandler for SecKitMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "sec-kit read-only security audit server. Use these tools to inspect host hygiene, Post-Quantum TLS/DNS posture, AI/MCP configs, and repositories. It never modifies files or OS settings; patching requires explicit human approval via the CLI.",
        )
    }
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
    let service = SecKitMcpServer::new()
        .serve(rmcp::transport::stdio())
        .await?;
    service.waiting().await?;
    tracing::info!("sec-kit MCP server stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_kit_core::{Domain, Severity};

    #[test]
    fn surface_is_exactly_the_five_spec_tools() {
        let expected = [
            "audit_host",
            "probe_edge",
            "audit_ai_stack",
            "scan_repo",
            "preview_patch",
        ];
        assert_eq!(TOOL_NAMES, expected);
        for name in TOOL_NAMES {
            for forbidden in [
                "apply",
                "undo",
                "write",
                "remediate",
                "exec",
                "delete",
                "install",
            ] {
                assert!(
                    !name.contains(forbidden),
                    "read-only surface violated by {name}"
                );
            }
        }
    }

    #[test]
    fn report_builder_sanitizes_and_sorts() {
        let mut run = AuditRun::new();
        run.checks_run = 3;
        run.findings.push(
            Finding::new("B-1", "b", Severity::Low, Domain::EdgeAndTls)
                .with_technical_detail("token=sk-proj-abcdefghijklmnopqrstuvwxyz"),
        );
        run.findings.push(Finding::new(
            "A-1",
            "a",
            Severity::Critical,
            Domain::CryptoAndPq,
        ));
        run.errors.push("failed for /Users/alice/app".to_owned());

        let report = report(
            Profile::Starter,
            "host".to_owned(),
            run,
            std::time::Instant::now(),
        );
        assert_eq!(report.findings[0].rule_id, "A-1");
        assert!(!format!("{report:?}").contains("sk-proj-"));
        assert!(!format!("{report:?}").contains("alice"));
    }

    #[test]
    fn json_result_scrubs_every_string() {
        let value = serde_json::json!({
            "note": "failed at /Users/bob/.ssh/id_ed25519",
            "nested": ["api_key=sk-proj-abcdefghijklmnopqrstuvwxyz"]
        });
        let text = SecKitMcpServer::json_result(&value).unwrap();
        assert!(!text.contains("bob"));
        assert!(!text.contains("sk-proj-"));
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
