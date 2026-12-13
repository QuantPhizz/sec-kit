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
use rmcp::model::{Implementation, ServerCapabilities, ServerConfig};
use rmcp::{ServerHandler, ServiceExt, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use sec_kit_core::{AuditRun, Finding, PolicyConfig, Profile, ScanReport, scrub};
use sec_kit_net_probes::{ProbeOptions, audit_domain, normalize_domain};
use sec_kit_os_adapters::current as current_host_adapter;
use sec_kit_remediate::{default_remediators, plan_all};
use sec_kit_repo_audit::{RepoAuditOptions, ai_stack};
use sec_kit_report::crosswalk;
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
    /// Auto-fixable rule ID (e.g., "PQ-001", "EDGE-001", "MCP-001", "MCP-002", "NET-002").
    pub rule_id: String,
    /// Optional local repository path to compute a live, read-only unified diff against real files.
    #[serde(default)]
    pub repo_path: Option<String>,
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
    report.findings = sec_kit_core::catalog::apply_all(crosswalk::apply_all(run.findings));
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
        let mut out = findings_report(profile, target, findings, started);
        for path in &paths {
            if let Ok(Some(policy)) = PolicyConfig::discover(path) {
                policy.apply_today(&mut out);
            }
        }
        out.sort();
        Self::json_result(&out.sanitized())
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
        let mut out = report(profile, canonical.display().to_string(), run, started);
        if let Ok(Some(policy)) = PolicyConfig::discover(&canonical) {
            policy.apply_today(&mut out);
        }
        out.sort();
        Self::json_result(&out.sanitized())
    }

    #[tool(
        description = "Preview a read-only unified diff for an auto-fixable rule ID (optionally computed live against a local repo_path). Never writes to disk."
    )]
    async fn preview_patch(
        &self,
        Parameters(params): Parameters<PreviewPatchParams>,
    ) -> ToolResult {
        if let Some(repo_path) = params.repo_path.as_deref() {
            let candidate = PathBuf::from(repo_path);
            let canonical = candidate
                .canonicalize()
                .map_err(|error| invalid_params(format!("repo_path is not accessible: {error}")))?;
            if !canonical.is_dir() {
                return Err(invalid_params("repo_path is not an existing directory"));
            }
            let mut findings = sec_kit_repo_audit::audit_repo(
                &canonical,
                Profile::Agency,
                &RepoAuditOptions::default(),
            )
            .findings;
            findings.extend(ai_stack::scan_ai_configs(
                std::slice::from_ref(&canonical),
                Profile::Agency,
            ));
            let matching: Vec<Finding> = findings
                .into_iter()
                .filter(|f| f.rule_id.eq_ignore_ascii_case(params.rule_id.trim()))
                .collect();
            let home = std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(PathBuf::from)
                .unwrap_or_else(|| canonical.clone());
            let remediators = default_remediators(&home, &canonical);
            let actions = plan_all(&remediators, &matching, Profile::Agency)
                .map_err(|error| invalid_params(error.to_string()))?;
            if !actions.is_empty() {
                return Self::json_result(&serde_json::json!({
                    "rule_id": params.rule_id.to_ascii_uppercase(),
                    "mode": "live-preview",
                    "actions": actions,
                }));
            }
        }
        let preview = sec_kit_remediate::preview_only(&params.rule_id)
            .map_err(|error| invalid_params(error.to_string()))?;
        Self::json_result(&preview)
    }
}

#[tool_handler]
impl ServerHandler for SecKitMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(
                Implementation::new("sec-kit", env!("CARGO_PKG_VERSION"))
                    .with_title("sec-kit Security & PQ Audit"),
            )
            .with_instructions(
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
    fn json_result_scrubs_every_new_provider_token_kind() {
        let tokens = vec![
            format!("{}{}", "sk-proj-", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"),
            format!("{}{}", "sk-ant-", "api03_AbCdEfGhIjKlMnOpQrStUvWx"),
            format!("{}{}", "ghp_", "AbCdEf1234567890GhIjKlMnOpQrStUv"),
            format!("{}{}", "github_pat_", "11ABCDEFG0123456789_abcdefghij"),
            format!("{}{}", "AKIA", "3X8K9P2M4Q7R5T1V"),
            format!("{}{}", "sk_live_", "51AbCdEfGhIjKlMnOpQrStUvWxYz1234"),
            format!("{}{}", "SG.", "AbCdEf1234567890GhIjKl."),
            format!("{}{}", "npm_", "aBcDeFgHiJkLmNoPqRsTuVwX"),
            format!("{}{}", "cf_", "AbCdEf1234567890GhIjKlMnOpQrStUvWxYz"),
        ];
        let value = serde_json::json!({
            "technical_detail": tokens.join(" "),
            "location": "/Users/alice/app/.env:3",
        });
        let text = SecKitMcpServer::json_result(&value).unwrap();
        for token in &tokens {
            assert!(!text.contains(token), "mcp output leaked {token}");
        }
        assert!(!text.contains("alice"));
    }

    #[test]
    fn preview_patch_is_read_only_and_covers_the_new_repo_remediators() {
        let workspace =
            std::env::temp_dir().join(format!("sec-kit-mcp-preview-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&workspace);
        let workflows = workspace.join(".github/workflows");
        std::fs::create_dir_all(&workflows).unwrap();
        let workflow = workflows.join("ci.yml");
        let original = "name: ci\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n";
        std::fs::write(&workflow, original).unwrap();

        let remediators = sec_kit_remediate::default_remediators(&workspace, &workspace);
        let ids: Vec<&str> = remediators.iter().map(|r| r.id()).collect();
        for expected in [
            "action-sha-pinning",
            "dockerfile-hardener",
            "tls-verify-fix",
            "config-permission-hardener",
            "gitignore-env-hardener",
        ] {
            assert!(
                ids.contains(&expected),
                "missing remediator {expected}: {ids:?}"
            );
        }

        let finding = Finding::new(
            "CI-001",
            "mutable tag",
            Severity::Medium,
            Domain::CodeSecurity,
        )
        .with_technical_detail("1 unpinned action(s): actions/checkout@v4")
        .with_location(".github/workflows/ci.yml:7")
        .auto_fixable();

        let actions = plan_all(
            &remediators,
            std::slice::from_ref(&finding),
            Profile::Agency,
        )
        .expect("planning should succeed");
        assert!(
            actions.iter().any(|a| a.action_id == "action-sha-pinning"),
            "preview_patch must surface the pinning diff: {actions:?}"
        );

        // The whole point: a preview never mutates the workspace.
        assert_eq!(
            std::fs::read_to_string(&workflow).unwrap(),
            original,
            "preview_patch must not write to disk"
        );

        let _ = std::fs::remove_dir_all(&workspace);
    }

    #[test]
    fn server_info_identifies_sec_kit() {
        let info = SecKitMcpServer::new().get_info();
        assert_eq!(info.server_info.name, "sec-kit");
        assert_eq!(info.server_info.version, env!("CARGO_PKG_VERSION"));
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

    #[test]
    fn report_applies_compliance_crosswalk_tags() {
        let mut run = AuditRun::new();
        run.checks_run = 1;
        run.findings.push(Finding::new(
            "INFRA-001",
            "Dockerfile runs as root",
            Severity::High,
            Domain::CodeSecurity,
        ));
        let out = report(
            Profile::Pro,
            "repo:demo".to_owned(),
            run,
            std::time::Instant::now(),
        );
        assert!(
            out.findings[0]
                .compliance_tags
                .contains(&"SOC2-CC6.1".to_owned()),
            "{:?}",
            out.findings[0].compliance_tags
        );
    }
}
