# 03 — Milestone 1: Read-Only MCP Server & Claude Desktop `.mcpb` Spec

**Document Series:** `sec-kit` Golden Specifications (Sequential)  
**Milestone:** 1 of 3 (AI Agent & Claude Desktop Integration)  
**SDK:** Official Rust MCP SDK (`rmcp` over `stdio`)  
**Packaging:** Native `.mcpb` (MCP Bundle) — zero Node.js runtime dependency

---

## 1. Security & Trust Boundary

The MCP server (`sec-kit mcp serve`) turns `sec-kit` into a **verified ground-truth oracle** for Cursor, Claude Code, Codex, and Claude Desktop. Instead of letting an LLM guess shell commands or freehand security configs, the agent calls deterministic Rust tools.

### Hard Security Invariants
1. **Strictly Read-Only & Diff-Only:** The MCP server **never** modifies files, OS settings, SSH configs, or DNS records. Mutating actions are intentionally excluded from the MCP surface and require explicit human approval via CLI (`sec-kit apply`, Milestone 2) or Desktop GUI (Milestone 3).
2. **`stdout` JSON-RPC Purity:** `tracing_subscriber` is locked to `std::io::stderr` in `apps/cli/src/main.rs`. Nothing outside `rmcp`'s transport layer may write to `stdout`.
3. **Automatic Redaction:** Every tool returns serialized `Vec<Finding>` or `ScanReport` structs that have already passed through `sec_core::redact::scrub_sensitive()`.
4. **Path Containment:** `scan_repo` validates that the requested path exists and is a directory before scanning; it never executes repo scripts or hooks.

---

## 2. Advertised MCP Tool Catalog

| Tool Name | Read-Only | Backing Engine | Purpose |
| :--- | :--- | :--- | :--- |
| `audit_host` | Yes | `sec_os::audit::HostAuditSuite` | Runs standard OS hygiene, persistence, `argv` leak, local AI port, and SSH PQ KEX checks for the requested `profile`. |
| `probe_edge` | Yes | `sec_net::audit_single_domain` | Probes a live domain for TLS 1.3 `X25519MLKEM768`, TLS 1.2 downgrade, HSTS, CSP, DNSSEC, CAA, DMARC, SPF, and ECH. |
| `audit_ai_stack` | Yes | `sec_repo::ai_stack::scan_ai_configs` | Inspects standard Claude Desktop, Claude Code, and Cursor MCP/hook configs for unpinned `npx -y`/`uvx`, env-var hooks, and over-scoped roots. |
| `scan_repo` | Yes | `sec_repo::RepoAuditSuite` | Scans a local repository for plaintext `.env` keys, non-constant-time comparisons, weak PRNGs, `NaN`/`Inf` float bypasses, and FinOps cost leaks. |
| `preview_patch` | Yes (Diff-only) | `sec_remediate` | Returns a unified diff preview for an auto-fixable rule ID (e.g., `PQ-001` SSH config) without writing to disk. |

---

## 3. `crates/mcp-server` Implementation

### 3.1 `crates/mcp-server/Cargo.toml`

```toml
[package]
name = "sec-mcp"
version.workspace = true
edition.workspace = true
rust-version.workspace = true

[dependencies]
anyhow.workspace = true
rmcp = { version = "0.1", features = ["server", "transport-io"] }
schemars.workspace = true
sec-core.workspace = true
sec-net.workspace = true
sec-os.workspace = true
sec-remediate.workspace = true
sec-repo.workspace = true
serde.workspace = true
serde_json.workspace = true
tokio.workspace = true
tracing.workspace = true
```

*(Note: Pin `rmcp` to the latest stable release via `cargo add rmcp --features server,transport-io` when initializing the workspace.)*

### 3.2 `crates/mcp-server/src/lib.rs`

```rust
use anyhow::Result;
use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Content, Implementation, ServerCapabilities, ServerInfo},
    tool, tool_handler, tool_router, ErrorData as McpError, ServerHandler, ServiceExt,
};
use schemars::JsonSchema;
use sec_core::profile::Profile;
use sec_core::{AuditCheck, ScanConfig};
use sec_net::audit_single_domain;
use sec_os::audit::HostAuditSuite;
use sec_repo::{ai_stack, RepoAuditSuite};
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AuditHostParams {
    /// Security tier profile: "family", "starter", "pro", or "agency"
    pub profile: Profile,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProbeEdgeParams {
    /// Target hostname or URL (e.g., "example.com")
    pub domain: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AuditAiStackParams {
    /// Security tier profile: "starter", "pro", or "agency"
    pub profile: Profile,
    /// Optional repository paths to also inspect for .cursor/mcp.json or .claude/settings.json
    #[serde(default)]
    pub repo_paths: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScanRepoParams {
    /// Absolute or relative path to the local repository directory
    pub repo_path: String,
    /// Security tier profile: "starter", "pro", or "agency"
    pub profile: Profile,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PreviewPatchParams {
    /// Auto-fixable rule ID (e.g., "PQ-001", "EDGE-001")
    pub rule_id: String,
}

#[derive(Clone)]
pub struct SecKitMcpServer {
    tool_router: ToolRouter<Self>,
}

impl SecKitMcpServer {
    pub fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }

    fn json_result<T: serde::Serialize>(val: &T) -> Result<CallToolResult, McpError> {
        let text = serde_json::to_string_pretty(val)
            .map_err(|e| McpError::internal_error(format!("serialization error: {e}"), None))?;
        Ok(CallToolResult::success(vec![Content::text(text)]))
    }
}

#[tool_router]
impl SecKitMcpServer {
    #[tool(description = "Run a read-only local host security audit (disk encryption, firewall, persistence, local AI ports, SSH PQ KEX).")]
    async fn audit_host(
        &self,
        Parameters(params): Parameters<AuditHostParams>,
    ) -> Result<CallToolResult, McpError> {
        let cfg = ScanConfig {
            profile: params.profile,
            target_paths: vec![],
            target_domains: vec![],
            offline_only: true,
        };
        let findings = HostAuditSuite
            .run(&cfg)
            .await
            .map_err(|e| McpError::internal_error(format!("host audit failed: {e}"), None))?;
        Self::json_result(&findings)
    }

    #[tool(description = "Probe a live domain for Post-Quantum TLS 1.3 (X25519MLKEM768), TLS 1.2 downgrade, HSTS, CSP, DNSSEC, CAA, DMARC, SPF, and ECH.")]
    async fn probe_edge(
        &self,
        Parameters(params): Parameters<ProbeEdgeParams>,
    ) -> Result<CallToolResult, McpError> {
        let findings = audit_single_domain(&params.domain).await;
        Self::json_result(&findings)
    }

    #[tool(description = "Audit standard Claude Desktop, Claude Code, and Cursor MCP/hook configurations for unpinned remote packages, env-var hook injection, and over-scoped roots.")]
    async fn audit_ai_stack(
        &self,
        Parameters(params): Parameters<AuditAiStackParams>,
    ) -> Result<CallToolResult, McpError> {
        let paths: Vec<PathBuf> = params.repo_paths.into_iter().map(PathBuf::from).collect();
        let findings = ai_stack::scan_ai_configs(&paths, params.profile);
        Self::json_result(&findings)
    }

    #[tool(description = "Run a read-only static security and FinOps audit on a local repository directory.")]
    async fn scan_repo(
        &self,
        Parameters(params): Parameters<ScanRepoParams>,
    ) -> Result<CallToolResult, McpError> {
        let path = PathBuf::from(&params.repo_path);
        if !path.is_dir() {
            return Err(McpError::invalid_params(
                format!("repo_path is not an existing directory: {}", params.repo_path),
                None,
            ));
        }
        let cfg = ScanConfig {
            profile: params.profile,
            target_paths: vec![path],
            target_domains: vec![],
            offline_only: true,
        };
        let findings = RepoAuditSuite
            .run(&cfg)
            .await
            .map_err(|e| McpError::internal_error(format!("repo scan failed: {e}"), None))?;
        Self::json_result(&findings)
    }

    #[tool(description = "Preview a read-only unified diff template for an auto-fixable rule ID. Never writes to disk.")]
    async fn preview_patch(
        &self,
        Parameters(params): Parameters<PreviewPatchParams>,
    ) -> Result<CallToolResult, McpError> {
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
                "rule_id": other,
                "read_only_preview": true,
                "note": "Automated diff templates for additional rules ship in Milestone 2 (`crates/remediate`)."
            }),
        };
        Self::json_result(&preview)
    }
}

#[tool_handler]
impl ServerHandler for SecKitMcpServer {
    fn get_info(&self) -> ServerInfo {
        ServerInfo {
            instructions: Some(
                "sec-kit read-only security audit server. Use these tools to inspect host hygiene, Post-Quantum TLS/DNS posture, AI/MCP configs, and repositories. Never execute destructive shell fixes without explicit user confirmation.".into(),
            ),
            capabilities: ServerCapabilities::builder().enable_tools().build(),
            server_info: Implementation {
                name: "sec-kit".into(),
                version: env!("CARGO_PKG_VERSION").into(),
            },
            ..Default::default()
        }
    }
}

pub async fn run_stdio_server() -> Result<()> {
    tracing::info!("starting read-only sec-kit MCP server on stdio");
    let service = SecKitMcpServer::new()
        .serve(rmcp::transport::stdio())
        .await?;
    service.waiting().await?;
    Ok(())
}
```

---

## 4. Claude Desktop `.mcpb` Packaging Spec (`packs/mcpb/`)

Packaging the compiled Rust binary as an **`.mcpb` (MCP Bundle)** lets `AI Starter` and `Pro` users drag-and-drop one file into Claude Desktop without installing Node.js, Rust, or editing JSON config files.

### 4.1 `packs/mcpb/manifest.json`

```json
{
  "manifest_version": "0.3",
  "name": "sec-kit",
  "display_name": "sec-kit Security & PQ Audit",
  "version": "0.1.0",
  "description": "Read-only host hygiene, Post-Quantum TLS/DNS, AI/MCP config, and repository security auditor.",
  "author": {
    "name": "sec-kit"
  },
  "server": {
    "type": "binary",
    "entry_point": "bin/sec-kit",
    "mcp_config": {
      "command": "${__dirname}/bin/sec-kit",
      "args": ["mcp", "serve"],
      "env": {
        "RUST_LOG": "warn"
      }
    }
  },
  "compatibility": {
    "platforms": ["darwin", "win32", "linux"]
  }
}
```

### 4.2 Per-Platform Build Matrix
Build platform-specific `.mcpb` archives in CI so each bundle stays lightweight (~4–8 MB):
* `sec-kit-darwin-arm64.mcpb` (`aarch64-apple-darwin` -> `bin/sec-kit`)
* `sec-kit-darwin-x64.mcpb` (`x86_64-apple-darwin` -> `bin/sec-kit`)
* `sec-kit-win32-x64.mcpb` (`x86_64-pc-windows-msvc` -> `bin/sec-kit.exe`)
* `sec-kit-linux-x64.mcpb` (`x86_64-unknown-linux-gnu` -> `bin/sec-kit`)

Pack via `@anthropic-ai/mcpb`:
```bash
mcpb validate packs/mcpb/manifest.json
mcpb pack packs/mcpb/ -o dist/sec-kit-darwin-arm64.mcpb
```

---

## 5. Pro IDE Integration (Cursor & Claude Code)

Developers who install the CLI binary via Homebrew, `winget`, or GitHub Releases wire it into `.cursor/mcp.json` or `~/.claude.json` with zero external runtime:

```json
{
  "mcpServers": {
    "sec-kit": {
      "command": "sec-kit",
      "args": ["mcp", "serve"],
      "env": {
        "RUST_LOG": "warn"
      }
    }
  }
}
```

---

## 6. Milestone 1 MCP Verification Checklist

- [ ] `echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{...}}' | sec-kit mcp serve` returns a valid JSON-RPC response on `stdout` with zero extraneous log lines.
- [ ] `tools/list` returns exactly the 5 read-only tools (`audit_host`, `probe_edge`, `audit_ai_stack`, `scan_repo`, `preview_patch`).
- [ ] Calling `scan_repo` on a nonexistent path returns a clean `invalid_params` MCP error without crashing the server.
- [ ] `mcpb validate` passes with zero schema warnings, and dragging the `.mcpb` archive into Claude Desktop registers all 5 tools cleanly.