//! Active solution remediators and deploy-ready Edge/DNS/CI generators (Spec 06 Wave 5B).
//!
//! Includes:
//! - `LocalAiBindLockRemediator` (`NET-001`/`NET-002`): rebinds `0.0.0.0` AI/dev listeners to `127.0.0.1`
//! - `McpRootHardener` (`MCP-003`): narrows over-scoped `/` or `~` MCP filesystem roots to workspace
//! - `StartupQuarantineRemediator` (`PERSIST-001`): reversibly quarantines flagged user startup plists
//! - `generate_edge_dns_fixes`: copy-paste Nginx, Caddy, Cloudflare Workers, Vercel, and DNS TXT configs
//! - `generate_github_actions_gate`: drop-in `.github/workflows/sec-kit.yml` SARIF PR security gate

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use sec_kit_core::{Finding, Profile, ScanReport};
use serde::{Deserialize, Serialize};

use crate::diff::unified_diff;
use crate::snapshot::{SnapshotTransaction, atomic_write_owner_only};
use crate::{PlannedAction, Remediator, display_path, safe_diff};

// ------------------------------------------------ Local AI Bind-Lock (NET-001/002)

/// Rebinds wildcard `0.0.0.0` AI/dev host settings inside a workspace `.env` to `127.0.0.1`.
pub struct LocalAiBindLockRemediator {
    pub target: PathBuf,
}

impl LocalAiBindLockRemediator {
    pub fn new(target: impl Into<PathBuf>) -> Self {
        Self {
            target: target.into(),
        }
    }
}

/// Rewrite wildcard `0.0.0.0` bindings on known AI/dev host keys to `127.0.0.1`.
pub fn lock_wildcard_bindings(contents: &str) -> String {
    const HOST_KEYS: &[&str] = &[
        "OLLAMA_HOST",
        "HOST",
        "BIND_ADDR",
        "BIND_HOST",
        "SERVER_HOST",
        "LMSTUDIO_HOST",
        "GRADIO_SERVER_NAME",
        "COMFYUI_LISTEN",
    ];
    let mut out = String::with_capacity(contents.len());
    for line in contents.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if let Some((raw_key, raw_val)) = line.split_once('=') {
            let key = raw_key
                .trim()
                .trim_start_matches("export ")
                .trim()
                .to_ascii_uppercase();
            if HOST_KEYS.contains(&key.as_str()) && raw_val.contains("0.0.0.0") {
                let replaced = raw_val.replace("0.0.0.0", "127.0.0.1");
                out.push_str(raw_key);
                out.push('=');
                out.push_str(&replaced);
                out.push('\n');
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

impl Remediator for LocalAiBindLockRemediator {
    fn id(&self) -> &'static str {
        "local-ai-bind-lock"
    }

    fn min_profile(&self) -> Profile {
        Profile::Starter
    }

    fn can_handle(&self, finding: &Finding) -> bool {
        matches!(finding.rule_id.as_str(), "NET-001" | "NET-002")
    }

    fn plan(&self, finding: &Finding) -> Result<Option<PlannedAction>> {
        if !self.can_handle(finding) || !self.target.is_file() {
            return Ok(None);
        }
        let current = std::fs::read_to_string(&self.target)?;
        let updated = lock_wildcard_bindings(&current);
        if updated == current {
            return Ok(None);
        }
        let label = display_path(&self.target);
        let diff = unified_diff(&current, &updated, &label, 3);
        Ok(Some(PlannedAction {
            action_id: self.id().to_owned(),
            finding_id: finding.rule_id.clone(),
            profile: self.min_profile(),
            description: "Bind local AI/dev services to loopback (127.0.0.1) instead of 0.0.0.0"
                .to_owned(),
            target_path: Some(self.target.clone()),
            unified_diff: safe_diff(diff),
            requires_elevation: false,
        }))
    }

    fn apply(&self, action: &PlannedAction, tx: &mut SnapshotTransaction) -> Result<()> {
        let target = action
            .target_path
            .as_deref()
            .context("bind-lock action has no target path")?;
        let current = std::fs::read_to_string(target)?;
        let updated = lock_wildcard_bindings(&current);
        if updated == current {
            return Ok(());
        }
        tx.capture(target)?;
        atomic_write_owner_only(target, updated.as_bytes())?;
        tx.record_post(target)?;
        Ok(())
    }
}

// ------------------------------------------------ MCP Root Hardener (MCP-003)

/// Narrows over-scoped `/` or `~` filesystem arguments in `.cursor/mcp.json` or `.mcp.json`
/// down to the active project directory.
pub struct McpRootHardener {
    pub target: PathBuf,
    pub workspace: PathBuf,
}

impl McpRootHardener {
    pub fn new(target: impl Into<PathBuf>, workspace: impl Into<PathBuf>) -> Self {
        Self {
            target: target.into(),
            workspace: workspace.into(),
        }
    }
}

/// Replace broad root arguments (`/`, `~`, `C:\`, `/Users`, `/home`) in `mcpServers.*.args`
/// with `scoped_root`.
pub fn narrow_mcp_roots(contents: &str, scoped_root: &str) -> Result<String> {
    let mut value: serde_json::Value =
        serde_json::from_str(contents).context("MCP config is not valid JSON")?;
    let mut changed = false;

    if let Some(servers) = value.get_mut("mcpServers").and_then(|v| v.as_object_mut()) {
        for server in servers.values_mut() {
            if let Some(args) = server.get_mut("args").and_then(|v| v.as_array_mut()) {
                for arg in args.iter_mut() {
                    if let Some(text) = arg.as_str() {
                        let trimmed = text.trim();
                        let over_scoped = matches!(
                            trimmed,
                            "/" | "~" | "~/" | "/Users" | "/home" | "C:\\" | "C:/" | "$HOME"
                        );
                        if over_scoped {
                            *arg = serde_json::Value::String(scoped_root.to_owned());
                            changed = true;
                        }
                    }
                }
            }
        }
    }

    if !changed {
        return Ok(contents.to_owned());
    }
    Ok(format!("{}\n", serde_json::to_string_pretty(&value)?))
}

impl Remediator for McpRootHardener {
    fn id(&self) -> &'static str {
        "mcp-root-hardener"
    }

    fn min_profile(&self) -> Profile {
        Profile::Starter
    }

    fn can_handle(&self, finding: &Finding) -> bool {
        finding.rule_id == "MCP-004"
    }

    fn plan(&self, finding: &Finding) -> Result<Option<PlannedAction>> {
        if !self.can_handle(finding) || !self.target.is_file() {
            return Ok(None);
        }
        let current = std::fs::read_to_string(&self.target)?;
        let scoped = self.workspace.display().to_string();
        let updated = narrow_mcp_roots(&current, &scoped)?;
        if updated == current {
            return Ok(None);
        }
        let label = display_path(&self.target);
        let diff = unified_diff(&current, &updated, &label, 3);
        Ok(Some(PlannedAction {
            action_id: self.id().to_owned(),
            finding_id: finding.rule_id.clone(),
            profile: self.min_profile(),
            description: "Restrict over-scoped MCP filesystem root to the active project folder"
                .to_owned(),
            target_path: Some(self.target.clone()),
            unified_diff: safe_diff(diff),
            requires_elevation: false,
        }))
    }

    fn apply(&self, action: &PlannedAction, tx: &mut SnapshotTransaction) -> Result<()> {
        let target = action
            .target_path
            .as_deref()
            .context("mcp-root-hardener has no target path")?;
        let current = std::fs::read_to_string(target)?;
        let updated = narrow_mcp_roots(&current, &self.workspace.display().to_string())?;
        if updated == current {
            return Ok(());
        }
        tx.capture(target)?;
        atomic_write_owner_only(target, updated.as_bytes())?;
        tx.record_post(target)?;
        Ok(())
    }
}

// -------------------------------------------- Startup Quarantine (PERSIST-001)

/// Reversibly disables a suspicious user-owned macOS LaunchAgent (`~/Library/LaunchAgents/*.plist`)
/// by replacing it with a disabled stub after capturing the original bytes in the Rollback Vault.
pub struct StartupQuarantineRemediator {
    pub home: PathBuf,
}

impl StartupQuarantineRemediator {
    pub fn new(home: impl Into<PathBuf>) -> Self {
        Self { home: home.into() }
    }

    fn resolve_user_launch_agent(&self, finding: &Finding) -> Option<PathBuf> {
        let loc = finding.location.as_deref()?;
        let expanded = if let Some(rest) = loc.strip_prefix("~/") {
            self.home.join(rest)
        } else {
            PathBuf::from(loc)
        };
        let agents_dir = self.home.join("Library/LaunchAgents");
        if expanded.starts_with(&agents_dir)
            && expanded.extension().and_then(|e| e.to_str()) == Some("plist")
            && expanded.is_file()
        {
            Some(expanded)
        } else {
            None
        }
    }
}

fn disable_launch_agent_plist(contents: &str) -> String {
    if contents.contains("<key>Disabled</key>") {
        return contents.replace(
            "<key>Disabled</key>\n\t<false/>",
            "<key>Disabled</key>\n\t<true/>",
        );
    }
    if let Some(pos) = contents.rfind("</dict>") {
        let mut out = String::with_capacity(contents.len() + 64);
        out.push_str(&contents[..pos]);
        out.push_str("\t<key>Disabled</key>\n\t<true/>\n");
        out.push_str(&contents[pos..]);
        out
    } else {
        contents.to_owned()
    }
}

impl Remediator for StartupQuarantineRemediator {
    fn id(&self) -> &'static str {
        "startup-quarantine"
    }

    fn min_profile(&self) -> Profile {
        Profile::Starter
    }

    fn can_handle(&self, finding: &Finding) -> bool {
        finding.rule_id == "PERSIST-001"
    }

    fn plan(&self, finding: &Finding) -> Result<Option<PlannedAction>> {
        if !self.can_handle(finding) {
            return Ok(None);
        }
        let Some(target) = self.resolve_user_launch_agent(finding) else {
            return Ok(None);
        };
        let current = std::fs::read_to_string(&target)?;
        let updated = disable_launch_agent_plist(&current);
        if updated == current {
            return Ok(None);
        }
        let label = display_path(&target);
        let diff = unified_diff(&current, &updated, &label, 3);
        Ok(Some(PlannedAction {
            action_id: self.id().to_owned(),
            finding_id: finding.rule_id.clone(),
            profile: self.min_profile(),
            description: format!("Disable suspicious user startup agent ({label})"),
            target_path: Some(target),
            unified_diff: safe_diff(diff),
            requires_elevation: false,
        }))
    }

    fn apply(&self, action: &PlannedAction, tx: &mut SnapshotTransaction) -> Result<()> {
        let target = action
            .target_path
            .as_deref()
            .context("startup-quarantine has no target path")?;
        let current = std::fs::read_to_string(target)?;
        let updated = disable_launch_agent_plist(&current);
        if updated == current {
            return Ok(());
        }
        tx.capture(target)?;
        atomic_write_owner_only(target, updated.as_bytes())?;
        tx.record_post(target)?;
        Ok(())
    }
}

// ----------------------------------------- Edge / DNS / CI Solution Generators

/// One ready-to-deploy configuration snippet generated from live scan findings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FixSnippet {
    pub id: String,
    pub platform: String,
    pub title: String,
    pub rules_addressed: Vec<String>,
    pub language: String,
    pub code: String,
}

/// Generate copy-paste Nginx, Caddy, Cloudflare Workers, Vercel, and DNS TXT configs
/// tailored to the exact failing `EDGE-*`, `DNS-*`, and `PQ-*` findings in `report`.
pub fn generate_edge_dns_fixes(report: &ScanReport) -> Vec<FixSnippet> {
    let has = |prefix: &str| report.findings.iter().any(|f| f.rule_id == prefix);
    let need_headers = has("EDGE-001") || has("EDGE-002") || has("EDGE-003") || has("EDGE-004");
    let need_tls = has("PQ-002") || has("PQ-003") || has("PQ-004");
    let need_dns = has("DNS-001") || has("DNS-002") || has("DNS-003") || has("DNS-004");

    let domain = report
        .findings
        .iter()
        .find_map(|f| {
            let loc = f.location.as_deref()?;
            if !loc.contains('/') && !loc.contains('\\') && loc.contains('.') {
                Some(loc.to_owned())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "example.com".to_owned());

    let mut snippets = Vec::new();

    if need_headers || need_tls {
        let mut rules = Vec::new();
        for id in [
            "EDGE-001", "EDGE-002", "EDGE-003", "EDGE-004", "PQ-002", "PQ-003",
        ] {
            if has(id) {
                rules.push(id.to_owned());
            }
        }
        snippets.push(FixSnippet {
            id: "edge-nginx".to_owned(),
            platform: "Nginx".to_owned(),
            title: format!("Hardened TLS 1.3 + Security Headers for {domain}"),
            rules_addressed: rules.clone(),
            language: "nginx".to_owned(),
            code: format!(
                r#"server {{
    listen 443 ssl http2;
    server_name {domain};

    # Enforce TLS 1.3 only + Hybrid Post-Quantum key exchange (OpenSSL 3.5+ / BoringSSL)
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;

    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
    add_header Content-Security-Policy "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
}}"#
            ),
        });

        snippets.push(FixSnippet {
            id: "edge-caddy".to_owned(),
            platform: "Caddy".to_owned(),
            title: format!("Caddyfile TLS 1.3 + Headers for {domain}"),
            rules_addressed: rules.clone(),
            language: "caddyfile".to_owned(),
            code: format!(
                r#"{domain} {{
    tls {{
        protocols tls1.3
    }}
    header {{
        Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
        Content-Security-Policy "default-src 'self'; object-src 'none'; frame-ancestors 'none'"
        X-Content-Type-Options "nosniff"
        Referrer-Policy "strict-origin-when-cross-origin"
        Permissions-Policy "camera=(), microphone=(), geolocation=()"
        -Server
    }}
}}"#
            ),
        });

        snippets.push(FixSnippet {
            id: "edge-vercel".to_owned(),
            platform: "Vercel".to_owned(),
            title: "vercel.json Security Headers".to_owned(),
            rules_addressed: rules.clone(),
            language: "json".to_owned(),
            code: r#"{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "Strict-Transport-Security", "value": "max-age=63072000; includeSubDomains; preload" },
        { "key": "Content-Security-Policy", "value": "default-src 'self'; object-src 'none'; frame-ancestors 'none'" },
        { "key": "X-Content-Type-Options", "value": "nosniff" },
        { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" },
        { "key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()" }
      ]
    }
  ]
}"#
            .to_owned(),
        });

        snippets.push(FixSnippet {
            id: "edge-cloudflare".to_owned(),
            platform: "Cloudflare".to_owned(),
            title: "Cloudflare Worker Response Header Hardening".to_owned(),
            rules_addressed: rules,
            language: "typescript".to_owned(),
            code: r#"export default {
  async fetch(request: Request): Promise<Response> {
    const upstream = await fetch(request);
    const headers = new Headers(upstream.headers);
    headers.set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload");
    headers.set("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'");
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
    headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    return new Response(upstream.body, { status: upstream.status, headers });
  },
};"#
            .to_owned(),
        });
    }

    if need_dns {
        let mut dns_rules = Vec::new();
        let mut lines = vec![format!("; Recommended DNS security records for {domain}")];
        if has("DNS-004") {
            dns_rules.push("DNS-004".to_owned());
            lines.push(format!(
                "{domain}.  300  IN  TXT  \"v=spf1 -all\"  ; replace with your authorised mail senders"
            ));
        }
        if has("DNS-003") {
            dns_rules.push("DNS-003".to_owned());
            lines.push(format!(
                "_dmarc.{domain}.  300  IN  TXT  \"v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s\""
            ));
        }
        if has("DNS-002") {
            dns_rules.push("DNS-002".to_owned());
            lines.push(format!(
                "{domain}.  300  IN  CAA  0 issue \"letsencrypt.org\""
            ));
            lines.push(format!(
                "{domain}.  300  IN  CAA  0 iodef \"mailto:security@{domain}\""
            ));
        }
        if has("DNS-001") {
            dns_rules.push("DNS-001".to_owned());
            lines.push(format!(
                "; Enable DNSSEC at your DNS host and publish the DS record at your registrar for {domain}."
            ));
        }
        snippets.push(FixSnippet {
            id: "dns-zone".to_owned(),
            platform: "DNS Zone".to_owned(),
            title: format!("DNS Records (SPF / DMARC / CAA / DNSSEC) for {domain}"),
            rules_addressed: dns_rules,
            language: "dns".to_owned(),
            code: lines.join("\n"),
        });
    }

    snippets
}

/// Generate a drop-in GitHub Actions SARIF security gate workflow (`.github/workflows/sec-kit.yml`).
///
/// Installs to `$HOME/.local/bin` (no `sudo` required), verifies `SHA256SUMS.txt`
/// before extracting, and pins `SEC_KIT_TAG` cleanly so pre-releases or forks work out of the box.
pub fn generate_github_actions_gate(profile: Profile) -> String {
    let profile_str = match profile {
        Profile::Family => "starter",
        other => other.as_str(),
    };
    let version = env!("CARGO_PKG_VERSION");
    format!(
        r#"name: Sec-Kit Security Gate

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
  schedule:
    - cron: "0 14 * * 1"

permissions:
  contents: read
  security-events: write

env:
  # Pin a specific release tag (e.g. v{version} or v{version}-rc.2) so downloads are
  # reproducible and do not 404 when only pre-releases are published.
  SEC_KIT_REPO: QuantPhizz/sec-kit
  SEC_KIT_TAG: v{version}-rc.2

jobs:
  sec-kit-audit:
    name: Sec-Kit ({profile_str})
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install and verify sec-kit CLI
        run: |
          set -euo pipefail
          BIN_DIR="$HOME/.local/bin"
          TMP_DIR="$(mktemp -d)"
          mkdir -p "$BIN_DIR"
          BASE_URL="https://github.com/${{SEC_KIT_REPO}}/releases/download/${{SEC_KIT_TAG}}"
          curl -fsSL "${{BASE_URL}}/sec-kit-linux-x64-cli.tar.gz" -o "$TMP_DIR/sec-kit-linux-x64-cli.tar.gz"
          curl -fsSL "${{BASE_URL}}/SHA256SUMS.txt" -o "$TMP_DIR/SHA256SUMS.txt"
          (cd "$TMP_DIR" && sha256sum -c --ignore-missing SHA256SUMS.txt)
          tar -xzf "$TMP_DIR/sec-kit-linux-x64-cli.tar.gz" -C "$BIN_DIR"
          chmod +x "$BIN_DIR/sec-kit"
          echo "$BIN_DIR" >> "$GITHUB_PATH"
          "$BIN_DIR/sec-kit" --version
          rm -rf "$TMP_DIR"

      - name: Run read-only security & FinOps audit (SARIF)
        id: audit
        continue-on-error: true
        run: |
          sec-kit scan --profile {profile_str} --path . --offline --format sarif --out sec-kit.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always() && hashFiles('sec-kit.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: sec-kit.sarif

      - name: Enforce High/Critical PR gate
        if: steps.audit.outcome == 'failure'
        run: |
          echo "::error::Sec-Kit detected High or Critical findings. Inspect the Security tab or run 'sec-kit scan --profile {profile_str} --path .' locally."
          exit 1
"#
    )
}

/// Discover workspace MCP config files that `McpRootHardener` can safely scope.
pub fn workspace_mcp_configs(workspace: &Path) -> Vec<PathBuf> {
    [
        workspace.join(".cursor/mcp.json"),
        workspace.join(".mcp.json"),
    ]
    .into_iter()
    .filter(|p| p.is_file())
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_kit_core::{Domain, Severity};

    #[test]
    fn bind_lock_rewrites_wildcard_ai_hosts_to_loopback() {
        let input = "OLLAMA_HOST=0.0.0.0:11434\nAPP_URL=https://0.0.0.0\n# HOST=0.0.0.0\n";
        let out = lock_wildcard_bindings(input);
        assert!(out.contains("OLLAMA_HOST=127.0.0.1:11434"));
        assert!(out.contains("APP_URL=https://0.0.0.0"));
        assert!(out.contains("# HOST=0.0.0.0"));
    }

    #[test]
    fn narrow_mcp_roots_replaces_broad_paths() {
        let input = r#"{"mcpServers":{"fs":{"command":"npx","args":["@modelcontextprotocol/server-filesystem@1.0.0","~"]}}}"#;
        let out = narrow_mcp_roots(input, "/workspace/demo").unwrap();
        assert!(out.contains("/workspace/demo"));
        assert!(!out.contains("\"~\""));
    }

    #[test]
    fn disable_launch_agent_inserts_disabled_true() {
        let plist =
            "<plist><dict>\n\t<key>Label</key>\n\t<string>com.bad.agent</string>\n</dict></plist>";
        let out = disable_launch_agent_plist(plist);
        assert!(out.contains("<key>Disabled</key>\n\t<true/>"));
    }

    #[test]
    fn edge_and_dns_generators_match_triggered_rules() {
        let mut report = ScanReport::new(Profile::Pro, "domain:example.org");
        report.push(
            Finding::new(
                "EDGE-001",
                "Missing HSTS",
                Severity::High,
                Domain::EdgeAndTls,
            )
            .with_location("example.org"),
        );
        report.push(
            Finding::new("DNS-004", "Missing SPF", Severity::High, Domain::EdgeAndTls)
                .with_location("example.org"),
        );
        let fixes = generate_edge_dns_fixes(&report);
        assert!(
            fixes
                .iter()
                .any(|s| s.platform == "Nginx" && s.code.contains("example.org"))
        );
        assert!(fixes.iter().any(|s| s.platform == "Cloudflare"));
        assert!(
            fixes
                .iter()
                .any(|s| s.platform == "DNS Zone" && s.code.contains("v=spf1"))
        );
    }

    #[test]
    fn github_actions_gate_contains_sarif_upload() {
        let yml = generate_github_actions_gate(Profile::Agency);
        assert!(yml.contains("--profile agency"));
        assert!(yml.contains("upload-sarif@v3"));
        assert!(yml.contains("sha256sum -c --ignore-missing SHA256SUMS.txt"));
        assert!(yml.contains("$HOME/.local/bin"));
        assert!(!yml.contains("/usr/local/bin"));
    }
}
