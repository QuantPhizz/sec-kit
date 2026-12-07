# `sec-kit` — Document 08: Milestone 7 Specification

## Declarative Fleet Audits, MCP v2 Parity + Agent Ecosystem Safety, IaC/CI + Offline CycloneDX SBOM, and Automated Desktop UI E2E (`v0.5.0`)

**Status:** Active Implementation
**Target Workspace:** `sec-kit` (Rust Edition 2024, MSRV 1.88+)
**Crates Covered:** `crates/core`, `crates/repo-audit`, `crates/remediate`, `crates/report`, `crates/mcp-server`, `apps/cli`, `apps/desktop-tauri`

---

## 1. Non-Negotiable Invariants Preserved

1. **Zero New IPC Commands:** Desktop Tauri v2 stays locked to the exact **9 audited IPC commands** enforced by `scripts/tauri_hardening_audit.py`.
2. **Zero New MCP Tools:** `crates/mcp-server` stays locked to the exact **5 read-only/diff-only tools** (`audit_host`, `probe_edge`, `audit_ai_stack`, `scan_repo`, `preview_patch`).
3. **Zero Sidecar / Zero Telemetry / Zero Inline Styles:** Pure-Rust offline parsers (no new heavy Cargo dependencies); WebView stays `connect-src 'none'`, `style-src 'self'`, `withGlobalTauri: false`.
4. **Centralized Redaction Boundary:** Fleet scorecards, Markdown reports, CycloneDX SBOMs, and live MCP diff previews pass through `crates/core` redaction before serialization.

---

## 2. Track 1 — Declarative Fleet Audits & Executive Scorecards

- **Module:** `crates/core/src/fleet.rs` (dependency-free TOML subset for `.sec-kit-fleet.toml` supporting `profile`, `policy`, `brand`, `[[repo]]`, and `[[domain]]`).
- **Executive Markdown Report:** `crates/report/src/markdown.rs` renders deterministic, scrubbed executive summaries (including per-asset scorecards, severity breakdown, waived risk acceptances, and top priority actions).
- **CLI:**
  - `sec-kit fleet --manifest .sec-kit-fleet.toml [--offline] [--format text|json|sarif|pdf|markdown] [--out <PATH>] [--fail-on <SEV>]`
  - Adds `--format markdown` to `sec-kit scan` and `sec-kit report`.

---

## 3. Track 2 — MCP Server v2 Parity & Multi-Agent Ecosystem Safety (`MCP-010` / `MCP-011`)

- **MCP Server Parity (`crates/mcp-server/src/lib.rs`):**
  - `scan_repo` and `audit_ai_stack` auto-apply `.sec-kit.toml` policy waivers and `sec_kit_report::crosswalk::apply_all` compliance tags.
  - `preview_patch` accepts an optional `repo_path` parameter to compute **live, read-only, redacted unified diffs** across workspace remediators (falling back to static templates when `repo_path` is omitted).
- **Multi-Agent Ecosystem Coverage (`crates/repo-audit/src/ai_stack.rs`, `config.rs`):**
  - Expands user & repo discovery to `.vscode/mcp.json`, Windsurf (`~/.codeium/windsurf/mcp_config.json`), Codex CLI (`~/.codex/config.toml`), and Gemini CLI (`~/.gemini/settings.json`).
  - **`MCP-010` (High):** Hidden Unicode / BiDi control characters or zero-width instruction smuggling inside `AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.cursorrules`, `.windsurfrules`, or MCP configs.
  - **`MCP-011` (High):** Unauthenticated non-loopback HTTP/SSE MCP server URLs (`http://0.0.0.0`, `http://<non-loopback>`, or plaintext remote `http://` MCP endpoints).

---

## 4. Track 3 — IaC, GitHub Actions CI Security & Offline CycloneDX 1.5 SBOM

- **Infrastructure-as-Code Scanner (`crates/repo-audit/src/infra.rs`, `Profile::Pro`+):**
  - **`INFRA-001` (Medium/High):** `Dockerfile` running as `USER root` / missing non-root `USER`, unpinned `:latest` base image, or `curl`/`wget ... | sh` in `RUN`.
  - **`INFRA-002` (High):** Docker Compose / Kubernetes `privileged: true`, `hostNetwork: true`, `hostPID: true`, or `/var/run/docker.sock` host mount.
  - **`INFRA-003` (High):** Terraform / IAM wildcard `"Action": "*"` + `"Resource": "*"` or public `0.0.0.0/0` ingress on non-80/443 administrative ports (SSH/22, RDP/3389, DB ports).
- **GitHub Actions CI Security (`crates/repo-audit/src/ci_workflows.rs`, `Profile::Pro`+):**
  - **`CI-001` (Medium):** Unpinned third-party GitHub Actions (`uses: org/repo@v1` / `@main` instead of a 40-char commit SHA).
  - **`CI-002` (High):** `pull_request_target` + head-branch checkout or untrusted `${{ github.event.* }}` interpolation inside `run:` shell scripts.
  - **`CI-003` (High):** Overly broad `permissions: write-all` in workflow YAML.
- **Offline CycloneDX 1.5 SBOM (`crates/repo-audit/src/sbom.rs` + `sec-kit sbom --path . [--out sbom.cdx.json]`):**
  - Pure-Rust, zero-network CycloneDX 1.5 JSON generator extracting PURL-normalized components from `Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, and `uv.lock`.

---

## 5. Track 4 — Remediation Previews & Automated Desktop DOM Verification

- **Expanded `preview_only` (`crates/remediate/src/lib.rs`):** Adds read-only unified diff templates for `MCP-001`, `MCP-002`, `MCP-003`, `MCP-009`, `INFRA-001`, and `CI-001`.
- **Automated Desktop DOM Verification (`apps/desktop-tauri/`):** Deterministic Node/Vite UI test harness (`npm test`) verifying all 4 tiers (`FamilyDashboard`, `StarterWizard`, `ProAgencyView`, `SolutionsPanel`), Family 8-card isolation, Waived findings panel, Side-by-Side Drift Diff tabs, and strict zero-inline-style / zero-console-error compliance—wired into `.github/workflows/ci.yml` without touching production Tauri bundles or IPC commands.
