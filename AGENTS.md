# sec-kit — Engineering & Agent Operating Instructions

You are building **`sec-kit`**, a clean-room v1 unified Rust cybersecurity hardening, Post-Quantum (PQ) cryptography readiness, AI/MCP safety, and Agency FinOps audit toolkit targeting standard **macOS, Linux, and Windows** configurations.

Read `AGENT_HANDOFF.md`, this file, `BUILD_STATUS.md`, and the active milestone specification in `docs/specs/` before writing or modifying code.

---

## 1. Clean-Room & Scope Guardrails
- **Standard OS targets only:** Target standard macOS, Linux, and Windows configurations for general clients and family members.
- **No personal artifacts:** Never reference, import, hardcode, or modify personal local audit PDFs (`crypto_upgrade_blueprint.pdf`, `red_team_backdoors_inefficiencies.pdf`), personal file paths, usernames, or private keys.
- **No scope creep:** Implement strictly what is defined in `docs/specs/01_*` through `docs/specs/05_*`. Do not substitute Python/Node sidecars or headless Chromium for Rust crates or Typst.

---

## 2. Locked Architecture & Tech Stack
- **Language:** Rust, **Edition 2024**, **MSRV 1.88+**
- **Layout:** Single Cargo workspace (`sec-kit`) powering CLI, MCP server, and Tauri v2 desktop app with zero sidecar runtime.
- **Workspace Crates & Apps:**
  - `crates/core` — Additive `Profile` enum (`family` < `starter` < `pro` < `agency`), `Finding` / `ScanReport` schema, centralized redaction boundary (`Finding::sanitized()`), `AuditCheck` trait.
  - `crates/os-adapters` — Cross-OS `OsAdapter` trait (`macos.rs`, `linux.rs`, `windows.rs`) using absolute binary paths or native OS APIs only.
  - `crates/net-probes` — Pure-Rust PQ TLS (`rustls` + `aws-lc-rs` + `prefer-post-quantum` verifying `X25519MLKEM768` + TLS 1.2 downgrade probe), HTTPS security headers (HSTS, CSP, nosniff, clickjacking, Referrer-Policy), and DNS (`hickory-resolver`: DNSSEC DS, CAA, SPF, DMARC, HTTPS/SVCB ECH).
  - `crates/repo-audit` — Standard AI/MCP config auditor (`claude_desktop_config.json`, `.cursor/mcp.json`, `.claude/settings.json`), static crypto/auth/sandbox checks, and Agency FinOps cost-leak checks (`FINOPS-001`–`004`).
  - `crates/remediate` — Unified diff preview (`--dry-run` default), atomic owner-only rollback snapshots (`0600` POSIX / user-only DACL Windows), and verified `undo`.
  - `crates/report` — JSON, SARIF 2.1.0, `--baseline` drift diffs, compliance crosswalks (OWASP Agentic Top 10 / NIST PQC / SOC 2 CC6/CC7), and deterministic embedded Typst PDF generation (no headless Chromium).
  - `crates/mcp-server` — Strictly **read-only / diff-only** MCP server over `stdio` using the official Rust `rmcp` SDK.
  - `apps/cli` — Single binary (`sec-kit scan | diff | apply | undo | report | mcp serve`).
  - `apps/desktop-tauri` — Hardened Tauri v2 GUI importing core crates directly.
  - `packs/mcpb` — Claude Desktop `.mcpb` bundle manifest (`manifest.json`).

---

## 3. Non-Negotiable Security Invariants
Violating any invariant below is a **blocking bug**:

1. **Centralized Redaction Boundary:** Every finding, evidence snippet, or report exported to CLI stdout, JSON, SARIF, Typst PDF, MCP responses, or Tauri IPC **MUST** pass through `Finding::sanitized()`. Never leak raw API keys, tokens, passwords, or PII in output or error messages.
2. **Strictly Read-Only MCP Server:**
   - `crates/mcp-server` MUST ONLY expose read-only inspection and diff-preview tools.
   - NEVER expose `apply`, `undo`, arbitrary file writes, credential reads, or command execution over MCP.
   - All logging/tracing in `mcp-server` MUST write exclusively to **`stderr`**. Writing any non-JSON-RPC byte to `stdout` corrupts the `stdio` MCP transport.
3. **Safe Remediation & Atomic Rollback:**
   - `crates/remediate` MUST default to `--dry-run` (unified diff preview).
   - Every mutation MUST first capture an atomic rollback snapshot with owner-only permissions (`0600` on POSIX; user-only DACL on Windows).
   - `--profile family` MUST remain strictly read-only on system services and user configs.
4. **Secret Handling in Memory & Storage:**
   - Use `keyring-rs` for OS Keychain / Windows Credential Manager migrations.
   - Wrap sensitive byte buffers / strings in `zeroize` (`Zeroizing<T>`).
5. **Command & FFI Safety:**
   - Invoke system binaries via absolute paths with explicit `.arg(...)` arrays—NEVER pass interpolated strings through `sh -c`, `cmd /C`, or `powershell -Command` with untrusted data.
   - Minimize `unsafe` code; isolate required Win32 FFI (`GetExtendedTcpTable`, DACL, BitLocker/Registry APIs) inside `#[cfg(windows)]` modules in `crates/os-adapters` and `crates/remediate` with `// SAFETY:` comments.
6. **Hardened Tauri v2 Desktop Boundary (Milestone 3):**
   - `withGlobalTauri: false` in `tauri.conf.json`.
   - Strict CSP (no `unsafe-inline`, no remote script origins).
   - Expose ONLY the 5 typed IPC commands specified in `05_milestone3_tauri_desktop_and_signing_spec.md`. Do not enable broad `fs` or `shell` Tauri plugins for the frontend.

---

## 4. Required Verification Gates (Every Milestone)
```bash
CARGO_BUILD_JOBS=2 cargo fmt --all -- --check
CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings
CARGO_BUILD_JOBS=2 cargo test --workspace
```
Plus the milestone-specific smoke tests in `AGENT_HANDOFF.md` and `BUILD_STATUS.md`. Update `BUILD_STATUS.md` and commit at the end of every verified milestone.
