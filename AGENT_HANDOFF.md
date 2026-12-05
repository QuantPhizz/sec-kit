# `sec-kit` — Master Agent Engineering Handoff

> **Start here.** This document is the single-source operational handoff for building **`sec-kit`** (clean-room v1) end-to-end across Milestones 1, 2, and 3. Read this file completely, then read `AGENTS.md`, `BUILD_STATUS.md`, and the active specification file(s) in `docs/specs/`.

---

## 1. Project Mission & Clean-Room Boundary
Build **`sec-kit`**, a single-workspace Rust cybersecurity hardening, Post-Quantum (PQ) cryptography readiness, AI/MCP configuration safety, and Agency FinOps audit toolkit targeting standard **macOS, Linux, and Windows** systems for clients and family members.

- **Language / MSRV:** Rust **Edition 2024**, **MSRV 1.88+**.
- **Single-Engine Architecture:** One Cargo workspace powers the CLI (`apps/cli`), read-only MCP server (`crates/mcp-server`), and hardened Tauri v2 desktop app (`apps/desktop-tauri`). **Zero sidecar runtimes** (no Python/Node backend, no headless Chromium).
- **Strict Clean-Room Rule:** Target standard OS configurations only. Never reference, import, hardcode, or modify personal local audit PDFs (`crypto_upgrade_blueprint.pdf`, `red_team_backdoors_inefficiencies.pdf`), personal paths, usernames, or private keys.

---

## 2. Current Build State (Inspect Repo First)
Before writing new code, inspect the existing repository so you preserve and extend working Milestone 1 crates instead of rewriting them blindly.

### Already Scaffolded / Partially Built (Verify Against Specs 01–02)
- Root Cargo workspace scaffold
- `crates/core` — Additive `Profile` enum (`family` < `starter` < `pro` < `agency`), `Finding` / `ScanReport` schema, `Finding::sanitized()` redaction boundary, `AuditCheck` trait
- `crates/net-probes` — Pure-Rust PQ TLS (`rustls` + `aws-lc-rs` + `prefer-post-quantum`, `X25519MLKEM768` verification + TLS 1.2 downgrade probe), HTTPS security headers, `hickory-resolver` DNS checks (DNSSEC DS, CAA, SPF, DMARC, HTTPS/SVCB ECH)
- `crates/os-adapters` — `OsAdapter` trait + standard macOS implementation + Linux/Windows baselines
- `crates/repo-audit` — Standard AI/MCP config checks (`claude_desktop_config.json`, `.cursor/mcp.json`, `.claude/settings.json`) and static crypto/auth/sandbox checks
- `apps/cli` — Initial `scan` wiring

### Remaining Work by Milestone
1. **Finish Milestone 1 (Spec 03):**
   - Implement `crates/mcp-server` using the official Rust `rmcp` SDK (`#[tool_router]`) wired to `HostAuditSuite`, `audit_single_domain`, and `RepoAuditSuite`.
   - Enforce **strictly read-only / diff-only** tool surface and **`stderr`-only** tracing.
   - Implement `packs/mcpb/manifest.json` for Claude Desktop bundling.
   - Verify CLI `sec-kit mcp serve` subcommand and pass all M1 gates.
2. **Build Milestone 2 (Spec 04):**
   - Full standard Linux parity in `crates/os-adapters/src/linux.rs` (`systemd`, LUKS/dm-crypt, `ufw`/firewall, `/proc` listeners, persistence, DNS/hosts, browser/remote-access checks).
   - Full standard Windows parity in `crates/os-adapters/src/windows.rs` (BitLocker, Windows Firewall, Registry/Scheduled Tasks, `GetExtendedTcpTable`, DNS/hosts, remote-access checks).
   - `crates/remediate`: unified diff preview (`--dry-run` default), atomic owner-only rollback snapshots (`0600` POSIX / user-only DACL Windows), verified `undo`, `keyring-rs` + `zeroize` secret migration, and hybrid PQ SSH (`mlkem768x25519-sha256`) config upgrades.
   - Agency FinOps cost-leak rules (`FINOPS-001`–`004`) in `crates/repo-audit`.
   - `crates/report`: JSON, SARIF 2.1.0, `--baseline` drift diffs, compliance crosswalks (OWASP Agentic Top 10 / NIST PQC / SOC 2 CC6/CC7), and embedded pure-Rust Typst PDF blueprints.
   - Full CLI wiring in `apps/cli` for `diff`, `apply`, `undo`, and `report`.
3. **Build Milestone 3 (Spec 05):**
   - Hardened Tauri v2 desktop app in `apps/desktop-tauri` importing workspace crates directly.
   - Enforce `withGlobalTauri: false`, strict CSP (no `unsafe-inline`, no remote script origins), and the exact 5 typed IPC commands specified in Spec 05.
   - Implement Family Shield green/yellow/red dashboard with one-click scrubbed "Export Safe Report", plus Starter/Pro/Agency views.
   - Add GitHub Actions signing & release workflows (Apple Developer ID + Notarization `.dmg`, Microsoft Azure Artifact Signing `.msi`, Linux Sigstore/Cosign) and clean-VM QA harness.

---

## 3. Authoritative Specification Files (`docs/specs/`)
Always read the exact spec file before coding its milestone:
1. `docs/specs/01_master_architecture_and_roadmap.md` — Architecture, 4-tier additive profiles, workspace layout
2. `docs/specs/02_milestone1_core_net_os_repo_spec.md` — M1: `core`, `net-probes`, `os-adapters`, `repo-audit`, `cli`
3. `docs/specs/03_milestone1_mcp_server_and_mcpb_spec.md` — M1: `mcp-server` (`rmcp`) & `packs/mcpb/manifest.json`
4. `docs/specs/04_milestone2_cross_os_remediate_and_pdf_spec.md` — M2: Linux/Windows parity, `remediate`, FinOps, SARIF & Typst PDF
5. `docs/specs/05_milestone3_tauri_desktop_and_signing_spec.md` — M3: Tauri v2 desktop app, signing/notarization, clean-VM QA matrix

---

## 4. Non-Negotiable Security Invariants (Blocking Bugs if Violated)
1. **Redaction Boundary:** Every finding, evidence snippet, or report leaving the engine (CLI, JSON, SARIF, Typst PDF, MCP responses, Tauri IPC) **MUST** pass through `Finding::sanitized()`. Never emit raw keys, tokens, passwords, or PII.
2. **Strictly Read-Only MCP Server:** `crates/mcp-server` MUST ONLY expose read-only inspection and diff-preview tools. Never expose `apply`, `undo`, file writes, credential reads, or command execution. ALL tracing/logs MUST go strictly to `stderr` (never pollute `stdout` JSON-RPC framing).
3. **Safe Remediation:** `crates/remediate` MUST default to `--dry-run`. Every mutation MUST create an atomic rollback snapshot with owner-only permissions (`0600` POSIX / user-only DACL Windows) before writing. `--profile family` MUST remain strictly read-only.
4. **Secret Handling:** Use `keyring-rs` for OS Keychain / Windows Credential Manager migrations and `zeroize` (`Zeroizing<T>`) for secret buffers.
5. **Command & FFI Safety:** Invoke OS binaries via absolute paths with explicit `.arg(...)` slices—never pass interpolated strings to `sh -c`, `cmd /C`, or `powershell -Command`. Isolate Win32 FFI inside `#[cfg(windows)]` with `// SAFETY:` comments.
6. **Hardened Tauri v2:** `withGlobalTauri: false`, strict CSP, exact 5 typed IPC commands, no broad `fs`/`shell` plugin exposure to the frontend.

---

## 5. Practical Build & Crate Guidance
- **Keep Local Memory Usage Lean:** Export `CARGO_BUILD_JOBS=2` when compiling locally (`aws-lc-rs`, `typst`, and Tauri v2 are heavy). In root `Cargo.toml`, use `[profile.dev] debug = "line-tables-only"` to speed up link times and cut RAM/disk pressure.
- **`aws-lc-rs` Prerequisite:** Requires `cmake` and a C compiler. Verify via `./scripts/preflight.sh`.
- **`rmcp` API Verification:** Check the exact resolved version of `rmcp` in `Cargo.lock` or crate docs before writing `#[tool_router]` macros so signatures match the installed release cleanly.
- **Cross-OS Testability:** Separate raw OS syscalls/commands (`#[cfg(target_os = "...")]`) from pure parsing/evaluation functions so Linux and Windows parser unit tests execute on every developer machine and CI runner.
- **Zero Stubs:** Do not leave `todo!()`, `unimplemented!()`, always-pass dummy checks, or `#[allow(dead_code)]` masking unfinished requirements.

---

## 6. Mandatory Execution Protocol & Gates
Work **strictly one milestone at a time**:

1. **Inspect** existing files and `BUILD_STATUS.md`.
2. **Implement** all deliverables for the active milestone per its spec.
3. **Run all standard gates:**
   ```bash
   CARGO_BUILD_JOBS=2 cargo fmt --all -- --check
   CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings
   CARGO_BUILD_JOBS=2 cargo test --workspace
   ```
4. **Run milestone-specific verification gates:**
   - **M1:**
     - `cargo run -p sec-kit-cli -- scan --profile family --format json` returns valid, redacted JSON.
     - `sec-kit mcp serve` passes a `stdio` JSON-RPC `initialize` + `tools/list` smoke test with zero non-JSON bytes on `stdout` and zero mutating tools listed.
     - `packs/mcpb/manifest.json` parses as valid JSON matching Spec 03.
   - **M2:**
     - Integration test in a temp directory runs `diff` -> `apply` -> verifies `0600` snapshot permissions (POSIX) -> `undo` -> asserts byte-identical restoration.
     - SARIF 2.1.0 output validates structurally; `--baseline` drift diff accurately reports new/resolved/unchanged findings.
     - Typst PDF test generates a non-empty PDF starting with `%PDF-` without Chromium.
   - **M3:**
     - Frontend typecheck + production build succeeds; `apps/desktop-tauri` compiles cleanly.
     - Automated test/script verifies `withGlobalTauri: false`, strict CSP, and the exact 5 IPC command allowlist.
     - Release/signing workflow YAML files parse cleanly.
5. **Update `BUILD_STATUS.md`** checkboxes and verification notes.
6. **Commit cleanly** (`git add -A && git commit -m "feat(mX): ..."`), then report results before starting the next milestone (or proceed automatically only if instructed to run autonomously).

---

## 7. Escalation & Stop Conditions
Stop cleanly, document the exact blocker in `BUILD_STATUS.md`, and ask the user if:
- A compiler error, crate API mismatch, or test failure persists after **3 focused fix attempts**.
- A step requires external secrets/accounts (Apple Developer ID certificates, App Store Connect notarization keys, Microsoft Azure Artifact Signing credentials).
- Two specification documents contain an unresolvable contradiction.
