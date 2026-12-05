# `sec-kit` Build Status & Milestone Tracker

> **Agent instruction:** Update checkboxes (`[x]`) and add brief verification notes as you complete each item. Do not move to the next milestone until all verification gates for the current milestone pass.

## Phase 0 — Preflight & Spec Verification
- [ ] All 5 specification files placed in `docs/specs/` (`01` through `05`) — **BLOCKER: absent from handoff; only `docs/specs/README.md` exists. M1 built to `AGENT_HANDOFF.md` invariants and the checklist below.**
- [x] Toolchain verified via `./scripts/preflight.sh` (`git`, `rustc >= 1.88`, `cargo`, `cmake`; `node` for M3) — rustc/cargo 1.97.0, cmake present, node present.
- [x] Existing workspace state audited — handoff shipped docs only (no source); M1 implemented clean, no prior crates to preserve.

---

## Milestone 1 — Core Engine, Probes, Audits, CLI & Read-Only MCP Server
*Specs: `01_master_architecture_and_roadmap.md`, `02_milestone1_core_net_os_repo_spec.md`, `03_milestone1_mcp_server_and_mcpb_spec.md`*

- [x] Root `Cargo.toml` workspace (Edition 2024, MSRV 1.88+, shared workspace dependencies, lean dev debuginfo) — `resolver = "3"`, `debug = "line-tables-only"`.
- [x] `crates/core`: Additive `Profile` (`family` < `starter` < `pro` < `agency`), `Finding`/`ScanReport`, `Finding::sanitized()` redaction boundary + unit tests, `AuditCheck` trait — 28 tests, incl. token/PEM/email/home-path/IP scrubbing and report-level sanitization.
- [x] `crates/net-probes`: Pure-Rust PQ TLS (`rustls` + `aws-lc-rs` + `prefer-post-quantum`, `X25519MLKEM768` check, TLS 1.2 downgrade probe), HTTPS security headers, `hickory-resolver` DNS checks (DNSSEC DS, CAA, SPF, DMARC, HTTPS/SVCB ECH) — 15 tests; findings pure-function tested.
- [x] `crates/os-adapters`: `OsAdapter` trait + standard macOS implementation + Linux/Windows baselines — 25 tests; Linux/Windows parsers run on all hosts, commands use absolute paths and fixed arg slices.
- [x] `crates/repo-audit`: AI/MCP config auditor (`claude_desktop_config.json`, `.cursor/mcp.json`, `.claude/settings.json`), static crypto/auth/sandbox/package checks — 18 tests; MCP/Claude config, static crypto/TLS/auth/sandbox rules, inline `sec-kit:ignore` suppressions
- [x] `apps/cli`: `sec-kit scan | diff | apply | undo | report | mcp serve` command surface + M1 scan & MCP serve wiring — `scan` (host/repo/domain/all, text/JSON, `--fail-on`, `--output`), `checks`, `mcp serve`
- [x] `crates/mcp-server`: Official `rmcp` `#[tool_router]` strictly read-only / diff-only server wired to `HostAuditSuite`, `audit_single_domain`, `RepoAuditSuite`; all tracing strictly to `stderr` — rmcp 3.12 `#[tool_router]`; exactly 3 tools (`host_audit`, `repo_audit`, `audit_domain`); stderr-only tracing
- [x] `packs/mcpb/manifest.json`: Claude Desktop `.mcpb` bundle manifest matching Spec 03 — binary bundle manifest, 3-platform compatibility, no env secrets

### Milestone 1 Verification Gates
- [x] `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check` passes — clean after `cargo fmt --all`.
- [x] `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings` passes — zero warnings across all targets.
- [x] `CARGO_BUILD_JOBS=2 cargo test --workspace` passes — **89 tests**, 0 failures (core 28, mcp-server 3, net-probes 15, os-adapters 25, repo-audit 18). Redaction tests assert secrets/PII never survive serialization.
- [x] CLI smoke test: `sec-kit scan --profile family --format json` outputs valid redacted JSON — valid envelope, 13 checks run, 5 findings, empty stderr, no token/home-path leaks.
- [x] MCP smoke test: `sec-kit mcp serve` handles `initialize` and `tools/list` over `stdio` — 2/2 stdout lines valid JSON-RPC, exactly 3 read-only tools, logs on stderr, `tools/call` verified for `host_audit` and `repo_audit` with redacted payloads.

---

## Milestone 2 — Cross-OS Parity, Remediation Engine, FinOps & Reporting
*Spec: `04_milestone2_cross_os_remediate_and_pdf_spec.md`*

- [ ] `crates/os-adapters/src/linux.rs`: Full standard Linux parity (`systemd`, LUKS/dm-crypt, `ufw`/firewall, `/proc` listeners, persistence, DNS/hosts, browser/remote-access checks) + parser unit tests
- [ ] `crates/os-adapters/src/windows.rs`: Full standard Windows parity (BitLocker, Windows Firewall, Registry/Scheduled Tasks, `GetExtendedTcpTable`, DNS/hosts, remote-access checks) + parser unit tests
- [ ] `crates/remediate`: Unified diff preview (`--dry-run` default), atomic owner-only rollback snapshots (`0600` POSIX / user-only DACL Windows), verified `undo`, `keyring-rs` + `zeroize` secret migration, SSH hybrid PQ (`mlkem768x25519-sha256`) config patcher
- [ ] `crates/repo-audit`: Agency FinOps cost-leak rules (`FINOPS-001`–`004`) + unit fixtures
- [ ] `crates/report`: JSON, SARIF 2.1.0 exporter, `--baseline` drift diff engine, compliance crosswalks (OWASP Agentic Top 10 / NIST PQC / SOC 2 CC6/CC7), embedded Typst PDF report generator
- [ ] `apps/cli`: Wire `diff`, `apply`, `undo`, `report` (`--format json|sarif|pdf`, `--baseline`)

### Milestone 2 Verification Gates
- [x] `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check` passes — clean after `cargo fmt --all`.
- [x] `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings` passes — zero warnings across all targets.
- [ ] `CARGO_BUILD_JOBS=2 cargo test --workspace` passes
- [ ] Remediation round-trip integration test: `diff` -> `apply` -> verify snapshot permissions (`0600` on POSIX) -> `undo` -> assert byte-identical restore
- [ ] SARIF 2.1.0 output validates structurally; `--baseline` drift diff detects new/resolved/unchanged findings
- [ ] Typst PDF generation test outputs a valid non-empty PDF (`%PDF-` magic bytes) without Chromium

---

## Milestone 3 — Hardened Tauri v2 Desktop App, Signing & Release QA
*Spec: `05_milestone3_tauri_desktop_and_signing_spec.md`*

- [ ] `apps/desktop-tauri`: Tauri v2 app importing workspace crates directly (zero sidecar)
- [ ] Security hardening: `withGlobalTauri: false`, strict CSP, exact 5 typed IPC commands per Spec 05
- [ ] Family Shield UI (`--profile family`): Green/yellow/red traffic-light dashboard, plain-language remediation cards, one-click scrubbed "Export Safe Report"
- [ ] Tier 1A/1B/2 UI views: Profile selector, diff preview drawer, Keychain migration flow, PDF/JSON export
- [ ] CI/CD & Signing workflows (`.github/workflows/`): Apple Developer ID + Notarization (`.dmg`), Microsoft Azure Artifact Signing (`.msi`), Linux Sigstore/Cosign release artifacts
- [ ] Clean-VM QA test harness & release checklist script

### Milestone 3 Verification Gates
- [ ] Frontend typecheck + production build succeeds
- [ ] `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`, `clippy -D warnings`, and `cargo test --workspace` pass including `apps/desktop-tauri`
- [ ] Automated config audit confirms `withGlobalTauri: false`, strict CSP, and only the 5 allowed IPC commands
- [ ] CI/release workflow files lint cleanly

---

## Blockers / Escalation Log
*(Agent: record any unresolved blocker here before stopping.)*
- **Specs 01–05 missing.** `docs/specs/` contains only `README.md`; the handoff package shipped no specification files. Milestone 1 was reconciled against `AGENT_HANDOFF.md` §4 security invariants and the checklist above. Spec-derived details (exact CLI flag matrix, rule-ID catalog, `.mcpb` field names) may need adjustment once Specs 01–03 land.
- **Handoff contained no source tree.** All M1 crates were implemented from scratch; there was no prior code to preserve.
