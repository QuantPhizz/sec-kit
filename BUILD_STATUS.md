# `sec-kit` Build Status & Milestone Tracker

> **Agent instruction:** Update checkboxes (`[x]`) and add brief verification notes as you complete each item. Do not move to the next milestone until all verification gates for the current milestone pass.

## Phase 0 — Preflight & Spec Verification
- [x] All 5 specification files placed in `docs/specs/` (`01` through `05`) — present and reviewed; M1 reconciled against Specs 01–03.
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

- [x] `crates/os-adapters/src/linux.rs`: Full standard Linux parity (`systemd`, LUKS/dm-crypt, `ufw`/`firewalld`/`nft`, `/proc` listeners, persistence, DNS/hosts, remote-access checks) + parser unit tests
- [x] `crates/os-adapters/src/windows.rs`: Full standard Windows parity (BitLocker, Windows Firewall, Registry/Scheduled Tasks, native `GetExtendedTcpTable`, DNS/hosts, remote-access checks) + parser unit tests
- [x] `crates/remediate`: Unified diff preview (`--dry-run` default), atomic owner-only rollback snapshots (`0600` POSIX / user-only DACL Windows), verified `undo`, `keyring-rs` + `zeroize` secret migration, SSH hybrid PQ (`mlkem768x25519-sha256`) config patcher — dry-run default unified diff, 0600/DACL atomic writes, 0700 snapshots, verified undo with drift abort + `--force`, keyring+zeroize migration, PQ SSH KEX, git SSH signing, MCP pinning
- [x] `crates/repo-audit`: Agency FinOps cost-leak rules (`FINOPS-001`–`004`) + unit fixtures — agency-gated, fixture-tested; zero false positives on bounded fixtures
- [x] `crates/report`: JSON, SARIF 2.1.0 exporter, `--baseline` drift diff engine, compliance crosswalks (OWASP Agentic Top 10 / NIST PQC / SOC 2 CC6/CC7), embedded Typst PDF report generator — SARIF 2.1.0, baseline drift, OWASP/NIST/SOC2 crosswalk, embedded Typst PDF (typst-assets fonts, zero Chromium)
- [x] `apps/cli`: Wire `diff`, `apply`, `undo`, `report` (`--format json|sarif|pdf`, `--baseline`)

### Milestone 2 Verification Gates
- [x] `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check` passes — clean after `cargo fmt --all`.
- [x] `CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings` passes — zero warnings across all targets.
- [x] `CARGO_BUILD_JOBS=2 cargo test --workspace` passes — 181 tests, 0 failures (run with `-j 2`; see verification notes).
- [x] Remediation round-trip integration test: `diff` -> `apply` -> verify snapshot permissions (`0600` on POSIX) -> `undo` -> assert byte-identical restore — verified live via CLI.
- [x] SARIF 2.1.0 output validates structurally; `--baseline` drift diff detects new/resolved/unchanged findings — schema/version/tool/rules/results/fingerprints asserted; drift reported 2 new, exit code 1.
- [x] Typst PDF generation test outputs a valid non-empty PDF (`%PDF-` magic bytes) without Chromium — 40 KB artifact, `%PDF-1.7`, byte-deterministic, fonts embedded from `typst-assets`.

---

## Milestone 3 — Hardened Tauri v2 Desktop App, Signing & Release QA
*Spec: `05_milestone3_tauri_desktop_and_signing_spec.md`*

- [x] `apps/desktop-tauri`: Tauri v2 app importing workspace crates directly (zero sidecar) — six `sec-kit-*` libraries linked in; `otool -L` shows only system frameworks (AppKit/WebKit/CoreFoundation). No Node, Python, or Chromium process.
- [x] Security hardening: `withGlobalTauri: false`, strict CSP, exact 5 typed IPC commands per Spec 05 — CSP is `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none';` (no `unsafe-inline`, stricter than the Spec 05 example, matching the CI audit).
- [x] Family Shield UI (`--profile family`): Green/yellow/red traffic-light dashboard, plain-language remediation cards, one-click scrubbed "Export Safe Report" — 7 cards per Spec 05 §4.1; all styling is compile-time Tailwind classes, zero inline styles.
- [x] Tier 1A UI: `StarterWizard.tsx` with keychain migration flow, per-action unified diff review and selection, apply, and one-click undo. `ReportModal.tsx` handles JSON/PDF export through the native Save dialog. Tier 1B/2 views remain out of scope for v1 M3 (Spec 05 defines only Tier 0 and Tier 1A).
- [x] CI/CD & Signing workflows (`.github/workflows/release.yml`): Apple Developer ID + Hardened Runtime + `notarytool` + `stapler` (`.dmg`), Microsoft Azure Trusted Signing with RFC 3161 timestamp (`.msi`/NSIS), Linux keyless Sigstore `cosign sign-blob` + `SHA256SUMS.txt` + SLSA build provenance attestation.
- [x] Clean-VM QA test harness & release checklist script — `scripts/release_checklist.sh` (checksums, Gatekeeper/`spctl`/`stapler`, Authenticode, `cosign verify-blob`, offline redaction smoke) and `packaging/qa-matrix.md`.

### Milestone 3 Verification Gates
- [x] Frontend typecheck + production build succeeds — `tsc --noEmit` clean under `strict` + `noUncheckedIndexedAccess`; `vite build` emits 157 kB JS / 13 kB CSS.
- [x] `CARGO_BUILD_JOBS=2 cargo fmt --all -- --check`, `clippy -D warnings`, and `cargo test --workspace -j 2` pass including `apps/desktop-tauri` — **195 tests**, 0 failures (13 in the desktop IPC layer).
- [x] Automated config audit confirms `withGlobalTauri: false`, strict CSP, and only the 5 allowed IPC commands — `scripts/tauri_hardening_audit.py` is the single source of truth for CI and local runs; verified to fail on tampered config (withGlobalTauri, unsafe-inline, remote CSP origin, missing `connect-src 'none'`, `externalBin`).
- [x] CI/release workflow files lint cleanly — both parse; `release.yml` exposes `verify`, `macos`, `windows`, `linux`, `publish`; `ci.yml` gains a frontend job.

---

## Milestone 4 — Pro & Agency Desktop HUD, Agent Skill Packs & `.mcpb` Packaging
- [x] `apps/desktop-tauri`: Tier 1B (`Pro Kit`) and Tier 2 (`Agency Audit`) views (`src/views/ProAgencyView.tsx` + 4-tier navigation in `src/App.tsx`), keeping the strict 5-IPC, zero-inline-style CSP, and zero-network WebView contract intact.
- [x] Pro & Agency HUD telemetry: Posture grade badge (exact parity with `crates/report/src/pdf.rs`), pure-SVG severity distribution chart, interactive domain & severity filters, live PQ TLS / DNS domain probe controls, Agency FinOps Cost-Leak Monitor (`FINOPS-001`–`004`), live Compliance Crosswalk (OWASP Agentic / NIST PQC / SOC 2 / FinOps), Pro/Agency `Preview → Apply → Undo` remediation panel, and executive PDF/JSON blueprint export.
- [x] `packs/skills/`: Read-only-first agent remediation playbooks (`sec-kit-audit`, `sec-kit-pq-hardening`, `sec-kit-ai-mcp-safety`) per Spec 01 §3.
- [x] `scripts/build_mcpb.sh`: Deterministic `.mcpb` binary bundle packager with `packs/mcpb/manifest.json` schema & secret-env validation.

---

## Milestone 3 Verification Notes
- Windows DACL fix: `atomic_write_owner_only` now opens files with `WRITE_DAC` in the access mask (std does not request it, which made `SetSecurityInfo` return `ERROR_ACCESS_DENIED`/5). The SDDL is built from the real process user SID (`OpenProcessToken` → `GetTokenInformation(TokenUser)` → `ConvertSidToStringSidW`) as `D:P(A;;FA;;;<sid>)(A;;FA;;;SY)`, replacing `OW`/`CO` placeholders that restricted owner access. The DACL is extracted with `GetSecurityDescriptorDacl` and passed explicitly — a null DACL with `DACL_SECURITY_INFORMATION` would have removed protection entirely. Snapshot directories get the same owner-only DACL via `SetNamedSecurityInfoW`, and replacing an existing owner-only target falls back to remove-then-rename on NTFS.
- Portability audit: all Unix permission assertions are behind `#[cfg(unix)]`; `HOME`/`USERPROFILE` resolution is centralised; path comparisons canonicalise both sides. Tests that read or mutate `HOME`/`cwd` now all hold the shared `ENV_LOCK`.
- CI runs `cargo test --workspace --no-fail-fast` so multi-crate failures surface in one run.
- Project-folder picker (additive, optional): `run_scan` now always audits the device **and** the global AI stack, then adds the selected project folder on top. A missing `repo_path` no longer substitutes the process working directory, so packaged `.app`/`.msi` users no longer audit their install location.
- `preview_remediation` and `apply_remediation` accept an optional `repo_path` and resolve the workspace from it (or `SEC_KIT_WORKSPACE`), never from `cwd`. The keychain migrator is only registered when a project folder is selected, so `.env` migration cannot target the wrong tree.
- Capabilities add `dialog:allow-open` beside `dialog:allow-save`; `tauri-plugin-fs` and `tauri-plugin-shell` remain absent. The hardening audit now allowlists exactly those two dialog permissions and fails on `dialog:default`, any other `dialog:*`, `fs:*`, `shell:*`, `http:*`, or a sixth IPC command.
- Covered by headless tests: no-`cwd`-scan, project-additive scan, `preview → apply → undo` round-trip against a disposable tempdir with an injected `MemoryKeyStore`, and invalid `repo_path` rejection.
- Post-walkthrough polish (`fix(v1)`): removed `plugins.dialog` from `tauri.conf.json` so `tauri-plugin-dialog` initialises without panicking, raised the default window to 780 px so all seven Family Shield cards sit above the fold, and made the Starter tab run its own `starter`-profile scan (host-only scans now audit `~/.claude*`, Claude Desktop, and Cursor configs).
- Listener reporting now has a single `NET-002` producer: dual-stack sockets are deduplicated by `(process, port)`, and built-in Apple daemons (ControlCenter on 5000/7000, `rapportd`) are reported at `Info` with AirDrop & Handoff guidance instead of a medium "bind to loopback" instruction. `PERSIST-002` deduplicates vendor names.
- Typst output: the crosswalk Rule column is `auto` with each ID/control wrapped in a non-breaking `#box`; internal routing hints (`ingress`, `exposure`, …) are filtered out of Controls so only `SOC2-*`/`NIST-*`/`OWASP-*`/`FINOPS-*` appear; the Engagement row is omitted when unset and the footer reads `sec-kit · <Profile>`.
- The Spec 05 example CSP contains `style-src 'self' 'unsafe-inline'`, which the repository's own `tauri-hardening-audit` rejects. The stricter form (`style-src 'self'`) was implemented: all UI styling is Tailwind classes and the audit fails the build on any inline `style={...}`.
- Spec 05 names two commands `undo_snapshot` and `export_safe_report`; the delivery uses the five names specified for this milestone (`run_scan`, `preview_remediation`, `apply_remediation`, `undo_remediation`, `export_report`). The audit pins the count to exactly five.
- `tauri build` bundling (dmg/msi/deb) requires Apple/Azure signing credentials and therefore runs only in `release.yml`; locally the crate, the frontend, and the IPC layer build and test cleanly.

## Milestone 2 Verification Notes
- Gates run with `CARGO_BUILD_JOBS=2`; `cargo test --workspace` must be invoked with `-j 2` in this sandbox (the default jobserver exceeds the shell's command-size limit).
- Security defects found and fixed during verification: keychain diffs printed the raw secret (diffs are now scrubbed before display); the scrubber redacted its own `sec-kit://keychain/` references; `sntrup761x25519-sha512@openssh.com` was misclassified as an email; assignment scrubbing rewrote `=` to `:`.
- Windows cross-compilation of the full workspace needs a Windows C toolchain for `aws-lc-sys`; `sec-kit-os-adapters` (including `GetExtendedTcpTable`) cross-checks clean.

## Blockers / Escalation Log
*(Agent: record any unresolved blocker here before stopping.)*
- **Resolved:** Specs 01–05 landed at commit `894336e`; M1 reconciled and Blocker 1 cleared.
- **Resolved:** Handoff shipped no source tree; all M1 crates were implemented from scratch and now match Specs 01–03.

## Milestone 1 Reconciliation (Specs 01–03)
- `Finding` now carries the full Spec 02 §3.2 schema: `rule_id`, `min_profile`, `severity`, `domain`, `title`, `plain_summary`, `technical_detail`, `location`, `remediation`, `auto_fixable`, `compliance_tags`.
- `Domain` variants match Spec 02 §3.2 (`OsHygiene`, `Persistence`, `SecretsAtRest`, `CryptoAndPq`, `EdgeAndTls`, `AiAndMcp`, `CodeSecurity`, `FinOpsEfficiency`) and derive from the rule prefix.
- Rule IDs migrated to the Spec 01 §4 taxonomy (`OS-`, `PERSIST-`, `NET-`, `SECRET-`, `PQ-`, `EDGE-`, `DNS-`, `MCP-`, `CODE-`, `FINOPS-`).
- `OsAdapter` exposes the Spec 02 §5 surface: `disk_encryption`, `firewall_status`, `list_persistence`, `list_listening_ports`, `inspect_ssh_hygiene`, plus `HostAuditSuite`.
- Family Shield checks added: launchd/systemd/registry/scheduled-task persistence, unsigned and temp-staged startup binaries, `argv` secret exposure, AnyDesk/TeamViewer/RustDesk/ScreenConnect detection, browser extension permission audit, DoH state, hosts-file overrides, SSH ACLs and PQ KEX.
- MCP surface is exactly the Spec 03 §2 five tools: `audit_host`, `probe_edge`, `audit_ai_stack`, `scan_repo`, `preview_patch`; stdout stays pure JSON-RPC and `scan_repo` on a missing path returns JSON-RPC `-32602`.
- `packs/mcpb/manifest.json` matches Spec 03 §4.1 byte-for-byte in structure.
- Gates after reconciliation: fmt clean, clippy `-D warnings` clean, **116 tests passing**.
