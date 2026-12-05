# Copy-Pasteable Agent Kick-Off Prompts

Use these prompts in **Claude Code**, **Cursor Agent**, or **Codex CLI** from the root of your `sec-kit` repository after placing all 5 spec files into `docs/specs/` and passing `./scripts/preflight.sh`.

---

## Recommended: Phased Execution (Highest Reliability)

### Prompt 1 — Audit Existing Code & Finish Milestone 1
```text
Read AGENT_HANDOFF.md, AGENTS.md, BUILD_STATUS.md, and docs/specs/01_master_architecture_and_roadmap.md, 02_milestone1_core_net_os_repo_spec.md, and 03_milestone1_mcp_server_and_mcpb_spec.md.

First, inspect the existing repository and preserve any working Milestone 1 code rather than rewriting it blindly. Then complete all remaining Milestone 1 deliverables—specifically crates/mcp-server (official Rust rmcp SDK with #[tool_router], strictly read-only/diff-only, all tracing strictly to stderr) and packs/mcpb/manifest.json—plus full unit and integration tests.

Run all cargo commands with CARGO_BUILD_JOBS=2. Execute every Milestone 1 verification gate in AGENT_HANDOFF.md and BUILD_STATUS.md (cargo fmt, cargo clippy -D warnings, cargo test, CLI JSON scan smoke test, and MCP stdio initialize + tools/list smoke test). Fix any failures, update BUILD_STATUS.md, commit cleanly, and stop for my review before starting Milestone 2.
```

### Prompt 2 — Build & Verify Milestone 2
```text
Read AGENT_HANDOFF.md, AGENTS.md, BUILD_STATUS.md, and docs/specs/04_milestone2_cross_os_remediate_and_pdf_spec.md.

Implement all Milestone 2 deliverables cleanly:
1. Full Linux and Windows parity in crates/os-adapters (separating OS syscalls/FFI from pure parsers so parser tests run on every OS).
2. crates/remediate with --dry-run default, unified diff preview, atomic owner-only rollback snapshots (0600 POSIX / user-only DACL Windows), verified undo, keyring-rs + zeroize secret migration, and hybrid PQ SSH config upgrades.
3. Agency FinOps rules (FINOPS-001 through FINOPS-004) in crates/repo-audit with unit fixtures.
4. crates/report with JSON, SARIF 2.1.0, --baseline drift diffs, compliance crosswalks, and embedded pure-Rust Typst PDF generation (no Chromium).
5. Full CLI wiring in apps/cli for diff, apply, undo, and report.

Run all cargo commands with CARGO_BUILD_JOBS=2. Execute all Milestone 2 verification gates in AGENT_HANDOFF.md and BUILD_STATUS.md (including remediation diff->apply->undo round-trip tests and Typst %PDF- verification). Fix any failures, update BUILD_STATUS.md, commit cleanly, and stop for my review before starting Milestone 3.
```

### Prompt 3 — Build & Verify Milestone 3
```text
Read AGENT_HANDOFF.md, AGENTS.md, BUILD_STATUS.md, and docs/specs/05_milestone3_tauri_desktop_and_signing_spec.md.

Implement all Milestone 3 deliverables:
1. Hardened Tauri v2 desktop app in apps/desktop-tauri importing core Rust crates directly (withGlobalTauri: false, strict CSP, exact 5 typed IPC commands).
2. Family Shield green/yellow/red dashboard with one-click scrubbed "Export Safe Report", plus Starter/Pro/Agency views.
3. Release signing & notarization workflows (Apple Developer ID + Notarization, Microsoft Azure Artifact Signing, Linux Sigstore/Cosign).
4. Clean-VM QA checklist and automated hardening verification script.

Run all Milestone 3 verification gates in AGENT_HANDOFF.md and BUILD_STATUS.md, verify security hardening programmatically, update BUILD_STATUS.md, and commit cleanly.
```

---

## Alternative: Single Autonomous Multi-Milestone Run (Hands-Off)

```text
Read AGENT_HANDOFF.md, AGENTS.md, BUILD_STATUS.md, and all five specification files in docs/specs/ (01 through 05).

Execute the complete clean-room v1 build of sec-kit sequentially across Milestone 1, Milestone 2, and Milestone 3.

Strict operating rules:
1. Inspect existing files first and preserve valid work.
2. Run local cargo commands with CARGO_BUILD_JOBS=2.
3. Complete one milestone fully, pass ALL verification gates in AGENT_HANDOFF.md and BUILD_STATUS.md (fmt, clippy -D warnings, tests, smoke tests), fix every error/warning, update BUILD_STATUS.md, and create a clean git commit (e.g. "feat(m1): complete milestone 1 core, cli, and mcp server") BEFORE starting the next milestone.
4. Never leave todo!(), unimplemented!(), stubbed checks, or disabled lints.
5. Enforce every security invariant in AGENT_HANDOFF.md (Finding::sanitized() redaction boundary, strictly read-only MCP server with stderr-only tracing, --dry-run default with atomic 0600/DACL rollback snapshots, withGlobalTauri: false + strict CSP + 5 IPC commands).
6. If any gate fails after 3 fix attempts or requires external signing secrets, stop cleanly, log the exact blocker in BUILD_STATUS.md, and report back.
```
