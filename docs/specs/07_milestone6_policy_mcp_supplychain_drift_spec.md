# `sec-kit` — Document 07: Milestone 6 Specification

## Policy & Expiring Waivers, Full `MCP-*` Auto-Remediation, Deep Extension & Supply-Chain Audits, and Drift Diff HUD (`v0.4.0`)

**Status:** Active Implementation
**Target Workspace:** `sec-kit` (Rust Edition 2024, MSRV 1.88+)
**Crates Covered:** `crates/core`, `crates/os-adapters`, `crates/repo-audit`, `crates/remediate`, `crates/report`, `apps/cli`, `apps/desktop-tauri`

---

## 1. Non-Negotiable Invariants Preserved

1. **Zero New IPC Commands:** Desktop Tauri v2 stays locked to the exact **9 audited IPC commands** enforced by `scripts/tauri_hardening_audit.py`.
2. **Zero Telemetry / Zero Sidecar / Zero Inline Styles:** Pure-Rust offline parsers; WebView stays `connect-src 'none'`, `style-src 'self'`, `withGlobalTauri: false`.
3. **Centralized Redaction Boundary:** Waived findings (`reason`, `owner`, `finding`) and Drift Diff entries pass through `crates/core` scrubbing before leaving the engine.
4. **Atomic Reversible Writes:** Every new `MCP-*` remediator captures pre-images into `SnapshotTransaction` (`0600` / NTFS DACL) before writing.

---

## 2. Track 1 — Audited Policy & Expiring Waivers (`.sec-kit.toml`)

- **Module:** `crates/core/src/policy.rs`
- **Format:** Dependency-free TOML subset supporting `[[waiver]]` blocks with `rule_id`, optional `location_glob`, mandatory `reason`, `owner`, and `expires_on` (`YYYY-MM-DD`).
- **Behavior:**
  - Active waivers (`expires_on >= today`) move matching findings out of `ScanReport.findings` into `ScanReport.waived: Vec<WaivedFinding>` so they do not fail `--fail-on` gates or drag down posture grades while staying 100% visible in audits.
  - Expired waivers (`expires_on < today`) **never** suppress findings and emit `POLICY-001` (`Medium`) flagging the expired risk acceptance.
  - **SARIF 2.1.0:** Waived findings emit standard `suppressions: [{ kind: "inSource", status: "accepted", justification: "..." }]`.
  - **Typst PDF (`blueprint.typ` & `proof.typ`):** Dedicated **Waived / Risk-Accepted Findings** table when `waived` is non-empty.
  - **CLI:** `--policy <PATH>` on `sec-kit scan` (auto-discovers `<repo>/.sec-kit.toml`) + `sec-kit waive --rule ... --reason ... --owner ... --expires YYYY-MM-DD`.

---

## 3. Track 2 — Full `MCP-*` Auto-Remediation Suite

- **`McpHookHardener` (`mcp-hook-hardener`, `MCP-002`):** Quarantines compound-shell hook commands (`;`, `&&`, `||`, `$(`, `` ` ``, `>`, `|`) out of active `hooks` in `.claude/settings*.json` into an inert `_disabled_hooks_by_sec_kit` array for operator review.
- **`McpPermissionGuardRemediator` (`mcp-permission-guard`, `MCP-003`):** Resets `defaultMode: "bypassPermissions"` → `"default"`, clears `dangerouslySkipPermissions: true`, and removes dangerous bypass args (`--dangerously-skip-permissions`, `--yolo`, `--no-confirm`, `--allow-all`) from MCP configs.
- **`McpConfigHardener` (`mcp-config-hardener`, `MCP-001`):** Pins unpinned `npx`/`uvx` packages when a version hint is supplied, and removes auto-consent `-y`/`--yes` flags from unpinned `npx` runners when no version hint is set so packages never download silently without operator consent.
- Wired across both workspace and global `$HOME` AI configs in CLI (`default_remediators`) and Desktop IPC (`remediators_for`).

---

## 4. Track 3 — Live Browser Extension & Supply-Chain Audits

- **Cross-OS Browser Extension & Native Messaging Discovery (`crates/os-adapters/src/extensions.rs`):**
  - Replaces the empty default `list_browser_extensions()` stub on macOS, Linux, and Windows with read-only scanners for Chromium-family (`Chrome`, `Arc`, `Brave`, `Edge`, `Chromium`) `Extensions/*/*/manifest.json` and Firefox `extensions.json`.
  - Adds **Native Messaging Host** audit (`EXT-002`, `Profile::Family`, `Domain::Persistence`) scanning `<Browser>/NativeMessagingHosts/*.json` for missing/temp-staged host binaries or wildcard `allowed_origins`.
- **Offline Supply-Chain & Lockfile Scanner (`crates/repo-audit/src/supply_chain.rs`):**
  - Runs at `Profile::Pro`+ over `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `Cargo.toml`, `Cargo.lock`, `pyproject.toml`, and `uv.lock`.
  - **`SUPPLY-001` (High):** Dangerous `package.json` lifecycle install hooks (`preinstall`/`install`/`postinstall` invoking `curl`, `wget`, `bash`, `sh -c`, `powershell`, `node -e`, `python -c`, `eval`, or `base64`).
  - **`SUPPLY-002` (Medium):** Plaintext `http://` non-loopback package registries/tarballs, unpinned VCS/git dependencies without a commit revision, or wildcard `"*"`/`"latest"` versions in `package.json`.

---

## 5. Track 4 — Interactive Baseline vs. Current Drift Diff HUD & GA Readiness

- Extends `DriftSummary` inside existing `get_posture_insights` IPC response with `baseline_at`, `new_findings`, and `resolved_findings` (sanitized, capped at 50 each) — zero new IPC commands.
- Adds an interactive **Side-by-Side Drift Diff Viewer** (Side-by-Side / New Regressions / Resolved filter tabs) to `SolutionsPanel.tsx`, **Waived Risk Acceptances** drawer to `ProAgencyView.tsx`, and `EXT-002` coverage to `FamilyDashboard.tsx`.
- Ships `packaging/ga-signing-checklist.md` detailing the exact secrets and clean-VM verification sequence for signed GA releases.
