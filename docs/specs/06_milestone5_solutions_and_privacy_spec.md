# `sec-kit` — Document 06: Milestone 5 Specification

## From Diagnostics to Customer Solutions: Privacy Sensors, Guided Remediation & Tiered Action Engine (`v0.3.0`)

**Status:** Active Implementation (Wave 5A → 5B → 5C)
**Target Workspace:** `sec-kit` (Rust Edition 2024, MSRV 1.88+)
**Crates Covered:** `crates/os-adapters`, `crates/remediate`, `crates/report`, `apps/cli`, `apps/desktop-tauri`, `scripts/tauri_hardening_audit.py`

---

## 1. Product Philosophy: Needs-Based Tiering

Every tier inherits the core security invariants (zero sidecar runtime, `connect-src 'none'`, strict redaction boundary, atomic `0600`/NTFS-DACL rollback snapshots) while exposing capabilities strictly on a **needs basis**:

- **Tier 0 — Family Shield** *(Everyday Personal Protection — approachable, opinionated, serious defense; zero developer clutter):*
  - 8 plain-English check cards (adding **Camera, Mic & Screen Privacy** with live active-use detection).
  - Guided **Open System Settings** deep-links on every card needing attention + live **Re-check** verification loop.
  - One-click **Export Safe Report** (redacted PDF/JSON).
  - *(Wave 5C)* Opt-in Quiet Weekly Guard + manual Rust-verified Update Check.
- **Tier 1A — AI Starter Kit** *(AI Power Users & Solo Builders):*
  - Everything in Family Shield + `.env` → OS Keychain migration + **`sec-kit run -- <cmd>`** zeroized runtime secret injector.
  - Persistent **Rollback Vault** (on-disk snapshot history with one-click Undo across restarts).
  - *(Wave 5B)* Local AI Bind-Lock (`NET-002`), Suspicious Startup Quarantine (`PERSIST-001`), MCP Root/Hook hardening (`MCP-002`/`MCP-003`).
- **Tier 2 — Pro Kit** *(Engineers & Security Practitioners):*
  - Everything in AI Starter + live PQ TLS/DNS probes + full app-by-app Camera/Mic/Screen/Accessibility inventory.
  - *(Wave 5B)* Copy-Paste Edge/DNS Remediation Generator (Nginx, Caddy, Cloudflare Workers, Vercel, SPF/DMARC/CAA), Posture History & Drift Sparkline, 1-Click GitHub Actions SARIF CI Gate Export.
- **Tier 3 — Agency Audit** *(Consultants, MSPs & Security Teams):*
  - Everything in Pro Kit + FinOps Cost-Leak Monitor + Compliance Crosswalk.
  - *(Wave 5B)* White-Label Branding Studio (`BrandConfig` UI), Multi-Repo Portfolio Batch Audit, Before → After Remediation Proof PDF.

---

## 2. Wave 5A Deliverables (This Wave)

### 2.1 Cross-OS Camera, Microphone & Screen-Access Privacy Scanner (`PRIV-001`–`PRIV-004`)
Module: `crates/os-adapters/src/privacy.rs` (pure parsers + OS collectors):

| Rule ID | Sensor / Surface | Severity | Detection Mechanism |
| :--- | :--- | :--- | :--- |
| `PRIV-001` | **Camera Access** | `High` if actively in use right now; `Medium` for unexpected non-OS grants | Windows `CapabilityAccessManager\ConsentStore\webcam` (`LastUsedTimeStop == 0` = live!); macOS user TCC `kTCCServiceCamera` + active camera daemon check; Linux open `/dev/video*` FDs (`/proc/*/fd`) + `video` group |
| `PRIV-002` | **Screen Recording / Capture** | `High` if actively capturing or non-OS grant detected | Windows `ConsentStore\graphicsCaptureWithoutBorder` & `graphicsCaptureProgrammatic`; macOS TCC `kTCCServiceScreenCapture` (when readable) + active screen-capture / remote-control check; Linux XDG portal / PipeWire screencast check |
| `PRIV-003` | **Microphone Access** | `High` if actively in use by unexpected non-OS app; `Low`/`Medium` for broad grants | Windows `ConsentStore\microphone`; macOS user TCC `kTCCServiceMicrophone`; Linux `/dev/snd/pcm*c*` active capture FD check |
| `PRIV-004` | **Accessibility / Input Monitoring** | `High` for non-OS/unsigned apps granted input monitoring or accessibility | macOS TCC `kTCCServiceAccessibility` / `kTCCServiceListenEvent` (when readable); Linux `input` group membership |

Privacy & safety invariants:
- Strictly **read-only**. Never prompts for sudo, never demands Full Disk Access, never opens the camera/mic itself.
- Pure parser functions (`parse_windows_consent_store`, `parse_macos_tcc_csv`, `parse_linux_video_holders`) are unit-tested on all platforms.

### 2.2 Zeroized Keychain Runtime Resolver (`sec-kit run`)
- Command: `sec-kit run [--env-file <PATH>] -- <COMMAND> [ARGS...]`
- Reads `.env` (default `.env` in current working directory), parses `KEY=sec-kit://keychain/<service>/<account>` entries (and standard non-secret `KEY=VALUE` lines), loads each secret from the OS Keychain via `keyring::Entry`, wraps in `zeroize::Zeroizing<String>`, and injects into the spawned child process via `std::process::Command::env` (never through a shell, never writing plaintext to disk, never logging secret values).
- Exits with the exact child exit code.

### 2.3 Persistent Rollback Vault (`list_snapshots` + `sec-kit snapshots`)
- `sec_kit_remediate::snapshot::list_snapshots()` / `list_snapshots_at(root)` enumerates all valid `manifest.json` snapshots newest-first.
- Exposed via CLI (`sec-kit snapshots [--json]`) and desktop IPC (`list_snapshots`), rendered in **AI Starter Kit** so users can inspect applied changes and roll back any previous snapshot even after restarting the app.

### 2.4 Allowlisted OS Settings Deep-Links (`open_system_setting`)
- Closed Rust enum `SystemSettingTarget` (zero arbitrary strings or URLs):
  - `DiskEncryption`, `Firewall`, `SystemUpdates`, `PrivacyCamera`, `PrivacyMicrophone`, `PrivacyScreenRecording`, `PrivacyAccessibility`, `ScreenSharing`, `NetworkDns`.
- Mapped purely inside Rust to hardcoded OS settings panes:
  - **macOS:** `/usr/bin/open` with hardcoded `x-apple.systempreferences:com.apple.preference.security?...` URIs (no shell).
  - **Windows:** `C:\Windows\explorer.exe` with hardcoded `ms-settings:...` URIs (no shell).
  - **Linux:** `gnome-control-center` / `systemsettings` with hardcoded panel names (no shell).
- `scripts/tauri_hardening_audit.py` enforces the exact 7-command IPC surface (`run_scan`, `preview_remediation`, `apply_remediation`, `undo_remediation`, `export_report`, `list_snapshots`, `open_system_setting`) and statically asserts `open_system_setting` only accepts the closed `SystemSettingTarget` enum.

---

## 3. Subsequent Waves (Spec'd for Wave 5B & 5C)

- **Wave 5B:** +5 safe auto-remediators (`NET-002` local AI bind-lock, `PERSIST-001` startup quarantine, `MCP-002`/`MCP-003` root & hook hardening, Edge/DNS copy-paste config generator), Posture History & Drift Sparkline, Agency White-Label Branding Studio UI, Multi-Repo Portfolio Batch Audit, Before → After Remediation Proof PDF, and 1-Click GitHub Actions SARIF CI Gate Export.
- **Wave 5C:** Opt-in local Scheduled Posture Guard (LaunchAgent / Task Scheduler / systemd user timer, silent unless new High/Critical drift) + manual Rust-only Signed Update Check + Killua live E2E/UI QA sweep.
