# `sec-kit` — Document 05: Milestone 3 Specification

## Hardened Tauri v2 Desktop App, Code Signing, Distribution & Clean-VM QA Matrix

**Status:** Ready for Implementation (Milestone 3)

**Target Workspace:** `sec-kit` (Rust Edition 2024, MSRV 1.88+)

**Crates Covered:** `apps/desktop-tauri`, `.github/workflows/release.yml`, `packaging/`

## 1. Milestone 3 Objectives & Security Invariants

Milestone 3 packages the `sec-kit` Rust core into a **signed, zero-sidecar Tauri v2 desktop application** targeting non-technical family members (Tier 0 — Family Shield) and AI power users (Tier 1A — AI Starter Kit), while maintaining the same strict security boundaries as the CLI and MCP server:

1. **Zero Sidecar Runtime:** `apps/desktop-tauri/src-tauri` imports `sec-kit-core`, `sec-kit-os-adapters`, `sec-kit-net-probes`, `sec-kit-repo-audit`, `sec-kit-remediate`, and `sec-kit-report` directly as Rust library dependencies. No bundled Node.js, Python, or external binaries.
2. **Locked-Down WebView:** `withGlobalTauri: false`, strict Content Security Policy (`connect-src 'none'`), zero `tauri-plugin-shell` or `tauri-plugin-fs` exposure to the frontend, and explicit Tauri v2 capability scoping.
3. **Minimal Typed IPC Surface:** Exactly **5 typed IPC commands** bridge the UI and the Rust core. Every response is scrubbed through `Finding::sanitized()` before crossing the IPC boundary.
4. **Reproducible, Signed Distribution:** Apple Developer ID + Notarization (macOS), Microsoft Azure Artifact Signing (Windows), and Sigstore keyless signing + SLSA provenance (Linux).

## 2. Hardened Tauri v2 Architecture (`apps/desktop-tauri`)

### 2.1 Directory Layout

```text
apps/desktop-tauri/
├── package.json                 # Frontend build only (Vite + TypeScript + Tailwind)
├── index.html
├── src/                         # Minimal, zero-telemetry frontend
│   ├── main.tsx
│   ├── ipc.ts                   # Strictly typed wrappers for the 5 IPC commands
│   ├── views/
│   │   ├── FamilyDashboard.tsx  # Tier 0: Green/Yellow/Red traffic-light cards
│   │   ├── StarterWizard.tsx    # Tier 1A: Keychain migration & MCP diff review
│   │   └── ReportModal.tsx      # One-click scrubbed "Export Safe Report"
└── src-tauri/
    ├── Cargo.toml               # Depends directly on ../../crates/*
    ├── tauri.conf.json          # Hardened CSP & bundle config
    ├── capabilities/
    │   └── default.json         # Minimal window permissions
    └── src/
        ├── main.rs
        └── commands.rs          # The 5 typed IPC commands
```

### 2.2 Hardened `tauri.conf.json` Security Controls

```json
{
  "$schema": "https://schema.tauri.app/config/2",
  "productName": "Sec-Kit",
  "identifier": "dev.seckit.desktop",
  "app": {
    "withGlobalTauri": false,
    "security": {
      "csp": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; frame-ancestors 'none';",
      "assetProtocol": {
        "enable": false
      }
    },
    "windows": [
      {
        "title": "Sec-Kit Security Shield",
        "width": 1040,
        "height": 720,
        "minWidth": 860,
        "minHeight": 600,
        "resizable": true
      }
    ]
  }
}
```

* **`connect-src 'none'`:** Guarantees the WebView can never make outbound HTTP/WebSocket telemetry or exfiltration calls. All network probes (PQ TLS, DNS) execute exclusively inside `crates/net-probes` in Rust.
* **`withGlobalTauri: false`:** Prevents untrusted scripts from accessing `window.__TAURI__`; frontend imports `@tauri-apps/api/core` explicitly at build time.
* **No `fs` / `shell` Plugins:** The frontend cannot read arbitrary files or spawn processes. File export paths are selected via the native OS Save Dialog (`tauri-plugin-dialog`, scoped solely to `dialog:allow-save` in `capabilities/default.json`).

## 3. The 5 Typed IPC Commands (`src-tauri/src/commands.rs`)

All commands return `Result<T, UiError>` where `UiError` is a sanitized, serializable error struct (never raw OS stack traces or file contents).

| # | IPC Command | Request Payload | Response Payload | Security & Profile Guardrails |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `run_scan` | `{ profile: Profile, repo_path?: String, domains: Vec<String> }` | `ScanReport` (sanitized) | Runs `HostAuditSuite` + optional `RepoAuditSuite`/`net-probes` on a Tokio worker pool. Emits scrubbed findings only. |
| 2 | `preview_remediation` | `{ profile: Profile, finding_ids: Vec<String> }` | `Vec<PlannedAction>` | Strictly read-only (`--dry-run`). Returns redacted unified diffs. Rejects `Profile::Family` for any system-service mutation. |
| 3 | `apply_remediation` | `{ action_ids: Vec<String>, user_confirmed: bool }` | `SnapshotManifest` | Requires `user_confirmed == true`. Executes atomic `0600`/user-DACL writes via `crates/remediate` and returns the rollback `snapshot_id`. |
| 4 | `undo_snapshot` | `{ snapshot_id: String, force: bool }` | `UndoResult` | Verifies SHA-256 post-image hashes before restoring pre-image bytes; aborts on drift unless `force == true`. |
| 5 | `export_safe_report` | `{ report: ScanReport, format: "json" \| "pdf", dest_path: String }` | `ExportResult` | Re-runs `report.sanitized()` defensively, then writes JSON or deterministic Typst PDF to the user-selected path. |

## 4. Tier-Aware Desktop UX

### 4.1 Tier 0 — Family Shield (`--profile family`, Default Landing View)

Designed for non-technical family members with **zero jargon** and **strictly read-only** posture on system services:

* **Traffic-Light Posture Banner:** Overall Green ("Protected"), Yellow ("Attention Needed"), or Red ("Action Required") status.
* **7 Plain-English Check Cards:**
  1. Disk Encryption (FileVault / BitLocker / LUKS)
  2. Firewall Protection
  3. System & Browser Updates
  4. Startup & ClickFix Persistence Check
  5. Browser Extension Risk Check
  6. Unattended Remote-Access Tools (AnyDesk / TeamViewer / RustDesk)
  7. Encrypted DNS & Hosts File Integrity
* **One-Click "Export Safe Report":** Generates a scrubbed JSON or Typst PDF report that family members can safely text or email to their tech-savvy relative without leaking passwords, tokens, or personal filenames.

### 4.2 Tier 1A — AI Starter Kit (`--profile starter`)

Unlocks an interactive **AI Hygiene & Secrets** tab:

* **Keychain Migration Wizard:** Displays detected plaintext keys in `.env` / `token.json` (redacted to `sk-***...`), shows the unified diff preview, and migrates them into macOS Keychain / Windows Credential Manager (`keyring-rs` + `zeroize`) with one-click `Undo`.
* **MCP & Local AI Guard:** Highlights unpinned `npx -y`/`uvx` MCP servers, over-scoped filesystem roots, and local AI ports (`:11434`, `:1234`, `:7860`, `:8188`, `:9222`) exposed on `0.0.0.0`.

## 5. Code Signing, Notarization & Supply-Chain Integrity

All release artifacts are built in ephemeral GitHub Actions runners from signed Git tags (`vX.Y.Z`).

### 5.1 macOS (Universal Binary `.dmg` + CLI Tarball)

* **Targets:** `aarch64-apple-darwin` + `x86_64-apple-darwin` combined via `lipo` into a Universal Binary.
* **Signing:** Apple **Developer ID Application** certificate with Hardened Runtime (`codesign --force --options runtime --timestamp`).
* **Notarization:** Submitted via `xcrun notarytool submit --wait` using App Store Connect API key (stored in GitHub OIDC/Secrets), followed by `xcrun stapler staple` on the `.dmg`.
* **Verification Gate:** CI runs `spctl --assess --type execute --verbose` before publishing.

### 5.2 Windows (`.msi` + `.exe` + CLI Zip)

* **Target:** `x86_64-pc-windows-msvc` (and `aarch64-pc-windows-msvc` for Copilot+ PCs).
* **Signing:** **Microsoft Azure Artifact Signing** (`TrustedSigning` via `azure/trusted-signing-action`) with RFC 3161 timestamping (`http://timestamp.acs.microsoft.com`) to establish immediate SmartScreen reputation.
* **Installers:** WiX v4 `.msi` (for enterprise/agency deployment) and NSIS `.exe` (for Family Shield).
* **Verification Gate:** CI runs `signtool verify /pa /v` on both the inner `.exe` and outer installer.

### 5.3 Linux (`.deb`, `.rpm`, `.AppImage` + CLI Tarball)

* **Targets:** `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`.
* **Signing & Provenance:**
  * Keyless **Sigstore (`cosign sign-blob`)** via GitHub Actions OIDC, publishing `.sig` and `.pem` bundles alongside every artifact.
  * `SHA256SUMS.txt` signed with `cosign`.
  * **SLSA Build Level 2** provenance attestation generated via `actions/attest-build-provenance`.

### 5.4 Package Managers & Bundles

* **Homebrew (`brew`):** Automated PR updating `sec-kit` Formula (CLI) and Cask (Desktop App) on each release tag.
* **Winget (`winget`):** Automated manifest submission to `microsoft/winget-pkgs`.
* **Claude Desktop `.mcpb`:** Packaged `packs/mcpb/sec-kit.mcpb` containing the signed `sec-kit` binary and `manifest.json`, verified against the Anthropic MCPB schema.

## 6. Clean-VM QA & Release Verification Matrix

Before promoting a release tag from Draft to Latest, the following clean-VM matrix must pass with zero warnings:

| Platform / Clean VM | Installer / Binary | Gatekeeper / SmartScreen / Signature | Core Functional Checks | Air-Gapped / Offline Check |
| :--- | :--- | :--- | :--- | :--- |
| **macOS 15 (Apple Silicon)** | Universal `.dmg` + `brew` CLI | Gatekeeper passes with zero quarantine prompt; `spctl` accepted | Family Shield scan, Keychain migrate + `undo`, `.mcpb` in Claude Desktop | Offline Typst PDF export succeeds |
| **macOS 15 (Intel)** | Universal `.dmg` | Gatekeeper passes | Family Shield scan + Export Safe Report | Offline scan + PDF export |
| **Windows 11 (24H2, x64)** | Signed `.msi` + `winget` CLI | SmartScreen passes without "Unknown Publisher"; Defender clean | BitLocker/Firewall/Registry checks, `GetExtendedTcpTable` `:11434` detection, DACL `undo` | Offline scan + PDF export |
| **Ubuntu 24.04 LTS (Wayland)** | `.deb` + `.AppImage` | `cosign verify-blob` & `SHA256SUMS` pass | LUKS/`ufw`/`/proc/net/tcp` checks, `0600` snapshot `undo` | Offline scan + PDF export |
| **Fedora 41 (SELinux Enforcing)** | `.rpm` | `cosign verify-blob` passes | `firewalld` + `systemd` persistence checks; zero SELinux AVC denials | Offline scan + PDF export |

## 7. Milestone 3 Acceptance Criteria

* [ ] `apps/desktop-tauri` builds cleanly on macOS, Windows, and Linux with zero sidecar binaries and `withGlobalTauri: false`.
* [ ] Automated security test confirms WebView CSP blocks outbound `fetch()` / `XMLHttpRequest` calls (`connect-src 'none'`).
* [ ] All 5 IPC commands have integration tests verifying `Finding::sanitized()` redaction before serialization.
* [ ] Signed macOS `.dmg` passes `xcrun notarytool` + `spctl --assess` on a clean VM.
* [ ] Signed Windows `.msi` passes `signtool verify /pa` and installs cleanly on a fresh Windows 11 VM.
* [ ] Linux artifacts pass `cosign verify-blob` and `gh attestation verify`.