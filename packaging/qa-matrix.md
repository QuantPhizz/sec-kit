# Clean-VM QA & Release Verification Matrix (Spec 05 §6 · v0.8.0)

Every stable release tag (`vX.Y.Z`) is validated on freshly provisioned VMs with
**no developer tooling installed** (no Rust/Cargo, no Node.js). Record the
artifact hash, verifier output, and smoke result in the GitHub Release draft
before promoting from Draft to Latest.

| Platform | Artifacts | Install & Signature Verification | Functional Checks (4 Tiers + MCP) | Offline Behaviour |
| :--- | :--- | :--- | :--- | :--- |
| **macOS 15 (Apple Silicon)** | arm64 `.dmg`, `brew` CLI, `.mcpb` | Gatekeeper passes (`spctl --assess`); notarization stapled (`xcrun stapler validate`) | Family Shield, AI Starter Kit (Keychain migrate + `undo`), Pro Kit live PQ domain probe, Agency Audit FinOps/Crosswalk/PDF, `.mcpb` in Claude Desktop | Offline scan + pure-Rust PDF export |
| **macOS 15 (Intel)** | x64 `.dmg`, arm64 / x64 CLI `.tar.gz` | Gatekeeper passes; `spctl --assess` accepts | Family Shield scan + Export Safe Report; CLI `sec-kit --version` | Offline scan + PDF export |
| **Windows 11 (24H2, x64)** | Signed `.msi` / `-setup.exe`, `winget` CLI, `.mcpb` | SmartScreen passes without "Unknown Publisher"; `Get-AuthenticodeSignature` Valid; Defender clean | BitLocker/Firewall/Registry checks, `GetExtendedTcpTable` `:11434` detection, NTFS DACL `undo`, `.mcpb` (`bin/sec-kit.exe`) | Offline scan + PDF export |
| **Ubuntu 24.04 LTS (Wayland)** | `.deb`, `.AppImage`, CLI `.tar.gz`, `.mcpb` | `cosign verify-blob` & `SHA256SUMS.txt` pass; `gh attestation verify` (public repo) | LUKS/`ufw`/`/proc/net/tcp` checks, `0600` snapshot `undo`, Pro Kit PQ probe | Offline scan + PDF export |
| **Fedora 41 (SELinux Enforcing)** | `.rpm`, CLI `.tar.gz` | `cosign verify-blob` passes | `firewalld` + `systemd` persistence checks; zero SELinux AVC denials | Offline scan + PDF export |

## Clean-VM Procedure

1. Provision a clean VM image (no Rust, no Node, no Xcode CLT).
2. Download the platform's release artifacts + `SHA256SUMS.txt` (+ `*.sigstore.json` on Linux) into `dist/`.
3. Run the automated verification checklist:
   - Stable signed release: `bash scripts/release_checklist.sh dist`
   - Unsigned pre-release (`vX.Y.Z-rc.*`): `bash scripts/release_checklist.sh --allow-unsigned dist`
4. Install the desktop artifact and walk all four tiers:
   - **Family Shield:** `Check this computer` → `Export Safe Report` (PDF + JSON, verify redaction).
   - **AI Starter Kit:** Select a test project folder → `Preview changes` → `Apply` → `Undo last change`.
   - **Pro Kit:** Enter a live domain (e.g. `cloudflare.com`) → `Run Pro Audit` → verify PQ TLS/DNS findings, posture grade, SVG severity bar, and filters.
   - **Agency Audit:** Select a project folder → verify FinOps Cost-Leak Monitor + Compliance Crosswalk → `Export Blueprint` PDF.
5. Drop the platform `.mcpb` into Claude Desktop Extensions and confirm all 5 read-only tools (`audit_host`, `probe_edge`, `audit_ai_stack`, `scan_repo`, `preview_patch`) register cleanly.
6. Confirm zero outbound traffic from the WebView (`connect-src 'none'`; live probes run exclusively in Rust).
7. Verify Tier 1B package manager manifests (`brew` / `winget` from `sec-kit-package-manifests.tar.gz`).
8. Attach checklist outputs to the GitHub Release draft before publishing.

## Stable `v0.8.0` Cut Readiness Checklist

- [x] CI green across Ubuntu, macOS, and Windows (`cargo fmt`, `cargo clippy -D warnings`, `cargo test --workspace`, `npm run build`, `scripts/tauri_hardening_audit.py`).
- [x] Pre-release `v0.8.0-rc.6` verified on macOS arm64 (arm64 / x64 `.dmg`, arm64 / x64 CLI, `.mcpb` MCP JSON-RPC, Pro Kit PQ probe, Agency Blueprint PDF + SARIF).
- [x] Tier 1B Homebrew Formula/Cask + WinGet 1.6.0 manifests generated and wired into `.github/workflows/release.yml`.
- [ ] Commercial signing secrets configured (or client BYO fork secrets set):
  - Apple Developer ID + App Store Connect notarization (`APPLE_*`, `KEYCHAIN_PASSWORD`).
  - Microsoft Azure Trusted Signing (`AZURE_*`).
- [ ] Clean-VM pass recorded for Windows 11, Ubuntu 24.04, and Fedora 41.

## Automation

`scripts/tauri_hardening_audit.py` enforces static WebView/CSP/IPC invariants in
CI; `scripts/release_checklist.sh` verifies checksums, signatures, `.mcpb`
structure, offline scans, redaction, and pure-Rust PDF rendering on clean hosts.
