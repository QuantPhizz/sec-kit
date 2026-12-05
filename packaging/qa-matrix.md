# Clean-VM QA & Release Verification Matrix (Spec 05 §6)

Every release tag is validated on a freshly provisioned VM with no developer
tooling installed. Record the artifact hash, verifier output, and smoke result
in the release draft.

| Platform | Artifact | Install verification | Functional checks | Offline behaviour |
| :--- | :--- | :--- | :--- | :--- |
| **macOS 15 (Apple silicon)** | Universal `.dmg` | Gatekeeper passes; notarization ticket stapled (`xcrun stapler validate`) | Family Shield scan + Export Safe Report | Offline scan + PDF export |
| **macOS 15 (Intel)** | Universal `.dmg` | Gatekeeper passes; `spctl --assess` accepts | Family Shield scan + Export Safe Report | Offline scan + PDF export |
| **Windows 11 (24H2, x64)** | Signed `.msi` + `winget` CLI | SmartScreen passes without "Unknown Publisher"; Defender clean | BitLocker/Firewall/Registry checks, `GetExtendedTcpTable` `:11434` detection, DACL `undo` | Offline scan + PDF export |
| **Ubuntu 24.04 LTS (Wayland)** | `.deb` + `.AppImage` | `cosign verify-blob` & `SHA256SUMS` pass | LUKS/`ufw`/`/proc/net/tcp` checks, `0600` snapshot `undo` | Offline scan + PDF export |
| **Fedora 41 (SELinux Enforcing)** | `.rpm` | `cosign verify-blob` passes | `firewalld` + `systemd` persistence checks; zero SELinux AVC denials | Offline scan + PDF export |

## Procedure

1. Provision a clean VM image.
2. Copy the release artifacts and `SHA256SUMS.txt` into `dist/`.
3. Run `scripts/release_checklist.sh dist` and archive the output.
4. Install the desktop artifact and walk both tiers:
   - Family Shield → `Check this computer` → `Export Safe Report` (PDF).
   - AI Starter Kit → `Preview changes` → `Apply` → `Undo last change`.
5. Confirm no outbound traffic from the WebView (`connect-src 'none'`).
6. Attach the harness output to the release draft.

## Automation

`scripts/tauri_hardening_audit.py` enforces the static invariants in CI; the
checklist covers signing, notarization, provenance, and the redaction smoke.
