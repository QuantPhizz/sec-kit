# Sec-Kit Security Shield — User Guide

Sec-Kit is a local-only security checkup, Post-Quantum readiness, and AI hygiene suite for macOS, Windows, and Linux. One unified Rust engine powers four additive tiers—from **Family Shield** for everyday home computers up to **Pro Kit** and **Agency Audit** for developers and security teams—without sending your data to the cloud.

---

## Core Safety Promises

- **Read-only by default:** Running a checkup never changes your settings or files.
- **No cloud uploads, no tracking:** The desktop window is locked down with `connect-src 'none'`, meaning the interface cannot connect to the internet, phone home, or upload reports. (Live Post-Quantum TLS/DNS probes run only when you explicitly enter domains in **Pro Kit** or **Agency Audit**, executed locally by the Rust engine—never from the UI WebView.)
- **Privacy-first redaction:** Passwords, API keys, tokens, private keys, emails, IP addresses, and personal home-folder usernames are scrubbed automatically before anything is displayed in a report or saved to disk.
- **Confirm before every change, undo anytime:** When you choose to fix a configuration issue, Sec-Kit shows you the exact redacted diff first and saves an owner-only rollback snapshot before writing a single byte.

---

## 1. Family Shield — Everyday Device Checkup (Read-Only)

**Family Shield** is designed for everyday users and family members. It is **100% read-only** and avoids technical jargon.

### How to run a checkup

1. Open **Sec-Kit Security Shield** (it starts on the **Family Shield** tab).
2. Click **Check this computer**.
3. Wait a few seconds while Sec-Kit inspects your device locally.

### Understanding your status banner

Before your first scan, the banner shows **Ready to check**. After scanning, it displays a simple traffic-light summary:

- **Green — Protected:** Everything checked looks healthy. No action needed today.
- **Yellow — Attention Needed:** A few settings could be stronger. Follow the quick steps on the highlighted cards.
- **Red — Action Required:** Something important needs fixing (for example, disk encryption or firewall turned off, or an unexpected remote-access tool). Follow the **What to do** guidance on each card.

### What the 7 checkup cards inspect

| Card | What it checks in plain English |
| :--- | :--- |
| **Disk Encryption** | Confirms your files stay locked if your laptop is lost or stolen (FileVault on macOS, BitLocker on Windows, LUKS on Linux). |
| **Firewall Protection** | Checks that your built-in firewall blocks other devices on shared Wi-Fi from reaching your computer. |
| **System & Browser Updates** | Checks that automatic operating system and browser security updates are enabled. |
| **Startup & ClickFix Check** | Looks for unfamiliar, unsigned, or suspiciously staged startup items (including common "copy-paste this fix" ClickFix scams). |
| **Browser Extensions** | Flags browser add-ons with broad permissions that could read everything you type or visit. |
| **Remote Access Tools** | Alerts you if remote screen-control software (such as AnyDesk, TeamViewer, RustDesk, or ScreenConnect) is installed. |
| **Encrypted DNS & Hosts File** | Checks that your browsing lookups are private and your system `hosts` file has not been altered to redirect websites. |

Each card shows **Looks good**, **Worth a look**, or **Needs fixing**, along with plain-English **What to do** instructions whenever something needs attention.

---

## 2. Export Safe Report (PDF or JSON)

Need to share your checkup results with a family tech helper, IT support, or keep a clean copy for your records?

1. After running a scan in **Family Shield**, **Pro Kit**, or **Agency Audit**, click **Export Safe Report** / **Export Report** / **Export Blueprint**.
2. Choose a format:
   - **PDF for people** (`sec-kit-report.pdf`) — a clean executive report built completely offline inside the app via embedded Typst (no browser, no cloud converter).
   - **JSON for support** (`sec-kit-report.json`) — structured data useful for technical support or CI workflows.
3. Click **Choose location & save** and pick where to save the file.

### Why it is safe to text or email

Before any PDF or JSON report is written, Sec-Kit runs every field through its deterministic redaction scrubber. Passwords, API keys, access tokens, private keys (`<redacted:private-key>`), email addresses (`<redacted:email>`), IP addresses (`<redacted:ip>`), and your personal home-directory username are automatically removed.

---

## 3. AI Starter Kit — Securing Your AI Tools & Projects

If you use AI desktop apps or coding assistants (such as Claude Desktop, Claude Code, or Cursor), switch to the **AI Starter Kit** tab.

### Automatic global scan + optional Project Folder picker

- **Always scanned:** Your device posture plus your global AI configuration (`~/.claude`, Claude Desktop, and Cursor settings) are audited automatically when you open the **AI Starter Kit** tab.
- **Optional Project Folder (additive):** Click **Select Project Folder** to audit a specific project directory *in addition* to your device and global AI configs.
  - Selecting a folder enables `.env` secret migration to your OS keychain and MCP server pinning for that project.
  - If you leave no folder selected, Sec-Kit never guesses or scans its own install directory.
  - Click **Clear** at any time to remove the selected folder and re-run the global scan.

### What AI Starter Kit can fix for you

- **OS Keychain Migration:** Moves plaintext API keys out of `.env` files into your operating system's native encrypted keychain (macOS Keychain, Windows Credential Manager, or Linux Secret Service) and replaces the plaintext value with a safe `sec-kit://keychain/...` reference.
- **MCP Version Pinning & Hygiene:** Pins unpinned MCP server package references to exact versions and flags unsafe AI/MCP configuration entries (with manual **What to do** guidance on items such as shell-hook reviews that require human judgment).

### The safe 3-step workflow: Preview → Apply → Undo

Sec-Kit never silently edits your files. Every fix follows three explicit steps:

1. **Preview changes** — Computes the exact line-by-line diff (with secrets already redacted) without touching disk. Uncheck anything you do not want to change.
2. **Apply** — Saves an **owner-only rollback snapshot** (`0600` permissions on macOS/Linux; current-user-only NTFS DACL on Windows) containing original bytes and SHA-256 checksums, then writes checked changes atomically.
3. **Undo last change** — Restores the exact original files byte-for-byte (with drift detection so manual edits are never silently overwritten).

---

## 4. Pro Kit — Post-Quantum, Edge & Code Audit

Switch to the **Pro Kit** tab for developer and security-engineer diagnostics:

- **Live PQ TLS & DNS Domain Probes:** Enter one or more comma-separated domains (for example `cloudflare.com, example.com`) and click **Run Pro Audit** to check live TLS 1.3 hybrid Post-Quantum key exchange (`X25519MLKEM768`), TLS 1.2 downgrade resistance, HSTS/CSP headers, DNSSEC, CAA, SPF, DMARC, and ECH.
- **Posture Grade & Severity HUD:** Displays an instant posture grade (`A`–`F`, matching the PDF report), a severity distribution bar, and interactive domain/severity filter pills (`PQ & Crypto`, `Edge & DNS`, `Code Security`, `AI & MCP`, `Secrets`, `OS Hygiene`, `Persistence`).
- **Pro Safe Remediation:** Includes hybrid Post-Quantum SSH `KexAlgorithms` (`mlkem768x25519-sha256`) and Git SSH signing patches alongside Starter keychain and MCP fixes—all behind `Preview fixes → Apply → Undo`.

---

## 5. Agency Audit — FinOps Cost-Leaks & Compliance Crosswalk

Switch to the **Agency Audit** tab for consulting engagements and B2B security reviews:

- **FinOps Cost-Leak Monitor:** Select a project folder to detect runaway cloud and LLM spend patterns (`FINOPS-001` through `FINOPS-004`, such as high-frequency unbounded crons or uncached frontier model loops).
- **Live Compliance Crosswalk:** Automatically maps triggered findings across **OWASP Agentic Top 10**, **NIST PQC**, **SOC 2 CC6/CC7**, and **FinOps** controls.
- **Executive PDF Blueprints:** Click **Export Blueprint** to generate a scrubbed, client-ready PDF report with cover metadata, posture grade, compliance crosswalk table, and redacted evidence.

---

## 6. Claude Desktop `.mcpb` Bundles & Agent Skill Packs

Every release ships platform `.mcpb` bundles for one-click installation into Claude Desktop:

- `sec-kit-darwin-universal*.mcpb` (macOS Apple Silicon + Intel)
- `sec-kit-windows-x64*.mcpb` (Windows x64)
- `sec-kit-linux-x64.mcpb` / `sec-kit-linux-arm64.mcpb` (Linux)

The bundled MCP server (`sec-kit mcp serve`) is **strictly read-only and diff-only**, exposing five tools (`audit_host`, `probe_edge`, `audit_ai_stack`, `scan_repo`, `preview_patch`) with pure JSON-RPC on `stdout` and logs routed strictly to `stderr`.

For coding agents (Claude Code, Cursor, Codex), ready-to-use remediation playbooks live under `packs/skills/`:
- `packs/skills/sec-kit-audit/SKILL.md`
- `packs/skills/sec-kit-pq-hardening/SKILL.md`
- `packs/skills/sec-kit-ai-mcp-safety/SKILL.md`

---

## 7. Privacy & App Hardening Architecture

Sec-Kit is built to be trustworthy on a machine you rely on every day:

- **Zero background web runtimes:** The desktop app compiles the Rust security engine directly into a native binary—no bundled Node.js, Python, or Chromium browser engine.
- **Strict window isolation:** Global script bridges are disabled (`withGlobalTauri: false`), inline scripts/styles are forbidden (`style-src 'self'`), and network access from the UI window is disabled (`connect-src 'none'`).
- **Minimal OS permissions:** The interface is limited to five typed commands (`run_scan`, `preview_remediation`, `apply_remediation`, `undo_remediation`, `export_report`) and two native file pickers (save a report, select a project folder). It has no blanket filesystem or shell access.

---

## 8. Installing, Verifying & Client BYO Code Signing

Download installers from the project's GitHub Releases page:

- **macOS:** `sec-kit-darwin-universal*.dmg` (Apple Silicon + Intel). Drag **Sec-Kit** into **Applications**.
- **Windows:** `.msi` or `-setup.exe` installer for Windows 10/11 (x64), plus `sec-kit-windows-x64*.zip` CLI.
- **Linux:** `.deb` (Ubuntu/Debian), `.rpm` (Fedora/RHEL), or `.AppImage` (x64), plus x64/ARM64 CLI tarballs.

### Verifying your download

Every release includes `SHA256SUMS.txt` and keyless Sigstore verification bundles (`*.sigstore.json`):

```bash
# macOS
shasum -a 256 -c --ignore-missing SHA256SUMS.txt

# Linux
sha256sum -c --ignore-missing SHA256SUMS.txt
```

### Unsigned Pre-Releases vs. Client Bring-Your-Own Signing

- **Pre-release (`vX.Y.Z-rc.*`) and dry-run builds:** Can be built cleanly without commercial Apple or Microsoft certificates. Unsigned macOS/Windows files are clearly labeled `-unsigned` and will trigger Gatekeeper or SmartScreen warnings (on macOS, clear quarantine for local testing with `xattr -dr com.apple.quarantine /Applications/Sec-Kit.app`). Linux artifacts are always keyless Sigstore-signed via GitHub OIDC.
- **Commercial Signing for Clients & Organizations:** The release pipeline (`.github/workflows/release.yml`) automatically activates full signing and notarization on any fork or client repository when the corresponding GitHub Actions secrets are configured, and strictly enforces them on stable `vX.Y.Z` tags:
  - **Apple Developer ID & Notarization (macOS):** `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `KEYCHAIN_PASSWORD`, `APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID`.
  - **Microsoft Azure Trusted Signing (Windows):** `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `AZURE_CODE_SIGNING_ENDPOINT`, `AZURE_CODE_SIGNING_ACCOUNT`, `AZURE_CERT_PROFILE`.
  - **Linux Provenance:** Keyless Sigstore `cosign` runs automatically on every build; SLSA Level 2 build provenance activates automatically on public repositories.
