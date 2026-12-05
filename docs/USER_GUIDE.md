# Sec-Kit Security Shield — User Guide

Sec-Kit is a local-only security checkup and AI hygiene app for macOS, Windows, and Linux. It helps families check everyday computer safety in plain English, and helps developers and AI users keep API keys and AI tool configurations safe—without sending your data to the cloud.

---

## Core Safety Promises

- **Read-only by default:** Running a checkup never changes your settings or files.
- **No cloud uploads, no tracking:** The app window is locked down with `connect-src 'none'`, meaning the interface cannot connect to the internet, phone home, or upload reports.
- **Privacy-first redaction:** Passwords, API keys, tokens, private keys, emails, IP addresses, and personal home-folder usernames are scrubbed automatically before anything is displayed in a report or saved to disk.
- **Confirm before every change, undo anytime:** When you choose to fix an AI configuration issue, Sec-Kit shows you the exact change first and saves an owner-only rollback snapshot before writing a single byte.

---

## 1. Family Shield — Everyday Device Checkup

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

1. After running a scan in **Family Shield**, click **Export Safe Report**.
2. Choose a format:
   - **PDF for people** (`sec-kit-report.pdf`) — a clean, readable document built completely offline inside the app.
   - **JSON for support** (`sec-kit-report.json`) — structured data useful for technical support.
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
- **MCP Version Pinning & Hygiene:** Pins unpinned MCP server package references to exact versions and flags unsafe AI/MCP configuration entries.

### The safe 3-step workflow: Preview → Apply → Undo

Sec-Kit never silently edits your files. Every fix follows three explicit steps:

1. **Preview changes**
   - Click **Preview changes**.
   - Sec-Kit computes the exact line-by-line diff for every proposed change without modifying any files on disk.
   - Secrets are already redacted inside the preview diff.
   - Uncheck any change you do not want to apply.

2. **Apply**
   - Click **Apply (N)** to apply only the checked changes.
   - Before writing, Sec-Kit creates an **owner-only rollback snapshot** containing the original bytes and SHA-256 checksums of every file being changed (`0600` permissions on macOS/Linux; current-user-only NTFS DACL on Windows).
   - Files are written atomically so a crash or power loss cannot leave a half-written config behind.

3. **Undo last change**
   - After applying, a **Rollback available** card displays your snapshot ID and the exact files backed up.
   - Click **Undo last change** at any time to restore the exact original files byte-for-byte.
   - If a file was modified manually after Sec-Kit touched it, Sec-Kit detects the drift and warns you rather than silently overwriting your later edits.

---

## 4. Privacy & App Hardening Architecture

Sec-Kit is built to be trustworthy even on a machine you rely on every day:

- **Zero background web runtimes:** The desktop app compiles the Rust security engine directly into a native binary—no bundled Node.js, Python, or Chromium browser engine.
- **Strict window isolation:** Global script bridges are disabled (`withGlobalTauri: false`), inline scripts/styles are forbidden, and network access from the UI window is disabled (`connect-src 'none'`).
- **Minimal OS permissions:** The interface is limited to five typed commands (scan, preview, apply, undo, export) and two native file pickers (save a report, select a project folder). It has no blanket filesystem or shell access.

---

## 5. Installing & Verifying Releases

Download installers from the project's GitHub Releases page:

- **macOS:** `sec-kit-darwin-universal.dmg` (works on both Apple Silicon and Intel Macs). Drag **Sec-Kit** into **Applications**.
- **Windows:** `.msi` or `-setup.exe` installer for Windows 10/11 (x64).
- **Linux:** `.deb` (Ubuntu/Debian), `.rpm` (Fedora/RHEL), or `.AppImage` (x64), plus standalone CLI tarballs for x64 and ARM64.

### Verifying your download

Every release includes `SHA256SUMS.txt` and keyless Sigstore verification bundles (`*.sigstore.json`):

```bash
# macOS
shasum -a 256 -c --ignore-missing SHA256SUMS.txt

# Linux
sha256sum -c --ignore-missing SHA256SUMS.txt
```

> **Note on pre-release (`-rc`) builds:** Stable `vX.Y.Z` releases are signed and notarized (Apple Developer ID on macOS, Microsoft Azure Trusted Signing on Windows, and keyless Sigstore + SLSA provenance on Linux). Pre-release test builds (such as `v0.1.0-rc.1`) may be marked `-unsigned` when built without commercial signing certificates, in which case macOS Gatekeeper or Windows SmartScreen will display an unverified-developer warning. Only use unsigned pre-release builds for testing.
