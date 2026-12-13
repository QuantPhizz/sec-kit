# Sec-Kit Security Shield — User Guide (`v0.8.0`)

Sec-Kit is a local-only security checkup, Camera & Screen privacy, Post-Quantum readiness, AI/MCP safety, and FinOps audit suite for macOS, Windows, and Linux. One unified Rust engine powers four additive tiers—from **Family Shield** for everyday home computers up to **Pro Kit** and **Agency Audit** for developers and security teams—without sending your data to the cloud.

---

## Core Safety Promises

- **Read-only by default:** Running a checkup never changes your settings or files.
- **No cloud uploads, no tracking:** The desktop window is locked down with `connect-src 'none'`, meaning the interface cannot connect to the internet, phone home, or upload reports. (Live Post-Quantum TLS/DNS probes and manual Update Checks run strictly on demand inside the Rust engine—never from the UI WebView.)
- **Privacy-first redaction:** Passwords, API keys, tokens, private keys, emails, public IP addresses, and personal home-folder usernames are scrubbed automatically before anything is displayed in a report or saved to disk.
- **Confirm before every change, atomic rollback anytime:** When you choose to fix a configuration issue, Sec-Kit shows you the exact redacted diff first, saves an owner-only rollback snapshot (`0600` on macOS/Linux; current-user NTFS DACL on Windows), and automatically rolls back all partial changes if any step fails.

---

## 1. Family Shield — Everyday Device Checkup (Read-Only + Guided Fixes)

**Family Shield** is built for everyday users and family members: zero developer jargon, strictly read-only on system files, and genuinely protective.

### How to run a checkup

1. Open **Sec-Kit Security Shield** (it starts on the **Family Shield** tab).
2. Click **Check this computer**.
3. Wait a few seconds while Sec-Kit inspects your device locally.

### Understanding your status banner

- **Green — Protected:** Everything checked looks healthy. No action needed today.
- **Yellow — Attention Needed:** A few settings could be stronger. Use the guided settings buttons on highlighted cards, then click **Re-check now**.
- **Red — Action Required:** Something important needs fixing (such as Disk Encryption or Firewall disabled, an unexpected remote-access tool, or active unauthorized camera/screen access).

### What the 8 checkup cards inspect

| Card | What it checks in plain English |
| :--- | :--- |
| **Disk Encryption** | Confirms your files stay locked if your laptop is lost or stolen (FileVault on macOS, BitLocker on Windows, LUKS on Linux). |
| **Firewall Protection** | Checks that your built-in firewall blocks other devices on shared Wi-Fi from reaching your computer. |
| **Camera, Mic & Screen Privacy** | Audits which third-party apps have Camera, Microphone, Screen Recording, or Accessibility/Input Monitoring permissions—and flags apps **actively using your camera or mic right now**. |
| **System & Browser Updates** | Checks that automatic operating system and browser security updates are enabled. |
| **Startup & ClickFix Check** | Looks for unfamiliar, unsigned, or suspiciously staged startup items (including common "copy-paste this fix" ClickFix scams). |
| **Browser Extensions** | Flags browser add-ons with broad permissions that could read everything you type or visit. |
| **Remote Access Tools** | Alerts you if remote screen-control software (such as AnyDesk, TeamViewer, RustDesk, or ScreenConnect) is installed. |
| **Encrypted DNS & Hosts File** | Checks that your browsing lookups are private and your system `hosts` file has not been altered to redirect websites. |

### Guided OS Settings Deep-Links & Live Re-Check

Whenever a card needs attention—or anytime on **Camera, Mic & Screen Privacy**—click the card's **Open ... Settings** / **Review Privacy Settings** / **Screen Recording Settings** button to jump directly to the exact OS settings pane (macOS System Settings, Windows `ms-settings`, or Linux Settings). Flip the toggle, then click **Re-check now** to verify the card turns green.

### Ongoing Protection & Updates (Opt-In)

At the bottom of **Family Shield**:
- **Enable Quiet Weekly Checkup** *(off by default)*: Schedules a silent, offline, local weekly scan (Sundays at 10:00 via user LaunchAgent on macOS, `systemd --user` timer on Linux, or Windows Task Scheduler—no admin password required). Turn it off anytime with one click.
- **Check for Updates**: Runs a manual, Rust-only check against GitHub Releases for newer stable versions and verifies whether `SHA256SUMS.txt` is attached (never auto-executes downloads).

---

## 2. Export Safe Report (PDF or JSON)

1. After running a scan in **Family Shield**, **Pro Kit**, or **Agency Audit**, click **Export Safe Report** / **Export Report** / **Export Blueprint**.
2. Choose a format:
   - **PDF Blueprint** (`sec-kit-report.pdf`) — built 100% offline via embedded Typst.
   - **Before → After Proof PDF** *(Pro Kit & Agency Audit)* — a client-ready Remediation Proof Certificate comparing baseline vs. current posture grade and resolved compliance controls.
   - **JSON for support** (`sec-kit-report.json`) — structured redacted data for support or CI.
3. Click **Choose location & save**.

---

## 3. AI Starter Kit — Securing Your AI Tools & Projects

Switch to **AI Starter Kit** if you use Claude Desktop, Claude Code, Cursor, Ollama, LM Studio, or local AI dev servers.

### Automatic global scan + optional Project Folder picker

- **Always scanned:** Device posture plus global AI configurations (`~/.claude`, Claude Desktop, Cursor).
- **Optional Project Folder (additive):** Click **Select Project Folder** to additionally audit a project's `.env` files, `.cursor/mcp.json` / `.mcp.json`, and local AI bind settings.

### What AI Starter Kit can fix safely (`Preview → Apply → Undo`)

- **OS Keychain Migration (`SECRET-001`):** Moves plaintext API keys out of `.env` into your OS Keychain (macOS Keychain, Windows Credential Manager, or Linux Secret Service) and replaces them with `sec-kit://keychain/<KEY>`.
  - **Run your app without plaintext secrets on disk:**
    ```bash
    sec-kit run --env-file .env -- npm run dev
    ```
    `sec-kit run` resolves every `sec-kit://keychain/...` entry into `zeroize`d memory and injects it strictly into the child process environment.
- **Local AI Bind-Lock (`NET-001` / `NET-002`):** Rebinds exposed wildcard AI/dev hosts (`OLLAMA_HOST=0.0.0.0:11434`, `HOST=0.0.0.0`, etc.) in `.env` to loopback `127.0.0.1`.
- **MCP Version Pinning & Root Hardening (`MCP-001` / `MCP-004`):** Pins unpinned MCP server package references and narrows over-scoped `/` or `~` filesystem roots in `.cursor/mcp.json` / `.mcp.json` down to the selected project folder.
- **Suspicious Startup Quarantine (`PERSIST-001`):** Reversibly disables flagged user LaunchAgents (`~/Library/LaunchAgents/*.plist`) on macOS inside an atomic snapshot.

### Persistent Rollback Vault

Every applied fix is persisted in the **Rollback Vault** with SHA-256 pre/post hashes. Even after restarting Sec-Kit, you can view past snapshots in **AI Starter Kit** (or via `sec-kit snapshots`) and click **Undo** (or run `sec-kit undo <SNAPSHOT_ID>`) to restore original files byte-for-byte.

---

## 4. Pro Kit — Post-Quantum, Edge/DNS Solutions & Drift

Switch to **Pro Kit** for developer and security-engineer diagnostics and deploy-ready fixes:

- **Live PQ TLS & DNS Probes:** Enter comma-separated domains (e.g. `cloudflare.com, example.com`) and click **Run Pro Audit** to test hybrid Post-Quantum TLS 1.3 (`X25519MLKEM768`), TLS 1.2 downgrade resistance, HSTS/CSP headers, DNSSEC, CAA, SPF, DMARC, and ECH.
- **Posture Trend & Drift HUD:** Tracks redacted local scan history to render an SVG **Posture Trend Sparkline** alongside **Previous grade**, **resolved**, **new**, and **unchanged** delta badges.
- **Deploy-Ready Edge & DNS Fix Generator:** Automatically generates copy-paste **Nginx**, **Caddy**, **Cloudflare Workers**, **Vercel (`vercel.json`)**, and **DNS Zone (`SPF` / `DMARC` / `CAA`)** snippets tailored to the exact failing probe rules in your scan.
- **1-Click GitHub Actions SARIF CI Gate:** Click **Export GitHub Actions CI Gate (.yml)** (or run `sec-kit ci-gate --profile pro`) to save a ready-to-commit `.github/workflows/sec-kit.yml` workflow that uploads SARIF to GitHub Code Scanning and gates PRs on High/Critical issues.
- **Pro Safe Remediation:** Adds hybrid Post-Quantum SSH `KexAlgorithms` (`mlkem768x25519-sha256`) and Git SSH signing auto-fixes behind `Preview → Apply → Undo`.

---

## 5. Agency Audit — Portfolio, FinOps, Branding & Proof Certificates

Switch to **Agency Audit** for consulting engagements and B2B security reviews:

- **Multi-Repo Client Portfolio:** Click **+ Add Repo** to queue multiple client repositories and run a single consolidated portfolio audit.
- **FinOps Cost-Leak Monitor:** Detects runaway cloud and LLM spend patterns (`FINOPS-001`–`FINOPS-004`).
- **Live Compliance Crosswalk:** Maps findings across **OWASP Agentic Top 10**, **NIST PQC**, **SOC 2 CC6/CC7**, and **FinOps**.
- **Agency White-Label Branding Studio:** Enter your **Agency Name**, **Client Name**, **Engagement ID**, and **Primary / Accent Hex Colors** (`#RRGGBB`) directly in the UI—applied automatically to exported Blueprint and Proof PDFs.
- **Before → After Remediation Proof PDF:** Click **Export Before → After Proof PDF** (or run `sec-kit report --input after.json --baseline before.json --format proof-pdf --out proof.pdf`) to generate a deterministic Remediation Proof Certificate showing Baseline Grade → Verified Grade, resolved findings, and satisfied compliance controls.

---

## 6. Claude Desktop `.mcpb` Bundles & Agent Skill Packs

Every release ships platform `.mcpb` bundles for one-click installation into Claude Desktop:

- `sec-kit-darwin-arm64*.mcpb` (macOS Apple Silicon) / `sec-kit-darwin-x64*.mcpb` (macOS Intel)
- `sec-kit-windows-x64*.mcpb` (Windows x64 — manifest automatically targets `bin/sec-kit.exe`)
- `sec-kit-linux-x64.mcpb` / `sec-kit-linux-arm64.mcpb` (Linux — keyless Sigstore signed)

The bundled MCP server (`sec-kit mcp serve`) is **strictly read-only and diff-only**, exposing five tools (`audit_host`, `probe_edge`, `audit_ai_stack`, `scan_repo`, `preview_patch`) with pure JSON-RPC on `stdout` and logs routed strictly to `stderr`.

Ready-to-use agent playbooks live under `packs/skills/`:
- `packs/skills/sec-kit-audit/SKILL.md`
- `packs/skills/sec-kit-pq-hardening/SKILL.md`
- `packs/skills/sec-kit-ai-mcp-safety/SKILL.md`

---

## 7. Installing, Verifying & Client BYO Code Signing

Download installers from the project's GitHub Releases page, or use the generated Homebrew / WinGet manifests in `sec-kit-package-manifests.tar.gz` (see `packaging/README.md`).

### Verifying your download

```bash
# macOS
shasum -a 256 -c --ignore-missing SHA256SUMS.txt

# Linux
sha256sum -c --ignore-missing SHA256SUMS.txt
```

### Unsigned Pre-Releases vs. Client Bring-Your-Own Signing

- **Pre-release (`vX.Y.Z-rc.*`) and dry-run builds:** Can be built without commercial Apple or Microsoft certificates. Unsigned macOS/Windows files are clearly labeled `-unsigned` and will trigger Gatekeeper or SmartScreen warnings (on macOS, clear quarantine for local testing with `xattr -dr com.apple.quarantine /Applications/Sec-Kit.app`). Linux artifacts are always keyless Sigstore-signed via GitHub OIDC.
- **Commercial Signing for Clients & Organizations:** `.github/workflows/release.yml` activates full signing and notarization automatically on any fork or client repository when the corresponding GitHub Actions secrets are configured, and strictly enforces them on stable `vX.Y.Z` tags:
  - **Apple Developer ID & Notarization (macOS):** `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `KEYCHAIN_PASSWORD`, `APPLE_SIGNING_IDENTITY`, `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID`.
  - **Microsoft Azure Trusted Signing (Windows):** `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `AZURE_CODE_SIGNING_ENDPOINT`, `AZURE_CODE_SIGNING_ACCOUNT`, `AZURE_CERT_PROFILE`.
  - **Linux Provenance:** Keyless Sigstore `cosign` runs on every build; SLSA Level 2 provenance activates automatically on public repositories.

---

## 8. Command-Line Reference

The CLI is the scriptable surface behind every desktop workflow. `sec-kit <command> --help`
in your installed build is authoritative; this section covers the flags and behaviours that
are easy to miss.

### 8.1 Profiles and exit codes

| Profile | Scope |
| :--- | :--- |
| `family` | Read-only host hygiene. Remediation commands refuse to run. |
| `starter` | Host + project/AI-stack checks, safe `.env` → Keychain remediation. |
| `pro` | Everything in Starter + live PQ/edge/DNS probes, secret history, OSV advisories, policy. |
| `agency` | Everything in Pro + fleet portfolios, FinOps, white-label branding, proof certificates. |

`scan` and `fleet` accept `--fail-on <severity>` (`info`, `low`, `medium`, `high`, `critical`;
default `high`) and exit non-zero when a finding at or above that severity exists, which makes
them usable as a CI step without parsing output.

### 8.2 `sec-kit scan`

| Flag | Behaviour |
| :--- | :--- |
| `--profile <tier>` | Capability tier (see 8.1). |
| `--path <dir>` | Repository to audit. Repeatable. |
| `--domain <host>` | Hostname to probe. Repeatable. Requires network, skipped by `--offline`. |
| `--offline` | Skip every network probe. `--check-advisories` is refused in this mode. |
| `--baseline <json>` | Compare against an earlier JSON report and report drift. |
| `--policy <file>` | Explicit `.sec-kit.toml`. Otherwise auto-discovered in each `--path` root. |
| `--history-depth <n>` | Scan git history for deleted secrets (`SECRET-005`). Pro profile or higher. |
| `--advisory-db <dir>` | Match lockfile dependencies against a local directory of OSV JSON files. Never touches the network. |
| `--check-advisories` | Batch-query OSV live for lockfile advisories. Refused with `--offline` or `family`. |
| `--format <fmt>` | `text`, `json`, `sarif`, `markdown`, or `html`. |
| `--out <file>` | Write to a file instead of stdout. |
| `--fail-on <sev>` | Exit-code threshold (see 8.1). |
| `--quiet` | Suppress human-readable status lines on stderr. |

### 8.3 `sec-kit fleet` — multi-repo / multi-domain engagements

Fleet runs read a declarative manifest (default `.sec-kit-fleet.toml`) and emit one scan plus a
per-asset scorecard per entry:

```toml
name = "Acme Corp Q4 Security Fleet"
profile = "agency"
policy = ".sec-kit.toml"          # optional, shared across every asset
brand = "branding/acme.toml"      # optional, white-label output
include_host = false

[[repo]]
name = "core-api"
path = "./services/api"

[[repo]]
path = "./web-app"                # name defaults to the directory name

[[domain]]
name = "Production Edge"
host = "example.com"
```

Relative paths (`policy`, `brand`, `[[repo]].path`) resolve against the manifest's own directory,
so an engagement folder is portable between machines. The manifest must declare at least one
`[[repo]]`, one `[[domain]]`, or `include_host = true`.

| Flag | Behaviour |
| :--- | :--- |
| `--manifest <file>` | Path to the fleet manifest. |
| `--offline` | Skip live domain probes; audit repositories and the host only. |
| `--format <fmt>` | `text`, `json`, `sarif`, `markdown`, or `pdf`. |
| `--out <file>` | Destination file (required for `pdf`; otherwise stdout). |
| `--fail-on <sev>` | Exit-code threshold. |
| `--quiet` | Suppress progress output on stderr. |

### 8.4 `sec-kit sbom` — offline CycloneDX

```bash
sec-kit sbom --path . --out sbom.cdx.json
```

Inventory is built purely from lockfiles already on disk — `Cargo.lock`, `package-lock.json`,
`pnpm-lock.yaml`, and `uv.lock`. There are no registry calls and no network access of any kind.
Output is CycloneDX 1.5 JSON; omit `--out` to stream it to stdout.

### 8.5 Remediation loop: `diff` → `apply` → `undo`

```bash
sec-kit diff  --profile starter --path .            # redacted unified diffs, never writes
sec-kit apply --profile starter --path . --yes      # atomic snapshot, then write
sec-kit snapshots                                   # list vault entries
sec-kit undo <SNAPSHOT_ID>                          # verify hashes, restore
```

- `diff --json` emits machine-readable plans instead of diffs.
- `apply --verify` captures a pre-apply baseline, re-scans after writing, and reports drift.
- `apply --verify --proof-out <pdf>` additionally writes a Before→After proof certificate.
- `apply` without `--yes` writes nothing.
- `undo --force` overwrites targets that changed since the snapshot was taken; without it,
  modified files block the rollback.
- `sec-kit fix [--yes] [--proof-out <pdf>]` is the one-step form: preview, confirm, apply.
  `--yes` skips the interactive confirmation.

### 8.6 `sec-kit run` — zeroized secret injection

```bash
sec-kit run --env-file .env -- npm run dev
```

Resolves `sec-kit://keychain/...` references from the OS Keychain and injects them only into the
child process's memory. The values never land in the parent environment, on disk, or in logs.

### 8.7 `sec-kit guard` — opt-in weekly checkup

`guard status` reports whether the local schedule is enabled; `guard enable` and `guard disable`
create or remove it. macOS uses a user LaunchAgent, Linux a `systemd --user` timer, Windows Task
Scheduler. No admin password or sudo is required, and no scan leaves the machine.

### 8.8 `sec-kit ci-gate` — drop-in GitHub Actions SARIF gate

```bash
sec-kit ci-gate --profile pro --out .github/workflows/sec-kit.yml
```

Emits a ready-to-commit workflow that runs the audit, uploads SARIF, and fails the pull request on
findings. Without `--out` it prints the workflow to stdout and writes nothing.

### 8.9 Risk waivers and policy presets

```bash
sec-kit policy presets
sec-kit policy init --preset soc2 --path . --waiver-days 90
sec-kit waive --rule NET-002 --reason "Tunnel terminates at the edge proxy" \
  --owner platform-team --expires 2027-01-31
```

- Presets: `soc2`, `nist-pqc`, `ai-agents`, `minimal`. `init --stdout` previews without writing;
  `--force` overwrites an existing `.sec-kit.toml`; `--waiver-days` sets the expiry of the
  placeholder waivers the preset generates.
- `waive` appends an audited entry to `.sec-kit.toml` (owner-only file permissions, atomic write).
  `--location <glob>` narrows the waiver to matching locations, titles, or details.
- Waiver reasons and owners surface in JSON, SARIF suppressions, and PDF reports — an audit trail,
  not a mute button.
- Expired waivers re-activate the underlying rule and emit **`POLICY-001`**.

### 8.10 `sec-kit report`

| Flag | Behaviour |
| :--- | :--- |
| `--input <json>` | Saved scan report to render. |
| `--format <fmt>` | `json`, `sarif`, `markdown`, `html`, `pdf`, or `proof-pdf`. `proof-pdf` requires `--baseline`. |
| `--baseline <json>` | Earlier report used to compute the Before→After certificate. |
| `--brand-config <toml>` | Agency white-label branding file (`brand.toml`). |
| `--out <file>` | Destination file. |

### 8.11 `sec-kit checks` — the rule catalog

Prints every rule this build can run, grouped by domain with contiguous ranges:

```
81 checks across 16 domains
```

The 16 domains are `OS`, `PRIV`, `PERSIST`, `EXT`, `POLICY`, `NET`, `SECRET`, `PQ`, `MCP`,
`EDGE`, `DNS`, `CODE`, `SUPPLY`, `INFRA`, `CI`, and `FINOPS`. Notable families:

- **`SECRET-001`–`005`** — committed provider tokens (`003`), credentials in files a routine
  commit would publish (`004`), and credentials still readable from git history (`005`,
  requires `--history-depth`).
- **`MCP-001`–`013`** — risky AI/MCP configuration, including a local AI runtime that answers
  any caller (`012`) and project files that can steer an agent into exfiltrating credentials
  (`013`).
- **`SUPPLY-001`–`003`** — unlocked dependencies and known vulnerabilities in shipped libraries
  (`003`, from `--advisory-db` or `--check-advisories`).
- **`EDGE-001`–`004`, `DNS-001`–`004`** — missing HSTS/CSP, ECH, DNSSEC, CAA, SPF, and DMARC.
- **`INFRA-001`–`003`** — root containers, hand-maintained infrastructure, wildcard cloud IAM.
- **`CI-001`–`003`** — mutable action tags, fork-triggered pwn requests, `write-all` tokens.

Ranges are computed from the shipped rule list, so a gap is shown as a gap (there is no
`CODE-006`) rather than papered over.

### 8.12 `sec-kit update`

`update --check` reports the available version and downloads nothing. A plain `update` fetches a
release and verifies its signature before replacing the binary. `--prerelease` considers tags like
`v0.6.0-rc.1`; `--offline` refuses all network access.

### 8.13 `sec-kit mcp serve`

Starts the read-only, diff-only MCP server over stdio. Five tools — `audit_host`, `probe_edge`,
`audit_ai_stack`, `scan_repo`, `preview_patch` — speak pure JSON-RPC on stdout with logs confined
to stderr (see section 6).
