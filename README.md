# Sec-Kit

**Local-only security auditing for macOS, Windows, and Linux.** Checks your machine, your code,
your domains, and your AI tooling — then explains what it found in plain English and offers safe,
reversible fixes.

One Rust engine powers a native desktop app, a zero-dependency CLI, and a read-only MCP server for
Claude Desktop. Nothing is uploaded. There is no account, no telemetry, and no cloud.

---

## Current Release Status

> **`v0.8.0-rc.6` — pre-release. macOS and Windows installers are unsigned.**
>
> **What this means for you:** macOS Gatekeeper and Windows SmartScreen will warn you on first
> install because the builds are not yet code-signed. This is a missing certificate, not a
> security problem — see [Verifying your download](#verifying-your-download) to confirm the file
> is genuine before installing. Linux artifacts are keyless Sigstore-signed and independent of
> this limitation.
>
> **Updates are manual for now.** The desktop app can tell you when a new version exists, but
> does not install it. Download and reinstall to update.
>
> Signed, notarized stable releases require Apple Developer ID and Azure Trusted Signing
> credentials. Until those are provisioned, everything ships as `-rc` pre-release.

---

## What Sec-Kit Can Do

### 1. Check a computer's security posture

81 checks across 16 domains, read-only by default. Run it and get a list of what is actually wrong,
ranked by severity, with a plain-English explanation of why each one matters.

| Domain | What it examines |
| --- | --- |
| **OS** (`OS-001`–`012`) | Disk encryption, firewall, system integrity, pending updates, auto-login, encrypted DNS |
| **Privacy** (`PRIV-001`–`004`) | Camera, screen recording, microphone, and accessibility grants |
| **Persistence** (`PERSIST-001`–`004`) | Unsigned or temp-directory startup items, remote-access tools, browser extensions, hosts-file overrides |
| **Browser bridge** (`EXT-001`–`002`) | Native messaging hosts that let an extension reach outside the browser |
| **Network** (`NET-001`–`002`) | AI/dev servers listening on `0.0.0.0` or wildcard interfaces |
| **Secrets** (`SECRET-001`–`005`) | Plaintext keys, secrets passed on the command line, provider API tokens, tracked `.env` files, credentials still readable in git history |

### 2. Audit a code repository

| Domain | What it examines |
| --- | --- |
| **Static code** (`CODE-001`–`010`) | Injection sinks, missing authorization, container escapes |
| **Supply chain** (`SUPPLY-001`–`003`) | `npm install` lifecycle hooks, unpinned dependencies, known vulnerabilities in lockfiles (via OSV) |
| **Containers & IaC** (`INFRA-001`–`003`) | Dockerfile, Compose/Kubernetes, Terraform and cloud IAM |
| **CI** (`CI-001`–`003`) | Unpinned GitHub Actions SHAs, fork-triggered pwn requests, `write-all` tokens |

Also generates an offline **CycloneDX 1.5 SBOM** from `Cargo.lock`, `package-lock.json`,
`pnpm-lock.yaml`, or `uv.lock` — no registry calls, no network.

### 3. Check a domain's transport security

| Domain | What it examines |
| --- | --- |
| **Post-quantum** (`PQ-001`–`010`) | SSH key exchange, TLS hybrid groups, downgrade resistance, ECH, certificate expiry, weak crypto, TLS verification |
| **Edge & TLS** (`EDGE-001`–`004`) | HSTS, CSP, baseline security headers, redirect correctness |
| **DNS** (`DNS-001`–`004`) | DNSSEC, CAA, DMARC, SPF |

Produces copy-paste fixes for **Nginx, Caddy, Cloudflare Workers, Vercel, DS Records, and DNS TXT**.

### 4. Audit AI and MCP configuration

| Domain | What it examines |
| --- | --- |
| **AI & MCP safety** (`MCP-001`–`013`) | MCP server config and exposed tools, Unicode smuggling in tool descriptions, unauthenticated SSE endpoints, local AI runtimes answering any caller, agentic payloads that could exfiltrate credentials |

### 5. Fix what it found — safely

Every finding carries a remediation. The loop is preview → confirm → apply → undo:

- `sec-kit diff` shows a redacted unified diff. **Never writes.**
- `sec-kit apply --yes` takes an atomic snapshot first (owner-only permissions, SHA-256 verified),
  then writes. Partial failure rolls back automatically.
- `sec-kit undo <id>` restores from the snapshot.
- `sec-kit fix --yes` does the whole loop in one step.

Nothing is ever changed without an explicit confirmation, and every change is reversible.

### 6. Prove what changed

`--verify` captures a baseline, re-scans after applying fixes, and reports drift.
`--proof-out` writes a Before → After remediation certificate PDF you can hand to a client or an
auditor.

### 7. Manage risk with an audit trail

`sec-kit waive` records an accepted risk with a rule ID, justification, owner, and expiry date.
Waivers appear as suppressions in SARIF and JSON and as an appendix in PDF reports — they are
visible, not silent. When a waiver expires, the finding re-activates and emits `POLICY-001`.

### 8. Report in whatever format the recipient needs

`text`, `json`, `sarif` (GitHub Code Scanning), `markdown`, `html`, or `pdf`. Every output passes
through a redaction boundary that strips credentials, tokens, private key blocks, email addresses,
public IPs, and home-directory usernames.

---

## Install — Step by Step

### macOS

1. Open the [Releases page](https://github.com/QuantPhizz/sec-kit/releases) and pick the newest tag.
2. Download the `.dmg` matching your Mac:
   - Apple Silicon (M1/M2/M3/M4): `sec-kit-darwin-arm64-unsigned.dmg`
   - Intel: `sec-kit-darwin-x64-unsigned.dmg`
3. **Verify it first** (recommended) — see [Verifying your download](#verifying-your-download).
4. Open the `.dmg` and drag **Sec-Kit** to `Applications`.
5. Launch it. Gatekeeper will say it "cannot be checked for malicious software" because the build
   is unsigned. Right-click the app → **Open** → **Open** to allow it once.
   - If macOS refuses, run: `xattr -dr com.apple.quarantine /Applications/Sec-Kit.app`
6. The app opens to **Family Shield**. No account, no sign-in, no internet required.

**CLI instead of the app:**

```bash
curl -LO https://github.com/QuantPhizz/sec-kit/releases/download/v0.8.0-rc.6/sec-kit-darwin-arm64-cli-unsigned.tar.gz
tar -xzf sec-kit-darwin-arm64-cli-unsigned.tar.gz
sudo mv sec-kit /usr/local/bin/
sec-kit --version
```

### Windows

1. Open the [Releases page](https://github.com/QuantPhizz/sec-kit/releases) and pick the newest tag.
2. Download **`Sec-Kit_0.8.0_x64_en-US-unsigned.msi`**.
   - Prefer `.msi` — it uninstalls cleanly and works with deployment tooling.
   - `.exe` (`..._x64-setup-unsigned.exe`) is equivalent if `.msi` is blocked by policy.
3. **Verify it first** (recommended) — see [Verifying your download](#verifying-your-download).
4. Run the installer. SmartScreen will show **"Windows protected your PC"** because the build is
   unsigned. Click **More info** → **Run anyway**.
5. Follow the installer, then launch **Sec-Kit** from the Start menu.
6. The app opens to **Family Shield**. No account, no internet required.

**CLI instead of the app:**

```powershell
# Download sec-kit-windows-x64-unsigned.zip from the Releases page, then:
Expand-Archive .\sec-kit-windows-x64-unsigned.zip -DestinationPath $env:LOCALAPPDATA\sec-kit
$env:PATH += ";$env:LOCALAPPDATA\sec-kit"
sec-kit --version
```

> **Windows CLI updates are not available yet.** `sec-kit update` refuses unsigned artifacts by
> design, because it will not replace its own binary with something it cannot authenticate. Reinstall
> manually to update. The desktop app is unaffected.

### Linux

**Debian / Ubuntu:**

```bash
curl -LO https://github.com/QuantPhizz/sec-kit/releases/download/v0.8.0-rc.6/Sec-Kit_0.8.0_amd64.deb
sudo dpkg -i Sec-Kit_0.8.0_amd64.deb
```

**Fedora / RHEL:**

```bash
curl -LO https://github.com/QuantPhizz/sec-kit/releases/download/v0.8.0-rc.6/Sec-Kit-0.8.0-1.x86_64.rpm
sudo rpm -i Sec-Kit-0.8.0-1.x86_64.rpm
```

**Any distribution (AppImage):**

```bash
curl -LO https://github.com/QuantPhizz/sec-kit/releases/download/v0.8.0-rc.6/Sec-Kit_0.8.0_amd64.AppImage
chmod +x Sec-Kit_0.8.0_amd64.AppImage
./Sec-Kit_0.8.0_amd64.AppImage
```

**CLI (x64 or arm64):**

```bash
curl -LO https://github.com/QuantPhizz/sec-kit/releases/download/v0.8.0-rc.6/sec-kit-linux-x64-cli.tar.gz
tar -xzf sec-kit-linux-x64-cli.tar.gz
sudo install -m 0755 sec-kit /usr/local/bin/
sec-kit --version
```

Linux artifacts are keyless Sigstore-signed, so you can verify provenance without trusting a
certificate authority — see below.

---

## Verifying Your Download

Unsigned builds mean the OS cannot vouch for the publisher. A checksum closes that gap: it proves
the file you have is byte-identical to the one published, even though it cannot prove *who*
published it.

Every release page includes `SHA256SUMS.txt` covering all artifacts.

**macOS / Linux:**

```bash
# Download SHA256SUMS.txt from the same release page, then:
shasum -a 256 -c --ignore-missing SHA256SUMS.txt        # macOS
sha256sum -c --ignore-missing SHA256SUMS.txt            # Linux
```

**Windows (PowerShell):**

```powershell
Get-FileHash .\Sec-Kit_0.8.0_x64_en-US-unsigned.msi -Algorithm SHA256
# compare the output against the matching line in SHA256SUMS-windows.txt
```

**Linux — verify provenance, not just the hash:**

```bash
cosign verify-blob \
  --bundle sec-kit-linux-x64-cli.tar.gz.sigstore.json \
  --certificate-identity-regexp "https://github.com/QuantPhizz/sec-kit/.*" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  sec-kit-linux-x64-cli.tar.gz
```

This checks the artifact was built by this repository's GitHub Actions workflow — no certificate
authority, no shared secret, no trust in a publisher identity.

---

## First Run — Step by Step

### Desktop app

1. **Launch Sec-Kit.** It opens on **Family Shield** with eight check cards.
2. **Wait for the scan** (a few seconds; it runs locally).
3. **Read the cards.** Each is green, amber, or red, with a one-sentence explanation of what the
   finding means and why it matters.
4. **Fix one thing.** Click a card → **Open … Settings** jumps straight to the exact OS pane →
   flip the setting → click **Re-check** and watch it turn green.
5. **Export a report.** Click **Export Safe Report** for a redacted PDF or JSON — safe to email,
   because credentials, tokens, and identifying details are stripped.

Optional: **Enable Quiet Weekly Checkup** schedules a silent offline scan (Sundays 10:00) using a
LaunchAgent, `systemd --user` timer, or Task Scheduler. No admin password, nothing leaves the
machine.

### CLI

```bash
# What can this build actually check?
sec-kit checks

# Scan this computer only, no network (read-only, safe anywhere)
sec-kit scan --profile family --offline

# Scan a repository and a live domain together, save JSON
sec-kit scan --profile pro --path . --domain example.com --format json --out after.json

# Preview fixes without touching anything
sec-kit diff --profile starter --path .

# Apply, then prove what changed
sec-kit apply --profile pro --path . --yes --verify --proof-out proof.pdf
```

Exit codes work in CI: `--fail-on high` makes the command exit non-zero when anything at High or
above is found.

---

## The Four Profiles

Profiles widen what a run is allowed to do. They are additive, and `family` is the only read-only
one.

| Profile | Scope |
| --- | --- |
| `family` | Host hygiene only. **Read-only** — remediation and network probes are refused. |
| `starter` | Adds repository and AI-config auditing, plus `.env` → OS Keychain migration and diff previews. |
| `pro` | Adds live TLS/DNS/PQ probes, FinOps rules, git-history secret scanning, OSV advisories, and policy. |
| `agency` | Adds multi-repo fleet audits, baseline drift, white-label branding, and proof certificates. |

---

## CLI Reference

| Command | What it does | Writes to disk? |
| :--- | :--- | :--- |
| `scan` | Host, repository, AI-stack, and domain audit. Repeatable `--path` / `--domain`. | Only with `--out`. |
| `fleet` | Multi-repo / multi-domain engagement from `.sec-kit-fleet.toml`, with per-asset scorecards. | Only with `--out`. |
| `sbom` | Offline CycloneDX 1.5 JSON from local lockfiles. | Only with `--out`. |
| `diff` | Redacted unified diffs of every safe remediation. | Never. |
| `apply` | Apply approved remediations behind an atomic rollback snapshot. `--verify` re-scans and reports drift; `--verify --proof-out <pdf>` also writes a Before→After certificate. | After `--yes`. |
| `fix` | Preview → confirm → apply every safe fix in one step. | After confirmation. |
| `undo` | Verify snapshot hashes and roll back (`--force` overwrites locally modified targets). | Restores targets. |
| `snapshots` | List rollback snapshots (`--json` for machines). | Never. |
| `run` | Launch a child process with `sec-kit://keychain/...` secrets injected into child memory only. | Never. |
| `guard` | `status` / `enable` / `disable` the opt-in weekly offline scan. | Scheduler entry only. |
| `ci-gate` | Emit a drop-in GitHub Actions SARIF PR gate workflow. | Only with `--out`. |
| `waive` | Add an audited, expiring waiver (`--rule`, `--reason`, `--owner`, `--expires`). | `.sec-kit.toml`. |
| `policy` | `presets` lists built-ins; `init --preset soc2\|nist-pqc\|ai-agents\|minimal` scaffolds a policy. | With `policy init`. |
| `report` | Re-render a saved scan as `json`, `sarif`, `markdown`, `html`, `pdf`, or `proof-pdf`. | Only with `--out`. |
| `checks` | Print the read-only check catalog this build can run. | Never. |
| `update` | `--check` reports available versions; plain `update` installs a verified release. | Replaces the binary. |
| `mcp` | `serve` starts the read-only MCP server over stdio. | Never. |

`scan` and `fleet` accept `--fail-on <severity>` (default `high`).

**Format support differs by command** — they do not share one enum:

| Command | Formats |
| --- | --- |
| `scan` | `text`, `json`, `sarif`, `markdown`, `html` |
| `fleet` | `text`, `json`, `sarif`, `markdown`, `pdf` |
| `report` | `json`, `sarif`, `markdown`, `html`, `pdf`, `proof-pdf` |

---

## Security Design

- **No cloud, no telemetry, no account.** The desktop WebView is locked with `connect-src 'none'`,
  so the interface cannot phone home even if it tried.
- **Zero sidecar runtime.** Native Rust + Tauri v2 — no bundled Node.js, Python, or Chromium.
- **Nine-command IPC surface.** `withGlobalTauri: false`, zero `fs`/`shell`/`http` plugins, and the
  surface is verified on every build by `scripts/tauri_hardening_audit.py`.
- **Read-only by default.** Scanning never writes. `family` cannot remediate at all.
- **Atomic, reversible remediation.** Owner-only permissions (`0600` / user-only NTFS DACL),
  SHA-256 pre/post verification, automatic rollback on partial failure.
- **Deterministic redaction boundary.** Every finding, error, snapshot path, MCP payload, report,
  and PDF passes through `sec_kit_core::scrub`.
- **Zeroized secret runtime.** `sec-kit run` holds secrets in `Zeroizing<String>` and injects them
  only into child process memory — never to disk, never to logs.
- **Read-only MCP server.** `sec-kit mcp serve` exposes five read-only/diff-only tools.

---

## Known Limitations

Stated plainly, because you should know what you are installing.

| Limitation | Detail |
| --- | --- |
| **Unsigned macOS/Windows builds** | Gatekeeper and SmartScreen prompt on install. Verify with checksums. |
| **No automatic updates** | Desktop app notifies, does not install. Reinstall to update. |
| **Windows CLI self-update** | Refuses unsigned artifacts. Manual reinstall. |
| **No notarization** | macOS builds are not notarized, so first launch needs an explicit allow. |
| **Service scans are point-in-time** | Domain/TLS results reflect the moment you ran them. |
| **Not a runtime protection tool** | It is an auditor, not an antivirus or EDR. It will not block anything. |
| **Some checks are platform-specific** | A rule that exists on macOS may not fire on Windows, and vice versa. |

---

## Build From Source

Requires Rust `1.88+` (Edition 2024) and Node.js `20+` for the desktop frontend.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test -p sec-kit-core -p sec-kit-net-probes -p sec-kit-os-adapters \
  -p sec-kit-report -p sec-kit-repo-audit -p sec-kit-remediate \
  -p sec-kit-mcp-server -p sec-kit-cli -p sec-kit-desktop
cargo deny check
python3 scripts/tauri_hardening_audit.py
(cd apps/desktop-tauri && npm ci && npx tsc --noEmit && npm run build)
```

---

## Documentation

- **[User Guide](docs/USER_GUIDE.md)** — every feature, every flag, walkthroughs
- **[Security Policy](SECURITY.md)** — hardening invariants and how to report a vulnerability
- **[Supply Chain](docs/supply-chain.md)** — what `cargo deny` enforces and why
- **[Packaging](packaging/README.md)** — Homebrew and WinGet manifests
- **License** — [Apache-2.0](LICENSE)
