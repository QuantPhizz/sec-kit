# Sec-Kit

**Local-only cybersecurity hardening, Camera & Screen privacy, Post-Quantum readiness, AI/MCP safety, and FinOps audit suite for macOS, Windows, and Linux.**

One unified Rust engine powers a native Tauri v2 desktop app, a zero-dependency CLI, and a strictly read-only Claude Desktop `.mcpb` MCP server—without cloud uploads, bundled browsers, or silent writes.

---

## Core Security Guarantees

- **Zero Sidecar Runtime:** Native Rust + Tauri v2 (~26 MB universal macOS `.dmg`, ~13–15 MB Windows/Linux installers). No bundled Node.js, Python, or Chromium.
- **Locked-Down WebView (`connect-src 'none'`):** `withGlobalTauri: false`, `style-src 'self'` (zero inline styles), zero `fs`/`shell`/`http` plugins, and a statically audited 9-command IPC surface enforced by [`scripts/tauri_hardening_audit.py`](scripts/tauri_hardening_audit.py).
- **Read-Only by Default + Atomic Rollback:** Scanning never modifies disk or OS settings. Every fix follows `Preview diff → Confirm → Atomic Snapshot (0600 / user-only NTFS DACL) → Undo` with SHA-256 drift verification and automatic rollback on partial failure.
- **Deterministic Redaction Boundary:** Passwords, API keys, tokens, private keys, emails, public IPs, and personal home-directory usernames are scrubbed before rendering to UI, JSON, SARIF, or offline Typst PDFs.
- **Read-Only MCP Surface:** `sec-kit mcp serve` exposes exactly five read-only / diff-only tools (`audit_host`, `probe_edge`, `audit_ai_stack`, `scan_repo`, `preview_patch`) with pure JSON-RPC on `stdout` and logs on `stderr`.

---

## Four Additive Tiers (Needs-Based Design)

| Tier | Built For | Key Capabilities |
| :--- | :--- | :--- |
| **Family Shield** | Everyday personal devices (zero jargon, read-only) | 8 plain-English check cards (**Disk Encryption**, **Firewall**, **Camera/Mic/Screen Privacy** with live active-use detection, **System & Browser Updates**, **Startup & ClickFix**, **Browser Extensions**, **Remote Access Tools**, **Encrypted DNS & Hosts**), 1-click **Open System Settings** deep-links + live **Re-check**, **Export Safe Report** (redacted PDF/JSON), opt-in **Quiet Weekly Checkup**, manual **Check for Updates**. |
| **AI Starter Kit** | AI power users & solo builders | Everything in Family Shield + `.env` → OS Keychain migration + **`sec-kit run -- <cmd>`** zeroized runtime secret injector, **Local AI Bind-Lock** (`0.0.0.0` → `127.0.0.1`), **MCP Version Pinning & Root Hardening** (`MCP-001`–`MCP-004`), reversible **Startup Quarantine** (`PERSIST-001`), and persistent **Rollback Vault** across restarts. |
| **Pro Kit** | Engineers & security practitioners | Everything in AI Starter + live **Post-Quantum TLS 1.3 (`X25519MLKEM768`) & DNS** probes (HSTS, CSP, DNSSEC, CAA, SPF, DMARC, ECH), **Posture Trend Sparkline & Drift** badges, **Deploy-Ready Edge & DNS Fix Generator** (Nginx, Caddy, Cloudflare Workers, Vercel, DNS records), PQ SSH KEX & Git SSH Signing fixes, and **1-Click GitHub Actions SARIF CI Gate** export. |
| **Agency Audit** | Consultants, MSPs & security teams | Everything in Pro Kit + **FinOps Cost-Leak Monitor** (`FINOPS-001`–`FINOPS-004`), **Live Compliance Crosswalk** (OWASP Agentic Top 10, NIST PQC, SOC 2), **Multi-Repo Client Portfolio** batch audits, **Agency White-Label Branding Studio**, and deterministic **Before → After Remediation Proof Certificate PDFs**. |

---

## Install

Download release installers, CLI archives, `.mcpb` bundles, and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/QuantPhizz/sec-kit/releases):

- **macOS (Apple Silicon `arm64` and Intel `x64`, one build each):** `sec-kit-darwin-{arm64,x64}*.dmg` (Desktop), `sec-kit-darwin-{arm64,x64}-cli*.tar.gz` (CLI), `sec-kit-darwin-{arm64,x64}*.mcpb` (Claude Desktop).
- **Windows (x64):** `Sec-Kit_*_x64_en-US*.msi` or `-setup*.exe` (Desktop), `sec-kit-windows-x64*.zip` (CLI), `sec-kit-windows-x64*.mcpb` (Claude Desktop).
- **Linux (x64 & ARM64):** `.deb`, `.rpm`, `.AppImage` (Desktop x64), `sec-kit-linux-{x64,arm64}-cli.tar.gz`, `sec-kit-linux-{x64,arm64}.mcpb` — all keyless Sigstore signed.

> **Pre-Release Signing Note:** Pre-release (`vX.Y.Z-rc.*`) macOS and Windows installers are clearly labeled `-unsigned` and will prompt Gatekeeper or SmartScreen until commercial Apple Developer ID and Azure Trusted Signing certificates are attached on stable `vX.Y.Z` releases. See [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) for verification and BYO client signing setup.

### Verify Downloads

```bash
# macOS
shasum -a 256 -c --ignore-missing SHA256SUMS.txt

# Linux
sha256sum -c --ignore-missing SHA256SUMS.txt

# Linux keyless Sigstore verification
cosign verify-blob \
  --bundle sec-kit-linux-x64-cli.tar.gz.sigstore.json \
  --certificate-identity-regexp "https://github.com/QuantPhizz/sec-kit/.*" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  sec-kit-linux-x64-cli.tar.gz
```

Package-manager manifests for **Homebrew** (`Formula` + `Cask`) and **WinGet 1.6.0** are generated on every release (`sec-kit-package-manifests.tar.gz`); see [`packaging/README.md`](packaging/README.md).

---

## CLI Quickstart

```bash
# List all read-only check families — 81 checks across 16 domains
# (OS, PRIV, PERSIST, EXT, POLICY, NET, SECRET, PQ, MCP, EDGE, DNS, CODE, SUPPLY, INFRA, CI, FINOPS)
sec-kit checks

# Offline host checkup (Family Shield)
sec-kit scan --profile family --offline

# Live Post-Quantum TLS/DNS domain audit + repo audit (Pro / Agency)
sec-kit scan --profile pro --domain cloudflare.com --path . --format json --out after.json

# Preview safe fixes as redacted unified diffs, apply with atomic snapshot, or undo anytime
sec-kit diff --profile starter --path .
sec-kit apply --profile starter --path . --yes
sec-kit snapshots
sec-kit undo <SNAPSHOT_ID>

# One-shot fix loop with a Before -> After proof certificate
sec-kit fix --profile pro --path . --yes --proof-out proof.pdf
sec-kit apply --profile pro --path . --yes --verify --proof-out proof.pdf

# Deep secret history, a local OSV advisory mirror, or live OSV queries
sec-kit scan --profile pro --path . --history-depth 500
sec-kit scan --profile pro --path . --advisory-db ./osv-cache
sec-kit scan --profile pro --path . --check-advisories

# Multi-repo / multi-domain engagement from a declarative manifest
sec-kit fleet --manifest .sec-kit-fleet.toml --format markdown --out fleet.md

# Offline CycloneDX 1.5 SBOM from local lockfiles (no network, no registry calls)
sec-kit sbom --path . --out sbom.cdx.json

# Audited, expiring risk waivers and policy presets (expiry re-activates + emits POLICY-001)
sec-kit policy presets
sec-kit policy init --preset soc2 --path .
sec-kit waive --rule NET-002 --reason "Tunnel terminates at the edge proxy" \
  --owner platform-team --expires 2027-01-31

# Launch any app with OS Keychain secrets injected strictly into child process memory
sec-kit run --env-file .env -- npm run dev

# Export Executive Blueprint PDF, Before -> After Remediation Proof PDF, or SARIF 2.1.0
sec-kit report --input after.json --format pdf --out blueprint.pdf
sec-kit report --input after.json --baseline before.json --format proof-pdf --out proof.pdf
sec-kit ci-gate --profile agency --out .github/workflows/sec-kit.yml

# Opt-in local weekly posture checkup (off by default)
sec-kit guard status
sec-kit guard enable

# Check for, or install, a cryptographically verified release
sec-kit update --check
sec-kit update

# Start the strictly read-only 5-tool MCP server over stdio
sec-kit mcp serve
```

### Full Command Surface

| Command | What it does | Writes to disk? |
| :--- | :--- | :--- |
| `scan` | Host, repository, AI-stack, and domain audit. `--profile family\|starter\|pro\|agency`, repeatable `--path` / `--domain`. `--format text\|json\|sarif\|markdown\|html`. | Only with `--out`. |
| `fleet` | Multi-repo / multi-domain engagement from `.sec-kit-fleet.toml`, with per-asset scorecards. `--format text\|json\|sarif\|markdown\|pdf`. | Only with `--out`. |
| `sbom` | Offline CycloneDX 1.5 JSON from `Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `uv.lock`. | Only with `--out`. |
| `diff` | Redacted unified diffs of every safe remediation. | Never. |
| `apply` | Apply approved remediations behind an atomic rollback snapshot. `--verify` re-scans and reports drift; `--verify --proof-out <pdf>` also writes a Before→After certificate. | Yes, after `--yes`. |
| `fix` | Preview → confirm → apply every safe fix in one step (`--proof-out` also writes the certificate). | Yes, after confirmation or `--yes`. |
| `undo` | Verify snapshot hashes and roll a workspace back (`--force` overwrites locally modified targets). | Restores targets. |
| `snapshots` | List rollback snapshots in the local vault (`--json` for machines). | Never. |
| `run` | Launch a child process with `sec-kit://keychain/...` secrets injected into child memory only. | Never. |
| `guard` | `status` / `enable` / `disable` the opt-in weekly local offline scan. | Scheduler entry only. |
| `ci-gate` | Emit a drop-in GitHub Actions SARIF PR gate workflow. | Only with `--out`. |
| `waive` | Add an audited, expiring waiver to `.sec-kit.toml` (`--rule`, `--reason`, `--owner`, `--expires`, optional `--location` glob). | Yes, `.sec-kit.toml`. |
| `policy` | `presets` lists built-ins; `init --preset soc2\|nist-pqc\|ai-agents\|minimal` scaffolds a policy (`--stdout` to preview, `--force` to overwrite, `--waiver-days` sets placeholder expiry). | Yes, with `policy init`. |
| `report` | Re-render a saved scan as `json`, `sarif`, `markdown`, `html`, `pdf`, or `proof-pdf` (needs `--baseline`); `--brand-config` applies white-label branding. | Only with `--out`. |
| `checks` | Print the read-only check catalog this build can run. | Never. |
| `update` | `--check` reports the available version; plain `update` installs a cryptographically verified release (`--prerelease`, `--offline`). | Replaces the binary. |
| `mcp` | `serve` starts the read-only, diff-only MCP server over stdio. | Never. |

**Exit codes:** `scan` and `fleet` take `--fail-on <severity>` (default `high`) and exit non-zero when a finding at or above that level exists — ready for CI.

---

## Building & Testing from Source

Requires Rust `1.88+` (Edition 2024) and Node.js `20+` (for the desktop frontend).

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --no-fail-fast
(cd apps/desktop-tauri && npm ci && npx tsc --noEmit && npm run build)
python3 scripts/tauri_hardening_audit.py
```

---

## Documentation & License

- **User Guide:** [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md)
- **Security Policy & Hardening Invariants:** [`SECURITY.md`](SECURITY.md)
- **Homebrew & WinGet Distribution:** [`packaging/README.md`](packaging/README.md)
- **Clean-VM QA Matrix:** [`packaging/qa-matrix.md`](packaging/qa-matrix.md)
- **License:** [Apache-2.0](LICENSE)
