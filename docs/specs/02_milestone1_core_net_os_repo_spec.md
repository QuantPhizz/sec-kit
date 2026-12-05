# 02 — Milestone 1: Core Engine, Net Probes, OS Adapters & Repo Audit Spec

**Document Series:** `sec-kit` Golden Specifications (Sequential)  
**Milestone:** 1 of 3 (Core Engine, CLI & Read-Only Foundation)  
**Target Platforms:** Standard macOS (full v1), Linux & Windows (compiling baselines; full parity in Milestone 2)  
**Rust Toolchain:** Edition 2024, MSRV 1.88+

---

## 1. Milestone 1 Objective & Boundaries

Milestone 1 delivers a single, zero-dependency static Rust binary (`sec-kit`) capable of executing strictly **read-only** security audits across host hygiene, live Post-Quantum TLS/DNS/HTTP edge posture, AI/MCP configurations, and repository source code.

### Non-Negotiable Invariants
1. **Strictly Read-Only:** No file, OS setting, or cloud resource is modified in Milestone 1.
2. **Absolute System Binary Paths:** All OS utility invocations use absolute paths (e.g., `/usr/bin/fdesetup`, `/usr/sbin/lsof`) to prevent `PATH` hijacking.
3. **Redaction at Serialization Boundary:** Every `Finding` passes through `Finding::sanitized()` before leaving `crates/core`.
4. **`stdout` Purity:** All logs and diagnostics write exclusively to `stderr` so `--format json` and `mcp serve` remain machine-parseable.

---

## 2. Workspace Root Configuration (`Cargo.toml`)

```toml
[workspace]
resolver = "2"
members = [
    "crates/core",
    "crates/os-adapters",
    "crates/net-probes",
    "crates/repo-audit",
    "crates/remediate",
    "crates/report",
    "crates/mcp-server",
    "apps/cli",
]

[workspace.package]
version = "0.1.0"
edition = "2024"
rust-version = "1.88"
license = "Proprietary"

[workspace.dependencies]
anyhow = "1.0"
async-trait = "0.1"
chrono = { version = "0.4", features = ["serde"] }
clap = { version = "4.5", features = ["derive"] }
regex = "1.11"
schemars = "1.0"
serde = { version = "1.0", features = ["derive"] }
serde_json = "1.0"
sha2 = "0.10"
thiserror = "2.0"
tokio = { version = "1.45", features = ["full"] }
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
zeroize = { version = "1.8", features = ["derive"] }

sec-core = { path = "crates/core" }
sec-os = { path = "crates/os-adapters" }
sec-net = { path = "crates/net-probes" }
sec-repo = { path = "crates/repo-audit" }
sec-remediate = { path = "crates/remediate" }
sec-report = { path = "crates/report" }
sec-mcp = { path = "crates/mcp-server" }

[profile.release]
lto = true
codegen-units = 1
strip = "symbols"
panic = "abort"
```

---

## 3. `crates/core` — Profiles, Findings & Redaction

### 3.1 Additive Profile Gating (`profile.rs`)
* `Profile::Family = 0` — Non-technical device hygiene, infostealer persistence, unattended remote-access tools.
* `Profile::Starter = 1` — Inherits `Family` + plaintext API key/OAuth detection, MCP config hygiene, local AI port exposure.
* `Profile::Pro = 2` — Inherits `Starter` + PQ TLS/SSH, DNSSEC/CAA/DMARC/HSTS/CSP, static code crypto/auth/sandbox checks.
* `Profile::Agency = 3` — Inherits `Pro` + Cloud/LLM FinOps cost-leak rules and compliance crosswalks.

### 3.2 `Finding` & `ScanReport` Schema (`finding.rs`)
Every finding emits both a **plain-English summary** (for Family Shield / AI Starter GUIs) and **scrubbed technical evidence** (for Pro CLI / MCP / Agency reports):

| Field | Type | Purpose |
| :--- | :--- | :--- |
| `rule_id` | `String` | Deterministic namespace ID (e.g., `PQ-002`, `MCP-001`, `OS-001`) |
| `min_profile` | `Profile` | Minimum tier required to surface this finding |
| `severity` | `Severity` | `Info \| Low \| Medium \| High \| Critical` |
| `domain` | `Domain` | `OsHygiene \| Persistence \| SecretsAtRest \| CryptoAndPq \| EdgeAndTls \| AiAndMcp \| CodeSecurity \| FinOpsEfficiency` |
| `title` | `String` | Concise issue headline |
| `plain_summary` | `String` | Non-technical explanation of risk |
| `technical_detail` | `String` | Scrubbed technical evidence |
| `location` | `Option<String>` | Scrubbed file path, domain, or service identifier |
| `remediation` | `String` | Actionable fix guidance |
| `auto_fixable` | `bool` | Signals whether `crates/remediate` can generate a safe patch |
| `compliance_tags` | `Vec<String>` | Crosswalk tags (`OWASP-AGENTIC-*`, `NIST-PQC-203`, `SOC2-CC6.*`, `FINOPS-*`) |

### 3.3 Centralized Redaction Boundary (`redact.rs`)
`scrub_sensitive()` strips the following patterns before any finding leaves `sec-core`:
* `Bearer <token>` headers
* Provider API keys (`sk-*`, `sk-ant-*`, `ghp_*`, `github_pat_*`)
* CLI token flags (`--token=...`, `--token ...`)
* PEM private key headers (`-----BEGIN ... PRIVATE KEY-----`)
* OS home directory usernames (`/Users/<USER>`, `/home/<USER>`, `C:\Users\<USER>`)

---

## 4. `crates/net-probes` — Live PQ TLS, HTTP Headers & DNS Security

Pure-Rust network probes requiring zero external `openssl`, `dig`, or `curl` binaries. Runs concurrently per domain via `tokio::join!` and `tokio::task::JoinSet`.

### Dependencies
* `rustls` (`0.23`, features: `aws_lc_rs`, `prefer-post-quantum`, `std`, `tls12`) + `tokio-rustls` + `webpki-roots`
* `reqwest` (`0.12`, `rustls-tls-webpki-roots`, `http2`)
* `hickory-resolver` (`0.25`, `tokio`, `dnssec-aws-lc-rs`)

### Probe Modules & Rules

| Module | Checks Executed | Rule IDs | Min Profile |
| :--- | :--- | :--- | :--- |
| **`tls.rs`** | 1. Primary TLS handshake preferring `X25519MLKEM768` (8s timeout).<br>2. Secondary TLS 1.2-only handshake to detect classical downgrade exposure. | `PQ-002` (Missing TLS 1.3 or ML-KEM hybrid KEX)<br>`PQ-003` (Permits TLS 1.2 downgrade) | `pro` |
| **`headers.rs`** | 1. Plain `http://` no-redirect check verifying `301`/`308` upgrade to `https://`.<br>2. `https://` response header audit: HSTS (`max-age >= 31536000`), CSP (presence + `'unsafe-inline'`/`'unsafe-eval'` detection), `X-Content-Type-Options: nosniff`, `X-Frame-Options` / `frame-ancestors`, `Referrer-Policy`. | `EDGE-001` (Missing/weak HSTS)<br>`EDGE-002` (Missing/permissive CSP)<br>`EDGE-003` (Missing baseline headers)<br>`EDGE-004` (No HTTP->HTTPS redirect) | `pro` |
| **`dns.rs`** | 1. `DS` record presence (DNSSEC).<br>2. `CAA` record presence.<br>3. `_dmarc.<domain>` TXT (`v=DMARC1`, `p=none` vs `quarantine`/`reject`).<br>4. Apex TXT `v=spf1` (`+all`/`~all`/`?all` vs `-all`).<br>5. `HTTPS`/`SVCB` record containing `ech=`. | `DNS-001` (No DNSSEC DS)<br>`DNS-002` (No CAA)<br>`DNS-003` (Missing/weak DMARC)<br>`DNS-004` (Missing/weak SPF)<br>`PQ-004` (No ECH advertisement) | `pro` |

---

## 5. `crates/os-adapters` — Standard Multi-OS Host Scanner

Abstracted behind `#[async_trait] pub trait OsAdapter` with `#[cfg(target_os = "...")]` dispatch.

### Trait Surface
* `disk_encryption()` -> `DiskEncryptionStatus`
* `firewall_status()` -> `FirewallStatus`
* `list_persistence()` -> `Vec<PersistenceEntry>`
* `list_listening_ports()` -> `Vec<ListeningPort>`
* `inspect_ssh_hygiene()` -> `SshHygiene`

### Standard macOS Implementation (`macos.rs`, Milestone 1 Complete)
* **Disk Encryption (`OS-001`):** `/usr/bin/fdesetup status` (FileVault).
* **Firewall (`OS-002`):** `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` & `--getstealthmode`.
* **Persistence (`PERSIST-001`, `PERSIST-002`, `SECRET-002`):** Parses `.plist` files in `/Library/LaunchDaemons`, `/Library/LaunchAgents`, and `~/Library/LaunchAgents`. Verifies executable signatures via `/usr/bin/codesign --verify --quiet`, flags temp/cache staging (`/tmp/`, `/Library/Caches/`), flags unattended remote-access tools (`anydesk`, `teamviewer`, `rustdesk`, `screenconnect`, `splashtop`, `logmein`), and flags secrets passed in `ProgramArguments`.
* **Listening Ports (`NET-001`):** `/usr/sbin/lsof -nP -iTCP -sTCP:LISTEN`. Flags sensitive local AI/dev ports (`11434` Ollama, `1234` LM Studio, `7860` Gradio, `8188` ComfyUI, `9222` Chromium CDP, `8000` local API) bound to `*`, `0.0.0.0`, or `::`.
* **SSH Hygiene (`PQ-001`):** Verifies `~/.ssh` mode (`0700`), private key modes (`0600`), and `KexAlgorithms mlkem768x25519-sha256` in `~/.ssh/config`.

### Linux & Windows Baselines (Milestone 1)
* `linux.rs` and `windows.rs` compile cleanly with baseline `~/.ssh` and `/proc/mounts` checks; full `systemd`/UFW/LUKS and BitLocker/Defender/TaskScheduler/Registry parity ships in Milestone 2.

---

## 6. `crates/repo-audit` — AI/MCP Stack & Static Code/FinOps Scanner

### 6.1 Standard AI Config Discovery (`ai_stack.rs`)
Automatically inspects standard cross-OS paths (via `dirs::home_dir()` and `dirs::config_dir()`):
* `~/.claude/settings.json`, `~/.claude.json`, `~/.cursor/mcp.json`
* `Claude/claude_desktop_config.json` (macOS `Application Support`, Windows `%APPDATA%`, Linux `~/.config`)
* Repo-local `.cursor/mcp.json`, `.mcp.json`, `.claude/settings.json`

| Rule ID | Min Profile | Detection Logic |
| :--- | :--- | :--- |
| `MCP-001` | `starter` | Unpinned `npx -y` or `uvx` remote package execution in `mcpServers` |
| `MCP-002` | `starter` | Unvalidated environment-variable path expansion (`$VAR/`, `%VAR%\`) inside AI tool `hooks` |
| `MCP-003` | `pro` | `--dangerously-skip-permissions` or `bypassPermissions` in AI configs or source code |
| `MCP-004` | `starter` | Over-scoped filesystem roots (`/`, `~`, `$HOME`, `.ssh`, `.aws`, `.gnupg`, Chrome profile) |

### 6.2 Repository Static Rules (`code_rules.rs`)
Walks target directories using `ignore::WalkBuilder` (respecting `.gitignore`, scanning dotfiles like `.env`, skipping `.git`/`node_modules`/`target`/`dist`, capping files at 2 MiB):

| Rule ID | Min Profile | Detection Logic |
| :--- | :--- | :--- |
| `SECRET-001` | `starter` | Live API keys in `.env*` (excluding examples) or `refresh_token` + `client_secret` in `token.json` |
| `CODE-001` | `pro` | Non-constant-time (`==`/`!=`) secret comparison in JS/TS/Python without `timingSafeEqual`/`compare_digest` |
| `CODE-002` | `pro` | Auth secret accepted via URL query params (`searchParams.get('token')`) or `Math.random()` used for security IDs |
| `CODE-003` | `pro` | Pydantic `BaseModel` financial/risk `float` fields missing `allow_inf_nan=False` or `isfinite` |
| `CODE-004` | `pro` | `curl`/`wget` pipe-to-shell inside `package.json` |
| `FINOPS-001` | `agency` | 1-minute cron schedule (`every 1 minutes` / `* * * * *`) paired with unbounded `.get()` or `SELECT *` |

---

## 7. `apps/cli` — Binary Entrypoint & Exit Codes

* `sec-kit scan --profile <family|starter|pro|agency> [--path <dir>...] [--domain <host>...] [--offline] [--format text|json]`
* `sec-kit mcp serve` (delegates to `crates/mcp-server`)
* **Sorting:** Findings sorted by `severity` descending, then `rule_id` ascending.
* **Exit Codes:** `0` = no High/Critical findings; `1` = High or Critical findings present (CI gate); `2` = runtime/CLI error.

---

## 8. Milestone 1 Verification Checklist

- [ ] `cargo test --workspace` passes unit tests for `redact`, `tls`, `headers`, `dns`, `os-adapters`, and `repo-audit`.
- [ ] `sec-kit scan --profile pro --offline --format json` completes in `< 3s` and outputs valid JSON on `stdout` with zero log contamination.
- [ ] `sec-kit scan --profile pro --domain <test-domain>` verifies live `X25519MLKEM768` negotiation, HSTS/CSP, and DNSSEC/CAA/DMARC.
- [ ] Redaction test confirms zero raw API keys, Bearer tokens, or OS usernames appear in JSON output.