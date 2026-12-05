# `sec-kit` — Document 04: Milestone 2 Specification
## Cross-OS Adapter Parity, Safe Remediation Engine, FinOps Rules & Deterministic Typst PDF Reporting

**Status:** Ready for Implementation (Milestone 2)  
**Target Workspace:** `sec-kit` (Rust Edition 2024, MSRV 1.88+)  
**Crates Covered:** `crates/os-adapters` (Linux & Windows), `crates/remediate`, `crates/repo-audit` (FinOps), `crates/report`, `apps/cli`

---

## 1. Milestone 2 Objectives & Architectural Invariants

Milestone 2 elevates `sec-kit` from a macOS-first read-only scanner to a **full cross-platform (macOS, Linux, Windows) audit, safe-remediation, and agency reporting engine**:

1. **Zero-Sidecar Cross-OS Parity:** Standard Linux and Windows implementations of `OsAdapter` using native OS APIs (`/proc`, Win32/COM via `windows-sys`) and absolute system binary paths only—never relying on user `PATH` or shell pipelines.
2. **Safe-by-Default Remediation (`crates/remediate`):** Unified diff previews (`--dry-run` default), atomic owner-only file writes (`0600` POSIX / user-only DACL Windows), cryptographic rollback snapshots, and verified `undo`. **Strictly excluded from `crates/mcp-server`.**
3. **Agency FinOps Cost-Leak Detection (`--profile agency`):** Static repository rules (`FINOPS-001` through `FINOPS-004`) catching runaway cloud, database, and frontier LLM spend.
4. **Enterprise & Agency Reporting (`crates/report`):** SARIF 2.1.0 for CI/CD, `--baseline` drift diffs, OWASP Agentic / NIST PQC / SOC 2 CC6–CC7 compliance crosswalks, and deterministic white-label PDF blueprints powered by embedded **Typst** (zero headless Chromium).

---

## 2. Cross-OS Adapter Parity (`crates/os-adapters`)

Both `linux.rs` and `windows.rs` implement the `OsAdapter` trait defined in Document 02 and emit `Finding` records scrubbed through `Finding::sanitized()`.

### 2.1 Full Standard Linux Adapter (`crates/os-adapters/src/linux.rs`)

All external commands (where native `/proc` or file parsing is insufficient) use hardcoded absolute paths (`/usr/bin/...`, `/usr/sbin/...`) with `env_clear()`.

| Check Domain | Profile | Detection Mechanism (Standard Linux) | Pass / Warn / Fail Criteria |
| :--- | :--- | :--- | :--- |
| **Disk Encryption** | `family` | Parse `/etc/crypttab` + `/usr/bin/lsblk -J -o NAME,TYPE,FSTYPE,MOUNTPOINT` | **Pass:** Root `/` or `/home` backed by `crypt` / `crypto_LUKS`. **Fail:** Unencrypted root & home. |
| **Host Firewall** | `family` | Check `/usr/sbin/ufw status`, `/usr/bin/firewall-cmd --state`, or `/usr/sbin/nft list ruleset` | **Pass:** Active default-deny inbound policy. **Fail:** No active firewall or default-allow inbound. |
| **OS / Browser Patches** | `family` | Check `apt` (`/var/lib/update-notifier/updates-available`), `dnf check-update --security`, or `pacman` timestamps | **Warn/Fail:** Pending security updates older than 14 days. |
| **Startup & ClickFix Persistence** | `family` | Scan `/etc/systemd/system/*.service`, `~/.config/systemd/user/*.service`, `~/.config/autostart/*.desktop`, `/etc/cron.*`, user crontabs | **Fail:** `ExecStart`/`Exec` pointing to `/tmp`, `/var/tmp`, `/dev/shm`, or containing `curl \| sh`, `wget \| bash`, `base64 -d`. |
| **Remote Access Tools** | `family` | Scan `/proc/<pid>/comm` and systemd units for `anydesk`, `teamviewerd`, `rustdesk`, `chrome-remote-desktop` | **Warn:** Unattended remote-access daemon active and enabled at boot. |
| **Encrypted DNS & `/etc/hosts`** | `family` | Parse `/etc/systemd/resolved.conf` (`DNSOverTLS=yes\|opportunistic`) and inspect `/etc/hosts` for non-standard domain redirects | **Warn:** DoT disabled. **Fail:** Suspicious hijacks of banking/auth/update domains in `/etc/hosts`. |
| **Local AI Port Exposure** | `starter` | Pure-Rust parser for `/proc/net/tcp` and `/proc/net/tcp6` + `/proc/<pid>/fd` socket inode resolution | **Fail:** Ports `11434`, `1234`, `7860`, `8188`, `9222` listening (`st == 0A`) on `0.0.0.0` or `::`. |
| **PQ SSH & Git Signing** | `pro` | Parse `~/.ssh/config`, `/etc/ssh/sshd_config`, `/usr/bin/ssh -V`, and `~/.gitconfig` | **Warn/Fail:** OpenSSH `< 9.9` or missing `mlkem768x25519-sha256`; Git `gpg.format != ssh` or `commit.gpgsign != true`. |

#### Pure-Rust `/proc/net/tcp` Listener Parser
To avoid shelling out to `ss` or `netstat`, `linux.rs` parses `/proc/net/tcp` and `/proc/net/tcp6` directly:
- Filters rows where connection state `st == "0A"` (`TCP_LISTEN`).
- Extracts little-endian hex IP + big-endian hex port.
- Matches target AI ports (`11434`, `1234`, `7860`, `8188`, `9222`).
- Checks if bind address is wildcard (`00000000` for IPv4; `00000000000000000000000000000000` for IPv6).
- Resolves owning process name by scanning `/proc/<pid>/fd/*` symlinks for `socket:[<inode>]` (best-effort for current user's processes without requiring `root`).

---

### 2.2 Full Standard Windows Adapter (`crates/os-adapters/src/windows.rs`)

Uses `windows-sys` / `windows` crates for native Win32 & COM calls, falling back to absolute `C:\Windows\System32\...` binaries only when necessary.

| Check Domain | Profile | Detection Mechanism (Standard Windows) | Pass / Warn / Fail Criteria |
| :--- | :--- | :--- | :--- |
| **Disk Encryption** | `family` | WMI `Win32_EncryptableVolume` (`root\CIMV2\Security\MicrosoftVolumeEncryption`) or `C:\Windows\System32\manage-bde.exe -status C:` | **Pass:** `ProtectionStatus == 1` (On). **Fail:** Off or Suspended. |
| **Host Firewall** | `family` | Registry `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{Domain,Standard,Public}Profile\EnableFirewall` | **Pass:** All 3 profiles enabled (`1`). **Fail:** Any profile disabled (`0`). |
| **OS / Defender Status** | `family` | Registry `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install` & Defender `RealTimeProtectionEnabled` | **Warn/Fail:** No update install in >30 days or Real-Time Protection disabled. |
| **Startup & ClickFix Persistence** | `family` | Registry `HKCU`/`HKLM\...\Run`, `RunOnce`, Startup folders, and Task Scheduler (`ITaskService` COM) | **Fail:** Unsigned binary (`WinVerifyTrust` fails), path in `%TEMP%`/`%APPDATA%\Local\Temp`, or `powershell -enc` / `mshta` / `cmd /c curl` payloads. |
| **Remote Access Tools** | `family` | Enumerate Windows Services (`EnumServicesStatusExW`) & running processes for `AnyDesk`, `TeamViewer`, `RustDesk`, `ScreenConnect` | **Warn:** Unattended remote-access service set to `SERVICE_AUTO_START`. |
| **Encrypted DNS & `hosts`** | `family` | Registry `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\EnableAutoDoh` + `C:\Windows\System32\drivers\etc\hosts` | **Warn:** DoH not enabled (`!= 2`). **Fail:** Suspicious domain overrides in `hosts`. |
| **Local AI Port Exposure** | `starter` | Native `GetExtendedTcpTable` (`iphlpapi.dll`, `TCP_TABLE_OWNER_PID_LISTENER`) for `AF_INET` and `AF_INET6` | **Fail:** Ports `11434`, `1234`, `7860`, `8188`, `9222` bound to `0.0.0.0` or `::`. |
| **File ACL / DACL Hygiene** | `starter` | `GetNamedSecurityInfoW` inspecting DACL on `.env`, `~/.ssh/id_*`, and `sec-kit` snapshots | **Fail:** `Everyone` (`S-1-1-0`) or `Users` (`S-1-5-32-545`) granted read/write access. |

---

## 3. Safe Remediation Engine (`crates/remediate`)

`crates/remediate` provides deterministic, reversible hardening actions. It is **only** invoked via `apps/cli` (`sec-kit diff | apply | undo`) and `apps/desktop-tauri` (with explicit user confirmation)—**never** via `crates/mcp-server`.

### 3.1 Core Traits & Data Structures

```rust
use std::path::PathBuf;
use serde::{Deserialize, Serialize};
use sec_kit_core::{Finding, Profile};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedAction {
    pub action_id: String,
    pub finding_id: String,
    pub profile: Profile,
    pub description: String,
    pub target_path: Option<PathBuf>,
    pub unified_diff: String,      // Always redacted before display
    pub requires_elevation: bool,  // Always false for Family/Starter
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotEntry {
    pub target_path: PathBuf,
    pub backup_filename: String,
    pub pre_sha256: String,
    pub post_sha256: String,
    pub posix_mode: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub snapshot_id: String,       // e.g. "20261203T182700Z-7f3a9c"
    pub created_at: String,
    pub actions_applied: Vec<String>,
    pub entries: Vec<SnapshotEntry>,
}

pub trait Remediator: Send + Sync {
    fn id(&self) -> &'static str;
    fn min_profile(&self) -> Profile;
    fn can_handle(&self, finding: &Finding) -> bool;
    fn plan(&self, finding: &Finding) -> anyhow::Result<Option<PlannedAction>>;
    fn apply(&self, action: &PlannedAction, tx: &mut SnapshotTransaction) -> anyhow::Result<()>;
}
```

### 3.2 Atomic Writes & Owner-Only Permissions

Every file mutation goes through `atomic_write_owner_only(path: &Path, content: &[u8])`:
1. Create sibling temp file `<filename>.sec-kit.tmp.<nanos>` with `O_CREAT | O_EXCL | O_WRONLY`.
2. **POSIX (macOS/Linux):** Set mode `0o600` (`fchmod`) *before* writing bytes.
3. **Windows:** Apply explicit user-only DACL via `ConvertStringSecurityDescriptorToSecurityDescriptorW` using SDDL `D:P(A;;FA;;;OW)` (Protected DACL, Full Access to Owner only) *before* writing bytes.
4. Write bytes and call `sync_all()` (`fsync` / `FlushFileBuffers`).
5. Atomically replace target via `std::fs::rename` (POSIX) or `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` (Windows).

### 3.3 Snapshot Storage & Verified `undo`

- **Snapshot Directory:**
  - macOS/Linux: `$XDG_STATE_HOME/sec-kit/snapshots/<snapshot_id>/` (fallback `~/.local/state/sec-kit/snapshots/`), directory mode `0o700`.
  - Windows: `%LOCALAPPDATA%\sec-kit\snapshots\<snapshot_id>\`, user-only DACL.
- **Verified Rollback (`sec-kit undo <snapshot_id>`):**
  1. Loads `manifest.json` from the snapshot directory.
  2. For each `SnapshotEntry`, hashes the current file on disk (`current_sha256`).
  3. If `current_sha256 != entry.post_sha256` and `--force` is not passed, **aborts** with a clear drift warning so manual user edits are never overwritten.
  4. Restores original bytes from `<backup_filename>` via `atomic_write_owner_only`, restores original `posix_mode` if present, and verifies restored SHA-256 equals `entry.pre_sha256`.

### 3.4 Milestone 2 Remediators

1. **`KeychainMigrator` (`--profile starter`):**
   - Extracts plaintext secrets (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, etc.) from `.env` or `token.json` into `zeroize::Zeroizing<String>`.
   - Stores secret in OS Keychain / Windows Credential Manager via `keyring-rs` under service `sec-kit:<project_hash>`.
   - Replaces plaintext value in file with `sec-kit://keychain/<key_name>` reference.
2. **`McpConfigHardener` (`--profile starter`):**
   - Pins unpinned `npx -y <pkg>` or `uvx <pkg>` entries in `claude_desktop_config.json` / `.cursor/mcp.json` to explicit versions (or flags for manual pin if offline).
   - Narrows over-scoped filesystem roots (`/` or `$HOME`) to the active project workspace path.
3. **`SshPqHardener` (`--profile pro`):**
   - Inserts/updates `Host *` `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256` in `~/.ssh/config`.
4. **`GitSshSignHardener` (`--profile pro`):**
   - Updates `~/.gitconfig` to set `gpg.format = ssh` and `commit.gpgsign = true` when an existing `~/.ssh/id_ed25519.pub` key is detected.

---

## 4. Agency FinOps Cost-Leak Rules (`crates/repo-audit`, `--profile agency`)

Added to `RepoAuditSuite` and gated behind `Profile::Agency`. Uses fast line/AST-pattern scanning across `.ts`, `.js`, `.py`, `.rs`, `.yaml`, `.yml`, `.json`, and `crontab` files.

| Rule ID | Severity | Title | Detection Pattern | Remediation Guidance |
| :--- | :--- | :--- | :--- | :--- |
| **`FINOPS-001`** | High | Unbounded 1-Minute Cron / Schedule | `* * * * *` in cron files, GitHub Actions `schedule:`, K8s `CronJob`, or `vercel.json` / `wrangler.toml` without concurrency lock or backoff | Increase interval, add idempotency/lock guard, or switch to event-driven triggers. |
| **`FINOPS-002`** | High | Uncached / Unfiltered Frontier LLM Call | Frontier model identifiers (`gpt-4o`, `o1`, `o3`, `claude-3-5-sonnet`, `claude-opus`, `gemini-2.5-pro`) invoked inside loops (`for`/`while`/`.map`) or without `max_tokens` / prompt-caching parameters | Add `max_tokens` cap, enable prompt caching, or route bulk/classification tasks to mini/flash models. |
| **`FINOPS-003`** | Medium | Unbounded Realtime Listener / Subscription | Firestore `onSnapshot(` without `limit(`, Supabase `.on('postgres_changes'` without `filter:`, or WebSocket `onclose` reconnect without exponential backoff | Add query `.limit()` / server-side filters and capped exponential backoff with jitter. |
| **`FINOPS-004`** | Medium | Serial Un-Timeouted Network Loop | `reqwest::Client::new()` without `.timeout()`, Python `requests.(get\|post)` without `timeout=`, or JS `fetch(` without `AbortSignal.timeout` inside a loop | Enforce explicit connect/read timeouts and bounded concurrency (`buffer_unordered` / `Promise.allSettled` with pool). |

---

## 5. Reporting, Drift Diffs & Deterministic Typst PDF (`crates/report`)

All formatters accept `&ScanReport` and invoke `report.sanitized()` before serialization so raw secrets or PII can never leak into JSON, SARIF, or PDF outputs.

### 5.1 SARIF 2.1.0 Exporter (`crates/report/src/sarif.rs`)
- Emits valid SARIF 2.1.0 (`$schema: "https://json.schemastore.org/sarif-2.1.0.json"`).
- Maps `Severity::{Critical, High}` $\to$ `"error"`, `Medium` $\to$ `"warning"`, `Low | Info` $\to$ `"note"`.
- Populates `runs[0].tool.driver.rules` with unique rule metadata and `results[*].partialFingerprints["primaryLocationLineHash"]` for GitHub Code Scanning deduplication.

### 5.2 Baseline Drift Diffs (`--baseline <prev.json>`)
- Computes a stable fingerprint per finding: `SHA-256(rule_id || "|" || target || "|" || normalized_location)`.
- Compares current `ScanReport` against `<prev.json>` to produce a `DriftReport`:
  - `new_findings`: Present in current, absent in baseline (regressions).
  - `resolved_findings`: Present in baseline, absent in current (fixed).
  - `unchanged_findings`: Present in both.
- **CI Exit Codes:** `0` if no `new_findings` at or above `--fail-on` severity (default `High`); `1` if regressions exist.

### 5.3 Compliance Crosswalk (`crates/report/src/crosswalk.rs`)
Static compile-time table mapping each `rule_id` to:
- **OWASP Agentic AI Top 10 (2026)** (e.g., `MCP-001` $\to$ `ASI02 Tool Misuse & Supply Chain`, `MCP-003` $\to$ `ASI03 Excessive Agency`).
- **NIST PQC** (e.g., `TLS-PQ-001` / `SSH-PQ-001` $\to$ `FIPS 203 (ML-KEM) / NIST IR 8547`).
- **SOC 2 Trust Services Criteria** (e.g., Disk Encryption $\to$ `CC6.1`, Firewall/AI Port Exposure $\to$ `CC6.6`, PQ TLS $\to$ `CC6.7`, Persistence/Patching $\to$ `CC7.1`/`CC7.2`).

### 5.4 Deterministic Typst PDF Engine (`crates/report/src/pdf.rs`)
- **Zero Headless Chromium:** Embeds the pure-Rust `typst` and `typst-pdf` crates directly into the `sec-kit` binary.
- **Offline `SecKitTypstWorld`:** Implements `typst::World` using embedded templates (`include_str!("templates/blueprint.typ")`) and bundled open-source fonts (`Inter`, `JetBrains Mono`)—zero network calls, deterministic byte output.
- **Agency White-Label Branding (`--brand-config brand.toml`):**
  ```toml
  agency_name = "Acme Cyber Advisory"
  client_name = "Northwind Labs"
  engagement_id = "ENG-2026-042"
  primary_color = "#0F172A"
  accent_color = "#2563EB"
  logo_path = "./assets/acme-logo.svg" # Optional; validated as local SVG/PNG
  ```
- **PDF Sections:**
  1. Cover Page (Agency branding, client metadata, scan timestamp, profile badge).
  2. Executive Summary (Posture grade, severity distribution bar chart, top 3 immediate actions).
  3. Compliance Crosswalk Matrix (OWASP Agentic / NIST PQC / SOC 2 CC6–CC7).
  4. Detailed Findings & Prioritized Remediation Roadmap (grouped by severity, with redacted evidence snippets).

---

## 6. CLI Wiring (`apps/cli`)

Milestone 2 activates the remaining CLI subcommands:

```bash
# Scan with baseline drift and SARIF export
sec-kit scan --profile pro --baseline prev.json --format sarif --out results.sarif

# Preview safe remediations (default dry-run, unified diff)
sec-kit diff --profile starter

# Apply approved remediations with atomic snapshot
sec-kit apply --profile starter --yes

# Verify hashes and roll back a snapshot
sec-kit undo 20261203T182700Z-7f3a9c

# Generate branded Agency PDF blueprint from a scan JSON
sec-kit report --input scan.json --format pdf --brand-config brand.toml --out blueprint.pdf
```

---

## 7. Milestone 2 Acceptance Criteria

- [ ] `cargo test --workspace` passes on macOS, Ubuntu 24.04 LTS, and Windows 11 CI runners.
- [ ] Linux `/proc/net/tcp` parser and Windows `GetExtendedTcpTable` both detect a test listener bound to `0.0.0.0:11434` without requiring elevated privileges.
- [ ] `crates/remediate` round-trip test verifies: `diff` makes zero disk changes $\to$ `apply` creates `0600`/user-DACL snapshot $\to$ `undo` restores exact pre-image SHA-256 $\to$ modified target aborts `undo` unless `--force` is set.
- [ ] `FINOPS-001` through `FINOPS-004` pass fixture tests with zero false positives on properly bounded/cached fixtures.
- [ ] SARIF output validates cleanly against the official SARIF 2.1.0 JSON schema.
- [ ] Typst PDF generator produces a valid, multi-page PDF offline with zero external runtime dependencies.