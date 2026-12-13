# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.8.x` | Yes |
| `< 0.8.0` | No (upgrade to latest `0.8.x`) |

---

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities, redaction bypasses, IPC boundary escapes, or rollback integrity bugs.

Report privately via **GitHub Security Advisories** (`Security → Advisories → Report a vulnerability` on `QuantPhizz/sec-kit`). Include:
- Affected component (`os-adapters`, `remediate`, `report`, `mcp-server`, `desktop-tauri`, `cli`, or release pipeline).
- Minimal reproduction steps or fixture input.
- Expected vs. observed behavior and impact assessment.

We aim to acknowledge reports within **48 hours** and provide a remediation timeline within **5 business days**.

---

## Architectural Security Invariants

Sec-Kit enforces its security boundaries both at compile/runtime and in automated CI (`scripts/tauri_hardening_audit.py`):

1. **Zero Sidecar Runtime:** All audit, remediation, and offline Typst PDF rendering logic compiles directly into native Rust binaries—no bundled Node.js, Python, or headless browser runtime.
2. **Hardened WebView:**
   - `withGlobalTauri: false`, `assetProtocol.enable: false`, `freezePrototype: true`.
   - Strict CSP: `default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'none'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none';`.
   - Zero `fs`, `shell`, `http`, or `process` Tauri plugins exposed to the frontend; only native `dialog:allow-open` and `dialog:allow-save`.
   - Closed 9-command IPC surface; OS settings deep-links (`open_system_setting`) and guard/update controls (`manage_guard`) accept only closed Rust enums—never raw URLs, paths, or shell commands.
3. **Deterministic Redaction Boundary:** Every finding, error, snapshot path, MCP tool payload, JSON/SARIF report, and PDF passes through `sec_kit_core::scrub` to remove credentials, API keys, bearer tokens, private key blocks, emails, public IPs, and personal home-directory usernames.
4. **Atomic, Reversible Remediation:** Every write uses owner-only permissions (`0600` on Unix; current-user NTFS DACL on Windows), SHA-256 pre/post verification, and automatic in-flight rollback if any step in a multi-action transaction fails.
5. **Zeroized Keychain Runtime (`sec-kit run`):** Migrated secrets are held in `zeroize::Zeroizing<String>` and injected only into child process memory—never written back to disk or logged.
6. **Strictly Read-Only MCP Server:** `sec-kit mcp serve` exposes exactly five read-only/diff-only tools and never mutates files or OS settings.
7. **Audited, Expiring Waivers:** `sec-kit waive` is the only command that adds a suppression, and it writes to `.sec-kit.toml` with owner-only permissions via an atomic replace. Each entry carries a mandatory rule id and justification plus an owner handle and an expiry date. Waivers are never silent: they surface as suppressions in JSON and SARIF and as an appendix in PDF reports, and an expired waiver re-activates the underlying finding and emits `POLICY-001`. There is no "ignore forever" path and no global mute switch.
8. **Offline by Construction:** `sec-kit sbom`, `sec-kit checks`, `sec-kit snapshots`, and `sec-kit ci-gate` perform no network I/O. `sbom` parses committed lockfiles only (no registry calls, no execution). The only commands that reach the network are the ones whose purpose is a live measurement — domain probes in `scan`/`fleet`, `--check-advisories`, and `update` — and each is either skippable (`--offline`) or explicitly opt-in.

---

## Supply-Chain & Binary Verification

- Every release ships `SHA256SUMS.txt` covering all cross-OS artifacts.
- Linux binaries, installers, `.mcpb` bundles, and combined `SHA256SUMS.txt` are keyless-signed via **Sigstore (`cosign`)** using GitHub Actions OIDC (with SLSA Level 2 provenance on public repositories).
- Stable `vX.Y.Z` tags strictly enforce **Apple Developer ID + Notarization** (macOS) and **Microsoft Azure Trusted Signing** (Windows) in `.github/workflows/release.yml`. Pre-release (`vX.Y.Z-rc.*`) builds without commercial signing certificates are explicitly suffixed `-unsigned`.
