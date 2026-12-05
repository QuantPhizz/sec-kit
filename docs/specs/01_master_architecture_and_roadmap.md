# 01 — `sec-kit` Master Architecture & v1 Build Roadmap

**Document Series:** `sec-kit` Golden Specifications (Sequential)  
**Target Platforms:** Standard macOS, Linux, and Windows (clean-room, decoupled from bespoke local configs)  
**Core Stack:** Unified Rust Workspace (Edition 2024, MSRV 1.88+)

---

## 1. Executive Vision

`sec-kit` is a single deterministic security hardening, Post-Quantum cryptography readiness, and AI-stack auditing engine. Rather than maintaining four separate products for different skill levels, **one core Rust engine** powers all four commercial and personal editions via additive profile flags (`family`, `starter`, `pro`, `agency`), wrapped in friction-matched installers.

---

## 2. Four-Tier Packaging & Commercialization Map

| Tier / Profile | Target Audience | Distribution / Install | Core Capabilities | Commercial Role |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0: `family`** (*Family Shield*) | Non-technical relatives & consumers | Signed desktop app (`.dmg` / `.msi`) | Read-only device hygiene (FileVault/BitLocker, OS Firewall), ClickFix/infostealer persistence hunt, browser extension audit, unattended remote-access app detection, and one-click PII-scrubbed **"Export Safe Report"**. | Private / Free (UX beta) |
| **Tier 1A: `starter`** (*AI Starter Kit*) | Everyday AI users, creators & vibe-coders | Signed desktop app **or** one-click `.mcpb` bundle for Claude Desktop | Plaintext API key & OAuth token detection + OS Keychain/Credential Manager migration, MCP config & tool-poisoning scanner (`npx -y`/`uvx`), local AI port exposure guard (`0.0.0.0`). | Tier 1A Self-Serve ($49–$149/yr) |
| **Tier 1B: `pro`** (*Builder / Pro Kit*) | Developers, indie hackers & AI engineers | `brew`, `winget`, GitHub Releases CLI + Local `stdio` MCP Server + Agent Skill Pack | Full Post-Quantum TLS (`X25519MLKEM768`) & SSH (`mlkem768x25519-sha256`) readiness, DNSSEC/CAA/DMARC/ECH/HSTS/CSP probes, static code crypto/auth/sandbox checks (`timingSafeEqual`, `NaN`/`Inf`, permission-skip flags). | Tier 1B Self-Serve ($199–$499/yr) |
| **Tier 2: `agency`** (*Agency Audit Engine*) | B2B DWY / DFY consulting clients | Headless CLI + Client-approved MCP session | Multi-repo & multi-domain fleet scans, Cloud/LLM FinOps cost-leak detection, OWASP Agentic / NIST PQC / SOC 2 CC6-CC7 crosswalk, drift diffing, and branded Typst PDF Blueprints. | Tier 2 Consulting ($2.5k–$7.5k+ sprint + retainers) |

---

## 3. Unified Rust Workspace Architecture

All detection, probing, and remediation logic lives in shared library crates. The CLI, MCP server, and future Tauri v2 desktop app are thin entrypoints over the exact same engine.

```text
sec-kit/
├── Cargo.toml                  # Workspace root (MSRV Rust 1.88+)
├── rust-toolchain.toml
├── crates/
│   ├── core/                   # Profile enum, Finding schema, centralized PII/secret redaction
│   ├── os-adapters/            # Standard cfg(macos|linux|windows) host hygiene & persistence probes
│   ├── net-probes/             # Pure-Rust PQ TLS (rustls + aws-lc-rs), HTTP headers, DNSSEC/CAA/DMARC
│   ├── repo-audit/             # Standard AI/MCP config scanner + static code & FinOps rules
│   ├── remediate/              # Unified diff generator, 0600/ACL rollback snapshots, safe patcher
│   ├── report/                 # JSON, SARIF 2.1.0, sanitized Family export, Typst PDF blueprints
│   └── mcp-server/             # Strictly read-only + diff-only MCP server (`rmcp` over stdio)
├── apps/
│   ├── cli/                    # Single binary: `sec-kit scan | diff | apply | undo | mcp serve`
│   └── desktop-tauri/          # Tauri v2 GUI (Milestone 3) importing core crates directly
└── packs/
    ├── skills/                 # Cursor / Claude Code / Codex remediation playbooks
    └── mcpb/                   # Claude Desktop `.mcpb` binary bundle manifests
```

### Non-Negotiable Core Safety Invariants
1. **Read-Only Default:** `sec-kit scan` and all MCP tools never mutate files, OS settings, or cloud state.
2. **`stdout` Purity:** All tracing, warnings, and logs route exclusively to `stderr` so `mcp serve` (JSON-RPC) and `--format json` never corrupt `stdout`.
3. **Centralized Redaction Boundary:** Every `Finding` passes through `scrub_sensitive()` in `crates/core` before serialization, stripping API keys, Bearer tokens, private key headers, and local OS usernames.
4. **Reversible Writes Only:** Every mutating operation in Milestone 2+ requires explicit human approval (`--apply` or GUI click) and creates an owner-only (`0600` / restricted DACL) rollback snapshot before writing.

---

## 4. Rule ID Namespace Taxonomy

| Prefix | Domain | Example Standard Multi-OS Rules | Min Profile |
| :--- | :--- | :--- | :--- |
| `OS-` | OS Hygiene | `OS-001` Disk encryption disabled; `OS-002` OS Firewall disabled | `family` |
| `PERSIST-` | Persistence & Stealers | `PERSIST-001` Unsigned/temp-staged startup binary; `PERSIST-002` Unattended remote-access tool | `family` |
| `NET-` | Local Exposure | `NET-001` Local AI/dev server bound to `0.0.0.0`; `NET-002` Unbound localhost tunnel | `starter` |
| `SECRET-` | Secrets at Rest | `SECRET-001` Plaintext `.env` / `token.json` keys; `SECRET-002` `argv` secret exposure | `starter` |
| `MCP-` | AI & MCP Safety | `MCP-001` Unpinned `npx -y`/`uvx`; `MCP-002` Env-var hook exec; `MCP-003` Permission-skip flag; `MCP-004` Over-scoped root | `starter` / `pro` |
| `PQ-` | Cryptography & PQ | `PQ-001` SSH PQ KEX & key ACLs; `PQ-002` Live TLS 1.3 `X25519MLKEM768`; `PQ-003` TLS 1.2 downgrade; `PQ-004` ECH | `pro` |
| `EDGE-` / `DNS-` | Edge & DNS Security | `EDGE-001` HSTS; `EDGE-002` CSP; `EDGE-003` Baseline headers; `DNS-001` DNSSEC; `DNS-002` CAA; `DNS-003` DMARC; `DNS-004` SPF | `pro` |
| `CODE-` | Static Code Security | `CODE-001` Non-constant-time secret check; `CODE-002` Query token / weak PRNG; `CODE-003` Unconstrained `NaN`/`Inf` floats; `CODE-004` Pipe-to-shell | `pro` |
| `FINOPS-` | Cloud & LLM Cost Leaks | `FINOPS-001` 1-minute cron + unbounded scan; `FINOPS-002` Uncached/unfiltered frontier LLM calls | `agency` |

---

## 5. Sequential v1 Build Roadmap

| Milestone | Scope | Key Exit Criteria |
| :--- | :--- | :--- |
| **Milestone 1** | Core Engine, CLI, `net-probes`, standard macOS `os-adapters`, `repo-audit`, and read-only `mcp-server` + `.mcpb` manifest | `cargo test --workspace` green; offline scan < 3s; `sec-kit mcp serve` connects cleanly to Cursor & Claude Desktop with zero `stdout` pollution. |
| **Milestone 2** | Full standard **Linux** & **Windows** OS adapters, `crates/remediate` (`diff`/`apply`/`undo` with `0600`/DACL snapshots), SARIF, and Typst PDF Agency Blueprints | CI matrix green on `macos-latest`, `ubuntu-latest`, `windows-latest`; `apply -> undo` hash round-trips verified; deterministic Typst PDF builds. |
| **Milestone 3** | Signed **Tauri v2** Desktop App (`Family Shield` + `AI Starter`) with Apple Notarization, Microsoft Azure Artifact Signing, and auto-updater | Clean VM installs on macOS, Windows 11, and Ubuntu open with zero Gatekeeper/SmartScreen warnings; Family export passes PII-leak tests. |

---

## 6. Planned Spec Document Sequence (for Google Drive Folder)

- `01_master_architecture_and_roadmap.md` *(This document)*
- `02_milestone1_core_net_os_repo_spec.md` *(Core crates, `net-probes`, `os-adapters`, `repo-audit`, CLI)*
- `03_milestone1_mcp_server_and_mcpb_spec.md` *(`rmcp` read-only server, tool schemas, Claude Desktop `.mcpb` packaging)*
- `04_milestone2_cross_os_remediate_and_pdf_spec.md` *(Linux/Windows parity, rollback engine, Typst PDF blueprints)*
- `05_milestone3_tauri_desktop_and_signing_spec.md` *(Family Shield & AI Starter GUI, Apple/Azure code signing CI)*