---
name: sec-kit-audit
description: Run read-only host, repository, AI-stack, and edge PQ/DNS security audits using the sec-kit CLI or MCP server, and export scrubbed SARIF/PDF reports.
---

# Sec-Kit Read-Only Security Audit Playbook

Use this playbook when auditing a workstation, repository, AI/MCP configuration, or public domain with `sec-kit`.

## Safety Invariants
- Always start read-only (`sec-kit scan` or MCP tools). Never mutate files without explicit human approval.
- Never bypass `sec-kit`'s redaction boundary or echo raw `.env` / credential values into logs or chat.

## Option A — Via `sec-kit` MCP Server (Preferred Inside Claude / Cursor)
Use the five strictly read-only MCP tools exposed by `sec-kit mcp serve`:
1. `audit_host` — Device posture (disk encryption, firewall, startup persistence, listeners, SSH hygiene).
2. `audit_ai_stack` — Global and repo-local AI/MCP config checks (`~/.claude`, Claude Desktop, Cursor).
3. `scan_repo` — Static code security (`CODE-*`), secrets (`SECRET-*`), and Agency FinOps rules (`FINOPS-*`).
4. `probe_edge` — Live Post-Quantum TLS (`X25519MLKEM768`), TLS 1.2 downgrade, HTTPS headers, DNSSEC/CAA/SPF/DMARC/ECH.
5. `preview_patch` — Generate redacted unified diffs for applicable fixes without writing to disk.

## Option B — Via `sec-kit` CLI
```bash
# Offline host + repo audit (JSON, redacted)
sec-kit scan --profile pro --path . --offline --format json --output scan.json

# Include live Post-Quantum TLS and DNS edge probes
sec-kit scan --profile agency --path . --domain example.com --format json --output scan.json

# Render scrubbed executive PDF blueprint or SARIF 2.1.0 for CI
sec-kit report --input scan.json --format pdf --output blueprint.pdf
sec-kit report --input scan.json --format sarif --output results.sarif

# Drift comparison against a previous baseline
sec-kit report --input scan.json --baseline previous-scan.json --format json
```
