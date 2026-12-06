---
name: sec-kit-ai-mcp-safety
description: Audit AI/MCP configs (Claude Desktop, Claude Code, Cursor), migrate plaintext .env API keys into the OS keychain, and pin unpinned MCP servers with reversible snapshots.
---

# Sec-Kit AI & MCP Safety Playbook

Use this playbook when hardening AI coding tools, MCP servers, and local `.env` secrets (`SECRET-*`, `MCP-*`, `NET-001`).

## 1. Inspect AI Stack & Secrets (Read-Only)
```bash
sec-kit scan --profile starter --path . --offline --format json
```
Or call the read-only `audit_ai_stack` MCP tool. Common findings:
- `SECRET-001`: Plaintext API keys or OAuth tokens in `.env` / config files.
- `MCP-001`: Unpinned `npx -y` or `uvx` MCP server declarations.
- `MCP-002`: Compound shell metacharacters in Claude Code hooks (manual review required).
- `MCP-003`: Permission-skip flags (`--dangerously-skip-permissions`, etc.).
- `NET-001`: Local AI/dev servers bound to `0.0.0.0` instead of `127.0.0.1`.

## 2. Preview Redacted Remediation Diffs
```bash
sec-kit diff --profile starter --path .
```
Verify:
- Secrets are redacted in the diff and replaced with `sec-kit://keychain/...` references.
- MCP packages are pinned to explicit versions.
- Manual-review items (such as `MCP-002`) are inspected directly by a human before editing hooks.

## 3. Apply & Verify Rollback Snapshot
Only after explicit user confirmation:
```bash
sec-kit apply --profile starter --path . --yes
```
If anything regresses, restore byte-for-byte with:
```bash
sec-kit undo <SNAPSHOT_ID>
```
