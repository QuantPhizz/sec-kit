---
name: sec-kit-pq-hardening
description: Audit Post-Quantum TLS (X25519MLKEM768) and SSH (mlkem768x25519-sha256) readiness, preview safe SSH config patches, apply with rollback snapshots, and verify undo.
---

# Sec-Kit Post-Quantum Hardening Playbook

Use this playbook when preparing hosts and domains for Post-Quantum cryptography (`PQ-001` through `PQ-004`, `EDGE-*`, `DNS-*`).

## 1. Audit Current PQ Posture (Read-Only)
```bash
# Audit local SSH PQ KEX + key ACLs alongside live edge TLS/DNS readiness
sec-kit scan --profile pro --domain example.com --format json --output pq-scan.json
```

Key rules checked:
- `PQ-001`: Local `~/.ssh/config` hybrid PQ `KexAlgorithms` (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`) and private key ACLs.
- `PQ-002`: Live TLS 1.3 hybrid `X25519MLKEM768` negotiation.
- `PQ-003`: TLS 1.2 downgrade resistance.
- `PQ-004`: DNS HTTPS/SVCB Encrypted Client Hello (ECH) publication.

## 2. Preview Exact Diff Before Writing
```bash
sec-kit diff --profile pro --path .
```
Confirm the proposed diff adds only `mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256` without breaking existing host blocks.

## 3. Apply With Atomic Owner-Only Rollback Snapshot
Only after explicit user approval:
```bash
sec-kit apply --profile pro --path . --yes
```
Record the printed `<SNAPSHOT_ID>` (`0700` snapshot directory with `0600` POSIX / user-only Windows DACL backups).

## 4. Rollback If Needed
```bash
sec-kit undo <SNAPSHOT_ID>
```
`undo` verifies SHA-256 post-image hashes before restoring byte-identical originals (pass `--force` only if intentional manual edits should be overwritten).
