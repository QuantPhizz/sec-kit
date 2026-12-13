# Supply Chain

sec-kit is a security tool, so its own dependency graph is part of its attack surface. This document
records what the build gate enforces, why each exception exists, and what would remove it.

The gate is `cargo deny check`, configured in [`deny.toml`](../deny.toml), run in CI on every push
as the `supply-chain` job. A failure blocks the build.

## What is enforced

| Category | Policy |
| --- | --- |
| **Advisories** | Vulnerabilities deny. Yanked crates deny. Unmaintained reported as deny, with explicit per-crate exceptions below. |
| **Licenses** | A fixed allow-list derived from the real dependency tree, not a template. Anything outside it fails. |
| **Bans** | Registry wildcards deny. Duplicate versions warn (778 crates guarantee duplicates; failing on them would train people to ignore the gate). `openssl` is denied — the stack uses rustls. |
| **Sources** | crates.io only. A git dependency is unreviewable by version and unreproducible, so it is denied. |

Two exceptions exist for legitimate reasons rather than convenience:

- **Workspace path dependencies.** `allow-wildcard-paths = true`, because `sec-kit-core = { path =
  "crates/core" }` is an internal crate with no registry version to pin. A registry wildcard is still
  denied. This required marking every workspace crate `publish = false`, which is correct metadata
  for binaries and internal libraries and was previously missing.
- **MPL-2.0.** `cssparser`, `selectors` and `dom_query` arrive transitively through Tauri. MPL-2.0 is
  file-level copyleft: linking into a proprietary binary is permitted, but *modifications* to
  MPL-licensed files must be published. We ship them unmodified, so the obligation is not triggered.
  **If a patch to an MPL crate is ever needed, that patch must be published under MPL-2.0.**

## Open exceptions and why they exist

Every entry below is an `ignore` in `deny.toml` with a reason. A new advisory fails the build; these
are a known, reviewed set.

### Unmaintained crates

Two distinct chains, with different owners:

| Crates | Route | Action |
| --- | --- | --- |
| `zvariant`, `zbus_names`, `zvariant_derive` | Tauri D-Bus layer (Linux) | Upstream; no maintained replacement available |

That is the entire list. The PDF stack no longer contributes an exception — see below.

### Resolved: the PDF stack (8 of 11 ignores)

The PDF engine used to be Typst, which pulled ~270 crates including an XML parser, a font parser, a
text shaper and a WebAssembly interpreter. `crates/report/src/pdf.rs` now writes pages directly onto
a PDF content stream and draws with the **Standard-14 base fonts**, so nothing is embedded and no
typesetting machinery is linked.

Removed as a consequence:

- `RUSTSEC-2026-0194`, `RUSTSEC-2026-0195` (`quick-xml` 0.38 via `citationberg`)
- `RUSTSEC-2024-0320`, `RUSTSEC-2024-0436`, `RUSTSEC-2024-0449`, `RUSTSEC-2025-0141`,
  `RUSTSEC-2026-0192`, `RUSTSEC-2026-0206` (unmaintained)

`quick-xml` 0.42 still appears in the graph, but only through Tauri's `plist` dependency, which is
not affected by either advisory. Ignore count went 11 -> 3.

The `pdf` feature still exists and is still off for the MCP server, so an MCP host does not link the
PDF code path at all. It is now cheap rather than load-bearing for compliance.

### Resolved: `chrono` (RUSTSEC-2026-0543)

`chrono` was reached two ways and both are now closed, so the ignore is gone and the advisory is a
live gate again.

- **Via `rmcp`:** `rmcp` 3.13 moved its timestamp surface to `jiff`, with `chrono` left behind a
  default feature. `sec-kit` does not need that surface, so the workspace pins
  `default-features = false`. This is the durable fix; enabling an `rmcp` feature that re-adds
  `chrono` would reintroduce the advisory and fail the gate.
- **Directly:** the workspace depended on `chrono` in `core`, `report`, `repo-audit` and
  `remediate`. All call sites were migrated to `jiff`, so no crate depends on `chrono` anymore.

The migration was behaviour-preserving: RFC 3339 output and the on-disk report schema are unchanged.
Two regression tests pin that — `generated_at_wire_format_is_stable` in `sec-kit-core` and
`same_instant_accepts_legacy_offset_and_current_zulu` in `sec-kit-report`. The second covers the one
real edge: history entries written before the migration carry a `+00:00` offset while current output
uses `Z`, so drift comparison parses timestamps instead of comparing them as text.

## Feature-gated PDF engine (`pdf`)

`sec-kit-report` gates the PDF renderer behind an **optional** `pdf` feature (`default = []`),
which pulls only `pdf-writer` and `flate2`.

- `sec-kit-report` (default) and `sec-kit-mcp-server` do not compile the PDF code path at all.
- `sec-kit-cli` and `sec-kit-desktop` enable `pdf` by default (`default = ["pdf"]`) so Blueprint and
  Proof PDF exports work out of the box.
- Release packaging builds the `.mcpb` payload with `--no-default-features`, because an MCP host
  never exports PDFs. See `.github/workflows/release.yml`.

Because the engine no longer drags in a typesetting stack, the feature gate is now a code-path
boundary rather than a compliance boundary: `cargo deny --all-features check` passes with only the
three Tauri D-Bus ignores.

### Determinism and redaction invariants

`pdf.rs` must keep three properties, all covered by tests:

1. **Byte-identical output** for identical input. Anything clock- or map-iteration-derived breaks
   this; the document timestamp is therefore a fixed constant.
2. **Redaction.** Every renderer consumes the output of `ScanReport::sanitized()` via
   `build_payload`. No renderer may read raw findings directly.
3. **No unbounded layout.** Single words longer than the column are hard-split, because scan targets
   and file paths are attacker-influenced and can be arbitrarily long.

## Consumers of the supply chain: `sbom` and lockfile advisories

Two CLI commands expose the dependency graph to users. Both are offline-first, and neither uploads
anything.

### `sec-kit sbom` — offline CycloneDX 1.5

`sec-kit sbom --path <dir> [--out <file>]` inventories the lockfiles already committed in a
repository — `Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, and `uv.lock` — and emits
CycloneDX 1.5 JSON (stdout when `--out` is omitted).

- **No network access of any kind.** There are no registry calls, no package metadata lookups, and
  no license scraping. The output describes only what the lockfiles say.
- **No execution.** Lockfiles are parsed, never resolved; a malicious lockfile cannot cause code to
  run.
- **Deterministic.** Components are emitted in a stable sorted order, so two runs over the same tree
  produce identical bytes.

### Lockfile advisories: `--advisory-db` vs `--check-advisories`

`SUPPLY-003` reports known vulnerabilities in libraries a repository ships. It has two mutually
independent sources:

| Flag | Source | Network |
| --- | --- | --- |
| `--advisory-db <dir>` | A local directory of OSV JSON files supplied by the operator | None |
| `--check-advisories` | Batch query against the public OSV API | Required |

- `--check-advisories` is **refused** under `--offline` and under the `family` profile. It is a
  deliberate opt-in, not a default.
- What leaves the machine is the resolved name/version pairs from the lockfile — never paths, host
  names, findings, or report contents. The privacy contract is enforced structurally in
  `crates/repo-audit/src/advisories.rs`, not by convention.
- `--advisory-db` is the air-gapped path: mirror OSV into a directory, point at it, and the audit
  stays entirely local.
- Either way the output is `SUPPLY-003` findings, which pass through the same scrub boundary as
  every other rule and appear in JSON, SARIF, and PDF unchanged.

## Verification

Run locally before pushing:

```sh
cargo deny --all-features check
```

The CI job also uploads `deny-advisories.json` as an artifact, so a failure can be attributed to a
code change rather than to the advisory database moving between runs.
