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

### quick-xml RUSTSEC-2026-0194, RUSTSEC-2026-0195

`typst` → `hayagriva` → `citationberg` pins `quick-xml` 0.38.4. The fix landed in 0.42 and there is
no patched 0.38 release, so this cannot be resolved without an upstream bump.

**Reachability: not exploitable in the current design.** `crates/report/src/pdf.rs` builds a
`typst::World` that is *"backed entirely by in-memory, embedded resources"* — the XML parser never
sees a scanned repository, a user file, or the network. Both advisories are denial-of-service in
namespace handling, which requires attacker-controlled XML.

**This assumption is load-bearing.** A future change that feeds caller-supplied CSL or bibliography
XML into typst makes these exploitable, and must remove these ignores in the same pull request.

### Unmaintained crates

Two distinct chains, with different owners:

| Crates | Route | Action |
| --- | --- | --- |
| `yaml-rust`, `unsafe-libyaml`, `paste`, `bincode`, `ttf-parser`, `rustybuzz` | `typst` PDF stack | Remove with the typst upgrade; see below |
| `zvariant`, `zbus_names`, `zvariant_derive` | Tauri D-Bus layer (Linux) | Upstream; no maintained replacement available |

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

`sec-kit-report` gates `typst`, `typst-layout` and `typst-pdf` behind an **optional** `pdf` feature
(`default = []`).

- `sec-kit-report` (default) and `sec-kit-mcp-server` no longer compile or link `typst`,
  `hayagriva`, `citationberg` or the six unmaintained Typst-stack crates, cutting compile time and
  binary size for non-PDF builds.
- `sec-kit-cli` and `sec-kit-desktop` enable `pdf` by default (`default = ["pdf"]`) so user-facing
  Blueprint and Proof PDF exports work out of the box, and support `--no-default-features` builds
  without Typst.
- Because `cargo deny --all-features check` inspects the entire workspace feature graph, the
  `quick-xml` and Typst unmaintained exceptions remain in `deny.toml` as long as `cli` and
  `desktop` opt into `pdf`.

## Verification

Run locally before pushing:

```sh
cargo deny --all-features check
```

The CI job also uploads `deny-advisories.json` as an artifact, so a failure can be attributed to a
code change rather than to the advisory database moving between runs.
