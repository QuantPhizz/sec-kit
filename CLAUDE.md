# Claude Code Instructions — `sec-kit`

Before making any edits or running builds:
1. Read `AGENT_HANDOFF.md` and `AGENTS.md` in full — all architecture, crate boundaries, and security invariants there are mandatory.
2. Read `BUILD_STATUS.md` to determine the current milestone and what already exists in the workspace.
3. Read the exact specification file(s) in `docs/specs/` for the active milestone before writing code.

## Operating Protocol
- **Inspect before writing:** Check whether `Cargo.toml`, `crates/*`, or `apps/*` already have partial implementations. Extend and verify them rather than discarding working code.
- **Lean local builds:** Run cargo commands with `CARGO_BUILD_JOBS=2` to avoid memory thrashing on laptops while compiling `aws-lc-rs`, `typst`, and Tauri v2.
- **Strict milestone gating:** Finish and verify Milestone 1 completely (including `crates/mcp-server` and `packs/mcpb/manifest.json`) before starting Milestone 2. Finish and verify Milestone 2 before starting Milestone 3.
- **No silent shortcuts:** Do not leave `todo!()`, `unimplemented!()`, stubbed checks that always pass, or `#[allow(dead_code)]` hiding missing spec requirements. Separate OS-specific FFI/syscalls from pure parsers so parser unit tests run on every OS.
- **Verify & track:** Run all required gates in `AGENT_HANDOFF.md` and `BUILD_STATUS.md`, update checkboxes in `BUILD_STATUS.md`, and summarize exact test output when completing each milestone.
