//! Version-carrier parity guard.
//!
//! A release is shipped from five files that each carry the version independently:
//!
//! * `Cargo.toml` (`[workspace.package].version`) — the source the binaries compile from
//! * `apps/desktop-tauri/package.json`
//! * `apps/desktop-tauri/package-lock.json` (root `version` and `packages[""].version`)
//! * `apps/desktop-tauri/src-tauri/tauri.conf.json` — the version the OS bundle reports
//! * `packs/mcpb/manifest.json` — the version MCP hosts display and pin
//!
//! Only the first is enforced by the compiler. The rest are hand-edited, so a bump that
//! misses one produces a release whose `.dmg` or `.mcpb` advertises a stale version while
//! the binary reports the new one. This test makes the whole set fail together.
//!
//! `env!("CARGO_PKG_VERSION")` is the authority: the CLI inherits
//! `version.workspace = true`, so it is exactly the workspace version.

use std::path::{Path, PathBuf};

/// Repository root, derived from this crate's manifest directory (`apps/cli`).
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("apps/cli has two ancestors above it")
        .to_path_buf()
}

fn read_json(path: &Path) -> serde_json::Value {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|err| panic!("{} is not valid JSON: {err}", path.display()))
}

fn workspace_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[test]
fn desktop_package_json_matches_workspace_version() {
    let path = repo_root().join("apps/desktop-tauri/package.json");
    let version = read_json(&path)["version"]
        .as_str()
        .unwrap_or_else(|| panic!("{} has no string `version`", path.display()))
        .to_owned();
    assert_eq!(
        version,
        workspace_version(),
        "{} is out of sync with Cargo.toml",
        path.display()
    );
}

#[test]
fn desktop_package_lock_matches_workspace_version() {
    let path = repo_root().join("apps/desktop-tauri/package-lock.json");
    let lock = read_json(&path);

    let root = lock["version"]
        .as_str()
        .unwrap_or_else(|| panic!("{} has no root `version`", path.display()));
    assert_eq!(
        root,
        workspace_version(),
        "{}.version is out of sync with Cargo.toml",
        path.display()
    );

    let package = lock["packages"][""]["version"]
        .as_str()
        .unwrap_or_else(|| panic!("{} has no packages[\"\"].version", path.display()));
    assert_eq!(
        package,
        workspace_version(),
        "{}.packages[\"\"].version is out of sync with Cargo.toml",
        path.display()
    );
}

#[test]
fn tauri_conf_matches_workspace_version() {
    let path = repo_root().join("apps/desktop-tauri/src-tauri/tauri.conf.json");
    let version = read_json(&path)["version"]
        .as_str()
        .unwrap_or_else(|| panic!("{} has no string `version`", path.display()))
        .to_owned();
    assert_eq!(
        version,
        workspace_version(),
        "{} is out of sync with Cargo.toml",
        path.display()
    );
}

#[test]
fn mcpb_manifest_matches_workspace_version() {
    let path = repo_root().join("packs/mcpb/manifest.json");
    let manifest = read_json(&path);
    let version = manifest["version"]
        .as_str()
        .unwrap_or_else(|| panic!("{} has no string `version`", path.display()));
    assert_eq!(
        version,
        workspace_version(),
        "{} is out of sync with Cargo.toml",
        path.display()
    );

    // The bundle is a binary wrapper; a manifest that disagrees with the shipped binary
    // makes MCP hosts pin the wrong tool version.
    assert_eq!(
        manifest["server"]["type"].as_str(),
        Some("binary"),
        "{} is expected to wrap a native binary",
        path.display()
    );
}

#[test]
fn reported_version_is_parseable_semver() {
    let version = workspace_version();
    let parts: Vec<&str> = version.split('.').collect();
    assert_eq!(
        parts.len(),
        3,
        "version `{version}` is not `MAJOR.MINOR.PATCH`"
    );
    for part in &parts {
        assert!(
            part.parse::<u64>().is_ok(),
            "version `{version}` has a non-numeric component `{part}`"
        );
    }
}
