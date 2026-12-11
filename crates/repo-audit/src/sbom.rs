//! Offline deterministic CycloneDX 1.5 SBOM generator (Spec 08 Track 3).
//!
//! Extracts normalized PURL software components from standard lockfiles
//! (`Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `uv.lock`) with zero
//! network calls and zero extra Cargo dependencies.

use std::collections::BTreeSet;
use std::path::Path;

use ignore::WalkBuilder;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Single software component inside a CycloneDX 1.5 BOM.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SbomComponent {
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub version: String,
    pub purl: String,
}

/// Minimal standards-compliant CycloneDX 1.5 JSON document.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CycloneDxBom {
    pub bom_format: String,
    pub spec_version: String,
    pub version: u32,
    pub metadata: Value,
    pub components: Vec<SbomComponent>,
}

/// Walk `root` (respecting `.gitignore` and skipping build dirs) and emit a
/// deterministic CycloneDX 1.5 SBOM across all discovered lockfiles.
pub fn generate_sbom(root: &Path) -> Result<CycloneDxBom, String> {
    let canonical =
        std::fs::canonicalize(root).map_err(|e| format!("cannot open {}: {e}", root.display()))?;
    if !canonical.is_dir() {
        return Err(format!("not a directory: {}", root.display()));
    }

    let mut builder = WalkBuilder::new(&canonical);
    builder
        .hidden(false)
        .parents(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .ignore(true)
        .filter_entry(|entry| {
            if entry.file_type().is_some_and(|kind| kind.is_dir()) {
                let name = entry.file_name().to_string_lossy();
                !matches!(
                    name.as_ref(),
                    ".git" | "node_modules" | "target" | "dist" | "build" | ".venv" | "venv"
                )
            } else {
                true
            }
        });

    let mut set: BTreeSet<SbomComponent> = BTreeSet::new();
    let mut sources: Vec<String> = Vec::new();

    for entry in builder.build().filter_map(Result::ok) {
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !matches!(
            name,
            "Cargo.lock" | "package-lock.json" | "pnpm-lock.yaml" | "uv.lock"
        ) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        let rel = path.strip_prefix(&canonical).unwrap_or(path);
        sources.push(sec_kit_core::scrub(&rel.display().to_string()).text);
        match name {
            "Cargo.lock" => parse_cargo_lock(&text, &mut set),
            "package-lock.json" => parse_package_lock(&text, &mut set),
            "pnpm-lock.yaml" => parse_pnpm_lock(&text, &mut set),
            "uv.lock" => parse_uv_lock(&text, &mut set),
            _ => {}
        }
    }

    sources.sort();
    let target_name = canonical
        .file_name()
        .map(|n| sec_kit_core::scrub(&n.to_string_lossy()).text)
        .unwrap_or_else(|| "repository".to_owned());

    Ok(CycloneDxBom {
        bom_format: "CycloneDX".to_owned(),
        spec_version: "1.5".to_owned(),
        version: 1,
        metadata: serde_json::json!({
            "timestamp": Timestamp::now().to_string(),
            "tools": [{
                "vendor": "sec-kit",
                "name": "sec-kit",
                "version": sec_kit_core::VERSION,
            }],
            "component": {
                "type": "application",
                "name": target_name,
            },
            "properties": [{
                "name": "sec-kit:lockfiles",
                "value": sources.join(", "),
            }],
        }),
        components: set.into_iter().collect(),
    })
}

fn push_component(set: &mut BTreeSet<SbomComponent>, ecosystem: &str, name: &str, version: &str) {
    let name = name.trim();
    let version = version.trim();
    if name.is_empty() || version.is_empty() {
        return;
    }
    let encoded_name = name.replace('@', "%40");
    set.insert(SbomComponent {
        kind: "library".to_owned(),
        name: name.to_owned(),
        version: version.to_owned(),
        purl: format!("pkg:{ecosystem}/{encoded_name}@{version}"),
    });
}

fn parse_cargo_lock(text: &str, set: &mut BTreeSet<SbomComponent>) {
    parse_toml_package_blocks(text, "cargo", set);
}

fn parse_uv_lock(text: &str, set: &mut BTreeSet<SbomComponent>) {
    parse_toml_package_blocks(text, "pypi", set);
}

fn parse_toml_package_blocks(text: &str, ecosystem: &str, set: &mut BTreeSet<SbomComponent>) {
    let mut in_pkg = false;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;

    for raw in text.lines() {
        let line = raw.trim();
        if line == "[[package]]" {
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                push_component(set, ecosystem, &n, &v);
            }
            in_pkg = true;
            continue;
        }
        if line.starts_with('[') {
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                push_component(set, ecosystem, &n, &v);
            }
            in_pkg = false;
            continue;
        }
        if !in_pkg {
            continue;
        }
        if let Some(val) = line.strip_prefix("name = ") {
            name = Some(val.trim().trim_matches('"').to_owned());
        } else if let Some(val) = line.strip_prefix("version = ") {
            version = Some(val.trim().trim_matches('"').to_owned());
        }
    }
    if let (Some(n), Some(v)) = (name, version) {
        push_component(set, ecosystem, &n, &v);
    }
}

fn parse_package_lock(text: &str, set: &mut BTreeSet<SbomComponent>) {
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        return;
    };
    if let Some(packages) = doc.get("packages").and_then(Value::as_object) {
        for (key, entry) in packages {
            if key.is_empty() {
                continue;
            }
            let Some(version) = entry.get("version").and_then(Value::as_str) else {
                continue;
            };
            let pkg_name = entry
                .get("name")
                .and_then(Value::as_str)
                .or_else(|| key.rsplit("node_modules/").next())
                .unwrap_or(key);
            push_component(set, "npm", pkg_name, version);
        }
    } else if let Some(deps) = doc.get("dependencies").and_then(Value::as_object) {
        for (name, entry) in deps {
            if let Some(version) = entry.get("version").and_then(Value::as_str) {
                push_component(set, "npm", name, version);
            }
        }
    }
}

fn parse_pnpm_lock(text: &str, set: &mut BTreeSet<SbomComponent>) {
    let mut in_packages = false;
    for raw in text.lines() {
        let trimmed = raw.trim();
        if !raw.starts_with(' ') && !raw.starts_with('\t') {
            in_packages = trimmed == "packages:";
            continue;
        }
        if !in_packages {
            continue;
        }
        // Match indented package keys like `  react@18.3.1:` or `  /@scope/pkg@1.2.3:`
        if raw.starts_with("  ") && !raw.starts_with("    ") && trimmed.ends_with(':') {
            let key = trimmed
                .trim_end_matches(':')
                .trim_matches('\'')
                .trim_matches('"')
                .trim_start_matches('/');
            let base = key.split('(').next().unwrap_or(key);
            if let Some((name, version)) = base.rsplit_once('@')
                && !name.is_empty()
                && !version.is_empty()
            {
                push_component(set, "npm", name, version);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn generates_cyclonedx_sbom_across_rust_npm_and_uv_lockfiles() {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("sec-kit-sbom-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("Cargo.lock"),
            "[[package]]\nname = \"serde\"\nversion = \"1.0.219\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("package-lock.json"),
            r#"{"packages":{"":{"version":"1.0.0"},"node_modules/@types/react":{"version":"18.3.12"}}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("uv.lock"),
            "[[package]]\nname = \"httpx\"\nversion = \"0.28.1\"\n",
        )
        .unwrap();

        let bom = generate_sbom(&dir).unwrap();
        assert_eq!(bom.bom_format, "CycloneDX");
        assert_eq!(bom.spec_version, "1.5");
        let purls: Vec<&str> = bom.components.iter().map(|c| c.purl.as_str()).collect();
        assert!(purls.contains(&"pkg:cargo/serde@1.0.219"), "{purls:?}");
        assert!(
            purls.contains(&"pkg:npm/%40types/react@18.3.12"),
            "{purls:?}"
        );
        assert!(purls.contains(&"pkg:pypi/httpx@0.28.1"), "{purls:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
