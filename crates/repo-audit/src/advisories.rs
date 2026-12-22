//! Opt-in lockfile advisory audit (`SUPPLY-003`, Spec 09 §3 Add #5).
//!
//! **Privacy contract, enforced structurally:** querying a public advisory API
//! reveals every dependency name and version in the engagement. This module is
//! therefore *never* called by `sec-kit scan`, Desktop `run_scan`, or MCP. It is
//! reachable only from an explicit CLI flag.
//!
//! Two modes:
//! * offline — `--advisory-db <DIR>` matches local OSV JSON files; nothing leaves
//!   the machine.
//! * online  — `--check-advisories` posts a batched `querybatch` to OSV.
//!
//! Either way, Cargo workspace members (`[[package]]` blocks with no `source`)
//! are filtered out so internal crate names are never transmitted.

use std::collections::BTreeSet;
use std::path::Path;

use sec_kit_core::{Domain, Finding, Profile, Severity};
use serde::{Deserialize, Serialize};

/// Maximum queries per `querybatch` request.
pub const MAX_BATCH: usize = 1000;
/// OSV batch endpoint.
pub const OSV_BATCH_URL: &str = "https://api.osv.dev/v1/querybatch";

/// One dependency worth querying.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AdvisoryPackage {
    /// `cargo`, `npm`, `pypi`.
    pub ecosystem: String,
    pub name: String,
    pub version: String,
}

impl AdvisoryPackage {
    /// Package URL used by both OSV and CycloneDX.
    pub fn purl(&self) -> String {
        let prefix = match self.ecosystem.as_str() {
            "npm" => "pkg:npm",
            "pypi" => "pkg:pypi",
            _ => "pkg:cargo",
        };
        format!("{prefix}/{}@{}", self.name, self.version)
    }

    /// OSV `querybatch` entry.
    pub fn query(&self) -> serde_json::Value {
        serde_json::json!({
            "package": { "name": self.name, "ecosystem": ecosystem_name(&self.ecosystem) },
            "version": self.version,
        })
    }
}

fn ecosystem_name(ecosystem: &str) -> &str {
    match ecosystem {
        "npm" => "npm",
        "pypi" => "PyPI",
        _ => "crates.io",
    }
}

/// Extract dependency packages from every supported lockfile in `root`.
///
/// Cargo blocks without a `source` key are workspace-local and skipped.
pub fn collect_packages(root: &Path) -> Vec<AdvisoryPackage> {
    let mut set: BTreeSet<AdvisoryPackage> = BTreeSet::new();

    if let Ok(text) = std::fs::read_to_string(root.join("Cargo.lock")) {
        collect_cargo(&text, &mut set);
    }
    if let Ok(text) = std::fs::read_to_string(root.join("package-lock.json"))
        && let Ok(doc) = serde_json::from_str::<serde_json::Value>(&text)
    {
        collect_npm(&doc, &mut set);
    }
    if let Ok(text) = std::fs::read_to_string(root.join("pnpm-lock.yaml")) {
        collect_pnpm(&text, &mut set);
    }
    if let Ok(text) = std::fs::read_to_string(root.join("uv.lock")) {
        collect_uv(&text, &mut set);
    }

    set.into_iter().collect()
}

fn collect_cargo(text: &str, set: &mut BTreeSet<AdvisoryPackage>) {
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut has_source = false;
    let mut in_pkg = false;

    let flush = |name: &mut Option<String>,
                 version: &mut Option<String>,
                 has_source: &mut bool,
                 set: &mut BTreeSet<AdvisoryPackage>| {
        if let (Some(n), Some(v)) = (name.take(), version.take())
            && *has_source
        {
            set.insert(AdvisoryPackage {
                ecosystem: "cargo".to_owned(),
                name: n,
                version: v,
            });
        }
        *has_source = false;
    };

    for raw in text.lines() {
        let line = raw.trim();
        if line == "[[package]]" {
            flush(&mut name, &mut version, &mut has_source, set);
            in_pkg = true;
            continue;
        }
        if line.starts_with('[') {
            flush(&mut name, &mut version, &mut has_source, set);
            in_pkg = false;
            continue;
        }
        if !in_pkg {
            continue;
        }
        if let Some(value) = line.strip_prefix("name = ") {
            name = Some(value.trim().trim_matches('"').to_owned());
        } else if let Some(value) = line.strip_prefix("version = ") {
            version = Some(value.trim().trim_matches('"').to_owned());
        } else if line.starts_with("source = ") {
            has_source = true;
        }
    }
    flush(&mut name, &mut version, &mut has_source, set);
}

fn collect_npm(doc: &serde_json::Value, set: &mut BTreeSet<AdvisoryPackage>) {
    if let Some(packages) = doc.get("packages").and_then(serde_json::Value::as_object) {
        for (key, entry) in packages {
            if key.is_empty() {
                continue; // the root project itself
            }
            let Some(version) = entry.get("version").and_then(serde_json::Value::as_str) else {
                continue;
            };
            // A local/file dependency has no registry provenance.
            if entry.get("link").is_some_and(|link| link == true) || entry.get("resolved").is_none()
            {
                continue;
            }
            let name = entry
                .get("name")
                .and_then(serde_json::Value::as_str)
                .or_else(|| key.rsplit("node_modules/").next())
                .unwrap_or(key);
            set.insert(AdvisoryPackage {
                ecosystem: "npm".to_owned(),
                name: name.to_owned(),
                version: version.to_owned(),
            });
        }
    }
}

fn collect_pnpm(text: &str, set: &mut BTreeSet<AdvisoryPackage>) {
    let mut in_packages = false;
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.starts_with("packages:") {
            in_packages = true;
            continue;
        }
        if !trimmed.starts_with('/') {
            continue;
        }
        if !in_packages {
            continue;
        }
        // `/name@1.2.3:` or `@scope/name@1.2.3:`
        let key = trimmed.trim_end_matches(':').trim_start_matches('/');
        let key = key.split('(').next().unwrap_or(key);
        if let Some(at) = key.rfind('@')
            && at > 0
        {
            let (name, version) = (&key[..at], &key[at + 1..]);
            if !version.is_empty() && version.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                set.insert(AdvisoryPackage {
                    ecosystem: "npm".to_owned(),
                    name: name.to_owned(),
                    version: version.to_owned(),
                });
            }
        }
    }
}

fn collect_uv(text: &str, set: &mut BTreeSet<AdvisoryPackage>) {
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut has_source = false;
    let mut in_pkg = false;

    let flush = |name: &mut Option<String>,
                 version: &mut Option<String>,
                 has_source: &mut bool,
                 set: &mut BTreeSet<AdvisoryPackage>| {
        if let (Some(n), Some(v)) = (name.take(), version.take())
            && *has_source
        {
            set.insert(AdvisoryPackage {
                ecosystem: "pypi".to_owned(),
                name: n,
                version: v,
            });
        }
        *has_source = false;
    };

    for raw in text.lines() {
        let line = raw.trim();
        if line == "[[package]]" {
            flush(&mut name, &mut version, &mut has_source, set);
            in_pkg = true;
            continue;
        }
        if line.starts_with('[') {
            flush(&mut name, &mut version, &mut has_source, set);
            in_pkg = false;
            continue;
        }
        if !in_pkg {
            continue;
        }
        if let Some(value) = line.strip_prefix("name = ") {
            name = Some(value.trim().trim_matches('"').to_owned());
        } else if let Some(value) = line.strip_prefix("version = ") {
            version = Some(value.trim().trim_matches('"').to_owned());
        } else if line.starts_with("source = ") {
            has_source = true;
        }
    }
    flush(&mut name, &mut version, &mut has_source, set);
}

/// Build the `querybatch` request body for `packages`.
pub fn batch_request(packages: &[AdvisoryPackage]) -> serde_json::Value {
    let queries: Vec<serde_json::Value> = packages
        .iter()
        .take(MAX_BATCH)
        .map(AdvisoryPackage::query)
        .collect();
    serde_json::json!({ "queries": queries })
}

/// One advisory match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryMatch {
    pub id: String,
    pub package: String,
    pub version: String,
    pub summary: String,
    pub fixed_version: Option<String>,
    pub severity: Severity,
}

fn extract_summary(vuln: &serde_json::Value, id: &str) -> String {
    if let Some(summary) = vuln
        .get("summary")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return summary.to_owned();
    }
    if let Some(first_line) = vuln
        .get("details")
        .and_then(serde_json::Value::as_str)
        .and_then(|d| d.lines().map(str::trim).find(|l| !l.is_empty()))
    {
        return if first_line.chars().count() > 120 {
            let mut truncated: String = first_line.chars().take(120).collect();
            truncated.push('…');
            truncated
        } else {
            first_line.to_owned()
        };
    }
    format!("see https://osv.dev/vulnerability/{id}")
}

/// Map an OSV `querybatch` response back onto the queried packages.
pub fn parse_osv_response(
    packages: &[AdvisoryPackage],
    body: &serde_json::Value,
) -> Vec<AdvisoryMatch> {
    let mut matches = Vec::new();
    let Some(results) = body.get("results").and_then(serde_json::Value::as_array) else {
        return matches;
    };

    for (index, result) in results.iter().enumerate() {
        let Some(package) = packages.get(index) else {
            continue;
        };
        for vuln in result
            .get("vulns")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(id) = vuln.get("id").and_then(serde_json::Value::as_str) else {
                continue;
            };
            matches.push(AdvisoryMatch {
                id: id.to_owned(),
                package: package.name.clone(),
                version: package.version.clone(),
                summary: extract_summary(vuln, id),
                fixed_version: fixed_version_for(vuln, &package.name),
                severity: severity_for(vuln),
            });
        }
    }
    matches
}

fn fixed_version_for(vuln: &serde_json::Value, name: &str) -> Option<String> {
    vuln.get("affected")
        .and_then(serde_json::Value::as_array)?
        .iter()
        .filter(|affected| {
            affected
                .get("package")
                .and_then(|p| p.get("name"))
                .and_then(serde_json::Value::as_str)
                .is_none_or(|n| n == name)
        })
        .flat_map(|affected| {
            affected
                .get("ranges")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
        })
        .flat_map(|range| {
            range
                .get("events")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
        })
        .find_map(|event| {
            event
                .get("fixed")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
}

fn severity_for(vuln: &serde_json::Value) -> Severity {
    let text = vuln
        .get("database_specific")
        .and_then(|d| d.get("severity"))
        .and_then(serde_json::Value::as_str)
        .or_else(|| vuln.get("severity").and_then(serde_json::Value::as_str))
        .unwrap_or("")
        .to_ascii_uppercase();
    match text.as_str() {
        "CRITICAL" => Severity::Critical,
        "HIGH" => Severity::High,
        "MODERATE" | "MEDIUM" => Severity::Medium,
        "LOW" => Severity::Low,
        _ => Severity::Medium,
    }
}

/// Load a directory of OSV JSON files and match them offline.
///
/// Nothing is transmitted; `--advisory-db` is the air-gapped path.
pub fn match_offline(
    db_dir: &Path,
    packages: &[AdvisoryPackage],
) -> Result<Vec<AdvisoryMatch>, String> {
    let mut vulnerabilities: Vec<serde_json::Value> = Vec::new();
    for entry in std::fs::read_dir(db_dir)
        .map_err(|error| format!("cannot read advisory db {}: {error}", db_dir.display()))?
        .flatten()
    {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        let value: serde_json::Value = serde_json::from_str(&text)
            .map_err(|error| format!("{} is not valid OSV JSON: {error}", path.display()))?;
        // Accept either a single OSV record or an array of them.
        match value {
            serde_json::Value::Array(items) => vulnerabilities.extend(items),
            single => vulnerabilities.push(single),
        }
    }

    let mut matches = Vec::new();
    for package in packages {
        for vuln in &vulnerabilities {
            if !vuln_affects(vuln, package) {
                continue;
            }
            let Some(id) = vuln.get("id").and_then(serde_json::Value::as_str) else {
                continue;
            };
            matches.push(AdvisoryMatch {
                id: id.to_owned(),
                package: package.name.clone(),
                version: package.version.clone(),
                summary: extract_summary(vuln, id),
                fixed_version: fixed_version_for(vuln, &package.name),
                severity: severity_for(vuln),
            });
        }
    }
    Ok(matches)
}

fn vuln_affects(vuln: &serde_json::Value, package: &AdvisoryPackage) -> bool {
    let Some(affected) = vuln.get("affected").and_then(serde_json::Value::as_array) else {
        return false;
    };
    for entry in affected {
        let matches_package = entry
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|name| name == package.name);
        if !matches_package {
            continue;
        }
        // A version may be listed explicitly, or fall inside an affected range.
        if entry
            .get("versions")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|versions| {
                versions
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .any(|v| v == package.version)
            })
        {
            return true;
        }
        if entry
            .get("ranges")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .any(|range| version_in_range(range, &package.version))
        {
            return true;
        }
    }
    false
}

fn version_in_range(range: &serde_json::Value, version: &str) -> bool {
    let Some(events) = range.get("events").and_then(serde_json::Value::as_array) else {
        return false;
    };
    let mut introduced = false;
    let mut fixed: Option<&str> = None;
    for event in events {
        if event.get("introduced").is_some() {
            introduced = true;
        }
        if let Some(value) = event.get("fixed").and_then(serde_json::Value::as_str) {
            fixed = Some(value);
        }
    }
    if !introduced {
        return false;
    }
    match fixed {
        Some(fixed) => compare_versions(version, fixed).is_some_and(|ordering| ordering.is_lt()),
        None => true,
    }
}

/// Compare two dotted numeric versions. Returns `None` when either is unparseable.
fn compare_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    let parse = |text: &str| -> Option<Vec<u64>> {
        text.split(['-', '+'])
            .next()?
            .split('.')
            .map(|part| part.parse::<u64>().ok())
            .collect()
    };
    let left = parse(a)?;
    let right = parse(b)?;
    Some(left.cmp(&right))
}

/// Turn advisory matches into `SUPPLY-003` findings.
pub fn findings_from_matches(matches: &[AdvisoryMatch]) -> Vec<Finding> {
    matches
        .iter()
        .map(|advisory| {
            let is_minimal_stub = advisory.fixed_version.is_none()
                && advisory
                    .summary
                    .starts_with("see https://osv.dev/vulnerability/");
            let technical_detail = if is_minimal_stub {
                format!(
                    "{} {} matches {} ({})",
                    advisory.package, advisory.version, advisory.id, advisory.summary
                )
            } else {
                format!(
                    "{} {} is affected by {}: {}{}",
                    advisory.package,
                    advisory.version,
                    advisory.id,
                    advisory.summary,
                    advisory
                        .fixed_version
                        .as_deref()
                        .map(|v| format!(" (fixed in {v})"))
                        .unwrap_or_else(|| " (no fixed version published)".to_owned())
                )
            };
            let remediation = if is_minimal_stub {
                format!(
                    "Review https://osv.dev/vulnerability/{} and upgrade {} to a patched release if available.",
                    advisory.id, advisory.package
                )
            } else {
                match advisory.fixed_version.as_deref() {
                    Some(version) => format!("Upgrade {} to {version} or later.", advisory.package),
                    None => format!(
                        "No fixed version is published; track {} and consider replacing it.",
                        advisory.package
                    ),
                }
            };
            Finding::new(
                "SUPPLY-003",
                "Dependency has a known published vulnerability",
                advisory.severity,
                Domain::CodeSecurity,
            )
            .with_min_profile(Profile::Pro)
            .with_plain_summary(
                "A library this project depends on has a publicly known security flaw. Upgrading removes the risk.",
            )
            .with_technical_detail(technical_detail)
            .with_location(format!("{}@{}", advisory.package, advisory.version))
            .with_remediation(remediation)
            .with_compliance_tag("SOC2-CC7.1")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cargo_lock() -> &'static str {
        r#"version = 3

[[package]]
name = "sec-kit-core"
version = "0.5.0"
dependencies = ["serde"]

[[package]]
name = "time"
version = "0.1.40"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"

[[package]]
name = "serde"
version = "1.0.219"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#
    }

    #[test]
    fn workspace_local_crates_are_never_collected() {
        let dir = std::env::temp_dir().join(format!("sec-kit-adv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Cargo.lock"), cargo_lock()).unwrap();

        let packages = collect_packages(&dir);
        let names: Vec<&str> = packages.iter().map(|p| p.name.as_str()).collect();
        assert!(
            names.contains(&"time"),
            "registry crate should be collected"
        );
        assert!(names.contains(&"serde"));
        assert!(
            !names.contains(&"sec-kit-core"),
            "a workspace member has no source field and must never be sent to OSV: {names:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn purls_and_queries_use_the_right_ecosystem() {
        let cargo_pkg = AdvisoryPackage {
            ecosystem: "cargo".to_owned(),
            name: "time".to_owned(),
            version: "0.1.40".to_owned(),
        };
        assert_eq!(cargo_pkg.purl(), "pkg:cargo/time@0.1.40");
        assert_eq!(
            cargo_pkg.query()["package"]["ecosystem"],
            serde_json::json!("crates.io")
        );

        let npm_pkg = AdvisoryPackage {
            ecosystem: "npm".to_owned(),
            name: "lodash".to_owned(),
            version: "4.17.20".to_owned(),
        };
        assert_eq!(npm_pkg.purl(), "pkg:npm/lodash@4.17.20");
        assert_eq!(
            npm_pkg.query()["package"]["ecosystem"],
            serde_json::json!("npm")
        );
    }

    #[test]
    fn batch_requests_are_capped() {
        let packages: Vec<AdvisoryPackage> = (0..1500)
            .map(|i| AdvisoryPackage {
                ecosystem: "cargo".to_owned(),
                name: format!("crate{i}"),
                version: "1.0.0".to_owned(),
            })
            .collect();
        let body = batch_request(&packages);
        assert_eq!(body["queries"].as_array().unwrap().len(), MAX_BATCH);
    }

    #[test]
    fn offline_db_maps_a_cargo_lock_purl_to_a_finding_with_a_fix() {
        let dir = std::env::temp_dir().join(format!("sec-kit-advdb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // A minimal OSV record for time 0.1.40 (RUSTSEC-2020-0071 shape).
        std::fs::write(
            dir.join("RUSTSEC-2020-0071.json"),
            r#"{
                "id": "RUSTSEC-2020-0071",
                "summary": "Potential segfault in the time crate",
                "database_specific": { "severity": "MEDIUM" },
                "affected": [{
                    "package": { "name": "time" },
                    "ranges": [{ "type": "SEMVER", "events": [
                        { "introduced": "0.0.0" }, { "fixed": "0.2.23" }
                    ]}]
                }]
            }"#,
        )
        .unwrap();
        std::fs::write(dir.join("Cargo.lock"), cargo_lock()).unwrap();

        let packages = collect_packages(&dir);
        let matches = match_offline(&dir, &packages).expect("offline match should succeed");
        assert_eq!(matches.len(), 1, "{matches:?}");
        assert_eq!(matches[0].id, "RUSTSEC-2020-0071");
        assert_eq!(matches[0].package, "time");
        assert_eq!(matches[0].fixed_version.as_deref(), Some("0.2.23"));

        let findings = findings_from_matches(&matches);
        assert_eq!(findings[0].rule_id, "SUPPLY-003");
        assert!(findings[0].technical_detail.contains("RUSTSEC-2020-0071"));
        assert!(findings[0].technical_detail.contains("fixed in 0.2.23"));
        assert!(
            findings[0].remediation.contains("2.23") || findings[0].remediation.contains("0.2.23")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_version_outside_the_affected_range_is_not_flagged() {
        let record = serde_json::json!({
            "id": "GHSA-test",
            "affected": [{
                "package": { "name": "lodash" },
                "ranges": [{ "type": "SEMVER", "events": [
                    { "introduced": "0.0.0" }, { "fixed": "4.17.21" }
                ]}]
            }]
        });
        let affected = AdvisoryPackage {
            ecosystem: "npm".to_owned(),
            name: "lodash".to_owned(),
            version: "4.17.20".to_owned(),
        };
        let safe = AdvisoryPackage {
            version: "4.17.21".to_owned(),
            ..affected.clone()
        };
        assert!(vuln_affects(&record, &affected));
        assert!(
            !vuln_affects(&record, &safe),
            "the fixed version itself must not be flagged"
        );
    }

    #[test]
    fn osv_batch_response_is_mapped_back_by_index() {
        let packages = vec![
            AdvisoryPackage {
                ecosystem: "cargo".to_owned(),
                name: "time".to_owned(),
                version: "0.1.40".to_owned(),
            },
            AdvisoryPackage {
                ecosystem: "cargo".to_owned(),
                name: "serde".to_owned(),
                version: "1.0.219".to_owned(),
            },
        ];
        let body = serde_json::json!({
            "results": [
                { "vulns": [{ "id": "RUSTSEC-2020-0071", "summary": "segfault",
                    "database_specific": { "severity": "MEDIUM" },
                    "affected": [{ "package": { "name": "time" },
                        "ranges": [{ "events": [{ "introduced": "0.0.0" }, { "fixed": "0.2.23" }] }] }] }] },
                {}
            ]
        });
        let matches = parse_osv_response(&packages, &body);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].package, "time");
        assert_eq!(matches[0].severity, Severity::Medium);
        assert_eq!(matches[0].fixed_version.as_deref(), Some("0.2.23"));
    }

    #[test]
    fn npm_lockfiles_skip_local_links() {
        let doc = serde_json::json!({
            "packages": {
                "": { "name": "app", "version": "1.0.0" },
                "node_modules/lodash": {
                    "version": "4.17.20",
                    "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"
                },
                "node_modules/local-pkg": { "version": "0.0.1", "link": true }
            }
        });
        let mut set = BTreeSet::new();
        collect_npm(&doc, &mut set);
        let names: Vec<&str> = set.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["lodash"]);
    }

    #[test]
    fn minimal_querybatch_stub_links_osv_without_false_no_fix_claim() {
        let packages = vec![AdvisoryPackage {
            ecosystem: "cargo".to_owned(),
            name: "demo-crate".to_owned(),
            version: "1.2.3".to_owned(),
        }];
        let body = serde_json::json!({
            "results": [{ "vulns": [{ "id": "RUSTSEC-2026-0543" }] }]
        });
        let matches = parse_osv_response(&packages, &body);
        assert_eq!(matches.len(), 1);
        let findings = findings_from_matches(&matches);
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0]
                .technical_detail
                .contains("https://osv.dev/vulnerability/RUSTSEC-2026-0543")
        );
        assert!(!findings[0].technical_detail.contains("no summary provided"));
        assert!(
            !findings[0]
                .technical_detail
                .contains("no fixed version published")
        );
        assert!(
            findings[0]
                .remediation
                .contains("https://osv.dev/vulnerability/RUSTSEC-2026-0543")
        );
    }

    #[test]
    fn details_first_line_used_when_summary_missing() {
        let long_line = "a".repeat(140);
        let vuln = serde_json::json!({
            "id": "GHSA-detail-1",
            "summary": "   ",
            "details": format!("\n   \n  {long_line}\nSecond line ignored\n")
        });
        let summary = extract_summary(&vuln, "GHSA-detail-1");
        assert_eq!(summary.chars().count(), 121);
        assert!(summary.ends_with('…'));
        assert!(summary.starts_with(&"a".repeat(120)));

        let short_vuln = serde_json::json!({
            "id": "GHSA-detail-2",
            "details": "\n  Buffer over-read in parser.\nMore context.\n"
        });
        assert_eq!(
            extract_summary(&short_vuln, "GHSA-detail-2"),
            "Buffer over-read in parser."
        );
    }
}
