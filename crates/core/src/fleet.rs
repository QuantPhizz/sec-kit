//! Declarative multi-repo / multi-domain fleet manifests (`.sec-kit-fleet.toml`).
//!
//! Design invariants:
//! * Dependency-free TOML subset parser matching `crates/core/src/policy.rs`.
//! * Relative paths (`policy`, `brand`, `[[repo]].path`) resolve relative to the
//!   manifest's parent directory so fleet configs are portable across machines.
//! * Every externally serialized scorecard string passes through `scrub`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::profile::Profile;
use crate::redact::scrub;
use crate::report::SeverityCounts;

/// Default filename for a declarative fleet manifest.
pub const FLEET_FILENAME: &str = ".sec-kit-fleet.toml";

/// A single repository entry in a fleet manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetRepo {
    pub name: String,
    pub path: PathBuf,
}

/// A single live domain entry in a fleet manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetDomain {
    pub name: String,
    pub host: String,
}

/// Parsed `.sec-kit-fleet.toml` manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetManifest {
    /// Engagement or portfolio label.
    pub name: String,
    /// Audit profile (`pro` or `agency` typical; defaults to `agency`).
    pub profile: Profile,
    /// Optional path to a shared `.sec-kit.toml` policy file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PathBuf>,
    /// Optional path to a `brand.toml` white-label branding file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<PathBuf>,
    /// Whether to include the local host adapter audit in the fleet run.
    #[serde(default)]
    pub include_host: bool,
    /// Repositories audited in this fleet run.
    #[serde(default)]
    pub repos: Vec<FleetRepo>,
    /// Live domains probed in this fleet run (skipped when `--offline`).
    #[serde(default)]
    pub domains: Vec<FleetDomain>,
}

/// Per-asset executive posture summary for fleet reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetScorecard {
    pub asset: String,
    pub kind: String,
    pub grade: String,
    pub counts: SeverityCounts,
    pub waived: usize,
}

impl AssetScorecard {
    pub fn from_counts(
        asset: impl Into<String>,
        kind: impl Into<String>,
        counts: SeverityCounts,
        waived: usize,
    ) -> Self {
        Self {
            asset: scrub(&asset.into()).text,
            kind: kind.into(),
            grade: grade_for_counts(counts).to_owned(),
            counts,
            waived,
        }
    }
}

/// Deterministic A–F posture grade derived from severity counts.
pub const fn grade_for_counts(counts: SeverityCounts) -> &'static str {
    if counts.critical > 0 || counts.high >= 3 {
        "F"
    } else if counts.high > 0 {
        "D"
    } else if counts.medium >= 3 {
        "C"
    } else if counts.medium > 0 || counts.low >= 3 {
        "B"
    } else {
        "A"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Root,
    Repo,
    Domain,
}

#[derive(Default)]
struct PartialRepo {
    name: Option<String>,
    path: Option<String>,
}

#[derive(Default)]
struct PartialDomain {
    name: Option<String>,
    host: Option<String>,
}

impl FleetManifest {
    /// Load and parse a fleet manifest from disk, resolving relative paths
    /// against the manifest's directory.
    pub fn load_from_file(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("cannot read fleet manifest {}: {error}", path.display()))?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        Self::parse_toml(&text, base_dir)
    }

    /// Parse a `.sec-kit-fleet.toml` manifest string, resolving relative paths against `base_dir`.
    pub fn parse_toml(text: &str, base_dir: &Path) -> Result<Self, String> {
        let mut name = "Security Fleet Audit".to_owned();
        let mut profile = Profile::Agency;
        let mut policy: Option<PathBuf> = None;
        let mut brand: Option<PathBuf> = None;
        let mut include_host = false;
        let mut repos: Vec<FleetRepo> = Vec::new();
        let mut domains: Vec<FleetDomain> = Vec::new();

        let mut section = Section::Root;
        let mut current_repo: Option<PartialRepo> = None;
        let mut current_domain: Option<PartialDomain> = None;

        for (idx, raw_line) in text.lines().enumerate() {
            let line_no = idx + 1;
            let line = strip_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }

            if line == "[[repo]]" {
                flush_sections(
                    &mut current_repo,
                    &mut current_domain,
                    base_dir,
                    &mut repos,
                    &mut domains,
                )?;
                section = Section::Repo;
                current_repo = Some(PartialRepo::default());
                continue;
            }
            if line == "[[domain]]" {
                flush_sections(
                    &mut current_repo,
                    &mut current_domain,
                    base_dir,
                    &mut repos,
                    &mut domains,
                )?;
                section = Section::Domain;
                current_domain = Some(PartialDomain::default());
                continue;
            }
            if line.starts_with('[') {
                return Err(format!(
                    "fleet manifest line {line_no}: unsupported section `{line}` (expected `[[repo]]` or `[[domain]]`)"
                ));
            }

            let Some((raw_key, raw_val)) = line.split_once('=') else {
                return Err(format!(
                    "fleet manifest line {line_no}: expected `key = value`"
                ));
            };
            let key = raw_key.trim();
            let val = raw_val.trim();

            match section {
                Section::Root => match key {
                    "name" => name = parse_string(val, line_no)?,
                    "profile" => {
                        let parsed = parse_string(val, line_no)?;
                        profile = parsed
                            .parse::<Profile>()
                            .map_err(|e| format!("fleet manifest line {line_no}: {e}"))?;
                    }
                    "policy" => {
                        let rel = parse_string(val, line_no)?;
                        policy = Some(resolve_path(base_dir, &rel));
                    }
                    "brand" => {
                        let rel = parse_string(val, line_no)?;
                        brand = Some(resolve_path(base_dir, &rel));
                    }
                    "include_host" => include_host = parse_bool(val, line_no)?,
                    other => {
                        return Err(format!(
                            "fleet manifest line {line_no}: unknown top-level key `{other}`"
                        ));
                    }
                },
                Section::Repo => {
                    let target = current_repo.as_mut().expect("active repo block");
                    match key {
                        "name" => target.name = Some(parse_string(val, line_no)?),
                        "path" => target.path = Some(parse_string(val, line_no)?),
                        other => {
                            return Err(format!(
                                "fleet manifest line {line_no}: unknown `[[repo]]` key `{other}`"
                            ));
                        }
                    }
                }
                Section::Domain => {
                    let target = current_domain.as_mut().expect("active domain block");
                    match key {
                        "name" => target.name = Some(parse_string(val, line_no)?),
                        "host" | "domain" => target.host = Some(parse_string(val, line_no)?),
                        other => {
                            return Err(format!(
                                "fleet manifest line {line_no}: unknown `[[domain]]` key `{other}`"
                            ));
                        }
                    }
                }
            }
        }

        flush_sections(
            &mut current_repo,
            &mut current_domain,
            base_dir,
            &mut repos,
            &mut domains,
        )?;

        if repos.is_empty() && domains.is_empty() && !include_host {
            return Err(
                "fleet manifest must declare at least one `[[repo]]`, `[[domain]]`, or `include_host = true`"
                    .to_owned(),
            );
        }

        Ok(Self {
            name,
            profile,
            policy,
            brand,
            include_host,
            repos,
            domains,
        })
    }
}

fn flush_sections(
    current_repo: &mut Option<PartialRepo>,
    current_domain: &mut Option<PartialDomain>,
    base_dir: &Path,
    repos: &mut Vec<FleetRepo>,
    domains: &mut Vec<FleetDomain>,
) -> Result<(), String> {
    if let Some(partial) = current_repo.take() {
        let raw_path = partial
            .path
            .ok_or_else(|| "[[repo]] entry missing required `path`".to_owned())?;
        let resolved = resolve_path(base_dir, &raw_path);
        let name = partial.name.unwrap_or_else(|| {
            resolved
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| raw_path.clone())
        });
        repos.push(FleetRepo {
            name,
            path: resolved,
        });
    }
    if let Some(partial) = current_domain.take() {
        let host = partial
            .host
            .ok_or_else(|| "[[domain]] entry missing required `host`".to_owned())?;
        if host.trim().is_empty() {
            return Err("[[domain]] `host` must not be empty".to_owned());
        }
        let name = partial.name.unwrap_or_else(|| host.clone());
        domains.push(FleetDomain { name, host });
    }
    Ok(())
}

fn resolve_path(base_dir: &Path, raw: &str) -> PathBuf {
    let candidate = PathBuf::from(raw);
    if candidate.is_absolute() {
        candidate
    } else {
        base_dir.join(candidate)
    }
}

fn parse_bool(raw: &str, line_no: usize) -> Result<bool, String> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!(
            "fleet manifest line {line_no}: expected boolean (`true` or `false`), got `{other}`"
        )),
    }
}

fn parse_string(raw: &str, line_no: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return Ok(trimmed[1..trimmed.len() - 1].to_owned());
    }
    Err(format!(
        "fleet manifest line {line_no}: expected quoted string, got `{trimmed}`"
    ))
}

fn strip_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..idx],
            _ => {}
        }
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fleet_manifest_with_repos_domains_and_policy() {
        let toml = r#"
# Acme Q4 engagement
name = "Acme Corp Q4 Security Fleet"
profile = "agency"
policy = ".sec-kit.toml"
brand = "branding/acme.toml"
include_host = false

[[repo]]
name = "core-api"
path = "./services/api"

[[repo]]
path = "./web-app"

[[domain]]
name = "Production Edge"
host = "example.com"
"#;
        let manifest = FleetManifest::parse_toml(toml, Path::new("/work/acme")).unwrap();
        assert_eq!(manifest.name, "Acme Corp Q4 Security Fleet");
        assert_eq!(manifest.profile, Profile::Agency);
        assert_eq!(
            manifest.policy.as_deref(),
            Some(Path::new("/work/acme/.sec-kit.toml"))
        );
        assert_eq!(
            manifest.brand.as_deref(),
            Some(Path::new("/work/acme/branding/acme.toml"))
        );
        assert_eq!(manifest.repos.len(), 2);
        assert_eq!(manifest.repos[0].name, "core-api");
        assert_eq!(manifest.repos[1].name, "web-app");
        assert_eq!(manifest.domains.len(), 1);
        assert_eq!(manifest.domains[0].host, "example.com");
    }

    #[test]
    fn rejects_empty_fleet_manifest() {
        let err = FleetManifest::parse_toml("name = \"Empty\"\n", Path::new(".")).unwrap_err();
        assert!(err.contains("at least one"), "{err}");
    }

    #[test]
    fn grade_scale_matches_severity_thresholds() {
        assert_eq!(grade_for_counts(SeverityCounts::default()), "A");
        assert_eq!(
            grade_for_counts(SeverityCounts {
                medium: 1,
                ..Default::default()
            }),
            "B"
        );
        assert_eq!(
            grade_for_counts(SeverityCounts {
                medium: 3,
                ..Default::default()
            }),
            "C"
        );
        assert_eq!(
            grade_for_counts(SeverityCounts {
                high: 1,
                ..Default::default()
            }),
            "D"
        );
        assert_eq!(
            grade_for_counts(SeverityCounts {
                critical: 1,
                ..Default::default()
            }),
            "F"
        );
    }
}
