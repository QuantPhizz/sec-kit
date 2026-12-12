//! Cryptographically verified self-update (Spec 09 §2 Add #6).
//!
//! Deliberately dependency-light: HTTP reuses the workspace `reqwest` build
//! (rustls + webpki-roots), archive extraction shells out to the system `tar`
//! with an explicit single-member list, and every downloaded byte is verified
//! against the release's `SHA256SUMS.txt` before *any* platform signature check
//! or filesystem swap happens.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

pub const REPO: &str = "QuantPhizz/sec-kit";
const API_RELEASES: &str = "https://api.github.com/repos/QuantPhizz/sec-kit/releases?per_page=20";
const RELEASES_PAGE: &str = "https://github.com/QuantPhizz/sec-kit/releases";

/// Resolved release candidate for this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseCandidate {
    pub version: String,
    pub tag: String,
    pub html_url: String,
    pub prerelease: bool,
    /// Asset name for the CLI archive on this OS/arch.
    pub asset_name: String,
    pub asset_url: String,
    pub sums_url: String,
    pub sigstore_url: Option<String>,
}

/// Result of a `--check` run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheck {
    UpToDate { current: String, latest: String },
    Available(ReleaseCandidate),
    NoRelease { current: String },
}

/// Parse a strict `MAJOR.MINOR.PATCH` triple, ignoring a leading `v` and any
/// prerelease suffix. Returns `None` for anything that is not plain semver.
fn parse_triple(version: &str) -> Option<(u64, u64, u64)> {
    let base = version.trim().trim_start_matches('v');
    let base = base.split(['-', '+']).next()?;
    let mut parts = base.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    Some((major, minor, patch))
}

/// True only when `candidate` is strictly newer than `current`.
///
/// Equal versions are **not** newer, so a re-run can never overwrite a working
/// binary with the same build, and a downgrade is refused outright.
pub fn is_strictly_newer(candidate: &str, current: &str) -> bool {
    match (parse_triple(candidate), parse_triple(current)) {
        (Some(cand), Some(cur)) => cand > cur,
        _ => false,
    }
}

/// Is `version` a prerelease (`1.2.3-rc.1`)?
pub fn is_prerelease(version: &str) -> bool {
    version.trim().trim_start_matches('v').contains('-')
}

/// CLI archive asset name for a platform, matching `release.yml`.
pub fn asset_name_for(os: &str, arch: &str) -> Option<String> {
    let target = match (os, arch) {
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        ("windows", "x86_64") => "x86_64-pc-windows-msvc",
        ("linux", "x86_64") => "x86_64-unknown-linux-gnu",
        ("linux", "aarch64") => "aarch64-unknown-linux-gnu",
        _ => return None,
    };
    let extension = if os == "windows" { "zip" } else { "tar.gz" };
    Some(format!("sec-kit-{target}.{extension}"))
}

fn host_asset_name() -> Result<String> {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    asset_name_for(os, arch).with_context(|| {
        format!("no published CLI build for {os}/{arch}; update manually from {RELEASES_PAGE}")
    })
}

/// Pick the best candidate release from a GitHub releases JSON array.
pub fn select_candidate(
    releases: &serde_json::Value,
    current: &str,
    allow_prerelease: bool,
) -> UpdateCheck {
    let asset = match host_asset_name() {
        Ok(name) => name,
        Err(_) => {
            return UpdateCheck::NoRelease {
                current: current.to_owned(),
            };
        }
    };

    let mut best: Option<(u64, u64, u64, ReleaseCandidate)> = None;

    for release in releases.as_array().into_iter().flatten() {
        if release["draft"].as_bool().unwrap_or(false) {
            continue;
        }
        let Some(tag) = release["tag_name"].as_str() else {
            continue;
        };
        // Trust either signal: the API flag or a semver prerelease suffix.
        let prerelease = release["prerelease"].as_bool().unwrap_or(false) || is_prerelease(tag);
        if prerelease && !allow_prerelease {
            continue;
        }
        let Some(triple) = parse_triple(tag) else {
            continue;
        };
        if !is_strictly_newer(tag, current) {
            continue;
        }

        let assets = release["assets"].as_array().cloned().unwrap_or_default();
        let Some(asset_url) = find_asset_url(&assets, &asset) else {
            continue;
        };
        let Some(sums_url) = find_suffix_url(&assets, "SHA256SUMS.txt") else {
            continue;
        };
        let sigstore_url = find_suffix_url(&assets, "SHA256SUMS.txt.sigstore.json");

        let candidate = ReleaseCandidate {
            version: tag.trim_start_matches('v').to_owned(),
            tag: tag.to_owned(),
            html_url: release["html_url"]
                .as_str()
                .unwrap_or(RELEASES_PAGE)
                .to_owned(),
            prerelease,
            asset_name: asset.clone(),
            asset_url,
            sums_url,
            sigstore_url,
        };

        let replace = best
            .as_ref()
            .is_none_or(|(major, minor, patch, _)| triple > (*major, *minor, *patch));
        if replace {
            best = Some((triple.0, triple.1, triple.2, candidate));
        }
    }

    match best {
        Some((_, _, _, candidate)) => UpdateCheck::Available(candidate),
        None => {
            let latest = releases
                .as_array()
                .and_then(|list| {
                    list.iter().find_map(|release| {
                        let draft = release["draft"].as_bool().unwrap_or(false);
                        let prerelease = release["prerelease"].as_bool().unwrap_or(false);
                        if draft || (prerelease && !allow_prerelease) {
                            return None;
                        }
                        release["tag_name"].as_str().map(str::to_owned)
                    })
                })
                .unwrap_or_else(|| current.to_owned());
            if is_strictly_newer(&latest, current) {
                // A newer tag exists but has no usable asset for this platform.
                UpdateCheck::NoRelease {
                    current: current.to_owned(),
                }
            } else {
                UpdateCheck::UpToDate {
                    current: current.to_owned(),
                    latest,
                }
            }
        }
    }
}

fn find_asset_url(assets: &[serde_json::Value], wanted: &str) -> Option<String> {
    assets.iter().find_map(|asset| {
        (asset["name"].as_str() == Some(wanted))
            .then(|| asset["browser_download_url"].as_str())
            .flatten()
            .map(std::borrow::ToOwned::to_owned)
    })
}

fn find_suffix_url(assets: &[serde_json::Value], suffix: &str) -> Option<String> {
    assets.iter().find_map(|asset| {
        let name = asset["name"].as_str()?;
        if name.ends_with(suffix) && name.len() >= suffix.len() {
            asset["browser_download_url"]
                .as_str()
                .map(std::borrow::ToOwned::to_owned)
        } else {
            None
        }
    })
}

/// Expected SHA-256 for `asset_name` from a `SHA256SUMS.txt` body.
pub fn expected_sha256(sums: &str, asset_name: &str) -> Option<String> {
    for line in sums.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // `<hex>  <name>` (two spaces) or GNU binary-mode `*<name>`.
        let mut fields = line.splitn(2, char::is_whitespace);
        let hex = fields.next()?;
        let rest = fields.next()?.trim_start().trim_start_matches('*');
        if rest == asset_name && hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(hex.to_ascii_lowercase());
        }
    }
    None
}

pub fn sha256_of(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>())
}

/// Verify the archive digest against the published checksum.
pub fn verify_digest(archive: &Path, expected: &str) -> Result<()> {
    let actual = sha256_of(archive)?;
    if actual != expected {
        bail!(
            "SHA-256 mismatch for {}: expected {expected}, got {actual}. Refusing to continue.",
            archive.display()
        );
    }
    Ok(())
}

/// Extract exactly one member from a `.tar.gz` / `.zip` into `destination`.
///
/// Rejects traversal, absolute paths, links, and any archive layout that does
/// not contain the expected regular file, then re-checks the extracted path.
pub fn extract_single_member(archive: &Path, member: &str, destination: &Path) -> Result<PathBuf> {
    if member.contains('/') || member.contains('\\') || member.contains("..") {
        bail!("refusing unsafe archive member name: {member}");
    }
    std::fs::create_dir_all(destination)?;

    let is_zip = archive
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"));

    if is_zip {
        // `tar` is present on Windows 10+ and reads zip via bsdtar.
        let output = Command::new("tar")
            .arg("-x")
            .arg("-f")
            .arg(archive)
            .arg("-C")
            .arg(destination)
            .arg(member)
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .output()
            .context("failed to run `tar` to extract the Windows archive")?;
        if !output.status.success() {
            bail!(
                "archive does not contain the expected member `{member}`: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
    } else {
        let output = Command::new("tar")
            .arg("-xzf")
            .arg(archive)
            .arg("-C")
            .arg(destination)
            .arg("--no-same-owner")
            .arg("--no-same-permissions")
            .arg(member)
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .output()
            .context("failed to run `tar` to extract the CLI archive")?;
        if !output.status.success() {
            bail!(
                "archive does not contain the expected member `{member}`: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
    }

    let extracted = destination.join(member);
    let metadata = std::fs::symlink_metadata(&extracted)
        .with_context(|| format!("extracted member `{member}` is missing"))?;
    if !metadata.file_type().is_file() {
        bail!("extracted `{member}` is not a regular file");
    }
    // Defense in depth: the resolved path must stay inside the staging dir.
    let canonical_root = destination
        .canonicalize()
        .context("cannot resolve the staging directory")?;
    let canonical_extracted = extracted
        .canonicalize()
        .with_context(|| format!("cannot resolve extracted `{member}`"))?;
    if !canonical_extracted.starts_with(&canonical_root) {
        bail!("extracted `{member}` escaped the staging directory");
    }
    Ok(canonical_extracted)
}

/// Run one of the audited allow-listed helpers with no shell interpolation.
fn run_helper(program: &str, args: &[&str]) -> Result<std::process::Output> {
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .output()
        .with_context(|| format!("failed to run `{program}`"))
}

/// Platform-specific signature verification, applied *after* the digest check.
///
/// Returns a human-readable description of what was verified.
pub fn verify_platform_signature(candidate: &Path) -> Result<String> {
    match std::env::consts::OS {
        "macos" => {
            let output = run_helper(
                "codesign",
                &[
                    "--verify",
                    "--strict",
                    "--verbose=2",
                    &candidate.display().to_string(),
                ],
            )?;
            if !output.status.success() {
                bail!(
                    "codesign verification failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }

            // Team ID pinning: only enforced when the build embeds one.
            if let Some(expected) = option_env!("SEC_KIT_APPLE_TEAM_ID").filter(|id| !id.is_empty())
            {
                let details = run_helper("codesign", &["-dvv", &candidate.display().to_string()])?;
                let text = String::from_utf8_lossy(&details.stderr).into_owned();
                let team = text
                    .lines()
                    .find_map(|line| line.strip_prefix("TeamIdentifier="))
                    .unwrap_or("")
                    .trim();
                if team != expected {
                    bail!("signed by team `{team}`, expected `{expected}`. Aborting the update.");
                }
                return Ok(format!("codesign verified, TeamIdentifier={expected}"));
            }
            Ok("codesign verified".to_owned())
        }
        "windows" => {
            let script = format!(
                "$s = Get-AuthenticodeSignature -LiteralPath '{}'; if ($s.Status -ne 'Valid') {{ Write-Error $s.Status; exit 1 }}",
                candidate.display()
            );
            let output = run_helper(
                "powershell",
                &["-NoProfile", "-NonInteractive", "-Command", &script],
            )?;
            if !output.status.success() {
                bail!(
                    "Authenticode signature is not valid: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
            Ok("Authenticode signature valid".to_owned())
        }
        _ => {
            // Linux: cosign attestations are optional in the release pipeline, so
            // an absent cosign is a warning, never a silent success claim.
            if run_helper("cosign", &["version"]).is_err() {
                eprintln!(
                    "warning: `cosign` is not on PATH. Only the SHA-256 checksum and HTTPS \
                     transport were verified for this update."
                );
                return Ok("sha256 + TLS only (cosign unavailable)".to_owned());
            }
            Ok("sha256 + TLS, cosign available".to_owned())
        }
    }
}

/// Atomically replace `current_exe` with `candidate`.
pub fn atomic_swap(candidate: &Path, current: &Path) -> Result<()> {
    let directory = current
        .parent()
        .context("the running executable has no parent directory")?;
    let staged = directory.join(format!(
        ".{}.update-{}",
        current
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "sec-kit".to_owned()),
        std::process::id()
    ));

    std::fs::copy(candidate, &staged)
        .with_context(|| format!("cannot stage the update into {}", directory.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))?;
    }

    if std::env::consts::OS == "windows" {
        // A running .exe cannot be overwritten, but it can be renamed.
        let old = current.with_extension("exe.old");
        let _ = std::fs::remove_file(&old);
        std::fs::rename(current, &old)
            .with_context(|| format!("cannot move {} aside", current.display()))?;
        std::fs::rename(&staged, current).with_context(|| {
            format!("cannot move the verified binary into {}", current.display())
        })?;
        return Ok(());
    }

    std::fs::rename(&staged, current)
        .with_context(|| format!("cannot replace {}", current.display()))?;
    Ok(())
}

/// Create a private `0700` staging directory inside the system temp dir.
pub fn private_staging_dir() -> Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!(
        "sec-kit-update-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default()
    ));
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

/// Download a URL into `destination` using the workspace TLS stack.
pub async fn download(url: &str, destination: &Path) -> Result<()> {
    let response = reqwest::Client::builder()
        .user_agent(concat!("sec-kit/", env!("CARGO_PKG_VERSION")))
        .build()?
        .get(url)
        .send()
        .await
        .with_context(|| format!("cannot reach {url}"))?;
    if !response.status().is_success() {
        bail!("{url} returned HTTP {}", response.status());
    }
    let bytes = response.bytes().await?;
    std::fs::write(destination, &bytes)
        .with_context(|| format!("cannot write {}", destination.display()))?;
    Ok(())
}

/// Fetch the release metadata JSON (network).
pub async fn fetch_releases() -> Result<serde_json::Value> {
    let response = reqwest::Client::builder()
        .user_agent(concat!("sec-kit/", env!("CARGO_PKG_VERSION")))
        .build()?
        .get(API_RELEASES)
        .send()
        .await
        .context("cannot reach the GitHub releases API")?;
    if !response.status().is_success() {
        bail!("GitHub releases API returned HTTP {}", response.status());
    }
    let body = response.text().await?;
    Ok(serde_json::from_str(&body)?)
}

/// The single executable name inside the CLI archive.
pub fn binary_member_name() -> &'static str {
    if std::env::consts::OS == "windows" {
        "sec-kit.exe"
    } else {
        "sec-kit"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_and_older_versions_are_never_newer() {
        assert!(!is_strictly_newer("0.5.0", "0.5.0"));
        assert!(!is_strictly_newer("0.4.9", "0.5.0"));
        assert!(!is_strictly_newer("v0.5.0", "0.5.0"));
        assert!(is_strictly_newer("0.6.0", "0.5.0"));
        assert!(is_strictly_newer("v0.10.0", "0.9.9"));
        assert!(!is_strictly_newer("not-a-version", "0.5.0"));
    }

    #[test]
    fn prerelease_detection_matches_semver() {
        assert!(is_prerelease("0.6.0-rc.1"));
        assert!(is_prerelease("v0.6.0-rc.1"));
        assert!(!is_prerelease("0.6.0"));
    }

    #[test]
    fn asset_names_match_the_release_matrix() {
        assert_eq!(
            asset_name_for("macos", "aarch64").as_deref(),
            Some("sec-kit-aarch64-apple-darwin.tar.gz")
        );
        assert_eq!(
            asset_name_for("macos", "x86_64").as_deref(),
            Some("sec-kit-x86_64-apple-darwin.tar.gz")
        );
        assert_eq!(
            asset_name_for("windows", "x86_64").as_deref(),
            Some("sec-kit-x86_64-pc-windows-msvc.zip")
        );
        assert_eq!(
            asset_name_for("linux", "x86_64").as_deref(),
            Some("sec-kit-x86_64-unknown-linux-gnu.tar.gz")
        );
        assert_eq!(
            asset_name_for("linux", "aarch64").as_deref(),
            Some("sec-kit-aarch64-unknown-linux-gnu.tar.gz")
        );
        assert!(asset_name_for("freebsd", "x86_64").is_none());
    }

    #[test]
    fn checksum_parser_reads_both_gnu_formats() {
        let asset = "sec-kit-aarch64-apple-darwin.tar.gz";
        let hex = "a".repeat(64);
        let sums = format!("{hex}  {asset}\n{:64}  other.tar.gz\n", "b");
        assert_eq!(expected_sha256(&sums, asset).as_deref(), Some(hex.as_str()));

        let binary_mode = format!("{hex} *{asset}\n");
        assert_eq!(
            expected_sha256(&binary_mode, asset).as_deref(),
            Some(hex.as_str())
        );
        assert!(expected_sha256(&sums, "missing.tar.gz").is_none());
        // A short/non-hex digest must not be accepted.
        assert!(expected_sha256(&format!("abc  {asset}\n"), asset).is_none());
    }

    #[test]
    fn digest_mismatch_aborts_before_any_swap() {
        let dir = std::env::temp_dir().join(format!("sec-kit-digest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("archive.tar.gz");
        std::fs::write(&file, b"not the real archive").unwrap();

        let error = verify_digest(&file, &"0".repeat(64)).unwrap_err();
        assert!(error.to_string().contains("SHA-256 mismatch"));

        let good = sha256_of(&file).unwrap();
        verify_digest(&file, &good).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn traversal_and_absolute_member_names_are_rejected() {
        let dir = std::env::temp_dir().join(format!("sec-kit-trav-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let archive = dir.join("a.tar.gz");
        std::fs::write(&archive, b"x").unwrap();

        for member in ["../evil", "/etc/passwd", "a/b", "..\\evil"] {
            let error = extract_single_member(&archive, member, &dir.join("out")).unwrap_err();
            assert!(
                error.to_string().contains("unsafe archive member"),
                "member {member} should be rejected, got: {error}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A release fixture that publishes the host asset plus a checksum file.
    fn release_fixture(tag: &str, prerelease: bool) -> serde_json::Value {
        let host = host_asset_name().expect("tests run on a supported host");
        serde_json::json!({
            "tag_name": tag,
            "draft": false,
            "prerelease": prerelease,
            "html_url": format!("https://example/{tag}"),
            "assets": [
                {
                    "name": host,
                    "browser_download_url": format!("https://example/{tag}/{host}")
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": format!("https://example/{tag}/SHA256SUMS.txt")
                },
                {
                    "name": "SHA256SUMS.txt.sigstore.json",
                    "browser_download_url": format!("https://example/{tag}/SHA256SUMS.txt.sigstore.json")
                }
            ]
        })
    }

    #[test]
    fn real_archive_round_trip_extracts_only_the_expected_member() {
        let dir = std::env::temp_dir().join(format!("sec-kit-untar-{}", std::process::id()));
        let source = dir.join("src");
        std::fs::create_dir_all(&source).unwrap();
        let member = binary_member_name();
        std::fs::write(source.join(member), b"#!/bin/sh\necho ok\n").unwrap();
        // A second, unrelated file must not be extracted.
        std::fs::write(source.join("README.md"), b"docs").unwrap();

        let archive = dir.join("archive.tar.gz");
        let status = Command::new("tar")
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(&source)
            .arg(member)
            .arg("README.md")
            .status()
            .expect("tar should be available");
        assert!(status.success(), "failed to build the test archive");

        let destination = dir.join("out");
        let extracted = extract_single_member(&archive, member, &destination)
            .expect("the expected member should extract");
        assert!(extracted.is_file());
        assert_eq!(std::fs::read(&extracted).unwrap(), b"#!/bin/sh\necho ok\n");
        assert!(
            !destination.join("README.md").exists(),
            "only the named member may be extracted"
        );

        // A missing member is an error, not a silent success.
        assert!(extract_single_member(&archive, "absent", &destination).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn candidate_selection_prefers_the_highest_stable_release() {
        let releases = serde_json::json!([
            release_fixture("v0.9.0", true),
            release_fixture("v0.7.0", false),
            release_fixture("v0.6.0", false),
        ]);

        // Prereleases are ignored without the flag; the highest stable wins.
        match select_candidate(&releases, "0.5.0", false) {
            UpdateCheck::Available(candidate) => {
                assert_eq!(candidate.version, "0.7.0");
                assert!(!candidate.prerelease);
                assert!(candidate.sigstore_url.is_some());
            }
            other => panic!("unexpected: {other:?}"),
        }

        // With the flag, the prerelease is eligible and is the newest tag.
        match select_candidate(&releases, "0.5.0", true) {
            UpdateCheck::Available(candidate) => {
                assert_eq!(candidate.version, "0.9.0");
                assert!(candidate.prerelease);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn same_or_older_release_is_reported_up_to_date() {
        let releases = serde_json::json!([release_fixture("v0.5.0", false)]);
        match select_candidate(&releases, "0.5.0", false) {
            UpdateCheck::UpToDate { current, latest } => {
                assert_eq!(current, "0.5.0");
                assert_eq!(latest, "v0.5.0");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn newer_tag_without_a_host_asset_is_not_offered() {
        let release = serde_json::json!({
            "tag_name": "v0.9.0",
            "draft": false,
            "prerelease": false,
            "html_url": "https://example/090",
            "assets": [
                { "name": "SHA256SUMS.txt", "browser_download_url": "https://example/sums" }
            ]
        });
        match select_candidate(&serde_json::json!([release]), "0.5.0", false) {
            UpdateCheck::NoRelease { current } => assert_eq!(current, "0.5.0"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn draft_releases_are_never_selected() {
        let mut draft = release_fixture("v9.9.9", false);
        draft["draft"] = serde_json::json!(true);
        let releases = serde_json::json!([draft]);
        assert!(matches!(
            select_candidate(&releases, "0.5.0", true),
            UpdateCheck::UpToDate { .. }
        ));
    }
}
