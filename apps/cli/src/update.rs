//! Verified self-update (Spec 09 §2 Add #6).
//!
//! Deliberately dependency-light: HTTP reuses the workspace `reqwest` build
//! (rustls + webpki-roots), archive extraction shells out to the system `tar`
//! with an explicit single-member list, and every downloaded byte is verified
//! against the release's `SHA256SUMS.txt` before *any* platform signature check
//! or filesystem swap happens.
//!
//! ## What is actually enforced
//!
//! Integrity: the archive digest is checked against `SHA256SUMS.txt` fetched over
//! TLS. That is the only check that holds on every platform.
//!
//! Authorship is **not** established by the platform signature check alone:
//!
//! * macOS — the linker ad-hoc signs every binary, and `codesign --verify
//!   --strict` accepts that. Without `SEC_KIT_APPLE_TEAM_ID` compiled in, the
//!   check proves "carries a signature", not "was built by sec-kit".
//! * Windows — `Get-AuthenticodeSignature` must report `Valid`, which at least
//!   requires a CA-issued certificate, but no signer thumbprint is pinned.
//! * Linux — no platform code signature exists; `cosign` presence is reported,
//!   not verified.
//!
//! [`verify_platform_signature`] therefore returns an [`Assurance`] level rather
//! than a boolean, and the caller reports the level honestly. Claiming
//! cryptographic attribution that the code does not perform would be worse than
//! claiming nothing.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

pub const REPO: &str = "QuantPhizz/sec-kit";
/// Pinned Sigstore certificate identity pattern matching the official release workflow.
pub const PROVENANCE_IDENTITY_REGEXP: &str = "https://github.com/QuantPhizz/sec-kit/.*";
/// Pinned GitHub Actions OIDC issuer for keyless Sigstore verification.
pub const PROVENANCE_OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";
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
    /// `latest` is the highest published stable tag, or `None` when the project has
    /// published no stable release at all. It must never be defaulted to `current`:
    /// doing so reports a release that does not exist.
    UpToDate {
        current: String,
        latest: Option<String>,
    },
    Available(ReleaseCandidate),
    NoRelease {
        current: String,
    },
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
/// Stem and extension of the published CLI archive for a host.
///
/// These follow the *release workflow's* naming
/// (`.github/workflows/release.yml`), not Rust target triples. The workflow
/// appends `-unsigned` to builds without signing credentials, so the published
/// name is not knowable in advance: callers must match by stem, never by exact
/// name.
pub fn asset_stem_for(os: &str, arch: &str) -> Option<(&'static str, &'static str)> {
    let pair = match (os, arch) {
        ("macos", "aarch64") => ("sec-kit-darwin-arm64-cli", "tar.gz"),
        ("macos", "x86_64") => ("sec-kit-darwin-x64-cli", "tar.gz"),
        ("windows", "x86_64") => ("sec-kit-windows-x64", "zip"),
        ("linux", "x86_64") => ("sec-kit-linux-x64-cli", "tar.gz"),
        ("linux", "aarch64") => ("sec-kit-linux-arm64-cli", "tar.gz"),
        _ => return None,
    };
    Some(pair)
}

/// True when `name` is the CLI archive with the given stem and extension.
///
/// Accepts an optional `-<suffix>` between the stem and the extension, which is
/// how unsigned builds are published (`...-cli-unsigned.tar.gz`). The suffix is
/// constrained to `[A-Za-z0-9_-]` so sibling artefacts cannot match.
pub fn asset_matches(name: &str, stem: &str, ext: &str) -> bool {
    if name.contains(".sigstore") {
        return false;
    }
    let Some(rest) = name.strip_prefix(stem) else {
        return false;
    };
    let Some(rest) = rest.strip_suffix(ext) else {
        return false;
    };
    // `rest` is either the bare separator (".") or a suffixed form that must
    // close with it ("-unsigned."). Everything between is constrained so that
    // sibling artefacts cannot match.
    if rest == "." {
        return true;
    }
    rest.starts_with('-')
        && rest.ends_with('.')
        && rest.len() > 2
        && rest[1..rest.len() - 1]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Pick the best candidate release from a GitHub releases JSON array.
pub fn select_candidate(
    releases: &serde_json::Value,
    current: &str,
    allow_prerelease: bool,
) -> UpdateCheck {
    let Some((stem, ext)) = asset_stem_for(std::env::consts::OS, std::env::consts::ARCH) else {
        return UpdateCheck::NoRelease {
            current: current.to_owned(),
        };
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
        let Some((asset_name, asset_url)) = find_asset(&assets, stem, ext) else {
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
            asset_name,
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
            let latest = releases.as_array().and_then(|list| {
                list.iter().find_map(|release| {
                    let draft = release["draft"].as_bool().unwrap_or(false);
                    let prerelease = release["prerelease"].as_bool().unwrap_or(false);
                    if draft || (prerelease && !allow_prerelease) {
                        return None;
                    }
                    release["tag_name"].as_str().map(str::to_owned)
                })
            });
            match latest {
                // A newer tag exists but has no usable asset for this platform.
                Some(latest) if is_strictly_newer(&latest, current) => UpdateCheck::NoRelease {
                    current: current.to_owned(),
                },
                latest => UpdateCheck::UpToDate {
                    current: current.to_owned(),
                    latest,
                },
            }
        }
    }
}

/// Find the CLI archive for `stem`/`ext`, returning its real name and URL.
///
/// The real name is returned because the checksum file is keyed by the published
/// name, suffix included.
fn find_asset(assets: &[serde_json::Value], stem: &str, ext: &str) -> Option<(String, String)> {
    assets.iter().find_map(|asset| {
        let name = asset["name"].as_str()?;
        if !asset_matches(name, stem, ext) {
            return None;
        }
        let url = asset["browser_download_url"].as_str()?;
        Some((name.to_owned(), url.to_owned()))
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

/// How strongly an update artifact is bound to this project's signing identity.
///
/// The updater never claims more than it can prove. `Transport` and
/// `UnattributedSignature` both leave the artifact *unauthenticated*: neither
/// rules out a forged release served by someone who controls the download path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assurance {
    /// Digest matched over TLS only. No signature identity was established.
    Transport,
    /// The OS accepted a signature, but it is not attributable to this project.
    /// On macOS this is the normal outcome for a linker-signed binary, which
    /// `codesign --verify --strict` accepts while `TeamIdentifier` stays unset.
    UnattributedSignature,
    /// The signature is attributable to a pinned signing identity.
    Attributed,
}

impl Assurance {
    /// True when the artifact is bound to a known signing identity.
    pub fn is_attributed(self) -> bool {
        matches!(self, Assurance::Attributed)
    }
}

/// Outcome of the platform signature check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureReport {
    pub assurance: Assurance,
    pub detail: String,
}

impl std::fmt::Display for SignatureReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

/// Extract the signing team and ad-hoc flag from `codesign -dvv` output.
///
/// macOS ad-hoc signs every binary the linker produces, so a successful
/// `codesign --verify --strict` on its own proves only "some binary". A team id
/// that is absent or `not set` means the artifact carries no attributable
/// identity.
fn parse_codesign_details(text: &str) -> (Option<String>, bool) {
    let mut team = None;
    let mut adhoc = false;
    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("TeamIdentifier=") {
            let value = value.trim();
            if !value.is_empty() && value != "not set" {
                team = Some(value.to_owned());
            }
        }
        if line.strip_prefix("Signature=").map(str::trim) == Some("adhoc") {
            adhoc = true;
        }
        if line.contains("flags=") && line.contains("adhoc") {
            adhoc = true;
        }
    }
    (team, adhoc)
}

/// Platform-specific signature verification, applied *after* the digest check.
///
/// Returns what was actually established, never more.
pub fn verify_platform_signature(candidate: &Path) -> Result<SignatureReport> {
    match std::env::consts::OS {
        "macos" => verify_macos_signature(candidate),
        "windows" => verify_windows_signature(candidate),
        _ => Ok(verify_linux_signature()),
    }
}

fn verify_macos_signature(candidate: &Path) -> Result<SignatureReport> {
    let path = candidate.display().to_string();
    let output = run_helper("codesign", &["--verify", "--strict", "--verbose=2", &path])?;
    if !output.status.success() {
        bail!(
            "the downloaded binary failed signature verification: {}\n\
             Nothing was changed. If you are updating from a locally built or \
             unsigned pre-release, download the release archive manually instead.",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    let details = run_helper("codesign", &["-dvv", &path])?;
    let text = String::from_utf8_lossy(&details.stderr).into_owned();
    let (team, adhoc) = parse_codesign_details(&text);

    let pinned = option_env!("SEC_KIT_APPLE_TEAM_ID").filter(|id| !id.is_empty());

    match (team, pinned) {
        (Some(team), Some(expected)) => {
            if team != expected {
                bail!(
                    "the downloaded binary is signed by team `{team}`, but this build \
                     expects `{expected}`. The update was rejected and nothing was changed."
                );
            }
            Ok(SignatureReport {
                assurance: Assurance::Attributed,
                detail: format!("codesign verified, team `{team}` pinned"),
            })
        }
        (Some(team), None) => Ok(SignatureReport {
            assurance: Assurance::UnattributedSignature,
            detail: format!(
                "codesign verified, signed by team `{team}` (this build pins no team, \
                 so authorship is not established)"
            ),
        }),
        (None, _) => {
            let note = if adhoc {
                "ad-hoc linker signature"
            } else {
                "signature with no team identifier"
            };
            Ok(SignatureReport {
                assurance: Assurance::UnattributedSignature,
                detail: format!(
                    "codesign verified ({note}); integrity rests on the SHA-256 digest \
                     over TLS only, because any locally linked binary passes this check"
                ),
            })
        }
    }
}

fn verify_windows_signature(candidate: &Path) -> Result<SignatureReport> {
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
            "the downloaded binary has no valid Authenticode signature: {}\n\
             Nothing was changed. Unsigned Windows builds cannot be installed through \
             `sec-kit update`; download the release archive manually instead.",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(SignatureReport {
        assurance: Assurance::UnattributedSignature,
        detail: "Authenticode signature valid (no signer thumbprint is pinned, so the \
                 signer identity is not asserted)"
            .to_owned(),
    })
}

/// True when `cosign` is installed and executable on PATH.
pub fn cosign_available() -> bool {
    run_helper("cosign", &["version"]).is_ok_and(|out| out.status.success())
}

/// Build the exact pinned argument slice passed to `cosign verify-blob`.
pub fn cosign_verify_args(sums_path: &Path, bundle_path: &Path) -> Vec<String> {
    vec![
        "verify-blob".to_owned(),
        "--bundle".to_owned(),
        bundle_path.display().to_string(),
        "--certificate-identity-regexp".to_owned(),
        PROVENANCE_IDENTITY_REGEXP.to_owned(),
        "--certificate-oidc-issuer".to_owned(),
        PROVENANCE_OIDC_ISSUER.to_owned(),
        sums_path.display().to_string(),
    ]
}

/// Verify `SHA256SUMS.txt` against its keyless Sigstore bundle using `cosign`,
/// pinned strictly to `QuantPhizz/sec-kit` + GitHub Actions OIDC.
///
/// Fails closed if `cosign` is missing or verification does not succeed.
pub fn verify_sigstore_provenance(sums_path: &Path, bundle_path: &Path) -> Result<SignatureReport> {
    if !sums_path.is_file() {
        bail!("checksum file missing: {}", sums_path.display());
    }
    if !bundle_path.is_file() {
        bail!("Sigstore bundle missing: {}", bundle_path.display());
    }
    if !cosign_available() {
        bail!(
            "--verify-provenance requires `cosign` on PATH, but it was not found. \
             Install cosign (e.g. `brew install cosign`) or re-run without --verify-provenance."
        );
    }

    let args = cosign_verify_args(sums_path, bundle_path);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = run_helper("cosign", &arg_refs)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        bail!(
            "Sigstore provenance verification failed for {}: {detail}\n\
             Nothing was changed.",
            sums_path.display()
        );
    }

    Ok(SignatureReport {
        assurance: Assurance::Attributed,
        detail: format!(
            "Sigstore keyless provenance verified (cosign verify-blob pinned to {PROVENANCE_IDENTITY_REGEXP} via GitHub Actions OIDC)"
        ),
    })
}

/// Linux has no platform code-signing check the updater can rely on.
fn verify_linux_signature() -> SignatureReport {
    let cosign = cosign_available();
    SignatureReport {
        assurance: Assurance::Transport,
        detail: if cosign {
            "sha256 over TLS only (`cosign` is present; re-run with `--verify-provenance` to verify the Sigstore bundle)"
                .to_owned()
        } else {
            "sha256 over TLS only (no `cosign` on PATH)".to_owned()
        },
    }
}

/// Print what the signature check did and did not establish.
///
/// An unattributed result is not treated as a failure: rejecting it would make the
/// updater unusable for unsigned pre-releases. It is reported loudly instead, so
/// the residual risk is visible rather than implied away.
pub fn report_signature_assurance(report: &SignatureReport) {
    println!("Signature: {}", report.detail);
    if !report.assurance.is_attributed() {
        eprintln!(
            "warning: this update is not attributable to the sec-kit signing identity. \
             Provenance was not established; only the digest fetched over TLS was checked."
        );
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

    /// Verbatim output of `codesign -dvv` on a freshly linked, unsigned binary.
    /// This is the case the updater sees for every release built without a
    /// Developer ID, and `codesign --verify --strict` accepts it.
    const ADHOC_DETAILS: &str = "\
Executable=/tmp/sec-kit
Identifier=sec_kit-3358f04d0f753ced
Format=Mach-O thin (arm64)
CodeDirectory v=20400 size=50552 flags=0x20002(adhoc,linker-signed) hashes=1576+0 location=embedded
Signature=adhoc
Info.plist=not bound
TeamIdentifier=not set";

    /// Shape of output from a Developer ID signed app.
    const DEVELOPER_ID_DETAILS: &str = "\
Executable=/Applications/Sec-Kit.app/Contents/MacOS/sec-kit
Identifier=com.quantphizz.sec-kit
CodeDirectory v=20500 size=90112 flags=0x10000(runtime) hashes=2808+5 location=embedded
Authority=Developer ID Application: Acme Ltd (TEAMID123)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
TeamIdentifier=TEAMID123";

    #[test]
    fn parse_codesign_details_detects_adhoc_and_missing_team() {
        let (team, adhoc) = parse_codesign_details(ADHOC_DETAILS);
        assert_eq!(team, None, "`not set` must not be read as a team id");
        assert!(adhoc, "the linker-signed flag must be detected");
    }

    #[test]
    fn parse_codesign_details_reads_a_developer_id_team() {
        let (team, adhoc) = parse_codesign_details(DEVELOPER_ID_DETAILS);
        assert_eq!(team.as_deref(), Some("TEAMID123"));
        assert!(!adhoc, "a Developer ID signature is not ad-hoc");
    }

    #[test]
    fn parse_codesign_details_tolerates_empty_output() {
        let (team, adhoc) = parse_codesign_details("");
        assert_eq!(team, None);
        assert!(!adhoc);
    }

    #[test]
    fn only_a_pinned_team_counts_as_attributed() {
        assert!(Assurance::Attributed.is_attributed());
        assert!(!Assurance::UnattributedSignature.is_attributed());
        assert!(!Assurance::Transport.is_attributed());
    }

    #[test]
    fn signature_report_displays_its_detail() {
        let report = SignatureReport {
            assurance: Assurance::Transport,
            detail: "sha256 over TLS only".to_owned(),
        };
        assert_eq!(report.to_string(), "sha256 over TLS only");
    }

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
    fn cosign_verify_args_pin_repo_identity_and_github_oidc_issuer() {
        let args = cosign_verify_args(
            Path::new("/tmp/SHA256SUMS.txt"),
            Path::new("/tmp/SHA256SUMS.txt.sigstore.json"),
        );
        assert_eq!(args[0], "verify-blob");
        assert!(args.contains(&"--certificate-identity-regexp".to_owned()));
        assert!(args.contains(&PROVENANCE_IDENTITY_REGEXP.to_owned()));
        assert!(args.contains(&"--certificate-oidc-issuer".to_owned()));
        assert!(args.contains(&PROVENANCE_OIDC_ISSUER.to_owned()));
        assert_eq!(args.last().map(String::as_str), Some("/tmp/SHA256SUMS.txt"));
    }

    #[test]
    fn verify_sigstore_provenance_fails_closed_when_files_are_missing() {
        let err = verify_sigstore_provenance(
            Path::new("/nonexistent/SHA256SUMS.txt"),
            Path::new("/nonexistent/SHA256SUMS.txt.sigstore.json"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("checksum file missing"));
    }

    #[test]
    fn prerelease_detection_matches_semver() {
        assert!(is_prerelease("0.6.0-rc.1"));
        assert!(is_prerelease("v0.6.0-rc.1"));
        assert!(!is_prerelease("0.6.0"));
    }

    /// Regression: this test previously asserted Rust target-triple names
    /// (`sec-kit-aarch64-apple-darwin.tar.gz`) that the release workflow has
    /// never produced. It passed while `sec-kit update` could not find any asset
    /// on any platform, because the assertion described the intent rather than
    /// the artefacts. The expected values below are taken from the published
    /// asset list of a real release.
    #[test]
    fn asset_stems_match_published_release_artefacts() {
        assert_eq!(
            asset_stem_for("macos", "aarch64"),
            Some(("sec-kit-darwin-arm64-cli", "tar.gz"))
        );
        assert_eq!(
            asset_stem_for("macos", "x86_64"),
            Some(("sec-kit-darwin-x64-cli", "tar.gz"))
        );
        assert_eq!(
            asset_stem_for("windows", "x86_64"),
            Some(("sec-kit-windows-x64", "zip"))
        );
        assert_eq!(
            asset_stem_for("linux", "x86_64"),
            Some(("sec-kit-linux-x64-cli", "tar.gz"))
        );
        assert_eq!(
            asset_stem_for("linux", "aarch64"),
            Some(("sec-kit-linux-arm64-cli", "tar.gz"))
        );
        assert!(asset_stem_for("freebsd", "x86_64").is_none());
    }

    #[test]
    fn asset_matching_accepts_the_unsigned_suffix() {
        let (stem, ext) = ("sec-kit-darwin-arm64-cli", "tar.gz");
        assert!(asset_matches("sec-kit-darwin-arm64-cli.tar.gz", stem, ext));
        assert!(asset_matches(
            "sec-kit-darwin-arm64-cli-unsigned.tar.gz",
            stem,
            ext
        ));
        let (stem, ext) = ("sec-kit-windows-x64", "zip");
        assert!(asset_matches("sec-kit-windows-x64.zip", stem, ext));
        assert!(asset_matches("sec-kit-windows-x64-unsigned.zip", stem, ext));
    }

    #[test]
    fn asset_matching_rejects_siblings_and_other_platforms() {
        let (stem, ext) = ("sec-kit-windows-x64", "zip");
        // Sibling artefacts for the same platform must not be mistaken for the CLI.
        assert!(!asset_matches("sec-kit-windows-x64.mcpb", stem, ext));
        assert!(!asset_matches(
            "sec-kit-windows-x64-unsigned.mcpb",
            stem,
            ext
        ));
        assert!(!asset_matches("SHA256SUMS.txt", stem, ext));
        // The sigstore bundle describes the checksum file, never the archive.
        assert!(!asset_matches(
            "sec-kit-windows-x64-unsigned.zip.sigstore.json",
            stem,
            ext
        ));
        // A different platform must not match.
        let (stem, ext) = ("sec-kit-linux-x64-cli", "tar.gz");
        assert!(!asset_matches("sec-kit-linux-arm64-cli.tar.gz", stem, ext));
        assert!(!asset_matches("sec-kit-darwin-x64-cli.tar.gz", stem, ext));
    }

    /// The arm64 and x64 stems differ only by label; neither may match the other.
    #[test]
    fn macos_arch_stems_are_not_interchangeable() {
        let (arm, ext) = ("sec-kit-darwin-arm64-cli", "tar.gz");
        let (x64, _) = ("sec-kit-darwin-x64-cli", "tar.gz");
        assert!(!asset_matches("sec-kit-darwin-x64-cli.tar.gz", arm, ext));
        assert!(!asset_matches("sec-kit-darwin-arm64-cli.tar.gz", x64, ext));
    }

    /// The names the release workflow actually emits, taken from
    /// `.github/workflows/release.yml`. If either side is edited, this test is
    /// the tripwire — the previous mismatch survived because nothing coupled the
    /// workflow's naming to the updater's expectations.
    ///
    /// workflow lines: macOS 295/301/305, Linux 578/583, Windows 478/481.
    #[test]
    fn matcher_accepts_every_name_the_release_workflow_emits() {
        // (os, arch, emitted name) for a dry-run / prerelease build, SUFFIX = "-unsigned".
        let emitted = [
            (
                "macos",
                "aarch64",
                "sec-kit-darwin-arm64-cli-unsigned.tar.gz",
            ),
            ("macos", "x86_64", "sec-kit-darwin-x64-cli-unsigned.tar.gz"),
            ("windows", "x86_64", "sec-kit-windows-x64-unsigned.zip"),
            ("linux", "x86_64", "sec-kit-linux-x64-cli.tar.gz"),
            ("linux", "aarch64", "sec-kit-linux-arm64-cli.tar.gz"),
        ];
        for (os, arch, name) in emitted {
            let (stem, ext) = asset_stem_for(os, arch).expect("supported host");
            assert!(
                asset_matches(name, stem, ext),
                "the updater cannot match the workflow's own output: {name} \
                 (stem={stem}, ext={ext})"
            );
        }
    }

    /// A signed (stable) build omits the suffix; those names must match too.
    #[test]
    fn matcher_accepts_signed_names_without_a_suffix() {
        let emitted = [
            ("macos", "aarch64", "sec-kit-darwin-arm64-cli.tar.gz"),
            ("macos", "x86_64", "sec-kit-darwin-x64-cli.tar.gz"),
            ("windows", "x86_64", "sec-kit-windows-x64.zip"),
        ];
        for (os, arch, name) in emitted {
            let (stem, ext) = asset_stem_for(os, arch).expect("supported host");
            assert!(
                asset_matches(name, stem, ext),
                "cannot match signed name: {name}"
            );
        }
    }

    /// End-to-end against the asset names of a real published release.
    #[test]
    fn selection_finds_a_candidate_in_a_real_release_payload() {
        let releases = serde_json::json!([{
            "tag_name": "v0.9.0",
            "draft": false,
            "prerelease": false,
            "html_url": "https://example/090",
            "assets": [
                { "name": "sec-kit-windows-x64-unsigned.zip", "browser_download_url": "https://example/win.zip" },
                { "name": "sec-kit-darwin-arm64-cli-unsigned.tar.gz", "browser_download_url": "https://example/mac.tgz" },
                { "name": "sec-kit-linux-x64-cli.tar.gz", "browser_download_url": "https://example/linux.tgz" },
                { "name": "SHA256SUMS.txt", "browser_download_url": "https://example/sums" }
            ]
        }]);
        // Behaviour depends on the host running the tests; assert it succeeds.
        match select_candidate(&releases, "0.8.0", false) {
            UpdateCheck::Available(candidate) => {
                assert!(
                    !candidate.asset_name.is_empty(),
                    "a matched asset must carry its real published name"
                );
                assert!(!candidate.asset_name.contains(".sigstore"));
            }
            other => panic!("expected a candidate on a supported host, got: {other:?}"),
        }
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
        let (stem, ext) = asset_stem_for(std::env::consts::OS, std::env::consts::ARCH)
            .expect("tests run on a supported host");
        let host = format!("{stem}.{ext}");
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
                assert_eq!(latest.as_deref(), Some("v0.5.0"));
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

    /// Regression: with only prereleases published, `latest` used to fall back to
    /// `current`, so `--check` printed "latest published: <current>" for a version
    /// that was never released.
    #[test]
    fn no_stable_release_is_reported_as_absent_not_as_current() {
        let releases = serde_json::json!([
            release_fixture("v0.5.0-rc.1", true),
            release_fixture("v0.4.0-rc.1", true),
        ]);
        match select_candidate(&releases, "0.8.0", false) {
            UpdateCheck::UpToDate { current, latest } => {
                assert_eq!(current, "0.8.0");
                assert_eq!(
                    latest, None,
                    "an unpublished version must never be reported as the latest release"
                );
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn an_empty_release_list_reports_no_stable_release() {
        match select_candidate(&serde_json::json!([]), "0.8.0", false) {
            UpdateCheck::UpToDate { latest, .. } => assert_eq!(latest, None),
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
