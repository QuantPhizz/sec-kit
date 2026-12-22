//! Shared GitHub Releases check helper used by CLI and Desktop.

use std::time::Duration;

/// Default repository checked for published releases.
pub const DEFAULT_REPO: &str = "QuantPhizz/sec-kit";

/// Summary metadata for a published GitHub Release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseSummary {
    pub tag: String,
    pub html_url: String,
    pub has_checksums: bool,
    pub prerelease: bool,
}

/// Strict stable `major.minor.patch` comparison (`candidate > current`).
/// Rejects prerelease tags containing `-` so `-rc.*` never overrides a stable release.
pub fn is_newer_semver(candidate: &str, current: &str) -> bool {
    if candidate.contains('-') {
        return false;
    }
    let parse = |s: &str| -> Option<(u64, u64, u64)> {
        let base = s.trim().trim_start_matches('v').split('-').next()?;
        let mut parts = base.split('.');
        let maj = parts.next()?.parse::<u64>().ok()?;
        let min = parts.next()?.parse::<u64>().ok()?;
        let pat = parts.next()?.parse::<u64>().ok()?;
        Some((maj, min, pat))
    };
    match (parse(candidate), parse(current)) {
        (Some(cand), Some(cur)) => cand > cur,
        _ => false,
    }
}

/// Fetch the latest non-draft release from GitHub Releases.
pub async fn fetch_latest_release(
    repo: &str,
    include_prereleases: bool,
    per_page: usize,
) -> Result<Option<ReleaseSummary>, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .user_agent(format!("sec-kit/{}", sec_kit_core::VERSION))
        .build()
        .map_err(|_| "Could not initialize TLS client for update check.".to_owned())?;

    let api_url = format!("https://api.github.com/repos/{repo}/releases?per_page={per_page}");
    let resp = client
        .get(&api_url)
        .send()
        .await
        .map_err(|_| "Offline or GitHub unreachable — no update check performed.".to_owned())?;
    if !resp.status().is_success() {
        return Err("Offline or GitHub unreachable — no update check performed.".to_owned());
    }

    let body = resp
        .text()
        .await
        .map_err(|_| "Failed to read update check response.".to_owned())?;
    let releases = serde_json::from_str::<Vec<serde_json::Value>>(&body)
        .map_err(|_| "Unexpected release response format.".to_owned())?;

    let default_url = format!("https://github.com/{repo}/releases");
    Ok(parse_latest_release(
        &releases,
        include_prereleases,
        &default_url,
    ))
}

fn parse_latest_release(
    releases: &[serde_json::Value],
    include_prereleases: bool,
    default_url: &str,
) -> Option<ReleaseSummary> {
    let latest = releases.iter().find(|r| {
        if r["draft"].as_bool().unwrap_or(false) {
            return false;
        }
        include_prereleases || !r["prerelease"].as_bool().unwrap_or(false)
    })?;
    let tag = latest["tag_name"]
        .as_str()
        .unwrap_or("")
        .trim_start_matches('v')
        .to_owned();
    let html_url = latest["html_url"]
        .as_str()
        .unwrap_or(default_url)
        .to_owned();
    let has_checksums = latest["assets"].as_array().is_some_and(|arr| {
        arr.iter()
            .any(|a| a["name"].as_str() == Some("SHA256SUMS.txt"))
    });
    let prerelease = latest["prerelease"].as_bool().unwrap_or(false);
    Some(ReleaseSummary {
        tag,
        html_url,
        has_checksums,
        prerelease,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_update_check_ignores_prereleases_and_same_version() {
        assert!(!is_newer_semver("0.3.0-rc.1", "0.3.0"));
        assert!(!is_newer_semver("0.3.0", "0.3.0"));
        assert!(!is_newer_semver("0.2.9", "0.3.0"));
        assert!(is_newer_semver("0.3.1", "0.3.0"));
        assert!(is_newer_semver("1.0.0", "0.3.0"));
    }

    #[test]
    fn parse_latest_release_skips_drafts_and_honors_prerelease_flag() {
        let items = vec![
            serde_json::json!({
                "tag_name": "v0.9.0",
                "draft": true,
                "prerelease": false,
                "html_url": "https://example.com/draft",
                "assets": []
            }),
            serde_json::json!({
                "tag_name": "v0.8.0-rc.6",
                "draft": false,
                "prerelease": true,
                "html_url": "https://example.com/rc6",
                "assets": [{ "name": "SHA256SUMS.txt" }]
            }),
            serde_json::json!({
                "tag_name": "v0.7.0",
                "draft": false,
                "prerelease": false,
                "html_url": "https://example.com/070",
                "assets": []
            }),
        ];

        let stable = parse_latest_release(&items, false, "https://example.com/releases")
            .expect("stable release found");
        assert_eq!(stable.tag, "0.7.0");
        assert!(!stable.has_checksums);
        assert!(!stable.prerelease);

        let pre = parse_latest_release(&items, true, "https://example.com/releases")
            .expect("prerelease found");
        assert_eq!(pre.tag, "0.8.0-rc.6");
        assert!(pre.has_checksums);
        assert!(pre.prerelease);
    }
}
