//! Local redacted posture history store (Spec 06 Wave 5B).
//!
//! Stores sanitized scan reports under the user's state directory (capped at
//! 25 per profile) so the desktop HUD and CLI can compute posture trend
//! sparklines, Fixed/New drift deltas, and Before -> After Proof PDFs.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use jiff::Timestamp;
use sec_kit_core::{Profile, ScanReport};
use serde::{Deserialize, Serialize};

use crate::grade_for;

const MAX_ENTRIES_PER_PROFILE: usize = 25;

/// Lightweight summary point for the desktop trend sparkline.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryPoint {
    pub id: String,
    pub generated_at: String,
    pub profile: Profile,
    pub target: String,
    pub grade: String,
    pub total: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

impl HistoryPoint {
    pub fn from_report(id: String, report: &ScanReport) -> Self {
        let counts = report.counts();
        Self {
            id,
            generated_at: report.generated_at.to_string(),
            profile: report.profile,
            target: report.target.clone(),
            grade: grade_for(&counts).to_owned(),
            total: counts.total(),
            critical: counts.critical,
            high: counts.high,
            medium: counts.medium,
            low: counts.low,
            info: counts.info,
        }
    }
}

/// Default local history root (`$XDG_STATE_HOME/sec-kit/history` or `~/.local/state/sec-kit/history`).
pub fn default_root() -> PathBuf {
    if let Some(state) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(state).join("sec-kit/history");
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        return PathBuf::from(home).join(".local/state/sec-kit/history");
    }
    std::env::temp_dir().join("sec-kit-history")
}

/// Persist a sanitized scan report into the default history directory.
pub fn record_scan(report: &ScanReport) -> Result<HistoryPoint> {
    record_scan_at(&default_root(), report)
}

/// Persist a sanitized scan report under an explicit history root.
pub fn record_scan_at(root: &Path, report: &ScanReport) -> Result<HistoryPoint> {
    let clean = report.sanitized();
    let dir = root.join(clean.profile.as_str());
    fs::create_dir_all(&dir)
        .with_context(|| format!("cannot create history directory {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }

    let ts = clean.generated_at.strftime("%Y%m%dT%H%M%S%.3fZ");
    let id = format!("{ts}-{}", clean.profile.as_str());
    let path = dir.join(format!("{id}.json"));
    let bytes = serde_json::to_vec_pretty(&clean)?;
    fs::write(&path, &bytes)
        .with_context(|| format!("cannot write history entry {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }

    prune_old(&dir, MAX_ENTRIES_PER_PROFILE);
    Ok(HistoryPoint::from_report(id, &clean))
}

/// Load chronological history points (oldest -> newest) for `profile`.
pub fn load_points(profile: Profile) -> Result<Vec<HistoryPoint>> {
    load_points_at(&default_root(), profile)
}

/// Load chronological history points under an explicit root.
pub fn load_points_at(root: &Path, profile: Profile) -> Result<Vec<HistoryPoint>> {
    let reports = load_reports_at(root, profile)?;
    Ok(reports
        .into_iter()
        .map(|(id, rep)| HistoryPoint::from_report(id, &rep))
        .collect())
}

/// Compare a recorded instant against a stored timestamp by value rather than by text.
///
/// History entries written before the `jiff` migration store `+00:00` offsets, while current output
/// uses the canonical `Z` suffix. Both denote the same instant, so a string comparison would treat
/// every pre-existing entry as distinct and report spurious drift on the first run after upgrade.
/// Unparseable input is treated as "different" so a corrupt record is still surfaced as a baseline
/// rather than silently dropped.
fn is_same_instant(recorded: Timestamp, current: &str) -> bool {
    current
        .parse::<Timestamp>()
        .map(|parsed| parsed == recorded)
        .unwrap_or(false)
}

/// Validate a history snapshot ID strictly so path traversal is unrepresentable.
pub fn is_valid_history_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.contains("..")
        && id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
}

/// Load a specific recorded scan report by its snapshot ID for `profile`.
///
/// Rejects invalid IDs (path traversal, slashes, control chars) before touching disk.
pub fn load_report_by_id(profile: Profile, id: &str) -> Result<Option<ScanReport>> {
    load_report_by_id_at(&default_root(), profile, id)
}

pub fn load_report_by_id_at(root: &Path, profile: Profile, id: &str) -> Result<Option<ScanReport>> {
    if !is_valid_history_id(id) {
        return Ok(None);
    }
    let path = root.join(profile.as_str()).join(format!("{id}.json"));
    if !path.is_file() {
        return Ok(None);
    }
    let bytes =
        fs::read(&path).with_context(|| format!("cannot read history entry {}", path.display()))?;
    let report: ScanReport = serde_json::from_slice(&bytes)
        .with_context(|| format!("corrupt history entry {}", path.display()))?;
    Ok(Some(report))
}

/// Load the previous scan report for drift comparison (second-most-recent if
/// `current` was just recorded, or most-recent otherwise) and the earliest
/// baseline report for Before -> After Remediation Proof PDFs.
pub fn load_previous_and_baseline(
    profile: Profile,
    current_generated_at: Option<&str>,
) -> Result<(Option<ScanReport>, Option<ScanReport>)> {
    load_previous_and_baseline_at(&default_root(), profile, current_generated_at)
}

/// Target-aware variant of [`load_previous_and_baseline`].
///
/// Only pairs `current_target` against prior scans of the same target so a
/// host-only re-check (`host:macos`) or a scan of Project B never diffs against
/// an unrelated scan of `host:macos,ai-stack:global` or Project A.
pub fn load_previous_and_baseline_for_target(
    profile: Profile,
    current_target: &str,
    current_generated_at: Option<&str>,
) -> Result<(Option<ScanReport>, Option<ScanReport>)> {
    load_previous_and_baseline_for_target_at(
        &default_root(),
        profile,
        current_target,
        current_generated_at,
    )
}

pub fn load_previous_and_baseline_at(
    root: &Path,
    profile: Profile,
    current_generated_at: Option<&str>,
) -> Result<(Option<ScanReport>, Option<ScanReport>)> {
    let reports = load_reports_at(root, profile)?;
    let prior: Vec<ScanReport> = reports
        .into_iter()
        .map(|(_, rep)| rep)
        .filter(|rep| {
            current_generated_at
                .map(|cur| !is_same_instant(rep.generated_at, cur))
                .unwrap_or(true)
        })
        .collect();
    let baseline = prior.first().cloned();
    let previous = prior.last().cloned();
    Ok((previous, baseline))
}

pub fn load_previous_and_baseline_for_target_at(
    root: &Path,
    profile: Profile,
    current_target: &str,
    current_generated_at: Option<&str>,
) -> Result<(Option<ScanReport>, Option<ScanReport>)> {
    let reports = load_reports_at(root, profile)?;
    let matching: Vec<ScanReport> = reports
        .into_iter()
        .map(|(_, rep)| rep)
        .filter(|rep| {
            rep.target == current_target
                && current_generated_at
                    .map(|cur| !is_same_instant(rep.generated_at, cur))
                    .unwrap_or(true)
        })
        .collect();
    let baseline = matching.first().cloned();
    let previous = matching.last().cloned();
    Ok((previous, baseline))
}

fn load_reports_at(root: &Path, profile: Profile) -> Result<Vec<(String, ScanReport)>> {
    let dir = root.join(profile.as_str());
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(&dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    entries.sort();

    let mut out = Vec::new();
    for path in entries {
        let id = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        if let Ok(bytes) = fs::read(&path)
            && let Ok(report) = serde_json::from_slice::<ScanReport>(&bytes)
        {
            out.push((id, report));
        }
    }
    Ok(out)
}

fn prune_old(dir: &Path, keep: usize) {
    let Ok(read) = fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<PathBuf> = read
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    if files.len() <= keep {
        return;
    }
    files.sort();
    for stale in files.iter().take(files.len() - keep) {
        let _ = fs::remove_file(stale);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_kit_core::{Domain, Finding, Severity};

    /// Entries recorded before the `jiff` migration store `+00:00` offsets while current output
    /// uses `Z`. They denote the same instant, so the drift filter must treat them as equal;
    /// otherwise the first scan after an upgrade reports every stored finding as new.
    #[test]
    fn same_instant_accepts_legacy_offset_and_current_zulu() {
        let recorded: Timestamp = "2026-12-11T10:18:30Z".parse().unwrap();
        assert!(is_same_instant(recorded, "2026-12-11T10:18:30Z"));
        assert!(is_same_instant(recorded, "2026-12-11T10:18:30+00:00"));
        assert!(!is_same_instant(recorded, "2026-12-11T10:18:31Z"));
        // Unparseable input is reported as different so the record is kept as a baseline.
        assert!(!is_same_instant(recorded, "not-a-timestamp"));
    }

    #[test]
    fn records_scrubs_and_returns_baseline_and_previous() {
        let root = std::env::temp_dir().join(format!(
            "sec-kit-history-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&root);

        let mut first = ScanReport::new(Profile::Pro, "repo:/Users/alice/app");
        first.push(
            Finding::new(
                "SECRET-001",
                "Leak",
                Severity::Critical,
                Domain::SecretsAtRest,
            )
            .with_technical_detail("api_key=sk-proj-abcdefghijklmnopqrstuvwxyz"),
        );
        let p1 = record_scan_at(&root, &first).unwrap();
        assert_eq!(p1.grade, "F");
        assert!(!p1.target.contains("alice"));

        let mut second = ScanReport::new(Profile::Pro, "repo:/Users/alice/app");
        second.generated_at = first
            .generated_at
            .checked_add(jiff::SignedDuration::from_secs(5))
            .unwrap();
        let p2 = record_scan_at(&root, &second).unwrap();
        assert_eq!(p2.grade, "A");

        let points = load_points_at(&root, Profile::Pro).unwrap();
        assert_eq!(points.len(), 2);
        assert_eq!(points[0].grade, "F");
        assert_eq!(points[1].grade, "A");

        let (prev, base) =
            load_previous_and_baseline_at(&root, Profile::Pro, Some(&p2.generated_at)).unwrap();
        assert_eq!(prev.unwrap().findings.len(), 1);
        assert_eq!(base.unwrap().findings.len(), 1);

        // Target-aware lookup ignores unrelated targets (e.g. host-only recheck vs repo scan).
        let (prev_host, base_host) = load_previous_and_baseline_for_target_at(
            &root,
            Profile::Pro,
            "host:macos",
            Some(&p2.generated_at),
        )
        .unwrap();
        assert!(prev_host.is_none());
        assert!(base_host.is_none());

        let (prev_repo, base_repo) = load_previous_and_baseline_for_target_at(
            &root,
            Profile::Pro,
            &p2.target,
            Some(&p2.generated_at),
        )
        .unwrap();
        assert_eq!(prev_repo.unwrap().findings.len(), 1);
        assert_eq!(base_repo.unwrap().findings.len(), 1);

        // Explicit snapshot ID lookup loads the exact report and refuses traversal.
        let exact = load_report_by_id_at(&root, Profile::Pro, &p1.id)
            .unwrap()
            .expect("snapshot p1 should load");
        assert_eq!(exact.findings.len(), 1);
        assert!(
            load_report_by_id_at(&root, Profile::Pro, "../pro/secret")
                .unwrap()
                .is_none()
        );
        assert!(
            load_report_by_id_at(&root, Profile::Pro, "does-not-exist")
                .unwrap()
                .is_none()
        );

        let _ = fs::remove_dir_all(&root);
    }
}
