use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::SCHEMA_VERSION;
use crate::finding::{Finding, Severity};
use crate::policy::WaivedFinding;
use crate::profile::Profile;

/// Engine identity embedded in every report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolInfo {
    pub name: String,
    pub version: String,
}

impl Default for ToolInfo {
    fn default() -> Self {
        Self {
            name: "sec-kit".to_owned(),
            version: crate::VERSION.to_owned(),
        }
    }
}

/// Aggregated severity counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

impl SeverityCounts {
    pub fn total(&self) -> usize {
        self.critical + self.high + self.medium + self.low + self.info
    }

    pub fn record(&mut self, severity: Severity) {
        match severity {
            Severity::Critical => self.critical += 1,
            Severity::High => self.high += 1,
            Severity::Medium => self.medium += 1,
            Severity::Low => self.low += 1,
            Severity::Info => self.info += 1,
        }
    }
}

/// Machine-readable scan result. `findings` and `errors` are untrusted until
/// [`ScanReport::sanitized`] is called.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: String,
    pub tool: ToolInfo,
    pub profile: Profile,
    pub target: String,
    pub generated_at: Timestamp,
    pub duration_ms: u64,
    pub checks_run: usize,
    pub checks_skipped: usize,
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waived: Vec<WaivedFinding>,
    #[serde(default)]
    pub errors: Vec<String>,
}

impl ScanReport {
    pub fn new(profile: Profile, target: impl Into<String>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION.to_owned(),
            tool: ToolInfo::default(),
            profile,
            target: target.into(),
            generated_at: Timestamp::now(),
            duration_ms: 0,
            checks_run: 0,
            checks_skipped: 0,
            findings: Vec::new(),
            waived: Vec::new(),
            errors: Vec::new(),
        }
    }

    pub fn push(&mut self, finding: Finding) {
        self.findings.push(finding);
    }

    pub fn extend(&mut self, findings: impl IntoIterator<Item = Finding>) {
        self.findings.extend(findings);
    }

    pub fn push_error(&mut self, error: impl Into<String>) {
        self.errors.push(error.into());
    }

    /// Sort by severity (highest first), then rule id, then location for stable output.
    pub fn sort(&mut self) {
        self.findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.rule_id.cmp(&b.rule_id))
                .then_with(|| a.location.cmp(&b.location))
        });
    }

    pub fn counts(&self) -> SeverityCounts {
        let mut counts = SeverityCounts::default();
        for finding in &self.findings {
            counts.record(finding.severity);
        }
        counts
    }

    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|finding| finding.severity).max()
    }

    pub fn has_at_or_above(&self, severity: Severity) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.severity >= severity)
    }

    /// Apply the redaction boundary to every externally visible string.
    pub fn sanitized(&self) -> ScanReport {
        let mut clean = self.clone();
        clean.target = crate::redact::scrub(&self.target).text;
        clean.findings = self.findings.iter().map(Finding::sanitized).collect();
        clean.waived = self.waived.iter().map(WaivedFinding::sanitized).collect();
        clean.errors = self
            .errors
            .iter()
            .map(|error| crate::redact::scrub(error).text)
            .collect();
        clean
    }

    pub fn redacted_findings(&self) -> usize {
        self.findings
            .iter()
            .map(Finding::sanitized)
            .filter(|finding| finding.redacted)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Domain;

    fn finding(id: &str, severity: Severity) -> Finding {
        Finding::new(id, "title", severity, Domain::EdgeAndTls).with_plain_summary("summary")
    }

    #[test]
    fn sorting_is_severity_descending_then_id() {
        let mut report = ScanReport::new(Profile::Pro, "example.com");
        report.push(finding("B-002", Severity::Low));
        report.push(finding("A-001", Severity::Critical));
        report.push(finding("C-003", Severity::High));
        report.sort();

        let ids: Vec<_> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(ids, ["A-001", "C-003", "B-002"]);
    }

    #[test]
    fn counts_and_thresholds() {
        let mut report = ScanReport::new(Profile::Starter, "host");
        report.push(finding("X-1", Severity::High));
        report.push(finding("X-2", Severity::Info));
        let counts = report.counts();
        assert_eq!(counts.total(), 2);
        assert_eq!(counts.high, 1);
        assert!(report.has_at_or_above(Severity::High));
        assert!(!report.has_at_or_above(Severity::Critical));
        assert_eq!(report.max_severity(), Some(Severity::High));
    }

    #[test]
    fn sanitized_report_scrubs_target_paths() {
        let report = ScanReport::new(Profile::Starter, "/Users/alice/projects/client");
        let clean = report.sanitized();
        assert_eq!(clean.target, "/Users/<user>/projects/client");
    }

    #[test]
    fn sanitized_report_scrubs_errors_and_findings() {
        let mut report = ScanReport::new(Profile::Family, "host");
        report.push(
            finding("S-1", Severity::Critical)
                .with_technical_detail("token=ghp_abcdefghijklmnopqrstuvwxyz0123"),
        );
        report.push_error("failed to read /Users/alice/.ssh/id_ed25519");

        let clean = report.sanitized();
        let json = serde_json::to_string(&clean).unwrap();
        assert!(!json.contains("ghp_"));
        assert!(!json.contains("alice"));
    }

    /// The report timestamp is part of the on-disk schema and of every stored baseline, so its wire
    /// format is pinned. `chrono` emitted RFC 3339 with a `Z` suffix; history and drift comparison
    /// read these values back, so a format change would silently invalidate existing baselines.
    #[test]
    fn generated_at_wire_format_is_stable() {
        let ts: Timestamp = "2026-12-11T10:18:30Z".parse().unwrap();
        assert_eq!(
            serde_json::to_string(&ts).unwrap(),
            "\"2026-12-11T10:18:30Z\""
        );

        // Reports written before the migration used a numeric offset for the same instant. They
        // must still deserialize to the same value, or old baselines stop comparing equal.
        let legacy: Timestamp = "2026-12-11T10:18:30+00:00".parse().unwrap();
        assert_eq!(legacy, ts);
    }
}
