//! Baseline drift diffs (Spec 04 §5.2).

use sec_kit_core::{Finding, ScanReport, Severity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Stable fingerprint: `SHA-256(rule_id | target | normalized_location)`.
pub fn fingerprint(finding: &Finding, target: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(finding.rule_id.as_bytes());
    hasher.update(b"|");
    hasher.update(target.as_bytes());
    hasher.update(b"|");
    hasher.update(normalize_location(finding.location.as_deref()).as_bytes());
    hex::encode(hasher.finalize())
}

/// Baseline drift result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriftReport {
    pub new_findings: Vec<Finding>,
    pub resolved_findings: Vec<Finding>,
    pub unchanged_findings: Vec<Finding>,
}

impl DriftReport {
    pub fn is_clean(&self) -> bool {
        self.new_findings.is_empty()
    }

    /// True when any regression is at or above `severity`.
    pub fn has_new_at_or_above(&self, severity: Severity) -> bool {
        self.new_findings
            .iter()
            .any(|finding| finding.severity >= severity)
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        (
            self.new_findings.len(),
            self.resolved_findings.len(),
            self.unchanged_findings.len(),
        )
    }
}

/// Compare a current report against a baseline report.
pub fn drift(current: &ScanReport, baseline: &ScanReport) -> DriftReport {
    let current_keys: Vec<(String, &Finding)> = current
        .findings
        .iter()
        .map(|finding| (fingerprint(finding, &current.target), finding))
        .collect();
    let baseline_keys: Vec<(String, &Finding)> = baseline
        .findings
        .iter()
        .map(|finding| (fingerprint(finding, &baseline.target), finding))
        .collect();

    let mut new_findings = Vec::new();
    let mut unchanged_findings = Vec::new();
    for (key, finding) in &current_keys {
        let baseline_match = baseline_keys.iter().find(|(other, _)| other == key);
        match baseline_match {
            Some((_, previous)) => {
                // A severity increase on the same finding is a regression.
                if finding.severity > previous.severity {
                    new_findings.push((*finding).clone());
                } else {
                    unchanged_findings.push((*finding).clone());
                }
            }
            None => new_findings.push((*finding).clone()),
        }
    }

    let resolved_findings: Vec<Finding> = baseline_keys
        .iter()
        .filter(|(key, _)| !current_keys.iter().any(|(other, _)| other == key))
        .map(|(_, finding)| (*finding).clone())
        .collect();

    let mut report = DriftReport {
        new_findings,
        resolved_findings,
        unchanged_findings,
    };
    report.new_findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    report
        .resolved_findings
        .sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
    report
        .unchanged_findings
        .sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
    report
}

/// Load a baseline JSON report from disk.
pub fn load_baseline(path: &std::path::Path) -> anyhow::Result<ScanReport> {
    let bytes = std::fs::read(path)
        .map_err(|error| anyhow::anyhow!("cannot read baseline {}: {error}", path.display()))?;
    let report: ScanReport = serde_json::from_slice(&bytes).map_err(|error| {
        anyhow::anyhow!("baseline {} is not a scan report: {error}", path.display())
    })?;
    Ok(report)
}

fn normalize_location(location: Option<&str>) -> String {
    let Some(location) = location else {
        return String::new();
    };
    // Strip the line suffix so a fix that shifts lines does not look like a regression.
    let lower = location.to_ascii_lowercase();
    if lower.starts_with("host:") || lower.starts_with("domain:") {
        return lower;
    }
    match location.rsplit_once(':') {
        Some((path, line)) if line.parse::<u64>().is_ok() => path.replace('\\', "/"),
        _ => location.replace('\\', "/"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_kit_core::Profile;

    fn finding(rule: &str, severity: Severity, location: &str) -> Finding {
        Finding::named(rule, "t", severity).with_location(location)
    }

    fn report(target: &str, findings: Vec<Finding>) -> ScanReport {
        let mut report = ScanReport::new(Profile::Pro, target);
        report.findings = findings;
        report
    }

    #[test]
    fn detects_new_resolved_and_unchanged() {
        let baseline = report(
            "repo:/w",
            vec![
                finding("OS-001", Severity::High, "repo:/w/a.rs:1"),
                finding("PQ-002", Severity::Medium, "domain:example.com"),
            ],
        );
        let current = report(
            "repo:/w",
            vec![
                finding("OS-001", Severity::High, "repo:/w/a.rs:99"),
                finding("MCP-001", Severity::High, "repo:/w/.cursor/mcp.json:3"),
            ],
        );

        let result = drift(&current, &baseline);
        assert_eq!(result.counts(), (1, 1, 1));
        assert_eq!(result.new_findings[0].rule_id, "MCP-001");
        assert_eq!(result.resolved_findings[0].rule_id, "PQ-002");
        assert_eq!(result.unchanged_findings[0].rule_id, "OS-001");
    }

    #[test]
    fn line_shifts_do_not_create_regressions() {
        let baseline = report(
            "repo:/w",
            vec![finding("OS-001", Severity::High, "repo:/w/a.rs:10")],
        );
        let current = report(
            "repo:/w",
            vec![finding("OS-001", Severity::High, "repo:/w/a.rs:250")],
        );
        assert!(drift(&current, &baseline).is_clean());
    }

    #[test]
    fn severity_increase_is_a_regression() {
        let baseline = report(
            "repo:/w",
            vec![finding("PQ-002", Severity::Low, "domain:x.com")],
        );
        let current = report(
            "repo:/w",
            vec![finding("PQ-002", Severity::Critical, "domain:x.com")],
        );
        let result = drift(&current, &baseline);
        assert_eq!(result.new_findings.len(), 1);
        assert!(result.has_new_at_or_above(Severity::High));
    }

    #[test]
    fn baseline_round_trips_through_json() {
        let baseline = report(
            "repo:/w",
            vec![finding("OS-001", Severity::High, "repo:/w/a.rs:1")],
        );
        let json = serde_json::to_vec(&baseline).unwrap();
        let restored: ScanReport = serde_json::from_slice(&json).unwrap();
        assert_eq!(restored.findings.len(), 1);
        assert!(drift(&baseline, &restored).is_clean());
    }

    #[test]
    fn fingerprint_ignores_line_and_target_path_separators() {
        let a = finding("OS-001", Severity::High, "repo:/w/a.rs:1");
        let b = finding("OS-001", Severity::High, "repo:/w/a.rs:500");
        assert_eq!(fingerprint(&a, "repo:/w"), fingerprint(&b, "repo:/w"));
    }

    #[test]
    fn different_targets_produce_different_fingerprints() {
        let a = finding("OS-001", Severity::High, "host:macos");
        assert_ne!(fingerprint(&a, "host:macos"), fingerprint(&a, "host:linux"));
    }

    #[test]
    fn empty_sets_are_clean() {
        let empty = report("repo:/w", Vec::new());
        assert!(drift(&empty, &empty).is_clean());
    }

    #[test]
    fn domain_findings_compare_by_hostname() {
        let baseline = report(
            "domain:a.com",
            vec![finding("DNS-001", Severity::High, "domain:a.com")],
        );
        let current = report(
            "domain:a.com",
            vec![finding("DNS-001", Severity::High, "domain:a.com")],
        );
        assert!(!drift(&current, &baseline).unchanged_findings.is_empty());
        let other = report(
            "domain:b.com",
            vec![finding("DNS-001", Severity::High, "domain:b.com")],
        );
        assert!(!drift(&other, &baseline).new_findings.is_empty());
    }
}
