//! Baseline drift diffs (Spec 04 §5.2).

use sec_kit_core::{Domain, Finding, ScanReport, Severity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Logical scope category of a finding or target segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeKind {
    Host,
    AiStack,
    Repo,
    Domain,
}

/// Parse a composite `ScanReport::target` (e.g. `"host:macos,ai-stack:global,repo:/w"`)
/// into normalized target segments, stripping any legacy surface suffix such as ` [desktop]`.
fn target_segments(target: &str) -> Vec<String> {
    let cleaned = match target.rsplit_once(" [") {
        Some((prefix, suffix)) if suffix.ends_with(']') => prefix,
        _ => target,
    };
    cleaned
        .split(',')
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .map(|segment| segment.replace('\\', "/"))
        .collect()
}

fn segment_kind(segment: &str) -> ScopeKind {
    let lower = segment.to_ascii_lowercase();
    if lower.starts_with("host:") {
        ScopeKind::Host
    } else if lower.starts_with("ai-stack:") {
        ScopeKind::AiStack
    } else if lower.starts_with("domain:") {
        ScopeKind::Domain
    } else {
        ScopeKind::Repo
    }
}

fn finding_scope_kind(finding: &Finding) -> ScopeKind {
    let rule = finding.rule_id.as_str();
    let loc_lower = finding
        .location
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();

    if loc_lower.starts_with("domain:")
        || rule.starts_with("DNS-")
        || rule.starts_with("EDGE-")
        || matches!(rule, "PQ-002" | "PQ-003" | "PQ-004" | "PQ-005" | "PQ-006")
    {
        return ScopeKind::Domain;
    }

    if rule == "MCP-012" {
        return ScopeKind::Host;
    }

    if finding.domain == Domain::AiAndMcp || rule.starts_with("MCP-") {
        return ScopeKind::AiStack;
    }

    if rule.starts_with("OS-")
        || rule.starts_with("PERSIST-")
        || rule.starts_with("EXT-")
        || rule.starts_with("PRIV-")
        || matches!(rule, "NET-001" | "PQ-001" | "SECRET-002")
    {
        return ScopeKind::Host;
    }

    if rule == "NET-002" {
        // Repo-level `NET-002` findings carry a file path with line suffix (`src/app.ts:12`),
        // whereas host-level `NET-002` listeners refer to local daemons/ports.
        let looks_like_repo_file = finding
            .location
            .as_deref()
            .is_some_and(|loc| loc.starts_with("repo:") || loc.contains('/') && loc.contains(':'));
        if !looks_like_repo_file {
            return ScopeKind::Host;
        }
    }

    ScopeKind::Repo
}

/// Resolve the specific target segment that owns `finding` inside a possibly
/// composite `report_target` (e.g. `"host:macos,ai-stack:global"`).
///
/// Decoupling a finding's scope from unrelated sibling segments ensures that
/// comparing `"host:macos"` against `"host:macos,ai-stack:global"` still matches
/// every host finding instead of invalidating all fingerprints.
fn scope_for_finding(finding: &Finding, report_target: &str) -> String {
    let segments = target_segments(report_target);
    if segments.len() <= 1 {
        return segments
            .into_iter()
            .next()
            .unwrap_or_else(|| report_target.to_owned());
    }
    let kind = finding_scope_kind(finding);
    if kind == ScopeKind::Domain
        && let Some(loc) = finding.location.as_deref()
    {
        let loc_lower = loc.to_ascii_lowercase();
        if let Some(matched) = segments
            .iter()
            .find(|seg| seg.to_ascii_lowercase() == loc_lower)
        {
            return matched.clone();
        }
    }
    if let Some(matched) = segments.iter().find(|seg| segment_kind(seg) == kind) {
        return matched.clone();
    }
    if kind == ScopeKind::AiStack
        && let Some(repo) = segments
            .iter()
            .find(|seg| segment_kind(seg) == ScopeKind::Repo)
    {
        return repo.clone();
    }
    segments.join(",")
}

/// True when `current_target` actually scanned the scope that produced `finding`.
///
/// Prevents a narrower scan (such as a `host:macos` re-check) from falsely
/// certifying findings from unscanned scopes (`ai-stack:global`, `repo:...`,
/// `domain:...`) as "Resolved".
fn scope_covered_by_target(finding: &Finding, baseline_target: &str, current_target: &str) -> bool {
    let current_segments = target_segments(current_target);
    let baseline_segments = target_segments(baseline_target);
    if current_segments.is_empty() || baseline_segments.is_empty() {
        return true;
    }
    let kind = finding_scope_kind(finding);
    match kind {
        ScopeKind::Host => {
            let current_has_host = current_segments
                .iter()
                .any(|seg| segment_kind(seg) == ScopeKind::Host);
            let baseline_has_host = baseline_segments
                .iter()
                .any(|seg| segment_kind(seg) == ScopeKind::Host);
            current_has_host || !baseline_has_host
        }
        ScopeKind::AiStack => {
            // AI-stack findings are scanned whenever `ai-stack:` or `repo:` is in the target.
            current_segments
                .iter()
                .any(|seg| matches!(segment_kind(seg), ScopeKind::AiStack | ScopeKind::Repo))
        }
        ScopeKind::Repo => {
            // Only consider a repo finding covered if the current scan audited a repo.
            current_segments
                .iter()
                .any(|seg| segment_kind(seg) == ScopeKind::Repo)
        }
        ScopeKind::Domain => {
            // For domain findings, the current scan must include a domain probe.
            // If both targets carry explicit `domain:` tags, also check whether this
            // finding's host is covered unless it's a single-target legacy report.
            let current_domains: Vec<String> = current_segments
                .iter()
                .filter(|seg| segment_kind(seg) == ScopeKind::Domain)
                .map(|seg| seg.to_ascii_lowercase())
                .collect();
            if current_domains.is_empty() {
                return !baseline_segments
                    .iter()
                    .any(|seg| segment_kind(seg) == ScopeKind::Domain);
            }
            if let Some(loc) = finding.location.as_deref() {
                let loc_lower = loc.to_ascii_lowercase();
                if loc_lower.starts_with("domain:") {
                    return current_domains.contains(&loc_lower);
                }
            }
            true
        }
    }
}

/// Stable fingerprint: `SHA-256(rule_id | finding_scope | normalized_location)`.
pub fn fingerprint(finding: &Finding, target: &str) -> String {
    let scope = scope_for_finding(finding, target);
    let mut hasher = Sha256::new();
    hasher.update(finding.rule_id.as_bytes());
    hasher.update(b"|");
    hasher.update(scope.as_bytes());
    hasher.update(b"|");
    hasher.update(normalize_location(finding.location.as_deref()).as_bytes());
    hex::encode(hasher.finalize())
}

/// Secondary fallback key `(rule_id, scope, title)` used only when a legacy
/// baseline recorded `location = None` and a newer version populated `location`
/// for the exact same finding (avoiding spurious resolved+new pairs on upgrade).
fn legacy_fallback_key(finding: &Finding, target: &str) -> (String, String, String) {
    (
        finding.rule_id.clone(),
        scope_for_finding(finding, target),
        finding.title.clone(),
    )
}

/// Baseline drift result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriftReport {
    pub new_findings: Vec<Finding>,
    pub resolved_findings: Vec<Finding>,
    pub unchanged_findings: Vec<Finding>,
    /// Baseline findings whose target scope (e.g. `ai-stack`, `repo`, `domain`)
    /// was NOT scanned in the current run. Never certified as resolved.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unscanned_findings: Vec<Finding>,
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

    /// True when the baseline included scopes not re-checked in the current scan.
    pub fn has_scope_mismatch(&self) -> bool {
        !self.unscanned_findings.is_empty()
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

    let mut matched_baseline = vec![false; baseline_keys.len()];
    let mut matched_current = vec![false; current_keys.len()];
    let mut new_findings = Vec::new();
    let mut unchanged_findings = Vec::new();

    // Pass 1: exact fingerprint matches `(rule_id, scope, normalized_location)`.
    for (ci, (key, finding)) in current_keys.iter().enumerate() {
        if let Some((bi, (_, previous))) = baseline_keys
            .iter()
            .enumerate()
            .find(|(bi, (other, _))| !matched_baseline[*bi] && other == key)
        {
            matched_baseline[bi] = true;
            matched_current[ci] = true;
            if finding.severity > previous.severity {
                new_findings.push((*finding).clone());
            } else {
                unchanged_findings.push((*finding).clone());
            }
        }
    }

    // Pass 2: schema-upgrade compatibility when one side lacked `location`
    // (e.g. older baseline saved `location: None`, newer release populates it).
    for (ci, (_, finding)) in current_keys.iter().enumerate() {
        if matched_current[ci] {
            continue;
        }
        let cur_fallback = legacy_fallback_key(finding, &current.target);
        if let Some((bi, (_, previous))) =
            baseline_keys.iter().enumerate().find(|(bi, (_, prev))| {
                !matched_baseline[*bi]
                    && (prev.location.is_none() || finding.location.is_none())
                    && legacy_fallback_key(prev, &baseline.target) == cur_fallback
            })
        {
            matched_baseline[bi] = true;
            matched_current[ci] = true;
            if finding.severity > previous.severity {
                new_findings.push((*finding).clone());
            } else {
                unchanged_findings.push((*finding).clone());
            }
        }
    }

    // Unmatched current findings are genuinely new.
    for (ci, (_, finding)) in current_keys.iter().enumerate() {
        if !matched_current[ci] {
            new_findings.push((*finding).clone());
        }
    }

    // Unmatched baseline findings are resolved ONLY if their scope was actually
    // audited in the current scan AND the finding was not simply moved into an
    // active risk-acceptance waiver (`current.waived`).
    let waived_keys: Vec<(String, &Finding)> = current
        .waived
        .iter()
        .map(|w| (fingerprint(&w.finding, &current.target), &w.finding))
        .collect();

    let mut resolved_findings = Vec::new();
    let mut unscanned_findings = Vec::new();
    for (bi, (key, finding)) in baseline_keys.iter().enumerate() {
        if matched_baseline[bi] {
            continue;
        }
        let is_waived_now = waived_keys.iter().any(|(wkey, wfinding)| {
            wkey == key
                || ((finding.location.is_none() || wfinding.location.is_none())
                    && legacy_fallback_key(wfinding, &current.target)
                        == legacy_fallback_key(finding, &baseline.target))
        });
        if is_waived_now {
            continue;
        }
        if scope_covered_by_target(finding, &baseline.target, &current.target) {
            resolved_findings.push((*finding).clone());
        } else {
            unscanned_findings.push((*finding).clone());
        }
    }

    let mut report = DriftReport {
        new_findings,
        resolved_findings,
        unchanged_findings,
        unscanned_findings,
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
        .unscanned_findings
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

    #[test]
    fn host_only_recheck_does_not_falsely_resolve_ai_stack_or_duplicate_host_findings() {
        let baseline = report(
            "host:macos,ai-stack:global",
            vec![
                Finding::named("OS-002", "Firewall does not block all", Severity::Low),
                Finding::named(
                    "OS-008",
                    "Encrypted DNS (DoH) is not enabled",
                    Severity::Low,
                ),
                Finding::named(
                    "MCP-002",
                    "Claude Code hooks execute compound shell commands",
                    Severity::Medium,
                )
                .with_location("~/.claude/settings.json"),
            ],
        );
        let current = report(
            "host:macos",
            vec![
                Finding::named("OS-002", "Firewall does not block all", Severity::Low)
                    .with_location("macOS Firewall"),
                Finding::named(
                    "OS-008",
                    "Encrypted DNS (DoH) is not enabled",
                    Severity::Low,
                )
                .with_location("OS Network DNS"),
            ],
        );

        let result = drift(&current, &baseline);
        assert_eq!(
            result.resolved_findings.len(),
            0,
            "neither host nor unscanned ai-stack findings may be falsely marked resolved: {:?}",
            result.resolved_findings
        );
        assert_eq!(result.new_findings.len(), 0);
        assert_eq!(result.unchanged_findings.len(), 2);
        assert_eq!(result.unscanned_findings.len(), 1);
        assert_eq!(result.unscanned_findings[0].rule_id, "MCP-002");
        assert!(result.has_scope_mismatch());
    }

    #[test]
    fn waived_finding_is_not_certified_as_resolved() {
        let f = Finding::named(
            "OS-008",
            "Encrypted DNS (DoH) is not enabled",
            Severity::Low,
        )
        .with_location("OS Network DNS");
        let baseline = report("host:macos", vec![f.clone()]);
        let mut current = report("host:macos", Vec::new());
        current.waived.push(sec_kit_core::WaivedFinding {
            finding: f,
            reason: "Corporate VPN encrypts DNS".to_owned(),
            owner: "platform-sec".to_owned(),
            expires_on: "2027-06-01".to_owned(),
        });

        let result = drift(&current, &baseline);
        assert!(
            result.resolved_findings.is_empty(),
            "a waived risk acceptance must never be reported as resolved"
        );
    }
}
