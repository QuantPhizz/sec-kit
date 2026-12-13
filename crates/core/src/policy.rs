//! Audited policy baselines and expiring risk-acceptance waivers (`.sec-kit.toml`).
//!
//! Design invariants:
//! * Dependency-free TOML subset parser (`[[waiver]]` array-of-tables blocks).
//! * Every waiver requires `rule_id`, `reason`, `owner`, and `expires_on` (`YYYY-MM-DD`).
//! * Expired waivers never silence findings and emit an active `POLICY-001` finding.
//! * Waived findings are moved into `ScanReport.waived` (never silently dropped) and
//!   scrubbed through the core redaction boundary.

use std::path::Path;

use jiff::{Timestamp, civil::Date};
use serde::{Deserialize, Serialize};

use crate::finding::{Domain, Finding, Severity};
use crate::profile::Profile;
use crate::redact::scrub;
use crate::report::ScanReport;

/// Default policy filename discovered at a repository root.
pub const POLICY_FILENAME: &str = ".sec-kit.toml";

/// A single expiring risk acceptance declared in `.sec-kit.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Waiver {
    /// Rule identifier (e.g., `NET-002`, `PERSIST-002`, `CODE-002`).
    pub rule_id: String,
    /// Optional wildcard glob (`*`, `?`) matched against finding location/title/detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location_glob: Option<String>,
    /// Human rationale recorded in JSON/SARIF/PDF audit trails.
    pub reason: String,
    /// Responsible team or owner handle.
    pub owner: String,
    /// ISO-8601 calendar date (`YYYY-MM-DD`) after which the waiver expires.
    pub expires_on: String,
}

impl Waiver {
    /// Validate required fields and ISO-8601 expiry date.
    pub fn validate(&self) -> Result<Date, String> {
        if self.rule_id.trim().is_empty() {
            return Err("waiver `rule_id` must not be empty".to_owned());
        }
        if self.reason.trim().is_empty() {
            return Err(format!("waiver for `{}` requires a `reason`", self.rule_id));
        }
        if self.owner.trim().is_empty() {
            return Err(format!("waiver for `{}` requires an `owner`", self.rule_id));
        }
        Date::strptime("%Y-%m-%d", self.expires_on.trim()).map_err(|_| {
            format!(
                "waiver for `{}` has invalid `expires_on` date `{}` (expected YYYY-MM-DD)",
                self.rule_id, self.expires_on
            )
        })
    }

    /// True when this waiver matches `finding` (ignoring expiry).
    pub fn matches(&self, finding: &Finding) -> bool {
        if !finding.rule_id.eq_ignore_ascii_case(self.rule_id.trim()) {
            return false;
        }
        let Some(glob) = self.location_glob.as_deref().map(str::trim) else {
            return true;
        };
        if glob.is_empty() || glob == "*" {
            return true;
        }
        if let Some(location) = finding.location.as_deref()
            && wildcard_match(glob, location)
        {
            return true;
        }
        wildcard_match(glob, &finding.title) || wildcard_match(glob, &finding.technical_detail)
    }
}

/// A finding moved out of active alerts because an unexpired waiver matched it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaivedFinding {
    pub finding: Finding,
    pub reason: String,
    pub owner: String,
    pub expires_on: String,
}

impl WaivedFinding {
    /// Apply the core redaction boundary to every externally visible field.
    pub fn sanitized(&self) -> Self {
        Self {
            finding: self.finding.sanitized(),
            reason: scrub(&self.reason).text,
            owner: scrub(&self.owner).text,
            expires_on: self.expires_on.clone(),
        }
    }
}

/// The `[policy]` table.
///
/// `default_waiver_days` is capped at one year so a waiver can never become a
/// permanent silent exemption.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_on: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_waiver_days: Option<u16>,
}

/// One `[[rule_override]]` entry.
///
/// **Hard invariant:** `POLICY-001` (the expired-waiver alarm) can never be
/// disabled or downgraded below `Medium`. An override that attempts it is
/// rejected at parse time rather than silently corrected, so a policy author
/// sees the mistake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleOverride {
    pub rule_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(default)]
    pub enabled: bool,
}

impl RuleOverride {
    /// The rule id this override guards against being weakened.
    pub const PROTECTED_RULE: &'static str = "POLICY-001";

    fn validate(&self) -> Result<(), String> {
        if !self
            .rule_id
            .trim()
            .eq_ignore_ascii_case(Self::PROTECTED_RULE)
        {
            if self.severity.is_some()
                && Severity::parse_lenient(self.severity.as_deref()).is_none()
            {
                return Err(format!(
                    "rule_override for {} has an unknown severity `{}`",
                    self.rule_id,
                    self.severity.as_deref().unwrap_or("")
                ));
            }
            return Ok(());
        }
        if !self.enabled {
            return Err(
                "POLICY-001 cannot be disabled: expired-waiver alarms must always surface"
                    .to_owned(),
            );
        }
        // `Severity` orders least-to-most severe (Info < Low < Medium < High <
        // Critical), so a downgrade is strictly *less* than Medium.
        if let Some(severity) = self.severity.as_deref()
            && let Some(parsed) = Severity::parse_lenient(Some(severity))
            && parsed < Severity::Medium
        {
            return Err(format!(
                "POLICY-001 cannot be downgraded below Medium (got `{severity}`)"
            ));
        }
        Ok(())
    }
}

/// Parsed `.sec-kit.toml` policy configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default)]
    pub waivers: Vec<Waiver>,
    #[serde(default)]
    pub policy: PolicySettings,
    #[serde(default)]
    pub rule_overrides: Vec<RuleOverride>,
}

/// Summary returned by [`PolicyConfig::apply`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PolicyApplyOutcome {
    pub waived_count: usize,
    pub expired_waivers: usize,
}

impl PolicyConfig {
    /// Parse the minimal `.sec-kit.toml` subset (`[[waiver]]` blocks).
    pub fn parse_toml(text: &str) -> Result<Self, String> {
        let mut waivers: Vec<Waiver> = Vec::new();
        let mut current: Option<PartialWaiver> = None;
        let mut settings = PolicySettings::default();
        let mut overrides: Vec<RuleOverride> = Vec::new();
        let mut partial_override: Option<RuleOverride> = None;
        // Section currently being read: "waiver", "policy", "override", or "".
        let mut section = String::new();

        for (idx, raw_line) in text.lines().enumerate() {
            let line_no = idx + 1;
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line == "[[waiver]]" || line == "[[waivers]]" {
                if let Some(pending) = current.take() {
                    waivers.push(pending.finish(line_no)?);
                }
                if let Some(done) = partial_override.take() {
                    done.validate()?;
                    overrides.push(done);
                }
                section = "waiver".to_owned();
                current = Some(PartialWaiver::default());
                continue;
            }
            if line == "[[rule_override]]" || line == "[[rule_overrides]]" {
                if let Some(pending) = current.take() {
                    waivers.push(pending.finish(line_no)?);
                }
                if let Some(done) = partial_override.take() {
                    done.validate()?;
                    overrides.push(done);
                }
                section = "override".to_owned();
                partial_override = Some(RuleOverride {
                    rule_id: String::new(),
                    severity: None,
                    enabled: true,
                });
                continue;
            }
            if line == "[policy]" {
                if let Some(pending) = current.take() {
                    waivers.push(pending.finish(line_no)?);
                }
                if let Some(done) = partial_override.take() {
                    done.validate()?;
                    overrides.push(done);
                }
                section = "policy".to_owned();
                continue;
            }
            // Unknown table: flush whatever is open and ignore it.
            if line.starts_with('[') && line.ends_with(']') {
                if let Some(pending) = current.take() {
                    waivers.push(pending.finish(line_no)?);
                }
                continue;
            }

            let Some((raw_key, raw_value)) = line.split_once('=') else {
                return Err(format!("line {line_no}: expected `key = value`"));
            };
            let key = raw_key.trim();
            let value = unquote_toml_string(raw_value.trim());

            // `[policy]` and `[[rule_override]]` keys are dispatched by section,
            // so a waiver block is never populated from the wrong table.
            match section.as_str() {
                "policy" => {
                    match key {
                        "fail_on" => {
                            if Severity::parse_lenient(Some(&value)).is_none() {
                                return Err(format!(
                                    "line {line_no}: fail_on `{value}` is not a known severity"
                                ));
                            }
                            settings.fail_on = Some(value);
                        }
                        "default_waiver_days" => {
                            let days: u16 = value.parse().map_err(|_| {
                                format!("line {line_no}: default_waiver_days must be an integer")
                            })?;
                            if !(1..=365).contains(&days) {
                                return Err(format!(
                                    "line {line_no}: default_waiver_days must be 1-365 (got {days})"
                                ));
                            }
                            settings.default_waiver_days = Some(days);
                        }
                        _ => {}
                    }
                    continue;
                }
                "override" => {
                    let Some(pending) = partial_override.as_mut() else {
                        continue;
                    };
                    match key {
                        "rule_id" => pending.rule_id = value,
                        "severity" => pending.severity = Some(value),
                        "enabled" => {
                            pending.enabled = !value.eq_ignore_ascii_case("false") && value != "0";
                        }
                        _ => {}
                    }
                    continue;
                }
                _ => {}
            }

            let Some(ref mut pending) = current else {
                // Ignore unknown top-level keys for forward compatibility.
                continue;
            };
            match key {
                "rule_id" => pending.rule_id = Some(value),
                "location_glob" | "location" | "path" => {
                    if !value.trim().is_empty() {
                        pending.location_glob = Some(value);
                    }
                }
                "reason" => pending.reason = Some(value),
                "owner" => pending.owner = Some(value),
                "expires_on" | "expires" => pending.expires_on = Some(value),
                _ => {}
            }
        }

        if let Some(pending) = current.take() {
            waivers.push(pending.finish(text.lines().count().max(1))?);
        }

        if let Some(done) = partial_override.take() {
            done.validate()?;
            overrides.push(done);
        }
        Ok(Self {
            waivers,
            policy: settings,
            rule_overrides: overrides,
        })
    }

    /// Load and validate a policy file from disk.
    pub fn load_from_file(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("cannot read policy {}: {error}", path.display()))?;
        Self::parse_toml(&text).map_err(|error| format!("{}: {error}", path.display()))
    }

    /// Discover `<dir>/.sec-kit.toml` if it exists as a regular file.
    pub fn discover(dir: &Path) -> Result<Option<Self>, String> {
        let candidate = dir.join(POLICY_FILENAME);
        if !candidate.is_file() {
            return Ok(None);
        }
        Self::load_from_file(&candidate).map(Some)
    }

    /// Apply this policy against `report` using today's UTC date.
    pub fn apply_today(&self, report: &mut ScanReport) -> PolicyApplyOutcome {
        self.apply(
            report,
            Timestamp::now()
                .to_zoned_datetime(jiff::tz::TimeZone::UTC)
                .date(),
        )
    }

    /// Apply this policy against `report` using an explicit `today` date (deterministic tests).
    pub fn apply(&self, report: &mut ScanReport, today: Date) -> PolicyApplyOutcome {
        // Rule overrides first: a disabled rule stops producing actionable
        // findings, and a severity override retags before waiver matching so a
        // policy author can waive at the effective severity.
        for rule_override in &self.rule_overrides {
            if rule_override
                .rule_id
                .trim()
                .eq_ignore_ascii_case(RuleOverride::PROTECTED_RULE)
            {
                continue; // validated at parse time; never weaken the alarm
            }
            let target_severity = Severity::parse_lenient(rule_override.severity.as_deref());
            report.findings.retain_mut(|finding| {
                if !finding
                    .rule_id
                    .eq_ignore_ascii_case(rule_override.rule_id.trim())
                {
                    return true;
                }
                if !rule_override.enabled {
                    return false;
                }
                if let Some(severity) = target_severity {
                    finding.severity = severity;
                }
                true
            });
        }

        let mut active: Vec<&Waiver> = Vec::new();
        let mut expired: Vec<&Waiver> = Vec::new();

        for waiver in &self.waivers {
            match waiver.validate() {
                Ok(expiry) if expiry >= today => active.push(waiver),
                Ok(_) => expired.push(waiver),
                Err(_) => {}
            }
        }

        let mut remaining: Vec<Finding> = Vec::with_capacity(report.findings.len());
        let mut waived_count = 0usize;

        for finding in std::mem::take(&mut report.findings) {
            if let Some(matched) = active.iter().find(|w| w.matches(&finding)) {
                waived_count += 1;
                report.waived.push(WaivedFinding {
                    finding,
                    reason: matched.reason.clone(),
                    owner: matched.owner.clone(),
                    expires_on: matched.expires_on.clone(),
                });
            } else {
                remaining.push(finding);
            }
        }

        report.findings = remaining;

        for waiver in &expired {
            let scope = waiver
                .location_glob
                .as_deref()
                .map(|g| format!(" (scope: {g})"))
                .unwrap_or_default();
            report.findings.push(
                Finding::new(
                    "POLICY-001",
                    "Security waiver has expired",
                    Severity::Medium,
                    Domain::OsHygiene,
                )
                .with_min_profile(Profile::Starter)
                .with_plain_summary(
                    "A previously accepted risk waiver passed its expiry date, so the underlying rule is active again until remediated or re-approved.",
                )
                .with_technical_detail(format!(
                    "expired waiver for {}{scope}: owner={}, expired={}, reason=\"{}\"",
                    waiver.rule_id, waiver.owner, waiver.expires_on, waiver.reason
                ))
                .with_location(POLICY_FILENAME)
                .with_remediation(
                    "Fix the underlying finding and delete the expired [[waiver]] block, or renew expires_on with fresh owner sign-off.",
                )
                .with_compliance_tag("SOC2-CC6.1"),
            );
        }

        report.sort();
        PolicyApplyOutcome {
            waived_count,
            expired_waivers: expired.len(),
        }
    }

    /// Append a validated `[[waiver]]` entry to an existing `.sec-kit.toml` document.
    pub fn append_waiver_toml(existing: &str, waiver: &Waiver) -> Result<String, String> {
        waiver.validate()?;
        let mut out = existing.to_owned();
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str("[[waiver]]\n");
        out.push_str(&format!(
            "rule_id = \"{}\"\n",
            escape_toml(waiver.rule_id.trim())
        ));
        if let Some(glob) = waiver.location_glob.as_deref().map(str::trim)
            && !glob.is_empty()
        {
            out.push_str(&format!("location_glob = \"{}\"\n", escape_toml(glob)));
        }
        out.push_str(&format!(
            "reason = \"{}\"\n",
            escape_toml(waiver.reason.trim())
        ));
        out.push_str(&format!(
            "owner = \"{}\"\n",
            escape_toml(waiver.owner.trim())
        ));
        out.push_str(&format!(
            "expires_on = \"{}\"\n",
            escape_toml(waiver.expires_on.trim())
        ));
        Ok(out)
    }
}

#[derive(Default)]
struct PartialWaiver {
    rule_id: Option<String>,
    location_glob: Option<String>,
    reason: Option<String>,
    owner: Option<String>,
    expires_on: Option<String>,
}

impl PartialWaiver {
    fn finish(self, line_no: usize) -> Result<Waiver, String> {
        let waiver = Waiver {
            rule_id: self
                .rule_id
                .ok_or_else(|| format!("line {line_no}: [[waiver]] missing `rule_id`"))?,
            location_glob: self.location_glob,
            reason: self
                .reason
                .ok_or_else(|| format!("line {line_no}: [[waiver]] missing `reason`"))?,
            owner: self
                .owner
                .ok_or_else(|| format!("line {line_no}: [[waiver]] missing `owner`"))?,
            expires_on: self
                .expires_on
                .ok_or_else(|| format!("line {line_no}: [[waiver]] missing `expires_on`"))?,
        };
        waiver.validate()?;
        Ok(waiver)
    }
}

fn escape_toml(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
        .replace('\r', "")
}

fn unquote_toml_string(raw: &str) -> String {
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        let inner = &raw[1..raw.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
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
        return out;
    }
    if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        return raw[1..raw.len() - 1].to_owned();
    }
    raw.to_owned()
}

fn strip_toml_comment(line: &str) -> &str {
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

/// Case-insensitive glob matcher supporting `*` and `?` (linear-time backtracking).
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(star) = star_idx {
            pi = star + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
# Team risk acceptances
[[waiver]]
rule_id = "NET-002"
location_glob = "*rapportd*"
reason = "Apple Continuity listener required for Handoff #ops"
owner = "security-team"
expires_on = "2027-06-01"

[[waiver]]
rule_id = "CODE-002"
location_glob = "legacy/*.js"
reason = "Scheduled for rewrite"
owner = "alice"
expires_on = "2025-01-15"
"#;

    #[test]
    fn parses_valid_policy_with_comments_and_quotes() {
        let policy = PolicyConfig::parse_toml(SAMPLE).unwrap();
        assert_eq!(policy.waivers.len(), 2);
        assert_eq!(policy.waivers[0].rule_id, "NET-002");
        assert!(policy.waivers[0].reason.contains("#ops"));
        assert_eq!(
            policy.waivers[1].location_glob.as_deref(),
            Some("legacy/*.js")
        );
    }

    #[test]
    fn rejects_invalid_expiry_date() {
        let bad = r#"
[[waiver]]
rule_id = "NET-002"
reason = "needed"
owner = "bob"
expires_on = "not-a-date"
"#;
        assert!(PolicyConfig::parse_toml(bad).is_err());
    }

    #[test]
    fn active_waiver_moves_finding_and_expired_emits_policy_001() {
        let policy = PolicyConfig::parse_toml(SAMPLE).unwrap();
        let mut report = ScanReport::new(Profile::Pro, "repo:/work/app");
        report.push(
            Finding::named("NET-002", "Local port listener", Severity::Low)
                .with_technical_detail("rapportd listening on *:54321"),
        );
        report.push(
            Finding::named("CODE-002", "Weak PRNG", Severity::Medium)
                .with_location("legacy/token.js:12"),
        );

        let today = Date::new(2026, 12, 7).unwrap();
        let outcome = policy.apply(&mut report, today);

        assert_eq!(outcome.waived_count, 1);
        assert_eq!(outcome.expired_waivers, 1);
        assert_eq!(report.waived.len(), 1);
        assert_eq!(report.waived[0].finding.rule_id, "NET-002");
        // Expired CODE-002 stays active and POLICY-001 is emitted.
        let active_ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(active_ids.contains(&"CODE-002"));
        assert!(active_ids.contains(&"POLICY-001"));
        assert!(!active_ids.contains(&"NET-002"));
    }

    #[test]
    fn append_waiver_round_trips() {
        let w = Waiver {
            rule_id: "PERSIST-002".to_owned(),
            location_glob: Some("*ScreenConnect*".to_owned()),
            reason: "Managed IT helpdesk tool".to_owned(),
            owner: "it-ops".to_owned(),
            expires_on: "2027-01-01".to_owned(),
        };
        let toml = PolicyConfig::append_waiver_toml("", &w).unwrap();
        let parsed = PolicyConfig::parse_toml(&toml).unwrap();
        assert_eq!(parsed.waivers, vec![w]);
    }
}
