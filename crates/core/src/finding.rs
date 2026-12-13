use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::profile::Profile;
use crate::redact::scrub;

/// Ordered severity. Ordering is meaningful: `Critical` is the maximum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const ALL: [Severity; 5] = [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub const fn weight(self) -> u8 {
        match self {
            Severity::Info => 0,
            Severity::Low => 1,
            Severity::Medium => 2,
            Severity::High => 3,
            Severity::Critical => 4,
        }
    }

    /// Case-insensitive parse that returns `None` for an unrecognized label.
    ///
    /// Used by policy/rule-override parsing, where an unknown severity must be a
    /// reported error rather than a silent default.
    pub fn parse_lenient(value: Option<&str>) -> Option<Self> {
        let value = value?.trim();
        Self::ALL
            .into_iter()
            .find(|severity| severity.as_str().eq_ignore_ascii_case(value))
    }

    /// SARIF level mapping.
    pub const fn sarif_level(self) -> &'static str {
        match self {
            Severity::Info => "note",
            Severity::Low => "note",
            Severity::Medium => "warning",
            Severity::High | Severity::Critical => "error",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "info" => Ok(Severity::Info),
            "low" => Ok(Severity::Low),
            "medium" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" => Ok(Severity::Critical),
            other => Err(format!("unknown severity `{other}`")),
        }
    }
}

/// Finding domain per Spec 01 §4 taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Domain {
    OsHygiene,
    Persistence,
    SecretsAtRest,
    CryptoAndPq,
    EdgeAndTls,
    AiAndMcp,
    CodeSecurity,
    FinOpsEfficiency,
}

impl Domain {
    pub const ALL: [Domain; 8] = [
        Domain::OsHygiene,
        Domain::Persistence,
        Domain::SecretsAtRest,
        Domain::CryptoAndPq,
        Domain::EdgeAndTls,
        Domain::AiAndMcp,
        Domain::CodeSecurity,
        Domain::FinOpsEfficiency,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Domain::OsHygiene => "os-hygiene",
            Domain::Persistence => "persistence",
            Domain::SecretsAtRest => "secrets-at-rest",
            Domain::CryptoAndPq => "crypto-and-pq",
            Domain::EdgeAndTls => "edge-and-tls",
            Domain::AiAndMcp => "ai-and-mcp",
            Domain::CodeSecurity => "code-security",
            Domain::FinOpsEfficiency => "finops-efficiency",
        }
    }

    /// Derive the domain from a `rule_id` prefix.
    pub fn from_rule_id(rule_id: &str) -> Option<Self> {
        let prefix = rule_id.split('-').next()?;
        Some(match prefix {
            "OS" | "NET" | "PRIV" | "POLICY" => Domain::OsHygiene,
            "PERSIST" | "EXT" => Domain::Persistence,
            "SECRET" => Domain::SecretsAtRest,
            "PQ" => Domain::CryptoAndPq,
            "EDGE" | "DNS" => Domain::EdgeAndTls,
            "MCP" | "AI" => Domain::AiAndMcp,
            "CODE" | "SUPPLY" | "INFRA" | "CI" => Domain::CodeSecurity,
            "FINOPS" => Domain::FinOpsEfficiency,
            _ => return None,
        })
    }

    pub fn from_str_opt(value: &str) -> Option<Self> {
        Domain::ALL
            .into_iter()
            .find(|domain| domain.as_str().eq_ignore_ascii_case(value.trim()))
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single audit result.
///
/// Free-text fields are untrusted until [`Finding::sanitized`] has been applied;
/// no serialization path may bypass that call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Deterministic namespace ID (`OS-001`, `PQ-002`, `MCP-001`, ...).
    pub rule_id: String,
    /// Minimum tier required to surface this finding.
    pub min_profile: Profile,
    pub severity: Severity,
    pub domain: Domain,
    pub title: String,
    /// Non-technical explanation of risk (Family Shield / AI Starter).
    pub plain_summary: String,
    /// Scrubbed technical evidence (Pro CLI / MCP / Agency).
    #[serde(default)]
    pub technical_detail: String,
    /// Scrubbed file path, domain, or service identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Actionable fix guidance.
    #[serde(default)]
    pub remediation: String,
    /// Plain-English "what happens if ignored" copy, populated centrally by
    /// [`crate::catalog`] so impact wording never duplicates across builders.
    /// `#[serde(default)]` keeps historical saved reports readable.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub blast_radius: String,
    /// True when `crates/remediate` can generate a safe patch.
    #[serde(default)]
    pub auto_fixable: bool,
    /// Crosswalk tags (`OWASP-AGENTIC-*`, `NIST-PQC-203`, `SOC2-CC6.*`, `FINOPS-*`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compliance_tags: Vec<String>,
    /// Sanitizer telemetry; never serialized.
    #[serde(skip)]
    pub redacted: bool,
    /// Number of redactions applied; never serialized.
    #[serde(skip)]
    pub redactions: u32,
}

impl Finding {
    pub fn new(
        rule_id: impl Into<String>,
        title: impl Into<String>,
        severity: Severity,
        domain: Domain,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            min_profile: Profile::Family,
            severity,
            domain,
            title: title.into(),
            plain_summary: String::new(),
            technical_detail: String::new(),
            location: None,
            remediation: String::new(),
            blast_radius: String::new(),
            auto_fixable: false,
            compliance_tags: Vec::new(),
            redacted: false,
            redactions: 0,
        }
    }

    /// Build a finding whose domain is derived from the rule ID prefix.
    pub fn named(rule_id: impl Into<String>, title: impl Into<String>, severity: Severity) -> Self {
        let rule_id = rule_id.into();
        let domain = Domain::from_rule_id(&rule_id).unwrap_or(Domain::OsHygiene);
        Self::new(rule_id, title, severity, domain)
    }

    pub fn with_plain_summary(mut self, plain_summary: impl Into<String>) -> Self {
        self.plain_summary = plain_summary.into();
        self
    }

    pub fn with_technical_detail(mut self, technical_detail: impl Into<String>) -> Self {
        self.technical_detail = technical_detail.into();
        self
    }

    pub fn with_location(mut self, location: impl Into<String>) -> Self {
        self.location = Some(location.into());
        self
    }

    pub fn with_remediation(mut self, remediation: impl Into<String>) -> Self {
        self.remediation = remediation.into();
        self
    }

    /// Set the plain-English impact copy directly.
    ///
    /// Most call sites should not use this: `catalog::apply_all` fills it from
    /// the rule catalog so wording stays consistent across 70+ rules.
    pub fn with_blast_radius(mut self, blast_radius: impl Into<String>) -> Self {
        self.blast_radius = blast_radius.into();
        self
    }

    pub fn with_min_profile(mut self, min_profile: Profile) -> Self {
        self.min_profile = min_profile;
        self
    }

    pub fn auto_fixable(mut self) -> Self {
        self.auto_fixable = true;
        self
    }

    pub fn with_compliance_tag(mut self, tag: impl Into<String>) -> Self {
        self.compliance_tags.push(tag.into());
        self
    }

    pub fn with_compliance_tags(
        mut self,
        tags: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.compliance_tags
            .extend(tags.into_iter().map(Into::into));
        self
    }

    /// Redaction boundary. Every externally visible copy of a finding passes here.
    pub fn sanitized(&self) -> Finding {
        let mut clean = self.clone();
        let mut redactions = 0u32;

        let title = scrub(&self.title);
        redactions += count_of(&title);
        clean.title = title.text;

        let plain_summary = scrub(&self.plain_summary);
        redactions += count_of(&plain_summary);
        clean.plain_summary = plain_summary.text;

        let technical_detail = scrub(&self.technical_detail);
        redactions += count_of(&technical_detail);
        clean.technical_detail = technical_detail.text;

        let blast_radius = scrub(&self.blast_radius);
        redactions += count_of(&blast_radius);
        clean.blast_radius = blast_radius.text;

        if let Some(location) = &self.location {
            let scrubbed = scrub(location);
            redactions += count_of(&scrubbed);
            clean.location = Some(scrubbed.text);
        }

        let remediation = scrub(&self.remediation);
        redactions += count_of(&remediation);
        clean.remediation = remediation.text;

        clean.redactions = self.redactions.saturating_add(redactions);
        clean.redacted = self.redacted || redactions > 0;
        clean
    }

    pub fn is_actionable(&self) -> bool {
        self.severity >= Severity::Medium
    }
}

fn count_of(redaction: &crate::redact::Redaction) -> u32 {
    u32::try_from(redaction.redactions).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizer_scrubs_detail_and_location() {
        let finding = Finding::named("SECRET-001", "Hardcoded credential", Severity::High)
            .with_technical_detail("api_key = sk-proj-abcdefghijklmnopqrstuvwxyz123456")
            .with_location("/Users/alice/app/.env");

        let clean = finding.sanitized();
        assert!(clean.redacted);
        assert!(!clean.technical_detail.contains("sk-proj-"));
        assert!(!clean.location.unwrap().contains("alice"));
    }

    #[test]
    fn sanitizer_is_noop_for_clean_findings() {
        let finding = Finding::named("EDGE-001", "HSTS missing", Severity::Medium)
            .with_plain_summary("Strict-Transport-Security was not returned.");
        let clean = finding.sanitized();
        assert!(!clean.redacted);
        assert_eq!(clean.redactions, 0);
    }

    #[test]
    fn domain_is_derived_from_rule_prefix() {
        assert_eq!(Domain::from_rule_id("OS-001"), Some(Domain::OsHygiene));
        assert_eq!(
            Domain::from_rule_id("PERSIST-002"),
            Some(Domain::Persistence)
        );
        assert_eq!(
            Domain::from_rule_id("SECRET-001"),
            Some(Domain::SecretsAtRest)
        );
        assert_eq!(Domain::from_rule_id("PQ-002"), Some(Domain::CryptoAndPq));
        assert_eq!(Domain::from_rule_id("EDGE-003"), Some(Domain::EdgeAndTls));
        assert_eq!(Domain::from_rule_id("DNS-001"), Some(Domain::EdgeAndTls));
        assert_eq!(Domain::from_rule_id("MCP-001"), Some(Domain::AiAndMcp));
        assert_eq!(Domain::from_rule_id("CODE-001"), Some(Domain::CodeSecurity));
        assert_eq!(
            Domain::from_rule_id("FINOPS-001"),
            Some(Domain::FinOpsEfficiency)
        );
        assert_eq!(Domain::from_rule_id("NET-001"), Some(Domain::OsHygiene));
        assert_eq!(Domain::from_rule_id("UNKNOWN-1"), None);
    }

    #[test]
    fn severity_ordering_matches_weight() {
        for pair in Severity::ALL.windows(2) {
            assert!(pair[0] < pair[1]);
            assert!(pair[0].weight() < pair[1].weight());
        }
    }

    #[test]
    fn severity_serializes_lowercase() {
        assert_eq!(
            serde_json::to_string(&Severity::Critical).unwrap(),
            "\"critical\""
        );
        assert_eq!(Severity::High.sarif_level(), "error");
        assert_eq!(Severity::Info.sarif_level(), "note");
    }

    #[test]
    fn domain_round_trips() {
        for domain in Domain::ALL {
            assert_eq!(Domain::from_str_opt(domain.as_str()), Some(domain));
        }
    }

    #[test]
    fn schema_matches_spec_fields() {
        let finding = Finding::named("OS-001", "Disk encryption disabled", Severity::Critical)
            .with_plain_summary("Your disk is not encrypted.")
            .with_technical_detail("fdesetup: FileVault is Off")
            .with_location("startup disk")
            .with_remediation("Enable FileVault.")
            .auto_fixable()
            .with_compliance_tag("SOC2-CC6.1");
        let value = serde_json::to_value(&finding).unwrap();
        for field in [
            "rule_id",
            "min_profile",
            "severity",
            "domain",
            "title",
            "plain_summary",
            "technical_detail",
            "location",
            "remediation",
            "auto_fixable",
            "compliance_tags",
        ] {
            assert!(value.get(field).is_some(), "missing spec field {field}");
        }
        assert!(value.get("redacted").is_none());
    }
}
