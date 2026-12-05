use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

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

/// Finding taxonomy, kept stable for report crosswalks and filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Cryptography,
    Network,
    OsHardening,
    AiConfig,
    Secrets,
    AccessControl,
    SupplyChain,
    Sandbox,
    FinOps,
}

impl Category {
    pub const ALL: [Category; 9] = [
        Category::Cryptography,
        Category::Network,
        Category::OsHardening,
        Category::AiConfig,
        Category::Secrets,
        Category::AccessControl,
        Category::SupplyChain,
        Category::Sandbox,
        Category::FinOps,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Category::Cryptography => "cryptography",
            Category::Network => "network",
            Category::OsHardening => "os-hardening",
            Category::AiConfig => "ai-config",
            Category::Secrets => "secrets",
            Category::AccessControl => "access-control",
            Category::SupplyChain => "supply-chain",
            Category::Sandbox => "sandbox",
            Category::FinOps => "finops",
        }
    }

    pub fn from_str_opt(value: &str) -> Option<Self> {
        Category::ALL
            .into_iter()
            .find(|category| category.as_str().eq_ignore_ascii_case(value.trim()))
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single audit result. Free-text fields are untrusted until [`Finding::sanitized`]
/// has been applied; no serialization path may bypass that call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable rule identifier, e.g. `PQ-TLS-001`.
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub category: Category,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    /// Host, file path, or configuration key this finding applies to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// True when the sanitizer changed at least one field.
    #[serde(default, skip_serializing_if = "is_false")]
    pub redacted: bool,
    /// Number of redactions applied, useful for audit telemetry.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub redactions: u32,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

impl Finding {
    pub fn new(
        id: impl Into<String>,
        title: impl Into<String>,
        severity: Severity,
        category: Category,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            severity,
            category,
            summary: String::new(),
            evidence: None,
            remediation: None,
            location: None,
            references: Vec::new(),
            tags: Vec::new(),
            redacted: false,
            redactions: 0,
        }
    }

    pub fn with_summary(mut self, summary: impl Into<String>) -> Self {
        self.summary = summary.into();
        self
    }

    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence = Some(evidence.into());
        self
    }

    pub fn with_remediation(mut self, remediation: impl Into<String>) -> Self {
        self.remediation = Some(remediation.into());
        self
    }

    pub fn with_location(mut self, location: impl Into<String>) -> Self {
        self.location = Some(location.into());
        self
    }

    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.push(tag.into());
        self
    }

    pub fn with_reference(mut self, reference: impl Into<String>) -> Self {
        self.references.push(reference.into());
        self
    }

    /// Redaction boundary. Every externally visible copy of a finding passes here.
    pub fn sanitized(&self) -> Finding {
        let mut clean = self.clone();
        let mut redactions = 0u32;

        let title = scrub(&self.title);
        redactions += redactions_of(&title);
        clean.title = title.text;

        let summary = scrub(&self.summary);
        redactions += redactions_of(&summary);
        clean.summary = summary.text;

        if let Some(evidence) = &self.evidence {
            let scrubbed = scrub(evidence);
            redactions += redactions_of(&scrubbed);
            clean.evidence = Some(scrubbed.text);
        }
        if let Some(remediation) = &self.remediation {
            let scrubbed = scrub(remediation);
            redactions += redactions_of(&scrubbed);
            clean.remediation = Some(scrubbed.text);
        }
        if let Some(location) = &self.location {
            let scrubbed = scrub(location);
            redactions += redactions_of(&scrubbed);
            clean.location = Some(scrubbed.text);
        }

        clean.references = self
            .references
            .iter()
            .map(|reference| scrub(reference).text)
            .collect();
        clean.tags = self.tags.clone();
        clean.redactions = self.redactions.saturating_add(redactions);
        clean.redacted = self.redacted || redactions > 0;
        clean
    }

    pub fn is_actionable(&self) -> bool {
        self.severity >= Severity::Medium
    }
}

fn redactions_of(redaction: &crate::redact::Redaction) -> u32 {
    u32::try_from(redaction.redactions).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizer_scrubs_evidence_and_marks_finding() {
        let finding = Finding::new(
            "SECRET-001",
            "Hardcoded credential",
            Severity::High,
            Category::Secrets,
        )
        .with_evidence("api_key = sk-proj-abcdefghijklmnopqrstuvwxyz123456")
        .with_location("/Users/alice/app/.env");

        let clean = finding.sanitized();
        assert!(clean.redacted);
        assert!(clean.redactions >= 1);
        assert!(!clean.evidence.unwrap().contains("sk-proj-"));
        assert!(!clean.location.unwrap().contains("alice"));
    }

    #[test]
    fn sanitizer_is_noop_for_clean_findings() {
        let finding = Finding::new(
            "WEB-HSTS-001",
            "HSTS missing",
            Severity::Medium,
            Category::Network,
        )
        .with_summary("Strict-Transport-Security header was not returned.");
        let clean = finding.sanitized();
        assert!(!clean.redacted);
        assert_eq!(clean.redactions, 0);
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
    fn category_round_trips() {
        for category in Category::ALL {
            assert_eq!(Category::from_str_opt(category.as_str()), Some(category));
        }
    }
}
