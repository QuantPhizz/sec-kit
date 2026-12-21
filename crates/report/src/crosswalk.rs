//! Compliance crosswalk (Spec 04 §5.3).
//!
//! Static compile-time mapping from rule IDs to OWASP Agentic Top 10,
//! NIST PQC, and SOC 2 Trust Services Criteria tags.

use sec_kit_core::Finding;

/// Crosswalk tags for a rule ID.
pub fn tags_for(rule_id: &str) -> &'static [&'static str] {
    match rule_id {
        // OS hygiene
        "OS-001" => &["SOC2-CC6.1"],
        "OS-002" => &["SOC2-CC6.6"],
        "OS-003" | "OS-004" => &["SOC2-CC7.1"],
        "OS-005" => &["SOC2-CC7.1", "SOC2-CC7.2"],
        "OS-006" => &["SOC2-CC6.1"],
        "OS-007" => &["SOC2-CC6.6", "SOC2-CC6.7"],
        "OS-008" => &["SOC2-CC6.7"],
        "OS-009" => &["SOC2-CC7.1"],
        "OS-010" => &["SOC2-CC6.1"],
        "OS-011" => &["SOC2-CC7.1", "SOC2-CC7.2"],
        "OS-012" => &["SOC2-CC6.6"],
        "POLICY-001" => &["SOC2-CC6.1"],

        // Persistence, privacy, and local exposure
        "PERSIST-001" => &["SOC2-CC7.1", "OWASP-AGENTIC-05"],
        "PERSIST-002" => &["SOC2-CC6.6"],
        "PERSIST-003" => &["OWASP-AGENTIC-05"],
        "PERSIST-004" => &["SOC2-CC6.8"],
        "EXT-001" | "EXT-002" => &["OWASP-AGENTIC-05"],
        "PRIV-001" | "PRIV-002" | "PRIV-003" | "PRIV-004" => &["SOC2-CC6.1"],
        "NET-001" => &["SOC2-CC6.6", "OWASP-AGENTIC-02"],
        "NET-002" => &["SOC2-CC6.6"],

        // Secrets at rest
        "SECRET-001" => &["SOC2-CC6.1", "OWASP-AGENTIC-06"],
        "SECRET-002" => &["SOC2-CC6.1"],
        "SECRET-003" => &["SOC2-CC6.1", "OWASP-AGENTIC-06"],
        "SECRET-004" => &["SOC2-CC6.1", "OWASP-AGENTIC-06"],
        "SECRET-005" => &["SOC2-CC6.1", "OWASP-AGENTIC-06"],

        // Post-quantum cryptography
        "PQ-001" => &["NIST-PQC-203", "NIST-IR-8547"],
        "PQ-002" => &["NIST-PQC-203", "NIST-IR-8547"],
        "PQ-003" => &["NIST-IR-8547"],
        "PQ-004" => &["NIST-IR-8547"],
        "PQ-005" | "PQ-006" => &["SOC2-CC6.7"],
        "PQ-007" | "PQ-008" | "PQ-010" => &["NIST-IR-8547"],
        "PQ-009" => &["SOC2-CC6.7", "NIST-IR-8547"],

        // Edge and DNS
        "EDGE-001" | "EDGE-002" | "EDGE-003" => &["SOC2-CC6.7"],
        "EDGE-004" => &["SOC2-CC6.7", "SOC2-CC6.8"],
        "DNS-001" | "DNS-002" => &["SOC2-CC6.7"],
        "DNS-003" | "DNS-004" => &["SOC2-CC6.8"],

        // AI / MCP
        "MCP-001" => &["OWASP-AGENTIC-03", "OWASP-AGENTIC-09"],
        "MCP-002" => &["OWASP-AGENTIC-04"],
        "MCP-003" => &["OWASP-AGENTIC-01", "OWASP-AGENTIC-02"],
        "MCP-004" => &["OWASP-AGENTIC-02"],
        "MCP-005" => &["OWASP-AGENTIC-09"],
        "MCP-006" => &["OWASP-AGENTIC-01"],
        "MCP-007" => &["OWASP-AGENTIC-09"],
        "MCP-008" => &["SOC2-CC6.7"],
        "MCP-009" => &["OWASP-AGENTIC-01"],
        "MCP-010" => &["OWASP-AGENTIC-01", "OWASP-AGENTIC-04"],
        "MCP-011" => &["SOC2-CC6.6", "OWASP-AGENTIC-02"],
        "MCP-012" => &["SOC2-CC6.6", "OWASP-AGENTIC-02"],
        "MCP-013" => &["OWASP-AGENTIC-01", "OWASP-AGENTIC-05"],

        // Static code, supply chain, IaC, and CI
        "CODE-001" => &["SOC2-CC6.1"],
        "CODE-002" => &["SOC2-CC6.1", "OWASP-AGENTIC-06"],
        "CODE-003" => &["SOC2-CC6.1"],
        "CODE-004" => &["OWASP-AGENTIC-03"],
        "CODE-005" => &["SOC2-CC6.7"],
        "CODE-007" | "CODE-008" | "CODE-009" | "CODE-010" => &["SOC2-CC6.6", "OWASP-AGENTIC-05"],
        "SUPPLY-001" => &["SOC2-CC7.1"],
        "SUPPLY-002" => &["SOC2-CC6.7", "SOC2-CC7.1"],
        "SUPPLY-003" => &["SOC2-CC7.1", "OWASP-AGENTIC-05"],
        "INFRA-001" => &["SOC2-CC6.1", "SOC2-CC6.6"],
        "INFRA-002" => &["SOC2-CC6.6", "OWASP-AGENTIC-05"],
        "INFRA-003" => &["SOC2-CC6.1", "SOC2-CC6.6"],
        "CI-001" => &["SOC2-CC7.1"],
        "CI-002" => &["SOC2-CC6.1", "OWASP-AGENTIC-04"],
        "CI-003" => &["SOC2-CC6.1"],

        // FinOps
        "FINOPS-001" | "FINOPS-002" => &["FINOPS-COST-LEAK"],
        "FINOPS-003" | "FINOPS-004" => &["FINOPS-COST-LEAK", "SOC2-CC7.2"],

        _ => &[],
    }
}

/// True when a tag is a formal compliance identifier rather than an internal
/// routing hint such as `ingress`, `exposure`, or `transport`.
///
/// Only these appear in customer-facing Controls columns.
pub fn is_formal_tag(tag: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "SOC2-", "NIST-", "OWASP-", "FINOPS-", "GDPR-", "HIPAA-", "PCI-",
    ];
    PREFIXES.iter().any(|prefix| tag.starts_with(prefix))
}

/// Keep only formal compliance identifiers, preserving order and de-duplicating.
pub fn formal_tags<'a>(tags: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    for tag in tags {
        if !is_formal_tag(tag) {
            continue;
        }
        let owned = tag.to_owned();
        if !kept.contains(&owned) {
            kept.push(owned);
        }
    }
    kept
}

/// Merge the static table into a finding's `compliance_tags`, preserving tags
/// that were attached by the producing check.
pub fn apply(mut finding: Finding) -> Finding {
    for tag in tags_for(&finding.rule_id) {
        let tag = (*tag).to_owned();
        if !finding.compliance_tags.contains(&tag) {
            finding.compliance_tags.push(tag);
        }
    }
    finding
}

/// Apply the crosswalk to a whole finding set.
pub fn apply_all(findings: Vec<Finding>) -> Vec<Finding> {
    findings.into_iter().map(apply).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_kit_core::{Finding, Severity};

    #[test]
    fn internal_hints_are_not_formal_tags() {
        for hint in [
            "ingress",
            "exposure",
            "transport",
            "xss",
            "patching",
            "container",
            "mcp",
        ] {
            assert!(
                !is_formal_tag(hint),
                "{hint} must not be treated as compliance"
            );
        }
        for tag in [
            "SOC2-CC6.1",
            "NIST-PQC-203",
            "OWASP-AGENTIC-05",
            "FINOPS-COST-LEAK",
        ] {
            assert!(is_formal_tag(tag), "{tag} must be treated as compliance");
        }
    }

    #[test]
    fn formal_tags_filters_and_deduplicates() {
        let kept = formal_tags([
            "ingress",
            "SOC2-CC6.6",
            "exposure",
            "SOC2-CC6.6",
            "NIST-PQC-203",
        ]);
        assert_eq!(kept, vec!["SOC2-CC6.6", "NIST-PQC-203"]);
    }

    #[test]
    fn known_rules_have_tags() {
        assert!(tags_for("OS-001").contains(&"SOC2-CC6.1"));
        assert!(tags_for("PQ-002").contains(&"NIST-PQC-203"));
        assert!(tags_for("MCP-001").contains(&"OWASP-AGENTIC-03"));
        assert!(tags_for("FINOPS-001").contains(&"FINOPS-COST-LEAK"));
        assert!(tags_for("SECRET-003").contains(&"SOC2-CC6.1"));
        assert!(tags_for("SECRET-003").contains(&"OWASP-AGENTIC-06"));
        assert!(tags_for("SECRET-004").contains(&"SOC2-CC6.1"));
        assert!(tags_for("SECRET-004").contains(&"OWASP-AGENTIC-06"));
    }

    #[test]
    fn sanitized_provider_tokens_never_leak_across_report_formats() {
        use sec_kit_core::{Domain, Profile, ScanReport, Severity};

        let raw_tokens = [
            format!("{}{}", "sk-proj-", "AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
            format!("{}{}", "sk_live_", "51AbCdEfGhIjKlMnOpQrStUvWxYz1234"),
            format!("{}{}", "ghp_", "9876543210AbCdEfGhIjKlMnOpQrStUv"),
            format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE"),
            format!(
                "{}{}",
                "SG.", "AbCdEfGhIjKlMnOpQrStUv.1234567890abcdef1234567890abcdef"
            ),
        ];

        let mut report = ScanReport::new(Profile::Starter, "repo:demo");
        for tok in &raw_tokens {
            report.push(
                Finding::new(
                    "SECRET-003",
                    format!("Leaked {tok}"),
                    Severity::Critical,
                    Domain::SecretsAtRest,
                )
                .with_technical_detail(format!("found {tok} in .env"))
                .with_location(".env:1"),
            );
        }
        let clean = report.sanitized();

        let json = serde_json::to_string(&clean).unwrap();
        let sarif = serde_json::to_string(&crate::sarif::to_sarif(&clean)).unwrap();
        let md = crate::markdown::to_markdown(&clean);
        for tok in &raw_tokens {
            assert!(!json.contains(tok), "JSON leaked {tok}");
            assert!(!sarif.contains(tok), "SARIF leaked {tok}");
            assert!(!md.contains(tok), "Markdown leaked {tok}");
        }
        #[cfg(feature = "pdf")]
        {
            let pdf_bytes =
                crate::pdf::render_pdf(&clean, &crate::pdf::BrandConfig::default()).unwrap();
            let pdf_text = String::from_utf8_lossy(&pdf_bytes);
            for tok in &raw_tokens {
                assert!(!pdf_text.contains(tok), "PDF leaked {tok}");
            }
        }
    }

    #[test]
    fn unknown_rules_are_empty() {
        assert!(tags_for("NOPE-999").is_empty());
    }

    #[test]
    fn apply_deduplicates_and_preserves_existing() {
        let finding = Finding::named("OS-001", "t", Severity::High)
            .with_compliance_tag("SOC2-CC6.1")
            .with_compliance_tag("CUSTOM");
        let tagged = apply(finding);
        assert_eq!(
            tagged
                .compliance_tags
                .iter()
                .filter(|tag| tag.as_str() == "SOC2-CC6.1")
                .count(),
            1
        );
        assert!(tagged.compliance_tags.iter().any(|tag| tag == "CUSTOM"));
    }

    #[test]
    fn every_canonical_rule_id_has_at_least_one_formal_compliance_tag() {
        for rule_id in sec_kit_core::catalog::ALL_RULE_IDS {
            let tags = formal_tags(tags_for(rule_id).iter().copied());
            assert!(
                !tags.is_empty(),
                "{rule_id} is in ALL_RULE_IDS but missing formal compliance tags in crosswalk.rs"
            );
        }
    }

    #[test]
    fn every_rule_prefix_covered_by_some_entry() {
        // Sampling the namespace ensures new prefixes are not silently untagged.
        for id in [
            "OS-001",
            "PERSIST-001",
            "NET-001",
            "SECRET-001",
            "PQ-001",
            "EDGE-001",
            "DNS-001",
            "MCP-001",
            "CODE-001",
            "FINOPS-001",
        ] {
            assert!(!tags_for(id).is_empty(), "{id} has no crosswalk");
        }
    }
}
