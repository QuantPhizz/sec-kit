//! SARIF 2.1.0 exporter (Spec 04 §5.1).

use sec_kit_core::{ScanReport, Severity};
use serde_json::{Value, json};

/// SARIF schema identifier.
pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
/// SARIF version string.
pub const SARIF_VERSION: &str = "2.1.0";

/// Serialize a scan report as SARIF 2.1.0.
///
/// The report is sanitized before export so raw secrets or PII cannot leak.
pub fn to_sarif(report: &ScanReport) -> Value {
    let report = report.sanitized();

    let mut rules: Vec<Value> = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    for finding in report
        .findings
        .iter()
        .chain(report.waived.iter().map(|w| &w.finding))
    {
        if seen.contains(&finding.rule_id.as_str()) {
            continue;
        }
        seen.push(&finding.rule_id);
        rules.push(json!({
            "id": finding.rule_id,
            "name": rule_name(&finding.rule_id),
            "shortDescription": { "text": finding.title },
            "fullDescription": { "text": finding.plain_summary },
            "defaultConfiguration": { "level": finding.severity.sarif_level() },
            "properties": {
                "domain": finding.domain.as_str(),
                "minProfile": finding.min_profile.as_str(),
                "autoFixable": finding.auto_fixable,
                "tags": finding.compliance_tags,
            }
        }));
    }

    let build_result = |finding: &sec_kit_core::Finding| {
        let (uri, line) = split_location(finding.location.as_deref(), &report.target);
        let mut result = json!({
            "ruleId": finding.rule_id,
            "level": finding.severity.sarif_level(),
            "message": {
                "text": if finding.plain_summary.is_empty() {
                    finding.title.clone()
                } else {
                    format!("{} — {}", finding.title, finding.plain_summary)
                }
            },
            "partialFingerprints": {
                "primaryLocationLineHash": fingerprint(finding)
            },
            "properties": {
                "severity": finding.severity.as_str(),
                "domain": finding.domain.as_str(),
                "autoFixable": finding.auto_fixable,
                "evidence": finding.technical_detail,
                "remediation": finding.remediation,
            }
        });

        if let Some(uri) = uri {
            let mut physical = json!({
                "artifactLocation": { "uri": uri },
            });
            if let Some(line) = line {
                physical["region"] = json!({ "startLine": line });
            }
            result["locations"] = json!([{ "physicalLocation": physical }]);
        }
        result
    };

    let mut results: Vec<Value> = report.findings.iter().map(&build_result).collect();
    for waived in &report.waived {
        let mut result = build_result(&waived.finding);
        result["suppressions"] = json!([{
            "kind": "inSource",
            "status": "accepted",
            "justification": format!(
                "{} (owner: {}, expires: {})",
                waived.reason, waived.owner, waived.expires_on
            )
        }]);
        results.push(result);
    }

    json!({
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": report.tool.name,
                    "version": report.tool.version,
                    "informationUri": "https://github.com/QuantPhizz/sec-kit",
                    "rules": rules
                }
            },
            "invocations": [{
                "executionSuccessful": true,
                "startTimeUtc": report.generated_at.to_rfc3339(),
            }],
            "results": results,
            "properties": {
                "profile": report.profile.as_str(),
                "target": report.target,
                "schemaVersion": report.schema_version,
                "checksRun": report.checks_run,
                "checksSkipped": report.checks_skipped,
                "waivedCount": report.waived.len(),
            }
        }]
    })
}

/// Result level for a severity, exposed for tests and callers.
pub fn level_for(severity: Severity) -> &'static str {
    severity.sarif_level()
}

fn rule_name(rule_id: &str) -> String {
    let mut name = String::new();
    for (index, part) in rule_id.split('-').enumerate() {
        if index > 0 {
            name.push('_');
        }
        name.push_str(part);
    }
    name
}

/// Split `path:line` (or a bare path/domain) into a SARIF URI and start line.
fn split_location(location: Option<&str>, target: &str) -> (Option<String>, Option<u64>) {
    let Some(location) = location else {
        return (None, None);
    };
    if location.starts_with("host:") || location.starts_with("domain:") {
        return (None, None);
    }
    if let Some((path, line)) = location.rsplit_once(':')
        && let Ok(line) = line.parse::<u64>()
        && !path.is_empty()
    {
        return (Some(normalize_uri(path, target)), Some(line));
    }
    (Some(normalize_uri(location, target)), None)
}

fn normalize_uri(path: &str, target: &str) -> String {
    let path = path.replace('\\', "/");
    let path_body = path.strip_prefix("repo:").unwrap_or(&path);
    if let Some(root) = target.strip_prefix("repo:") {
        let root = root.replace('\\', "/");
        if let Some(relative) = path_body.strip_prefix(root.as_str()) {
            let relative = relative.trim_start_matches('/');
            if !relative.is_empty() {
                return relative.to_owned();
            }
        }
    }
    path_body.to_owned()
}

/// `primaryLocationLineHash` used for GitHub Code Scanning deduplication.
fn fingerprint(finding: &sec_kit_core::Finding) -> String {
    let mut hasher = sha2::Sha256::new();
    use sha2::Digest;
    hasher.update(finding.rule_id.as_bytes());
    hasher.update(b"|");
    hasher.update(finding.location.as_deref().unwrap_or("").as_bytes());
    hex::encode(&hasher.finalize()[..8])
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_kit_core::{Domain, Finding, Profile};

    fn report() -> ScanReport {
        let mut report = ScanReport::new(Profile::Pro, "repo:/work/app");
        report.checks_run = 4;
        report.push(
            Finding::named("PQ-002", "No hybrid KEX", Severity::High)
                .with_plain_summary("Traffic can be harvested now and decrypted later.")
                .with_technical_detail("negotiated X25519")
                .with_location("repo:/work/app/src/net.rs:42")
                .with_remediation("Enable X25519MLKEM768."),
        );
        report.push(
            Finding::new("MCP-001", "Unpinned", Severity::Medium, Domain::AiAndMcp)
                .with_plain_summary("Package not pinned.")
                .with_location("repo:/work/app/.cursor/mcp.json"),
        );
        report.sort();
        report
    }

    #[test]
    fn emits_valid_sarif_envelope() {
        let sarif = to_sarif(&report());
        assert_eq!(sarif["$schema"], SARIF_SCHEMA);
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "sec-kit");
        assert!(sarif["runs"][0]["results"].as_array().unwrap().len() == 2);
    }

    #[test]
    fn maps_severity_to_sarif_levels() {
        let sarif = to_sarif(&report());
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        let pq = results
            .iter()
            .find(|result| result["ruleId"] == "PQ-002")
            .unwrap();
        assert_eq!(pq["level"], "error");
        let mcp = results
            .iter()
            .find(|result| result["ruleId"] == "MCP-001")
            .unwrap();
        assert_eq!(mcp["level"], "warning");
    }

    #[test]
    fn rules_are_unique_and_complete() {
        let sarif = to_sarif(&report());
        let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap();
        assert_eq!(rules.len(), 2);
        let mut ids: Vec<&str> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
        ids.sort_unstable();
        assert_eq!(ids, ["MCP-001", "PQ-002"]);
    }

    #[test]
    fn locations_are_repo_relative_with_line_regions() {
        let sarif = to_sarif(&report());
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        let pq = results
            .iter()
            .find(|result| result["ruleId"] == "PQ-002")
            .unwrap();
        let physical = &pq["locations"][0]["physicalLocation"];
        assert_eq!(physical["artifactLocation"]["uri"], "src/net.rs");
        assert_eq!(physical["region"]["startLine"], 42);
    }

    #[test]
    fn results_carry_fingerprints() {
        let sarif = to_sarif(&report());
        for result in sarif["runs"][0]["results"].as_array().unwrap() {
            assert!(
                result["partialFingerprints"]["primaryLocationLineHash"]
                    .as_str()
                    .is_some_and(|hash| hash.len() == 16)
            );
        }
    }

    #[test]
    fn export_scrubs_secrets() {
        let mut report = ScanReport::new(Profile::Starter, "repo:/w");
        report.push(
            Finding::new(
                "SECRET-001",
                "Leak",
                Severity::Critical,
                Domain::SecretsAtRest,
            )
            .with_technical_detail("api_key=sk-proj-abcdefghijklmnopqrstuvwxyz")
            .with_location("/Users/alice/app/.env"),
        );
        let text = serde_json::to_string(&to_sarif(&report)).unwrap();
        assert!(!text.contains("sk-proj-"));
        assert!(!text.contains("alice"));
    }

    #[test]
    fn level_mapping_matches_spec() {
        assert_eq!(level_for(Severity::Critical), "error");
        assert_eq!(level_for(Severity::High), "error");
        assert_eq!(level_for(Severity::Medium), "warning");
        assert_eq!(level_for(Severity::Low), "note");
        assert_eq!(level_for(Severity::Info), "note");
    }

    #[test]
    fn waived_findings_emit_sarif_suppressions() {
        let mut r = report();
        r.waived.push(sec_kit_core::WaivedFinding {
            finding: Finding::named("NET-002", "Local listener", Severity::Low)
                .with_location("host:macos"),
            reason: "Expected Apple Continuity service".to_owned(),
            owner: "sec-ops".to_owned(),
            expires_on: "2027-06-01".to_owned(),
        });
        let sarif = to_sarif(&r);
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        let waived = results
            .iter()
            .find(|item| item["ruleId"] == "NET-002")
            .unwrap();
        assert_eq!(waived["suppressions"][0]["kind"], "inSource");
        assert_eq!(waived["suppressions"][0]["status"], "accepted");
        assert!(
            waived["suppressions"][0]["justification"]
                .as_str()
                .unwrap()
                .contains("sec-ops")
        );
    }
}
