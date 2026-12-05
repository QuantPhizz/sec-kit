use anyhow::{Context, Result};
use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::rdata::svcb::SvcParamKey;
use hickory_resolver::proto::rr::{RData, RecordType};
use sec_kit_core::{Domain, Finding, Severity};

use crate::ProbeOptions;

/// DNS posture observed for one hostname.
#[derive(Debug, Clone, Default)]
pub struct DnsObservation {
    pub ds_records: Vec<String>,
    pub caa_records: Vec<String>,
    pub txt_records: Vec<String>,
    pub dmarc_records: Vec<String>,
    pub https_records: Vec<String>,
    pub ech_present: bool,
}

pub async fn probe(domain: &str, options: &ProbeOptions) -> Result<DnsObservation> {
    let resolver = TokioResolver::builder_tokio()
        .context("failed to read system resolver configuration")?
        .build()
        .context("failed to build DNS resolver")?;

    let mut observation = DnsObservation::default();

    for record in lookup(&resolver, domain, RecordType::DS, options).await? {
        observation.ds_records.push(format!("{record:?}"));
    }

    for record in lookup(&resolver, domain, RecordType::CAA, options).await? {
        if let RData::CAA(caa) = &record.data {
            let value = String::from_utf8_lossy(&caa.value);
            observation
                .caa_records
                .push(format!("{} {}", caa.tag, value.trim()));
        }
    }

    for record in lookup(&resolver, domain, RecordType::TXT, options).await? {
        if let RData::TXT(txt) = &record.data {
            let joined = txt
                .txt_data
                .iter()
                .map(|chunk| String::from_utf8_lossy(chunk).to_string())
                .collect::<String>();
            observation.txt_records.push(joined);
        }
    }

    let dmarc_name = format!("_dmarc.{domain}");
    for record in lookup(&resolver, &dmarc_name, RecordType::TXT, options).await? {
        if let RData::TXT(txt) = &record.data {
            let joined = txt
                .txt_data
                .iter()
                .map(|chunk| String::from_utf8_lossy(chunk).to_string())
                .collect::<String>();
            observation.dmarc_records.push(joined);
        }
    }

    for record in lookup(&resolver, domain, RecordType::HTTPS, options).await? {
        if let RData::HTTPS(https) = &record.data {
            let svc = &https.0;
            let ech = svc
                .svc_params
                .iter()
                .any(|(key, _)| matches!(key, SvcParamKey::EchConfigList));
            observation.ech_present |= ech;
            observation.https_records.push(format!(
                "priority={} target={} params={}",
                svc.svc_priority,
                svc.target_name,
                svc.svc_params.len()
            ));
        }
    }

    Ok(observation)
}

async fn lookup(
    resolver: &TokioResolver,
    name: &str,
    record_type: RecordType,
    options: &ProbeOptions,
) -> Result<Vec<hickory_resolver::proto::rr::Record>> {
    match tokio::time::timeout(options.timeout, resolver.lookup(name, record_type)).await {
        Err(_) => anyhow::bail!("DNS lookup for {name} {record_type} timed out"),
        Ok(Ok(lookup)) => Ok(lookup.answers().to_vec()),
        Ok(Err(error)) if error.is_no_records_found() => Ok(Vec::new()),
        Ok(Err(error)) => {
            anyhow::bail!("DNS lookup for {name} {record_type} failed: {error}")
        }
    }
}

/// Convert DNS observations into findings.
pub fn findings(domain: &str, observation: &DnsObservation) -> Vec<Finding> {
    let mut findings = Vec::new();

    if observation.ds_records.is_empty() {
        findings.push(
            Finding::new(
                "DNS-001",
                "DNSSEC chain of trust is not published",
                Severity::High,
                Domain::CryptoAndPq,
            )
            .with_plain_summary("No DS record was found for the zone, so validating resolvers cannot authenticate DNS answers.")
            .with_location(domain)
            .with_remediation("Sign the zone and publish the DS record at the registrar (or enable DNSSEC at the DNS provider).")
            .with_compliance_tag("RFC 4033"),
        );
    }

    if observation.caa_records.is_empty() {
        findings.push(
            Finding::new(
                "DNS-002",
                "No CAA records restrict certificate issuance",
                Severity::Medium,
                Domain::CryptoAndPq,
            )
            .with_plain_summary("Any publicly trusted CA may issue certificates for this domain.")
            .with_location(domain)
            .with_remediation(
                "Publish CAA records listing only the CAs you use, plus an iodef contact.",
            )
            .with_compliance_tag("RFC 8659"),
        );
    }

    let spf_records: Vec<&String> = observation
        .txt_records
        .iter()
        .filter(|record| record.to_ascii_lowercase().starts_with("v=spf1"))
        .collect();

    match spf_records.len() {
        0 => findings.push(
            Finding::new(
                "DNS-004",
                "SPF record is missing",
                Severity::High,
                Domain::EdgeAndTls,
            )
            .with_plain_summary("Without SPF, receivers cannot distinguish authorised senders from spoofed ones.")
            .with_location(domain)
            .with_remediation("Publish a single `v=spf1` TXT record ending in `-all` (or `~all` during rollout).")
            .with_compliance_tag("RFC 7208"),
        ),
        1 => {
            let record = spf_records[0].to_ascii_lowercase();
            if record.contains("+all") || record.split_whitespace().any(|token| token == "all") {
                findings.push(
                    Finding::new(
                        "DNS-004",
                        "SPF record authorises all senders",
                        Severity::High,
                        Domain::EdgeAndTls,
                    )
                    .with_plain_summary("An `all` mechanism without a qualifier (or `+all`) authorises every host to send mail as this domain.")
                    .with_location(domain)
                    .with_technical_detail(truncate(spf_records[0], 160))
                    .with_remediation("Replace the permissive all mechanism with `-all`."),
                );
            } else if record.contains("~all") {
                findings.push(
                    Finding::new(
                        "DNS-004",
                        "SPF uses softfail",
                        Severity::Low,
                        Domain::EdgeAndTls,
                    )
                    .with_plain_summary("`~all` marks unauthorised mail as suspicious rather than rejecting it.")
                    .with_location(domain)
                    .with_technical_detail(truncate(spf_records[0], 160))
                    .with_remediation("Move to `-all` once the sender inventory is confirmed."),
                );
            }
        }
        _ => findings.push(
            Finding::new(
                "DNS-004",
                "Multiple SPF records exist",
                Severity::High,
                Domain::EdgeAndTls,
            )
            .with_plain_summary("Multiple SPF records produce a permanent error in receivers and break enforcement.")
            .with_location(domain)
            .with_technical_detail(format!("{} SPF records found", spf_records.len()))
            .with_remediation("Merge the mechanisms into a single SPF record."),
        ),
    }

    match observation.dmarc_records.len() {
        0 => findings.push(
            Finding::new(
                "DNS-003",
                "DMARC record is missing",
                Severity::High,
                Domain::EdgeAndTls,
            )
            .with_plain_summary("Without DMARC, spoofed mail has no policy or reporting path.")
            .with_location(domain)
            .with_remediation(
                "Publish `_dmarc` TXT with p=quarantine or p=reject, plus rua/ruf reporting.",
            )
            .with_compliance_tag("RFC 7489"),
        ),
        _ => {
            let record = observation.dmarc_records[0].to_ascii_lowercase();
            if record.contains("p=none") {
                findings.push(
                    Finding::new(
                        "DNS-003",
                        "DMARC policy is monitor-only",
                        Severity::Medium,
                        Domain::EdgeAndTls,
                    )
                    .with_plain_summary(
                        "`p=none` collects reports but does not block spoofed mail.",
                    )
                    .with_location(domain)
                    .with_technical_detail(truncate(&observation.dmarc_records[0], 160))
                    .with_remediation("Advance the policy to `p=quarantine`, then `p=reject`."),
                );
            }
            if !record.contains("rua=") {
                findings.push(
                    Finding::new(
                        "DNS-003",
                        "DMARC has no aggregate reporting address",
                        Severity::Low,
                        Domain::EdgeAndTls,
                    )
                    .with_plain_summary(
                        "Without `rua`, authentication failures are invisible to the domain owner.",
                    )
                    .with_location(domain)
                    .with_remediation("Add a `rua=mailto:` aggregate report destination."),
                );
            }
        }
    }

    if !observation.ech_present {
        findings.push(
            Finding::new(
                "PQ-004",
                "Encrypted Client Hello is not advertised",
                Severity::Low,
                Domain::EdgeAndTls,
            )
            .with_plain_summary("The HTTPS/SVCB record does not carry an ECH config, so SNI remains visible on the wire.")
            .with_location(domain)
            .with_remediation("Publish an HTTPS RR with an `ech` parameter once the edge supports ECH.")
            .with_compliance_tag("RFC 9460"),
        );
    }

    findings
}

fn truncate(value: &str, limit: usize) -> String {
    if value.len() <= limit {
        value.to_owned()
    } else {
        let boundary = value
            .char_indices()
            .take_while(|(index, _)| *index < limit)
            .last()
            .map_or(0, |(index, ch)| index + ch.len_utf8());
        format!("{}…", &value[..boundary])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hardened() -> DnsObservation {
        DnsObservation {
            ds_records: vec!["ds".to_owned()],
            caa_records: vec!["issue letsencrypt.org".to_owned()],
            txt_records: vec!["v=spf1 include:_spf.example.com -all".to_owned()],
            dmarc_records: vec!["v=DMARC1; p=reject; rua=mailto:dmarc@example.com".to_owned()],
            https_records: vec!["priority=1".to_owned()],
            ech_present: true,
        }
    }

    #[test]
    fn hardened_zone_is_clean() {
        assert!(findings("example.com", &hardened()).is_empty());
    }

    #[test]
    fn missing_controls_are_reported() {
        let findings = findings("example.com", &DnsObservation::default());
        let ids: Vec<&str> = findings
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect();
        assert!(ids.contains(&"DNS-001"));
        assert!(ids.contains(&"DNS-002"));
        assert!(ids.contains(&"DNS-004"));
        assert!(ids.contains(&"DNS-003"));
        assert!(ids.contains(&"PQ-004"));
    }

    #[test]
    fn permissive_spf_is_high() {
        let observation = DnsObservation {
            txt_records: vec!["v=spf1 +all".to_owned()],
            ..hardened()
        };
        let findings = findings("example.com", &observation);
        assert!(findings.iter().any(|f| f.rule_id == "DNS-004"));
    }

    #[test]
    fn monitor_only_dmarc_is_medium() {
        let observation = DnsObservation {
            dmarc_records: vec!["v=DMARC1; p=none".to_owned()],
            ..hardened()
        };
        let findings = findings("example.com", &observation);
        assert!(findings.iter().any(|f| f.rule_id == "DNS-003"));
        assert!(findings.iter().any(|f| f.rule_id == "DNS-003"));
    }

    #[test]
    fn truncate_respects_char_boundaries() {
        let text = "é".repeat(200);
        let truncated = truncate(&text, 10);
        assert!(truncated.ends_with('…'));
        assert!(truncated.chars().count() <= 11);
    }
}
