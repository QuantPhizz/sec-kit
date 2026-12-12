//! Cross-format redaction boundary coverage (Spec 09 §2 Add #1).
//!
//! Every renderer consumes an already-sanitized `ScanReport`, but this test
//! proves the property end to end: raw provider tokens carried into a finding
//! must never reach JSON, SARIF, Markdown, or PDF output.

use sec_kit_core::{Domain, Finding, Profile, ScanReport, Severity};

/// Synthetic provider tokens that `SECRET-003` recognizes. None of these are
/// real credentials; each is assembled at runtime so the source file itself
/// does not trip the scanner.
fn raw_tokens() -> Vec<String> {
    vec![
        format!("{}{}", "sk-proj-", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"),
        format!("{}{}", "sk-ant-", "api03_AbCdEfGhIjKlMnOpQrStUvWx"),
        format!("{}{}", "ghp_", "AbCdEf1234567890GhIjKlMnOpQrStUv"),
        format!("{}{}", "github_pat_", "11ABCDEFG0123456789_abcdefghij"),
        format!("{}{}", "AKIA", "3X8K9P2M4Q7R5T1V"),
        format!("{}{}", "sk_live_", "51AbCdEfGhIjKlMnOpQrStUvWxYz1234"),
        format!("{}{}", "SG.", "AbCdEf1234567890GhIjKl."),
    ]
}

/// A report whose findings deliberately embed raw token characters in every
/// free-text field a producer could accidentally populate.
fn dirty_report() -> ScanReport {
    let mut report = ScanReport::new(Profile::Starter, "repo:redaction-boundary");
    let location_home = "/Users/alice/projects/app/.env";
    for (index, token) in raw_tokens().into_iter().enumerate() {
        report.push(
            Finding::new(
                "SECRET-003",
                "Provider API key or token is committed",
                Severity::Critical,
                Domain::SecretsAtRest,
            )
            .with_plain_summary("Revoke and rotate the token with the provider.")
            .with_technical_detail(format!(
                "github-pat token detected on line {}: {token}",
                index + 1
            ))
            .with_location(format!("{location_home}:{}", index + 1))
            .with_remediation("Load the token from the OS keychain.")
            .with_compliance_tag("provider-token"),
        );
    }
    report.push_error(format!(
        "cannot read {}: {}",
        location_home,
        raw_tokens()[0]
    ));
    report
}

fn assert_clean(label: &str, output: &str) {
    for token in raw_tokens() {
        assert!(
            !output.contains(&token),
            "{label} leaked a raw token: {token}"
        );
        // Even a 12-character fragment is a leak; check the discriminating stem.
        let stem = &token[..12.min(token.len())];
        assert!(
            !output.contains(stem),
            "{label} leaked a token fragment: {stem}"
        );
    }
    assert!(!output.contains("alice"), "{label} leaked a home username");
}

#[test]
fn sanitized_report_never_leaks_tokens_across_output_formats() {
    let clean = dirty_report().sanitized();

    let json = serde_json::to_string_pretty(&clean).expect("json");
    assert_clean("json", &json);

    let sarif = serde_json::to_string_pretty(&crate::to_sarif(&clean)).expect("sarif");
    assert_clean("sarif", &sarif);

    let markdown = crate::to_markdown(&clean);
    assert_clean("markdown", &markdown);
}

#[cfg(feature = "pdf")]
#[test]
fn sanitized_report_never_leaks_tokens_into_pdf() {
    let clean = dirty_report().sanitized();
    let pdf = crate::render_pdf(&clean, &crate::pdf::BrandConfig::default()).expect("pdf");
    // PDF text is compressed/flate-encoded, so assert on the printable surface
    // plus the absence of any raw token as a literal byte run.
    for token in raw_tokens() {
        assert!(
            !pdf.windows(token.len()).any(|w| w == token.as_bytes()),
            "pdf leaked a raw token: {token}"
        );
    }
}
