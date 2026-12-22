use super::*;
use sec_kit_core::Severity;

use super::blueprint::build_payload;
use super::canvas::*;
use super::layout::*;

use sec_kit_core::{Domain, Finding, Profile};

fn extract_pdf_streams(pdf_bytes: &[u8]) -> String {
    use flate2::read::ZlibDecoder;
    use std::io::Read;

    let mut combined = String::new();
    let needle = b"stream\n";
    let end_needle = b"\nendstream";
    let mut cursor = 0usize;
    while let Some(pos) = pdf_bytes[cursor..]
        .windows(needle.len())
        .position(|w| w == needle)
    {
        let start = cursor + pos + needle.len();
        let Some(end_rel) = pdf_bytes[start..]
            .windows(end_needle.len())
            .position(|w| w == end_needle)
        else {
            break;
        };
        let raw = &pdf_bytes[start..start + end_rel];
        let mut decoder = ZlibDecoder::new(raw);
        let mut text = String::new();
        if decoder.read_to_string(&mut text).is_ok() {
            combined.push_str(&text);
            combined.push('\n');
        }
        cursor = start + end_rel + end_needle.len();
    }
    combined
}

fn sample() -> ScanReport {
    let mut report = ScanReport::new(Profile::Pro, "repo:/work/app");
    report.checks_run = 12;
    report.push(
        Finding::named("PQ-002", "No post-quantum key exchange", Severity::High)
            .with_plain_summary(
                "Recorded traffic could be decrypted by a future quantum computer.",
            )
            .with_blast_radius("Encrypted web traffic negotiated without quantum-resistant key exchange can be recorded now and decrypted in the future.")
            .with_technical_detail("negotiated X25519")
            .with_location("src/net.rs:42")
            .with_remediation("Enable X25519MLKEM768.")
            .with_compliance_tag("NIST-PQC-203"),
    );
    report.push(
        Finding::new(
            "OS-001",
            "Disk encryption disabled",
            Severity::Critical,
            Domain::OsHygiene,
        )
        .with_plain_summary("The disk is not encrypted.")
        .with_location("startup disk")
        .with_remediation("Enable FileVault.")
        .with_compliance_tag("SOC2-CC6.1"),
    );
    report
}

#[test]
fn renders_a_pdf_with_magic_bytes() {
    let bytes = render_pdf(&sample(), &BrandConfig::default()).unwrap();
    assert!(bytes.starts_with(b"%PDF-"), "missing %PDF- header");
    assert!(
        bytes.len() > 2_000,
        "suspiciously small PDF: {}",
        bytes.len()
    );
}

#[test]
fn output_is_deterministic() {
    let report = sample();
    let a = render_pdf(&report, &BrandConfig::default()).unwrap();
    let b = render_pdf(&report, &BrandConfig::default()).unwrap();
    assert_eq!(a, b, "PDF output must be byte-stable");
}

#[test]
fn blueprint_renders_crosswalk_controls_forward_order_and_clean_rules() {
    let bytes = render_pdf(&sample(), &BrandConfig::default()).unwrap();
    let ops = extract_pdf_streams(&bytes);

    // Control Crosswalk must actually print the compliance identifiers into the stream.
    assert!(
        ops.contains("NIST-PQC-203"),
        "Blueprint crosswalk stream is missing NIST-PQC-203"
    );
    assert!(
        ops.contains("SOC2-CC6.1"),
        "Blueprint crosswalk stream is missing SOC2-CC6.1"
    );
    // Never emit "Prepared for Confidential" on default branding.
    assert!(
        !ops.contains("Prepared for Confidential"),
        "default brand must not print 'Prepared for Confidential'"
    );
    // Reading order must be top-to-bottom: title appears before Findings before Crosswalk.
    let title_pos = ops.find("(Security Blueprint)").expect("title missing");
    let findings_pos = ops.find("(Findings)").expect("Findings heading missing");
    let crosswalk_pos = ops
        .find("(Control Crosswalk)")
        .expect("Control Crosswalk heading missing");
    assert!(
        title_pos < findings_pos && findings_pos < crosswalk_pos,
        "PDF content stream order is reversed or scrambled"
    );
    // Valid PDF metadata date (never month 00).
    let raw = String::from_utf8_lossy(&bytes);
    assert!(
        !raw.contains("D:202600"),
        "invalid month 00 in PDF metadata"
    );

    // Geometry guard: every 0.5pt table divider rule must sit strictly below every
    // text baseline on the preceding row (zero strikethrough overlap).
    let mut last_text_y: Option<f32> = None;
    for line in ops.lines() {
        if line.starts_with("BT ")
            && let Some(td) = line.find(" Td ")
        {
            let prefix = &line[..td];
            let mut toks = prefix.split_whitespace().rev();
            if let Some(y_str) = toks.next()
                && let Ok(y) = y_str.parse::<f32>()
            {
                last_text_y = Some(match last_text_y {
                    Some(prev) => prev.min(y),
                    None => y,
                });
            }
        } else if line.ends_with(" 0.5 re f") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 8
                && let Ok(rule_y) = parts[5].parse::<f32>()
                && let Some(min_text_y) = last_text_y
            {
                assert!(
                    rule_y <= min_text_y - 3.0,
                    "table hairline at y={rule_y} overlaps or crowds text baseline y={min_text_y}"
                );
            }
            last_text_y = None;
        }
    }
}

#[test]
fn proof_pdf_flags_scope_mismatch_and_uses_profile_header() {
    let mut before = ScanReport::new(Profile::Agency, "host:macos,ai-stack:global");
    before.push(
        Finding::named("OS-002", "Firewall does not block all", Severity::Low)
            .with_compliance_tag("SOC2-CC6.6"),
    );
    before.push(
        Finding::named("MCP-002", "Claude Code hooks", Severity::Medium)
            .with_location("~/.claude/settings.json")
            .with_compliance_tag("OWASP-AGENTIC-04"),
    );
    let mut after = ScanReport::new(Profile::Agency, "host:macos");
    after.push(
        Finding::named("OS-002", "Firewall does not block all", Severity::Low)
            .with_location("macOS Firewall")
            .with_compliance_tag("SOC2-CC6.6"),
    );

    let bytes = render_proof_pdf(&before, &after, &BrandConfig::default()).unwrap();
    let ops = extract_pdf_streams(&bytes);
    assert!(
        ops.contains("(Profile)"),
        "Outcome table must use Profile header"
    );
    assert!(
        ops.contains("(SCOPE MISMATCH)"),
        "Scope mismatch banner must appear when baseline had unscanned scopes"
    );
    assert!(
        ops.contains("(Not Re-Checked \\(Out of Scope\\))"),
        "Unscanned MCP-002 must appear in Out of Scope section"
    );
    assert!(
        !ops.contains("(Resolved)"),
        "No finding was actually resolved, so Resolved section must not appear"
    );
}

#[test]
fn proof_pdf_shows_seconds_when_baseline_and_current_share_the_same_minute() {
    let mut before = ScanReport::new(Profile::Pro, "host:macos");
    before.generated_at = "2026-12-21T21:08:12Z".parse().unwrap();
    before.push(Finding::named("MCP-002", "Hooks", Severity::Medium));

    let mut after = ScanReport::new(Profile::Pro, "host:macos");
    after.generated_at = "2026-12-21T21:08:19Z".parse().unwrap();

    let bytes = render_proof_pdf(&before, &after, &BrandConfig::default()).unwrap();
    let ops = extract_pdf_streams(&bytes);
    assert!(
        ops.contains("21:08:12 UTC"),
        "expected seconds on baseline: {ops}"
    );
    assert!(
        ops.contains("21:08:19 UTC"),
        "expected seconds on current: {ops}"
    );
}

#[test]
fn table_section_never_orphans_header_without_data_row() {
    let mut canvas = Canvas::new("Pro".to_owned());
    let theme = Theme::from_payload(&serde_json::json!({}));
    // Position cursor so heading+header (46pt) would fit, but heading+header+row1 (92pt) must break.
    canvas.y = MARGIN_BOTTOM + 70.0;
    table_section(&mut canvas, &theme, "Control Crosswalk");
    assert_eq!(
        canvas.pages.len(),
        2,
        "table_section must break before drawing an orphaned header with no room for row 1"
    );
}

#[test]
fn branding_changes_output() {
    let brand = BrandConfig {
        agency_name: "Acme Cyber Advisory".to_owned(),
        client_name: "Northwind Labs".to_owned(),
        engagement_id: "ENG-2026-042".to_owned(),
        ..BrandConfig::default()
    };
    let a = render_pdf(&sample(), &BrandConfig::default()).unwrap();
    let b = render_pdf(&sample(), &brand).unwrap();
    assert_ne!(a, b);
}

#[test]
fn brand_toml_parses() {
    let brand = BrandConfig::parse_toml(
        "agency_name = \"Acme\"\nclient_name = \"Northwind\"\nengagement_id = \"ENG-1\"\nprimary_color = \"#0f172a\"\n",
    );
    assert_eq!(brand.agency_name, "Acme");
    assert_eq!(brand.client_name, "Northwind");
    assert_eq!(brand.primary_color, "#0F172A");
}

#[test]
fn invalid_colors_fall_back() {
    let brand = BrandConfig::parse_toml("primary_color = \"red\"\n");
    assert_eq!(brand.primary_color, "#0F172A");
}

#[test]
fn payload_omits_engagement_when_unset() {
    let payload = build_payload(&sample(), &BrandConfig::default());
    assert_eq!(
        payload["engagement_id"], "",
        "default engagement must be empty so the row is omitted"
    );
    assert_eq!(payload["profile_label"], "Professional");
    assert!(
        !payload.to_string().contains("N/A"),
        "no placeholder may survive into the document"
    );
}

#[test]
fn footer_uses_the_profile_label() {
    let mut report = sample();
    report.profile = Profile::Family;
    let payload = build_payload(&report, &BrandConfig::default());
    assert_eq!(payload["profile_label"], "Family Shield");
    assert_eq!(profile_label(Profile::Starter), "AI Starter Kit");
    assert_eq!(profile_label(Profile::Agency), "Agency");

    let bytes = render_pdf(&report, &BrandConfig::default()).unwrap();
    assert!(bytes.starts_with(b"%PDF-"));
}

#[test]
fn engagement_is_kept_when_supplied() {
    let brand = BrandConfig {
        engagement_id: "ENG-2026-042".to_owned(),
        ..BrandConfig::default()
    };
    let payload = build_payload(&sample(), &brand);
    assert_eq!(payload["engagement_id"], "ENG-2026-042");
}

#[test]
fn crosswalk_and_controls_exclude_internal_tags() {
    let mut report = ScanReport::new(Profile::Family, "host:test");
    report.push(
        Finding::named("NET-002", "Listener", Severity::Medium)
            .with_technical_detail("0.0.0.0:8080 (node)")
            .with_compliance_tag("ingress")
            .with_compliance_tag("exposure")
            .with_compliance_tag("SOC2-CC6.6"),
    );
    let payload = build_payload(&report, &BrandConfig::default());

    let finding = &payload["findings"][0];
    assert_eq!(finding["compliance"], "SOC2-CC6.6");
    assert!(!finding["compliance"].to_string().contains("ingress"));

    let tags = payload["crosswalk"][0]["tags"].as_array().unwrap();
    assert_eq!(tags.len(), 1);
    assert_eq!(tags[0], "SOC2-CC6.6");
}

#[test]
fn crosswalk_omits_rows_without_formal_tags() {
    let mut report = ScanReport::new(Profile::Family, "host:test");
    report.push(
        Finding::named("PERSIST-001", "Startup item", Severity::High)
            .with_compliance_tag("unsign ed")
            .with_compliance_tag("ingress"),
    );
    let payload = build_payload(&report, &BrandConfig::default());
    assert_eq!(
        payload["crosswalk"].as_array().unwrap().len(),
        0,
        "internal hints alone must not create a crosswalk row"
    );
}

#[test]
fn grades_follow_severity_distribution() {
    use sec_kit_core::SeverityCounts;
    let mut counts = SeverityCounts::default();
    assert_eq!(grade_for(&counts), "A");
    counts.medium = 1;
    assert_eq!(grade_for(&counts), "B");
    counts.high = 1;
    assert_eq!(grade_for(&counts), "C");
    counts.high = 3;
    assert_eq!(grade_for(&counts), "D");
    counts.critical = 1;
    assert_eq!(grade_for(&counts), "F");
}

#[test]
fn secrets_never_reach_the_pdf_payload() {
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
    let payload = build_payload(&report, &BrandConfig::default());
    let text = payload.to_string();
    assert!(!text.contains("sk-proj-"));
    assert!(!text.contains("alice"));
}

#[test]
fn proof_pdf_renders_before_and_after_deterministically() {
    let mut before = ScanReport::new(Profile::Agency, "repo:/w");
    before.push(
        Finding::new(
            "SECRET-001",
            "Hardcoded API key",
            Severity::Critical,
            Domain::SecretsAtRest,
        )
        .with_compliance_tag("SOC2-CC6.1"),
    );
    let after = ScanReport::new(Profile::Agency, "repo:/w");
    let brand = BrandConfig {
        agency_name: "Acme Security".to_owned(),
        client_name: "Northwind".to_owned(),
        engagement_id: "ENG-2026-099".to_owned(),
        ..BrandConfig::default()
    };
    let a = render_proof_pdf(&before, &after, &brand).unwrap();
    let b = render_proof_pdf(&before, &after, &brand).unwrap();
    assert!(a.starts_with(b"%PDF-"));
    assert_eq!(a, b);
}

#[test]
fn brand_toml_preserves_quoted_hex_colors_and_strips_trailing_comments() {
    let toml = r##"
# Header comment
agency_name = "Red Team #1" # inline comment
client_name = "Northwind"
engagement_id = "ENG-2026-042"
primary_color = "#1e293b" # slate
accent_color = "#dc2626" # crimson
"##;
    let cfg = BrandConfig::parse_toml(toml);
    assert_eq!(cfg.agency_name, "Red Team #1");
    assert_eq!(cfg.primary_color, "#1E293B");
    assert_eq!(cfg.accent_color, "#DC2626");
}

#[test]
fn blueprint_and_proof_pdf_render_waived_findings_cleanly() {
    let mut before = ScanReport::new(Profile::Agency, "repo:/w");
    before.push(Finding::named("MCP-003", "Bypass mode", Severity::Critical));
    let mut after = ScanReport::new(Profile::Agency, "repo:/w");
    after.waived.push(sec_kit_core::WaivedFinding {
        finding: Finding::named("NET-002", "Local port", Severity::Low),
        reason: "Approved dev daemon".to_owned(),
        owner: "platform-sec".to_owned(),
        expires_on: "2027-06-01".to_owned(),
    });
    let brand = BrandConfig::default();
    let blueprint = render_pdf(&after, &brand).unwrap();
    let proof = render_proof_pdf(&before, &after, &brand).unwrap();
    assert!(blueprint.starts_with(b"%PDF-"));
    assert!(proof.starts_with(b"%PDF-"));
}
