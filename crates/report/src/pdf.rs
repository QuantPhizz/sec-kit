//! Deterministic Typst PDF engine (Spec 04 §5.4).
//!
//! Zero headless Chromium: `typst` and `typst-pdf` are linked directly and all
//! fonts are embedded, so output is byte-identical for identical input.

use std::path::PathBuf;
use std::sync::LazyLock;

use anyhow::{Result, anyhow, bail};
use sec_kit_core::{ScanReport, Severity};
use typst::diag::{FileError, FileResult};
use typst::foundations::{Bytes, Datetime};
use typst::syntax::{FileId, Source};
use typst::text::{Font, FontBook};
use typst::utils::LazyHash;
use typst::{Library, LibraryExt, World};

const TEMPLATE: &str = include_str!("templates/blueprint.typ");
const PROOF_TEMPLATE: &str = include_str!("templates/proof.typ");
const DATA_PLACEHOLDER: &str = "__SEC_KIT_DATA__";

/// Agency branding loaded from `brand.toml`.
#[derive(Debug, Clone)]
pub struct BrandConfig {
    pub agency_name: String,
    pub client_name: String,
    pub engagement_id: String,
    pub primary_color: String,
    pub accent_color: String,
}

impl Default for BrandConfig {
    fn default() -> Self {
        Self {
            agency_name: "sec-kit".to_owned(),
            client_name: "Confidential".to_owned(),
            engagement_id: "N/A".to_owned(),
            primary_color: "#0F172A".to_owned(),
            accent_color: "#2563EB".to_owned(),
        }
    }
}

impl BrandConfig {
    /// Parse the minimal `brand.toml` subset used by the spec.
    pub fn parse_toml(text: &str) -> Self {
        let mut config = Self::default();
        for line in text.lines() {
            let line = strip_toml_comment(line).trim();
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim().trim_matches('"').trim_matches('\'').to_owned();
            match key.trim() {
                "agency_name" => config.agency_name = value,
                "client_name" => config.client_name = value,
                "engagement_id" => config.engagement_id = value,
                "primary_color" => {
                    config.primary_color = sanitize_hex_color(&value, "#0F172A");
                }
                "accent_color" => {
                    config.accent_color = sanitize_hex_color(&value, "#2563EB");
                }
                _ => {}
            }
        }
        config
    }
}

/// Strip `#` comments only outside single- or double-quoted values so hex colors
/// such as `accent_color = "#DC2626" # brand red` survive intact.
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

/// Validate a 6-digit `#RRGGBB` hex color, returning `fallback` when invalid.
pub fn sanitize_hex_color(value: &str, fallback: &str) -> String {
    validate_color(value.trim()).unwrap_or_else(|()| fallback.to_owned())
}

fn validate_color(value: &str) -> std::result::Result<String, ()> {
    if value.len() == 7
        && value.starts_with('#')
        && value[1..].chars().all(|c| c.is_ascii_hexdigit())
    {
        Ok(value.to_ascii_uppercase())
    } else {
        Err(())
    }
}

/// Minimal deterministic font subset used by `blueprint.typ` (~949 KB vs ~9.6 MB
/// for the full `typst-assets/fonts` bundle). See `src/fonts/NOTICE.txt` for licenses.
const EMBEDDED_FONTS: &[&[u8]] = &[
    include_bytes!("fonts/LibertinusSerif-Regular.otf"),
    include_bytes!("fonts/LibertinusSerif-Bold.otf"),
    include_bytes!("fonts/DejaVuSansMono.ttf"),
];

static FONTS: LazyLock<(FontBook, Vec<Font>)> = LazyLock::new(|| {
    let mut book = FontBook::new();
    let mut fonts = Vec::new();
    for data in EMBEDDED_FONTS {
        let bytes = Bytes::new(*data);
        let mut index = 0u32;
        while let Some(font) = Font::new(bytes.clone(), index) {
            book.push(font.info().clone());
            fonts.push(font);
            index += 1;
        }
    }
    (book, fonts)
});

static LIBRARY: LazyLock<LazyHash<Library>> = LazyLock::new(|| LazyHash::new(Library::default()));

/// A `typst::World` backed entirely by in-memory, embedded resources.
struct SecKitTypstWorld {
    source: Source,
    book: LazyHash<FontBook>,
    fonts: Vec<Font>,
}

impl SecKitTypstWorld {
    fn new(source_text: String) -> Self {
        let (book, fonts) = &*FONTS;
        Self {
            source: Source::detached(source_text),
            book: LazyHash::new(book.clone()),
            fonts: fonts.clone(),
        }
    }
}

impl World for SecKitTypstWorld {
    fn library(&self) -> &LazyHash<Library> {
        &LIBRARY
    }

    fn book(&self) -> &LazyHash<FontBook> {
        &self.book
    }

    fn main(&self) -> FileId {
        self.source.id()
    }

    fn source(&self, id: FileId) -> FileResult<Source> {
        if id == self.source.id() {
            Ok(self.source.clone())
        } else {
            Err(FileError::NotFound(PathBuf::from("/missing.typ")))
        }
    }

    fn file(&self, id: FileId) -> FileResult<Bytes> {
        self.source(id)
            .map(|source| Bytes::from_string(source.text().to_string()))
    }

    fn font(&self, index: usize) -> Option<Font> {
        self.fonts.get(index).cloned()
    }

    fn today(&self, _offset: Option<typst::foundations::Duration>) -> Option<Datetime> {
        // Fixed date keeps embedded metadata deterministic.
        Datetime::from_ymd(2026, 1, 1)
    }
}

/// Render a scan report to PDF bytes.
pub fn render_pdf(report: &ScanReport, brand: &BrandConfig) -> Result<Vec<u8>> {
    let report = report.sanitized();
    let payload = build_payload(&report, brand);
    compile_typst_pdf(TEMPLATE, &payload)
}

/// Render a Before -> After Remediation Proof Certificate PDF comparing `baseline`
/// against `current` (Spec 06 Wave 5B).
pub fn render_proof_pdf(
    baseline: &ScanReport,
    current: &ScanReport,
    brand: &BrandConfig,
) -> Result<Vec<u8>> {
    let baseline = baseline.sanitized();
    let current = current.sanitized();
    let diff = crate::drift::drift(&current, &baseline);
    let before_counts = baseline.counts();
    let after_counts = current.counts();
    let (new_count, resolved_count, unchanged_count) = diff.counts();

    let resolved: Vec<serde_json::Value> = diff
        .resolved_findings
        .iter()
        .map(|f| {
            let controls = formal_compliance(&f.compliance_tags);
            serde_json::json!({
                "rule_id": f.rule_id,
                "title": f.title,
                "severity_label": f.severity.as_str().to_uppercase(),
                "compliance": if controls.is_empty() { "Best Practice".to_owned() } else { controls },
            })
        })
        .collect();

    let remaining: Vec<serde_json::Value> = current
        .findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "rule_id": f.rule_id,
                "title": f.title,
                "severity_label": f.severity.as_str().to_uppercase(),
            })
        })
        .collect();

    let waived: Vec<serde_json::Value> = current
        .waived
        .iter()
        .map(|w| {
            serde_json::json!({
                "rule_id": w.finding.rule_id,
                "title": w.finding.title,
                "owner": w.owner,
                "expires_on": w.expires_on,
                "reason": w.reason,
            })
        })
        .collect();

    let payload = serde_json::json!({
        "agency_name": brand.agency_name,
        "client_name": brand.client_name,
        "engagement_id": engagement_or_empty(&brand.engagement_id),
        "primary_color": validate_color(&brand.primary_color).unwrap_or_else(|()| "#0F172A".to_owned()),
        "accent_color": validate_color(&brand.accent_color).unwrap_or_else(|()| "#2563EB".to_owned()),
        "profile_label": profile_label(current.profile),
        "target": current.target,
        "tool_version": current.tool.version,
        "before_grade": grade_for(&before_counts),
        "after_grade": grade_for(&after_counts),
        "before_total": before_counts.total(),
        "after_total": after_counts.total(),
        "before_at": baseline.generated_at.strftime("%Y-%m-%d %H:%M UTC").to_string(),
        "after_at": current.generated_at.strftime("%Y-%m-%d %H:%M UTC").to_string(),
        "resolved_count": resolved_count,
        "unchanged_count": unchanged_count,
        "new_count": new_count,
        "resolved": resolved,
        "remaining": remaining,
        "waived": waived,
    });

    compile_typst_pdf(PROOF_TEMPLATE, &payload)
}

fn compile_typst_pdf(template: &str, payload: &serde_json::Value) -> Result<Vec<u8>> {
    let literal = to_typst_literal(payload);
    let source_text = template.replace(DATA_PLACEHOLDER, &literal);

    let world = SecKitTypstWorld::new(source_text);
    let warned = typst::compile::<typst_layout::PagedDocument>(&world);
    let document = warned.output.map_err(|errors| {
        anyhow!(
            "typst compilation failed: {}",
            format_diagnostics(errors.as_slice())
        )
    })?;

    let options = typst_pdf::PdfOptions {
        timestamp: Some(typst_pdf::Timestamp::new_utc(
            Datetime::from_ymd(2026, 1, 1).ok_or_else(|| anyhow!("invalid fixed date"))?,
        )),
        ..Default::default()
    };
    let bytes = typst_pdf::pdf(&document, &options).map_err(|errors| {
        anyhow!(
            "pdf export failed: {}",
            format_diagnostics(errors.as_slice())
        )
    })?;

    if !bytes.starts_with(b"%PDF-") {
        bail!("generated artifact is not a PDF");
    }
    Ok(bytes)
}

fn format_diagnostics(errors: &[typst::diag::SourceDiagnostic]) -> String {
    errors
        .iter()
        .map(|error| error.message.to_string())
        .collect::<Vec<_>>()
        .join("; ")
}

/// JSON payload injected into the template.
fn build_payload(report: &ScanReport, brand: &BrandConfig) -> serde_json::Value {
    let report = report.sanitized();
    let report = &report;
    let counts = report.counts();
    let grade = grade_for(&counts);
    let mut findings: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|finding| {
            serde_json::json!({
                "rule_id": finding.rule_id,
                "title": finding.title,
                "severity": finding.severity.as_str(),
                "severity_label": finding.severity.as_str().to_uppercase(),
                "domain": finding.domain.as_str(),
                "plain_summary": finding.plain_summary,
                "technical_detail": finding.technical_detail,
                "location": finding.location.clone().unwrap_or_default(),
                "remediation": finding.remediation,
                "auto_fixable": finding.auto_fixable,
                "compliance": formal_compliance(&finding.compliance_tags),
            })
        })
        .collect();
    findings.sort_by(|a, b| {
        let rank = |value: &serde_json::Value| match value["severity"].as_str().unwrap_or("") {
            "critical" => 0,
            "high" => 1,
            "medium" => 2,
            "low" => 3,
            _ => 4,
        };
        rank(a).cmp(&rank(b))
    });

    let mut crosswalk: Vec<serde_json::Value> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for finding in &report.findings {
        if seen.contains(&finding.rule_id) {
            continue;
        }
        seen.push(finding.rule_id.clone());
        let tags =
            crate::crosswalk::formal_tags(finding.compliance_tags.iter().map(String::as_str));
        if tags.is_empty() {
            continue;
        }
        crosswalk.push(serde_json::json!({
            "rule_id": finding.rule_id,
            "title": finding.title,
            "tags": tags,
        }));
    }
    crosswalk.sort_by(|a, b| a["rule_id"].as_str().cmp(&b["rule_id"].as_str()));

    let top_actions: Vec<serde_json::Value> = report
        .findings
        .iter()
        .filter(|finding| finding.severity >= Severity::High)
        .take(3)
        .map(|finding| {
            serde_json::json!({
                "title": finding.title,
                "remediation": finding.remediation,
            })
        })
        .collect();

    let waived: Vec<serde_json::Value> = report
        .waived
        .iter()
        .map(|w| {
            serde_json::json!({
                "rule_id": w.finding.rule_id,
                "title": w.finding.title,
                "severity_label": w.finding.severity.as_str().to_uppercase(),
                "owner": w.owner,
                "expires_on": w.expires_on,
                "reason": w.reason,
            })
        })
        .collect();

    serde_json::json!({
        "agency_name": brand.agency_name,
        "client_name": brand.client_name,
        "engagement_id": engagement_or_empty(&brand.engagement_id),
        "primary_color": brand.primary_color,
        "accent_color": brand.accent_color,
        "profile": report.profile.as_str(),
        "profile_label": profile_label(report.profile),
        "target": report.target,
        "generated_at": report.generated_at.to_string(),
        "tool_version": report.tool.version,
        "schema_version": report.schema_version,
        "checks_run": report.checks_run,
        "checks_skipped": report.checks_skipped,
        "grade": grade,
        "counts": {
            "critical": counts.critical,
            "high": counts.high,
            "medium": counts.medium,
            "low": counts.low,
            "info": counts.info,
            "total": counts.total(),
        },
        "findings": findings,
        "waived": waived,
        "crosswalk": crosswalk,
        "top_actions": top_actions,
    })
}

/// Join only formal compliance identifiers for customer-facing output.
fn formal_compliance(tags: &[String]) -> String {
    crate::crosswalk::formal_tags(tags.iter().map(String::as_str)).join(", ")
}

/// Placeholder values are treated as "not provided" so the template can omit them.
fn engagement_or_empty(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("n/a") || trimmed == "-" {
        String::new()
    } else {
        trimmed.to_owned()
    }
}

/// Human-facing tier name used in the footer and cover badge.
pub fn profile_label(profile: sec_kit_core::Profile) -> &'static str {
    match profile {
        sec_kit_core::Profile::Family => "Family Shield",
        sec_kit_core::Profile::Starter => "AI Starter Kit",
        sec_kit_core::Profile::Pro => "Professional",
        sec_kit_core::Profile::Agency => "Agency",
    }
}

/// Posture grade derived from severity distribution.
pub fn grade_for(counts: &sec_kit_core::SeverityCounts) -> &'static str {
    if counts.critical > 0 {
        "F"
    } else if counts.high >= 3 {
        "D"
    } else if counts.high > 0 {
        "C"
    } else if counts.medium > 0 {
        "B"
    } else {
        "A"
    }
}

/// Render a JSON value as a native Typst literal.
///
/// Avoids `json.decode` (not present in every Typst build) and needs no
/// string-literal escaping beyond backslash and quote handling.
fn to_typst_literal(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "none".to_owned(),
        serde_json::Value::Bool(flag) => flag.to_string(),
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::String(text) => format!("\"{}\"", escape_typst_string(text)),
        serde_json::Value::Array(values) => {
            if values.is_empty() {
                return "()".to_owned();
            }
            let items: Vec<String> = values.iter().map(to_typst_literal).collect();
            // A single-element array needs a trailing comma in Typst.
            if items.len() == 1 {
                format!("({},)", items[0])
            } else {
                format!("({})", items.join(", "))
            }
        }
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                return "(:)".to_owned();
            }
            let entries: Vec<String> = map
                .iter()
                .map(|(key, value)| format!("{key}: {}", to_typst_literal(value)))
                .collect();
            format!("({})", entries.join(", "))
        }
    }
}

/// Escape a string for embedding inside a Typst string literal.
fn escape_typst_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 16);
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_kit_core::{Domain, Finding, Profile};

    fn sample() -> ScanReport {
        let mut report = ScanReport::new(Profile::Pro, "repo:/work/app");
        report.checks_run = 12;
        report.push(
            Finding::named("PQ-002", "No post-quantum key exchange", Severity::High)
                .with_plain_summary(
                    "Recorded traffic could be decrypted by a future quantum computer.",
                )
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
            .with_remediation("Enable FileVault."),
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
        // Same report instance: `generated_at` is part of the payload.
        let report = sample();
        let a = render_pdf(&report, &BrandConfig::default()).unwrap();
        let b = render_pdf(&report, &BrandConfig::default()).unwrap();
        assert_eq!(a, b, "typst output must be byte-stable");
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

        // The document renders with the profile label and no placeholder text.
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
    fn typst_literal_handles_nesting_and_single_element_arrays() {
        let value = serde_json::json!({
            "one": [1],
            "empty": [],
            "nested": {"quoted": "a \"b\" c", "flag": true}
        });
        let literal = to_typst_literal(&value);
        assert!(literal.contains("one: (1,)"));
        assert!(literal.contains("empty: ()"));
        assert!(literal.contains("flag: true"));
        assert!(literal.contains("\\\""));
    }

    #[test]
    fn escaping_produces_a_typst_literal() {
        let escaped = escape_typst_string("a\"b\\c\nd");
        assert!(escaped.contains("\\\""));
        assert!(!escaped.contains('\n'));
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
}
