//! Deterministic pure-Rust PDF engine (Spec 04 §5.4).
//!
//! Zero headless Chromium and zero typesetting engine: pages are laid out directly onto the PDF
//! content stream and drawn with the Standard-14 base fonts, so nothing is embedded and output is
//! byte-identical for identical input. The same-input-same-bytes property is what makes baselines
//! and diffs meaningful, and it is asserted by `output_is_deterministic`.

mod blueprint;
mod canvas;
mod layout;
mod proof;

#[cfg(test)]
mod tests;

use anyhow::Result;
use sec_kit_core::ScanReport;

use crate::brand::validate_color;
pub use crate::brand::{BrandConfig, sanitize_hex_color};
pub use crate::grade_for;
pub use blueprint::profile_label;
use blueprint::{build_payload, engagement_or_empty, formal_compliance, render_blueprint};
use proof::{certificate_digest, grade_rank, render_proof};

/// Render a scan report to PDF bytes.
pub fn render_pdf(report: &ScanReport, brand: &BrandConfig) -> Result<Vec<u8>> {
    let report = report.sanitized();
    let payload = build_payload(&report, brand);
    Ok(render_blueprint(&payload))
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
    let unscanned_count = diff.unscanned_findings.len();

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
                "severity": f.severity.as_str(),
                "severity_label": f.severity.as_str().to_uppercase(),
                "location": f.location.clone().unwrap_or_default(),
            })
        })
        .collect();

    let unscanned: Vec<serde_json::Value> = diff
        .unscanned_findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "rule_id": f.rule_id,
                "title": f.title,
                "severity_label": f.severity.as_str().to_uppercase(),
                "location": f.location.clone().unwrap_or_default(),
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

    let before_grade = grade_for(&before_counts);
    let after_grade = grade_for(&after_counts);
    let (verdict_kind, verdict_title, verdict_detail) = if diff.has_scope_mismatch() {
        (
            "warn",
            "SCOPE MISMATCH",
            format!(
                "Baseline included {} from scopes not re-checked in this scan. Out-of-scope items are listed separately and never certified as resolved.",
                plural(unscanned_count as u64, "finding")
            ),
        )
    } else if resolved_count > 0 && new_count == 0 {
        (
            "good",
            "VERIFIED IMPROVEMENT",
            format!(
                "{} resolved since baseline with zero new regressions.",
                plural(resolved_count as u64, "finding")
            ),
        )
    } else if new_count > resolved_count || grade_rank(after_grade) > grade_rank(before_grade) {
        (
            "bad",
            "POSTURE REGRESSED",
            format!(
                "{} introduced since baseline ({} resolved, {} unchanged).",
                plural(new_count as u64, "new finding"),
                resolved_count,
                unchanged_count
            ),
        )
    } else if resolved_count == 0 && new_count == 0 {
        (
            "neutral",
            "NO CHANGE",
            format!(
                "Posture is unchanged since baseline ({} unchanged).",
                unchanged_count
            ),
        )
    } else {
        (
            "info",
            "PARTIAL PROGRESS",
            format!(
                "{} resolved, {} new, {} unchanged since baseline.",
                resolved_count, new_count, unchanged_count
            ),
        )
    };

    let digest = certificate_digest(&baseline, &current);
    let same_minute = baseline.generated_at.strftime("%Y-%m-%d %H:%M").to_string()
        == current.generated_at.strftime("%Y-%m-%d %H:%M").to_string();
    let ts_fmt = if same_minute {
        "%Y-%m-%d %H:%M:%S UTC"
    } else {
        "%Y-%m-%d %H:%M UTC"
    };

    let payload = serde_json::json!({
        "agency_name": brand.agency_name,
        "client_name": brand.client_name,
        "engagement_id": engagement_or_empty(&brand.engagement_id),
        "primary_color": validate_color(&brand.primary_color).unwrap_or_else(|()| "#0F172A".to_owned()),
        "accent_color": validate_color(&brand.accent_color).unwrap_or_else(|()| "#2563EB".to_owned()),
        "profile_label": profile_label(current.profile),
        "target": current.target,
        "baseline_target": baseline.target,
        "tool_version": current.tool.version,
        "before_grade": before_grade,
        "after_grade": after_grade,
        "before_total": before_counts.total(),
        "after_total": after_counts.total(),
        "before_at": baseline.generated_at.strftime(ts_fmt).to_string(),
        "after_at": current.generated_at.strftime(ts_fmt).to_string(),
        "resolved_count": resolved_count,
        "unchanged_count": unchanged_count,
        "new_count": new_count,
        "unscanned_count": unscanned_count,
        "verdict_kind": verdict_kind,
        "verdict_title": verdict_title,
        "verdict_detail": verdict_detail,
        "certificate_digest": digest,
        "resolved": resolved,
        "remaining": remaining,
        "unscanned": unscanned,
        "waived": waived,
    });

    Ok(render_proof(&payload))
}

/// Read a string field from the payload, defaulting to empty.
pub(super) fn field<'a>(payload: &'a serde_json::Value, key: &str) -> &'a str {
    payload.get(key).and_then(|v| v.as_str()).unwrap_or("")
}

/// Read a string or string-array field (joining array elements with `", "`).
pub(super) fn field_text(payload: &serde_json::Value, key: &str) -> String {
    match payload.get(key) {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect::<Vec<_>>()
            .join(", "),
        _ => String::new(),
    }
}

/// Render a count with a correct noun, so a certificate never reads "1 findings".
pub(super) fn plural(count: u64, noun: &str) -> String {
    if count == 1 {
        format!("{count} {noun}")
    } else {
        format!("{count} {noun}s")
    }
}

/// Read an integer field from the payload, defaulting to zero.
pub(super) fn number(payload: &serde_json::Value, key: &str) -> u64 {
    payload.get(key).and_then(|v| v.as_u64()).unwrap_or(0)
}

/// Iterate a payload array as objects, skipping anything that is not one.
pub(super) fn rows<'a>(payload: &'a serde_json::Value, key: &str) -> &'a [serde_json::Value] {
    payload
        .get(key)
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[])
}
