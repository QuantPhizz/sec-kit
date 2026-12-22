use sec_kit_core::{ScanReport, Severity};

use crate::brand::BrandConfig;
use crate::grade_for;

use super::canvas::{Canvas, Face, finish_document, text_width, wrap};
use super::layout::{
    Cell, Theme, draw_kpi_strip, ensure_table_row_space, estimate_row_height, header, section,
    severity_color, table_row, table_row_styled, table_section,
};
use super::{field, field_text, number, rows};

/// Lay out the Security Blueprint document.
pub(super) fn render_blueprint(payload: &serde_json::Value) -> Vec<u8> {
    let theme = Theme::from_payload(payload);
    let profile = field(payload, "profile_label");
    let version = field(payload, "tool_version");
    let footer_left = if version.is_empty() {
        profile.to_owned()
    } else {
        format!("{profile} | v{version}")
    };
    let mut canvas = Canvas::new(footer_left);

    header(&mut canvas, &theme, "Security Blueprint", payload);

    let grade = field(payload, "grade");
    let counts = payload.get("counts").cloned().unwrap_or_default();
    draw_kpi_strip(
        &mut canvas,
        &theme,
        grade,
        &counts,
        number(payload, "checks_run"),
        number(payload, "checks_skipped"),
    );

    table_section(&mut canvas, &theme, "Findings");
    let findings = rows(payload, "findings");
    if findings.is_empty() {
        canvas.paragraph(
            "No findings were recorded for this target.",
            Face::Regular,
            9.5,
            theme.muted,
        );
    } else {
        let header_cols: &[(f32, &str)] = &[
            (62.0, "Rule"),
            (54.0, "Severity"),
            (218.0, "Finding"),
            (148.0, "Location"),
        ];
        table_row(
            &mut canvas,
            Face::Bold,
            8.5,
            theme.primary,
            header_cols,
            Some(theme.header_fill),
            Some(theme.hairline),
        );
        for (idx, finding) in findings.iter().enumerate() {
            let sev = field(finding, "severity");
            let sev_label = field(finding, "severity_label");
            let location = field(finding, "location");
            let loc_display = if location.is_empty() { "-" } else { location };
            let cells = [
                Cell {
                    width: 62.0,
                    text: field(finding, "rule_id"),
                    face: Face::Mono,
                    color: theme.primary,
                },
                Cell {
                    width: 54.0,
                    text: sev_label,
                    face: Face::Bold,
                    color: severity_color(sev),
                },
                Cell {
                    width: 218.0,
                    text: field(finding, "title"),
                    face: Face::Regular,
                    color: theme.primary,
                },
                Cell {
                    width: 148.0,
                    text: loc_display,
                    face: Face::Mono,
                    color: theme.muted,
                },
            ];
            let est = estimate_row_height(8.2, &cells);
            ensure_table_row_space(&mut canvas, &theme, est, 8.5, header_cols);
            let fill = if idx % 2 == 1 {
                Some(theme.zebra_fill)
            } else {
                None
            };
            table_row_styled(&mut canvas, 8.2, &cells, fill, Some(theme.hairline));
        }
    }

    let actions = rows(payload, "top_actions");
    if !actions.is_empty() {
        section(&mut canvas, &theme, "Priority Actions");
        for (index, action) in actions.iter().enumerate() {
            let rule_id = field(action, "rule_id");
            let title = field(action, "title");
            let location = field(action, "location");
            let blast_radius = field(action, "blast_radius");
            let remediation = field(action, "remediation");
            let detail = field(action, "technical_detail");

            let heading = if rule_id.is_empty() {
                format!("{}. {title}", index + 1)
            } else if location.is_empty() {
                format!("{}. [{rule_id}] {title}", index + 1)
            } else {
                format!("{}. [{rule_id}] {title} ({location})", index + 1)
            };
            let why_text = if blast_radius.is_empty() {
                String::new()
            } else {
                format!("Why it matters: {blast_radius}")
            };
            let evidence_text = if detail.is_empty() {
                String::new()
            } else {
                let clipped: String = detail.chars().take(180).collect();
                let suffix = if detail.chars().count() > 180 {
                    "..."
                } else {
                    ""
                };
                format!("Evidence: {clipped}{suffix}")
            };
            let fix_text = if remediation.is_empty() {
                String::new()
            } else {
                format!("What to do: {remediation}")
            };

            // Measure the entire action item up front so it never splits mid-sentence
            // across a page boundary.
            let mut block_h = 6.0;
            block_h += wrap(&heading, Face::Bold, 9.2, text_width()).len() as f32 * (9.2 * 1.45);
            if !why_text.is_empty() {
                block_h +=
                    wrap(&why_text, Face::Regular, 8.5, text_width()).len() as f32 * (8.5 * 1.45);
            }
            if !evidence_text.is_empty() {
                block_h +=
                    wrap(&evidence_text, Face::Mono, 7.8, text_width()).len() as f32 * (7.8 * 1.45);
            }
            if !fix_text.is_empty() {
                block_h +=
                    wrap(&fix_text, Face::Regular, 8.5, text_width()).len() as f32 * (8.5 * 1.45);
            }

            canvas.reserve(block_h);
            canvas.y -= 4.0;
            canvas.paragraph(&heading, Face::Bold, 9.2, theme.primary);
            if !why_text.is_empty() {
                canvas.paragraph(&why_text, Face::Regular, 8.5, theme.muted);
            }
            if !evidence_text.is_empty() {
                canvas.paragraph(&evidence_text, Face::Mono, 7.8, theme.muted);
            }
            if !fix_text.is_empty() {
                canvas.paragraph(&fix_text, Face::Regular, 8.5, theme.primary);
            }
        }
    }

    let crosswalk = rows(payload, "crosswalk");
    if !crosswalk.is_empty() {
        table_section(&mut canvas, &theme, "Control Crosswalk");
        let cw_headers: &[(f32, &str)] = &[
            (64.0, "Rule"),
            (230.0, "Finding"),
            (188.0, "Compliance Controls"),
        ];
        table_row(
            &mut canvas,
            Face::Bold,
            8.5,
            theme.primary,
            cw_headers,
            Some(theme.header_fill),
            Some(theme.hairline),
        );
        for (idx, row) in crosswalk.iter().enumerate() {
            let controls = field_text(row, "tags");
            let cells = [
                Cell {
                    width: 64.0,
                    text: field(row, "rule_id"),
                    face: Face::Mono,
                    color: theme.primary,
                },
                Cell {
                    width: 230.0,
                    text: field(row, "title"),
                    face: Face::Regular,
                    color: theme.primary,
                },
                Cell {
                    width: 188.0,
                    text: &controls,
                    face: Face::Mono,
                    color: theme.accent,
                },
            ];
            let est = estimate_row_height(8.2, &cells);
            ensure_table_row_space(&mut canvas, &theme, est, 8.5, cw_headers);
            let fill = if idx % 2 == 1 {
                Some(theme.zebra_fill)
            } else {
                None
            };
            table_row_styled(&mut canvas, 8.2, &cells, fill, Some(theme.hairline));
        }
    }

    let waived = rows(payload, "waived");
    if !waived.is_empty() {
        table_section(&mut canvas, &theme, "Accepted Risks");
        let waived_headers: &[(f32, &str)] = &[
            (62.0, "Rule"),
            (152.0, "Finding"),
            (72.0, "Owner"),
            (72.0, "Expires"),
            (124.0, "Reason"),
        ];
        table_row(
            &mut canvas,
            Face::Bold,
            8.5,
            theme.primary,
            waived_headers,
            Some(theme.header_fill),
            Some(theme.hairline),
        );
        for (idx, row) in waived.iter().enumerate() {
            let cells = [
                Cell {
                    width: 62.0,
                    text: field(row, "rule_id"),
                    face: Face::Mono,
                    color: theme.primary,
                },
                Cell {
                    width: 152.0,
                    text: field(row, "title"),
                    face: Face::Regular,
                    color: theme.primary,
                },
                Cell {
                    width: 72.0,
                    text: field(row, "owner"),
                    face: Face::Regular,
                    color: theme.muted,
                },
                Cell {
                    width: 72.0,
                    text: field(row, "expires_on"),
                    face: Face::Mono,
                    color: theme.muted,
                },
                Cell {
                    width: 124.0,
                    text: field(row, "reason"),
                    face: Face::Regular,
                    color: theme.muted,
                },
            ];
            let est = estimate_row_height(8.2, &cells);
            ensure_table_row_space(&mut canvas, &theme, est, 8.5, waived_headers);
            let fill = if idx % 2 == 1 {
                Some(theme.zebra_fill)
            } else {
                None
            };
            table_row_styled(&mut canvas, 8.2, &cells, fill, Some(theme.hairline));
        }
    }

    finish_document(canvas, "sec-kit Security Blueprint")
}

/// JSON payload injected into the template.
pub(super) fn build_payload(report: &ScanReport, brand: &BrandConfig) -> serde_json::Value {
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
                "blast_radius": finding.blast_radius,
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

    let mut action_candidates: Vec<&sec_kit_core::Finding> = report
        .findings
        .iter()
        .filter(|finding| finding.severity >= Severity::Medium)
        .collect();
    action_candidates.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    let top_actions: Vec<serde_json::Value> = action_candidates
        .into_iter()
        .take(5)
        .map(|finding| {
            serde_json::json!({
                "rule_id": finding.rule_id,
                "title": finding.title,
                "location": finding.location.clone().unwrap_or_default(),
                "blast_radius": finding.blast_radius,
                "technical_detail": finding.technical_detail,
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
        "generated_at_display": report.generated_at.strftime("%Y-%m-%d %H:%M UTC").to_string(),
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
pub(super) fn formal_compliance(tags: &[String]) -> String {
    crate::crosswalk::formal_tags(tags.iter().map(String::as_str)).join(", ")
}

/// Placeholder values are treated as "not provided" so the template can omit them.
pub(super) fn engagement_or_empty(value: &str) -> String {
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
