use sec_kit_core::ScanReport;
use sha2::{Digest, Sha256};

use super::canvas::{Canvas, Face, finish_document, hex_to_rgb};
use super::layout::{
    Cell, Theme, draw_verdict_banner, ensure_table_row_space, estimate_row_height, grade_color,
    header, humanize_target, severity_color, table_row, table_row_styled, table_section,
};
use super::{field, number, plural, rows};

pub(super) fn grade_rank(grade: &str) -> u8 {
    match grade {
        "A" => 0,
        "B" => 1,
        "C" => 2,
        "D" => 3,
        _ => 4,
    }
}

pub(super) fn certificate_digest(baseline: &ScanReport, current: &ScanReport) -> String {
    let mut hasher = Sha256::new();
    hasher.update(baseline.target.as_bytes());
    hasher.update(b"|");
    hasher.update(baseline.generated_at.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(current.target.as_bytes());
    hasher.update(b"|");
    hasher.update(current.generated_at.to_string().as_bytes());
    for finding in &current.findings {
        hasher.update(b"|");
        hasher.update(finding.rule_id.as_bytes());
        hasher.update(b":");
        hasher.update(finding.severity.as_str().as_bytes());
    }
    let hex = hex::encode(hasher.finalize());
    hex.chars().take(16).collect()
}

/// Lay out the Remediation Proof Certificate.
pub(super) fn render_proof(payload: &serde_json::Value) -> Vec<u8> {
    let theme = Theme::from_payload(payload);
    let profile = field(payload, "profile_label");
    let digest = field(payload, "certificate_digest");
    let footer_left = if digest.is_empty() {
        profile.to_owned()
    } else {
        format!("{profile} | Certificate SHA-256: {digest}")
    };
    let mut canvas = Canvas::new(footer_left);

    header(
        &mut canvas,
        &theme,
        "Remediation Proof Certificate",
        payload,
    );

    draw_verdict_banner(
        &mut canvas,
        &theme,
        field(payload, "verdict_kind"),
        field(payload, "verdict_title"),
        field(payload, "verdict_detail"),
    );

    table_section(&mut canvas, &theme, "Outcome");
    let outcome_headers: &[(f32, &str)] = &[
        (142.0, "Profile"),
        (170.0, "Before (Baseline)"),
        (170.0, "After (Current)"),
    ];
    table_row(
        &mut canvas,
        Face::Bold,
        9.5,
        theme.primary,
        outcome_headers,
        Some(theme.header_fill),
        Some(theme.hairline),
    );
    let before_cell = format!(
        "Grade {} ({})",
        field(payload, "before_grade"),
        plural(number(payload, "before_total"), "finding")
    );
    let after_cell = format!(
        "Grade {} ({})",
        field(payload, "after_grade"),
        plural(number(payload, "after_total"), "finding")
    );
    table_row_styled(
        &mut canvas,
        10.0,
        &[
            Cell {
                width: 142.0,
                text: field(payload, "profile_label"),
                face: Face::Bold,
                color: theme.primary,
            },
            Cell {
                width: 170.0,
                text: &before_cell,
                face: Face::Bold,
                color: grade_color(field(payload, "before_grade")),
            },
            Cell {
                width: 170.0,
                text: &after_cell,
                face: Face::Bold,
                color: grade_color(field(payload, "after_grade")),
            },
        ],
        None,
        Some(theme.hairline),
    );

    canvas.y -= 4.0;
    let unscanned_count = number(payload, "unscanned_count");
    let delta_summary = if unscanned_count > 0 {
        format!(
            "{} resolved, {} unchanged, {} new, {} out of scope.",
            number(payload, "resolved_count"),
            number(payload, "unchanged_count"),
            number(payload, "new_count"),
            unscanned_count
        )
    } else {
        format!(
            "{} resolved, {} unchanged, {} new.",
            number(payload, "resolved_count"),
            number(payload, "unchanged_count"),
            number(payload, "new_count"),
        )
    };
    canvas.paragraph(&delta_summary, Face::Regular, 9.5, theme.primary);
    canvas.line(
        &format!(
            "Baseline: {}  |  Current: {}",
            field(payload, "before_at"),
            field(payload, "after_at")
        ),
        Face::Regular,
        8.5,
        theme.muted,
        13.0,
    );
    let base_target = field(payload, "baseline_target");
    let cur_target = field(payload, "target");
    if !base_target.is_empty() && base_target != cur_target {
        canvas.paragraph(
            &format!(
                "Baseline scope: {}  |  Current scope: {}",
                humanize_target(base_target),
                humanize_target(cur_target)
            ),
            Face::Regular,
            8.5,
            hex_to_rgb("#B45309"),
        );
    }

    let resolved = rows(payload, "resolved");
    if !resolved.is_empty() {
        table_section(&mut canvas, &theme, "Resolved");
        let res_headers: &[(f32, &str)] =
            &[(64.0, "Rule"), (230.0, "Finding"), (188.0, "Controls")];
        table_row(
            &mut canvas,
            Face::Bold,
            8.5,
            theme.primary,
            res_headers,
            Some(theme.header_fill),
            Some(theme.hairline),
        );
        for (idx, row) in resolved.iter().enumerate() {
            let cells = [
                Cell {
                    width: 64.0,
                    text: field(row, "rule_id"),
                    face: Face::Mono,
                    color: hex_to_rgb("#15803D"),
                },
                Cell {
                    width: 230.0,
                    text: field(row, "title"),
                    face: Face::Regular,
                    color: theme.primary,
                },
                Cell {
                    width: 188.0,
                    text: field(row, "compliance"),
                    face: Face::Mono,
                    color: theme.muted,
                },
            ];
            let est = estimate_row_height(8.2, &cells);
            ensure_table_row_space(&mut canvas, &theme, est, 8.5, res_headers);
            let fill = if idx % 2 == 1 {
                Some(theme.zebra_fill)
            } else {
                None
            };
            table_row_styled(&mut canvas, 8.2, &cells, fill, Some(theme.hairline));
        }
    }

    let unscanned = rows(payload, "unscanned");
    if !unscanned.is_empty() {
        table_section(&mut canvas, &theme, "Not Re-Checked (Out of Scope)");
        let out_headers: &[(f32, &str)] = &[
            (62.0, "Rule"),
            (54.0, "Severity"),
            (228.0, "Finding"),
            (138.0, "Location"),
        ];
        table_row(
            &mut canvas,
            Face::Bold,
            8.5,
            theme.primary,
            out_headers,
            Some(theme.header_fill),
            Some(theme.hairline),
        );
        for (idx, row) in unscanned.iter().enumerate() {
            let loc = field(row, "location");
            let loc_display = if loc.is_empty() { "-" } else { loc };
            let cells = [
                Cell {
                    width: 62.0,
                    text: field(row, "rule_id"),
                    face: Face::Mono,
                    color: hex_to_rgb("#B45309"),
                },
                Cell {
                    width: 54.0,
                    text: field(row, "severity_label"),
                    face: Face::Bold,
                    color: theme.muted,
                },
                Cell {
                    width: 228.0,
                    text: field(row, "title"),
                    face: Face::Regular,
                    color: theme.primary,
                },
                Cell {
                    width: 138.0,
                    text: loc_display,
                    face: Face::Mono,
                    color: theme.muted,
                },
            ];
            let est = estimate_row_height(8.2, &cells);
            ensure_table_row_space(&mut canvas, &theme, est, 8.5, out_headers);
            let fill = if idx % 2 == 1 {
                Some(theme.zebra_fill)
            } else {
                None
            };
            table_row_styled(&mut canvas, 8.2, &cells, fill, Some(theme.hairline));
        }
    }

    let remaining = rows(payload, "remaining");
    if !remaining.is_empty() {
        table_section(&mut canvas, &theme, "Remaining");
        let rem_headers: &[(f32, &str)] = &[
            (62.0, "Rule"),
            (54.0, "Severity"),
            (228.0, "Finding"),
            (138.0, "Location"),
        ];
        table_row(
            &mut canvas,
            Face::Bold,
            8.5,
            theme.primary,
            rem_headers,
            Some(theme.header_fill),
            Some(theme.hairline),
        );
        for (idx, row) in remaining.iter().enumerate() {
            let sev = field(row, "severity");
            let loc = field(row, "location");
            let loc_display = if loc.is_empty() { "-" } else { loc };
            let cells = [
                Cell {
                    width: 62.0,
                    text: field(row, "rule_id"),
                    face: Face::Mono,
                    color: theme.primary,
                },
                Cell {
                    width: 54.0,
                    text: field(row, "severity_label"),
                    face: Face::Bold,
                    color: severity_color(sev),
                },
                Cell {
                    width: 228.0,
                    text: field(row, "title"),
                    face: Face::Regular,
                    color: theme.primary,
                },
                Cell {
                    width: 138.0,
                    text: loc_display,
                    face: Face::Mono,
                    color: theme.muted,
                },
            ];
            let est = estimate_row_height(8.2, &cells);
            ensure_table_row_space(&mut canvas, &theme, est, 8.5, rem_headers);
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
            (64.0, "Rule"),
            (196.0, "Finding"),
            (92.0, "Owner"),
            (130.0, "Expires"),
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
                    width: 64.0,
                    text: field(row, "rule_id"),
                    face: Face::Mono,
                    color: theme.primary,
                },
                Cell {
                    width: 196.0,
                    text: field(row, "title"),
                    face: Face::Regular,
                    color: theme.primary,
                },
                Cell {
                    width: 92.0,
                    text: field(row, "owner"),
                    face: Face::Regular,
                    color: theme.muted,
                },
                Cell {
                    width: 130.0,
                    text: field(row, "expires_on"),
                    face: Face::Mono,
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

    finish_document(canvas, "Remediation Proof Certificate")
}
