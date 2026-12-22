use crate::brand::validate_color;

use super::canvas::{Canvas, Face, MARGIN_X, Rgb, hex_to_rgb, text_width, wrap};
use super::{field, number, plural};

/// Theme colours resolved from the brand config.
pub(super) struct Theme {
    pub(super) primary: Rgb,
    pub(super) accent: Rgb,
    pub(super) muted: Rgb,
    pub(super) hairline: Rgb,
    pub(super) header_fill: Rgb,
    pub(super) zebra_fill: Rgb,
}

impl Theme {
    pub(super) fn from_payload(payload: &serde_json::Value) -> Self {
        let get = |key: &str, fallback: &str| {
            payload
                .get(key)
                .and_then(|v| v.as_str())
                .map(|v| validate_color(v).unwrap_or_else(|()| fallback.to_owned()))
                .unwrap_or_else(|| fallback.to_owned())
        };
        Self {
            primary: hex_to_rgb(&get("primary_color", "#0F172A")),
            accent: hex_to_rgb(&get("accent_color", "#2563EB")),
            muted: hex_to_rgb("#475569"),
            hairline: hex_to_rgb("#CBD5E1"),
            header_fill: hex_to_rgb("#F1F5F9"),
            zebra_fill: hex_to_rgb("#F8FAFC"),
        }
    }
}

pub(super) fn severity_color(severity: &str) -> Rgb {
    match severity.to_ascii_lowercase().as_str() {
        "critical" => hex_to_rgb("#B91C1C"),
        "high" => hex_to_rgb("#C2410C"),
        "medium" => hex_to_rgb("#A16207"),
        "low" => hex_to_rgb("#1D4ED8"),
        _ => hex_to_rgb("#475569"),
    }
}

pub(super) fn grade_color(grade: &str) -> Rgb {
    match grade {
        "A" => hex_to_rgb("#15803D"),
        "B" => hex_to_rgb("#1D4ED8"),
        "C" => hex_to_rgb("#A16207"),
        "D" => hex_to_rgb("#C2410C"),
        _ => hex_to_rgb("#B91C1C"),
    }
}

/// Humanize composite target slugs (`host:macos,ai-stack:global`) for client headers.
pub(super) fn humanize_target(target: &str) -> String {
    let parts: Vec<String> = target
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|part| match part {
            "host:macos" => "macOS host".to_owned(),
            "host:windows" => "Windows host".to_owned(),
            "host:linux" => "Linux host".to_owned(),
            "ai-stack:global" => "Global AI configs".to_owned(),
            other => {
                if let Some(rest) = other.strip_prefix("repo:") {
                    format!("Repo: {rest}")
                } else if let Some(rest) = other.strip_prefix("domain:") {
                    format!("Domain: {rest}")
                } else if let Some(rest) = other.strip_prefix("ai-stack:") {
                    format!("AI configs: {rest}")
                } else {
                    other.to_owned()
                }
            }
        })
        .collect();
    if parts.is_empty() {
        target.to_owned()
    } else {
        parts.join(" | ")
    }
}

/// Draw the shared document header block without duplicating brand names or printing
/// `"Prepared for Confidential"`.
pub(super) fn header(canvas: &mut Canvas, theme: &Theme, title: &str, payload: &serde_json::Value) {
    let agency = field(payload, "agency_name").trim();
    let client = field(payload, "client_name").trim();
    let engagement = field(payload, "engagement_id").trim();
    let profile = field(payload, "profile_label").trim();
    let version = field(payload, "tool_version").trim();

    let display_title = if !agency.is_empty() && !agency.eq_ignore_ascii_case("sec-kit") {
        format!("{agency} - {title}")
    } else {
        title.to_owned()
    };
    canvas.line(&display_title, Face::Bold, 19.0, theme.primary, 24.0);

    let mut meta_parts: Vec<String> = Vec::new();
    if !profile.is_empty() {
        meta_parts.push(profile.to_owned());
    }
    if !version.is_empty() {
        meta_parts.push(format!("sec-kit v{version}"));
    }
    if !client.is_empty() && !client.eq_ignore_ascii_case("confidential") {
        meta_parts.push(format!("Prepared for {client}"));
    } else {
        meta_parts.push("Confidential".to_owned());
    }
    if !engagement.is_empty() {
        meta_parts.push(format!("Engagement {engagement}"));
    }
    if !meta_parts.is_empty() {
        canvas.line(
            &meta_parts.join("  |  "),
            Face::Regular,
            9.5,
            theme.muted,
            14.0,
        );
    }

    let generated = field(payload, "generated_at_display");
    let target_label = humanize_target(field(payload, "target"));
    let mut scope_parts: Vec<String> = Vec::new();
    if !generated.is_empty() {
        scope_parts.push(format!("Generated: {generated}"));
    }
    if !target_label.is_empty() {
        scope_parts.push(format!("Target: {target_label}"));
    }
    if !scope_parts.is_empty() {
        canvas.paragraph(&scope_parts.join("  |  "), Face::Regular, 8.8, theme.muted);
    }

    canvas.rule(1.4, theme.primary);
    canvas.y -= 4.0;
}

/// Draw a section heading followed by a clean hairline with descender clearance.
pub(super) fn section(canvas: &mut Canvas, theme: &Theme, title: &str) {
    canvas.reserve(46.0);
    canvas.y -= 8.0;
    canvas.line(title, Face::Bold, 12.5, theme.primary, 16.0);
    canvas.rule(0.75, theme.hairline);
}

/// Draw a table section heading reserving enough room for the heading, shaded
/// column header row, and at least one data row so a table header is never
/// orphaned at the bottom of a page.
pub(super) fn table_section(canvas: &mut Canvas, theme: &Theme, title: &str) {
    canvas.reserve(92.0);
    canvas.y -= 8.0;
    canvas.line(title, Face::Bold, 12.5, theme.primary, 16.0);
    canvas.rule(0.75, theme.hairline);
}

/// Column cell specification for [`table_row_styled`].
pub(super) struct Cell<'a> {
    pub(super) width: f32,
    pub(super) text: &'a str,
    pub(super) face: Face,
    pub(super) color: Rgb,
}

/// Draw one table row across fixed columns with proper top/bottom padding and zero
/// rule-over-glyph intersection.
///
/// Exact vertical geometry for a row with `n` wrapped lines:
/// - `top = canvas.y`
/// - line `i` baseline = `top - pad_top - size * 0.85 - i * lead`
/// - bottom rule `rule_y = last_baseline - pad_bottom`
///
/// Since Helvetica descenders extend ~`0.25 * size` (~2.1 pt at 8.5 pt), `pad_bottom = 5.5`
/// guarantees >= 3.3 pt clear whitespace between descenders and the dividing hairline.
pub(super) fn table_row_styled(
    canvas: &mut Canvas,
    size: f32,
    cells_in: &[Cell<'_>],
    fill_color: Option<Rgb>,
    rule_color: Option<Rgb>,
) {
    let lead = size * 1.40;
    let pad_top = 5.0;
    let pad_bottom = 5.5;
    let gutter = 6.0;

    let wrapped: Vec<Vec<String>> = cells_in
        .iter()
        .map(|cell| wrap(cell.text, cell.face, size, (cell.width - gutter).max(16.0)))
        .collect();
    let max_lines = wrapped.iter().map(Vec::len).max().unwrap_or(1);
    let total_height = pad_top + size * 0.85 + ((max_lines - 1) as f32 * lead) + pad_bottom;

    canvas.reserve(total_height + 2.0);
    let top = canvas.y;
    let bottom = top - total_height;

    if let Some(fill) = fill_color {
        canvas.fill_rect(MARGIN_X, bottom, text_width(), total_height, fill);
    }

    let mut x = MARGIN_X + 3.0;
    for (cell, lines) in cells_in.iter().zip(wrapped.iter()) {
        for (line_idx, line) in lines.iter().enumerate() {
            let baseline = top - pad_top - size * 0.85 - (line_idx as f32 * lead);
            canvas.draw_text(x, baseline, line, cell.face, size, cell.color);
        }
        x += cell.width;
    }

    canvas.y = bottom;
    if let Some(rule) = rule_color {
        canvas.fill_rect(MARGIN_X, canvas.y - 0.5, text_width(), 0.5, rule);
        canvas.y -= 0.5;
    }
}

/// Convenience wrapper for uniform-styled table rows (headers and simple tables).
pub(super) fn table_row(
    canvas: &mut Canvas,
    face: Face,
    size: f32,
    color: Rgb,
    columns: &[(f32, &str)],
    fill_color: Option<Rgb>,
    rule_color: Option<Rgb>,
) {
    let cells: Vec<Cell<'_>> = columns
        .iter()
        .map(|(width, text)| Cell {
            width: *width,
            text,
            face,
            color,
        })
        .collect();
    table_row_styled(canvas, size, &cells, fill_color, rule_color);
}

/// Reserve room for a data row, repeating `header_cols` on the new page whenever a page break
/// occurs mid-table so continuation pages never open with orphaned headerless rows.
pub(super) fn ensure_table_row_space(
    canvas: &mut Canvas,
    theme: &Theme,
    estimated_height: f32,
    header_size: f32,
    header_cols: &[(f32, &str)],
) {
    if canvas.remaining() < estimated_height {
        canvas.page_break();
        table_row(
            canvas,
            Face::Bold,
            header_size,
            theme.primary,
            header_cols,
            Some(theme.header_fill),
            Some(theme.hairline),
        );
    }
}

/// Estimate height of a row before committing it so page breaks trigger before the row draws.
pub(super) fn estimate_row_height(size: f32, cells_in: &[Cell<'_>]) -> f32 {
    let lead = size * 1.40;
    let pad_top = 5.0;
    let pad_bottom = 5.5;
    let gutter = 6.0;
    let max_lines = cells_in
        .iter()
        .map(|cell| wrap(cell.text, cell.face, size, (cell.width - gutter).max(16.0)).len())
        .max()
        .unwrap_or(1);
    pad_top + size * 0.85 + ((max_lines - 1) as f32 * lead) + pad_bottom + 2.5
}

/// Draw the compact Executive KPI strip: Grade badge on the left, 5 severity tiles on the right.
pub(super) fn draw_kpi_strip(
    canvas: &mut Canvas,
    theme: &Theme,
    grade: &str,
    counts: &serde_json::Value,
    checks_run: u64,
    checks_skipped: u64,
) {
    let strip_h = 64.0;
    canvas.reserve(strip_h + 12.0);
    canvas.y -= 4.0;
    let bottom = canvas.y - strip_h;
    let total_w = text_width();

    // Left grade card.
    let grade_w = 148.0;
    let g_color = grade_color(grade);
    canvas.fill_rect(MARGIN_X, bottom, grade_w, strip_h, theme.zebra_fill);
    canvas.stroke_rect(MARGIN_X, bottom, grade_w, strip_h, 1.0, g_color);
    canvas.fill_rect(MARGIN_X, bottom, 4.0, strip_h, g_color);

    canvas.draw_text(
        MARGIN_X + 12.0,
        bottom + strip_h - 15.0,
        "POSTURE GRADE",
        Face::Bold,
        7.5,
        theme.muted,
    );
    canvas.draw_text(
        MARGIN_X + 12.0,
        bottom + 22.0,
        grade,
        Face::Bold,
        26.0,
        g_color,
    );
    let summary_line = format!(
        "{} | {} checks",
        plural(number(counts, "total"), "finding"),
        checks_run
    );
    canvas.draw_text(
        MARGIN_X + 46.0,
        bottom + 30.0,
        &summary_line,
        Face::Regular,
        8.0,
        theme.primary,
    );
    let skipped_line = if checks_skipped > 0 {
        format!("{checks_skipped} skipped (OS-restricted)")
    } else {
        "0 checks skipped".to_owned()
    };
    canvas.draw_text(
        MARGIN_X + 46.0,
        bottom + 18.0,
        &skipped_line,
        Face::Regular,
        7.5,
        theme.muted,
    );

    // Right: 5 severity tiles.
    let gap = 6.0;
    let tiles_x = MARGIN_X + grade_w + 10.0;
    let tiles_w = total_w - grade_w - 10.0;
    let tile_w = (tiles_w - 4.0 * gap) / 5.0;
    for (idx, (label, key)) in [
        ("CRITICAL", "critical"),
        ("HIGH", "high"),
        ("MEDIUM", "medium"),
        ("LOW", "low"),
        ("INFO", "info"),
    ]
    .iter()
    .enumerate()
    {
        let tx = tiles_x + idx as f32 * (tile_w + gap);
        let val = number(counts, key);
        let val_color = if val > 0 {
            severity_color(key)
        } else {
            theme.muted
        };
        canvas.fill_rect(tx, bottom, tile_w, strip_h, theme.zebra_fill);
        canvas.stroke_rect(tx, bottom, tile_w, strip_h, 0.6, theme.hairline);
        canvas.draw_text(
            tx + 8.0,
            bottom + strip_h - 16.0,
            label,
            Face::Bold,
            7.0,
            theme.muted,
        );
        canvas.draw_text(
            tx + 8.0,
            bottom + 18.0,
            &val.to_string(),
            Face::Bold,
            19.0,
            val_color,
        );
    }

    canvas.y = bottom - 8.0;
}

/// Draw a shaded status verdict banner for the Remediation Proof Certificate.
pub(super) fn draw_verdict_banner(
    canvas: &mut Canvas,
    theme: &Theme,
    kind: &str,
    title: &str,
    detail: &str,
) {
    let (accent, fill) = match kind {
        "good" => (hex_to_rgb("#15803D"), hex_to_rgb("#F0FDF4")),
        "warn" => (hex_to_rgb("#B45309"), hex_to_rgb("#FFFBEB")),
        "bad" => (hex_to_rgb("#B91C1C"), hex_to_rgb("#FEF2F2")),
        "info" => (hex_to_rgb("#1D4ED8"), hex_to_rgb("#EFF6FF")),
        _ => (theme.muted, theme.zebra_fill),
    };
    let detail_lines = wrap(detail, Face::Regular, 9.0, text_width() - 24.0);
    let height = 26.0 + (detail_lines.len() as f32 * 12.5) + 8.0;
    canvas.reserve(height + 8.0);
    canvas.y -= 4.0;
    let bottom = canvas.y - height;

    canvas.fill_rect(MARGIN_X, bottom, text_width(), height, fill);
    canvas.stroke_rect(MARGIN_X, bottom, text_width(), height, 0.75, accent);
    canvas.fill_rect(MARGIN_X, bottom, 4.0, height, accent);

    canvas.draw_text(
        MARGIN_X + 12.0,
        bottom + height - 16.0,
        title,
        Face::Bold,
        9.5,
        accent,
    );
    for (idx, line) in detail_lines.iter().enumerate() {
        let y = bottom + height - 30.0 - (idx as f32 * 12.5);
        canvas.draw_text(MARGIN_X + 12.0, y, line, Face::Regular, 9.0, theme.primary);
    }
    canvas.y = bottom - 6.0;
}
