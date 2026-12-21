//! Deterministic PDF engine (Spec 04 §5.4).
//!
//! Zero headless Chromium and zero typesetting engine: pages are laid out directly onto the PDF
//! content stream and drawn with the Standard-14 base fonts, so nothing is embedded and output is
//! byte-identical for identical input. The same-input-same-bytes property is what makes baselines
//! and diffs meaningful, and it is asserted by `output_is_deterministic`.

use anyhow::Result;
use sec_kit_core::{ScanReport, Severity};
use sha2::{Digest, Sha256};

/// A4 in PDF points (210 x 297 mm).
const PAGE_WIDTH: f32 = 595.276;
const PAGE_HEIGHT: f32 = 841.89;
/// Page margins: 2 cm horizontal, 2.2 cm vertical, matching the previous template geometry.
const MARGIN_X: f32 = 56.693;
const MARGIN_TOP: f32 = 62.362;
const MARGIN_BOTTOM: f32 = 62.362;

/// A face is one of the three Standard-14 fonts the PDF reader is required to provide.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Face {
    Regular,
    Bold,
    Mono,
}

impl Face {
    /// Resource name as declared in each page's `/Font` dictionary.
    fn resource(self) -> &'static str {
        match self {
            Face::Regular => "F1",
            Face::Bold => "F2",
            Face::Mono => "F3",
        }
    }

    fn base_font(self) -> &'static str {
        match self {
            Face::Regular => "Helvetica",
            Face::Bold => "Helvetica-Bold",
            Face::Mono => "Courier",
        }
    }
}

use crate::brand::validate_color;
pub use crate::brand::{BrandConfig, sanitize_hex_color};

/// Approximate advance width of one ASCII character, in thousandths of an em.
///
/// These are the Helvetica AFM widths for the printable ASCII range. Bold is scaled up because
/// Helvetica-Bold is wider, so a bold line wraps slightly early rather than overflowing its column.
fn advance(face: Face, ch: char) -> f32 {
    if face == Face::Mono {
        return 600.0;
    }
    let code = ch as u32;
    let regular = match code {
        32 => 278,
        33 => 278,
        34 => 355,
        35 => 556,
        36 => 556,
        37 => 889,
        38 => 667,
        39 => 191,
        40 => 333,
        41 => 333,
        42 => 389,
        43 => 584,
        44 => 278,
        45 => 333,
        46 => 278,
        47 => 278,
        48..=57 => 556,
        58 => 278,
        59 => 278,
        60 => 584,
        61 => 584,
        62 => 584,
        63 => 556,
        64 => 1015,
        65 => 667,
        66 => 667,
        67 => 722,
        68 => 722,
        69 => 667,
        70 => 611,
        71 => 778,
        72 => 722,
        73 => 278,
        74 => 500,
        75 => 667,
        76 => 556,
        77 => 833,
        78 => 722,
        79 => 778,
        80 => 667,
        81 => 778,
        82 => 722,
        83 => 667,
        84 => 611,
        85 => 722,
        86 => 667,
        87 => 944,
        88 => 667,
        89 => 667,
        90 => 611,
        91 => 278,
        92 => 278,
        93 => 278,
        94 => 469,
        95 => 556,
        96 => 333,
        97 => 556,
        98 => 556,
        99 => 500,
        100 => 556,
        101 => 556,
        102 => 278,
        103 => 556,
        104 => 556,
        105 => 222,
        106 => 222,
        107 => 500,
        108 => 222,
        109 => 833,
        110 => 556,
        111 => 556,
        112 => 556,
        113 => 556,
        114 => 333,
        115 => 500,
        116 => 278,
        117 => 556,
        118 => 500,
        119 => 722,
        120 => 500,
        121 => 500,
        122 => 500,
        123 => 334,
        124 => 260,
        125 => 334,
        126 => 584,
        _ => 556,
    } as f32;
    if face == Face::Bold {
        regular * 1.08
    } else {
        regular
    }
}

/// Width of `text` at `size` points, in PDF points.
fn measure(face: Face, size: f32, text: &str) -> f32 {
    text.chars().map(|c| advance(face, c)).sum::<f32>() * size / 1000.0
}

/// Fold a string into printable 7-bit ASCII.
fn to_ascii(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\u{2018}' | '\u{2019}' => out.push('\''),
            '\u{201C}' | '\u{201D}' => out.push('"'),
            '\u{2013}' | '\u{2014}' => out.push('-'),
            '\u{2026}' => out.push_str("..."),
            '\u{00B7}' => out.push('|'),
            '\u{2192}' => out.push_str("->"),
            '\u{00A0}' => out.push(' '),
            c if c.is_ascii() && !c.is_control() => out.push(c),
            c if c.is_control() => out.push(' '),
            _ => out.push('?'),
        }
    }
    out
}

/// Escape a string for a PDF literal string object.
fn pdf_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('(');
    for ch in to_ascii(text).chars() {
        match ch {
            '(' | ')' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push(')');
    out
}

/// Parse `#RRGGBB` into normalised RGB components.
fn hex_to_rgb(value: &str) -> (f32, f32, f32) {
    let hex = value.trim_start_matches('#');
    if hex.len() != 6 {
        return (0.06, 0.09, 0.16);
    }
    let channel = |start: usize| {
        u8::from_str_radix(&hex[start..start + 2], 16)
            .map(|v| f32::from(v) / 255.0)
            .unwrap_or(0.0)
    };
    (channel(0), channel(2), channel(4))
}

type Rgb = (f32, f32, f32);

/// One page's content stream plus the running footer fields.
struct Page {
    ops: String,
    footer_left: String,
}

/// A minimal single-pass layout surface over fixed-height A4 pages.
struct Canvas {
    pages: Vec<Page>,
    y: f32,
    footer_left: String,
}

impl Canvas {
    fn new(footer_left: String) -> Self {
        Self {
            pages: vec![Page {
                ops: String::new(),
                footer_left: footer_left.clone(),
            }],
            y: PAGE_HEIGHT - MARGIN_TOP,
            footer_left,
        }
    }

    fn ops(&mut self) -> &mut String {
        &mut self.pages.last_mut().expect("at least one page").ops
    }

    /// Vertical space still available above the bottom margin.
    fn remaining(&self) -> f32 {
        self.y - MARGIN_BOTTOM
    }

    /// Start a new page.
    fn page_break(&mut self) {
        self.pages.push(Page {
            ops: String::new(),
            footer_left: self.footer_left.clone(),
        });
        self.y = PAGE_HEIGHT - MARGIN_TOP;
    }

    /// Reserve vertical space, breaking the page first if it will not fit.
    /// Returns `true` when a page break occurred.
    fn reserve(&mut self, height: f32) -> bool {
        if self.remaining() < height {
            self.page_break();
            true
        } else {
            false
        }
    }

    /// Append a text run at explicit coordinates `(x, y)` in forward stream order.
    fn draw_text(&mut self, x: f32, y: f32, text: &str, face: Face, size: f32, color: Rgb) {
        if text.is_empty() {
            return;
        }
        let ops = format!(
            "BT /{} {size} Tf {r:.3} {g:.3} {b:.3} rg {x} {y} Td {} Tj ET\n",
            face.resource(),
            pdf_string(text),
            r = color.0,
            g = color.1,
            b = color.2,
            x = fmt(x),
            y = fmt(y),
        );
        self.ops().push_str(&ops);
    }

    /// Draw a filled rectangle at `(x, y)` with width `w` and height `h` (extending upward from `y`).
    fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32, color: Rgb) {
        let ops = format!(
            "{r:.3} {g:.3} {b:.3} rg {x} {y} {w} {h} re f\n",
            r = color.0,
            g = color.1,
            b = color.2,
            x = fmt(x),
            y = fmt(y),
            w = fmt(w),
            h = fmt(h),
        );
        self.ops().push_str(&ops);
    }

    /// Draw a stroked rectangle border at `(x, y)` with width `w` and height `h`.
    fn stroke_rect(&mut self, x: f32, y: f32, w: f32, h: f32, line_width: f32, color: Rgb) {
        let ops = format!(
            "{lw:.2} w {r:.3} {g:.3} {b:.3} RG {x} {y} {w} {h} re S\n",
            lw = line_width,
            r = color.0,
            g = color.1,
            b = color.2,
            x = fmt(x),
            y = fmt(y),
            w = fmt(w),
            h = fmt(h),
        );
        self.ops().push_str(&ops);
    }

    /// Draw one line of text with its baseline placed cleanly below the cursor and advance `y`.
    fn line(&mut self, text: &str, face: Face, size: f32, color: Rgb, lead: f32) {
        self.reserve(lead);
        self.y -= lead;
        self.draw_text(MARGIN_X, self.y, text, face, size, color);
    }

    /// Draw a horizontal rule spanning the text column with clearance above and below so it
    /// never intersects preceding text descenders.
    fn rule(&mut self, height: f32, color: Rgb) {
        let top_pad = 4.0;
        let bottom_pad = 4.0;
        self.reserve(top_pad + height + bottom_pad);
        self.y -= top_pad + height;
        self.fill_rect(MARGIN_X, self.y, text_width(), height, color);
        self.y -= bottom_pad;
    }

    /// Emit wrapped body text at `size`, advancing the cursor cleanly.
    fn paragraph(&mut self, text: &str, face: Face, size: f32, color: Rgb) {
        let lead = size * 1.45;
        for line in wrap(text, face, size, text_width()) {
            self.line(&line, face, size, color, lead);
        }
    }
}

/// Width of the text column.
fn text_width() -> f32 {
    PAGE_WIDTH - 2.0 * MARGIN_X
}

/// Round to three decimals so float formatting is stable across pages.
fn fmt(value: f32) -> String {
    format!("{value:.3}")
}

/// Split an overlong path/identifier at path boundaries (`/`, `.`, `-`, `_`) before falling back
/// to character splitting, so paths wrap cleanly instead of cutting mid-word (`Lau/nchAgents`).
fn split_long_token(word: &str, face: Face, size: f32, width: f32) -> Vec<String> {
    let mut pieces: Vec<String> = Vec::new();
    let mut seg = String::new();
    for ch in word.chars() {
        seg.push(ch);
        if matches!(ch, '/' | '\\' | '.' | '-' | '_') {
            pieces.push(std::mem::take(&mut seg));
        }
    }
    if !seg.is_empty() {
        pieces.push(seg);
    }

    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for piece in pieces {
        let candidate = format!("{current}{piece}");
        if !current.is_empty() && measure(face, size, &candidate) <= width {
            current = candidate;
            continue;
        }
        if !current.is_empty() {
            lines.push(std::mem::take(&mut current));
        }
        if measure(face, size, &piece) <= width {
            current = piece;
            continue;
        }
        // Single segment wider than the column: hard-split at character granularity.
        let mut chunk = String::new();
        for ch in piece.chars() {
            let probe = format!("{chunk}{ch}");
            if measure(face, size, &probe) > width && !chunk.is_empty() {
                lines.push(std::mem::take(&mut chunk));
            }
            chunk.push(ch);
        }
        current = chunk;
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

/// Greedy word wrap against approximate AFM advance widths.
fn wrap(text: &str, face: Face, size: f32, width: f32) -> Vec<String> {
    let max_width = width.max(12.0);
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();

    for word in text.split_whitespace() {
        if !current.is_empty() {
            let candidate = format!("{current} {word}");
            if measure(face, size, &candidate) <= max_width {
                current = candidate;
                continue;
            }
            lines.push(std::mem::take(&mut current));
        }

        if measure(face, size, word) <= max_width {
            current = word.to_owned();
            continue;
        }
        let mut parts = split_long_token(word, face, size, max_width);
        if let Some(last) = parts.pop() {
            lines.extend(parts);
            current = last;
        }
    }

    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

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

fn grade_rank(grade: &str) -> u8 {
    match grade {
        "A" => 0,
        "B" => 1,
        "C" => 2,
        "D" => 3,
        _ => 4,
    }
}

fn certificate_digest(baseline: &ScanReport, current: &ScanReport) -> String {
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

/// Theme colours resolved from the brand config.
struct Theme {
    primary: Rgb,
    accent: Rgb,
    muted: Rgb,
    hairline: Rgb,
    header_fill: Rgb,
    zebra_fill: Rgb,
}

impl Theme {
    fn from_payload(payload: &serde_json::Value) -> Self {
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

fn severity_color(severity: &str) -> Rgb {
    match severity.to_ascii_lowercase().as_str() {
        "critical" => hex_to_rgb("#B91C1C"),
        "high" => hex_to_rgb("#C2410C"),
        "medium" => hex_to_rgb("#A16207"),
        "low" => hex_to_rgb("#1D4ED8"),
        _ => hex_to_rgb("#475569"),
    }
}

fn grade_color(grade: &str) -> Rgb {
    match grade {
        "A" => hex_to_rgb("#15803D"),
        "B" => hex_to_rgb("#1D4ED8"),
        "C" => hex_to_rgb("#A16207"),
        "D" => hex_to_rgb("#C2410C"),
        _ => hex_to_rgb("#B91C1C"),
    }
}

/// Read a string field from the payload, defaulting to empty.
fn field<'a>(payload: &'a serde_json::Value, key: &str) -> &'a str {
    payload.get(key).and_then(|v| v.as_str()).unwrap_or("")
}

/// Read a string or string-array field (joining array elements with `", "`).
fn field_text(payload: &serde_json::Value, key: &str) -> String {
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
fn plural(count: u64, noun: &str) -> String {
    if count == 1 {
        format!("{count} {noun}")
    } else {
        format!("{count} {noun}s")
    }
}

/// Read an integer field from the payload, defaulting to zero.
fn number(payload: &serde_json::Value, key: &str) -> u64 {
    payload.get(key).and_then(|v| v.as_u64()).unwrap_or(0)
}

/// Iterate a payload array as objects, skipping anything that is not one.
fn rows<'a>(payload: &'a serde_json::Value, key: &str) -> &'a [serde_json::Value] {
    payload
        .get(key)
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// Humanize composite target slugs (`host:macos,ai-stack:global`) for client headers.
fn humanize_target(target: &str) -> String {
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
fn header(canvas: &mut Canvas, theme: &Theme, title: &str, payload: &serde_json::Value) {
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
fn section(canvas: &mut Canvas, theme: &Theme, title: &str) {
    canvas.reserve(46.0);
    canvas.y -= 8.0;
    canvas.line(title, Face::Bold, 12.5, theme.primary, 16.0);
    canvas.rule(0.75, theme.hairline);
}

/// Draw a table section heading reserving enough room for the heading, shaded
/// column header row, and at least one data row so a table header is never
/// orphaned at the bottom of a page.
fn table_section(canvas: &mut Canvas, theme: &Theme, title: &str) {
    canvas.reserve(92.0);
    canvas.y -= 8.0;
    canvas.line(title, Face::Bold, 12.5, theme.primary, 16.0);
    canvas.rule(0.75, theme.hairline);
}

/// Column cell specification for [`table_row_styled`].
struct Cell<'a> {
    width: f32,
    text: &'a str,
    face: Face,
    color: Rgb,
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
fn table_row_styled(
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
fn table_row(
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
fn ensure_table_row_space(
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
fn estimate_row_height(size: f32, cells_in: &[Cell<'_>]) -> f32 {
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
fn draw_kpi_strip(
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
fn draw_verdict_banner(canvas: &mut Canvas, theme: &Theme, kind: &str, title: &str, detail: &str) {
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

/// Serialise the laid-out pages into a PDF document.
fn finish_document(canvas: Canvas, title: &str) -> Vec<u8> {
    use pdf_writer::{Finish, Name, Pdf, Rect, Ref, TextStr};

    let mut pdf = Pdf::new();
    let catalog_id = Ref::new(1);
    let page_tree_id = Ref::new(2);
    let info_id = Ref::new(3);

    struct PageIds {
        page: Ref,
        content: Ref,
        faces: [Ref; 3],
    }
    let mut next_id = 4i32;
    let mut ids = Vec::with_capacity(canvas.pages.len());
    for _ in &canvas.pages {
        let page = Ref::new(next_id);
        let content = Ref::new(next_id + 1);
        let faces = [
            Ref::new(next_id + 2),
            Ref::new(next_id + 3),
            Ref::new(next_id + 4),
        ];
        next_id += 5;
        ids.push(PageIds {
            page,
            content,
            faces,
        });
    }

    let total = canvas.pages.len();
    for (index, (page, id)) in canvas.pages.iter().zip(ids.iter()).enumerate() {
        let mut ops = page.ops.clone();

        // Subtle footer rule + left label + right-aligned "Page n of N".
        let footer_y = MARGIN_BOTTOM - 20.0;
        ops.push_str(&format!(
            "0.796 0.835 0.882 rg {} {} {} 0.4 re f\n",
            fmt(MARGIN_X),
            fmt(footer_y + 11.0),
            fmt(text_width()),
        ));
        ops.push_str(&format!(
            "BT /F1 7.5 Tf 0.392 0.455 0.545 rg {} {} Td {} Tj ET\n",
            fmt(MARGIN_X),
            fmt(footer_y),
            pdf_string(&format!("sec-kit | {}", page.footer_left)),
        ));
        let counter = format!("Page {} of {}", index + 1, total);
        ops.push_str(&format!(
            "BT /F1 7.5 Tf 0.392 0.455 0.545 rg {} {} Td {} Tj ET\n",
            fmt(PAGE_WIDTH - MARGIN_X - measure(Face::Regular, 7.5, &counter)),
            fmt(footer_y),
            pdf_string(&counter),
        ));

        let compressed = compress(ops.as_bytes());
        let mut stream = pdf.stream(id.content, &compressed);
        stream.filter(pdf_writer::Filter::FlateDecode);
        stream.finish();

        for (face, font_ref) in [Face::Regular, Face::Bold, Face::Mono]
            .into_iter()
            .zip(id.faces.iter())
        {
            let mut dict = pdf.type1_font(*font_ref);
            dict.base_font(Name(face.base_font().as_bytes()));
            dict.encoding_predefined(Name(b"WinAnsiEncoding"));
        }

        let mut page_dict = pdf.page(id.page);
        page_dict
            .parent(page_tree_id)
            .media_box(Rect::new(0.0, 0.0, PAGE_WIDTH, PAGE_HEIGHT))
            .resources()
            .fonts()
            .pair(Name(b"F1"), id.faces[0])
            .pair(Name(b"F2"), id.faces[1])
            .pair(Name(b"F3"), id.faces[2]);
        page_dict.contents(id.content);
    }

    pdf.catalog(catalog_id).pages(page_tree_id);
    let kids: Vec<Ref> = ids.iter().map(|id| id.page).collect();
    pdf.pages(page_tree_id).kids(kids).count(total as i32);

    // Valid deterministic PDF metadata date (month is 1-indexed in PDF spec).
    let stamp = pdf_writer::Date::new(2026)
        .month(1)
        .day(1)
        .hour(0)
        .minute(0)
        .second(0);
    {
        let mut info = pdf.document_info(info_id);
        info.title(TextStr(title));
        info.creator(TextStr("sec-kit"));
        info.producer(TextStr("sec-kit"));
        info.creation_date(stamp);
        info.modified_date(stamp);
    }

    pdf.finish()
}

/// Deflate a content stream.
fn compress(data: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    if encoder.write_all(data).is_err() {
        return data.to_vec();
    }
    encoder.finish().unwrap_or_else(|_| data.to_vec())
}

/// Lay out the Security Blueprint document.
fn render_blueprint(payload: &serde_json::Value) -> Vec<u8> {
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

/// Lay out the Remediation Proof Certificate.
fn render_proof(payload: &serde_json::Value) -> Vec<u8> {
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

pub use crate::grade_for;

#[cfg(test)]
mod tests {
    use super::*;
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
}
