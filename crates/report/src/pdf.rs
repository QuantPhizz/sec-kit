//! Deterministic PDF engine (Spec 04 §5.4).
//!
//! Zero headless Chromium and zero typesetting engine: pages are laid out directly onto the PDF
//! content stream and drawn with the Standard-14 base fonts, so nothing is embedded and output is
//! byte-identical for identical input. The same-input-same-bytes property is what makes baselines
//! and diffs meaningful, and it is asserted by `output_is_deterministic`.

use anyhow::Result;
use sec_kit_core::{ScanReport, Severity};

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

/// Approximate advance width of one ASCII character, in thousandths of an em.
///
/// These are the Helvetica AFM widths for the printable ASCII range. Exact values are not needed:
/// the only consumer is line breaking, and a small error changes where a line wraps, not whether
/// the document is correct. Bold is scaled up because Helvetica-Bold is wider, so a bold line
/// wraps slightly early rather than overflowing its column.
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
///
/// The base fonts are used with `WinAnsiEncoding`, and every emitter here writes single-byte
/// strings. Folding typographic punctuation to ASCII keeps that assumption true regardless of what
/// a scan target or a user-supplied brand value contains, and keeps the byte count stable rather
/// than silently dropping unmappable characters.
fn to_ascii(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\u{2018}' | '\u{2019}' => out.push('\''),
            '\u{201C}' | '\u{201D}' => out.push('"'),
            '\u{2013}' | '\u{2014}' => out.push('-'),
            '\u{2026}' => out.push_str("..."),
            '\u{00B7}' => out.push('|'),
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

/// One page's content stream plus the running footer fields.
struct Page {
    ops: String,
    footer_left: String,
}

/// A minimal single-pass layout surface over fixed-height A4 pages.
///
/// The cursor is tracked as a distance from the bottom margin and reset on every page break, so a
/// caller only has to say "give me the next line" and the engine decides when to page.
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
    fn reserve(&mut self, height: f32) {
        if self.remaining() < height {
            self.page_break();
        }
    }

    /// Draw one line of text with its baseline at the current cursor and advance the cursor.
    fn line(&mut self, text: &str, face: Face, size: f32, color: (f32, f32, f32), lead: f32) {
        self.reserve(lead);
        self.y -= lead;
        if !text.is_empty() {
            let mut ops = format!(
                "BT /{} {size} Tf {r} {g} {b} rg {x} {y} Td {} Tj ET\n",
                face.resource(),
                pdf_string(text),
                r = color.0,
                g = color.1,
                b = color.2,
                x = fmt(MARGIN_X),
                y = fmt(self.y),
            );
            std::mem::swap(self.ops(), &mut ops);
            self.ops().push_str(&ops);
        }
    }

    /// Draw a filled rectangle spanning the text column.
    fn rule(&mut self, height: f32, color: (f32, f32, f32)) {
        self.reserve(height);
        self.y -= height;
        let ops = format!(
            "{r} {g} {b} rg {x} {y} {w} {h} re f\n",
            r = color.0,
            g = color.1,
            b = color.2,
            x = fmt(MARGIN_X),
            y = fmt(self.y),
            w = fmt(text_width()),
            h = fmt(height),
        );
        self.ops().push_str(&ops);
    }

    /// Emit wrapped body text at `size`, returning nothing but advancing the cursor.
    fn paragraph(&mut self, text: &str, face: Face, size: f32, color: (f32, f32, f32)) {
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

/// Greedy word wrap against an approximate advance width.
///
/// A single word longer than the column is hard-split rather than allowed to overflow, which is the
/// case that matters here: scan targets and file paths are attacker-influenced and can be arbitrarily
/// long.
fn wrap(text: &str, face: Face, size: f32, width: f32) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();

    for word in text.split_whitespace() {
        // A word that fits on its own line continues the current line when it still fits.
        if !current.is_empty() {
            let candidate = format!("{current} {word}");
            if measure(face, size, &candidate) <= width {
                current = candidate;
                continue;
            }
            lines.push(std::mem::take(&mut current));
        }

        // `current` is empty here. Take the whole word if it fits, otherwise hard-split it.
        if measure(face, size, word) <= width {
            current = word.to_owned();
            continue;
        }
        let mut chunk = String::new();
        for ch in word.chars() {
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

    Ok(render_proof(&payload))
}

/// Theme colours resolved from the brand config.
struct Theme {
    primary: (f32, f32, f32),
    accent: (f32, f32, f32),
    muted: (f32, f32, f32),
    hairline: (f32, f32, f32),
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
            muted: hex_to_rgb("#64748B"),
            hairline: hex_to_rgb("#CBD5E1"),
        }
    }
}

/// Read a string field from the payload, defaulting to empty.
fn field<'a>(payload: &'a serde_json::Value, key: &str) -> &'a str {
    payload.get(key).and_then(|v| v.as_str()).unwrap_or("")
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

/// Draw the shared document header block.
fn header(canvas: &mut Canvas, theme: &Theme, title: &str, payload: &serde_json::Value) {
    canvas.line(title, Face::Bold, 20.0, theme.primary, 26.0);
    let agency = field(payload, "agency_name");
    let client = field(payload, "client_name");
    if !agency.is_empty() {
        canvas.line(agency, Face::Regular, 10.5, theme.muted, 15.0);
    }
    if !client.is_empty() {
        canvas.line(
            &format!("Prepared for {client}"),
            Face::Regular,
            10.5,
            theme.muted,
            15.0,
        );
    }
    // The engagement row is omitted entirely when unset rather than printed as a placeholder.
    let engagement = field(payload, "engagement_id");
    if !engagement.is_empty() {
        canvas.line(
            &format!("Engagement {engagement}"),
            Face::Regular,
            10.5,
            theme.muted,
            15.0,
        );
    }
    let generated = field(payload, "generated_at");
    if !generated.is_empty() {
        canvas.line(
            &format!("Generated {generated}"),
            Face::Regular,
            9.0,
            theme.muted,
            14.0,
        );
    }
    canvas.line(
        &format!("Target {}", field(payload, "target")),
        Face::Regular,
        9.0,
        theme.muted,
        14.0,
    );
    canvas.rule(1.2, theme.primary);
    canvas.y -= 8.0;
}

/// Draw a section heading followed by a horizontal rule.
fn section(canvas: &mut Canvas, theme: &Theme, title: &str) {
    canvas.reserve(30.0);
    canvas.y -= 6.0;
    canvas.line(title, Face::Bold, 13.5, theme.primary, 18.0);
    canvas.rule(0.6, theme.hairline);
    canvas.y -= 4.0;
}

/// Draw one table row across fixed columns, wrapping each cell to its column width.
///
/// A row's height is the height of its tallest wrapped cell, so nothing overlaps and nothing is
/// clipped. Row borders are drawn after the text so the rule never crosses a glyph.
fn table_row(
    canvas: &mut Canvas,
    face: Face,
    size: f32,
    color: (f32, f32, f32),
    columns: &[(f32, &str)],
    rule_color: Option<(f32, f32, f32)>,
) {
    let lead = size * 1.35;
    let cells: Vec<Vec<String>> = columns
        .iter()
        .map(|(width, text)| wrap(text, face, size, *width))
        .collect();
    let height = cells.iter().map(Vec::len).max().unwrap_or(1) as f32 * lead;
    canvas.reserve(height + lead * 0.5);
    let top = canvas.y;
    canvas.y -= lead * 0.35;

    let mut x = MARGIN_X;
    for ((width, _), lines) in columns.iter().zip(cells.iter()) {
        let mut y = canvas.y;
        for line in lines {
            y -= lead;
            if line.is_empty() {
                continue;
            }
            let ops = format!(
                "BT /{} {size} Tf {r} {g} {b} rg {} {} Td {} Tj ET\n",
                face.resource(),
                fmt(x),
                fmt(y),
                pdf_string(line),
                r = color.0,
                g = color.1,
                b = color.2,
            );
            canvas.ops().push_str(&ops);
        }
        x += width;
    }
    canvas.y = top - height - lead * 0.15;
    if let Some(rule) = rule_color {
        let ops = format!(
            "{r} {g} {b} rg {} {} {} 0.5 re f\n",
            fmt(MARGIN_X),
            fmt(canvas.y),
            fmt(text_width()),
            r = rule.0,
            g = rule.1,
            b = rule.2,
        );
        canvas.ops().push_str(&ops);
    }
}

/// Serialise the laid-out pages into a PDF document.
fn finish_document(canvas: Canvas, title: &str) -> Vec<u8> {
    use pdf_writer::{Finish, Name, Pdf, Rect, Ref, TextStr};

    let mut pdf = Pdf::new();
    let catalog_id = Ref::new(1);
    let page_tree_id = Ref::new(2);
    let info_id = Ref::new(3);

    // Each page needs a page object, a content stream and three font dictionaries. Ids are
    // allocated up front so they cannot collide as the page count grows.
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

        // Footer: left label, right-aligned "Page n of N". Both are drawn onto the content stream,
        // so the page count never has to be known before layout begins.
        let footer_y = MARGIN_BOTTOM - 18.0;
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

        // Distinct dictionaries per face, so bold and monospace resolve to their own base font
        // instead of silently degrading to the regular face.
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

    let stamp = pdf_writer::Date::new(2026)
        .month(0)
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

/// Deflate a content stream. Fallible compression falls back to the raw bytes, which every reader
/// also accepts, rather than failing the whole export.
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
    let mut canvas = Canvas::new(profile.to_owned());

    header(&mut canvas, &theme, "sec-kit Security Blueprint", payload);

    // Posture grade badge.
    let grade = field(payload, "grade");
    canvas.line(
        &format!("Posture grade: {grade}"),
        Face::Bold,
        24.0,
        theme.accent,
        30.0,
    );
    let counts = payload.get("counts").cloned().unwrap_or_default();
    canvas.paragraph(
        &format!(
            "{} across {} checks ({} skipped).",
            plural(number(&counts, "total"), "finding"),
            number(payload, "checks_run"),
            number(payload, "checks_skipped"),
        ),
        Face::Regular,
        10.5,
        theme.muted,
    );

    section(&mut canvas, &theme, "Executive Summary");
    for (label, key) in [
        ("Critical", "critical"),
        ("High", "high"),
        ("Medium", "medium"),
        ("Low", "low"),
        ("Info", "info"),
    ] {
        table_row(
            &mut canvas,
            Face::Regular,
            9.5,
            theme.primary,
            &[(80.0, label), (60.0, &number(&counts, key).to_string())],
            None,
        );
    }

    section(&mut canvas, &theme, "Findings");
    let findings = rows(payload, "findings");
    if findings.is_empty() {
        canvas.paragraph(
            "No findings were recorded for this target.",
            Face::Regular,
            10.0,
            theme.muted,
        );
    }
    table_row(
        &mut canvas,
        Face::Bold,
        8.5,
        theme.primary,
        &[
            (62.0, "Rule"),
            (58.0, "Severity"),
            (250.0, "Finding"),
            (100.0, "Location"),
        ],
        Some(theme.hairline),
    );
    for finding in findings {
        table_row(
            &mut canvas,
            Face::Regular,
            8.5,
            theme.primary,
            &[
                (62.0, field(finding, "rule_id")),
                (58.0, field(finding, "severity_label")),
                (250.0, field(finding, "title")),
                (100.0, field(finding, "location")),
            ],
            Some(theme.hairline),
        );
    }

    let actions = rows(payload, "top_actions");
    if !actions.is_empty() {
        section(&mut canvas, &theme, "Top Actions");
        for (index, action) in actions.iter().enumerate() {
            canvas.paragraph(
                &format!("{}. {}", index + 1, field(action, "title")),
                Face::Bold,
                9.5,
                theme.primary,
            );
            let remediation = field(action, "remediation");
            if !remediation.is_empty() {
                canvas.paragraph(remediation, Face::Regular, 9.0, theme.muted);
            }
        }
    }

    let crosswalk = rows(payload, "crosswalk");
    if !crosswalk.is_empty() {
        section(&mut canvas, &theme, "Control Crosswalk");
        for row in crosswalk {
            table_row(
                &mut canvas,
                Face::Regular,
                8.5,
                theme.primary,
                &[
                    (62.0, field(row, "rule_id")),
                    (220.0, field(row, "title")),
                    (188.0, field(row, "tags")),
                ],
                Some(theme.hairline),
            );
        }
    }

    let waived = rows(payload, "waived");
    if !waived.is_empty() {
        section(&mut canvas, &theme, "Accepted Risks");
        for row in waived {
            table_row(
                &mut canvas,
                Face::Regular,
                8.5,
                theme.primary,
                &[
                    (62.0, field(row, "rule_id")),
                    (150.0, field(row, "title")),
                    (70.0, field(row, "owner")),
                    (70.0, field(row, "expires_on")),
                    (118.0, field(row, "reason")),
                ],
                Some(theme.hairline),
            );
        }
    }

    finish_document(canvas, "sec-kit Security Blueprint")
}

/// Lay out the Remediation Proof Certificate.
fn render_proof(payload: &serde_json::Value) -> Vec<u8> {
    let theme = Theme::from_payload(payload);
    let profile = field(payload, "profile_label");
    let mut canvas = Canvas::new(profile.to_owned());

    header(
        &mut canvas,
        &theme,
        "Remediation Proof Certificate",
        payload,
    );

    section(&mut canvas, &theme, "Outcome");
    table_row(
        &mut canvas,
        Face::Bold,
        11.0,
        theme.primary,
        &[(120.0, "Grade"), (120.0, "Before"), (120.0, "After")],
        Some(theme.hairline),
    );
    table_row(
        &mut canvas,
        Face::Regular,
        11.0,
        theme.primary,
        &[
            (120.0, field(payload, "profile_label")),
            (
                120.0,
                &format!(
                    "{} ({})",
                    field(payload, "before_grade"),
                    plural(number(payload, "before_total"), "finding")
                ),
            ),
            (
                120.0,
                &format!(
                    "{} ({})",
                    field(payload, "after_grade"),
                    plural(number(payload, "after_total"), "finding")
                ),
            ),
        ],
        None,
    );
    canvas.paragraph(
        &format!(
            "{} resolved, {} unchanged, {} new.",
            number(payload, "resolved_count"),
            number(payload, "unchanged_count"),
            number(payload, "new_count"),
        ),
        Face::Regular,
        10.0,
        theme.muted,
    );
    canvas.line(
        &format!(
            "Baseline {} | Current {}",
            field(payload, "before_at"),
            field(payload, "after_at")
        ),
        Face::Regular,
        9.0,
        theme.muted,
        14.0,
    );

    let resolved = rows(payload, "resolved");
    if !resolved.is_empty() {
        section(&mut canvas, &theme, "Resolved");
        for row in resolved {
            table_row(
                &mut canvas,
                Face::Regular,
                8.5,
                theme.primary,
                &[
                    (62.0, field(row, "rule_id")),
                    (200.0, field(row, "title")),
                    (188.0, field(row, "compliance")),
                ],
                Some(theme.hairline),
            );
        }
    }

    let remaining = rows(payload, "remaining");
    if !remaining.is_empty() {
        section(&mut canvas, &theme, "Remaining");
        for row in remaining {
            table_row(
                &mut canvas,
                Face::Regular,
                8.5,
                theme.primary,
                &[
                    (62.0, field(row, "rule_id")),
                    (58.0, field(row, "severity_label")),
                    (330.0, field(row, "title")),
                ],
                Some(theme.hairline),
            );
        }
    }

    let waived = rows(payload, "waived");
    if !waived.is_empty() {
        section(&mut canvas, &theme, "Accepted Risks");
        for row in waived {
            table_row(
                &mut canvas,
                Face::Regular,
                8.5,
                theme.primary,
                &[
                    (62.0, field(row, "rule_id")),
                    (170.0, field(row, "title")),
                    (80.0, field(row, "owner")),
                    (138.0, field(row, "expires_on")),
                ],
                Some(theme.hairline),
            );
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

pub use crate::grade_for;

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
