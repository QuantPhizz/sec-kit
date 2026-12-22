/// A4 in PDF points (210 x 297 mm).
pub(super) const PAGE_WIDTH: f32 = 595.276;
pub(super) const PAGE_HEIGHT: f32 = 841.89;
/// Page margins: 2 cm horizontal, 2.2 cm vertical, matching the previous template geometry.
pub(super) const MARGIN_X: f32 = 56.693;
pub(super) const MARGIN_TOP: f32 = 62.362;
pub(super) const MARGIN_BOTTOM: f32 = 62.362;

/// A face is one of the three Standard-14 fonts the PDF reader is required to provide.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Face {
    Regular,
    Bold,
    Mono,
}

impl Face {
    /// Resource name as declared in each page's `/Font` dictionary.
    pub(super) fn resource(self) -> &'static str {
        match self {
            Face::Regular => "F1",
            Face::Bold => "F2",
            Face::Mono => "F3",
        }
    }

    pub(super) fn base_font(self) -> &'static str {
        match self {
            Face::Regular => "Helvetica",
            Face::Bold => "Helvetica-Bold",
            Face::Mono => "Courier",
        }
    }
}

/// Approximate advance width of one ASCII character, in thousandths of an em.
///
/// These are the Helvetica AFM widths for the printable ASCII range. Bold is scaled up because
/// Helvetica-Bold is wider, so a bold line wraps slightly early rather than overflowing its column.
pub(super) fn advance(face: Face, ch: char) -> f32 {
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
pub(super) fn measure(face: Face, size: f32, text: &str) -> f32 {
    text.chars().map(|c| advance(face, c)).sum::<f32>() * size / 1000.0
}

/// Fold a string into printable 7-bit ASCII.
pub(super) fn to_ascii(text: &str) -> String {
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
pub(super) fn pdf_string(text: &str) -> String {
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
pub(super) fn hex_to_rgb(value: &str) -> (f32, f32, f32) {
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

pub(super) type Rgb = (f32, f32, f32);

/// One page's content stream plus the running footer fields.
pub(super) struct Page {
    ops: String,
    footer_left: String,
}

/// A minimal single-pass layout surface over fixed-height A4 pages.
pub(super) struct Canvas {
    pub(super) pages: Vec<Page>,
    pub(super) y: f32,
    footer_left: String,
}

impl Canvas {
    pub(super) fn new(footer_left: String) -> Self {
        Self {
            pages: vec![Page {
                ops: String::new(),
                footer_left: footer_left.clone(),
            }],
            y: PAGE_HEIGHT - MARGIN_TOP,
            footer_left,
        }
    }

    pub(super) fn ops(&mut self) -> &mut String {
        &mut self.pages.last_mut().expect("at least one page").ops
    }

    /// Vertical space still available above the bottom margin.
    pub(super) fn remaining(&self) -> f32 {
        self.y - MARGIN_BOTTOM
    }

    /// Start a new page.
    pub(super) fn page_break(&mut self) {
        self.pages.push(Page {
            ops: String::new(),
            footer_left: self.footer_left.clone(),
        });
        self.y = PAGE_HEIGHT - MARGIN_TOP;
    }

    /// Reserve vertical space, breaking the page first if it will not fit.
    /// Returns `true` when a page break occurred.
    pub(super) fn reserve(&mut self, height: f32) -> bool {
        if self.remaining() < height {
            self.page_break();
            true
        } else {
            false
        }
    }

    /// Append a text run at explicit coordinates `(x, y)` in forward stream order.
    pub(super) fn draw_text(
        &mut self,
        x: f32,
        y: f32,
        text: &str,
        face: Face,
        size: f32,
        color: Rgb,
    ) {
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
    pub(super) fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32, color: Rgb) {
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
    pub(super) fn stroke_rect(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        line_width: f32,
        color: Rgb,
    ) {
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
    pub(super) fn line(&mut self, text: &str, face: Face, size: f32, color: Rgb, lead: f32) {
        self.reserve(lead);
        self.y -= lead;
        self.draw_text(MARGIN_X, self.y, text, face, size, color);
    }

    /// Draw a horizontal rule spanning the text column with clearance above and below so it
    /// never intersects preceding text descenders.
    pub(super) fn rule(&mut self, height: f32, color: Rgb) {
        let top_pad = 4.0;
        let bottom_pad = 4.0;
        self.reserve(top_pad + height + bottom_pad);
        self.y -= top_pad + height;
        self.fill_rect(MARGIN_X, self.y, text_width(), height, color);
        self.y -= bottom_pad;
    }

    /// Emit wrapped body text at `size`, advancing the cursor cleanly.
    pub(super) fn paragraph(&mut self, text: &str, face: Face, size: f32, color: Rgb) {
        let lead = size * 1.45;
        for line in wrap(text, face, size, text_width()) {
            self.line(&line, face, size, color, lead);
        }
    }
}

/// Width of the text column.
pub(super) fn text_width() -> f32 {
    PAGE_WIDTH - 2.0 * MARGIN_X
}

/// Round to three decimals so float formatting is stable across pages.
pub(super) fn fmt(value: f32) -> String {
    format!("{value:.3}")
}

/// Split an overlong path/identifier at path boundaries (`/`, `.`, `-`, `_`) before falling back
/// to character splitting, so paths wrap cleanly instead of cutting mid-word (`Lau/nchAgents`).
pub(super) fn split_long_token(word: &str, face: Face, size: f32, width: f32) -> Vec<String> {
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
pub(super) fn wrap(text: &str, face: Face, size: f32, width: f32) -> Vec<String> {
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

/// Serialise the laid-out pages into a PDF document.
pub(super) fn finish_document(canvas: Canvas, title: &str) -> Vec<u8> {
    use pdf_writer::{Finish, Name, Pdf, Rect, Ref, TextStr};

    let mut pdf = Pdf::new();
    let catalog_id = Ref::new(1);
    let page_tree_id = Ref::new(2);
    let info_id = Ref::new(3);

    pub(super) struct PageIds {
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
pub(super) fn compress(data: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    if encoder.write_all(data).is_err() {
        return data.to_vec();
    }
    encoder.finish().unwrap_or_else(|_| data.to_vec())
}
