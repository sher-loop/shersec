//! A small, dependency-free PDF writer with enough drawing to render a styled report:
//! Helvetica + Helvetica-Bold, RGB fill colour, filled rectangles, and accurate text metrics
//! (so wrapping and column layout line up). Letter pages, automatic object/xref serialisation.
//!
//! `Pdf` is the drawing surface; `web.rs` lays the report out on it. The old plain-text `render`
//! is kept for the CLI text dump.

pub const PAGE_W: f32 = 612.0;
pub const PAGE_H: f32 = 792.0;

/// Helvetica glyph advances (1/1000 em) for ASCII 32..=126. Bold is a touch wider; we scale.
const HELV_W: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556,
    556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278,
    500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469,
    556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500,
    278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];

/// Width of `s` at `size` points in Helvetica (or bold).
pub fn width(s: &str, size: f32, bold: bool) -> f32 {
    let mut units = 0f32;
    for c in s.chars() {
        let w = if (32..=126).contains(&(c as u32)) {
            HELV_W[(c as usize) - 32] as f32
        } else {
            556.0
        };
        units += w;
    }
    units / 1000.0 * size * if bold { 1.03 } else { 1.0 }
}

/// Wrap `s` to a pixel width at the given font, breaking long words if needed.
pub fn wrap(s: &str, max_w: f32, size: f32, bold: bool) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in s.split('\n') {
        let mut cur = String::new();
        for word in raw_line.split(' ') {
            let trial = if cur.is_empty() { word.to_string() } else { format!("{cur} {word}") };
            if width(&trial, size, bold) <= max_w || cur.is_empty() {
                // break a single over-long word by characters
                if cur.is_empty() && width(word, size, bold) > max_w {
                    let mut piece = String::new();
                    for ch in word.chars() {
                        if width(&format!("{piece}{ch}"), size, bold) > max_w && !piece.is_empty() {
                            out.push(std::mem::take(&mut piece));
                        }
                        piece.push(ch);
                    }
                    cur = piece;
                } else {
                    cur = trial;
                }
            } else {
                out.push(std::mem::take(&mut cur));
                cur = word.to_string();
            }
        }
        out.push(cur);
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            c if (c as u32) < 0x80 => out.push(c),
            '·' => out.push_str("\\267"), // middle dot in WinAnsi
            '–' | '—' => out.push('-'),
            '“' | '”' => out.push('"'),
            '‘' | '’' => out.push('\''),
            _ => out.push('?'),
        }
    }
    out
}

/// A drawing surface that accumulates one content stream per page.
pub struct Pdf {
    pages: Vec<String>,
    cur: String,
}

impl Default for Pdf {
    fn default() -> Self {
        Pdf::new()
    }
}

impl Pdf {
    pub fn new() -> Pdf {
        Pdf { pages: Vec::new(), cur: String::new() }
    }

    /// Finish the current page and begin a fresh one.
    pub fn new_page(&mut self) {
        self.pages.push(std::mem::take(&mut self.cur));
    }

    /// Draw text with its baseline at (x, y); colour is RGB 0..1.
    pub fn text(&mut self, x: f32, y: f32, size: f32, bold: bool, color: [f32; 3], s: &str) {
        if s.is_empty() {
            return;
        }
        let f = if bold { "F2" } else { "F1" };
        self.cur.push_str(&format!(
            "{:.3} {:.3} {:.3} rg\nBT /{f} {size:.1} Tf 1 0 0 1 {x:.1} {y:.1} Tm ({}) Tj ET\n",
            color[0], color[1], color[2], esc(s)
        ));
    }

    /// Fill a rectangle; (x, y) is the lower-left corner (PDF coordinates).
    pub fn rect(&mut self, x: f32, y: f32, w: f32, h: f32, color: [f32; 3]) {
        self.cur.push_str(&format!(
            "{:.3} {:.3} {:.3} rg\n{x:.1} {y:.1} {w:.1} {h:.1} re f\n",
            color[0], color[1], color[2]
        ));
    }

    /// A thin horizontal rule.
    pub fn hline(&mut self, x: f32, y: f32, w: f32, color: [f32; 3]) {
        self.rect(x, y, w, 0.7, color);
    }

    /// Serialise to PDF bytes.
    pub fn finish(mut self) -> Vec<u8> {
        self.pages.push(std::mem::take(&mut self.cur));
        let n_pages = self.pages.len().max(1);

        // 1=Catalog, 2=Pages, 3=F1, 4=F2, then per page: Page obj, Content obj.
        let mut objs: Vec<String> = Vec::new();
        objs.push("<< /Type /Catalog /Pages 2 0 R >>".to_string());
        let kids: Vec<String> = (0..n_pages).map(|i| format!("{} 0 R", 5 + i * 2)).collect();
        objs.push(format!("<< /Type /Pages /Count {n_pages} /Kids [{}] >>", kids.join(" ")));
        objs.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_string());
        objs.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>".to_string());
        for stream in &self.pages {
            let content_obj = 6 + (objs.len() - 4) / 2 * 2;
            objs.push(format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {:.0} {:.0}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_obj} 0 R >>",
                PAGE_W, PAGE_H
            ));
            objs.push(format!("<< /Length {} >>\nstream\n{}endstream", stream.len(), stream));
        }

        let mut out = String::from("%PDF-1.4\n");
        let mut offsets = vec![0usize; objs.len() + 1];
        for (i, body) in objs.iter().enumerate() {
            offsets[i + 1] = out.len();
            out.push_str(&format!("{} 0 obj\n{}\nendobj\n", i + 1, body));
        }
        let xref_pos = out.len();
        out.push_str(&format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1));
        for off in offsets.iter().skip(1) {
            out.push_str(&format!("{off:010} 00000 n \n"));
        }
        out.push_str(&format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF",
            objs.len() + 1
        ));
        out.into_bytes()
    }
}
