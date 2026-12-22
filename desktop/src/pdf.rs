//! A minimal, dependency-free PDF writer: one font (Helvetica), multiple Letter pages of text.
//! Enough for a plain scan report; the Android app produces the richly styled PDF.

/// Escape a string for a PDF literal string.
fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            c if (c as u32) < 0x80 => out.push(c),
            _ => out.push('?'), // WinAnsi base font: keep it ASCII
        }
    }
    out
}

/// Wrap a line to a column width (rough monospace-ish estimate for a proportional font).
fn wrap(line: &str, cols: usize) -> Vec<String> {
    if line.is_empty() {
        return vec![String::new()];
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    for word in line.split(' ') {
        if cur.is_empty() {
            cur = word.to_string();
        } else if cur.len() + 1 + word.len() <= cols {
            cur.push(' ');
            cur.push_str(word);
        } else {
            out.push(std::mem::take(&mut cur));
            cur = word.to_string();
        }
        while cur.len() > cols {
            out.push(cur[..cols].to_string());
            cur = cur[cols..].to_string();
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Build a PDF from text lines. A line starting with '#' is drawn larger as a heading.
pub fn render(lines: &[String]) -> Vec<u8> {
    const W: f32 = 612.0;
    const H: f32 = 792.0;
    const LEFT: f32 = 54.0;
    const TOP: f32 = 740.0;
    const LEADING: f32 = 13.5;
    const COLS: usize = 92;
    let per_page = ((TOP - 54.0) / LEADING) as usize;

    // Flow lines into pages.
    let mut flowed: Vec<(bool, String)> = Vec::new();
    for raw in lines {
        if let Some(h) = raw.strip_prefix('#') {
            flowed.push((true, h.trim().to_string()));
        } else {
            for w in wrap(raw, COLS) {
                flowed.push((false, w));
            }
        }
    }
    let pages: Vec<&[(bool, String)]> = if flowed.is_empty() {
        vec![&[][..]]
    } else {
        flowed.chunks(per_page).collect()
    };

    let mut content_streams: Vec<String> = Vec::new();
    for page in &pages {
        let mut c = String::new();
        let mut y = TOP;
        for (heading, text) in page.iter() {
            let size = if *heading { 15 } else { 10 };
            c.push_str("BT\n");
            c.push_str(&format!("/F1 {size} Tf\n"));
            c.push_str(&format!("1 0 0 1 {LEFT:.1} {y:.1} Tm\n"));
            c.push_str(&format!("({}) Tj\n", esc(text)));
            c.push_str("ET\n");
            y -= if *heading { LEADING + 6.0 } else { LEADING };
        }
        content_streams.push(c);
    }

    // Object layout: 1=Catalog, 2=Pages, 3=Font, then for each page a Page obj and a content obj.
    let n_pages = pages.len();
    let mut objs: Vec<String> = Vec::new();
    objs.push("<< /Type /Catalog /Pages 2 0 R >>".to_string());
    let kids: Vec<String> = (0..n_pages).map(|i| format!("{} 0 R", 4 + i * 2)).collect();
    objs.push(format!(
        "<< /Type /Pages /Count {} /Kids [{}] >>",
        n_pages,
        kids.join(" ")
    ));
    objs.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_string());
    for (i, stream) in content_streams.iter().enumerate() {
        let content_obj = 5 + i * 2;
        objs.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {W:.0} {H:.0}] /Resources << /Font << /F1 3 0 R >> >> /Contents {content_obj} 0 R >>"
        ));
        objs.push(format!(
            "<< /Length {} >>\nstream\n{}endstream",
            stream.len(),
            stream
        ));
    }

    // Serialise with an xref table.
    let mut out = String::from("%PDF-1.4\n");
    let mut offsets = vec![0usize; objs.len() + 1];
    for (i, body) in objs.iter().enumerate() {
        offsets[i + 1] = out.len();
        out.push_str(&format!("{} 0 obj\n{}\nendobj\n", i + 1, body));
    }
    let xref_pos = out.len();
    out.push_str(&format!("xref\n0 {}\n", objs.len() + 1));
    out.push_str("0000000000 65535 f \n");
    for off in offsets.iter().skip(1) {
        out.push_str(&format!("{off:010} 00000 n \n"));
    }
    out.push_str(&format!(
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF",
        objs.len() + 1,
        xref_pos
    ));
    out.into_bytes()
}
