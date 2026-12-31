// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-90, REQ-PDF-240, REQ-PDF-243, REQ-PDF-246.
//!
//! A page's content stream as atomos-pdf-interpret interprets it (decision
//! 0254 section 3), written from the input by a grammar of content
//! streams: each byte chooses an operator of ISO 32000-2 Annex A -- or an
//! inline image, a compatibility section, a token no grammar has, the
//! input's raw bytes -- and the bytes after it its operands, numbers,
//! strings, arrays and the names of the page's resources: a standard
//! font and a Type 3 font, a form that draws itself, an image with a soft
//! mask, a graphics state of every transparency parameter, an indexed
//! space, a tiling pattern coloured and one uncoloured, an axial shading
//! and an optional content group, and names the resources lack. The page
//! is interpreted for the screen and for paper on a small budget; each
//! ends, never a panic, and each item and finding names a source of its
//! interpretation and, made by the page's content, bytes within it; each
//! image the list holds is decoded small, ending in pixels or none. The
//! page is one of any PDF a person opens or prints.
//!
//! Checksums: none.

use std::sync::Arc;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_paint::list::{Item, Kind};
use atomos_pdf_font::Fonts;
use atomos_pdf_font::substitute::SystemFonts;
use atomos_pdf_interpret::{Purpose, interpret};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::document::Document;

/// The most operations the grammar writes of one input.
const OPERATIONS: usize = 512;

/// An operator and its operands: `n` a number, `s` a string, `a` an array
/// of numbers, `t` a `TJ` array, `d` a property list; and the names of
/// the resources -- `f` a font, `x` an external object, `g` a graphics
/// state, `c` a colour space, `p` a pattern, `h` a shading, `m` a
/// property list, `k` a tag.
const GRAMMAR: [(&str, &str); 73] = [
    ("w", "n"),
    ("J", "n"),
    ("j", "n"),
    ("M", "n"),
    ("d", "an"),
    ("ri", "k"),
    ("i", "n"),
    ("gs", "g"),
    ("q", ""),
    ("Q", ""),
    ("cm", "nnnnnn"),
    ("m", "nn"),
    ("l", "nn"),
    ("c", "nnnnnn"),
    ("v", "nnnn"),
    ("y", "nnnn"),
    ("h", ""),
    ("re", "nnnn"),
    ("S", ""),
    ("s", ""),
    ("f", ""),
    ("F", ""),
    ("f*", ""),
    ("B", ""),
    ("B*", ""),
    ("b", ""),
    ("b*", ""),
    ("n", ""),
    ("W", ""),
    ("W*", ""),
    ("BT", ""),
    ("ET", ""),
    ("Tc", "n"),
    ("Tw", "n"),
    ("Tz", "n"),
    ("TL", "n"),
    ("Tf", "fn"),
    ("Tr", "n"),
    ("Ts", "n"),
    ("Td", "nn"),
    ("TD", "nn"),
    ("Tm", "nnnnnn"),
    ("T*", ""),
    ("Tj", "s"),
    ("TJ", "t"),
    ("'", "s"),
    ("\"", "nns"),
    ("d0", "nn"),
    ("d1", "nnnnnn"),
    ("CS", "c"),
    ("cs", "c"),
    ("SC", "nnn"),
    ("SCN", "nnnp"),
    ("sc", "nnn"),
    ("scn", "nnnp"),
    ("G", "n"),
    ("g", "n"),
    ("RG", "nnn"),
    ("rg", "nnn"),
    ("K", "nnnn"),
    ("k", "nnnn"),
    ("sh", "h"),
    ("Do", "x"),
    ("MP", "k"),
    ("DP", "kd"),
    ("BMC", "k"),
    ("BDC", "km"),
    ("EMC", ""),
    ("BX", ""),
    ("EX", ""),
    ("BI", ""),
    ("Zz", "n"),
    ("", ""),
];

/// The names the grammar writes for each kind of resource, the last of
/// each one the resources lack.
fn names(kind: u8) -> &'static [&'static str] {
    match kind {
        b'f' => &["F", "T", "None"],
        b'x' => &["Fm", "Im", "None"],
        b'g' => &["G", "N", "None"],
        b'c' => &["DeviceRGB", "Cs", "Cp", "Pattern", "Lab", "None"],
        b'p' => &["P", "U", "None"],
        b'h' => &["Sh", "None"],
        b'm' => &["Oc", "None"],
        _ => &["Span", "OC", "P", "Artifact"],
    }
}

/// The input, read a byte at a time; nought once it is spent.
struct Input<'a> {
    bytes: &'a [u8],
}

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        let Some((&first, rest)) = self.bytes.split_first() else {
            return 0;
        };
        self.bytes = rest;
        first
    }

    /// A number of a few digits, negative, fractional or large.
    fn number(&mut self) -> String {
        let byte = self.byte();
        match byte % 8 {
            0 => format!("{}", i32::from(byte) - 128),
            1 => format!("{}.{}", byte / 8, byte % 10),
            2 => format!("{}", u32::from(byte) * 1000),
            3 => "-0.5".to_owned(),
            _ => format!("{}", byte % 50),
        }
    }
}

/// The content stream the grammar writes of `input`.
fn content(input: &mut Input<'_>) -> Vec<u8> {
    let mut written = Vec::new();
    for _ in 0..OPERATIONS {
        if input.bytes.is_empty() {
            break;
        }
        let choice = input.byte();
        let (keyword, operands) = GRAMMAR[usize::from(choice) % GRAMMAR.len()];
        if keyword.is_empty() {
            // Raw bytes of the input, up to the next it gives as their
            // length: what no grammar writes.
            let length = usize::from(input.byte() % 16).min(input.bytes.len());
            let (raw, rest) = input.bytes.split_at(length);
            written.extend_from_slice(raw);
            input.bytes = rest;
            written.push(b'\n');
            continue;
        }
        if keyword == "BI" {
            let width = input.byte() % 4;
            let height = input.byte() % 4;
            let data: Vec<u8> = (0..u32::from(width) * u32::from(height))
                .map(|_| input.byte())
                .collect();
            written.extend_from_slice(
                format!("BI /W {width} /H {height} /CS /G /BPC 8 ID ").as_bytes(),
            );
            written.extend_from_slice(&data);
            // An image without its end, now and then.
            if input.byte() % 8 != 0 {
                written.extend_from_slice(b" EI");
            }
            written.push(b'\n');
            continue;
        }
        for kind in operands.bytes() {
            let operand = match kind {
                b'n' => input.number(),
                b's' => format!("({})", char::from(b'a' + input.byte() % 26)),
                b'a' => format!("[{} {}]", input.number(), input.number()),
                b't' => format!("[(a) {} (b)]", input.number()),
                b'd' => format!("<< /MCID {} >>", input.byte()),
                other => {
                    let choices = names(other);
                    format!("/{}", choices[usize::from(input.byte()) % choices.len()])
                }
            };
            written.extend_from_slice(operand.as_bytes());
            written.push(b' ');
        }
        written.extend_from_slice(keyword.as_bytes());
        written.push(b'\n');
    }
    written
}

/// A one-page document of `content` and the resources the grammar names.
fn document(content: &[u8]) -> Vec<u8> {
    let objects: [Vec<u8>; 13] = [
        b"<< /Type /Catalog /Pages 2 0 R /OCProperties << /OCGs [13 0 R] \
          /D << /OFF [13 0 R] >> >> >>"
            .to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R \
          /Resources << /Font << /F 5 0 R /T 6 0 R >> /XObject << /Fm 8 0 R /Im 9 0 R >> \
          /ExtGState << /G << /LW 2 /D [[1 1] 0] /CA 0.5 /ca 0.5 /BM /Multiply \
          /SMask << /S /Luminosity /G 8 0 R >> >> /N << /SMask /None /BM /Normal >> >> \
          /ColorSpace << /Cs [/Indexed /DeviceRGB 1 <ff000000ff00>] /Cp [/Pattern /DeviceRGB] \
          /Lab [/Lab << /WhitePoint [0.95 1 1.09] >>] >> \
          /Pattern << /P 11 0 R /U 12 0 R >> \
          /Shading << /Sh << /ShadingType 2 /ColorSpace /DeviceRGB /Coords [0 0 100 0] \
          /Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] /N 1 >> \
          /Extend [true false] >> >> \
          /Properties << /Oc 13 0 R >> >> >>"
            .to_vec(),
        stream("", content),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
        b"<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1000 1000] \
          /FontMatrix [0.001 0 0 0.001 0 0] /CharProcs << /a 7 0 R >> \
          /Encoding << /Type /Encoding /Differences [97 /a] >> /FirstChar 97 /LastChar 97 \
          /Widths [1000] /Resources << /Font << /T 6 0 R >> >> >>"
            .to_vec(),
        stream(
            "",
            b"1000 0 0 0 1000 1000 d1 0 0 1000 1000 re f BT /T 1 Tf (a) Tj ET",
        ),
        stream(
            "/Type /XObject /Subtype /Form /BBox [0 0 50 50] \
             /Group << /S /Transparency /CS /DeviceGray /K true >> \
             /Resources << /XObject << /Fm 8 0 R >> >>",
            b"0.5 g 0 0 50 50 re f /Fm Do",
        ),
        stream(
            "/Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceRGB \
             /BitsPerComponent 8 /SMask 10 0 R",
            b"\xff\x00\x00\x00\xff\x00\x00\x00\xff\xff\xff\xff",
        ),
        stream(
            "/Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceGray \
             /BitsPerComponent 8",
            b"\x80",
        ),
        stream(
            "/PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 10 10] /XStep 10 \
             /YStep 10 /Resources << /Pattern << /P 11 0 R >> >>",
            b"1 0 0 rg 0 0 5 5 re f /Pattern cs /P scn 0 0 2 2 re f",
        ),
        stream(
            "/PatternType 1 /PaintType 2 /TilingType 1 /BBox [0 0 4 4] /XStep 4 /YStep 4",
            b"0 0 2 2 re f",
        ),
        b"<< /Type /OCG /Name (Layer) >>".to_vec(),
    ];
    let mut file = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(file.len());
        file.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
        file.extend_from_slice(body);
        file.extend_from_slice(b"\nendobj\n");
    }
    let start = file.len();
    file.extend_from_slice(
        format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
    );
    for offset in offsets {
        file.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    file.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    file
}

/// A stream object of `dictionary`'s entries and `data`.
fn stream(dictionary: &str, data: &[u8]) -> Vec<u8> {
    let mut body = format!("<< {dictionary} /Length {} >>\nstream\n", data.len()).into_bytes();
    body.extend_from_slice(data);
    body.extend_from_slice(b"\nendstream");
    body
}

/// Every item of `items`, depth first.
fn walk(items: &[Item], visit: &mut impl FnMut(&Item)) {
    for item in items {
        visit(item);
        match &item.kind {
            Kind::Clip { items, .. } => walk(items, visit),
            Kind::Group(group) => walk(&group.items, visit),
            _ => {}
        }
    }
}

fn exercise(data: &[u8]) {
    let mut input = Input { bytes: data };
    let written = content(&mut input);
    let file = document(&written);
    for purpose in [Purpose::Display, Purpose::Print] {
        let budget = Budget::new(BudgetLimits {
            bytes: 1 << 26,
            work: 1 << 18,
        });
        let context = Context::new(budget, Limits::DEFAULT);
        let fonts = Fonts::new(context.clone(), Arc::new(SystemFonts::empty()));
        let document = Arc::new(Document::read(file.clone(), context).expect("the file reads"));
        let interpretation =
            interpret(&document, &fonts, 0, purpose).expect("the document has its page");
        let sources = interpretation.sources.len() as u64;
        // The page's content is source nought, its streams joined with a
        // line feed after each.
        let length = written.len() as u64 + 1;
        let within = |source: u64, bytes: &std::ops::Range<u64>| {
            assert!(
                source < sources || (source == 0 && bytes.is_empty()),
                "a source of the interpretation"
            );
            if source == 0 {
                assert!(bytes.start <= bytes.end && bytes.end <= length, "{bytes:?}");
            }
        };
        for finding in interpretation.findings.kept() {
            within(finding.provenance.source, &finding.provenance.bytes);
        }
        let image_budget = Budget::new(BudgetLimits {
            bytes: 1 << 22,
            work: 1 << 16,
        });
        walk(&interpretation.list.items, &mut |item| {
            within(item.provenance.source, &item.provenance.bytes);
            if let Kind::Image(image) = &item.kind {
                // Pixels, none, or the budget's stop: never a panic.
                let _ = image.source.decoded(4, 4, &image_budget);
            }
        });
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
