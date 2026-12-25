// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-46, REQ-PDF-45, REQ-PDF-35.
//!
//! A font dictionary and its embedded program as atomos-pdf-font reads
//! them (decision 0254). The input is a selector byte, the text of a font
//! dictionary up to the first NUL byte, and the program's bytes after it.
//! The dictionary is object 4 of a one-page document, the program the
//! stream object 5, and object 6 a font descriptor whose key -- chosen by
//! the selector -- names it: `/FontFile` (Type 1), `/FontFile2`
//! (TrueType), `/FontFile3` of subtype `Type1C`, `CIDFontType0C` or
//! `OpenType`; a dictionary that wants it says `/FontDescriptor 6 0 R` or
//! `/DescendantFonts [7 0 R]` with object 7 written by itself. Whatever
//! reads, every code of a string made of the program's last sixteen bytes
//! and of every single byte is read, mapped, its glyph drawn and its text
//! asked, never a panic; a code is one to four of the bytes it was read
//! from.
//!
//! Checksums: none: skrifa checks none of the checksums of the tables a
//! TrueType or OpenType program carries, and a Flate stream is inflated
//! raw, its zlib Adler-32 not read, as PDF readers do.

use std::sync::Arc;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_pdf_font::substitute::SystemFonts;
use atomos_pdf_font::{FontGlyph, Fonts};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::Dict;

/// The keys of the descriptor the selector chooses from.
const PROGRAM_KEYS: [&str; 5] = [
    "/FontFile 5 0 R",
    "/FontFile2 5 0 R",
    "/FontFile3 5 0 R",
    "/FontFile3 5 0 R",
    "/FontFile3 5 0 R",
];

/// The subtype of the program's stream the selector chooses.
const PROGRAM_SUBTYPES: [&str; 5] = [
    "",
    "",
    "/Subtype /Type1C",
    "/Subtype /CIDFontType0C",
    "/Subtype /OpenType",
];

/// A one-page document of the font `dict` and its program.
fn document(selector: u8, dict: &[u8], program: &[u8]) -> Vec<u8> {
    let choice = usize::from(selector) % PROGRAM_KEYS.len();
    let mut file = b"%PDF-1.7\n".to_vec();
    file.extend_from_slice(b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n");
    file.extend_from_slice(b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n");
    file.extend_from_slice(
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] \
          /Resources << /Font << /F1 4 0 R >> >> >> endobj\n",
    );
    file.extend_from_slice(b"4 0 obj ");
    file.extend_from_slice(dict);
    file.extend_from_slice(b" endobj\n");
    file.extend_from_slice(
        format!(
            "5 0 obj << /Length {} {} >> stream\n",
            program.len(),
            PROGRAM_SUBTYPES[choice]
        )
        .as_bytes(),
    );
    file.extend_from_slice(program);
    file.extend_from_slice(b"\nendstream endobj\n");
    file.extend_from_slice(
        format!(
            "6 0 obj << /Type /FontDescriptor /Flags 32 {} >> endobj\n",
            PROGRAM_KEYS[choice]
        )
        .as_bytes(),
    );
    file.extend_from_slice(
        b"7 0 obj << /Type /Font /Subtype /CIDFontType2 /FontDescriptor 6 0 R \
          /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> >> endobj\n",
    );
    file.extend_from_slice(b"trailer << /Root 1 0 R >>\n%%EOF\n");
    file
}

/// Every code of `string` read, mapped, drawn and asked for its text.
fn show(fonts: &Fonts, dict: &Dict<'_>, string: &[u8]) {
    let Some(font) = fonts.read(dict) else {
        return;
    };
    let mut rest = string;
    while let Some(code) = font.read_code(rest) {
        let length = usize::from(code.length);
        assert!(
            (1..=4.min(rest.len())).contains(&length),
            "a code is one to four of the bytes there are"
        );
        let glyph = font.map_code(code);
        let _ = font.glyph_stretch(glyph, code);
        let _ = font.code_advance(code);
        let _ = font.origin_displacement(code);
        let _ = font.unicode(code);
        match font.glyph(glyph, code) {
            FontGlyph::Outline(outline) => {
                let _ = outline.outline();
                let _ = outline.synthesis();
                let _ = outline.advance_width();
            }
            FontGlyph::Type3(procedure) => {
                let _ = procedure.procedure();
                let _ = procedure.advance_width();
            }
        }
        rest = &rest[length..];
    }
}

/// The document's budget of one run: small, so that a program or a map
/// that asks for more than its bytes justify meets it, and an allocation
/// the budget did not grant shows as the fuzzer's memory limit.
const BYTES: u64 = 16 << 20;

/// The work of one run.
const WORK: u64 = 1 << 24;

/// One run.
fn exercise(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let (dict, program) = match rest.iter().position(|byte| *byte == 0) {
        Some(end) => (&rest[..end], &rest[end + 1..]),
        None => (rest, &[][..]),
    };
    let budget = Budget::new(BudgetLimits {
        bytes: BYTES,
        work: WORK,
    });
    let context = Context::new(budget, Limits::DEFAULT);
    let Ok(document) = Document::read(document(selector, dict, program), context) else {
        return;
    };
    let Some(page) = document.page(0) else {
        return;
    };
    let Some(font) = page
        .resources()
        .get::<Dict<'_>>(b"Font")
        .and_then(|fonts| fonts.get::<Dict<'_>>(b"F1"))
    else {
        return;
    };
    let fonts = Fonts::new(document.context().clone(), Arc::new(SystemFonts::empty()));
    let mut string: Vec<u8> = (0..=u8::MAX).collect();
    string.extend_from_slice(
        program
            .get(program.len().saturating_sub(16)..)
            .unwrap_or_default(),
    );
    show(&fonts, &font, &string);
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_pdf_font: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
