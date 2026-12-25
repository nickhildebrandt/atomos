// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-46, REQ-PDF-45.
//!
//! A Type 1 font program (ISO 32000-2 section 9.9; Adobe's Type 1 Font
//! Format: PFA or PFB, `eexec`, charstrings, `seac`) as atomos-pdf-font
//! reads it through `skrifa` (decision 0254). The input is the program,
//! embedded as `/FontFile` of a Type 1 font of its own encoding; every
//! code of 0 to 255 is mapped, its glyph's outline drawn and its text
//! asked, and the program, where it cannot be read, is substituted --
//! never a panic.
//!
//! Checksums: none.

use std::sync::Arc;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_pdf_font::substitute::SystemFonts;
use atomos_pdf_font::{CharacterCode, FontGlyph, Fonts};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::Dict;

/// A one-page document of a Type 1 font whose program is `program`.
fn document(program: &[u8]) -> Vec<u8> {
    let mut file = b"%PDF-1.7\n".to_vec();
    file.extend_from_slice(b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n");
    file.extend_from_slice(b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n");
    file.extend_from_slice(
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] \
          /Resources << /Font << /F1 4 0 R >> >> >> endobj\n",
    );
    file.extend_from_slice(
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Fuzzed \
          /FontDescriptor 6 0 R >> endobj\n",
    );
    file.extend_from_slice(format!("5 0 obj << /Length {} >> stream\n", program.len()).as_bytes());
    file.extend_from_slice(program);
    file.extend_from_slice(b"\nendstream endobj\n");
    file.extend_from_slice(
        b"6 0 obj << /Type /FontDescriptor /Flags 4 /FontFile 5 0 R >> endobj\n",
    );
    file.extend_from_slice(b"trailer << /Root 1 0 R >>\n%%EOF\n");
    file
}

/// The document's budget of one run: small, so that a program or a map
/// that asks for more than its bytes justify meets it, and an allocation
/// the budget did not grant shows as the fuzzer's memory limit.
const BYTES: u64 = 16 << 20;

/// The work of one run.
const WORK: u64 = 1 << 24;

/// One run.
fn exercise(data: &[u8]) {
    let budget = Budget::new(BudgetLimits {
        bytes: BYTES,
        work: WORK,
    });
    let context = Context::new(budget, Limits::DEFAULT);
    let Ok(document) = Document::read(document(data), context) else {
        return;
    };
    let Some(page) = document.page(0) else {
        return;
    };
    let Some(dict) = page
        .resources()
        .get::<Dict<'_>>(b"Font")
        .and_then(|fonts| fonts.get::<Dict<'_>>(b"F1"))
    else {
        return;
    };
    let fonts = Fonts::new(document.context().clone(), Arc::new(SystemFonts::empty()));
    let Some(font) = fonts.read(&dict) else {
        return;
    };
    for byte in 0..=u8::MAX {
        let code = CharacterCode::single_byte(byte);
        let glyph = font.map_code(code);
        let _ = font.unicode(code);
        let _ = font.code_advance(code);
        if let FontGlyph::Outline(outline) = font.glyph(glyph, code) {
            let _ = outline.outline();
        }
    }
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
        eprintln!("read_type1: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
