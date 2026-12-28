// SPDX-License-Identifier: Apache-2.0

//! The document's budget refused at every byte of a page's interpretation:
//! pages of one list of their own each -- a pattern's cell, a Type 3
//! glyph, a group of a blend mode -- whose one filtered stream is the
//! first and only decode, so that the budget's relief has no other decoded
//! stream to give back, and an image whose decode the budget refuses once
//! the page is drawn.

mod common;

use std::sync::Arc;

use atomos_budget::{Budget, Limits as BudgetLimits, Resource};
use atomos_paint::list::Kind;
use atomos_pdf_font::Fonts;
use atomos_pdf_font::substitute::SystemFonts;
use atomos_pdf_interpret::{Purpose, interpret};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;

use common::{Pdf, interpreted, interpreted_within, run_length, shape, walk};

/// `content` with 512 spaces after it, run-length encoded: a stream whose
/// decode holds its bytes of the document's budget.
fn padded(content: &[u8]) -> Vec<u8> {
    let mut data = content.to_vec();
    data.extend_from_slice(&b" ".repeat(512));
    run_length(&data)
}

/// A page filling a square with a tiling pattern whose cell is filtered.
fn cell_page() -> Pdf {
    let mut pdf = Pdf::page(b"/Pattern cs /P scn 0 0 20 20 re f", "");
    let cell = pdf.stream(
        "/PatternType 1 /PaintType 1 /BBox [0 0 10 10] /XStep 10 /YStep 10 \
         /Filter /RunLengthDecode",
        &padded(b"0 0 5 5 re f"),
    );
    pdf.page = format!("/Resources << /Pattern << /P {cell} 0 R >> >>");
    pdf
}

/// A page showing a glyph of a Type 3 font whose procedure is filtered.
fn glyph_page() -> Pdf {
    let mut pdf = Pdf::page(b"BT /T 10 Tf 0 0 Td (a) Tj ET", "");
    let glyph = pdf.stream(
        "/Filter /RunLengthDecode",
        &padded(b"1000 0 d0 0 0 m 1000 0 l 1000 1000 l h f"),
    );
    let font = pdf.object(
        format!(
            "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1000 1000] \
             /FontMatrix [0.001 0 0 0.001 0 0] /CharProcs << /a {glyph} 0 R >> \
             /Encoding << /Type /Encoding /Differences [97 /a] >> \
             /FirstChar 97 /LastChar 97 /Widths [1000] >>"
        )
        .as_bytes(),
    );
    pdf.page = format!("/Resources << /Font << /T {font} 0 R >> >>");
    pdf
}

/// A page filling a square under a blend mode: a group of its own.
fn blended_page() -> Pdf {
    Pdf::page(
        b"/A gs 0 0 5 5 re f",
        "/Resources << /ExtGState << /A << /BM /Multiply >> >> >>",
    )
}

/// Verifies: REQ-PDF-246, REQ-PDF-243. Technique: boundary value analysis
/// of the document's bytes, every byte from none to what the page takes,
/// on pages whose cell, glyph or group is the one list of their own.
/// Oracle: specification (REQ-PDF-246: a page past its budget keeps what
/// it drew and says so, once; a page said complete is its whole list).
#[test]
fn every_byte_refused_of_a_list_of_its_own_stops_the_page_and_is_said() {
    for (name, pdf) in [
        ("cell", cell_page()),
        ("glyph", glyph_page()),
        ("blend", blended_page()),
    ] {
        let whole = interpreted(&pdf);
        assert!(whole.complete, "{name}");
        assert_eq!(whole.findings.kept(), [], "{name}");
        let wanted = shape(&whole);
        let mut stopped = 0;
        for left in 0_u64.. {
            assert!(left < 1 << 20, "{name}: the page never completes");
            let Some(interpretation) = interpreted_within(&pdf, Resource::Bytes, left) else {
                continue;
            };
            let said = interpretation
                .findings
                .kept()
                .iter()
                .filter(|finding| finding.code == Code::InterpretationExhausted)
                .count();
            assert_eq!(said, usize::from(!interpretation.complete), "{name} {left}");
            if interpretation.complete {
                assert_eq!(shape(&interpretation), wanted, "{name} {left}");
                break;
            }
            stopped += 1;
        }
        assert!(stopped > 0, "{name}");
    }
}

/// Verifies: REQ-PDF-245, REQ-PDF-246. Technique: boundary value analysis
/// (every byte of the document's budget, from none to what the image's
/// decode takes, left when an image of the drawn list is decoded).
/// Oracle: specification (the crate's image rule: an image whose data the
/// budget refuses to read or decode is not drawn, said
/// `pdf-image-refused`; with the bytes it takes, it has every pixel).
#[test]
fn an_image_whose_decode_the_budget_refuses_is_refused_and_said() {
    let samples: Vec<u8> = (0..64 * 64 * 3_u32)
        .map(|index| u8::try_from(index % 251).expect("below 251"))
        .collect();
    let mut pdf = Pdf::page(b"q 10 0 0 10 0 0 cm /Im Do Q", "");
    let image = pdf.stream(
        "/Type /XObject /Subtype /Image /Width 64 /Height 64 /ColorSpace /DeviceRGB \
         /BitsPerComponent 8 /Filter /RunLengthDecode",
        &run_length(&samples),
    );
    pdf.page = format!("/Resources << /XObject << /Im {image} 0 R >> >>");
    let budget = Budget::new(BudgetLimits {
        bytes: 1 << 30,
        work: 1 << 30,
    });
    let context = Context::new(budget.clone(), Limits::DEFAULT);
    let fonts = Fonts::new(context.clone(), Arc::new(SystemFonts::empty()));
    let document = Arc::new(Document::read(pdf.bytes(), context).expect("the test's file reads"));
    let interpretation =
        interpret(&document, &fonts, 0, Purpose::Display).expect("the file has its page");
    let source = walk(&interpretation.list.items)
        .into_iter()
        .find_map(|(_, item)| match &item.kind {
            Kind::Image(image) => Some(Arc::clone(&image.source)),
            _ => None,
        })
        .expect("the image is drawn");
    let own = Budget::new(BudgetLimits::UNLIMITED);
    let mut refused = 0;
    for left in 0_u64.. {
        assert!(left < 1 << 20, "the image never decodes");
        let held = budget
            .reserve(budget.available(Resource::Bytes) - left)
            .expect("all but what is left held");
        let raster = source
            .decoded(64, 64, &own)
            .expect("the budget is not cancelled");
        drop(held);
        if raster.width > 1 {
            assert_eq!(raster.pixels.len(), 64 * 64 * 3, "{left}");
            break;
        }
        // Refused: one white pixel of RGB over the image's area.
        assert_eq!(raster.pixels, [u8::MAX; 3], "{left}");
        refused += 1;
    }
    assert!(refused > 0);
    let codes: Vec<Code> = interpretation
        .decoding
        .findings()
        .kept()
        .iter()
        .map(|finding| finding.code)
        .collect();
    assert_eq!(codes, [Code::ImageRefused]);
}
