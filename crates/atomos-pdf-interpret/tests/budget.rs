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
    let refused = refused_as_the_budget_grows(
        "/Width 64 /Height 64 /ColorSpace /DeviceRGB /BitsPerComponent 8 \
         /Filter /RunLengthDecode",
        &run_length(&samples),
        (64, 64),
        false,
        (0, 1),
    );
    assert!(refused > 0);
}

/// Verifies: REQ-PDF-248, REQ-PDF-246. Technique: boundary value analysis
/// (the document's budget, by 4,096 bytes, from none to what an image of
/// 65,536 by 1 samples takes: its decode, and its reduction within a
/// raster's bounds beside it). Oracle: specification (the crate's image
/// rule: an image past a raster's bounds is reduced within them as the
/// interpreter decodes it, the reduction held of the document's budget
/// beside its samples -- its reduced pixels, a row of sums and its map of
/// columns -- and an image whose reduction the budget cannot hold is not
/// drawn, said `pdf-image-refused`; with the bytes, it is drawn reduced
/// to 65,535 by 1).
#[test]
fn an_image_whose_reduction_the_budget_refuses_is_refused_and_said() {
    let refused = refused_as_the_budget_grows(
        "/Width 65536 /Height 1 /ColorSpace /DeviceRGB /BitsPerComponent 1",
        &vec![0x55; 65_536 * 3 / 8],
        (65_535, 1),
        false,
        (0, 4096),
    );
    // Refused until the decode's 24,576 bytes are held and the reduction's
    // beside them, and no more: 65,535 pixels of three bytes, a row of
    // their sums of eight bytes a channel, and the first column of each of
    // 65,535 and the width after them, four bytes each. The budget grows
    // by steps of 4,096 bytes: the count is that sum's steps, one more as
    // it is rounded up, and one more for what the image's stream read
    // from the file holds beside it while it is decoded (its dictionary),
    // less than a step. A reduction held twice, or of more than it takes,
    // is refused past them.
    let reduction = 65_535 * 3 + 65_535 * 3 * 8 + 65_536 * 4;
    let steps = (24_576 + reduction) / 4096;
    assert!((steps..=steps + 2).contains(&refused), "{refused}");
}

/// Verifies: REQ-PDF-248, REQ-PDF-246. Technique: boundary value analysis
/// (the document's budget, by 4,096 bytes, from what a stencil mask of
/// 65,536 by 1 decodes in to what its reduction within a raster's bounds
/// takes beside it). Oracle: specification (the crate's image rule: a
/// stencil past a raster's bounds is reduced as an image of colours is,
/// its reduction held of the document's budget; one whose reduction the
/// budget cannot hold draws nothing, said `pdf-image-refused`; with the
/// bytes, its coverage of 65,535 by 1).
#[test]
fn a_stencil_whose_reduction_the_budget_refuses_draws_nothing_and_is_said() {
    // From four steps on, the decode's 8,192 bytes are held: every refusal
    // of the sweep, and what it says, is the reduction's.
    let skipped: u64 = 4;
    let refused = refused_as_the_budget_grows(
        "/Width 65536 /Height 1 /ImageMask true",
        &vec![0x55; 65_536 / 8],
        (65_535, 1),
        true,
        (skipped * 4096, 4096),
    );
    // Refused until the reduction is held beside the decode: 65,535
    // coverages of a byte, a row of their sums of eight bytes, and the map
    // of 65,536 entries of four bytes; one step more as the sum is rounded
    // up, and one for what the image's stream read from the file holds
    // beside it while it is decoded (its dictionary), less than a step.
    let reduction = 65_535 + 65_535 * 8 + 65_536 * 4;
    let steps = (8_192 + reduction) / 4096 - skipped;
    let refused = u64::try_from(refused).expect("a count");
    assert!((steps..=steps + 2).contains(&refused), "{refused}");
}

/// The refusals of the one image `dictionary` with `data` draws, decoded
/// at its stored size, as the document's budget leaves from `from` bytes
/// by `step` to what it takes, each a white pixel of RGB, or nothing where
/// the image is a `stencil`; then its pixels, `drawn`'s, every one of
/// them, of RGB or a stencil's coverage. Every refusal is said.
fn refused_as_the_budget_grows(
    dictionary: &str,
    data: &[u8],
    drawn: (u32, u32),
    stencil: bool,
    (from, step): (u64, u64),
) -> usize {
    let mut pdf = Pdf::page(b"q 10 0 0 10 0 0 cm /Im Do Q", "");
    let image = pdf.stream(
        &format!("/Type /XObject /Subtype /Image {dictionary}"),
        data,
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
    let (width, height) = source.size();
    let own = Budget::new(BudgetLimits::UNLIMITED);
    let mut refused = 0;
    for left in (from..).step_by(usize::try_from(step).expect("a small step")) {
        assert!(left < 1 << 22, "the image never decodes");
        let held = budget
            .reserve(budget.available(Resource::Bytes) - left)
            .expect("all but what is left held");
        let raster = source
            .decoded(width, height, &own)
            .expect("the budget is not cancelled");
        drop(held);
        match raster {
            Some(raster) if raster.width() > 1 => {
                assert_eq!((raster.width(), raster.height()), drawn, "{left}");
                let pixels = u64::from(drawn.0) * u64::from(drawn.1);
                let channels = if stencil { 1 } else { 3 };
                assert_eq!(
                    raster.packed_bytes().len() as u64,
                    pixels * channels,
                    "{left}"
                );
                break;
            }
            // Refused: one white pixel of RGB over the image's area; a
            // stencil, whose pixels paint the fill, draws nothing.
            Some(raster) => {
                assert!(!stencil, "{left}");
                assert_eq!(raster.packed_bytes(), [u8::MAX; 3], "{left}");
            }
            None => assert!(stencil, "{left}"),
        }
        refused += 1;
    }
    let codes: Vec<Code> = interpretation
        .decoding
        .findings()
        .kept()
        .iter()
        .map(|finding| finding.code)
        .collect();
    assert_eq!(codes, [Code::ImageRefused]);
    refused
}
