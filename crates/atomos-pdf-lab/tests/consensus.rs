// SPDX-License-Identifier: Apache-2.0

//! The consensus of decision 0254 section 8, by its decision table: which
//! pages are in the set, when a candidate agrees with it, and when it is
//! worse than Poppler.

mod common;

use atomos_pdf_lab::agreement::Class;
use atomos_pdf_lab::consensus::{Consensus, Drawn, worse_than_poppler_without_a_drawing};

use common::dotted;

/// Verifies: REQ-PDF-31. Technique: decision table.
/// Oracle: decision 0254 section 8 -- the set is the pages both PDFium
/// and MuPDF drew and on which they agree.
#[test]
fn the_set_is_the_pages_both_references_drew_alike() {
    let page = dotted(40, 40, &[(10, 10)]);
    let shifted = dotted(40, 40, &[(11, 10)]);
    let other = dotted(40, 40, &(0..40).map(|x| (x, 20)).collect::<Vec<_>>());
    assert!(Consensus::of(Drawn::Page(&page), Drawn::Page(&shifted)).is_some());
    assert!(Consensus::of(Drawn::Page(&page), Drawn::Page(&other)).is_none());
    assert!(Consensus::of(Drawn::Page(&page), Drawn::Nothing).is_none());
    assert!(Consensus::of(Drawn::Nothing, Drawn::Page(&page)).is_none());
    assert!(Consensus::of(Drawn::Nothing, Drawn::Nothing).is_none());
}

/// Verifies: REQ-PDF-31. Technique: decision table.
/// Oracle: decision 0254 section 8 -- a drawing agrees with the consensus
/// where it agrees with both references; it is worse than Poppler where
/// Poppler's agrees and it does not, and a candidate that drew nothing is
/// worse where Poppler's agrees.
#[test]
fn a_candidate_agrees_with_both_or_is_judged_against_poppler() {
    let page = dotted(40, 40, &[(10, 10)]);
    let line = dotted(40, 40, &(0..40).map(|x| (x, 20)).collect::<Vec<_>>());
    let consensus = Consensus::of(Drawn::Page(&page), Drawn::Page(&page)).expect("the set");
    let good = consensus.judge(&page);
    let bad = consensus.judge(&line);
    assert!(good.agrees());
    assert!(!bad.agrees());
    assert!(bad.worse_than(Some(&good)));
    assert!(!bad.worse_than(Some(&bad)));
    assert!(!bad.worse_than(None));
    assert!(!good.worse_than(Some(&good)));
    assert!(worse_than_poppler_without_a_drawing(Some(&good)));
    assert!(!worse_than_poppler_without_a_drawing(Some(&bad)));
    assert!(!worse_than_poppler_without_a_drawing(None));
}

/// Verifies: REQ-PDF-31. Technique: decision table.
/// Oracle: decision 0254 section 8 -- agreeing with one reference alone is
/// not agreeing with the consensus.
#[test]
fn agreeing_with_one_reference_alone_is_not_enough() {
    // MuPDF draws ten dots PDFium does not (10 of 1,600 pixels: they
    // agree); the candidate draws MuPDF's page and ten dots more, so it
    // agrees with MuPDF (10 unmatched) and not with PDFium (20 unmatched,
    // 1.25 %).
    let line: Vec<(u32, u32)> = (0..20).map(|x| (x, 10)).collect();
    let row = |y| (0..10).map(move |x| (x * 3, y));
    let pdfium = dotted(40, 40, &line);
    let with_mupdf: Vec<(u32, u32)> = line.iter().copied().chain(row(25)).collect();
    let mupdf = dotted(40, 40, &with_mupdf);
    let consensus = Consensus::of(Drawn::Page(&pdfium), Drawn::Page(&mupdf)).expect("the set");
    let candidate = dotted(
        40,
        40,
        &with_mupdf.into_iter().chain(row(35)).collect::<Vec<_>>(),
    );
    let judged = consensus.judge(&candidate);
    assert_eq!(judged.mupdf.class(), Class::Agrees);
    assert_eq!(judged.pdfium.class(), Class::Minor);
    assert!(!judged.agrees());
}
