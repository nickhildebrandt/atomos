// SPDX-License-Identifier: Apache-2.0

//! The hostile classes of the lab's one generator, each interpreted to
//! its end within the document's budget and said by its finding: the
//! time and the peak of memory each takes are written to the test's
//! output, where the measurement record reads them.

use std::sync::Arc;
use std::time::Instant;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_paint::list::{Item, Kind};
use atomos_pdf_font::Fonts;
use atomos_pdf_font::substitute::SystemFonts;
use atomos_pdf_interpret::{Purpose, interpret};
use atomos_pdf_lab::hostile::{Hostile, NESTING, file};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;

/// The bytes the document's budget holds at most: the peak of every
/// class stays within it.
const BYTES: u64 = 256 << 20;

/// The work the document's budget allows.
const WORK: u64 = 1 << 24;

/// What a class's interpretation met, and what it took.
struct Outcome {
    codes: Vec<Code>,
    complete: bool,
    images: usize,
}

/// `class`'s file interpreted for the screen on a budget of [`BYTES`]
/// and [`WORK`], its time and peak of memory written out.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "the measurement record of the interpreter's figures reads them from the test's output"
)]
fn interpreted(class: Hostile) -> Outcome {
    let bytes = file(class);
    let budget = Budget::new(BudgetLimits {
        bytes: BYTES,
        work: WORK,
    });
    let started = Instant::now();
    let context = Context::new(budget.clone(), Limits::DEFAULT);
    let fonts = Fonts::new(context.clone(), Arc::new(SystemFonts::empty()));
    let document = Arc::new(Document::read(bytes.clone(), context).expect("the file reads"));
    let interpretation =
        interpret(&document, &fonts, 0, Purpose::Display).expect("the file has its page");
    let mut images = 0;
    let mut codes: Vec<Code> = interpretation
        .findings
        .kept()
        .iter()
        .map(|finding| finding.code)
        .collect();
    for item in walked(&interpretation.list.items) {
        if let Kind::Image(image) = &item.kind {
            images += 1;
            let raster = image
                .source
                .decoded(
                    64,
                    64,
                    &Budget::new(BudgetLimits {
                        bytes: BYTES,
                        work: WORK,
                    }),
                )
                .expect("a budget of its own decodes or refuses");
            assert_eq!(
                raster.pixels,
                [u8::MAX],
                "a refused image is one white pixel"
            );
        }
    }
    codes.extend(
        interpretation
            .decoding
            .findings()
            .kept()
            .iter()
            .map(|finding| finding.code),
    );
    let elapsed = started.elapsed();
    let peak = budget.most_held();
    eprintln!(
        "hostile {}: {} bytes of file, {} ms, peak {} bytes of the budget, findings {codes:?}",
        class.word(),
        bytes.len(),
        elapsed.as_millis(),
        peak
    );
    assert!(peak <= BYTES, "{peak} held");
    Outcome {
        codes,
        complete: interpretation.complete,
        images,
    }
}

/// Every item of `items`, depth first.
fn walked(items: &[Item]) -> Vec<&Item> {
    let mut walked = Vec::new();
    for item in items {
        walked.push(item);
        match &item.kind {
            Kind::Clip { items, .. } => walked.extend(self::walked(items)),
            Kind::Group(group) => walked.extend(self::walked(&group.items)),
            _ => {}
        }
    }
    walked
}

/// Verifies: REQ-PDF-246, REQ-PDF-243, REQ-PDF-241. Technique: boundary
/// value analysis (forms at and past forty, a million saved states,
/// arrays and dictionaries a hundred thousand deep, a page and an image
/// past every bound, an image header of 2^31 pixels, a gibibyte inflated,
/// ten thousand filters; arrays and dictionaries at and past the syntax's
/// nesting, a pattern's cells at and past their bound) and equivalence
/// partitioning (a cycle of forms, of a pattern and of the page tree;
/// resources that are their own categories; a form drawing itself; an
/// inline image without its end). Oracle:
/// specification (the crate's bounds: `FORM_DEPTH`, `MOST_CELLS`, the
/// budget; ISO 32000-2 §8.9.7: an image's data ends at `EI`).
#[test]
fn every_hostile_class_ends_within_its_budget_with_its_finding() {
    let cycle = interpreted(Hostile::Cycle);
    assert!(cycle.codes.contains(&Code::ContentSelfInvoking));
    assert!(cycle.complete);

    let states = interpreted(Hostile::SavedStates);
    assert_eq!(states.codes, [Code::InterpretationExhausted]);
    assert!(!states.complete);

    let at = interpreted(Hostile::FormsAtForty);
    assert!(at.codes.is_empty(), "{:?}", at.codes);
    let past = interpreted(Hostile::FormsPastForty);
    assert_eq!(past.codes, [Code::FormTooDeep]);

    let arrays = interpreted(Hostile::DeepArrays);
    assert!(
        arrays.codes.contains(&Code::ContentBroken),
        "{:?}",
        arrays.codes
    );

    let giant = interpreted(Hostile::GiantPage);
    assert_eq!(giant.images, 1);
    assert!(
        giant.codes.contains(&Code::PatternUnreadable),
        "{:?}",
        giant.codes
    );
    assert!(
        giant.codes.contains(&Code::ImageRefused),
        "{:?}",
        giant.codes
    );

    let bomb = interpreted(Hostile::DecompressionBomb);
    assert_eq!(bomb.codes, [Code::InterpretationExhausted]);

    let image = interpreted(Hostile::InlineImageWithoutEnd);
    assert_eq!(image.codes, [Code::ContentBroken]);

    let itself = interpreted(Hostile::FormDrawingItself);
    assert_eq!(itself.codes, [Code::ContentSelfInvoking]);

    let dictionaries = interpreted(Hostile::DeepDictionaries);
    assert!(
        dictionaries.codes.contains(&Code::ContentBroken),
        "{:?}",
        dictionaries.codes
    );

    let huge = interpreted(Hostile::HugeImageHeader);
    assert_eq!(huge.images, 1);
    assert_eq!(huge.codes, [Code::ImageRefused]);

    let chained = interpreted(Hostile::ChainedFilters);
    assert!(chained.complete, "{:?}", chained.codes);

    let tree = interpreted(Hostile::PageTreeCycle);
    assert!(tree.complete, "{:?}", tree.codes);

    let resources = interpreted(Hostile::ResourcesLoop);
    assert!(resources.complete);
    assert_eq!(
        resources.codes,
        [Code::ColourSpaceUnreadable, Code::ResourceMissing]
    );

    // The generator's nesting is the syntax's.
    assert_eq!(NESTING, Limits::DEFAULT.nesting());
    let arrays_at = interpreted(Hostile::ArraysAtNesting);
    assert!(arrays_at.codes.is_empty(), "{:?}", arrays_at.codes);
    let arrays_past = interpreted(Hostile::ArraysPastNesting);
    assert_eq!(arrays_past.codes, [Code::ContentBroken]);

    let dictionaries_at = interpreted(Hostile::DictionariesAtNesting);
    assert!(
        dictionaries_at.codes.is_empty(),
        "{:?}",
        dictionaries_at.codes
    );
    let dictionaries_past = interpreted(Hostile::DictionariesPastNesting);
    assert_eq!(dictionaries_past.codes, [Code::ContentBroken]);

    let cells_at = interpreted(Hostile::PatternCellsAtBound);
    assert!(cells_at.codes.is_empty(), "{:?}", cells_at.codes);
    let cells_past = interpreted(Hostile::PatternCellsPastBound);
    assert_eq!(cells_past.codes, [Code::PatternUnreadable]);
}
