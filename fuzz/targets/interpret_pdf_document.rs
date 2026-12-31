// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-90, REQ-PDF-243, REQ-PDF-246.
//!
//! A whole PDF file as atomos-pdf-interpret interprets its pages (decision
//! 0254 section 3): the input is the file. Where it reads, each of its
//! first four pages is interpreted for the screen and for paper on a
//! small budget, and interpreted again from the document's store; each
//! interpretation ends, never a panic, each item and finding names a
//! source of its interpretation, and each image its list holds is decoded
//! small, ending in pixels, none, or the budget's stop. The file is any
//! PDF a person opens or prints.
//!
//! Seeds: beside the documents of pages, forms and images, a page whose
//! text a font draws from an embedded program of each kind -- Type 1 by
//! `/FontFile`, a bare CFF program, TrueType, OpenType --, as written and
//! deflated (`font-*`, `crates/atomos-pdf-font/tests/seeds.rs`).
//!
//! Dictionary: `fuzz/dict/pdf.dict`, PDF's keywords, keys and operators,
//! given to AFL with `-x`.
//!
//! Checksums: none: a Flate stream is inflated raw, its zlib Adler-32 not
//! read, as PDF readers do.

use std::sync::Arc;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_paint::list::{Item, Kind};
use atomos_pdf_font::Fonts;
use atomos_pdf_font::substitute::SystemFonts;
use atomos_pdf_interpret::{Purpose, interpret};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::document::Document;

/// The most pages of a file interpreted.
const PAGES: usize = 4;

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
    let budget = Budget::new(BudgetLimits {
        bytes: 1 << 26,
        work: 1 << 19,
    });
    let context = Context::new(budget, Limits::DEFAULT);
    let Ok(document) = Document::read(data.to_vec(), context.clone()) else {
        return;
    };
    let document = Arc::new(document);
    let fonts = Fonts::new(context, Arc::new(SystemFonts::empty()));
    let image_budget = Budget::new(BudgetLimits {
        bytes: 1 << 22,
        work: 1 << 16,
    });
    for page in 0..document.page_count().min(PAGES) {
        for purpose in [Purpose::Display, Purpose::Print] {
            let Some(interpretation) = interpret(&document, &fonts, page, purpose) else {
                continue;
            };
            let again = interpret(&document, &fonts, page, purpose)
                .expect("a page interpreted once is there again");
            assert_eq!(again.page, page);
            assert_eq!(again.purpose, purpose);
            let sources = interpretation.sources.len() as u64;
            let named = |source: u64| source < sources || source == 0;
            for finding in interpretation.findings.kept() {
                assert!(named(finding.provenance.source), "a source of the page");
            }
            walk(&interpretation.list.items, &mut |item| {
                assert!(named(item.provenance.source), "a source of the page");
                if let Kind::Image(image) = &item.kind {
                    let _ = image.source.decoded(4, 4, &image_budget);
                }
            });
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
