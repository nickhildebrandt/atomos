// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-2, REQ-PDF-4, REQ-PDF-5, REQ-PDF-9.
//!
//! A whole file as atomos-pdf-syntax reads it (decision 0254): its
//! cross-reference data from the chain `startxref` starts -- tables,
//! streams, hybrids, `/Prev` -- or rebuilt by the one repair, its trailer
//! and catalogue chosen, its page tree walked into the index, and every
//! object of the table in force read. The reading ends in a document or an
//! error, never in a panic or a loop; revisions end in the file's order
//! within it; the diagnostics never exceed their bound; and when everything read is
//! dropped, every byte drawn from the budget has come back.
//!
//! Checksums: none: a Flate stream is inflated raw, its zlib Adler-32 not
//! read, as PDF readers do.

use atomos_budget::{Budget, Limits as BudgetLimits, Resource};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::MOST_DIAGNOSTICS;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::Object;

/// The budget of one run: small, so that a bomb meets it.
const BYTES: u64 = 16 << 20;

/// One run: the bytes as a file that arrived.
fn exercise(data: &[u8]) {
    let budget = Budget::new(BudgetLimits {
        bytes: BYTES,
        work: 100_000,
    });
    let limits = Limits {
        stream_bytes: 4 << 20,
        ..Limits::DEFAULT
    };
    {
        let Ok(document) = Document::read(data.to_vec(), Context::new(budget.clone(), limits))
        else {
            assert_eq!(budget.drawn(Resource::Bytes), 0, "a refusal holds no bytes");
            return;
        };
        for number in 0..document.page_count() {
            // A page the index holds resolves while the budget lasts.
            if let Some(page) = document.page(number) {
                let _ = page.contents().count();
            }
        }
        for id in document.xref().identifiers() {
            let _ = document.xref().get::<Object<'_>>(id);
        }
        let mut previous = 0;
        for revision in document.revisions() {
            assert!(
                revision.end_offset >= previous,
                "revisions in the file's order"
            );
            assert!(revision.end_offset <= data.len() as u64, "within the file");
            previous = revision.end_offset;
        }
        assert!(document.context().diagnostics().kept().len() <= MOST_DIAGNOSTICS);
        assert!(budget.drawn(Resource::Bytes) <= BYTES);
    }
    assert_eq!(budget.drawn(Resource::Bytes), 0, "every byte given back");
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
        eprintln!("read_pdf_cross_reference: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
