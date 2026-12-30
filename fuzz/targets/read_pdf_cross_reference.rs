// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-2, REQ-PDF-4, REQ-PDF-5, REQ-PDF-9, REQ-PDF-238.
//!
//! A whole file as atomos-pdf-syntax reads it (decision 0254): its
//! cross-reference data from the chain `startxref` starts -- tables,
//! streams, hybrids, `/Prev` -- or rebuilt by the one repair, its trailer
//! and catalogue chosen, its page tree walked into the index, the
//! unencrypted wrapper's payload its catalogue's `/AF` names reported
//! (section 7.6.7), and every object of the table in force read. The
//! reading ends in a document or an error, never in a panic or a loop;
//! revisions end in the file's order within it; a wrapper's filter, version
//! and file name stay within their bounds and its payload is an object of
//! the table; the diagnostics never exceed their bound; and when everything
//! read is dropped, every byte drawn from the budget has come back.
//!
//! Dictionary: `fuzz/dict/pdf.dict`, PDF's keywords, keys and filter names,
//! given to AFL with `-x`.
//!
//! Checksums: none: a Flate stream is inflated raw, its zlib Adler-32 not
//! read, as PDF readers do.

use atomos_budget::{Budget, Limits as BudgetLimits, Resource};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::MOST_DIAGNOSTICS;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::Object;
use atomos_pdf_syntax::wrapper::{MOST_FILTER_BYTES, MOST_NAME_BYTES, MOST_VERSION_BYTES};

/// The budget of one run: small, so that a bomb meets it.
const BYTES: u64 = 16 << 20;

/// One run: the bytes as a file that arrived.
fn exercise(data: &[u8]) {
    let budget = Budget::new(BudgetLimits {
        bytes: BYTES,
        work: 100_000,
    });
    let limits = Limits::DEFAULT.with_stream_bytes(4 << 20);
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
        if let Some(wrapper) = document.wrapper() {
            let payload = wrapper.payload();
            assert!(payload.filter().len() <= MOST_FILTER_BYTES);
            assert!(
                payload
                    .version()
                    .is_none_or(|version| version.len() <= MOST_VERSION_BYTES)
            );
            assert!(
                payload
                    .name()
                    .is_none_or(|name| name.len() <= MOST_NAME_BYTES)
            );
            assert!(
                document.cross_reference().entry(payload.file()).is_some(),
                "the payload is an object of the table"
            );
        }
        for id in document.cross_reference().identifiers() {
            let _ = document.cross_reference().get::<Object<'_>>(id);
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
