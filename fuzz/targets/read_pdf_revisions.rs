// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-3, REQ-PDF-4, REQ-PDF-9.
//!
//! The revisions of a file (ISO 32000-2 sections 7.5.5 and 7.5.6) as
//! atomos-pdf-syntax reads them: the input is appended to a valid
//! one-page file as its incremental updates -- cross-reference sections,
//! `/Prev` offsets, `startxref` and `%%EOF` markers in any order -- and
//! the file is read. Its revisions are in the file's order, each ending
//! within the file, numbered from 1 without a gap; the first revision,
//! when the chain reaches it, ends where the original file ended; and the
//! reading ends in a document or an error, never in a panic or a loop.
//!
//! Checksums: none: a Flate stream is inflated raw, its zlib Adler-32 not
//! read, as PDF readers do.

use atomos_budget::{Budget, Limits as BudgetLimits, Resource};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::document::Document;

/// The budget of one run.
const BYTES: u64 = 16 << 20;

/// The original file -- catalogue, page tree, page, a 20-byte table --
/// and where its table starts.
fn original() -> (Vec<u8>, u64) {
    let mut bytes = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::new();
    for (number, body) in [
        (1, "<< /Type /Catalog /Pages 2 0 R >>"),
        (2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        (3, "<< /Type /Page /Parent 2 0 R >>"),
    ] {
        offsets.push(bytes.len());
        bytes.extend_from_slice(format!("{number} 0 obj\n{body}\nendobj\n").as_bytes());
    }
    let table_at = bytes.len();
    let mut table = String::from("xref\n0 4\n0000000000 65535 f \n");
    for offset in offsets {
        table.push_str(&format!("{offset:010} 00000 n \n"));
    }
    table.push_str(&format!(
        "trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{table_at}\n%%EOF\n"
    ));
    bytes.extend_from_slice(table.as_bytes());
    (bytes, table_at as u64)
}

/// One run: the bytes as the original's updates.
fn exercise(data: &[u8]) {
    let (mut bytes, table_at) = original();
    let original_end = bytes.len() as u64;
    bytes.extend_from_slice(data);
    let length = bytes.len() as u64;
    let budget = Budget::new(BudgetLimits {
        bytes: BYTES,
        work: 100_000,
    });
    {
        let Ok(document) = Document::read(bytes, Context::new(budget.clone(), Limits::DEFAULT))
        else {
            return;
        };
        let mut previous = 0;
        for (index, revision) in document.revisions().iter().enumerate() {
            assert_eq!(revision.number, index + 1, "numbered without a gap");
            assert!(revision.end_offset >= previous, "in the file's order");
            assert!(revision.end_offset <= length, "within the file");
            previous = revision.end_offset;
        }
        if let Some(first) = document.revisions().first()
            && first.cross_reference_offset == Some(table_at)
        {
            assert_eq!(
                first.end_offset, original_end,
                "the original ends where it did"
            );
        }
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
        eprintln!("read_pdf_revisions: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
