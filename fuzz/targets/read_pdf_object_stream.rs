// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-1, REQ-PDF-4, REQ-PDF-9.
//!
//! An object stream (ISO 32000-2 section 7.5.7) as atomos-pdf-syntax reads
//! its members: the input is the stream's data, its first byte the number
//! of members it claims (`/N`) and its second where they start
//! (`/First`), placed in a file without cross-reference data, so that the
//! repair reads the stream and merges its members by its rule. Every
//! member is read; the reading ends in
//! objects or none, never in a panic or a loop, and every byte drawn from
//! the budget comes back.
//!
//! Checksums: none: a Flate stream is inflated raw, its zlib Adler-32 not
//! read, as PDF readers do.

use atomos_budget::{Budget, Limits as BudgetLimits, Resource};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::{Object, ObjectIdentifier};

/// The budget of one run.
const BYTES: u64 = 16 << 20;

/// A file around `data`: catalogue, page tree, page and the object
/// stream as object 20, without cross-reference data.
fn file(members: u8, first: u8, data: &[u8]) -> Vec<u8> {
    let mut bytes = b"%PDF-1.5\n".to_vec();
    for (number, body) in [
        (1, "<< /Type /Catalog /Pages 2 0 R >>"),
        (2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        (3, "<< /Type /Page /Parent 2 0 R >>"),
    ] {
        bytes.extend_from_slice(format!("{number} 0 obj\n{body}\nendobj\n").as_bytes());
    }
    bytes.extend_from_slice(
        format!(
            "20 0 obj\n<< /Type /ObjStm /N {members} /First {first} /Length {} >>\nstream\n",
            data.len()
        )
        .as_bytes(),
    );
    bytes.extend_from_slice(data);
    bytes.extend_from_slice(b"\nendstream\nendobj\n");
    // No cross-reference data: the repair finds the object stream by its
    // `/Type /ObjStm` and merges its members by its rule.
    bytes.extend_from_slice(b"trailer\n<< /Size 21 /Root 1 0 R >>\n%%EOF\n");
    bytes
}

/// One run: the bytes as an object stream's data.
fn exercise(data: &[u8]) {
    let (members, first, data) = match data {
        [members, first, rest @ ..] => (*members, *first, rest),
        _ => return,
    };
    let budget = Budget::new(BudgetLimits {
        bytes: BYTES,
        work: 100_000,
    });
    {
        let bytes = file(members, first, data);
        let Ok(document) = Document::read(bytes, Context::new(budget.clone(), Limits::DEFAULT))
        else {
            return;
        };
        for number in 0..u32::from(members) {
            let _ = document
                .xref()
                .get::<Object<'_>>(ObjectIdentifier::new(4 + number, 0));
        }
        for id in document.xref().identifiers() {
            let _ = document.xref().get::<Object<'_>>(id);
        }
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
        eprintln!("read_pdf_object_stream: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
