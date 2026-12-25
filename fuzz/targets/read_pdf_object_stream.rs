// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-1, REQ-PDF-4, REQ-PDF-5, REQ-PDF-9.
//!
//! An object stream (ISO 32000-2 section 7.5.7) as atomos-pdf-syntax reads
//! its members: the input is the stream's data, its first byte the number
//! of members it claims (`/N`) and its second where they start
//! (`/First`), placed in a file without cross-reference data, so that the
//! repair reads the stream and merges its members by its rule. Beside it
//! stands a second object stream the harness writes, whose one member,
//! object 50, is a string a byte longer than the input, and the file is
//! read with room for half as much again as the input and a kilobyte
//! beside what opening keeps: for a long input each stream fits alone and
//! the two do not fit at once. Every member is read,
//! then object 50, then every object; after a release object 50 first,
//! then the members, then every object. The reading ends in objects or
//! none, never in a panic or a loop; after each read the bytes of the
//! object streams the objects borrow, counted as allocated, are held of
//! the reads' room, which they never draw past; every byte drawn comes
//! back.
//!
//! Checksums: none: a Flate stream is inflated raw, its zlib Adler-32 not
//! read, as PDF readers do.

use atomos_budget::{Budget, Limits as BudgetLimits, Resource};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::{Object, ObjectIdentifier};

/// The budget of one run.
const BYTES: u64 = 16 << 20;

/// The object the harness's own object stream holds.
const BESIDE: u32 = 50;

/// A file around `data`: catalogue, page tree, page, the object stream as
/// object 20, and the harness's as object 21, without cross-reference
/// data.
fn file(members: u8, first: u8, data: &[u8]) -> Vec<u8> {
    let mut bytes = b"%PDF-1.5\n".to_vec();
    for (number, body) in [
        (1, "<< /Type /Catalog /Pages 2 0 R >>"),
        (2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        (3, "<< /Type /Page /Parent 2 0 R >>"),
    ] {
        bytes.extend_from_slice(format!("{number} 0 obj\n{body}\nendobj\n").as_bytes());
    }
    let mut stream = |number: u32, members: u8, first: usize, data: &[u8]| {
        bytes.extend_from_slice(
            format!(
                "{number} 0 obj\n<< /Type /ObjStm /N {members} /First {first} /Length {} >>\nstream\n",
                data.len()
            )
            .as_bytes(),
        );
        bytes.extend_from_slice(data);
        bytes.extend_from_slice(b"\nendstream\nendobj\n");
    };
    stream(20, members, usize::from(first), data);
    let header = format!("{BESIDE} 0 ");
    let beside = format!("{header}({})", "a".repeat(data.len() + 1));
    stream(21, 1, header.len(), beside.as_bytes());
    // No cross-reference data: the repair finds the object streams by
    // their `/Type /ObjStm` and merges their members by its rule.
    bytes.extend_from_slice(b"trailer\n<< /Size 51 /Root 1 0 R >>\n%%EOF\n");
    bytes
}

/// One run: the bytes as an object stream's data.
fn exercise(data: &[u8]) {
    let (members, first, data) = match data {
        [members, first, rest @ ..] => (*members, *first, rest),
        _ => return,
    };
    let bytes = file(members, first, data);
    let budget = Budget::new(BudgetLimits {
        bytes: BYTES,
        work: 100_000,
    });
    {
        let Ok(mut document) = Document::read(bytes, Context::new(budget.clone(), Limits::DEFAULT))
        else {
            assert_eq!(budget.drawn(Resource::Bytes), 0, "a refusal holds no bytes");
            return;
        };
        document.release();
        // What opening keeps: its tables, beside the store's entries.
        let kept = budget.drawn(Resource::Bytes);
        let tables = kept - document.context().store().bytes();
        let room = u64::try_from(data.len() + data.len() / 2 + 1024).unwrap_or(u64::MAX);
        let Some(Ok(beside)) = BYTES
            .checked_sub(kept.saturating_add(room))
            .map(|rest| budget.reserve(rest))
        else {
            return;
        };
        let held_within = |document: &Document| {
            let drawn = budget.drawn(Resource::Bytes) - beside.bytes();
            let borrowed = document.xref().borrowed();
            assert!(
                drawn <= kept + room,
                "{drawn} drawn beside a room of {room}"
            );
            assert!(
                tables + borrowed <= drawn,
                "{borrowed} borrowed beside {tables} kept, {drawn} drawn"
            );
        };
        let read = |document: &Document, number: u32| {
            let _ = document
                .xref()
                .get::<Object<'_>>(ObjectIdentifier::new(number, 0));
            held_within(document);
        };
        for request in 0..2 {
            if request == 1 {
                read(&document, BESIDE);
            }
            for number in 0..u32::from(members) {
                read(&document, 4 + number);
            }
            read(&document, BESIDE);
            for id in document.xref().identifiers() {
                read(&document, id.number);
            }
            document.release();
            assert_eq!(document.xref().borrowed(), 0);
        }
        drop(beside);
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
