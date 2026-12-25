// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-1, REQ-PDF-5, REQ-PDF-9.
//!
//! The objects of ISO 32000-2 section 7.3 as atomos-pdf-syntax reads them
//! from bytes on their own (decision 0254): the input read as one object,
//! as an inline image's dictionary and as a date, each reading ending in a
//! value or none, never a panic. What reads is walked whole -- every item
//! of every array, every entry of every dictionary, every stream's
//! dictionary, each shown -- and nests no deeper than the default bound;
//! the input read again after white space and a comment is the same
//! object (sections 7.2.3 and 7.2.4); an inline image's dictionary,
//! read as a document's content stream holds it, ends within the input
//! and gives back every byte it held of the document's budget.
//!
//! Checksums: none.

use atomos_budget::{Budget, Limits as BudgetLimits, Resource};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::object::{self, DateTime, Dict, MaybeRef, Object};

/// Walks `object` whole, each part shown, and gives the deepest nesting
/// met.
fn walk(object: &Object<'_>) -> usize {
    let _ = format!("{object} {object:?}");
    let direct = |item: MaybeRef<'_>| match item {
        MaybeRef::NotRef(object) => walk(&object),
        MaybeRef::Ref(reference) => {
            let _ = reference.to_string();
            0
        }
    };
    match object {
        Object::Array(array) => 1 + array.raw_iter().map(direct).max().unwrap_or(0),
        Object::Dict(dict) => {
            1 + dict
                .entries()
                .map(|(_, value)| direct(value))
                .max()
                .unwrap_or(0)
        }
        Object::Stream(stream) => {
            let _ = stream.raw_data().len();
            walk(&Object::Dict(stream.dict().clone()))
        }
        _ => 0,
    }
}

/// One run: the bytes as an object, an inline image's dictionary and a
/// date.
fn exercise(data: &[u8]) {
    let read = object::read(data);
    if let Some(object) = &read {
        assert!(
            walk(object) <= Limits::DEFAULT.nesting,
            "an object nests no deeper than the bound"
        );
    }
    let mut spaced = b" \t%comment\r\n".to_vec();
    spaced.extend_from_slice(data);
    assert_eq!(
        object::read(&spaced),
        read,
        "white space and a comment before an object change nothing"
    );
    let budget = Budget::new(BudgetLimits::UNLIMITED);
    {
        let context = Context::new(budget.clone(), Limits::DEFAULT);
        if let Some((dict, end)) = Dict::read_inline(data, &context) {
            assert!(
                end <= data.len(),
                "an inline dictionary ends within its bytes"
            );
            assert!(walk(&Object::Dict(dict)) <= Limits::DEFAULT.nesting);
        }
    }
    assert_eq!(
        budget.drawn(Resource::Bytes),
        0,
        "an inline dictionary gives its bytes back"
    );
    if let Some(date) = DateTime::read(data) {
        assert!((1..=12).contains(&date.month) && (1..=31).contains(&date.day));
        assert!(date.hour <= 23 && date.minute <= 59 && date.second <= 59);
    }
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
        eprintln!("read_pdf_objects: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
