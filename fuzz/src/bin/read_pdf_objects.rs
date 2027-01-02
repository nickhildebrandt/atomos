// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-1, REQ-PDF-5, REQ-PDF-9, REQ-PDF-208.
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
//! and gives back every byte it held of the document's budget. Every
//! string met is read as a text string too (section 7.9.2.2): its text is
//! at most three bytes for each of the string's, and a text read without a
//! repair, from a string with no language escape, is the string's bytes
//! again when written in the encoding its mark names.
//!
//! Dictionary: `fuzz/dict/pdf.dict`, PDF's keywords, keys and filter names,
//! given to AFL with `-x`.
//!
//! Checksums: none.

use atomos_budget::{Budget, Limits as BudgetLimits, Resource};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::object::{self, DateTime, Dictionary, MaybeReference, Object};

/// Walks `object` whole, each part shown, and gives the deepest nesting
/// met.
fn walk(object: &Object<'_>) -> usize {
    let _ = format!("{object} {object:?}");
    let direct = |item: MaybeReference<'_>| match item {
        MaybeReference::Direct(object) => walk(&object),
        MaybeReference::Indirect(reference) => {
            let _ = reference.to_string();
            0
        }
    };
    match object {
        Object::Array(array) => 1 + array.items().map(direct).max().unwrap_or(0),
        Object::Dictionary(dictionary) => {
            1 + dictionary
                .entries()
                .map(|(_, value)| direct(value))
                .max()
                .unwrap_or(0)
        }
        Object::Stream(stream) => {
            let _ = stream.raw_data().len();
            walk(&Object::Dictionary(stream.dictionary().clone()))
        }
        Object::String(string) => {
            text_holds(string);
            0
        }
        _ => 0,
    }
}

/// Reads `string` as a text string and holds its text to the bytes it
/// came from.
fn text_holds(string: &object::String<'_>) {
    let bytes = string.as_bytes();
    let Ok(text) = string.text() else {
        panic!("a text is refused by a budget alone, and every budget here is unlimited or none");
    };
    let repaired = text.is_repaired();
    let text = text.as_str();
    assert!(
        text.len() <= bytes.len().saturating_mul(3),
        "a text is at most three bytes for each byte of its string"
    );
    if repaired {
        return;
    }
    if let Some(units) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let escaped = units.chunks(2).any(|unit| unit == [0x00, 0x1B]);
        let written: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        assert!(
            escaped || written == units,
            "UTF-16BE text without an escape, written again, is its string"
        );
    } else if let Some(units) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        assert!(
            units.contains(&0x1B) || text.as_bytes() == units,
            "UTF-8 text without an escape is its string"
        );
    } else {
        assert_eq!(
            text.chars().count(),
            bytes.len(),
            "PDFDocEncoding reads one character a byte"
        );
    }
}

/// One run: the bytes as an object, an inline image's dictionary and a
/// date.
fn exercise(data: &[u8]) {
    let read = object::read(data).ok();
    if let Some(object) = &read {
        assert!(
            walk(object) <= Limits::DEFAULT.nesting(),
            "an object nests no deeper than the bound"
        );
    }
    let mut spaced = b" \t%comment\r\n".to_vec();
    spaced.extend_from_slice(data);
    assert_eq!(
        object::read(&spaced).ok(),
        read,
        "white space and a comment before an object change nothing"
    );
    let budget = Budget::new(BudgetLimits::UNLIMITED);
    {
        let context = Context::new(budget.clone(), Limits::DEFAULT);
        if let Some((dictionary, end)) = Dictionary::read_inline(data, &context) {
            assert!(
                end <= data.len(),
                "an inline dictionary ends within its bytes"
            );
            assert!(walk(&Object::Dictionary(dictionary)) <= Limits::DEFAULT.nesting());
        }
    }
    assert_eq!(
        budget.drawn(Resource::Bytes),
        0,
        "an inline dictionary gives its bytes back"
    );
    if let Ok(date) = DateTime::read(data) {
        assert!((1..=12).contains(&date.month) && (1..=31).contains(&date.day));
        assert!(date.hour <= 23 && date.minute <= 59 && date.second <= 59);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
