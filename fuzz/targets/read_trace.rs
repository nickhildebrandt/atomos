// SPDX-License-Identifier: Apache-2.0

//! A test's documentation as the one reader of the trace reads it
//! (`atomos_conformance::trace`, CONTRIBUTING §7a rule 4): the input split
//! at its NUL bytes into the texts of a test's `doc` attributes in order, a
//! part that is no UTF-8 one a macro writes, read by the reader's two ways
//! in with one answer -- the texts themselves, as the traceability check
//! reads a test from its tokens, and the attributes syn parses from each
//! text written out as `#[doc = "..."]`, as the rules that read a syntax
//! tree read them. What is read holds together: every id stands in a
//! text, the `Verifies:` lines' ids are the ids in order, each joined line
//! is a text's, and a text a macro writes is never read whole. Whoever
//! writes a test's documentation writes it.
//!
//! Checksums: none.
//!
//! Verifies: REQ-CI-461. Technique: property, differential. Oracle: relation.

use std::fmt::Write as _;

use atomos_conformance::trace::{read, read_texts};

/// The texts of the documentation the input is: its parts between NUL
/// bytes, a part that is no UTF-8 none -- one a macro writes.
fn texts(data: &[u8]) -> Vec<Option<&str>> {
    data.split(|byte| *byte == 0)
        .map(|part| std::str::from_utf8(part).ok())
        .collect()
}

/// The function whose documentation `texts` are, written out: a text as a
/// string literal, one a macro writes as `concat!`.
fn written(texts: &[Option<&str>]) -> String {
    let mut source = String::new();
    for text in texts {
        let _ = match text {
            Some(text) => writeln!(source, "#[doc = {text:?}]"),
            None => writeln!(source, "#[doc = concat!(\"written\")]"),
        };
    }
    source.push_str("fn read() {}\n");
    source
}

/// One run: the documentation read both ways, each reading held together
/// and the two held to each other.
fn exercise(data: &[u8]) {
    let texts = texts(data);
    let trace = read_texts(texts.iter().copied());
    for id in &trace.ids {
        assert!(
            texts
                .iter()
                .flatten()
                .any(|text| text.contains(id.as_str())),
            "{id} stands in no text"
        );
    }
    let lines: Vec<&String> = trace
        .verifications
        .iter()
        .flat_map(|verification| &verification.ids)
        .collect();
    assert_eq!(lines, trace.ids.iter().collect::<Vec<_>>());
    assert!(
        trace
            .joined
            .windows(2)
            .all(|pair| pair.first() < pair.get(1))
    );
    for at in &trace.joined {
        assert!(matches!(texts.get(*at), Some(Some(_))), "{at}");
    }
    if texts.iter().any(Option::is_none) {
        assert!(!trace.whole);
    }
    let function: syn::ItemFn =
        syn::parse_str(&written(&texts)).expect("every text is written as a string literal");
    let parsed = read(&function.attrs);
    assert_eq!(parsed.ids, trace.ids);
    assert_eq!(parsed.verifications, trace.verifications);
    assert_eq!(parsed.whole, trace.whole);
    assert_eq!(parsed.joined.len(), trace.joined.len());
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
