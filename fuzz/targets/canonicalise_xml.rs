// SPDX-License-Identifier: Apache-2.0

//! A document as written, read by `atomos-xml`, and rendered by its
//! Exclusive XML Canonicalization 1.0 (decision 0321): the whole document,
//! and the subtree of each of its first elements with another left out,
//! under an `InclusiveNamespaces` `PrefixList` the input's first byte picks.
//! Rendering ends in bytes, never in a panic, and the canonical form of the
//! whole document, read again, is its own canonical form.

use atomos_xml::Bounds;
use atomos_xml::canonical::{Inclusive, Subset, exclusive};
use atomos_xml::document::read;

/// Bounds small enough for each to be reached by a short input.
const BOUNDS: Bounds = Bounds {
    bytes: 64 * 1024,
    depth: 16,
    elements: 256,
    attributes: 16,
    declarations: 8,
    text: 1024,
};

/// One run: the document read, rendered whole and in parts.
fn exercise(data: &[u8]) {
    let Some((&first, input)) = data.split_first() else {
        return;
    };
    let Ok(document) = read(input, &BOUNDS) else {
        return;
    };
    let inclusive = match first % 3 {
        0 => Inclusive::default(),
        1 => Inclusive::parsed("#default"),
        _ => Inclusive::parsed("p q"),
    };
    let whole = Subset {
        apex: None,
        omitted: None,
    };
    let Some(canonical) = exclusive(&document, whole, &inclusive) else {
        panic!("the whole document is always rendered");
    };
    if let Ok(again) = read(&canonical, &BOUNDS) {
        assert_eq!(
            exclusive(&again, whole, &inclusive),
            Some(canonical),
            "a canonical form is its own canonical form"
        );
    }
    for apex in 0..4 {
        let subset = Subset {
            apex: Some(apex),
            omitted: Some(usize::from(first) % 8),
        };
        let _rendered = exclusive(&document, subset, &inclusive);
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
        eprintln!("canonicalise_xml: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
