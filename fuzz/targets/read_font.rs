// SPDX-License-Identifier: Apache-2.0

//! A font program as atomos-font reads it for its metrics (§7: every
//! parser boundary; decision 0314 section 5), through decision 0254's one
//! reader of TrueType and OpenType: whatever a font's bytes hold, its
//! metrics are read or the font is refused, never a panic. What reads has
//! an em within OpenType's bounds, and its widths keep the relations of a
//! sum, each without the other's code: the empty text is nought wide, a
//! character as wide as its advance, and a text joined of two as wide as
//! both -- or refused for the first character the font does not draw --
//! for the text the input's own bytes spell, a text of every script the
//! documents' faces draw, and both joined.
//!
//! The same bytes are cut to those characters and written as WOFF, as a
//! page carries a face: a cut is refused or gives the same subset each
//! time, a subset the WOFF writer takes; a WOFF file begins with its
//! signature and the font's sfnt version and table count, and is as long
//! as its header says, in whole 32-bit words.
//!
//! Verifies: REQ-DIAGRAM-19, REQ-DOCUMENT-14. Technique: fuzz. Oracle:
//! invariant, relation.
//!
//! Checksums: none: skrifa checks none of the checksums of the tables a
//! TrueType or OpenType program carries.

use std::collections::BTreeSet;

use atomos_font::{Face, Metrics, Undrawn, read, subset, woff};

/// Characters of Latin, Greek and Cyrillic, a space, a digit and one of
/// the astral planes.
const SAMPLE: &str = "Aa 0\u{e9}\u{3a9}\u{416}\u{1f600}";

/// One run.
fn exercise(data: &[u8]) {
    let spelt = String::from_utf8_lossy(data.get(..64).unwrap_or(data)).into_owned();
    cut_and_written(data, &SAMPLE.chars().chain(spelt.chars()).collect());
    let Ok(metrics) = read(data) else {
        return;
    };
    assert!((16..=16384).contains(&metrics.units_per_em()));
    assert_eq!(metrics.width(""), Ok(0));
    for character in SAMPLE.chars().chain(spelt.chars()) {
        assert_eq!(
            metrics.width(character.encode_utf8(&mut [0; 4])),
            metrics
                .advance(character)
                .map(u64::from)
                .ok_or(Undrawn { character })
        );
    }
    joined(&metrics, SAMPLE, &spelt);
    joined(&metrics, &spelt, SAMPLE);
}

/// The width of `first` and `second` joined: the sum of theirs, or the
/// first's refusal, or the second's where the first is drawn.
fn joined(metrics: &Metrics<'_>, first: &str, second: &str) {
    let expected = match (metrics.width(first), metrics.width(second)) {
        (Ok(one), Ok(two)) => Ok(one + two),
        (Err(undrawn), _) | (Ok(_), Err(undrawn)) => Err(undrawn),
    };
    assert_eq!(metrics.width(&format!("{first}{second}")), expected);
}

/// `data` cut to `characters` and written as WOFF: the same subset twice
/// or refused twice, a subset written, and a file as the module says.
fn cut_and_written(data: &[u8], characters: &BTreeSet<char>) {
    let names = Face::SansRegular.renamed();
    let cut = subset::cut(data, characters, names);
    match (&cut, subset::cut(data, characters, names)) {
        (Ok(first), Ok(second)) => assert_eq!(first, &second),
        (Err(_), Err(_)) => {}
        (first, second) => panic!("one cut of the same bytes {first:?}, the other {second:?}"),
    }
    if let Ok(subset) = &cut {
        assert!(
            woff::write(subset).is_ok(),
            "a subset is a font the WOFF writer takes"
        );
    }
    if let Ok(file) = woff::write(data) {
        assert_eq!(file.get(..4), Some(&b"wOFF"[..]));
        assert_eq!(file.get(4..8), data.get(..4));
        assert_eq!(file.get(12..14), data.get(4..6));
        let length = file
            .get(8..12)
            .and_then(|field| <[u8; 4]>::try_from(field).ok())
            .map(u32::from_be_bytes);
        assert_eq!(length, u32::try_from(file.len()).ok());
        assert_eq!(file.len() % 4, 0);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
