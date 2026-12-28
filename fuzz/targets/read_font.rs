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
//! documents' faces draw, and both joined. And the same bytes read as a
//! font file a project hands an image (D-20261227-1526-29): its faces read
//! or the file refused, never a panic; what reads holds one face at least
//! and the most at most, each of a family; and a file that is no
//! collection holds one face, which is the font read for its metrics.
//!
//! Verifies: REQ-DIAGRAM-19, REQ-IMAGE-359. Technique: fuzz. Oracle:
//! invariant, relation.
//!
//! Checksums: none: skrifa checks none of the checksums of the tables a
//! TrueType or OpenType program carries.

use atomos_font::{Metrics, Undrawn, faces, read};

/// Characters of Latin, Greek and Cyrillic, a space, a digit and one of
/// the astral planes.
const SAMPLE: &str = "Aa 0\u{e9}\u{3a9}\u{416}\u{1f600}";

/// One run.
fn exercise(data: &[u8]) {
    faced(data);
    let Ok(metrics) = read(data) else {
        return;
    };
    assert!((16..=16384).contains(&metrics.units_per_em()));
    assert_eq!(metrics.width(""), Ok(0));
    let spelt = String::from_utf8_lossy(data.get(..64).unwrap_or(data)).into_owned();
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

/// The faces of `data` read as a font file, held to what a file is.
fn faced(data: &[u8]) {
    let Ok(held) = faces(data) else {
        return;
    };
    let most = usize::try_from(atomos_font::MOST_FACES).unwrap_or(usize::MAX);
    assert!((1..=most).contains(&held.len()));
    for face in &held {
        assert!(!face.family.trim().is_empty());
    }
    // A collection's header begins with its tag; anything else read is one
    // font, read for its metrics as each face is.
    if !data.starts_with(b"ttcf") {
        assert_eq!(held.len(), 1);
        assert!(read(data).is_ok());
    }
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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
