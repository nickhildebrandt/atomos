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
//! Verifies: REQ-DIAGRAM-19. Technique: fuzz. Oracle: invariant, relation.

use atomos_font::{Metrics, Undrawn, read};

/// Characters of Latin, Greek and Cyrillic, a space, a digit and one of
/// the astral planes.
const SAMPLE: &str = "Aa 0\u{e9}\u{3a9}\u{416}\u{1f600}";

/// One run.
fn exercise(data: &[u8]) {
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

/// The width of `first` and `second` joined: the sum of theirs, or the
/// first's refusal, or the second's where the first is drawn.
fn joined(metrics: &Metrics<'_>, first: &str, second: &str) {
    let expected = match (metrics.width(first), metrics.width(second)) {
        (Ok(one), Ok(two)) => Ok(one + two),
        (Err(undrawn), _) | (Ok(_), Err(undrawn)) => Err(undrawn),
    };
    assert_eq!(metrics.width(&format!("{first}{second}")), expected);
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
        eprintln!("read_font: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
