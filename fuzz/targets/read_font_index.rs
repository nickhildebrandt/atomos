// SPDX-License-Identifier: Apache-2.0

//! The font index as `atomos-font-index` reads it (decision 0393 point 9;
//! CONTRIBUTING.md §7: every parser boundary): what the image builder
//! writes onto the verity-protected image and every program of atomos's
//! that draws text maps. What is checked, and nothing more:
//!
//! - the input is read or refused, never a panic, and refused at a byte
//!   within it or at its end;
//! - an index read is written back as the very input, and holds no more
//!   faces and chains than its bounds;
//! - each face of it covers a character exactly where its coverage,
//!   decoded whole, does -- the group searched and decoded in place against
//!   the ranges in a row -- for the first and last code point of each range
//!   and those beside them;
//! - asking it for a face by family and style, and for a character of a
//!   script and a language, answers a face of it or none, never a panic,
//!   and a face for a character only one that covers it.
//!
//! Verifies: REQ-FONTINDEX-4, REQ-FONTINDEX-5, REQ-FONTINDEX-6,
//! REQ-FONTINDEX-7. Technique: fuzz. Oracle: invariant, relation.
//!
//! Checksums: none.

use atomos_font_index::{
    Generic, MOST_CHAINS, MOST_FACES, Request, Script, Slant, Style, read, write,
};

/// One run.
fn exercise(input: &[u8]) {
    let index = match read(input) {
        Ok(index) => index,
        Err(error) => {
            assert!(
                error.at <= input.len(),
                "refused past the input: {}",
                atomos_error::said(&error)
            );
            return;
        }
    };
    let contents = index.contents();
    assert!(contents.faces().len() <= MOST_FACES && contents.chains().len() <= MOST_CHAINS);
    assert_eq!(write(&contents), input);
    for (face, owned) in index.faces().iter().zip(contents.faces()) {
        for &(first, last) in owned.coverage.ranges() {
            for point in [first.saturating_sub(1), first, last, last.saturating_add(1)] {
                if let Some(character) = char::from_u32(point) {
                    assert_eq!(face.covers(character), owned.coverage.covers(character));
                }
            }
        }
    }
    let style = Style {
        weight: 700,
        width: 75,
        slant: Slant::Italic,
    };
    for face in index.faces() {
        let found = index
            .face(face.family(), style)
            .expect("a face of its own family");
        assert!(
            found.family().eq_ignore_ascii_case(face.family())
                || found
                    .names()
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(face.family()))
        );
    }
    for chain in contents.chains() {
        for character in ['A', '\u{4e2d}', '\u{0e01}', '\u{1f600}'] {
            let request = Request {
                generic: chain.generic,
                script: chain.script,
                language: &chain.language,
                style: Style::NORMAL,
            };
            if let Some(face) = index.fallback(character, &request) {
                assert!(face.covers(character));
            }
        }
    }
    let unknown = Request {
        generic: Generic::Monospace,
        script: Script::ANY,
        language: "x-unknown",
        style,
    };
    if let Some(face) = index.fallback('a', &unknown) {
        assert!(face.covers('a'));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
