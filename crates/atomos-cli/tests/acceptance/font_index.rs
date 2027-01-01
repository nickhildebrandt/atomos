// SPDX-License-Identifier: Apache-2.0

//! The font index of a booted desktop (decision 0393 point 9): every
//! catalogue that ships drawn by a face the machine's index names for its
//! language, and the families of every face of the fonts library as the
//! index holds them. Beside [`super::scripts`], which draws the texts by
//! the image's own fontconfig, so that neither file passes 3,000 lines
//! (§5d rule 10).

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md \u{a7}6b)"
)]

use std::path::Path;

use atomos_font_index::order::HAN;
use atomos_font_index::{FaceView, Generic, Request, Script, Style};
use atomos_modules::fonts::{DIRECTORY, DOCUMENT_FACES, FACES};

use super::pooled::as_root;
use super::scripts::{READ, catalogues};

/// Thai's 46 consonants, U+0E01 KO KAI to U+0E2E HO NOKHUK: a text no
/// face of the image drew before the fonts library's.
const THAI_LETTERS: std::ops::RangeInclusive<char> = '\u{e01}'..='\u{e2e}';

/// Verifies: REQ-FONTINDEX-1, REQ-FONTINDEX-7. Technique: exhaustive.
/// Oracle: observation (the font index the image builder wrote, read on the
/// booted machine as atomos's programs read it).
///
/// Every character of every catalogue that ships, asked of the machine's
/// font index in its language under each generic family, is drawn by a
/// face that covers it -- through the language's chain of the one table of
/// the faces' order, else by coverage -- so that none is drawn as a box by
/// a program of atomos's; Han in each region's face for every tag of its
/// languages; and Thai's letters, which the image could not draw before
/// its faces, by a face of the fonts library's -- asked by themselves, as
/// no catalogue that ships is Thai's -- a sans face for `sans-serif` and a
/// serif one for `serif`; Hebrew in a sans face for `sans-serif` though the
/// documents' serif comes first in the index's order. A breaker first: the
/// same index asked for a character no face of the image has answers none.
pub(crate) fn every_catalogue_is_drawn_by_the_font_index(port: u16, root: &Path) {
    let written = as_root(
        port,
        root,
        &format!("od -An -v -tx1 {} | tr -d ' \\n'", atomos_font_index::PATH),
    );
    let bytes: Vec<u8> = atomos_hexadecimal::decode(written.trim())
        .unwrap_or_else(|error| panic!("the index's bytes: {}", atomos_error::said(&error)));
    let index = atomos_font_index::read(&bytes)
        .unwrap_or_else(|error| panic!("the index: {}", atomos_error::said(&error)));
    println!(
        "{READ} the font index: {} bytes, {} faces",
        bytes.len(),
        index.faces().len()
    );
    let drawn = |character: char, generic: Generic, language: &str| {
        let request = Request {
            generic,
            script: Script::ANY,
            language,
            style: Style::NORMAL,
        };
        index.fallback(character, &request)
    };
    assert!(
        drawn('\u{10ffff}', Generic::SansSerif, "en").is_none(),
        "the breaker: a character no face has"
    );
    let catalogues = catalogues();
    let mut asked = 0_usize;
    for (language, characters) in &catalogues {
        for generic in Generic::ALL {
            let undrawn: Vec<char> = characters
                .iter()
                .copied()
                .filter(|character| {
                    drawn(*character, generic, language).is_none_or(|face| !face.covers(*character))
                })
                .collect();
            assert!(
                undrawn.is_empty(),
                "{language} under {}: {undrawn:?}",
                generic.word()
            );
            asked += characters.len();
        }
    }
    println!(
        "{READ} {asked} characters of {} languages drawn by the font index",
        catalogues.len()
    );
    for region in HAN {
        for language in region.languages {
            assert_eq!(
                drawn('\u{9aa8}', Generic::SansSerif, language).map(FaceView::family),
                Some(region.family),
                "{language}"
            );
        }
    }
    for character in THAI_LETTERS {
        let face = drawn(character, Generic::SansSerif, "th").expect("drawn");
        assert!(
            face.path().starts_with(&format!("{DIRECTORY}/")),
            "{character:?}: {}",
            face.path()
        );
        assert!(!face.serif() && !face.fixed_pitch(), "{}", face.family());
        let serif = drawn(character, Generic::Serif, "th").expect("drawn");
        assert!(serif.serif() && !serif.fixed_pitch(), "{}", serif.family());
    }
    // Hebrew: the documents' Noto Serif Hebrew comes first in the index's
    // order, and a sans-serif text is drawn in a sans face all the same.
    let alef = drawn('\u{05D0}', Generic::SansSerif, "he").expect("drawn");
    println!("{READ} sans-serif Hebrew in {}", alef.family());
    assert!(!alef.serif() && !alef.fixed_pitch(), "{}", alef.family());
    let alef = drawn('\u{05D0}', Generic::Serif, "he").expect("drawn");
    assert!(alef.serif(), "{}", alef.family());
    for face in index.faces() {
        println!(
            "{READ} {} {}: {}, fixed pitch {}, serif {}, PANOSE {:?}, class {:#06x}",
            face.path(),
            face.index(),
            face.family(),
            face.fixed_pitch(),
            face.serif(),
            face.panose(),
            face.family_class()
        );
    }
    every_face_of_the_library_is_of_its_families(&index);
}

/// Verifies: R9.7. Technique: exhaustive. Oracle: specification (each
/// face's `families`, written once in `atomos_modules::fonts`;
/// coretech-r59).
///
/// The families of every face of every file the fonts library lays, as the
/// image builder read them through atomos-font into the index -- every
/// face of a collection, in its order -- are the families its table
/// declares. A breaker first: a collection's faces after its first left
/// out are seen.
fn every_face_of_the_library_is_of_its_families(index: &atomos_font_index::View<'_>) {
    let families_of = |path: &str, whole: bool| -> Vec<&str> {
        index
            .faces()
            .iter()
            .filter(|face| face.path() == path && (whole || face.index() == 0))
            .map(FaceView::family)
            .collect()
    };
    let collection = FACES
        .iter()
        .find(|face| face.families.len() > 1)
        .expect("a collection among the library's faces");
    assert_ne!(
        families_of(&collection.path(), false),
        collection.families,
        "the breaker: {} without its faces after the first",
        collection.path()
    );
    for face in FACES.iter().chain(&DOCUMENT_FACES) {
        assert_eq!(
            families_of(&face.path(), true),
            face.families,
            "{}",
            face.path()
        );
    }
    println!(
        "{READ} the families of the library's {} files as declared",
        FACES.len() + DOCUMENT_FACES.len()
    );
}
