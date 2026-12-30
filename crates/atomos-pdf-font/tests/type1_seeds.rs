// SPDX-License-Identifier: Apache-2.0

//! The seeds of the fuzz target `read_type1`, each a Type 1 program the
//! crate's own writer makes (`common/cff.rs`) and held to what it writes
//! now; `ATOMOS_BLESS=1 cargo test -p atomos-pdf-font --test type1_seeds`
//! writes them again. Each is read as what it is -- a Type 1 program
//! whose every glyph draws its own rectangle -- so that a run starts in
//! skrifa's Type 1 reader: the form a document embeds, PFA's hexadecimal
//! digits and PFB's segments, a program whose glyphs replace their hints
//! and close in subroutines, its charstrings encrypted, and one that
//! composes a glyph by `seac`. Beside them lies
//! Foxit's Sans, a bare CFF program, which the target reads by the same
//! door.

mod common;

use std::path::Path;

use atomos_geometry::Rect;
use atomos_pdf_font::substitute::SystemFonts;
use atomos_pdf_syntax::diagnostic::Code;
use atomos_testkit::golden;

use common::cff::{Type1, Type1Form};
use common::sfnt::rectangle;
use common::{Pdf, byte, codes, descriptor, drawn_box, font_dict, fonts_of, same_box};

/// The glyphs of every seed but the composing one, 1 to 3, and their
/// codes.
const NAMES: [&str; 3] = ["A", "B", "uni0416"];

/// The codes of [`NAMES`].
const CODES: [u8; 3] = [0x41, 0x80, 0x90];

/// How far from the base's origin the composing seed's accent stands,
/// along and up: away from the base, so that a base and an accent
/// exchanged draw another box.
const DISPLACEMENT: (i32, i32) = (30, 200);

/// The seeds by their names in the target's corpus.
fn type1_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let plain = |form| Type1::new("SeedT1", &NAMES, &CODES).form(form).bytes();
    vec![
        ("type1-embedded.t1", plain(Type1Form::Embedded)),
        ("type1-hexadecimal.pfa", plain(Type1Form::Hexadecimal)),
        ("type1-segmented.pfb", plain(Type1Form::Segmented)),
        (
            "type1-subroutines.pfa",
            Type1::new("SeedT1", &NAMES, &CODES)
                .form(Type1Form::Hexadecimal)
                .subroutines()
                .encrypted()
                .bytes(),
        ),
        (
            "type1-seac.pfa",
            Type1::new("SeedT1", &["A", "acute", "Aacute"], &[0x41, 0xC2, 0xC1])
                .form(Type1Form::Hexadecimal)
                .accented("Aacute", 0x41, 0xC2, DISPLACEMENT)
                .bytes(),
        ),
    ]
}

/// The box each code of `seed` draws, as a document's Type 1 font
/// embedding the seed as `/FontFile` draws it -- the target's way in --
/// and whether the font was drawn from the seed itself.
fn boxes(seed: &[u8]) -> (Vec<Option<Rect>>, bool) {
    let document =
        Pdf::with_font("<< /Type /Font /Subtype /Type1 /BaseFont /SeedT1 /FontDescriptor 5 0 R >>")
            .object(5, &descriptor("SeedT1", 4, "/FontFile 6 0 R"))
            .stream(6, "", seed)
            .open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    let boxes = [0x41, 0x80, 0x90, 0xC1, 0xC2]
        .into_iter()
        .map(|code| drawn_box(&font, byte(code)))
        .collect();
    let recorded = codes(&document);
    let own =
        !recorded.contains(&Code::FontProgramBroken) && !recorded.contains(&Code::FontSubstituted);
    (boxes, own)
}

/// Verifies: REQ-PDF-46, REQ-PDF-39. Technique: golden file and
/// equivalence partitioning (the three forms of a program; subroutines
/// with hint replacement and encrypted charstrings; a composed glyph).
/// Oracle: specification (Adobe Type 1 Font Format, version 1.1: chapter
/// 2, the program's clear text and its cipher; chapter 7, `eexec`'s
/// cipher in binary or as hexadecimal digits and a charstring's own;
/// Technical Note #5040 section 3.3, PFB's segments; chapter 8, the first
/// four subroutines and hint replacement; `callsubr`, `return` and
/// `seac` among the charstring commands of chapter 6, the accent drawn at
/// its displacement from the base's origin) through the writer's design:
/// each glyph its own rectangle, so a drawn box names the glyph drawn, and
/// a base and an accent exchanged draw another box.
#[test]
fn the_type1_seeds_are_type1_programs_whose_glyphs_draw_as_written() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/read_type1");
    for (file, seed) in type1_seeds() {
        let (drawn, own) = boxes(&seed);
        assert!(own, "{file}: drawn from its own program");
        if file == "type1-seac.pfa" {
            let (along, up) = (f64::from(DISPLACEMENT.0), f64::from(DISPLACEMENT.1));
            let composed = Rect::new(
                rectangle(1).x0,
                0.0,
                rectangle(2).x1 + along,
                rectangle(2).y1 + up,
            );
            assert!(same_box(drawn[0].unwrap(), rectangle(1)), "{file}: A");
            assert!(same_box(drawn[4].unwrap(), rectangle(2)), "{file}: acute");
            assert!(
                same_box(drawn[3].unwrap(), composed),
                "{file}: Aacute composed by seac"
            );
        } else {
            for (glyph, code) in (1..=3).zip(&drawn) {
                assert!(
                    same_box(code.unwrap(), rectangle(glyph)),
                    "{file}: glyph {glyph}"
                );
            }
        }
        golden::held(corpus.join(file), &seed);
    }
}
