// SPDX-License-Identifier: Apache-2.0

//! The seeds of the fuzz target `read_pdf_font` that carry a font program,
//! one of each kind the font layer reads past -- a TrueType program whose
//! `loca` is out of order or of a format the specification does not
//! define, a bare CFF program drawing a glyph by `seac`, a CID-keyed CFF
//! program, an OpenType program without `maxp` -- each framed as the target
//! reads its input (`fuzz/targets/read_pdf_font.rs`: a selector byte
//! choosing the descriptor's key, the font dictionary, a NUL byte, the
//! program), and held to what is made here now; `ATOMOS_BLESS=1 cargo test
//! -p atomos-pdf-font --test seeds` writes them again. Without a program a
//! run reaches `skrifa`'s readers and the `loca` repair only where the
//! fuzzer builds a program from nothing: archreview-r73 strand Q2 measured
//! 39 % more edges in the same 270 seconds with four program seeds.
//!
//! Each seed's program is named by its source: the programs of strand C's
//! fixtures, decoded by the engine itself, or the programs the tests write
//! (`common/sfnt.rs`, `common/cff.rs`).

mod common;

use std::path::Path;

use atomos_pdf_font::substitute::SystemFonts;
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::{Array, Dict, Stream};
use atomos_testkit::golden::Mode;

use common::cff::Program;
use common::sfnt::{Design, Loca, font_file, opentype_file};
use common::{Pdf, codes, context, font_dict, fonts_of, open};

/// The selector of `/FontFile2`.
const FONT_FILE2: u8 = 1;

/// The selector of `/FontFile3` of subtype `Type1C`.
const TYPE1C: u8 = 2;

/// The selector of `/FontFile3` of subtype `CIDFontType0C`.
const CID_FONT_TYPE0C: u8 = 3;

/// The selector of `/FontFile3` of subtype `OpenType`.
const OPEN_TYPE: u8 = 4;

/// The descriptor keys the target's selector chooses, in its order.
const PROGRAM_KEYS: [&str; 5] = [
    "/FontFile 5 0 R",
    "/FontFile2 5 0 R",
    "/FontFile3 5 0 R",
    "/FontFile3 5 0 R",
    "/FontFile3 5 0 R",
];

/// The subtypes of the program's stream the target's selector chooses.
const PROGRAM_SUBTYPES: [&str; 5] = [
    "",
    "",
    "/Subtype /Type1C",
    "/Subtype /CIDFontType0C",
    "/Subtype /OpenType",
];

/// A Type 0 font over the target's CIDFont, object 7.
const TYPE0: &str = "<< /Type /Font /Subtype /Type0 /BaseFont /Seed /Encoding /Identity-H \
                     /DescendantFonts [7 0 R] >>";

/// A simple TrueType font of the target's descriptor, object 6.
const TRUE_TYPE: &str = "<< /Type /Font /Subtype /TrueType /BaseFont /Seed \
                         /Encoding /WinAnsiEncoding /FontDescriptor 6 0 R >>";

/// A simple Type 1 font of the target's descriptor.
const TYPE1: &str = "<< /Type /Font /Subtype /Type1 /BaseFont /Seed \
                     /Encoding /WinAnsiEncoding /FontDescriptor 6 0 R >>";

/// One seed: its file's name, its selector, its font dictionary and its
/// program.
struct Seed {
    file: &'static str,
    selector: u8,
    dict: &'static str,
    program: Vec<u8>,
}

impl Seed {
    /// The seed as the target reads its input.
    fn bytes(&self) -> Vec<u8> {
        let mut bytes = vec![self.selector];
        bytes.extend_from_slice(self.dict.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(&self.program);
        bytes
    }

    /// The document the target makes of the seed: the dictionary object
    /// 4, the program object 5, the descriptor object 6, the CIDFont
    /// object 7.
    fn document(&self) -> Document {
        let choice = usize::from(self.selector);
        Pdf::with_font(self.dict)
            .stream(5, PROGRAM_SUBTYPES[choice], &self.program)
            .object(
                6,
                &format!(
                    "<< /Type /FontDescriptor /Flags 32 {} >>",
                    PROGRAM_KEYS[choice]
                ),
            )
            .object(
                7,
                "<< /Type /Font /Subtype /CIDFontType2 /FontDescriptor 6 0 R \
                 /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> >>",
            )
            .open()
    }
}

/// The program a font of `fixture` embeds: the stream its descriptor's
/// `/FontFile2` names, of the font `/name` or of its CIDFont, decoded.
fn embedded_program(fixture: &[u8], name: &str) -> Vec<u8> {
    let document = open(fixture.to_vec());
    let font = font_dict(&document, name);
    let font = font
        .get::<Array<'_>>(b"DescendantFonts")
        .and_then(|fonts| fonts.iter::<Dict<'_>>().next())
        .unwrap_or(font);
    let stream = font
        .get::<Dict<'_>>(b"FontDescriptor")
        .and_then(|descriptor| descriptor.get::<Stream<'_>>(b"FontFile2"))
        .unwrap();
    let (bytes, _reservation) = stream.decode(&context(), None).into_parts();
    bytes
}

/// The seeds.
fn seeds() -> Vec<Seed> {
    let letters = Design::new("Test Face", &['A', 'B', 'C']);
    let named = Program::named("TestCFF", &["A", "B", "C"]);
    let mut stray = letters.clone();
    stray.loca = Loca::Descending;
    vec![
        Seed {
            file: "true-type-loca-out-of-order",
            selector: FONT_FILE2,
            dict: TYPE0,
            program: embedded_program(
                include_bytes!("fixtures/strand-c/issue11131_reduced.pdf"),
                "C2_0",
            ),
        },
        Seed {
            file: "true-type-loca-format-undefined",
            selector: FONT_FILE2,
            dict: TRUE_TYPE,
            program: embedded_program(include_bytes!("fixtures/strand-c/issue2537r.pdf"), "F1"),
        },
        Seed {
            file: "true-type-loca-descending",
            selector: FONT_FILE2,
            dict: TRUE_TYPE,
            program: font_file(&stray),
        },
        Seed {
            file: "type1c-seac",
            selector: TYPE1C,
            dict: TYPE1,
            // `Aacute`, WinAnsi's 0xC1, drawn by `seac` of `A` and `acute`.
            program: Program::named("TestSeac", &["A", "acute", "Aacute"])
                .accented(3, b'A', 0xC2)
                .bytes(),
        },
        Seed {
            file: "cid-keyed-cff",
            selector: CID_FONT_TYPE0C,
            dict: TYPE0,
            program: Program::cid_keyed("TestCID", &[1, 2, 0x4E00]).bytes(),
        },
        Seed {
            file: "open-type-without-maxp",
            selector: OPEN_TYPE,
            // Read by its `CFF ` table alone: a Type 1 font's program.
            dict: TYPE1,
            program: opentype_file(letters.opentype_tables(named.bytes(), false)),
        },
    ]
}

/// Verifies: REQ-PDF-46. Technique: partition (one seed of each program
/// kind). Oracle: specification (each seed is what is made here now, as
/// the target reads its input; `ATOMOS_BLESS=1` writes it again).
#[test]
fn the_program_seeds_of_read_pdf_font_are_what_is_made_here() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/read_pdf_font");
    for seed in seeds() {
        let path = directory.join(seed.file);
        let bytes = seed.bytes();
        if Mode::asked().blesses() {
            std::fs::write(&path, &bytes).expect("the seed written");
        }
        let kept = std::fs::read(&path).expect("the seed, which ATOMOS_BLESS=1 writes");
        assert!(
            kept == bytes,
            "{} is other than is made here; ATOMOS_BLESS=1 writes it again",
            path.display()
        );
    }
}

/// Verifies: REQ-PDF-46. Technique: partition. Oracle: specification
/// (a seed starts a run deep in the reader only where its program is read:
/// each seed's font, in the document the target makes of it, is read from
/// its own program, never a substitute).
#[test]
fn each_program_seed_s_font_is_read_from_its_own_program() {
    for seed in seeds() {
        let document = seed.document();
        let font = fonts_of(&document, SystemFonts::empty()).read(&font_dict(&document, "F1"));
        assert!(font.is_some(), "{}", seed.file);
        let said = codes(&document);
        assert!(
            !said.contains(&Code::FontProgramBroken) && !said.contains(&Code::FontSubstituted),
            "{}: {said:?}",
            seed.file
        );
    }
}
