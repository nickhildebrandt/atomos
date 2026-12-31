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
//! Each seed's program is named by its source: the programs of pdf.js's
//! test files (`fixtures/pdfjs-fonts/`), decoded by the engine itself, or the programs the tests write
//! (`common/sfnt.rs`, `common/cff.rs`).
//!
//! Beside them, the seeds of the fuzz target `interpret_pdf_document`
//! that embed a font, whole files of one page whose text a font draws from
//! a program of each kind it embeds -- Type 1 by `/FontFile`, a bare CFF
//! program, TrueType, OpenType --, each once as written and once behind
//! `/FlateDecode`, so that a run reaches the font layer through the
//! interpreter as a document's helper does (attack-r30: no seed of the
//! target embedded a program).

mod common;

use std::path::Path;

use atomos_pdf_font::substitute::SystemFonts;
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::{Array, Dictionary, Stream};
use atomos_testkit::golden;

use common::cff::{Program, Type1};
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
    dictionary: &'static str,
    program: Vec<u8>,
}

impl Seed {
    /// The seed as the target reads its input.
    fn bytes(&self) -> Vec<u8> {
        let mut bytes = vec![self.selector];
        bytes.extend_from_slice(self.dictionary.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(&self.program);
        bytes
    }

    /// The document the target makes of the seed: the dictionary object
    /// 4, the program object 5, the descriptor object 6, the CIDFont
    /// object 7.
    fn document(&self) -> Document {
        let choice = usize::from(self.selector);
        Pdf::with_font(self.dictionary)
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
        .and_then(|fonts| fonts.iter::<Dictionary<'_>>().next())
        .unwrap_or(font);
    let stream = font
        .get::<Dictionary<'_>>(b"FontDescriptor")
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
            dictionary: TYPE0,
            program: embedded_program(
                include_bytes!("fixtures/pdfjs-fonts/issue11131_reduced.pdf"),
                "C2_0",
            ),
        },
        Seed {
            file: "true-type-loca-format-undefined",
            selector: FONT_FILE2,
            dictionary: TRUE_TYPE,
            program: embedded_program(include_bytes!("fixtures/pdfjs-fonts/issue2537r.pdf"), "F1"),
        },
        Seed {
            file: "true-type-loca-descending",
            selector: FONT_FILE2,
            dictionary: TRUE_TYPE,
            program: font_file(&stray),
        },
        Seed {
            file: "type1c-seac",
            selector: TYPE1C,
            dictionary: TYPE1,
            // `Aacute`, WinAnsi's 0xC1, drawn by `seac` of `A` and `acute`.
            program: Program::named("TestSeac", &["A", "acute", "Aacute"])
                .accented(3, b'A', 0xC2)
                .bytes(),
        },
        Seed {
            file: "cid-keyed-cff",
            selector: CID_FONT_TYPE0C,
            dictionary: TYPE0,
            program: Program::cid_keyed("TestCID", &[1, 2, 0x4E00]).bytes(),
        },
        Seed {
            file: "open-type-without-maxp",
            selector: OPEN_TYPE,
            // Read by its `CFF ` table alone: a Type 1 font's program.
            dictionary: TYPE1,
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
        golden::held(directory.join(seed.file), seed.bytes());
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

/// `data` as a zlib stream (RFC 1950) of stored deflate blocks (RFC 1951
/// section 3.2.4): the bytes as they are, behind `/FlateDecode`.
fn stored_zlib(data: &[u8]) -> Vec<u8> {
    let mut stream = vec![0x78, 0x01];
    let mut blocks = data.chunks(usize::from(u16::MAX)).peekable();
    if blocks.peek().is_none() {
        stream.extend_from_slice(&[1, 0, 0, 0xFF, 0xFF]);
    }
    while let Some(block) = blocks.next() {
        stream.push(u8::from(blocks.peek().is_none()));
        let length = u16::try_from(block.len()).unwrap();
        stream.extend_from_slice(&length.to_le_bytes());
        stream.extend_from_slice(&(!length).to_le_bytes());
        stream.extend_from_slice(block);
    }
    let (mut low, mut high) = (1_u32, 0_u32);
    for &byte in data {
        low = (low + u32::from(byte)) % 65_521;
        high = (high + low) % 65_521;
    }
    stream.extend_from_slice(&((high << 16) | low).to_be_bytes());
    stream
}

/// The whole files of `interpret_pdf_document`'s font seeds, each by its
/// name: a page whose `/F1` draws `ABC` from an embedded program of each
/// kind, as written and deflated.
fn document_seeds() -> Vec<(String, Document, Vec<u8>)> {
    let letters = Design::new("Test Face", &['A', 'B', 'C']);
    let named = Program::named("TestCFF", &["A", "B", "C"]);
    let kinds = [
        (
            "type1",
            TYPE1,
            "/FontFile",
            "",
            Type1::new("SeedT1", &["A", "B", "C"], b"ABC").bytes(),
        ),
        (
            "cff",
            TYPE1,
            "/FontFile3",
            "/Subtype /Type1C",
            named.bytes(),
        ),
        (
            "true-type",
            TRUE_TYPE,
            "/FontFile2",
            "",
            font_file(&letters),
        ),
        (
            "open-type",
            TYPE1,
            "/FontFile3",
            "/Subtype /OpenType",
            opentype_file(letters.opentype_tables(named.bytes(), true)),
        ),
    ];
    let mut seeds = Vec::new();
    for (kind, dictionary, key, subtype, program) in kinds {
        for deflated in [false, true] {
            let (name, entries, data) = if deflated {
                (
                    format!("font-{kind}-deflated"),
                    format!("{subtype} /Filter /FlateDecode"),
                    stored_zlib(&program),
                )
            } else {
                (format!("font-{kind}"), subtype.to_owned(), program.clone())
            };
            let pdf = Pdf::with_font(dictionary)
                .object(
                    3,
                    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] \
                     /Resources << /Font << /F1 4 0 R >> >> /Contents 8 0 R >>",
                )
                .stream(5, &entries, &data)
                .object(
                    6,
                    &format!("<< /Type /FontDescriptor /Flags 32 {key} 5 0 R >>"),
                )
                .stream(8, "", b"BT /F1 24 Tf 10 10 Td (ABC) Tj ET");
            seeds.push((name, pdf.open(), pdf.bytes()));
        }
    }
    seeds
}

/// Verifies: REQ-PDF-46, REQ-PDF-249. Technique: golden file and
/// equivalence partitioning (each kind of program a font embeds, as
/// written and deflated). Oracle: specification (each seed is what is
/// made here now; `ATOMOS_BLESS=1` writes it again; and each is read from
/// its own program, never a substitute, so that a run starts in the
/// program's reader).
#[test]
fn the_font_seeds_of_interpret_pdf_document_are_what_is_made_here_and_read_whole() {
    let directory =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/interpret_pdf_document");
    for (name, document, bytes) in document_seeds() {
        let font = fonts_of(&document, SystemFonts::empty()).read(&font_dict(&document, "F1"));
        assert!(font.is_some(), "{name}");
        let said = codes(&document);
        assert!(
            !said.contains(&Code::FontProgramBroken) && !said.contains(&Code::FontSubstituted),
            "{name}: {said:?}"
        );
        golden::held(directory.join(&name), bytes);
    }
}
