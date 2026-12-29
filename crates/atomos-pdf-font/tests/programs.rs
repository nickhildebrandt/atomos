// SPDX-License-Identifier: Apache-2.0

//! The kinds of font program a document embeds beside TrueType -- a bare
//! CFF program keyed by names or by CIDs, an OpenType program of CFF
//! outlines -- and two tables of an OpenType face the font layer reads
//! for a substitute: `GSUB`'s vertical forms and the `cmap` subtable of
//! variation sequences.
//!
//! Every program is one the tests write (`common/cff.rs`,
//! `common/sfnt.rs`), each glyph a rectangle of its own width, so that an
//! outline's box names the glyph drawn: the expected glyph comes from the
//! program's design, never from the code under test.

mod common;

use atomos_pdf_font::cmap::BfString;
use atomos_pdf_font::substitute::{Synthesis, SystemFonts};
use atomos_pdf_font::{Font, GlyphId, StandardFont};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_syscall_process::temporary::TemporaryDirectory;

use common::cff::{Program, type1_program};
use common::sfnt::{
    Design, Subtable, collection_file, delta_substitution_after_other_lookups, font_file,
    font_file_with, opentype_file, rectangle, single_substitutions,
};
use common::{
    Pdf, byte, codes, descriptor, drawn, drawn_box, font_dict, fonts_of, pair, same_box, write,
};

/// Whether `document` recorded neither a program it could not read nor a
/// substitute: every font was drawn from its own program.
fn drawn_from_its_own_program(document: &Document) -> bool {
    let codes = codes(document);
    !codes.contains(&Code::FontProgramBroken) && !codes.contains(&Code::FontSubstituted)
}

/// A directory of the faces `files`, one file each, and the machine's
/// fonts read from it, kept as long as they are.
fn machine_of(files: &[Vec<u8>]) -> (TemporaryDirectory, SystemFonts) {
    let fonts = atomos_testkit::directory!();
    for (place, file) in files.iter().enumerate() {
        write(fonts.path(), &format!("{place}.ttf"), file);
    }
    let system = SystemFonts::read(fonts.path());
    (fonts, system)
}

/// A bare CFF program of the glyphs `A`, `B` and `uni0416`, 1 to 3, its
/// own encoding giving them the codes 0x41, 0x80 and 0x90.
fn encoded_cff() -> Vec<u8> {
    Program::named("TestCFF", &["A", "B", "uni0416"])
        .encoded(&[0x41, 0x80, 0x90])
        .bytes()
}

/// A document of four simple fonts of subtype `subtype` over the program
/// of [`encoded_cff`], embedded as `/FontFile3` of subtype `Type1C`:
/// `/F1` without an `/Encoding`, `/F2` whose `/Differences` rename 0x41
/// and 0x42 over the program's encoding, `/F3` of `WinAnsiEncoding`.
fn bare_cff_fonts(subtype: &str) -> Document {
    let font = |encoding: &str| {
        format!(
            "<< /Type /Font /Subtype /{subtype} /BaseFont /TestCFF /FontDescriptor 5 0 R \
             {encoding} >>"
        )
    };
    Pdf::page("/F1 4 0 R /F2 7 0 R /F3 8 0 R")
        .object(4, &font(""))
        .object(5, &descriptor("TestCFF", 4, "/FontFile3 6 0 R"))
        .stream(6, "/Subtype /Type1C", &encoded_cff())
        .object(
            7,
            &font("/Encoding << /Type /Encoding /Differences [65 /B /uni0416] >>"),
        )
        .object(8, &font("/Encoding /WinAnsiEncoding"))
        .open()
}

/// Verifies: REQ-PDF-39, REQ-PDF-38. Technique: decision-table. Oracle:
/// specification (ISO 32000-2 sections 9.6.5.1 and 9.9: a Type 1 font of a
/// `Type1C` program and no `/Encoding` takes the program's own encoding;
/// `/Differences` name codes over it; a base encoding replaces it, a name
/// the program lacks drawing `.notdef`; Technical Note 5176 section 12:
/// an encoding of format 0 gives glyphs 1 on their codes in turn; a
/// code's text is its glyph's name through the glyph list).
#[test]
fn a_bare_cff_program_s_codes_follow_its_own_encoding_under_differences_or_a_base() {
    let document = bare_cff_fonts("Type1");
    let fonts = fonts_of(&document, SystemFonts::empty());
    let own = fonts.read(&font_dict(&document, "F1")).unwrap();
    for (code, glyph) in [(0x41, 1), (0x80, 2), (0x90, 3), (0x42, 0)] {
        assert_eq!(own.map_code(byte(code)), GlyphId::new(glyph), "{code:#x}");
    }
    assert!(same_box(drawn_box(&own, byte(0x80)).unwrap(), rectangle(2)));
    assert_eq!(own.unicode(byte(0x80)), Some(BfString::Char('B')));
    assert_eq!(own.unicode(byte(0x90)), Some(BfString::Char('\u{416}')));

    let differences = fonts.read(&font_dict(&document, "F2")).unwrap();
    for (code, glyph) in [(0x41, 2), (0x42, 3), (0x80, 2), (0x90, 3)] {
        assert_eq!(
            differences.map_code(byte(code)),
            GlyphId::new(glyph),
            "{code:#x}"
        );
    }
    assert_eq!(differences.unicode(byte(0x41)), Some(BfString::Char('B')));
    assert_eq!(
        differences.unicode(byte(0x42)),
        Some(BfString::Char('\u{416}'))
    );

    let win_ansi = fonts.read(&font_dict(&document, "F3")).unwrap();
    assert_eq!(win_ansi.map_code(byte(0x41)), GlyphId::new(1));
    // WinAnsiEncoding names 0x80 `Euro`, which the program lacks.
    assert_eq!(win_ansi.map_code(byte(0x80)), GlyphId::NOTDEF);
    assert!(drawn_from_its_own_program(&document));
}

/// Verifies: REQ-PDF-39. Technique: partition. Oracle: specification (ISO
/// 32000-2 section 9.6.2.3: a multiple master font is read as a Type 1
/// font, its `/Subtype` `MMType1`).
#[test]
fn a_multiple_master_font_is_read_as_a_type1_font() {
    let document = bare_cff_fonts("MMType1");
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert_eq!(font.map_code(byte(0x41)), GlyphId::new(1));
    assert_eq!(font.map_code(byte(0x90)), GlyphId::new(3));
    assert!(same_box(
        drawn_box(&font, byte(0x41)).unwrap(),
        rectangle(1)
    ));
    assert!(drawn_from_its_own_program(&document));
}

/// A document whose `/F1` is a Type 0 font of `Identity-H` over a
/// `CIDFontType0` that embeds `program` as `/FontFile3` of `subtype`, the
/// CIDFont's dictionary ending in `cid_font`; objects from 8 on are the
/// test's.
fn cid_font_type0(program: &[u8], subtype: &str, cid_font: &str) -> Pdf {
    Pdf::with_font(
        "<< /Type /Font /Subtype /Type0 /BaseFont /TestCID /Encoding /Identity-H \
         /DescendantFonts [7 0 R] >>",
    )
    .object(5, &descriptor("TestCID", 4, "/FontFile3 6 0 R"))
    .stream(6, &format!("/Subtype /{subtype}"), program)
    .object(
        7,
        &format!(
            "<< /Type /Font /Subtype /CIDFontType0 /BaseFont /TestCID \
             /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> \
             /FontDescriptor 5 0 R {cid_font} >>"
        ),
    )
}

/// Verifies: REQ-PDF-35, REQ-PDF-45. Technique: partition, boundary.
/// Oracle: specification (ISO 32000-2 section 9.7.4.2: a CID-keyed CFF
/// program's glyph is the one its charset gives the CID; CID 0 is
/// `.notdef`, a CID no glyph has draws `.notdef`).
#[test]
fn a_cid_keyed_cff_program_selects_each_glyph_by_the_cid_its_charset_gives_it() {
    let program = Program::cid_keyed("TestCID", &[5, 9, 2]).bytes();
    let document = cid_font_type0(&program, "CIDFontType0C", "").open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    for (cid, glyph) in [(5, 1), (9, 2), (2, 3), (0, 0), (7, 0)] {
        assert_eq!(font.map_code(pair(cid)), GlyphId::new(glyph), "CID {cid}");
    }
    assert!(same_box(drawn_box(&font, pair(9)).unwrap(), rectangle(2)));
    assert!(drawn_from_its_own_program(&document));
}

/// Verifies: REQ-PDF-35. Technique: partition. Oracle: reference (pdf.js
/// pull request 15563 (<https://github.com/mozilla/pdf.js/pull/15563>):
/// Acrobat reads a `/CIDToGIDMap`, which ISO 32000-2 Table 115
/// allows for TrueType outlines alone, of a CID-keyed CFF program the
/// other way round -- the place of the CID in the stream is its glyph --
/// so that the stream, not the charset, decides).
#[test]
fn a_cid_to_gid_map_of_a_cff_program_is_read_from_glyph_to_cid() {
    let program = Program::cid_keyed("TestCID", &[5, 9, 2]).bytes();
    // Glyph 1 has CID 9, glyph 2 CID 5: the charset says the reverse.
    let document = cid_font_type0(&program, "CIDFontType0C", "/CIDToGIDMap 8 0 R")
        .stream(8, "", &[0, 0, 0, 9, 0, 5])
        .open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert_eq!(font.map_code(pair(9)), GlyphId::new(1));
    assert_eq!(font.map_code(pair(5)), GlyphId::new(2));
    assert!(same_box(drawn_box(&font, pair(9)).unwrap(), rectangle(1)));
}

/// A face of the letters `A`, `B` and the Cyrillic `Zhe`, glyphs 1 to 3,
/// whose outlines are CFF's named as [`Design::glyph_names`] says.
fn opentype_face() -> (Design, Vec<u8>) {
    let design = Design::new("Test OTF", &['A', 'B', '\u{416}']);
    let names = design.glyph_names();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let cff = Program::named("TestOTF", &names).bytes();
    (design, cff)
}

/// A document whose `/F1` is a non-symbolic TrueType font embedding the
/// OpenType program `file` under the descriptor's `key`, of stream
/// dictionary `entries`; `/Differences` give 0x43 the `Zhe`.
fn truetype_of_opentype(file: &[u8], key: &str, entries: &str) -> Document {
    Pdf::with_font(
        "<< /Type /Font /Subtype /TrueType /BaseFont /TestOTF /FontDescriptor 5 0 R \
         /Encoding << /Type /Encoding /BaseEncoding /WinAnsiEncoding \
         /Differences [67 /uni0416] >> >>",
    )
    .object(5, &descriptor("TestOTF", 32, &format!("/{key} 6 0 R")))
    .stream(6, entries, file)
    .open()
}

/// Verifies: REQ-PDF-44, REQ-PDF-45. Technique: partition. Oracle:
/// specification (ISO 32000-2 Table 124: a TrueType font's program may be
/// OpenType, under `/FontFile2` or under `/FontFile3` of subtype
/// `OpenType`; a program of CFF outlines has no `cmap` rule of its own to
/// follow: each code's glyph is the one its glyph name names).
#[test]
fn a_truetype_font_of_an_opentype_program_of_cff_outlines_finds_glyphs_by_name() {
    let (design, cff) = opentype_face();
    let file = opentype_file(design.opentype_tables(cff, true));
    for (key, entries) in [("FontFile2", ""), ("FontFile3", "/Subtype /OpenType")] {
        let document = truetype_of_opentype(&file, key, entries);
        let fonts = fonts_of(&document, SystemFonts::empty());
        let font = fonts.read(&font_dict(&document, "F1")).unwrap();
        for (code, glyph) in [(b'A', 1), (b'B', 2), (b'C', 3), (b'D', 0)] {
            assert_eq!(
                font.map_code(byte(code)),
                GlyphId::new(glyph),
                "{key} {code}"
            );
        }
        assert!(
            same_box(drawn_box(&font, byte(b'C')).unwrap(), rectangle(3)),
            "{key}"
        );
        assert_eq!(font.unicode(byte(b'C')), Some(BfString::Char('\u{416}')));
        assert!(drawn_from_its_own_program(&document), "{key}");
    }
}

/// Verifies: REQ-PDF-45, REQ-PDF-35. Technique: partition. Oracle:
/// specification (ISO 32000-2 section 9.7.4.2: a `CIDFontType0` of an
/// OpenType program whose CFF outlines are keyed by names takes each CID
/// as its glyph's number).
#[test]
fn a_cid_font_of_an_opentype_program_takes_each_cid_as_its_glyph() {
    let (design, cff) = opentype_face();
    let file = opentype_file(design.opentype_tables(cff, true));
    let document = cid_font_type0(&file, "OpenType", "").open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    for cid in 1..=3 {
        assert_eq!(font.map_code(pair(cid)), GlyphId::new(cid));
        assert!(same_box(
            drawn_box(&font, pair(cid)).unwrap(),
            rectangle(cid)
        ));
    }
    assert!(drawn_from_its_own_program(&document));
}

/// Verifies: REQ-PDF-45. Technique: partition. Oracle: specification (an
/// OpenType program without the `maxp` table counts no glyphs, so its
/// `CFF ` table alone is read -- upstream's repair -- and a CID-keyed one
/// gives each CID the glyph of its charset, as in a bare program).
#[test]
fn an_opentype_program_without_maxp_is_read_by_its_cff_table() {
    let (design, _) = opentype_face();
    let cff = Program::cid_keyed("TestCID", &[5, 9, 2]).bytes();
    let file = opentype_file(design.opentype_tables(cff, false));
    let document = cid_font_type0(&file, "OpenType", "").open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    for (cid, glyph) in [(5, 1), (9, 2), (2, 3)] {
        assert_eq!(font.map_code(pair(cid)), GlyphId::new(glyph), "CID {cid}");
    }
    assert!(same_box(drawn_box(&font, pair(9)).unwrap(), rectangle(2)));
    assert!(drawn_from_its_own_program(&document));
}

/// A document of two Type 0 fonts over one `CIDFontType0` of Adobe-Japan1
/// that embeds no program, their `ToUnicode` giving U+3001 and U+3042
/// their own codes: `/F1` of `UniJIS-UTF16-V`, `/F2` of `UniJIS-UTF16-H`.
fn japanese_both_ways() -> Document {
    let font = |encoding: &str| {
        format!(
            "<< /Type /Font /Subtype /Type0 /BaseFont /TestMincho /Encoding /{encoding} \
             /DescendantFonts [7 0 R] /ToUnicode 6 0 R >>"
        )
    };
    Pdf::page("/F1 4 0 R /F2 8 0 R")
        .object(4, &font("UniJIS-UTF16-V"))
        .object(5, &descriptor("TestMincho", 4, ""))
        .stream(
            6,
            "",
            b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
              2 beginbfchar <3001> <3001> <3042> <3042> endbfchar",
        )
        .object(
            7,
            "<< /Type /Font /Subtype /CIDFontType0 /BaseFont /TestMincho \
             /CIDSystemInfo << /Registry (Adobe) /Ordering (Japan1) /Supplement 6 >> \
             /FontDescriptor 5 0 R >>",
        )
        .object(8, &font("UniJIS-UTF16-H"))
        .open()
}

/// Verifies: REQ-PDF-48, REQ-PDF-42. Technique: decision-table. Oracle:
/// specification (a vertical `CMap` that gives a code another CID than
/// its horizontal base -- `UniJIS-UTF16-V` U+3001 CID 7887 over
/// `UniJIS-UTF16-H`'s 634, Adobe's `CMap` sources -- asks for the
/// glyph's vertical form, which a substitute face gives by its `vert`
/// feature's single substitutions (OpenType, `GSUB` lookup type 1); a
/// code the vertical `CMap` leaves as its base has it, and horizontal
/// writing never takes it).
#[test]
fn a_substitute_draws_a_vertical_form_where_the_vertical_cmap_asks_for_one() {
    let face = Design::new(
        "Test Sans JP",
        &['\u{3042}', '\u{30A2}', '\u{65E5}', '\u{3001}', '\u{FE11}'],
    );
    let comma = face.glyph('\u{3001}');
    let vertical_comma = face.glyph('\u{FE11}');
    let a = face.glyph('\u{3042}');
    let gsub = single_substitutions(
        *b"vert",
        &[(comma, vertical_comma), (a, face.glyph('\u{30A2}'))],
    );
    let (_directory, system) = machine_of(&[font_file_with(&face, vec![(*b"GSUB", gsub)])]);
    let document = japanese_both_ways();
    let fonts = fonts_of(&document, system);

    let vertical = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert!(!vertical.is_horizontal());
    let code = vertical.read_code(b"\x30\x01").unwrap();
    assert_eq!(vertical.map_code(code), GlyphId::new(vertical_comma));
    assert!(same_box(
        drawn_box(&vertical, code).unwrap(),
        rectangle(vertical_comma)
    ));
    let code = vertical.read_code(b"\x30\x42").unwrap();
    assert_eq!(vertical.map_code(code), GlyphId::new(a));

    let horizontal = fonts.read(&font_dict(&document, "F2")).unwrap();
    let code = horizontal.read_code(b"\x30\x01").unwrap();
    assert_eq!(horizontal.map_code(code), GlyphId::new(comma));
    assert!(codes(&document).contains(&Code::FontSubstituted));
}

/// Verifies: REQ-PDF-42, REQ-PDF-38. Technique: decision-table. Oracle:
/// specification (Adobe-Japan1-UCS2 gives CID 1142 U+82A6 and CID 1133
/// U+9022, each with the selector U+E0100, CID 843 U+3042 -- Adobe's
/// `CMap` sources; a substitute face's `cmap` subtable of format 14 gives
/// a sequence it lists its own glyph, any other the character's glyph
/// (OpenType section 5.2.2.14)).
#[test]
fn a_substitute_draws_a_variation_sequence_by_the_glyph_its_face_gives_it() {
    let face = Design::new(
        "Test Mincho",
        &[
            '\u{3042}', '\u{30A2}', '\u{65E5}', '\u{82A6}', '\u{9022}', '\u{E000}',
        ],
    );
    let variant = face.glyph('\u{E000}');
    let cmap = face.cmap_with_variants(&[('\u{82A6}', '\u{E0100}', variant)]);
    let (_directory, system) = machine_of(&[font_file_with(&face, vec![(*b"cmap", cmap)])]);
    let document = Pdf::with_font(
        "<< /Type /Font /Subtype /Type0 /BaseFont /TestMincho /Encoding /Identity-H \
         /DescendantFonts [7 0 R] >>",
    )
    .object(5, &descriptor("TestMincho", 4, ""))
    .object(
        7,
        "<< /Type /Font /Subtype /CIDFontType0 /BaseFont /TestMincho \
         /CIDSystemInfo << /Registry (Adobe) /Ordering (Japan1) /Supplement 7 >> \
         /FontDescriptor 5 0 R >>",
    )
    .open();
    let fonts = fonts_of(&document, system);
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    let listed = font.read_code(b"\x04\x76").unwrap();
    assert_eq!(font.map_code(listed), GlyphId::new(variant));
    assert!(same_box(
        drawn_box(&font, listed).unwrap(),
        rectangle(variant)
    ));
    assert_eq!(
        font.unicode(listed),
        Some(BfString::String("\u{82A6}\u{E0100}".to_owned()))
    );
    let unlisted = font.read_code(b"\x04\x6D").unwrap();
    assert_eq!(
        font.map_code(unlisted),
        GlyphId::new(face.glyph('\u{9022}'))
    );
    let plain = font.read_code(b"\x03\x4B").unwrap();
    assert_eq!(font.map_code(plain), GlyphId::new(face.glyph('\u{3042}')));
}

/// The Type 1 program of the glyphs `A`, `B` and `uni0416`, 1 to 3, its
/// own encoding giving them the codes 0x41, 0x80 and 0x90.
fn encoded_type1() -> Vec<u8> {
    type1_program("TestT1", &["A", "B", "uni0416"], &[0x41, 0x80, 0x90])
}

/// A document of four Type 1 fonts over the program of [`encoded_type1`],
/// embedded as `/FontFile`: `/F1` named `TestT1` without an `/Encoding`,
/// `/F2` of `StandardEncoding`, `/F3` named `Helvetica`, `/F4` stating a
/// width for 0x41 alone and a `/MissingWidth` of 250.
fn type1_fonts() -> Document {
    let font = |name: &str, descriptor: u32, entries: &str| {
        format!(
            "<< /Type /Font /Subtype /Type1 /BaseFont /{name} \
             /FontDescriptor {descriptor} 0 R {entries} >>"
        )
    };
    Pdf::page("/F1 4 0 R /F2 7 0 R /F3 8 0 R /F4 9 0 R")
        .object(4, &font("TestT1", 5, ""))
        .object(5, &descriptor("TestT1", 4, "/FontFile 6 0 R"))
        .stream(6, "", &encoded_type1())
        .object(7, &font("TestT1", 5, "/Encoding /StandardEncoding"))
        .object(8, &font("Helvetica", 5, ""))
        .object(
            9,
            &font("TestT1", 10, "/FirstChar 65 /LastChar 65 /Widths [600]"),
        )
        .object(
            10,
            &descriptor("TestT1", 4, "/FontFile 6 0 R /MissingWidth 250"),
        )
        .open()
}

/// A document whose `/F1` is a TrueType font of `flags` embedding `file`
/// as `/FontFile2`, its dictionary ending in `entries`.
fn embedded_truetype(file: &[u8], flags: u32, entries: &str) -> Document {
    Pdf::with_font(&format!(
        "<< /Type /Font /Subtype /TrueType /BaseFont /TestTT /FontDescriptor 5 0 R {entries} >>"
    ))
    .object(5, &descriptor("TestTT", flags, "/FontFile2 6 0 R"))
    .stream(6, "", file)
    .open()
}

/// The first font of `document`, its substitutes drawn from no machine
/// face.
fn first_font(document: &Document) -> Font<'_> {
    fonts_of(document, SystemFonts::empty())
        .read(&font_dict(document, "F1"))
        .unwrap()
}

/// Verifies: REQ-PDF-45, REQ-PDF-39. Technique: decision-table. Oracle:
/// specification (Adobe Type 1 Font Format sections 2.3 and 7: a program
/// of an encoding of its own, its private dictionary encrypted; ISO
/// 32000-2 section 9.6.5.1: a Type 1 font without an `/Encoding` takes
/// the program's, a base encoding names each code's glyph instead --
/// `StandardEncoding` names no glyph at 0x80, Annex D.2 -- and a code's
/// text is its glyph's name through the glyph list).
#[test]
fn a_type1_program_s_codes_follow_its_own_encoding_or_the_names_of_a_base_encoding() {
    let document = type1_fonts();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let own = fonts.read(&font_dict(&document, "F1")).unwrap();
    for (code, glyph) in [(0x41, 1), (0x80, 2), (0x90, 3), (0x42, 0)] {
        assert_eq!(own.map_code(byte(code)), GlyphId::new(glyph), "{code:#x}");
    }
    assert!(same_box(drawn_box(&own, byte(0x80)).unwrap(), rectangle(2)));
    assert_eq!(own.unicode(byte(0x80)), Some(BfString::Char('B')));
    assert_eq!(own.unicode(byte(0x90)), Some(BfString::Char('\u{416}')));

    let standard = fonts.read(&font_dict(&document, "F2")).unwrap();
    assert_eq!(standard.map_code(byte(0x41)), GlyphId::new(1));
    assert_eq!(standard.map_code(byte(0x80)), GlyphId::NOTDEF);
    assert_eq!(standard.unicode(byte(0x41)), Some(BfString::Char('A')));
    assert!(drawn_from_its_own_program(&document));
}

/// Verifies: REQ-PDF-45, REQ-PDF-40. Technique: decision-table. Oracle:
/// specification (ISO 32000-2 section 9.6.2.1: a simple font's width is
/// its `/Widths` entry, else the descriptor's `/MissingWidth`, 0 where it
/// states none; a font named for a standard font and stating no widths
/// has the standard font's -- Helvetica's `A` 667, Adobe's AFM; section
/// 9.7.4.3: a CIDFont's width is `/DW` where `/W` gives none) and
/// reference (pdf.js: a TrueType font stating no widths advances by its
/// program's `hmtx`).
#[test]
fn a_glyph_s_width_is_the_document_s_else_its_standard_font_s_else_its_program_s() {
    let document = type1_fonts();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let width = |name: &str, code: u8| {
        let font = fonts.read(&font_dict(&document, name)).unwrap();
        drawn(&font, byte(code)).advance_width()
    };
    assert_eq!(width("F1", 0x41), None);
    assert_eq!(width("F3", 0x41), Some(667.0));
    assert_eq!(width("F4", 0x41), Some(600.0));
    assert_eq!(width("F4", 0x80), Some(250.0));
    let own = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert_eq!(own.code_advance(byte(0x41)).x, 0.0);

    let mut face = Design::new("Test TT", &['A', 'B']);
    face.advance = 640;
    let file = font_file(&face);
    let unstated = embedded_truetype(&file, 32, "/Encoding /WinAnsiEncoding");
    let font = first_font(&unstated);
    assert_eq!(drawn(&font, byte(b'A')).advance_width(), Some(640.0));
    let stated = embedded_truetype(
        &file,
        32,
        "/Encoding /WinAnsiEncoding /FirstChar 65 /LastChar 65 /Widths [610]",
    );
    let font = first_font(&stated);
    assert_eq!(drawn(&font, byte(b'A')).advance_width(), Some(610.0));
    assert_eq!(drawn(&font, byte(b'B')).advance_width(), Some(0.0));

    let program = Program::cid_keyed("TestCID", &[5, 9, 2]).bytes();
    let composite = cid_font_type0(&program, "CIDFontType0C", "/DW 750").open();
    let font = first_font(&composite);
    assert_eq!(drawn(&font, pair(9)).advance_width(), Some(750.0));
}

/// Verifies: REQ-PDF-45. Technique: equivalence partitioning. Oracle:
/// specification (the crate's contract, `OutlineGlyph::identity`: glyphs
/// of one program have its identity, read once and kept in the store, so
/// two fonts over one program stream share it, and another program has
/// another; an embedded program's glyphs need no synthesis and are drawn
/// at their own width -- ISO 32000-2 section 9.2.4).
#[test]
fn glyphs_of_one_embedded_program_share_its_identity_and_need_no_synthesis() {
    let document = type1_fonts();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let own = fonts.read(&font_dict(&document, "F1")).unwrap();
    let standard = fonts.read(&font_dict(&document, "F2")).unwrap();
    let identity = drawn(&own, byte(0x41)).identity();
    assert_eq!(drawn(&own, byte(0x80)).identity(), identity);
    assert_eq!(drawn(&standard, byte(0x41)).identity(), identity);
    assert!(identity > 0);

    let truetype = embedded_truetype(&font_file(&Design::new("Test TT", &['A'])), 32, "");
    let program = Program::cid_keyed("TestCID", &[5]).bytes();
    let composite = cid_font_type0(&program, "CIDFontType0C", "").open();
    let others = [
        (first_font(&truetype), byte(b'A')),
        (first_font(&composite), pair(5)),
    ];
    for (place, (font, code)) in [(own, byte(0x41))].into_iter().chain(others).enumerate() {
        let glyph = drawn(&font, code);
        assert_eq!(glyph.synthesis(), Synthesis::default(), "{place}");
        assert_eq!(font.glyph_stretch(glyph.glyph_id(), code), 1.0, "{place}");
        assert_eq!(glyph.identity() == identity, place == 0, "{place}");
    }
}

/// Verifies: REQ-PDF-45, REQ-PDF-40. Technique: partition. Oracle:
/// specification (ISO 32000-2 section 9.7.6.3: a code of no glyph draws
/// the program's `.notdef`, here a rectangle of its own) and reference
/// (hayro, pdf.js: a standard font's `.notdef` draws nothing; its face is
/// of the style it names, so its glyphs need no synthesis).
#[test]
fn an_embedded_program_s_notdef_is_drawn_and_a_standard_font_s_is_not() {
    let document = type1_fonts();
    let type1 = first_font(&document);
    assert_eq!(type1.map_code(byte(0x42)), GlyphId::NOTDEF);
    assert!(same_box(
        drawn_box(&type1, byte(0x42)).unwrap(),
        rectangle(0)
    ));

    let program = Program::cid_keyed("TestCID", &[5, 9, 2]).bytes();
    let composite = cid_font_type0(&program, "CIDFontType0C", "").open();
    let font = first_font(&composite);
    assert_eq!(font.map_code(pair(7)), GlyphId::NOTDEF);
    assert!(same_box(drawn_box(&font, pair(7)).unwrap(), rectangle(0)));

    let fonts = fonts_of(&document, SystemFonts::empty());
    let helvetica = fonts.standard(StandardFont::Helvetica);
    assert_eq!(helvetica.map_code(byte(0x01)), GlyphId::NOTDEF);
    assert_eq!(drawn_box(&helvetica, byte(0x01)), None);
    assert!(drawn_box(&helvetica, byte(b'A')).is_some());
    let bold = fonts.standard(StandardFont::HelveticaBold);
    assert_eq!(drawn(&bold, byte(b'A')).synthesis(), Synthesis::default());
}

/// Verifies: REQ-PDF-45. Technique: partition. Oracle: specification (the
/// crate's contract: a font's debug form names its program by identity
/// and kind -- Type 1, CFF, SFNT -- and never holds the program's bytes).
#[test]
fn a_font_s_debug_form_names_its_program_s_kind_and_not_its_bytes() {
    let type1 = type1_fonts();
    let cff = bare_cff_fonts("Type1");
    let truetype = embedded_truetype(&font_file(&Design::new("Test TT", &['A'])), 32, "");
    for (document, kind) in [(type1, "Type1"), (cff, "Cff"), (truetype, "Sfnt")] {
        let form = format!("{:?}", first_font(&document));
        assert!(form.contains("FontProgram { identity: "), "{kind}");
        assert!(form.contains(&format!("kind: {kind}, ..")), "{kind}");
        assert!(!form.contains("FontType1-1.0"), "{kind}");
    }
}

/// Verifies: REQ-PDF-45, REQ-PDF-39. Technique: partition. Oracle:
/// specification (ISO 32000-2 Table 124: a Type 1 font may embed an
/// OpenType program as `/FontFile3` of subtype `OpenType`; without an
/// `/Encoding` its codes follow the encoding of the program's `CFF `
/// table, deliberately not its `cmap`, and their text the names of its
/// charset).
#[test]
fn a_type1_font_of_an_opentype_program_follows_its_cff_table_s_encoding() {
    let design = Design::new("Test OTF", &['A', 'B', '\u{416}']);
    let names = design.glyph_names();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let cff = Program::named("TestOTF", &names)
        .encoded(&[0x41, 0x80, 0x90])
        .bytes();
    let file = opentype_file(design.opentype_tables(cff, true));
    let document = Pdf::with_font(
        "<< /Type /Font /Subtype /Type1 /BaseFont /TestOTF /FontDescriptor 5 0 R >>",
    )
    .object(5, &descriptor("TestOTF", 4, "/FontFile3 6 0 R"))
    .stream(6, "/Subtype /OpenType", &file)
    .open();
    let font = first_font(&document);
    for (code, glyph) in [(0x41, 1), (0x80, 2), (0x90, 3), (0x42, 0)] {
        assert_eq!(font.map_code(byte(code)), GlyphId::new(glyph), "{code:#x}");
    }
    assert!(same_box(
        drawn_box(&font, byte(0x80)).unwrap(),
        rectangle(2)
    ));
    assert_eq!(font.unicode(byte(0x80)), Some(BfString::Char('B')));
    assert_eq!(font.unicode(byte(0x90)), Some(BfString::Char('\u{416}')));
    assert!(drawn_from_its_own_program(&document));
}

/// Verifies: REQ-PDF-45, REQ-PDF-38. Technique: boundary. Oracle:
/// specification (Technical Note 5176 sections 13 and 18: a CID-keyed
/// program's charset gives its glyphs CIDs, not names, and its encoding
/// is the standard one, `A` at 0x41 selecting the glyph of CID 34 -- the
/// string identifier of `A`, Appendix A; so a Type 1 font over it draws
/// that glyph and reads no text by a glyph name).
#[test]
fn a_type1_font_over_a_cid_keyed_program_draws_by_its_encoding_and_reads_no_name() {
    let program = Program::cid_keyed("TestCID", &[34]).bytes();
    let document = Pdf::with_font(
        "<< /Type /Font /Subtype /Type1 /BaseFont /TestCID /FontDescriptor 5 0 R >>",
    )
    .object(5, &descriptor("TestCID", 4, "/FontFile3 6 0 R"))
    .stream(6, "/Subtype /Type1C", &program)
    .open();
    let font = first_font(&document);
    assert_eq!(font.map_code(byte(0x41)), GlyphId::new(1));
    assert!(same_box(
        drawn_box(&font, byte(0x41)).unwrap(),
        rectangle(1)
    ));
    assert_eq!(font.unicode(byte(0x41)), None);
    assert!(drawn_from_its_own_program(&document));
}

/// Verifies: REQ-PDF-44, REQ-PDF-45. Technique: partition. Oracle:
/// reference (hayro, as FreeType opens a collection at face 0: a
/// TrueType collection embedded as `/FontFile2` is read by its first
/// face, which no repair of `loca` rewrites; its glyphs advance by that
/// face's `hmtx`, 500 here and 700 in the second face).
#[test]
fn a_truetype_collection_embedded_is_read_by_its_first_face() {
    let first = Design::new("Test First", &['A', 'B']);
    let mut second = Design::new("Test Second", &['A', 'B', 'C']);
    second.advance = 700;
    let document = embedded_truetype(
        &collection_file(&[first, second]),
        32,
        "/Encoding /WinAnsiEncoding",
    );
    let font = first_font(&document);
    assert_eq!(font.map_code(byte(b'A')), GlyphId::new(1));
    assert_eq!(font.map_code(byte(b'C')), GlyphId::NOTDEF);
    assert!(same_box(
        drawn_box(&font, byte(b'B')).unwrap(),
        rectangle(2)
    ));
    assert_eq!(drawn(&font, byte(b'A')).advance_width(), Some(500.0));
    assert!(drawn_from_its_own_program(&document));
}

/// Verifies: REQ-PDF-44. Technique: decision-table. Oracle: specification
/// (ISO 32000-2 section 9.6.5.4: a symbolic TrueType font's code selects
/// its glyph through the (3,0) subtable, or (1,0); a subtable of the
/// Unicode platform's encoding 3 or of the ISO platform is none the rule
/// names, so a program of those alone shows `.notdef`, and one beside
/// them a (3,0) subtable draws by it).
#[test]
fn a_symbolic_truetype_font_passes_over_the_subtables_its_rule_does_not_name() {
    let unnamed = [Subtable::UnicodePlatform, Subtable::Iso];
    let face = Design::new("Test Symbolic", &['A', 'B']).mapped_by(&unnamed);
    let document = embedded_truetype(&font_file(&face), 4, "");
    let font = first_font(&document);
    assert_eq!(font.map_code(byte(b'A')), GlyphId::NOTDEF);

    let face = Design::new("Test Symbolic", &['A', 'B']).mapped_by(&[
        Subtable::UnicodePlatform,
        Subtable::Iso,
        Subtable::Symbol,
    ]);
    let document = embedded_truetype(&font_file(&face), 4, "");
    let font = first_font(&document);
    assert_eq!(font.map_code(byte(b'B')), GlyphId::new(face.glyph('B')));
    assert!(same_box(
        drawn_box(&font, byte(b'B')).unwrap(),
        rectangle(face.glyph('B'))
    ));
}

/// Verifies: REQ-PDF-48. Technique: decision-table. Oracle: specification
/// (OpenType, the `vert` feature: its lookups are single substitutions
/// (type 1) and taken in the feature's order; a lookup of another type, an
/// alternate substitution (type 3), gives no vertical form, a single
/// substitution of format 3 is one of 24-bit glyph numbers this reader
/// does not take, and one of format 1 adds its delta modulo 65536).
#[test]
fn a_vertical_form_comes_from_the_first_single_substitution_of_a_format_it_reads() {
    let face = Design::new(
        "Test Sans JP",
        &['\u{3042}', '\u{30A2}', '\u{65E5}', '\u{3001}', '\u{FE11}'],
    );
    let comma = face.glyph('\u{3001}');
    let vertical_comma = face.glyph('\u{FE11}');
    let gsub = delta_substitution_after_other_lookups(*b"vert", comma, vertical_comma);
    let (_directory, system) = machine_of(&[font_file_with(&face, vec![(*b"GSUB", gsub)])]);
    let document = japanese_both_ways();
    let fonts = fonts_of(&document, system);
    let vertical = fonts.read(&font_dict(&document, "F1")).unwrap();
    let code = vertical.read_code(b"\x30\x01").unwrap();
    assert_eq!(vertical.map_code(code), GlyphId::new(vertical_comma));
    assert!(same_box(
        drawn_box(&vertical, code).unwrap(),
        rectangle(vertical_comma)
    ));
    let code = vertical.read_code(b"\x30\x42").unwrap();
    assert_eq!(
        vertical.map_code(code),
        GlyphId::new(face.glyph('\u{3042}'))
    );
}
