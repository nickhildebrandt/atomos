// SPDX-License-Identifier: Apache-2.0

//! The font layer through its public interface: font dictionaries in
//! small PDF files the tests write (`common`), their programs faces the
//! tests write too (`common/sfnt.rs`), the machine's fonts a directory of
//! such faces -- never the machine's own, which differ from machine to
//! machine.
//!
//! Every glyph of a test face is a rectangle of its own width, so that the
//! box of an outline says which glyph of which face was drawn: an expected
//! value from the face's design, never from the code under test.

mod common;

use std::sync::Arc;

use atomos_budget::{EntryKind, Key, Resource};
use atomos_geometry::{Affine, BezPath, Vec2};
use atomos_pdf_font::cmap::BfString;
use atomos_pdf_font::substitute::{EMBOLDENING_PER_300, OBLIQUE_SHEAR, Script, SystemFonts};
use atomos_pdf_font::{Font, FontGlyph, Fonts, GlyphId, StandardFont};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::{self, Dictionary, ObjectIdentifier, Stream};
use proptest::prelude::*;

use common::cff::{self, type1_program};
use common::sfnt::{Design, Loca, Subtable, font_file, rectangle};
use common::{
    Pdf, byte, codes, codes_of, descriptor, drawn, drawn_box, font_dict, fonts_of, machine, pair,
    same_box, text_of,
};

/// The descriptor flags and italic angle of an upright serifed text face:
/// Serif and Nonsymbolic.
const SERIF: (u32, i32) = (34, 0);

/// The text of one character.
fn char_text(c: char) -> BfString {
    BfString::Char(c)
}

/// A face of the letters `A`, `B` and `C`, glyphs 1, 2 and 3.
fn letters() -> Design {
    Design::new("Test Face", &['A', 'B', 'C'])
}

/// A face of Latin letters for the machine's fonts.
fn latin() -> Design {
    Design::new("Test Latin", &['A', 'B', 'C', 'z', '\u{E9}'])
}

/// The fonts of no machine face: every font a document does not embed is
/// drawn from the standard 14.
fn standard_fonts() -> Fonts {
    Fonts::new(common::context(), Arc::new(SystemFonts::empty()))
}

/// A document whose `/F1` is a simple TrueType font embedding `design`,
/// its descriptor's flags `flags`, its dictionary ending in `entries`.
fn simple_truetype(design: &Design, flags: u32, entries: &str) -> Document {
    Pdf::with_font(&format!(
        "<< /Type /Font /Subtype /TrueType /BaseFont /TestFace /FontDescriptor 5 0 R {entries} >>"
    ))
    .object(5, &descriptor("TestFace", flags, "/FontFile2 6 0 R"))
    .stream(6, "", &font_file(design))
    .open()
}

/// A document whose `/F1` is a Type 0 font of `encoding` whose CIDFont,
/// object 7, embeds `design` as a TrueType program and ends in
/// `cid_font`; the Type 0 font's dictionary ends in `entries`. Objects
/// from 8 on are the test's.
fn composite(design: &Design, encoding: &str, cid_font: &str, entries: &str) -> Pdf {
    Pdf::with_font(&format!(
        "<< /Type /Font /Subtype /Type0 /BaseFont /TestFace /Encoding {encoding} \
         /DescendantFonts [7 0 R] {entries} >>"
    ))
    .object(5, &descriptor("TestFace", 4, "/FontFile2 6 0 R"))
    .stream(6, "", &font_file(design))
    .object(
        7,
        &format!(
            "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /TestFace \
             /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> \
             /FontDescriptor 5 0 R {cid_font} >>"
        ),
    )
}

/// A document whose `/F1` is a Type 0 font of `encoding` over a CIDFont
/// of Adobe-Japan1 that embeds no program.
fn japanese(encoding: &str) -> Document {
    Pdf::with_font(&format!(
        "<< /Type /Font /Subtype /Type0 /BaseFont /MSGothic /Encoding {encoding} \
         /DescendantFonts [7 0 R] >>"
    ))
    .object(5, &descriptor("MSGothic", 4, ""))
    .object(
        7,
        "<< /Type /Font /Subtype /CIDFontType0 /BaseFont /MSGothic \
         /CIDSystemInfo << /Registry (Adobe) /Ordering (Japan1) /Supplement 6 >> \
         /FontDescriptor 5 0 R >>",
    )
    .open()
}

/// The AFM file of `font` (Adobe's Core14 metrics, compiled in beside
/// the faces).
fn afm_text(font: StandardFont) -> &'static str {
    match font.postscript_name() {
        "Helvetica" => include_str!("../data/core14/Helvetica.afm"),
        "Helvetica-Bold" => include_str!("../data/core14/Helvetica-Bold.afm"),
        "Helvetica-Oblique" => include_str!("../data/core14/Helvetica-Oblique.afm"),
        "Helvetica-BoldOblique" => include_str!("../data/core14/Helvetica-BoldOblique.afm"),
        "Courier" => include_str!("../data/core14/Courier.afm"),
        "Courier-Bold" => include_str!("../data/core14/Courier-Bold.afm"),
        "Courier-Oblique" => include_str!("../data/core14/Courier-Oblique.afm"),
        "Courier-BoldOblique" => include_str!("../data/core14/Courier-BoldOblique.afm"),
        "Times-Roman" => include_str!("../data/core14/Times-Roman.afm"),
        "Times-Bold" => include_str!("../data/core14/Times-Bold.afm"),
        "Times-Italic" => include_str!("../data/core14/Times-Italic.afm"),
        "Times-BoldItalic" => include_str!("../data/core14/Times-BoldItalic.afm"),
        "Symbol" => include_str!("../data/core14/Symbol.afm"),
        "ZapfDingbats" => include_str!("../data/core14/ZapfDingbats.afm"),
        other => panic!("no AFM file for {other}"),
    }
}

/// The glyphs an AFM file encodes: each `C` line of a code from 0 to 255,
/// its code, width and name.
fn encoded(afm: &str) -> Vec<(u8, f64, String)> {
    afm.lines()
        .filter(|line| line.starts_with("C "))
        .filter_map(|line| {
            let (mut code, mut width, mut name) = (None, None, None);
            for field in line.split(';') {
                let mut words = field.split_whitespace();
                match (words.next(), words.next()) {
                    (Some("C"), Some(value)) => code = value.parse::<i32>().ok(),
                    (Some("WX"), Some(value)) => width = value.parse::<f64>().ok(),
                    (Some("N"), Some(value)) => name = Some(value.to_owned()),
                    _ => {}
                }
            }
            Some((u8::try_from(code?).ok()?, width?, name?))
        })
        .collect()
}

/// The glyphs whose advance in a Foxit face differs from the AFM width,
/// with the face's advance, as fontTools 4.57 reads the faces' charstrings:
/// the font layer scales these to the AFM width.
const FOXIT_ADVANCES: [(&str, u8, f64); 9] = [
    ("Helvetica", 171, 612.0),
    ("Helvetica", 173, 366.0),
    ("Helvetica", 187, 612.0),
    ("Helvetica-Bold", 64, 1072.0),
    ("Helvetica-Oblique", 64, 1116.0),
    ("Helvetica-Oblique", 172, 350.0),
    ("Helvetica-BoldOblique", 53, 528.0),
    ("Helvetica-BoldOblique", 64, 1072.0),
    ("Helvetica-BoldOblique", 249, 519.0),
];

/// Verifies: REQ-PDF-40. Technique: exhaustive. Oracle: specification
/// (Adobe's Core14 AFM files: every code each of the 14 fonts encodes
/// advances by its width and draws a glyph of the face, which only the space
/// leaves empty; where the Foxit face's own advance differs -- read by
/// fontTools as a reference -- the glyph is scaled to the AFM width).
#[test]
fn every_code_a_standard_font_encodes_advances_by_its_afm_width() {
    let fonts = standard_fonts();
    let mut wrong = Vec::new();
    let mut count = 0;
    for standard in StandardFont::ALL {
        let font = fonts.standard(standard);
        let name = standard.postscript_name();
        for (value, width, glyph_name) in encoded(afm_text(standard)) {
            count += 1;
            let code = byte(value);
            let glyph = font.map_code(code);
            let advance = font.code_advance(code);
            let scale = FOXIT_ADVANCES
                .iter()
                .find(|(of, at, _)| *of == name && *at == value)
                .map_or(1.0, |(_, _, face)| width / face);
            let stretch = font.glyph_stretch(glyph, code);
            let empty = drawn(&font, code).outline().elements().is_empty();
            if glyph == GlyphId::NOTDEF
                || (advance.x - width).abs() > 1e-3
                || advance.y.abs() > 0.0
                || (stretch - scale).abs() > 1e-4
                || empty != (glyph_name == "space")
            {
                wrong.push(format!(
                    "{name} {value} {glyph_name}: {glyph:?}, advance {advance:?}, \
                     stretch {stretch}, empty {empty}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert_eq!(count, 12 * 149 + 189 + 202);
}

/// Verifies: REQ-PDF-40, REQ-PDF-38. Technique: partition. Oracle: specification
/// (a font named for a standard font is drawn from its face at the AFM
/// widths, whatever the encoding it names, with no diagnostic; its text is
/// its glyph names'; Symbol's own encoding is its built-in).
#[test]
fn a_font_named_for_a_standard_font_is_drawn_from_its_face_at_its_widths() {
    let document = Pdf::page("/F1 4 0 R /F2 5 0 R")
        .object(
            4,
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        )
        .object(5, "<< /Type /Font /Subtype /Type1 /BaseFont /Symbol >>")
        .open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let helvetica = fonts.read(&font_dict(&document, "F1")).unwrap();
    let a = byte(b'A');
    assert_ne!(helvetica.map_code(a), GlyphId::NOTDEF);
    assert_eq!(helvetica.code_advance(a), Vec2::new(667.0, 0.0));
    assert_eq!(helvetica.glyph_stretch(helvetica.map_code(a), a), 1.0);
    assert_eq!(helvetica.unicode(a), Some(char_text('A')));
    assert!(drawn_box(&helvetica, a).is_some());
    // WinAnsiEncoding's Euro, which StandardEncoding lacks: the face's
    // Euro is 667 wide, the AFM's 556.
    let euro = byte(0x80);
    assert_eq!(helvetica.unicode(euro), Some(char_text('\u{20AC}')));
    assert_eq!(helvetica.code_advance(euro), Vec2::new(556.0, 0.0));
    let stretch = helvetica.glyph_stretch(helvetica.map_code(euro), euro);
    assert!((stretch - 556.0 / 667.0).abs() < 1e-4, "{stretch}");
    assert!(helvetica.is_horizontal());
    assert_eq!(helvetica.origin_displacement(a), Vec2::ZERO);
    let symbol = fonts.read(&font_dict(&document, "F2")).unwrap();
    let alpha = byte(0x61);
    assert_eq!(symbol.unicode(alpha), Some(char_text('\u{3B1}')));
    assert_eq!(symbol.code_advance(alpha), Vec2::new(631.0, 0.0));
    assert!(drawn_box(&symbol, alpha).is_some());
    assert_eq!(codes(&document), Vec::<Code>::new());
}

/// Verifies: REQ-PDF-39. Technique: decision-table. Oracle: specification
/// (ISO 32000-2 section 9.6.5 and Annex D: `/Differences` over
/// `/BaseEncoding` over the font's own encoding, `StandardEncoding` for a
/// standard text font, each code's text its glyph name's).
#[test]
fn differences_name_a_code_over_the_base_encoding_over_the_font_s_own() {
    let document = Pdf::page("/F1 4 0 R /F2 5 0 R /F3 6 0 R")
        .object(
            4,
            "<< /Type /Font /Subtype /Type1 /BaseFont /Times-Roman /Encoding \
             << /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [65 /Beta] >> >>",
        )
        .object(
            5,
            "<< /Type /Font /Subtype /Type1 /BaseFont /Times-Roman >>",
        )
        .object(
            6,
            "<< /Type /Font /Subtype /Type1 /BaseFont /Times-Roman /Encoding /MacRomanEncoding >>",
        )
        .open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let differences = fonts.read(&font_dict(&document, "F1")).unwrap();
    let own = fonts.read(&font_dict(&document, "F2")).unwrap();
    let mac = fonts.read(&font_dict(&document, "F3")).unwrap();
    let rows = [
        // A difference names the code.
        (&differences, 0x41, '\u{392}'),
        // The base encoding names the codes the differences leave.
        (&differences, 0x42, 'B'),
        (&differences, 0xC6, '\u{C6}'),
        (&differences, 0x27, '\''),
        // Without an encoding, the font's own: StandardEncoding.
        (&own, 0xC6, '\u{2D8}'),
        (&own, 0x27, '\u{2019}'),
        (&own, 0x41, 'A'),
        // MacRomanEncoding, its currency sign at 0xDB.
        (&mac, 0xAE, '\u{C6}'),
        (&mac, 0xDB, '\u{A4}'),
    ];
    for (font, value, expected) in rows {
        assert_eq!(
            font.unicode(byte(value)),
            Some(char_text(expected)),
            "{value:#x}"
        );
    }
    assert_eq!(differences.code_advance(byte(0xC6)), Vec2::new(889.0, 0.0));
    assert_eq!(own.code_advance(byte(0xC6)), Vec2::new(333.0, 0.0));
    assert!(drawn_box(&own, byte(0xC6)).is_some());
}

/// A row of the `TrueType` lookup table: what it shows, the face, the
/// font's flags, its encoding entry, the code and the character drawn.
type Row = (&'static str, Design, u32, &'static str, u8, Option<char>);

/// Verifies: REQ-PDF-44. Technique: decision-table. Oracle: specification
/// (ISO 32000-2 section 9.6.5.4: a non-symbolic font's code is looked up by
/// its glyph name through (3,1), then (1,0), then the program's names, a
/// symbolic font's by the code through (3,0) at 0xF000 above it; where the
/// flag's rule finds nothing, the other's is tried before `.notdef`).
#[test]
fn a_truetype_code_is_looked_up_by_the_rule_of_its_flag_then_by_the_other() {
    let rows: [Row; 8] = [
        (
            "non-symbolic, by its name through (3,1)",
            letters(),
            32,
            "/Encoding /WinAnsiEncoding",
            b'A',
            Some('A'),
        ),
        (
            "non-symbolic of a (3,0) table alone, by the code",
            letters().mapped_by(&[Subtable::Symbol]),
            32,
            "/Encoding /WinAnsiEncoding",
            b'A',
            Some('A'),
        ),
        (
            "symbolic, by the code through (3,0)",
            letters().mapped_by(&[Subtable::Symbol]),
            4,
            "",
            b'A',
            Some('A'),
        ),
        (
            "symbolic of a (3,1) table alone, by the name of a difference",
            letters(),
            4,
            "/Encoding << /Differences [1 /A] >>",
            1,
            Some('A'),
        ),
        (
            "non-symbolic of a (1,0) table alone, by its Mac Roman code",
            letters().mapped_by(&[Subtable::MacRoman]),
            32,
            "/Encoding /WinAnsiEncoding",
            b'A',
            Some('A'),
        ),
        (
            "non-symbolic, a name g and a number naming the glyph",
            letters(),
            32,
            "/Encoding << /BaseEncoding /WinAnsiEncoding /Differences [66 /g3] >>",
            b'B',
            Some('C'),
        ),
        (
            "non-symbolic without a cmap, by the program's glyph names",
            letters().mapped_by(&[]).with_glyph_names(),
            32,
            "/Encoding /WinAnsiEncoding",
            b'B',
            Some('B'),
        ),
        (
            "symbolic, a code that maps to no glyph by either rule",
            letters().mapped_by(&[Subtable::Symbol]),
            4,
            "",
            b'Z',
            None,
        ),
    ];
    for (row, design, flags, entries, value, expected) in rows {
        let document = simple_truetype(&design, flags, entries);
        let fonts = fonts_of(&document, SystemFonts::empty());
        let font = fonts.read(&font_dict(&document, "F1")).unwrap();
        let code = byte(value);
        let glyph = expected.map_or(GlyphId::NOTDEF, |c| GlyphId::new(design.glyph(c)));
        assert_eq!(font.map_code(code), glyph, "{row}");
        let drawn = drawn_box(&font, code).unwrap();
        assert!(same_box(drawn, rectangle(glyph.to_u32())), "{row}");
        assert_eq!(font.glyph_stretch(glyph, code), 1.0, "{row}");
        assert_eq!(codes(&document), Vec::<Code>::new(), "{row}");
    }
}

/// Verifies: REQ-PDF-38. Technique: partition. Oracle: specification (ISO
/// 32000-2 section 9.10.2: a symbolic TrueType font of no encoding gives each
/// code the text of its glyph's name in the program).
#[test]
fn a_truetype_font_of_its_own_encoding_reads_text_by_its_program_s_glyph_names() {
    let design = Design::new("Test Face", &['A', '\u{E9}'])
        .mapped_by(&[Subtable::Symbol])
        .with_glyph_names();
    let document = simple_truetype(&design, 4, "");
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert_eq!(
        font.map_code(byte(0xE9)),
        GlyphId::new(design.glyph('\u{E9}'))
    );
    assert_eq!(text_of(&font, b"A\xE9"), "A\u{E9}");
}

/// Verifies: REQ-PDF-45, REQ-PDF-213. Technique: fault-injection,
/// partition. Oracle: specification (a program that cannot be read -- bytes
/// of no font as a TrueType, a Type 1 and a CFF program, and a CFF program
/// a TrueType font embeds, which ISO 32000-2 section 9.9 gives no TrueType
/// font -- is said with its cause, and the font is drawn from the standard
/// face its name gives, fitted to its `/Widths`).
#[test]
fn a_program_that_cannot_be_read_is_said_and_drawn_from_a_substitute() {
    let garbage = b"no font program at all".to_vec();
    let no_font = "its bytes are no SFNT, CFF or Type 1 program";
    let rows: [(&str, &str, &str, Vec<u8>, &str); 4] = [
        ("TrueType", "Arial", "/FontFile2", garbage.clone(), no_font),
        ("Type1", "Helvetica", "/FontFile", garbage.clone(), no_font),
        ("Type1", "Helvetica", "/FontFile3", garbage, no_font),
        (
            "TrueType",
            "Arial",
            "/FontFile3",
            cff::Program::named("TestCFF", &["A"]).bytes(),
            "a TrueType font's program is no SFNT",
        ),
    ];
    for (subtype, name, key, program, cause) in rows {
        let document = Pdf::with_font(&format!(
            "<< /Type /Font /Subtype /{subtype} /BaseFont /{name} /Encoding /WinAnsiEncoding \
             /FirstChar 65 /LastChar 65 /Widths [700] /FontDescriptor 5 0 R >>"
        ))
        .object(5, &descriptor(name, 32, &format!("{key} 6 0 R")))
        .stream(6, "/Subtype /Type1C", &program)
        .open();
        let fonts = fonts_of(&document, SystemFonts::empty());
        let font = fonts.read(&font_dict(&document, "F1")).unwrap();
        let a = byte(b'A');
        assert_ne!(font.map_code(a), GlyphId::NOTDEF, "{subtype} {key}");
        assert!(drawn_box(&font, a).is_some(), "{subtype} {key}");
        assert_eq!(font.code_advance(a), Vec2::new(700.0, 0.0));
        // The face's A is 667 wide, the font's 700.
        let stretch = font.glyph_stretch(font.map_code(a), a);
        assert!(
            (stretch - 700.0 / 667.0).abs() < 1e-4,
            "{subtype} {key}: {stretch}"
        );
        assert_eq!(
            causes(&document),
            [(Code::FontProgramBroken, Some(cause))],
            "{subtype} {key}"
        );
    }
}

/// The codes of what `document` recorded, each with its cause, in their
/// order.
fn causes(document: &Document) -> Vec<(Code, Option<&'static str>)> {
    document
        .context()
        .diagnostics()
        .kept()
        .into_iter()
        .map(|diagnostic| (diagnostic.code, diagnostic.cause))
        .collect()
}

/// Verifies: REQ-PDF-45, REQ-PDF-209. Technique: partition. Oracle:
/// specification (ISO/IEC 14496-22 sections 5.3.2 and 5.3.3: each glyph's
/// data begins at its `loca` offset and is as long as its own data says; a
/// `loca` whose offsets descend is still read glyph by glyph, no program is
/// said broken, and each glyph whose own pair of offsets does not give it its
/// bytes is said relocated -- every glyph but the last stored first).
#[test]
fn a_loca_table_out_of_order_still_finds_each_glyph_and_says_each_it_moved() {
    for loca in [Loca::Descending, Loca::Long] {
        let mut design = letters();
        design.loca = loca;
        let document = simple_truetype(&design, 32, "/Encoding /WinAnsiEncoding");
        let fonts = fonts_of(&document, SystemFonts::empty());
        let font = fonts.read(&font_dict(&document, "F1")).unwrap();
        for c in ['A', 'B', 'C'] {
            let code = byte(u8::try_from(c).unwrap());
            let glyph = design.glyph(c);
            assert_eq!(font.map_code(code), GlyphId::new(glyph), "{loca:?}");
            let drawn = drawn_box(&font, code).unwrap();
            assert!(same_box(drawn, rectangle(glyph)), "{loca:?} {c}: {drawn:?}");
        }
        let relocated = if loca == Loca::Descending { 3 } else { 0 };
        assert_eq!(
            codes(&document),
            vec![Code::FontGlyphRelocated; relocated],
            "{loca:?}"
        );
    }
}

/// Verifies: REQ-PDF-35, REQ-PDF-38. Technique: partition, boundary. Oracle: specification
/// (ISO 32000-2 sections 9.7.4.3, 9.7.6.2 and 9.10.2: `Identity-H` reads two
/// bytes a code, the CID its value and the glyph its number; `/W` gives the
/// CIDs it names their widths and `/DW` the others; `ToUnicode` the text, and
/// a code it does not map has none, its glyph kept).
#[test]
fn a_composite_font_reads_two_byte_codes_their_widths_and_their_text() {
    let to_unicode = b"/CIDInit /ProcSet findresource begin 12 dict begin begincmap \
        1 begincodespacerange <0000> <FFFF> endcodespacerange \
        2 beginbfchar <0001> <0041> <0002> <0042> endbfchar \
        endcmap CMapName currentdict /CMap defineresource pop end end";
    let design = letters();
    let document = composite(
        &design,
        "/Identity-H",
        "/W [1 [600 700]] /CIDToGIDMap /Identity",
        "/ToUnicode 8 0 R",
    )
    .stream(8, "", to_unicode)
    .open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert_eq!(
        codes_of(&font, b"\x00\x01\x00\x02\x00\x03"),
        [pair(1), pair(2), pair(3)]
    );
    for (value, c, width) in [(1, 'A', 600.0), (2, 'B', 700.0), (3, 'C', 1000.0)] {
        let glyph = design.glyph(c);
        assert_eq!(font.map_code(pair(value)), GlyphId::new(glyph));
        assert!(same_box(
            drawn_box(&font, pair(value)).unwrap(),
            rectangle(glyph)
        ));
        assert_eq!(font.code_advance(pair(value)), Vec2::new(width, 0.0));
        assert_eq!(font.glyph_stretch(GlyphId::new(glyph), pair(value)), 1.0);
    }
    assert_eq!(font.unicode(pair(1)), Some(char_text('A')));
    assert_eq!(font.unicode(pair(2)), Some(char_text('B')));
    assert_eq!(font.unicode(pair(3)), None);
    assert!(font.is_horizontal());
    assert_eq!(codes(&document), Vec::<Code>::new());
}

/// Verifies: REQ-PDF-37, REQ-PDF-38. Technique: state-transition. Oracle:
/// specification (an embedded encoding `CMap` and a `ToUnicode` stream are
/// read once and kept in the document's store; a font read again finds
/// them there and reads its codes, glyphs and text as the first time; a
/// code no range of the `CMap` maps shows `.notdef`).
#[test]
fn a_cmap_stream_read_once_serves_the_font_read_again() {
    let encoding = b"/CIDInit /ProcSet findresource begin 12 dict begin begincmap \
        1 begincodespacerange <00> <FF> endcodespacerange \
        1 begincidrange <41> <43> 1 endcidrange \
        endcmap CMapName currentdict /CMap defineresource pop end end";
    let to_unicode = b"/CIDInit /ProcSet findresource begin 12 dict begin begincmap \
        1 begincodespacerange <00> <FF> endcodespacerange \
        1 beginbfrange <41> <43> <0061> endbfrange \
        endcmap CMapName currentdict /CMap defineresource pop end end";
    let design = letters();
    let document = composite(
        &design,
        "9 0 R",
        "/CIDToGIDMap /Identity",
        "/ToUnicode 8 0 R",
    )
    .stream(8, "", to_unicode)
    .stream(9, "/Type /CMap", encoding)
    .open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    for read in ["first", "again"] {
        let font = fonts.read(&font_dict(&document, "F1")).unwrap();
        assert_eq!(
            codes_of(&font, b"ABC"),
            [byte(b'A'), byte(b'B'), byte(b'C')],
            "{read}"
        );
        for (code, c, text) in [(b'A', 'A', 'a'), (b'B', 'B', 'b'), (b'C', 'C', 'c')] {
            assert_eq!(
                font.map_code(byte(code)),
                GlyphId::new(design.glyph(c)),
                "{read}"
            );
            assert_eq!(font.unicode(byte(code)), Some(char_text(text)), "{read}");
        }
        // A code of the code space no range maps has no CID, and no glyph.
        assert_eq!(font.map_code(byte(b'Z')), GlyphId::NOTDEF, "{read}");
    }
    assert_eq!(codes(&document), Vec::<Code>::new());
}

/// Verifies: REQ-PDF-35. Technique: boundary. Oracle: specification (ISO
/// 32000-2 Table 115: a `/CIDToGIDMap` stream gives CID `n` the glyph of its
/// two bytes at `2n`; a CID beyond the stream has none).
#[test]
fn a_cid_to_gid_stream_gives_each_cid_its_glyph() {
    let design = letters();
    let document = composite(&design, "/Identity-H", "/CIDToGIDMap 8 0 R", "")
        .stream(8, "", &[0, 0, 0, 3, 0, 1])
        .open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert_eq!(font.map_code(pair(1)), GlyphId::new(design.glyph('C')));
    assert_eq!(font.map_code(pair(2)), GlyphId::new(design.glyph('A')));
    assert_eq!(font.map_code(pair(3)), GlyphId::NOTDEF);
}

/// A document whose `/F1` is a composite font over a TrueType program of
/// `design`, its `/CIDToGIDMap` a stream of 65,536 glyph numbers, CID `n`
/// given glyph `n` modulo 3, and the length of that stream.
fn cid_to_gid_of_every_cid(design: &Design) -> (Document, u64) {
    let map: Vec<u8> = (0..=u16::MAX)
        .flat_map(|cid| (cid % 3).to_be_bytes())
        .collect();
    let document = composite(design, "/Identity-H", "/CIDToGIDMap 8 0 R", "")
        .stream(8, "", &map)
        .open();
    (document, u64::try_from(map.len()).unwrap())
}

/// The store's key of the `/CIDToGIDMap` stream, object 8, of
/// [`cid_to_gid_of_every_cid`], read for a TrueType program.
const CID_TO_GID_KEY: Key = Key {
    kind: EntryKind::Font,
    object: 8 << 32,
    part: 3,
};

/// Verifies: REQ-PDF-16, REQ-PDF-46. Technique: state-transition. Oracle:
/// specification (decision 0254 section 1, and the budget's rule that what
/// it gives back is gone: a `/CIDToGIDMap` stream's map is read once and
/// kept in the document's store, its decode and its two-byte glyph numbers
/// held by the budget; the font read again reads it from the store; the
/// entry let go while a font holds the map gives nothing back, and the last
/// font let go gives it back). Breaker: a copy of the map handed out
/// without its reservation gives the bytes back while a font still reads
/// them, and the second assertion of the budget fails.
#[test]
fn a_cid_to_gid_map_is_kept_in_the_store_and_held_by_the_budget() {
    let design = letters();
    let (document, length) = cid_to_gid_of_every_cid(&design);
    let fonts = fonts_of(&document, SystemFonts::empty());
    let dictionary = font_dict(&document, "F1");
    let first = fonts.read(&dictionary).unwrap();
    assert_eq!(first.map_code(pair(5)), GlyphId::new(2));
    let budget = document.context().budget();
    let held = budget.drawn(Resource::Bytes);
    let again = fonts.read(&dictionary).unwrap();
    assert_eq!(again.map_code(pair(4)), GlyphId::new(1));
    assert_eq!(budget.drawn(Resource::Bytes), held);
    assert!(document.context().store().remove(&CID_TO_GID_KEY));
    assert_eq!(budget.drawn(Resource::Bytes), held);
    assert_eq!(first.map_code(pair(5)), GlyphId::new(2));
    drop((first, again));
    let given_back = held - budget.drawn(Resource::Bytes);
    // The decode, and as many bytes again for the glyph numbers.
    assert!(given_back >= 2 * length, "{given_back} of {length}");
    assert_eq!(codes(&document), Vec::<Code>::new());
}

/// The store's key of the program of [`simple_truetype`] and
/// [`composite`], object 6.
const PROGRAM_KEY: Key = Key {
    kind: EntryKind::Font,
    object: 6 << 32,
    part: 0,
};

/// Verifies: REQ-PDF-16, REQ-PDF-46. Technique: state-transition. Oracle:
/// specification (decision 0254 section 1, and the budget's rule that what
/// it gives back is gone: a font's program is kept in the document's store
/// with its bytes held by the budget; the store's eviction passes over it
/// while a font holds it, its entry let go gives nothing back, and the
/// font let go gives its bytes back). Breaker: a copy of the program
/// handed out without its reservation gives the bytes back at the entry's
/// letting go while the font still draws from them, and the assertion
/// after it fails.
#[test]
fn a_program_a_font_holds_keeps_its_bytes_held_after_its_entry_goes() {
    let design = letters();
    let program = u64::try_from(font_file(&design).len()).unwrap();
    let document = simple_truetype(&design, 4, "");
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    let a = byte(b'A');
    assert_eq!(font.map_code(a), GlyphId::new(design.glyph('A')));
    let context = document.context();
    let (budget, store) = (context.budget(), context.store());
    let held = budget.drawn(Resource::Bytes);
    assert_eq!(store.evict(u64::MAX), 0);
    assert_eq!(budget.drawn(Resource::Bytes), held);
    assert!(store.remove(&PROGRAM_KEY));
    assert_eq!(budget.drawn(Resource::Bytes), held);
    assert_ne!(drawn(&font, a).outline().elements().len(), 0);
    drop(font);
    let given_back = held - budget.drawn(Resource::Bytes);
    assert!(given_back >= program, "{given_back} of {program}");
    assert_eq!(codes(&document), Vec::<Code>::new());
}

/// The store's key of the `ToUnicode` stream of
/// [`a_cmap_a_font_holds_keeps_its_bytes_held_after_its_entry_goes`],
/// object 8, `ToUnicode` the part after the program.
const TO_UNICODE_KEY: Key = Key {
    kind: EntryKind::Font,
    object: 8 << 32,
    part: 1,
};

/// A `ToUnicode` program of `count` `bfchar` entries, codes 0 to
/// `count` - 1 in two bytes each, every one given the text `a`.
fn to_unicode_of(count: u16) -> Vec<u8> {
    let mut data = b"1 begincodespacerange <0000> <FFFF> endcodespacerange\n".to_vec();
    data.extend_from_slice(format!("{count} beginbfchar\n").as_bytes());
    for code in 0..count {
        data.extend_from_slice(format!("<{code:04X}> <0061>\n").as_bytes());
    }
    data.extend_from_slice(b"endbfchar\n");
    data
}

/// Verifies: REQ-PDF-16, REQ-PDF-46. Technique: state-transition. Oracle:
/// specification (decision 0254 section 1, and the budget's rule that what
/// it gives back is gone: a `ToUnicode` map is kept in the document's store
/// with its decode and its mappings held by the budget; its entry let go
/// while a font holds the map gives nothing back, and the font let go
/// gives the bytes back). Breaker: a copy of the map handed out without
/// its reservation gives the bytes back at the entry's letting go while
/// the font still reads its text, and the assertion after it fails.
#[test]
fn a_cmap_a_font_holds_keeps_its_bytes_held_after_its_entry_goes() {
    let to_unicode = to_unicode_of(512);
    let decode = u64::try_from(to_unicode.len()).unwrap();
    let design = letters();
    let document = composite(
        &design,
        "/Identity-H",
        "/CIDToGIDMap /Identity",
        "/ToUnicode 8 0 R",
    )
    .stream(8, "", &to_unicode)
    .open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert_eq!(font.unicode(pair(7)), Some(char_text('a')));
    let context = document.context();
    let (budget, store) = (context.budget(), context.store());
    let held = budget.drawn(Resource::Bytes);
    assert_eq!(store.evict(u64::MAX), 0);
    assert!(store.remove(&TO_UNICODE_KEY));
    assert_eq!(budget.drawn(Resource::Bytes), held);
    assert_eq!(font.unicode(pair(7)), Some(char_text('a')));
    drop(font);
    let given_back = held - budget.drawn(Resource::Bytes);
    assert!(given_back >= decode, "{given_back} of {decode}");
    assert_eq!(codes(&document), Vec::<Code>::new());
}

/// Verifies: REQ-PDF-46. Technique: boundary, fault-injection. Oracle:
/// specification (decision 0254 section 1: a `CMap` is read on the
/// document's budget; a `ToUnicode` map the budget holds the decode of but
/// not its mappings beside it is refused with the budget's own code,
/// never a panic, a broken map or a map read in part, and the font reads
/// no text by it; with room it is read whole).
#[test]
fn a_to_unicode_map_larger_than_the_budget_is_refused_by_the_budget_s_code() {
    let to_unicode = to_unicode_of(4096);
    let decode = u64::try_from(to_unicode.len()).unwrap();
    let design = letters();
    let document = composite(
        &design,
        "/Identity-H",
        "/CIDToGIDMap /Identity",
        "/ToUnicode 8 0 R",
    )
    .stream(8, "", &to_unicode)
    .open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let dictionary = font_dict(&document, "F1");
    fonts.read(&dictionary).unwrap();
    let context = document.context();
    assert!(context.store().remove(&TO_UNICODE_KEY));
    let budget = context.budget();
    let rest = budget
        .reserve(budget.available(Resource::Bytes) - decode - decode / 8)
        .expect("all but the decode's bytes and an eighth of them");
    let refused = fonts.read(&dictionary).unwrap();
    assert_eq!(refused.unicode(pair(7)), None);
    assert_eq!(refused.unicode(pair(4095)), None);
    assert_eq!(codes(&document), [Code::BudgetExhausted]);
    assert!(!context.store().remove(&TO_UNICODE_KEY));
    drop((refused, rest));
    let read = fonts.read(&dictionary).unwrap();
    assert_eq!(read.unicode(pair(4095)), Some(char_text('a')));
}

/// Verifies: REQ-PDF-46. Technique: boundary, fault-injection. Oracle:
/// specification (decision 0254 section 1: a `/CIDToGIDMap` whose decode
/// the budget holds but not its glyph numbers beside it is refused and
/// said; the font maps each CID to the glyph of its number, as without a
/// map).
#[test]
fn a_cid_to_gid_map_the_budget_cannot_hold_maps_by_identity_and_is_said() {
    let design = letters();
    let (document, length) = cid_to_gid_of_every_cid(&design);
    let fonts = fonts_of(&document, SystemFonts::empty());
    let dictionary = font_dict(&document, "F1");
    fonts.read(&dictionary).unwrap();
    let context = document.context();
    assert!(context.store().remove(&CID_TO_GID_KEY));
    let budget = context.budget();
    let rest = budget
        .reserve(budget.available(Resource::Bytes) - length - length / 4)
        .expect("all but the decode's bytes and a quarter of them");
    let refused = fonts.read(&dictionary).unwrap();
    assert_eq!(refused.map_code(pair(5)), GlyphId::new(5));
    assert_eq!(codes(&document), [Code::BudgetExhausted]);
    assert!(!context.store().remove(&CID_TO_GID_KEY));
    drop(rest);
}

/// Verifies: REQ-PDF-38. Technique: decision-table. Oracle: specification
/// (ISO 32000-2 section 9.10.2: `ToUnicode` first, a text of several
/// characters as it is, an entry of U+0000 read as none; then the glyph name;
/// a code of neither has no text).
#[test]
fn a_code_s_text_comes_from_to_unicode_then_from_its_glyph_s_name() {
    let to_unicode = b"1 begincodespacerange <00> <FF> endcodespacerange \
        3 beginbfchar <41> <0000> <42> <0416> <44> <00660066> endbfchar";
    let document = Pdf::with_font(
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding \
         /ToUnicode 5 0 R >>",
    )
    .stream(5, "", to_unicode)
    .open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert_eq!(font.unicode(byte(0x41)), Some(char_text('A')));
    assert_eq!(font.unicode(byte(0x42)), Some(char_text('\u{416}')));
    assert_eq!(font.unicode(byte(0x43)), Some(char_text('C')));
    assert_eq!(
        font.unicode(byte(0x44)),
        Some(BfString::String("ff".to_owned()))
    );
    // WinAnsiEncoding leaves 0x10 unnamed; its unused codes above octal
    // 40 are the bullet (ISO 32000-2 Table D.2, note 5).
    assert_eq!(font.unicode(byte(0x10)), None);
    assert_eq!(font.unicode(byte(0x81)), Some(char_text('\u{2022}')));
    // A composite font of no ToUnicode: its program's glyph names.
    let design = Design::new("Test Face", &['A', '\u{416}']).with_glyph_names();
    let document = composite(&design, "/Identity-H", "", "").open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    let zhe = pair(design.glyph('\u{416}'));
    assert_eq!(font.unicode(zhe), Some(char_text('\u{416}')));
    assert_eq!(font.unicode(pair(1)), Some(char_text('A')));
}

/// Verifies: REQ-PDF-38, REQ-PDF-36. Technique: partition. Oracle: specification
/// (Adobe-Japan1's CIDs 1 to 95 are ASCII from the space on, and a font of
/// the collection without `ToUnicode` reads its text from the collection's
/// UCS-2 `CMap`).
#[test]
fn a_cid_font_of_a_known_collection_reads_its_text_from_the_collection_s_ucs2_cmap() {
    let document = japanese("/Identity-H");
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert_eq!(font.unicode(pair(1)), Some(char_text(' ')));
    assert_eq!(font.unicode(pair(34)), Some(char_text('A')));
    assert_ne!(font.map_code(pair(34)), GlyphId::NOTDEF);
    assert!(drawn_box(&font, pair(34)).is_some());
    assert_eq!(font.code_advance(pair(34)), Vec2::new(1000.0, 0.0));
    assert_eq!(codes(&document), [Code::FontSubstituted]);
}

/// Verifies: REQ-PDF-35, REQ-PDF-36. Technique: partition, boundary. Oracle: specification
/// (`90ms-RKSJ-H`'s code space: a byte below 0x80 is a code of one byte, 0x81
/// to 0x9F begins one of two; 0x82A0 is the hiragana A).
#[test]
fn a_predefined_cmap_reads_codes_of_each_length_its_code_space_gives() {
    let document = japanese("/90ms-RKSJ-H");
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert_eq!(codes_of(&font, b"A\x82\xA0"), [byte(b'A'), pair(0x82A0)]);
    assert_eq!(text_of(&font, b"A\x82\xA0"), "A\u{3042}");
}

/// Verifies: REQ-PDF-35, REQ-PDF-38. Technique: decision-table. Oracle: specification
/// (a simple TrueType font S22PDF wrote -- not embedded, its name one of the
/// GBK names, its descriptor's `/FontName` a string -- is a font of code page
/// 936: `GBK-EUC-H` reads its strings, Adobe-GB1 gives its text; under
/// another name its codes are single bytes).
#[test]
fn a_truetype_font_s22pdf_wrote_reads_its_strings_as_gbk() {
    let font = |name: &str| {
        format!(
            "<< /Type /Font /Subtype /TrueType /BaseFont /{name} /Encoding /WinAnsiEncoding \
             /FontDescriptor << /Type /FontDescriptor /FontName <CBCECCE5> /Flags 4 \
             /MissingWidth 1000 /FontBBox [0 -200 1000 1000] /ItalicAngle 0 /Ascent 1000 \
             /Descent -200 /CapHeight 1000 /StemV 100 >> >>"
        )
    };
    let document = Pdf::page("/F1 4 0 R /F2 5 0 R")
        .object(4, &font("#CB#CE#CC#E5"))
        .object(5, &font("SimSun"))
        .open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let gbk = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert_eq!(codes_of(&gbk, b"\xB1\xEAA"), [pair(0xB1EA), byte(b'A')]);
    assert_eq!(text_of(&gbk, b"\xB1\xEAA"), "\u{6807}A");
    assert_eq!(gbk.code_advance(pair(0xB1EA)), Vec2::new(1000.0, 0.0));
    let simple = fonts.read(&font_dict(&document, "F2")).unwrap();
    assert_eq!(codes_of(&simple, b"\xB1\xEA"), [byte(0xB1), byte(0xEA)]);
}

/// Verifies: REQ-PDF-37. Technique: decision-table. Oracle: specification (a
/// `ToUnicode` that cannot be read is said and the font read without it; a
/// composite font whose encoding cannot be read -- a broken program, a name
/// of no predefined `CMap` -- is said and not read).
#[test]
fn a_cmap_that_cannot_be_read_is_said_and_its_font_read_as_far_as_it_can_be() {
    let broken = b"1 beginbfchar <41> 7 endbfchar";
    let helvetica = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica \
                     /Encoding /WinAnsiEncoding /ToUnicode 8 0 R >>";
    let document = Pdf::with_font(helvetica).stream(8, "", broken).open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert_eq!(font.unicode(byte(b'A')), Some(char_text('A')));
    assert_eq!(codes(&document), [Code::CMapBroken]);
    let unknown = helvetica.replace("8 0 R", "/No-Such-Map");
    let document = Pdf::with_font(&unknown).open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    assert!(fonts.read(&font_dict(&document, "F1")).is_some());
    assert_eq!(codes(&document), [Code::CMapUnknown]);
    let design = letters();
    let document = composite(&design, "8 0 R", "", "")
        .stream(8, "", broken)
        .open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    assert!(fonts.read(&font_dict(&document, "F1")).is_none());
    assert_eq!(codes(&document), [Code::CMapBroken]);
    let document = composite(&design, "/No-Such-H", "", "").open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    assert!(fonts.read(&font_dict(&document, "F1")).is_none());
    assert_eq!(codes(&document), [Code::CMapUnknown]);
}

/// Verifies: REQ-PDF-46. Technique: partition. Oracle: specification (ISO
/// 32000-2 Table 108: a dictionary of no font type, or of none, is said and
/// gives no font, as a composite font of no encoding (Table 119) or of no
/// CIDFont is; `/OpenType` naming a simple font is read as TrueType, as
/// viewers read it, its program in `/FontFile2` or `/FontFile3`, Table
/// 124).
#[test]
fn a_dictionary_of_no_font_type_is_said_and_gives_no_font() {
    for entries in ["/Subtype /Type42", ""] {
        let document =
            Pdf::with_font(&format!("<< /Type /Font {entries} /BaseFont /Helvetica >>")).open();
        let fonts = fonts_of(&document, SystemFonts::empty());
        assert!(
            fonts.read(&font_dict(&document, "F1")).is_none(),
            "{entries}"
        );
        assert_eq!(codes(&document), [Code::FontTypeUnknown], "{entries}");
    }
    // A composite font of no encoding, and one of no CIDFont.
    for (entries, code) in [
        ("/DescendantFonts []", Code::CMapUnknown),
        ("/Encoding /Identity-H", Code::FontTypeUnknown),
        (
            "/Encoding /Identity-H /DescendantFonts []",
            Code::FontTypeUnknown,
        ),
    ] {
        let document = Pdf::with_font(&format!(
            "<< /Type /Font /Subtype /Type0 /BaseFont /TestFace {entries} >>"
        ))
        .open();
        let fonts = fonts_of(&document, SystemFonts::empty());
        assert!(
            fonts.read(&font_dict(&document, "F1")).is_none(),
            "{entries}"
        );
        assert_eq!(codes(&document), [code], "{entries}");
    }
    // `/OpenType` naming a simple font, its program in `/FontFile2` or in
    // `/FontFile3` (Table 124).
    for key in ["/FontFile2", "/FontFile3"] {
        let design = letters();
        let document = Pdf::with_font(
            "<< /Type /Font /Subtype /OpenType /BaseFont /TestFace /Encoding /WinAnsiEncoding \
             /FontDescriptor 5 0 R >>",
        )
        .object(5, &descriptor("TestFace", 32, &format!("{key} 6 0 R")))
        .stream(6, "", &font_file(&design))
        .open();
        let fonts = fonts_of(&document, SystemFonts::empty());
        let font = fonts.read(&font_dict(&document, "F1")).unwrap();
        assert_eq!(
            font.map_code(byte(b'A')),
            GlyphId::new(design.glyph('A')),
            "{key}"
        );
        assert_eq!(codes(&document), Vec::<Code>::new(), "{key}");
    }
}

/// `pdf` with object `number` a simple TrueType font named `name`, not
/// embedded, its dictionary ending in `entries`, and object `number + 1`
/// its descriptor of the flags `flags` and the italic angle `angle`.
fn not_embedded(pdf: Pdf, number: u32, name: &str, style: (u32, i32), entries: &str) -> Pdf {
    let (flags, angle) = style;
    let descriptor = number + 1;
    pdf.object(
        number,
        &format!(
            "<< /Type /Font /Subtype /TrueType /BaseFont /{name} \
             /FontDescriptor {descriptor} 0 R {entries} >>"
        ),
    )
    .object(
        descriptor,
        &format!(
            "<< /Type /FontDescriptor /FontName /{name} /Flags {flags} \
             /FontBBox [0 -200 1000 800] /ItalicAngle {angle} /Ascent 800 /Descent -200 \
             /CapHeight 700 /StemV 80 >>"
        ),
    )
}

/// Verifies: REQ-PDF-41, REQ-PDF-42. Technique: partition. Oracle: specification
/// (a font neither embedded nor standard is drawn from the machine's face of
/// its script, each glyph scaled so that its advance equals the font's
/// `/Widths` entry; the substitution is said).
#[test]
fn a_font_not_embedded_is_drawn_from_a_face_of_its_script_at_its_widths() {
    let face = latin();
    let (_directory, system) = machine(&[&face]);
    let document = not_embedded(
        Pdf::page("/F1 4 0 R"),
        4,
        "Garamond",
        SERIF,
        "/Encoding /WinAnsiEncoding /FirstChar 65 /LastChar 66 /Widths [650 400]",
    )
    .open();
    let fonts = fonts_of(&document, system);
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    for (c, width) in [('A', 650.0), ('B', 400.0)] {
        let code = byte(u8::try_from(c).unwrap());
        let glyph = face.glyph(c);
        assert_eq!(font.map_code(code), GlyphId::new(glyph));
        assert!(same_box(drawn_box(&font, code).unwrap(), rectangle(glyph)));
        assert_eq!(font.code_advance(code), Vec2::new(width, 0.0));
        let stretch = font.glyph_stretch(GlyphId::new(glyph), code);
        assert!((stretch - width / 500.0).abs() < 1e-6, "{c}: {stretch}");
        assert!(drawn(&font, code).synthesis().is_none());
    }
    assert_eq!(font.unicode(byte(b'A')), Some(char_text('A')));
    assert_eq!(codes(&document), [Code::FontSubstituted]);
}

/// Verifies: REQ-PDF-42, REQ-PDF-41. Technique: partition. Oracle: specification
/// (the script a font is drawn in is that of the codes it shows -- here two
/// Cyrillic letters by their glyph names -- not that of the codes its base
/// encoding names and its `/Widths` never reach).
#[test]
fn a_font_not_embedded_takes_the_face_of_the_script_its_codes_show() {
    let cyrillic = Design::new(
        "Test Cyrillic",
        &['\u{410}', '\u{411}', '\u{416}', '\u{44F}'],
    );
    let (_directory, system) = machine(&[&latin(), &cyrillic]);
    let document = not_embedded(
        Pdf::page("/F1 4 0 R"),
        4,
        "Garamond",
        SERIF,
        "/Encoding << /Type /Encoding /BaseEncoding /WinAnsiEncoding \
         /Differences [192 /afii10017 /afii10018] >> \
         /FirstChar 192 /LastChar 193 /Widths [600 700]",
    )
    .open();
    let fonts = fonts_of(&document, system);
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    for (value, c, width) in [(192, '\u{410}', 600.0), (193, '\u{411}', 700.0)] {
        let code = byte(value);
        let glyph = cyrillic.glyph(c);
        assert_eq!(font.unicode(code), Some(char_text(c)));
        assert_eq!(font.map_code(code), GlyphId::new(glyph), "{c}");
        assert!(same_box(drawn_box(&font, code).unwrap(), rectangle(glyph)));
        let stretch = font.glyph_stretch(GlyphId::new(glyph), code);
        assert!((stretch - width / 500.0).abs() < 1e-6, "{c}: {stretch}");
    }
    assert_eq!(codes(&document), [Code::FontSubstituted]);
}

/// Verifies: REQ-PDF-43. Technique: partition. Oracle: specification
/// (decision 0254 section 5: a face lighter than the font it stands for is
/// stroked by [`EMBOLDENING_PER_300`] for each three hundred of weight, an
/// upright one sheared by [`OBLIQUE_SHEAR`]; a face of the font's style is
/// drawn as it is).
#[test]
fn a_substitute_lighter_or_more_upright_than_its_font_is_emboldened_or_sheared() {
    let face = latin();
    let (_directory, system) = machine(&[&face]);
    let pdf = Pdf::page("/F1 4 0 R /F2 6 0 R /F3 8 0 R");
    let pdf = not_embedded(pdf, 4, "Garamond-Bold", SERIF, "");
    let pdf = not_embedded(pdf, 6, "Garamond-Italic", (34, -12), "");
    let document = not_embedded(pdf, 8, "Garamond", SERIF, "").open();
    let fonts = fonts_of(&document, system);
    let a = byte(b'A');
    let synthesis = |name: &str| {
        let font = fonts.read(&font_dict(&document, name)).unwrap();
        assert_eq!(font.map_code(a), GlyphId::new(face.glyph('A')), "{name}");
        drawn(&font, a).synthesis()
    };
    let bold = synthesis("F1");
    assert!((bold.embolden - EMBOLDENING_PER_300).abs() < 1e-4);
    assert_eq!(bold.shear, 0.0);
    let italic = synthesis("F2");
    assert_eq!(italic.embolden, 0.0);
    assert_eq!(italic.shear, OBLIQUE_SHEAR);
    assert!(synthesis("F3").is_none());
}

/// Verifies: REQ-PDF-42. Technique: partition. Oracle: specification
/// (decision 0254 section 5: where no face of the machine covers the font's
/// script, the font is drawn from the standard face nearest its descriptor --
/// Times for serifs -- and the substitution is said).
#[test]
fn a_font_not_embedded_and_of_no_machine_face_is_drawn_from_a_standard_face() {
    let document = not_embedded(
        Pdf::page("/F1 4 0 R"),
        4,
        "Garamond",
        SERIF,
        "/Encoding /WinAnsiEncoding",
    )
    .open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    let a = byte(b'A');
    assert_ne!(font.map_code(a), GlyphId::NOTDEF);
    assert!(drawn_box(&font, a).is_some());
    // Times-Roman's A: 722 wide.
    assert_eq!(font.code_advance(a), Vec2::new(722.0, 0.0));
    assert_eq!(codes(&document), [Code::FontSubstituted]);
    let standard = standard_fonts().standard(StandardFont::TimesRoman);
    let times = drawn_box(&standard, a).unwrap();
    assert!(same_box(drawn_box(&font, a).unwrap(), times));
}

/// The store's key of the `place`th face of the machine's fonts.
fn machine_face_key(place: u64) -> Key {
    Key {
        kind: EntryKind::SystemFace,
        object: place,
        part: 0,
    }
}

/// A Garamond of serifs the document does not embed, its descriptor
/// written into its dictionary, so that the font is read without another
/// object.
const GARAMOND_DIRECT: &str = "<< /Type /Font /Subtype /TrueType /BaseFont /Garamond \
     /Encoding /WinAnsiEncoding /FontDescriptor << /Type /FontDescriptor /FontName /Garamond \
     /Flags 34 /FontBBox [0 -200 1000 800] /ItalicAngle 0 /Ascent 800 /Descent -200 \
     /CapHeight 700 /StemV 80 >> >>";

/// Verifies: REQ-PDF-16, REQ-PDF-46, REQ-PDF-42. Technique: state-transition. Oracle:
/// specification (decision 0254 section 1: the file of the machine's face
/// a substitute is drawn from is read into the document's store once, its
/// bytes held by the document's budget until the entry and every font
/// drawn from it are let go; every font of the document drawn from the
/// face shares the one program).
#[test]
fn a_machine_face_is_read_into_the_document_s_store_once_and_paid_from_its_budget() {
    let face = latin();
    let length = u64::try_from(font_file(&face).len()).unwrap();
    let (_directory, system) = machine(&[&face]);
    let pdf = not_embedded(Pdf::page("/F1 4 0 R /F2 6 0 R"), 4, "Garamond", SERIF, "");
    let document = not_embedded(pdf, 6, "Garamond-Italic", (34, -12), "").open();
    let fonts = fonts_of(&document, system);
    let a = byte(b'A');
    let first = fonts.read(&font_dict(&document, "F1")).unwrap();
    let second = fonts.read(&font_dict(&document, "F2")).unwrap();
    assert_eq!(first.map_code(a), GlyphId::new(face.glyph('A')));
    assert_eq!(drawn(&first, a).identity(), drawn(&second, a).identity());
    let budget = document.context().budget();
    let held = budget.drawn(Resource::Bytes);
    assert!(document.context().store().remove(&machine_face_key(0)));
    assert_eq!(budget.drawn(Resource::Bytes), held);
    drop((first, second));
    let given_back = held - budget.drawn(Resource::Bytes);
    assert!(given_back >= length, "{given_back} of {length}");
    assert!(!document.context().store().remove(&machine_face_key(1)));
}

/// Verifies: REQ-PDF-46, REQ-PDF-42. Technique: state-transition,
/// fault-injection. Oracle: specification (decision 0254 section 1: where
/// the document's budget cannot hold the face's file even after its store
/// gave back what it holds, the font is drawn from its standard face and
/// the refusal is said; with room, from the machine's face).
#[test]
fn a_machine_face_the_budget_cannot_hold_leaves_the_font_to_its_standard_face() {
    // A face of Basic Latin and Latin-1 to Latin Extended-A, so that its
    // file is larger than all the store holds besides it.
    let letters: Vec<char> = ('A'..='Z')
        .chain('a'..='z')
        .chain('\u{C0}'..='\u{17F}')
        .collect();
    let face = Design::new("Test Latin", &letters);
    let length = u64::try_from(font_file(&face).len()).unwrap();
    let (_directory, system) = machine(&[&face]);
    let document = Pdf::with_font(GARAMOND_DIRECT).open();
    let fonts = fonts_of(&document, system);
    let dictionary = font_dict(&document, "F1");
    let a = byte(b'A');
    let glyph = face.glyph('A');
    let drawn_from_machine = |font: &Font<'_>| {
        font.map_code(a) == GlyphId::new(glyph)
            && same_box(drawn_box(font, a).unwrap(), rectangle(glyph))
    };
    assert!(drawn_from_machine(&fonts.read(&dictionary).unwrap()));
    let context = document.context();
    assert!(context.store().remove(&machine_face_key(0)));
    let besides = context.store().bytes();
    assert!(besides < length, "{besides} beside a face of {length}");
    let budget = context.budget();
    let rest = budget
        .reserve(budget.available(Resource::Bytes))
        .expect("the rest of the budget");
    let refused = fonts.read(&dictionary).unwrap();
    // Said of the font's object, beside any read the store's eviction
    // left to the budget.
    let refusal = (Code::BudgetExhausted, Some(ObjectIdentifier::new(4, 0)));
    let said: Vec<_> = context
        .diagnostics()
        .kept()
        .into_iter()
        .map(|diagnostic| (diagnostic.code, diagnostic.object))
        .collect();
    assert!(said.contains(&refusal), "{said:?}");
    // A standard face draws it: which one, the budget's refusal of the
    // rest of the font's reads decides.
    assert!(!drawn_from_machine(&refused));
    let standard = standard_fonts();
    let identity = drawn(&refused, a).identity();
    assert!(
        StandardFont::ALL
            .into_iter()
            .any(|font| drawn(&standard.standard(font), a).identity() == identity)
    );
    assert!(!context.store().remove(&machine_face_key(0)));
    drop(rest);
    assert!(drawn_from_machine(&fonts.read(&dictionary).unwrap()));
    assert!(context.store().remove(&machine_face_key(0)));
}

/// Verifies: REQ-PDF-46, REQ-PDF-42, REQ-PDF-213. Technique: partition,
/// fault-injection. Oracle: specification (decision 0254 section 5: a face
/// whose file is gone, cannot be read -- a directory now stands in its
/// place --, or holds no font any more, since the index read it draws
/// nothing; the font is drawn from its standard face, nothing is kept, and
/// the unreadable face is said with its cause).
#[test]
fn a_machine_face_whose_file_is_gone_or_changed_leaves_the_font_to_its_standard_face() {
    let a = byte(b'A');
    let times = drawn_box(&standard_fonts().standard(StandardFont::TimesRoman), a).unwrap();
    for (change, cause) in [
        ("gone", "its file cannot be opened"),
        ("a directory", "its file cannot be read"),
        ("changed", "its bytes are no SFNT, CFF or Type 1 program"),
    ] {
        let (directory, system) = machine(&[&latin()]);
        assert_eq!(system.faces(), 1, "{change}");
        let file = directory.path().join("0.ttf");
        match change {
            "gone" => std::fs::remove_file(&file).unwrap(),
            "a directory" => {
                std::fs::remove_file(&file).unwrap();
                std::fs::create_dir(&file).unwrap();
                // An entry, so that the directory's length is more than
                // none on every file system, and its bytes are asked for.
                std::fs::write(file.join("entry"), b"").unwrap();
            }
            _ => std::fs::write(&file, b"no font any more").unwrap(),
        }
        let document = Pdf::with_font(GARAMOND_DIRECT).open();
        let fonts = fonts_of(&document, system);
        let font = fonts.read(&font_dict(&document, "F1")).unwrap();
        assert!(same_box(drawn_box(&font, a).unwrap(), times), "{change}");
        assert_eq!(
            causes(&document),
            [
                (Code::FontSubstituted, None),
                (Code::FontFaceUnreadable, Some(cause))
            ],
            "{change}"
        );
        assert!(!document.context().store().remove(&machine_face_key(0)));
    }
}

/// Verifies: REQ-PDF-47. Technique: partition. Oracle: specification (ISO
/// 32000-2 section 9.6.4: a code's glyph is the procedure `/CharProcs` gives
/// its encoding's name, its width `/Widths` through `/FontMatrix`, unscaled,
/// written horizontally from the text position; a name `/CharProcs` lacks,
/// or gives no stream, draws nothing).
#[test]
fn a_type3_glyph_is_the_procedure_of_its_encoding_s_name() {
    let document = Pdf::with_font(
        "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 500 500] \
         /FontMatrix [0.002 0 0 0.002 0 0] /CharProcs << /b 6 0 R /a 5 0 R /c 7 >> \
         /Encoding << /Type /Encoding /Differences [65 /a /b /c] >> \
         /FirstChar 65 /LastChar 66 /Widths [250 300] /Resources << /ProcSet [/PDF] >> >>",
    )
    .stream(5, "", b"250 0 d0 0 0 m 100 0 l 100 100 l f")
    .stream(6, "", b"300 0 d0 0 0 m 200 0 l 200 100 l f")
    .open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert_eq!(codes_of(&font, b"AB"), [byte(b'A'), byte(b'B')]);
    for (value, number, glyph, c, advance) in
        [(b'A', 5, 1, 'a', 500.0_f32), (b'B', 6, 2, 'b', 600.0)]
    {
        let code = byte(value);
        assert_eq!(font.map_code(code), GlyphId::new(glyph));
        // The matrix's 0.002 may be read as a 32-bit real.
        let moved = font.code_advance(code);
        assert!((moved.x - f64::from(advance)).abs() < 1e-3);
        assert_eq!(moved.y, 0.0);
        assert_eq!(font.glyph_stretch(GlyphId::new(glyph), code), 1.0);
        assert_eq!(font.origin_displacement(code), Vec2::ZERO);
        let FontGlyph::Type3(drawn) = font.glyph(GlyphId::new(glyph), code) else {
            panic!("a Type 3 font's glyph is a procedure");
        };
        assert_eq!(
            drawn.procedure().and_then(Stream::object_identifier),
            Some(ObjectIdentifier::new(number, 0))
        );
        assert_eq!(drawn.unicode(), Some(char_text(c)));
        assert_eq!(drawn.glyph_id(), GlyphId::new(glyph));
        assert_eq!(drawn.code(), u32::from(value));
        assert!((drawn.advance_width() - advance).abs() < 1e-3);
        assert_eq!(drawn.identity(), Some((4 << 32, glyph)));
        let matrix = drawn.font().matrix().as_coeffs();
        let expected = Affine::new([0.002, 0.0, 0.0, 0.002, 0.0, 0.0]).as_coeffs();
        assert!(
            matrix
                .iter()
                .zip(expected)
                .all(|(a, b)| (a - b).abs() < 1e-9)
        );
        assert!(drawn.font().resources().is_some());
    }
    let c = byte(b'C');
    assert_eq!(font.map_code(c), GlyphId::NOTDEF);
    let FontGlyph::Type3(none) = font.glyph(GlyphId::NOTDEF, c) else {
        panic!("a Type 3 font's glyph is a procedure");
    };
    assert!(none.procedure().is_none());
    assert_eq!(font.unicode(c), Some(char_text('c')));
    assert!(font.is_horizontal());
    assert_eq!(codes(&document), Vec::<Code>::new());
}

/// Verifies: REQ-PDF-48. Technique: partition, boundary. Oracle: specification
/// (ISO 32000-2 section 9.7.4.3: in vertical writing a CID `/W2` names
/// advances by its `w1y` and its origin lies at `(-vx, -vy)`; one it does not
/// name advances by `/DW2`'s second number, its origin at half its horizontal
/// width and `/DW2`'s first; horizontal writing has no displacement).
#[test]
fn a_vertical_font_advances_and_displaces_each_glyph_by_w2_or_dw2() {
    let design = letters();
    let entries = "/W [2 [500]] /W2 [1 [-900 300 800]] /DW2 [800 -1100]";
    let document = composite(&design, "/Identity-V", entries, "").open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert!(!font.is_horizontal());
    let rows = [
        (1, (0.0, -900.0), (-300.0, -800.0)),
        (2, (0.0, -1100.0), (-250.0, -800.0)),
        (3, (0.0, -1100.0), (-500.0, -800.0)),
    ];
    for (value, (ax, ay), (dx, dy)) in rows {
        assert_eq!(font.code_advance(pair(value)), Vec2::new(ax, ay), "{value}");
        assert_eq!(
            font.origin_displacement(pair(value)),
            Vec2::new(dx, dy),
            "{value}"
        );
    }
    let document = composite(&design, "/Identity-H", entries, "").open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert!(font.is_horizontal());
    assert_eq!(font.code_advance(pair(2)), Vec2::new(500.0, 0.0));
    assert_eq!(font.origin_displacement(pair(1)), Vec2::ZERO);
}

/// The programs a property draws: bytes of no font, bytes after a font's
/// first bytes, and a test face with some of its bytes changed or cut.
fn programs() -> impl Strategy<Value = Vec<u8>> {
    let face = font_file(&Design::new("Test Face", &['A', 'B', '\u{416}']).with_glyph_names());
    let changed = face.clone();
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..512),
        (
            prop_oneof![
                Just(b"\x00\x01\x00\x00".to_vec()),
                Just(b"OTTO".to_vec()),
                Just(b"true".to_vec()),
                Just(b"%!PS-AdobeFont-1.0: Test\n".to_vec()),
                Just(b"\x01\x00\x04\x02".to_vec()),
            ],
            proptest::collection::vec(any::<u8>(), 0..512),
        )
            .prop_map(|(head, rest)| [head, rest].concat()),
        proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8).prop_map(
            move |changes| {
                let mut bytes = changed.clone();
                for (at, value) in changes {
                    let at = at.index(bytes.len());
                    bytes[at] = value;
                }
                bytes
            }
        ),
        any::<prop::sample::Index>().prop_map(move |cut| face[..cut.index(face.len())].to_vec()),
    ]
}

/// The `CMap` programs a property draws: bytes of no program, and
/// sections of one -- code spaces of one byte and of several lengths, CID
/// ranges and characters, `.notdef` ranges, a writing mode -- in any order
/// among bytes of none.
fn encoding_cmaps() -> impl Strategy<Value = Vec<u8>> {
    let sections = prop_oneof![
        Just(b"1 begincodespacerange <00> <FF> endcodespacerange ".to_vec()),
        Just(b"2 begincodespacerange <0000> <7FFF> <8000> <FFFFFF> endcodespacerange ".to_vec()),
        Just(b"1 begincidrange <0000> <FFFF> 1 endcidrange ".to_vec()),
        Just(b"1 begincidchar <41> 7 endcidchar ".to_vec()),
        Just(b"1 beginnotdefrange <00> <1F> 1 endnotdefrange ".to_vec()),
        Just(b"/WMode 1 def ".to_vec()),
        proptest::collection::vec(any::<u8>(), 0..8),
    ];
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..256),
        proptest::collection::vec(sections, 0..6).prop_map(|parts| parts.concat()),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PDF-46. Technique: property. Oracle: invariant (any
    /// bytes as a simple or a composite font's embedded program, of any kind
    /// its descriptor names, are read without a panic, every code read is of
    /// one to four bytes, and every glyph, advance and text of it is given).
    #[test]
    fn any_bytes_as_an_embedded_program_are_read_without_a_panic(
        subtype in prop_oneof![Just("Type1"), Just("TrueType"), Just("Type0")],
        key in prop_oneof![Just("FontFile"), Just("FontFile2"), Just("FontFile3")],
        program in programs(),
        text in proptest::collection::vec(any::<u8>(), 0..16),
    ) {
        let file = format!("/{key} 6 0 R");
        let pdf = if subtype == "Type0" {
            Pdf::with_font(
                "<< /Type /Font /Subtype /Type0 /BaseFont /Any /Encoding /Identity-H \
                 /DescendantFonts [7 0 R] >>",
            )
            .object(
                7,
                "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /Any /CIDSystemInfo \
                 << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> \
                 /FontDescriptor 5 0 R /W [0 [500 600]] /CIDToGIDMap /Identity >>",
            )
        } else {
            Pdf::with_font(&format!(
                "<< /Type /Font /Subtype /{subtype} /BaseFont /Any /FirstChar 0 /LastChar 1 \
                 /Widths [500 600] /FontDescriptor 5 0 R >>"
            ))
        };
        let document = pdf
            .object(5, &descriptor("Any", 4, &file))
            .stream(6, "/Subtype /OpenType", &program)
            .open();
        let fonts = fonts_of(&document, SystemFonts::empty());
        if let Some(font) = fonts.read(&font_dict(&document, "F1")) {
            for code in codes_of(&font, &text) {
                prop_assert!((1..=4).contains(&code.length));
                let glyph = font.map_code(code);
                let _ = font.glyph_stretch(glyph, code);
                let _ = font.code_advance(code);
                let _ = font.origin_displacement(code);
                let _ = font.unicode(code);
                if let FontGlyph::Outline(drawn) = font.glyph(glyph, code) {
                    let _ = drawn.outline();
                    let _ = drawn.advance_width();
                    let _ = drawn.unicode();
                }
            }
        }
    }

    /// Verifies: REQ-PDF-46, REQ-PDF-37. Technique: property. Oracle: invariant
    /// (any bytes as a composite font's embedded `CMap` and as its strings
    /// are read without a panic, every code of one to four bytes, or the font
    /// refused).
    #[test]
    fn any_bytes_as_a_composite_font_s_cmap_are_read_without_a_panic(
        cmap in encoding_cmaps(),
        text in proptest::collection::vec(any::<u8>(), 0..16),
    ) {
        let document = composite(&letters(), "8 0 R", "", "")
            .stream(8, "", &cmap)
            .open();
        let fonts = fonts_of(&document, SystemFonts::empty());
        if let Some(font) = fonts.read(&font_dict(&document, "F1")) {
            for code in codes_of(&font, &text) {
                prop_assert!((1..=4).contains(&code.length));
                let _ = font.map_code(code);
                let _ = font.code_advance(code);
                let _ = font.origin_displacement(code);
                let _ = font.unicode(code);
            }
        }
    }
}

/// Verifies: REQ-PDF-42. Technique: partition. Oracle: specification (a font
/// not embedded is drawn from the face of its script whatever other faces the
/// machine has; the script sample of each alphabetic script).
#[test]
fn a_composite_font_not_embedded_takes_the_face_of_its_text_s_script() {
    let greek = Design::new("Test Greek", Script::Greek.samples());
    let (_directory, system) = machine(&[&latin(), &greek]);
    let to_unicode = b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
        2 beginbfchar <0001> <0391> <0002> <03C9> endbfchar";
    let document = Pdf::with_font(
        "<< /Type /Font /Subtype /Type0 /BaseFont /Palatino /Encoding /Identity-H \
         /DescendantFonts [7 0 R] /ToUnicode 8 0 R >>",
    )
    .object(5, &descriptor("Palatino", 34, ""))
    .object(
        7,
        "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /Palatino /CIDSystemInfo \
         << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor 5 0 R \
         /W [1 [600 600]] >>",
    )
    .stream(8, "", to_unicode)
    .open();
    let fonts = fonts_of(&document, system);
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    for (value, c) in [(1, '\u{391}'), (2, '\u{3C9}')] {
        let glyph = greek.glyph(c);
        assert_eq!(font.map_code(pair(value)), GlyphId::new(glyph));
        assert!(same_box(
            drawn_box(&font, pair(value)).unwrap(),
            rectangle(glyph)
        ));
        let stretch = font.glyph_stretch(GlyphId::new(glyph), pair(value));
        assert!((stretch - 1.2).abs() < 1e-6, "{stretch}");
    }
    assert_eq!(codes(&document), [Code::FontSubstituted]);
}

/// A document whose `/F1` is a Type 0 font of `encoding` named `name`,
/// over a CIDFont of the Identity collection, object 7, that embeds no
/// program and ends in `cid_font`; the Type 0 font's dictionary ends in
/// `entries`, its descriptor of the flags `flags`. Objects from 8 on are
/// the test's.
fn cid_font_not_embedded(name: &str, flags: u32, cid_font: &str, entries: &str) -> Pdf {
    Pdf::with_font(&format!(
        "<< /Type /Font /Subtype /Type0 /BaseFont /{name} /Encoding /Identity-H \
         /DescendantFonts [7 0 R] {entries} >>"
    ))
    .object(5, &descriptor(name, flags, ""))
    .object(
        7,
        &format!(
            "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /{name} /CIDSystemInfo \
             << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> \
             /FontDescriptor 5 0 R {cid_font} >>"
        ),
    )
}

/// Verifies: REQ-PDF-40, REQ-PDF-41, REQ-PDF-213. Technique: partition.
/// Oracle: specification (a CIDFont not embedded and named for a standard
/// font is drawn from the face, its glyphs those of its text's characters;
/// a code of no text draws the face's `.notdef`, which draws nothing, said
/// -- never the face's glyph of the CID's number: CIDs 36 and 68 are `A` and
/// `a` in Arial's glyph order, and `OE` and `ae` in the Foxit face's
/// charset).
#[test]
fn a_composite_font_named_for_a_standard_font_draws_no_glyph_of_a_cid_s_number() {
    let document = cid_font_not_embedded("Helvetica", 32, "", "").open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    let helvetica = standard_fonts().standard(StandardFont::Helvetica);
    for cid in [36, 68] {
        let code = pair(cid);
        assert_eq!(font.map_code(code), GlyphId::NOTDEF);
        let FontGlyph::Outline(face) = helvetica.glyph(GlyphId::new(cid), byte(0)) else {
            panic!("a standard font draws an outline");
        };
        let glyph = drawn(&font, code);
        assert_ne!(face.outline(), BezPath::new(), "{cid}");
        assert_eq!(glyph.outline(), BezPath::new(), "{cid}");
        assert_eq!(glyph.identity(), face.identity(), "{cid}");
        assert!(glyph.synthesis().is_none());
    }
    let FontGlyph::Outline(notdef) = font.glyph(GlyphId::NOTDEF, pair(0)) else {
        panic!("a composite font draws an outline");
    };
    assert_eq!(notdef.outline(), BezPath::new());
    assert_eq!(codes(&document), [Code::FontCodeUnmapped]);
}

/// Verifies: REQ-PDF-41, REQ-PDF-38. Technique: partition. Oracle:
/// specification (a CIDFont not embedded is drawn from the machine's face of
/// the script its text's first letters show; a code of one character draws
/// that character's glyph, a code of several the face's hidden `.notdef`,
/// said -- never the glyph its CID numbers, another face's; each
/// glyph tells its number, code, text, advance and program, the program one
/// for the font, and the substitute's `.notdef` draws nothing).
#[test]
fn a_composite_substitute_draws_a_code_by_its_character_and_one_of_several_by_its_cid() {
    let face = latin();
    let (_directory, system) = machine(&[&face]);
    let to_unicode = b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
        2 beginbfchar <0001> <0041> <0002> <007A007A> endbfchar";
    let document = cid_font_not_embedded("TestFace", 32, "/W [1 [600 650]]", "/ToUnicode 8 0 R")
        .stream(8, "", to_unicode)
        .open();
    let fonts = fonts_of(&document, system);
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert_eq!(font.map_code(pair(1)), GlyphId::new(face.glyph('A')));
    assert_eq!(font.map_code(pair(2)), GlyphId::NOTDEF);
    assert_eq!(
        font.unicode(pair(2)),
        Some(BfString::String("zz".to_owned()))
    );
    let a = drawn(&font, pair(1));
    assert_eq!(a.glyph_id(), GlyphId::new(face.glyph('A')));
    assert_eq!(a.code(), pair(1));
    assert_eq!(a.unicode(), Some(char_text('A')));
    assert_eq!(a.advance_width(), Some(600.0));
    assert!(a.synthesis().is_none());
    assert_ne!(a.identity(), 0);
    assert_eq!(a.identity(), drawn(&font, pair(2)).identity());
    let FontGlyph::Outline(notdef) = font.glyph(GlyphId::NOTDEF, pair(9)) else {
        panic!("a composite font draws an outline");
    };
    assert_eq!(notdef.outline(), BezPath::new());
    assert_eq!(
        codes(&document),
        [Code::FontSubstituted, Code::FontCodeUnmapped]
    );
}

/// Verifies: REQ-PDF-41, REQ-PDF-38, REQ-PDF-213. Technique: partition.
/// Oracle: specification (Adobe-Japan1-UCS2 gives CID 8297 the two letters
/// `XV`, neither a variation selector: a substitute of the collection has no
/// one glyph for it and draws `.notdef`, said, while CID 34, `A`, draws the
/// face's `A`).
#[test]
fn a_cid_whose_collection_text_is_several_letters_draws_notdef_from_a_substitute() {
    let mut characters = Script::Japanese.samples().to_vec();
    characters.push('A');
    let face = Design::new("Test Japanese", &characters);
    let (_directory, system) = machine(&[&latin(), &face]);
    let document = japanese("/Identity-H");
    let fonts = fonts_of(&document, system);
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert_eq!(font.map_code(pair(34)), GlyphId::new(face.glyph('A')));
    assert_eq!(
        font.unicode(pair(0x2069)),
        Some(BfString::String("XV".to_owned()))
    );
    assert_eq!(font.map_code(pair(0x2069)), GlyphId::NOTDEF);
    assert_eq!(
        codes(&document),
        [Code::FontSubstituted, Code::FontCodeUnmapped]
    );
}

/// Verifies: REQ-PDF-45, REQ-PDF-41. Technique: fault-injection. Oracle:
/// specification (a CIDFont's program that cannot be read is said, and the
/// font drawn from a substitute, which is said too).
#[test]
fn a_cid_font_s_program_that_cannot_be_read_is_said_and_drawn_from_a_substitute() {
    let document = Pdf::with_font(
        "<< /Type /Font /Subtype /Type0 /BaseFont /TestFace /Encoding /Identity-H \
         /DescendantFonts [7 0 R] >>",
    )
    .object(5, &descriptor("TestFace", 32, "/FontFile2 6 0 R"))
    .stream(6, "", b"no font program at all")
    .object(
        7,
        "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /TestFace /CIDSystemInfo \
         << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor 5 0 R >>",
    )
    .open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    // The substitute is a standard face, and the font has no text: the
    // glyph of the CID's number would be another face's, so none is
    // drawn, and that is said.
    assert_eq!(font.map_code(pair(36)), GlyphId::NOTDEF);
    assert_eq!(drawn_box(&font, pair(36)), None);
    assert_eq!(
        codes(&document),
        [
            Code::FontProgramBroken,
            Code::FontSubstituted,
            Code::FontCodeUnmapped
        ]
    );
}

/// Verifies: REQ-PDF-37, REQ-PDF-36. Technique: decision-table. Oracle:
/// specification (ISO 32000-2 section 9.7.5.3: an embedded `CMap`'s
/// `/UseCMap` names its base, whose mappings serve the codes it does not
/// map itself; a chain of bases that does not end is said broken, and an
/// `/Encoding` neither a name nor a stream is said unknown, the font not
/// read either way).
#[test]
fn an_encoding_cmap_reads_over_its_base_and_a_chain_without_end_is_refused() {
    let design = letters();
    let over = b"1 begincodespacerange <0000> <FFFF> endcodespacerange \
        1 begincidrange <0041> <0041> 7 endcidrange";
    let document = composite(&design, "8 0 R", "", "")
        .stream(8, "/Type /CMap /UseCMap /Identity-H", over)
        .open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    assert_eq!(font.map_code(pair(0x41)), GlyphId::new(7));
    assert_eq!(font.map_code(pair(2)), GlyphId::new(design.glyph('B')));
    assert_eq!(codes(&document), Vec::<Code>::new());
    let rows = [
        (
            composite(&design, "8 0 R", "", "").stream(8, "/UseCMap 8 0 R", over),
            Code::CMapBroken,
        ),
        (composite(&design, "42", "", ""), Code::CMapUnknown),
    ];
    for (pdf, code) in rows {
        let document = pdf.open();
        let fonts = fonts_of(&document, SystemFonts::empty());
        assert!(
            fonts.read(&font_dict(&document, "F1")).is_none(),
            "{code:?}"
        );
        assert_eq!(codes(&document), [code]);
    }
}

/// Verifies: REQ-PDF-46. Technique: partition. Oracle: specification (a
/// diagnostic names the object of the font it concerns, and none for a
/// font dictionary of no object).
#[test]
fn a_font_s_diagnostic_names_its_object_where_it_has_one() {
    let font = "<< /Type /Font /Subtype /Type42 /BaseFont /Helvetica >>";
    let document = Pdf::with_font(font).open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    assert!(fonts.read(&font_dict(&document, "F1")).is_none());
    let detached = object::read(font.as_bytes())
        .unwrap()
        .cast::<Dictionary>()
        .unwrap();
    assert!(fonts.read(&detached).is_none());
    let said: Vec<_> = document
        .context()
        .diagnostics()
        .kept()
        .into_iter()
        .map(|diagnostic| (diagnostic.code, diagnostic.object))
        .collect();
    // Kept by code, then offset, then object: none before an object.
    assert_eq!(
        said,
        [
            (Code::FontTypeUnknown, None),
            (Code::FontTypeUnknown, Some(ObjectIdentifier::new(4, 0))),
        ]
    );
}

/// Verifies: REQ-PDF-45, REQ-PDF-35. Technique: partition. Oracle:
/// specification (ISO 32000-2 Table 124 allows a CIDFont no `/FontFile`, yet
/// Acrobat reads one (PDFBOX-2599); a Type 1 program has no CIDs, so a CID
/// is its glyph's number).
#[test]
fn a_cid_font_over_a_type1_program_draws_the_glyph_its_cid_numbers() {
    let document = Pdf::with_font(
        "<< /Type /Font /Subtype /Type0 /BaseFont /TestT1 /Encoding /Identity-H \
         /DescendantFonts [7 0 R] >>",
    )
    .object(5, &descriptor("TestT1", 4, "/FontFile 6 0 R"))
    .stream(6, "", &type1_program("TestT1", &["A", "B"], &[0x41, 0x42]))
    .object(
        7,
        "<< /Type /Font /Subtype /CIDFontType0 /BaseFont /TestT1 /CIDSystemInfo \
         << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor 5 0 R >>",
    )
    .open();
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    for cid in [1, 2] {
        assert_eq!(font.map_code(pair(cid)), GlyphId::new(cid));
        assert!(same_box(
            drawn_box(&font, pair(cid)).unwrap(),
            rectangle(cid)
        ));
    }
    assert_eq!(codes(&document), Vec::<Code>::new());
}
