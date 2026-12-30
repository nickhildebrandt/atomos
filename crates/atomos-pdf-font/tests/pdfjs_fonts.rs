// SPDX-License-Identifier: Apache-2.0

//! The fonts of nine files of the pdf.js test suite (Apache-2.0) that
//! decision 0254's research named for the font layer, in
//! `tests/fixtures/pdfjs-fonts/` with their source, digests and terms in its
//! `README.md`. Each stands for a class of fonts viewers have failed on;
//! each test reads the strings the file's first page shows, in the fonts it
//! shows them in, and holds the font layer to what the class needs.
//!
//! What decides each test is read from the file, not from the code: the
//! extent of an embedded program's glyphs' on-curve points and their
//! names as fontTools 4.57 reads them (as the `glyf` bytes say where
//! fontTools refuses a truncated table), the widths and maps the file
//! states, the text pdf.js extracts -- save where Adobe's `CMap` sources
//! say otherwise.
//! Fonts a file does not embed are drawn from faces the tests write into a
//! directory of the machine's fonts (`common/sfnt.rs`), whose rectangles
//! say which face drew a glyph.

mod common;

use atomos_geometry::{Rect, Vec2};
use atomos_pdf_font::cmap::BfString;
use atomos_pdf_font::substitute::{Script, SystemFonts};
use atomos_pdf_font::{CharacterCode, Font, GlyphId};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::postscript::{Lexer, Token};

use common::sfnt::{Design, rectangle};
use common::{codes, codes_of, drawn_box, font_dict, fonts_of, machine, open, same_box, text_of};

/// The strings the first page of `document` shows, each with the name of
/// the font it is shown in, in their order: the operands of `Tj`, `'`,
/// `"` and `TJ`, after the last `Tf`.
fn shown(document: &Document) -> Vec<(String, Vec<u8>)> {
    let page = document.page(0).unwrap();
    let mut content = Vec::new();
    for stream in page.contents() {
        content.extend_from_slice(&stream.decode(document.context(), None).into_bytes());
        content.push(b'\n');
    }
    let budget = document.context().budget();
    let mut lexer = Lexer::new(&content, budget);
    let mut font = String::new();
    let mut operands = Vec::new();
    let mut shown = Vec::new();
    while let Ok(Some(token)) = lexer.read() {
        let operator = match token {
            Token::Name(name)
                if !name.is_literal()
                    && !matches!(name.as_bytes(), b"[" | b"]" | b"<<" | b">>") =>
            {
                name.as_bytes()
            }
            _ => {
                operands.push(token);
                continue;
            }
        };
        match operator {
            b"Tf" => {
                if let Some(Token::Name(name)) = operands.first() {
                    font = String::from_utf8_lossy(name.as_bytes()).into_owned();
                }
            }
            b"Tj" | b"'" | b"\"" | b"TJ" => {
                for operand in &operands {
                    if let Token::String(string) = operand {
                        shown.push((font.clone(), string.decode(budget).unwrap().to_vec()));
                    }
                }
            }
            _ => {}
        }
        operands.clear();
    }
    shown
}

/// The bytes of every string `document` shows in the font `name`, one
/// after the other.
fn shown_in(document: &Document, name: &str) -> Vec<u8> {
    shown(document)
        .into_iter()
        .filter(|(font, _)| font == name)
        .flat_map(|(_, bytes)| bytes)
        .collect()
}

/// Whether `drawn` is the glyph whose box a program of `units` to the em
/// gives as `(x0, y0, x1, y1)`: as wide and as high, at the same height.
/// An outline may be drawn shifted along x, by its left side bearing.
/// The boxes are those of the glyphs' on-curve points, read from the
/// fixtures' `glyf` tables: a `glyf` header's box may lie a unit outside
/// them (`bug1650302_reduced`'s glyph 89: 27 to 1175 around points from
/// 28 to 1174) or take in a contour of one point, which draws nothing.
fn is_glyph(drawn: Rect, glyph: (i32, i32, i32, i32), units: f64) -> bool {
    let (x0, y0, x1, y1) = glyph;
    let scale = 1000.0 / units;
    let close = |a: f64, b: i32| (a - f64::from(b) * scale).abs() < 0.5;
    close(drawn.y0, y0) && close(drawn.y1, y1) && close(drawn.width(), x1 - x0)
}

/// The glyph of each of `codes` in `font`, as numbers.
fn glyph_numbers(font: &Font<'_>, codes: &[CharacterCode]) -> Vec<u32> {
    codes
        .iter()
        .map(|code| font.map_code(*code).to_u32())
        .collect()
}

/// The character a code of a Unicode `CMap` -- `UniJIS-UTF16-V`,
/// `UniGB-UTF16-H` -- of the basic plane stands for.
fn character(code: CharacterCode) -> char {
    char::from_u32(code.value).unwrap()
}

/// Verifies: REQ-PDF-45, REQ-PDF-38, REQ-PDF-210. Technique: partition.
/// Oracle: reference (pdf.js issue 2537
/// (<https://github.com/mozilla/pdf.js/issues/2537>): a subset whose `head`
/// gives `indexToLocFormat` 256, whose `hhea` counts more metrics than glyphs, and
/// whose `ToUnicode` maps nothing; fontTools reads its long `loca`, its
/// glyphs' boxes and their `post` names, which spell `LINE UP`; the format
/// read by the table's length is said).
#[test]
fn a_program_of_an_undefined_loca_format_and_an_empty_to_unicode_draws_and_reads_its_text() {
    let document = open(include_bytes!("fixtures/pdfjs-fonts/issue2537r.pdf").to_vec());
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    let text = shown_in(&document, "F1");
    assert_eq!(text_of(&font, &text), "LINE UP");
    let read = codes_of(&font, &text);
    assert_eq!(glyph_numbers(&font, &read), [47, 44, 49, 40, 3, 56, 51]);
    let boxes = [
        (40, (165, 0, 1282, 1474)),
        // fontTools' box reaches 1503: a second contour of one point at
        // (285, 1503), which draws nothing.
        (44, (132, 0, 438, 1474)),
        (47, (156, 0, 1194, 1474)),
        // A contour of one point at (761, 1477), as `I`'s.
        (49, (151, 0, 1348, 1474)),
        (51, (163, 0, 1291, 1474)),
        (56, (156, -38, 1341, 1474)),
    ];
    let widths = [
        (40, 667.0),
        (44, 278.0),
        (47, 611.0),
        (49, 722.0),
        (51, 667.0),
        (56, 722.0),
    ];
    for code in read {
        let drawn = drawn_box(&font, code);
        if code.value == 3 {
            assert_eq!(drawn, None, "the space");
            assert_eq!(font.code_advance(code), Vec2::new(278.0, 0.0));
            continue;
        }
        let (_, glyph) = boxes.iter().find(|(id, _)| *id == code.value).unwrap();
        assert!(
            is_glyph(drawn.unwrap(), *glyph, 2048.0),
            "{code:?}: {drawn:?}"
        );
        let (_, width) = widths.iter().find(|(id, _)| *id == code.value).unwrap();
        assert_eq!(font.code_advance(code), Vec2::new(*width, 0.0));
    }
    let said = codes(&document);
    assert!(said.contains(&Code::FontLocaFormatUndefined));
    assert!(!said.contains(&Code::FontProgramBroken));
}

/// Verifies: REQ-PDF-45, REQ-PDF-209. Technique: partition. Oracle:
/// reference (pdf.js issue 11131
/// (<https://github.com/mozilla/pdf.js/issues/11131>): a subset whose `loca`
/// offsets are out of order, each glyph's data as long as its own data says;
/// fontTools reads each shown glyph's box there, and the file's `/W` its
/// width; the glyphs moved are said).
#[test]
fn a_program_whose_loca_offsets_are_out_of_order_draws_each_glyph_from_its_own_data() {
    let document = open(include_bytes!("fixtures/pdfjs-fonts/issue11131_reduced.pdf").to_vec());
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "C2_0")).unwrap();
    let boxes = [
        (4, (104, -25, 1399, 1491), 722.0),
        (5, (72, -25, 1067, 1085), 556.0),
        (6, (133, 0, 1575, 1085), 833.0),
        (7, (139, -408, 1061, 1085), 556.0),
        (8, (78, -25, 1057, 1085), 556.0),
        (9, (139, 0, 1004, 1085), 556.0),
        (13, (96, -25, 1499, 1491), 777.0),
        (19, (92, -25, 1260, 1491), 666.0),
        (23, (-2, 0, 1368, 1466), 666.0),
        (24, (80, -25, 1006, 1085), 500.0),
        (25, (135, -25, 997, 1061), 556.0),
        (26, (35, -14, 551, 1434), 277.0),
        (28, (80, -25, 1059, 1085), 556.0),
        (29, (131, 0, 709, 1085), 333.0),
        (37, (63, -25, 944, 1085), 500.0),
        (44, (137, 0, 317, 1466), 222.0),
        (45, (137, 0, 317, 1466), 222.0),
        (47, (70, -430, 1006, 1085), 556.0),
        (48, (74, -25, 995, 1466), 556.0),
    ];
    let read = codes_of(&font, &shown_in(&document, "C2_0"));
    assert_eq!(read.len(), 37);
    for code in read {
        let (_, glyph, width) = boxes.iter().find(|(id, _, _)| *id == code.value).unwrap();
        assert_eq!(font.map_code(code), GlyphId::new(code.value));
        let drawn = drawn_box(&font, code).unwrap();
        assert!(is_glyph(drawn, *glyph, 2048.0), "{code:?}: {drawn:?}");
        assert_eq!(font.code_advance(code), Vec2::new(*width, 0.0));
    }
    let said = codes(&document);
    assert!(said.contains(&Code::FontGlyphRelocated));
    assert!(!said.contains(&Code::FontProgramBroken));
}

/// Verifies: REQ-PDF-35, REQ-PDF-38. Technique: partition. Oracle: reference
/// (pdf.js's `XiaoBiaoSong.pdf`: simple TrueType fonts S22PDF wrote, named in
/// GBK, showing two-byte GBK codes; pdf.js reads the title as the Chinese for
/// "contents", its letters an ideographic space apart, each byte 0x20 the
/// en space Adobe-GB1-UCS2 gives its CID).
#[test]
fn a_font_s22pdf_wrote_reads_gbk_codes_and_draws_them_from_a_face_of_simplified_chinese() {
    let face = Design::new(
        "Test Sans SC",
        &[
            '\u{4E2D}', '\u{56FD}', '\u{76EE}', '\u{5F55}', '\u{3000}', ' ',
        ],
    );
    let (_directory, system) = machine(&[&face]);
    let document = open(include_bytes!("fixtures/pdfjs-fonts/XiaoBiaoSong.pdf").to_vec());
    let fonts = fonts_of(&document, system);
    let font = fonts.read(&font_dict(&document, "TT0")).unwrap();
    let shown = shown(&document);
    let title: Vec<u8> = shown
        .iter()
        .take(4)
        .flat_map(|(_, bytes)| bytes.clone())
        .collect();
    // GBK-EUC-H gives the byte 0x20 CID 7716, which Adobe-GB1-UCS2 maps
    // to the en space (`<1e24> <2002>`); pdf.js shows a plain space.
    assert_eq!(
        text_of(&font, &title),
        "\u{76EE}\u{2002}\u{3000}\u{2002}\u{3000}\u{2002}\u{5F55}\u{2002}"
    );
    for (c, bytes) in [('\u{76EE}', b"\xC4\xBF"), ('\u{5F55}', b"\xC2\xBC")] {
        let code = font.read_code(bytes).unwrap();
        let glyph = face.glyph(c);
        assert_eq!(font.map_code(code), GlyphId::new(glyph), "{c}");
        assert!(same_box(drawn_box(&font, code).unwrap(), rectangle(glyph)));
        assert_eq!(font.code_advance(code), Vec2::new(1000.0, 0.0));
    }
    for (name, bytes) in &shown {
        let font = fonts.read(&font_dict(&document, name)).unwrap();
        let read = codes_of(&font, bytes);
        assert!(
            read.iter()
                .all(|code| code.length == 2 || code.value == 0x20),
            "{name} {bytes:x?}"
        );
        assert!(
            !text_of(&font, bytes).contains('\u{FFFD}'),
            "{name} {bytes:x?}"
        );
    }
    let quoted = fonts.read(&font_dict(&document, "TT1")).unwrap();
    assert_eq!(text_of(&quoted, b"\xA3\xA8 "), "\u{FF08}\u{2002}");
    assert!(codes(&document).contains(&Code::FontSubstituted));
}

/// Verifies: REQ-PDF-42, REQ-PDF-35. Technique: partition. Oracle: reference
/// (pdf.js issue 8372 (<https://github.com/mozilla/pdf.js/issues/8372>): a
/// CIDFont of Adobe-GB1 the file does not embed, shown through
/// `UniGB-UTF16-H`; pdf.js reads the Chinese for "contents"; the machine's
/// face of simplified Chinese draws it).
#[test]
fn a_cid_font_not_embedded_draws_chinese_from_a_face_of_the_machine_that_covers_it() {
    let face = Design::new(
        "Test Sans SC",
        &['\u{4E2D}', '\u{56FD}', '\u{76EE}', '\u{5F55}'],
    );
    let (_directory, system) =
        machine(&[&Design::new("Test Latin", Script::Latin.samples()), &face]);
    let document = open(include_bytes!("fixtures/pdfjs-fonts/issue8372.pdf").to_vec());
    let fonts = fonts_of(&document, system);
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    let text = shown_in(&document, "F1");
    assert_eq!(text_of(&font, &text), "\u{76EE}\u{5F55}");
    for code in codes_of(&font, &text) {
        let glyph = face.glyph(character(code));
        assert_eq!(font.map_code(code), GlyphId::new(glyph), "{code:?}");
        assert!(same_box(drawn_box(&font, code).unwrap(), rectangle(glyph)));
        assert_eq!(font.code_advance(code), Vec2::new(1000.0, 0.0));
    }
    assert!(codes(&document).contains(&Code::FontSubstituted));
}

/// The advance and origin displacement the vertical fonts of
/// `vertical_rotated_fallback_glyphs.pdf` give the wave dash, CID 7894 of
/// `UniJIS-UTF16-V`, and every other code, by the label the file prints
/// under each column: defaults, `/W2`'s position vector or advance,
/// `/DW2`, a horizontal width of `/W`.
const VERTICAL: [(&str, Vec2, Vec2, Vec2, Vec2); 9] = [
    ("F1", ADVANCE, ORIGIN, ADVANCE, ORIGIN),
    ("F2", ADVANCE, Vec2::new(-500.0, -780.0), ADVANCE, ORIGIN),
    ("F3", ADVANCE, Vec2::new(-400.0, -880.0), ADVANCE, ORIGIN),
    ("F4", Vec2::new(0.0, -1200.0), ORIGIN, ADVANCE, ORIGIN),
    ("F5", Vec2::new(0.0, 0.0), ORIGIN, ADVANCE, ORIGIN),
    (
        "F6",
        Vec2::new(0.0, -1200.0),
        Vec2::new(-500.0, -780.0),
        Vec2::new(0.0, -1200.0),
        Vec2::new(-500.0, -780.0),
    ),
    ("F7", ADVANCE, ORIGIN, ADVANCE, ORIGIN),
    ("F8", ADVANCE, ORIGIN, ADVANCE, ORIGIN),
    ("F9", ADVANCE, Vec2::new(-400.0, -880.0), ADVANCE, ORIGIN),
];

/// The default vertical advance (ISO 32000-2 Table 115's `/DW2`).
const ADVANCE: Vec2 = Vec2::new(0.0, -1000.0);

/// The default origin of a glyph a thousand wide.
const ORIGIN: Vec2 = Vec2::new(-500.0, -880.0);

/// Verifies: REQ-PDF-48. Technique: partition, boundary. Oracle: reference
/// (pdf.js's `vertical_rotated_fallback_glyphs.pdf`: nine vertical CID fonts
/// of one string each, the label under each naming what its `/W2`, `/DW2` or
/// `/W` changes -- the default, `vy 780`, `vx 400`, `w1y -1200`, `w1y 0`,
/// `/DW2` -- for the wave dash it shows).
#[test]
fn each_vertical_font_advances_and_displaces_its_glyphs_by_its_w2_dw2_and_w() {
    let document =
        open(include_bytes!("fixtures/pdfjs-fonts/vertical_rotated_fallback_glyphs.pdf").to_vec());
    let fonts = fonts_of(&document, SystemFonts::empty());
    for (name, dash_advance, dash_origin, advance, origin) in VERTICAL {
        let font = fonts.read(&font_dict(&document, name)).unwrap();
        assert!(!font.is_horizontal(), "{name}");
        let read = codes_of(&font, &shown_in(&document, name));
        assert!(read.len() >= 3, "{name}");
        for code in read {
            let (advance, origin) = if code.value == 0x301C {
                (dash_advance, dash_origin)
            } else {
                (advance, origin)
            };
            assert_eq!(font.code_advance(code), advance, "{name} {code:?}");
            assert_eq!(font.origin_displacement(code), origin, "{name} {code:?}");
        }
    }
}

/// Verifies: REQ-PDF-42. Technique: partition. Oracle: reference (pdf.js's
/// `vertical_rotated_fallback_glyphs.pdf`: CID fonts of Adobe-Japan1 the file
/// does not embed, showing hiragana, the wave dash and the horizontal bar in
/// vertical writing; the machine's Japanese face, which has no vertical
/// forms, draws each character's glyph, the display list turning it).
#[test]
fn a_vertical_cid_font_not_embedded_draws_each_character_from_a_face_that_covers_it() {
    let mut characters = Script::Japanese.samples().to_vec();
    characters.extend(['\u{301C}', '\u{2015}']);
    let face = Design::new("Test Sans JP", &characters);
    let (_directory, system) = machine(&[&face]);
    let document =
        open(include_bytes!("fixtures/pdfjs-fonts/vertical_rotated_fallback_glyphs.pdf").to_vec());
    let fonts = fonts_of(&document, system);
    for (name, ..) in VERTICAL {
        let font = fonts.read(&font_dict(&document, name)).unwrap();
        for code in codes_of(&font, &shown_in(&document, name)) {
            let glyph = face.glyph(character(code));
            assert_eq!(font.map_code(code), GlyphId::new(glyph), "{name} {code:?}");
            assert!(same_box(drawn_box(&font, code).unwrap(), rectangle(glyph)));
            assert!(font.unicode(code).is_some(), "{name} {code:?}");
        }
    }
    assert!(codes(&document).contains(&Code::FontSubstituted));
}

/// Verifies: REQ-PDF-42, REQ-PDF-38. Technique: partition. Oracle: reference
/// (pdf.js's `poor_man_bold.pdf`: Helvetica and Courier, not embedded, show
/// Latin text, and a Helvetica whose `/Differences` name Hebrew letters
/// `uni05D0` on shows Hebrew, which no standard face draws: the machine's
/// Hebrew face draws it, the glyph names give its text).
#[test]
fn a_standard_font_showing_a_script_its_face_lacks_draws_it_from_a_face_of_the_machine() {
    let hebrew: Vec<char> = (0x5D0..=0x5EA).filter_map(char::from_u32).collect();
    let face = Design::new("Test Hebrew", &hebrew);
    let (_directory, system) =
        machine(&[&Design::new("Test Latin", Script::Latin.samples()), &face]);
    let document = open(include_bytes!("fixtures/pdfjs-fonts/poor_man_bold.pdf").to_vec());
    let fonts = fonts_of(&document, system);
    for name in ["F1", "F2"] {
        let font = fonts.read(&font_dict(&document, name)).unwrap();
        let text = shown_in(&document, name);
        for code in codes_of(&font, &text) {
            assert_ne!(font.map_code(code), GlyphId::NOTDEF, "{name} {code:?}");
            assert_eq!(
                drawn_box(&font, code).is_none(),
                code.value == 0x20,
                "{name} {code:?}"
            );
        }
    }
    let font = fonts.read(&font_dict(&document, "F4")).unwrap();
    let text = shown_in(&document, "F4");
    assert_ne!(text, b"");
    for code in codes_of(&font, &text) {
        if code.value == 0x20 {
            continue;
        }
        let letter = [
            '\u{5D0}', '\u{5D4}', '\u{5D5}', '\u{5D6}', '\u{5D7}', '\u{5D9}', '\u{5DB}', '\u{5DC}',
            '\u{5DD}', '\u{5DE}', '\u{5DF}', '\u{5E2}', '\u{5E4}', '\u{5E8}', '\u{5E9}', '\u{5EA}',
        ][usize::try_from(code.value - 0x80).unwrap()];
        assert_eq!(font.unicode(code), Some(BfString::Char(letter)));
        let glyph = face.glyph(letter);
        assert_eq!(font.map_code(code), GlyphId::new(glyph), "{code:?}");
        assert!(same_box(drawn_box(&font, code).unwrap(), rectangle(glyph)));
    }
}

/// The Russian for "policy number", the text of pdf.js issue 2840
/// (<https://github.com/mozilla/pdf.js/issues/2840>).
const POLICY_NUMBER: &str =
    "\u{41D}\u{43E}\u{43C}\u{435}\u{440} \u{43F}\u{43E}\u{43B}\u{438}\u{441}\u{430}";

/// Verifies: REQ-PDF-42, REQ-PDF-38. Technique: partition. Oracle: reference
/// (pdf.js issue 2840 (<https://github.com/mozilla/pdf.js/issues/2840>): a
/// CIDFont named `Arial,Bold`, not embedded, its `ToUnicode` giving Cyrillic
/// -- pdf.js reads the Russian for "policy number" -- which Helvetica's face
/// lacks: the machine's bold Cyrillic face draws it).
#[test]
fn a_cid_font_named_for_a_standard_family_draws_a_script_its_face_lacks_from_the_machine() {
    let mut cyrillic = Script::Cyrillic.samples().to_vec();
    cyrillic.extend(POLICY_NUMBER.chars());
    let face = Design::new("Test Sans Cyrillic", &cyrillic).styled(700, false);
    let (_directory, system) =
        machine(&[&Design::new("Test Latin", Script::Latin.samples()), &face]);
    let document = open(include_bytes!("fixtures/pdfjs-fonts/issue2840.pdf").to_vec());
    let fonts = fonts_of(&document, system);
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    let text = shown_in(&document, "F1");
    assert_eq!(text_of(&font, &text), POLICY_NUMBER);
    for (code, c) in codes_of(&font, &text)
        .into_iter()
        .zip(POLICY_NUMBER.chars())
    {
        let glyph = face.glyph(c);
        assert_eq!(font.map_code(code), GlyphId::new(glyph), "{c}");
        assert!(
            same_box(drawn_box(&font, code).unwrap(), rectangle(glyph)),
            "{c}"
        );
    }
}

/// Verifies: REQ-PDF-42, REQ-PDF-38. Technique: partition. Oracle: reference
/// (pdf.js issue 5244 (<https://github.com/mozilla/pdf.js/issues/5244>): a
/// CIDFont named `TimesNewRoman,Bold`, not embedded, its `ToUnicode` giving
/// Polish letters -- pdf.js reads them -- of which the Times face has the two
/// of the stroke alone: the machine's Latin face draws the others, so that
/// every letter is drawn).
#[test]
fn a_cid_font_named_for_a_standard_family_draws_letters_its_face_lacks_from_the_machine() {
    let letters = "\u{104}\u{141}\u{105}\u{142}\u{119}\u{17C}\u{15B}\u{107}\u{17A}\u{144}\u{118}";
    let mut latin = Script::Latin.samples().to_vec();
    latin.extend(letters.chars());
    let face = Design::new("Test Serif", &latin)
        .serifed()
        .styled(700, false);
    let (_directory, system) = machine(&[&face]);
    let document = open(include_bytes!("fixtures/pdfjs-fonts/issue5244.pdf").to_vec());
    let fonts = fonts_of(&document, system);
    let font = fonts.read(&font_dict(&document, "F1")).unwrap();
    let text = shown_in(&document, "F1");
    assert_eq!(text_of(&font, &text), letters);
    for (code, c) in codes_of(&font, &text).into_iter().zip(letters.chars()) {
        let drawn = drawn_box(&font, code);
        assert!(drawn.is_some(), "{c}");
        if !matches!(c, '\u{141}' | '\u{142}') {
            let glyph = face.glyph(c);
            assert_eq!(font.map_code(code), GlyphId::new(glyph), "{c}");
            assert!(same_box(drawn.unwrap(), rectangle(glyph)), "{c}");
        }
    }
}

/// Verifies: REQ-PDF-35, REQ-PDF-38. Technique: partition. Oracle: reference
/// (Mozilla bug 1650302
/// (<https://bugzilla.mozilla.org/show_bug.cgi?id=1650302>): an embedded
/// subset whose CIDs reach their glyphs through a `/CIDToGIDMap` stream, its
/// `ToUnicode` the name `Identity-H`; pdf.js reads the Czech "Vybava na
/// prani" with its accents, the stream gives each CID's glyph, its `glyf`
/// table each glyph's points).
#[test]
fn a_cid_font_maps_cids_by_its_stream_and_reads_text_from_a_cmap_it_names() {
    let document = open(include_bytes!("fixtures/pdfjs-fonts/bug1650302_reduced.pdf").to_vec());
    let fonts = fonts_of(&document, SystemFonts::empty());
    let font = fonts.read(&font_dict(&document, "C2_0")).unwrap();
    let text = shown_in(&document, "C2_0");
    assert_eq!(
        text_of(&font, &text),
        "V\u{FD}bava na p\u{159}\u{E1}n\u{ED}"
    );
    let read = codes_of(&font, &text);
    assert_eq!(
        glyph_numbers(&font, &read),
        [57, 191, 69, 68, 89, 68, 3, 81, 68, 3, 83, 283, 163, 81, 175]
    );
    let boxes = [
        (57, (9, 0, 1418, 1493)),
        (68, (79, -29, 1099, 1147)),
        (69, (155, -29, 1237, 1556)),
        (81, (155, 0, 1168, 1147)),
        (83, (155, -426, 1237, 1147)),
        (89, (28, 0, 1174, 1120)),
        (163, (79, -29, 1099, 1638)),
        (175, (155, 0, 714, 1638)),
        (191, (22, -442, 1168, 1638)),
        (283, (155, 0, 904, 1638)),
    ];
    for code in read {
        let glyph = font.map_code(code).to_u32();
        let drawn = drawn_box(&font, code);
        match boxes.iter().find(|(id, _)| *id == glyph) {
            Some((_, expected)) => {
                assert!(
                    is_glyph(drawn.unwrap(), *expected, 2048.0),
                    "{glyph}: {drawn:?}"
                );
            }
            None => assert_eq!(drawn, None, "the space, glyph {glyph}"),
        }
    }
    assert!(!codes(&document).contains(&Code::FontProgramBroken));
}
