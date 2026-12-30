// SPDX-License-Identifier: Apache-2.0

//! The embedded programs archreview-r73's differential against FreeType
//! 2.13.3 found read wrongly or silently (strand Q2: 480,000 programs, each
//! a real face with one to four mutations, the differing ones kept with the
//! record that remakes each from its seed in `q2diff-tt.tsv` and
//! `q2diff-otf.tsv`). Each class of difference is one program the tests
//! write here, its defect the class's, and each test asserts the reading
//! the specification gives -- ISO/IEC 14496-22 (OpenType) and the
//! consensus of PDFium and MuPDF, which draw with FreeType, where the
//! specification leaves a damaged program's reading open (decision 0254
//! section 8) --, never FreeType's at test time.
//!
//! Every glyph is a rectangle of its own width (`common/sfnt.rs`), so that
//! an outline's box names the glyph drawn.

mod common;

use atomos_budget::{Budget, Limits as BudgetLimits, Resource};
use atomos_geometry::{Rect, Shape};
use atomos_pdf_font::substitute::SystemFonts;
use atomos_pdf_font::{CharacterCode, Font, FontGlyph, GlyphId};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::{Code, Diagnostic};
use atomos_pdf_syntax::document::Document;

use common::sfnt::{
    Design, Loca, Post, font_file, font_file_with, glyf_and_loca, rectangle, rectangle_glyph,
};
use common::{Pdf, byte, cff, descriptor, drawn_box, font_dict, fonts_of, same_box};

/// The bytes of every glyph [`rectangle_glyph`] writes.
const GLYPH_BYTES: usize = 34;

/// A face of the eight letters `A` to `H`, glyphs 1 to 8.
fn eight_letters() -> Design {
    Design::new("Test Face", &['A', 'B', 'C', 'D', 'E', 'F', 'G', 'H'])
}

/// A document whose `/F1` is a simple TrueType font named for Helvetica,
/// embedding `program`, its widths `/Widths` of 500 for every letter.
fn truetype(program: &[u8]) -> Document {
    Pdf::with_font(
        "<< /Type /Font /Subtype /TrueType /BaseFont /Helvetica /Encoding /WinAnsiEncoding \
         /FirstChar 65 /LastChar 72 /Widths [500 500 500 500 500 500 500 500] \
         /FontDescriptor 5 0 R >>",
    )
    .object(5, &descriptor("Helvetica", 32, "/FontFile2 6 0 R"))
    .stream(6, "", program)
    .open()
}

/// The font `/F1` of `document`, read with no machine face.
fn font_of(document: &Document) -> Font<'_> {
    fonts_of(document, SystemFonts::empty())
        .read(&font_dict(document, "F1"))
        .unwrap()
}

/// The box of the outline of `glyph` of `font`'s program; none where it
/// draws nothing.
fn glyph_box(font: &Font<'_>, glyph: u32) -> Option<Rect> {
    let FontGlyph::Outline(outline) = font.glyph(GlyphId::new(glyph), byte(0)) else {
        panic!("a TrueType font draws outlines");
    };
    let path = outline.outline();
    (!path.elements().is_empty()).then(|| path.bounding_box())
}

/// What `document` recorded.
fn said(document: &Document) -> Vec<Diagnostic> {
    document.context().diagnostics().kept()
}

/// The glyphs `document` recorded `code` of.
fn glyphs_said(document: &Document, code: Code) -> Vec<u32> {
    said(document)
        .into_iter()
        .filter(|diagnostic| diagnostic.code == code)
        .filter_map(|diagnostic| diagnostic.glyph)
        .collect()
}

/// The program of `design` with the long `loca` entry `entry` set to
/// `offset`.
fn with_entry(design: &Design, entry: usize, offset: usize) -> Vec<u8> {
    let tables = design.tables();
    let (_, loca) = tables.iter().find(|(tag, _)| tag == b"loca").unwrap();
    let mut loca = loca.clone();
    loca[4 * entry..4 * entry + 4].copy_from_slice(&u32::try_from(offset).unwrap().to_be_bytes());
    font_file_with(design, vec![(*b"loca", loca)])
}

/// Verifies: REQ-PDF-209. Technique: partition (the stray entry inside each
/// of four glyphs' data, as the four inputs of the class had it), boundary.
/// Oracle: specification (ISO/IEC 14496-22 sections 5.3.2 and 5.3.3: a
/// glyph's data begins at its own offset and is as long as its own data
/// says, so an entry of another glyph that lies inside it cuts nothing; the
/// glyph whose own pair of offsets descends is said relocated).
///
/// The class "FreeType draws, atomos empty" of `q2diff-tt.tsv`, its 499
/// inputs of one mutation in `loca`; among them four of
/// `DejaVuSansMono-BoldOblique.ttf` (round's indices 12055, 10547 and their
/// neighbours of the strand's text): `w209938=1` (loca[216] into glyph 0),
/// `w209131=0` (loca[14] into glyph 12), loca[434] into glyph 4, loca[385]
/// into glyph 6 -- the repair took a glyph's end from the next offset of all
/// entries, and drew the glyph the stray entry lies in as nothing.
///
/// The four programs here are structural analogues of those inputs, not
/// the inputs: the eight-letter face, an entry made stray into another
/// glyph's data as each input's was -- at a glyph's first bytes, deep in
/// its data, into the first glyph and into a later one. The originals are
/// not held: each is a font of some 250 KB for one changed byte, and the
/// Bitstream Vera licence the family carries lets a modified font be
/// passed on only renamed to a name without "Bitstream" or "Vera" -- a
/// mutated input is such a modified font.
#[test]
fn a_stray_loca_entry_cuts_no_other_glyph_and_the_glyph_it_ends_is_read_by_its_own_data() {
    let design = eight_letters();
    // (the entry made stray, the glyph whose data it lies inside, how far in)
    for (entry, victim, into) in [(5, 0, 1), (4, 2, 30), (7, 1, 14), (6, 3, 20)] {
        let program = with_entry(&design, entry, victim * GLYPH_BYTES + into);
        let document = truetype(&program);
        let font = font_of(&document);
        for glyph in 0..=8_u32 {
            // The entry's own glyph begins inside the victim's data.
            if glyph == u32::try_from(entry).unwrap() {
                continue;
            }
            let drawn = glyph_box(&font, glyph);
            assert!(
                drawn.is_some_and(|drawn| same_box(drawn, rectangle(glyph))),
                "entry {entry}: glyph {glyph} drawn {drawn:?}"
            );
        }
        let relocated = glyphs_said(&document, Code::FontGlyphRelocated);
        let before = u32::try_from(entry - 1).unwrap();
        assert!(relocated.contains(&before), "entry {entry}: {relocated:?}");
        assert!(
            relocated
                .iter()
                .all(|glyph| [before, before + 1].contains(glyph)),
            "entry {entry}: {relocated:?}"
        );
        assert!(
            !said(&document)
                .iter()
                .any(|diagnostic| diagnostic.code == Code::FontProgramBroken),
            "entry {entry}"
        );
    }
}

/// Verifies: REQ-PDF-209. Technique: boundary. Oracle: specification
/// (section 5.3.2: an offset past the `glyf` table names no data; the glyph
/// before it, whose pair now ends past the table, is as long as its own data
/// says, and every other glyph keeps its own; the glyph of no data is said,
/// and so is the one read by its own length where its pair names bytes the
/// table does not hold).
///
/// The class "atomos draws, FreeType not" of `q2diff-tt.tsv`, its single
/// mutations of a `loca` end past `glyf`: FreeType reads such a glyph to
/// the end of the table and draws nothing of the glyphs before it
/// (ttpload.c `tt_face_get_location`); the specification keeps the intact
/// glyph, and atomos draws it.
#[test]
fn an_offset_past_the_glyf_table_leaves_that_glyph_empty_and_every_other_whole() {
    let design = eight_letters();
    let program = with_entry(&design, 4, 0x00FF_FFFF);
    let document = truetype(&program);
    let font = font_of(&document);
    for glyph in 0..=8_u32 {
        let drawn = glyph_box(&font, glyph);
        if glyph == 4 {
            assert_eq!(drawn, None);
        } else {
            assert!(
                drawn.is_some_and(|drawn| same_box(drawn, rectangle(glyph))),
                "glyph {glyph}: {drawn:?}"
            );
        }
    }
    let invalid: Vec<(Option<u32>, Option<&str>)> = said(&document)
        .into_iter()
        .filter(|diagnostic| diagnostic.code == Code::FontGlyphInvalid)
        .map(|diagnostic| (diagnostic.glyph, diagnostic.cause))
        .collect();
    assert_eq!(
        invalid,
        [(Some(4), Some("its loca offset lies past the glyf table"))]
    );
    assert_eq!(glyphs_said(&document, Code::FontGlyphRelocated), [3]);
}

/// What reading the program of [`truetype`]'s document of `program` and
/// drawing its letter `letter` say when the document's budget has `room`
/// bytes left once it is open.
fn said_with_room(program: &[u8], room: u64, letter: u8) -> Vec<Diagnostic> {
    let file = Pdf::with_font(
        "<< /Type /Font /Subtype /TrueType /BaseFont /Helvetica /Encoding /WinAnsiEncoding \
         /FontDescriptor 5 0 R >>",
    )
    .object(5, &descriptor("Helvetica", 32, "/FontFile2 6 0 R"))
    .stream(6, "", program)
    .bytes();
    let budget = Budget::new(BudgetLimits {
        bytes: 1 << 20,
        work: u64::MAX,
    });
    let document = Document::read(file, Context::new(budget.clone(), Limits::DEFAULT)).unwrap();
    let dictionary = font_dict(&document, "F1");
    let rest = budget
        .reserve(budget.available(Resource::Bytes).saturating_sub(room))
        .unwrap();
    if let Some(font) = fonts_of(&document, SystemFonts::empty()).read(&dictionary) {
        let _drawn = drawn_box(&font, byte(letter));
    }
    drop(rest);
    said(&document)
}

/// The codes of `said`.
fn codes_in(said: &[Diagnostic]) -> Vec<Code> {
    said.iter().map(|diagnostic| diagnostic.code).collect()
}

/// Verifies: REQ-PDF-209, REQ-PDF-46. Technique: boundary (every room
/// from none to more than the program and its copy need), fault-injection.
/// Oracle: specification (decision 0254 section 1: the repair's copy is
/// drawn from the document's budget; where the budget refuses it -- the
/// room for the glyphs, or for the whole file after them --, the refusal is
/// said and the program read without the repair; with room, the repair
/// stands and says what it moved; with none for the decode, the program is
/// not read).
#[test]
fn a_repair_the_budget_refuses_is_said_and_the_program_read_without_it() {
    let mut design = eight_letters();
    design.loca = Loca::Descending;
    let program = font_file(&design);
    let mut seen = Vec::new();
    for room in (0..4 * program.len()).step_by(8) {
        let codes = codes_in(&said_with_room(
            &program,
            u64::try_from(room).unwrap(),
            b'A',
        ));
        let class = match (
            codes.contains(&Code::FontProgramBroken),
            codes.contains(&Code::BudgetExhausted),
            codes.contains(&Code::FontGlyphRelocated),
        ) {
            (true, _, false) => "unread",
            (false, true, false) => "unrepaired",
            (false, false, true) => "repaired",
            _ => panic!("{room}: {codes:?}"),
        };
        if seen.last() != Some(&class) {
            seen.push(class);
        }
    }
    // The fewest rooms stop the objects before the program: what comes
    // first is the document's, not the program's.
    assert!(
        seen.ends_with(&["unread", "unrepaired", "repaired"]),
        "{seen:?}"
    );
}

/// The causes `document` recorded `pdf-font-program-broken` with.
fn broken_causes(document: &Document) -> Vec<Option<&'static str>> {
    said(document)
        .into_iter()
        .filter(|diagnostic| diagnostic.code == Code::FontProgramBroken)
        .map(|diagnostic| diagnostic.cause)
        .collect()
}

/// Whether `font` draws `A` from Helvetica's face, the substitute its name
/// gives: its own glyph 1's rectangle is not drawn.
fn drawn_from_substitute(font: &Font<'_>) -> bool {
    drawn_box(font, byte(b'A')).is_some_and(|drawn| !same_box(drawn, rectangle(1)))
}

/// The program of `design` with its `loca` offsets short, each half its
/// long one.
fn with_short_loca(design: &Design) -> Vec<u8> {
    let tables = design.tables();
    let (_, long) = tables.iter().find(|(tag, _)| tag == b"loca").unwrap();
    let short = long
        .chunks(4)
        .flat_map(|offset| {
            let offset = u32::from_be_bytes(offset.try_into().unwrap());
            u16::try_from(offset / 2).unwrap().to_be_bytes()
        })
        .collect();
    font_file_with(design, vec![(*b"loca", short)])
}

/// Verifies: REQ-PDF-210. Technique: boundary (values beside the two
/// defined formats, a negative one among them; a `loca` of long offsets,
/// of short ones, and of neither; a `maxp` too short to read). Oracle: specification (ISO/IEC 14496-22
/// sections 5.2.4 and 5.3.2: `indexToLocFormat` is 0 for short offsets and
/// 1 for long, and `loca` holds one offset more than `maxp.numGlyphs`; for
/// any other value the table's length says which it holds -- pdf.js's
/// `sanitizeHead`, and what PDFium and MuPDF draw, decision 0254 section 8
/// --, said; a table too short for either is refused, the font drawn from
/// a substitute, its cause said, and so is a program whose `maxp`, which
/// the length is judged by, cannot be read).
///
/// The class "atomos draws nothing, FreeType draws" of `q2diff-tt.tsv`,
/// `head.indexToLocFormat` made negative: read-fonts read the long table as
/// short, and the repair skipped it.
#[test]
fn an_index_to_loc_format_other_than_0_or_1_is_read_by_loca_s_length_and_said() {
    for format in [-1_i16, 2, 256, i16::MIN] {
        let mut design = eight_letters();
        design.loca = Loca::Format(format);
        for program in [font_file(&design), with_short_loca(&design)] {
            let document = truetype(&program);
            let font = font_of(&document);
            for glyph in 0..=8 {
                assert!(
                    same_box(glyph_box(&font, glyph).unwrap(), rectangle(glyph)),
                    "{format}: glyph {glyph}"
                );
            }
            assert_eq!(
                said(&document)
                    .into_iter()
                    .map(|diagnostic| diagnostic.code)
                    .collect::<Vec<_>>(),
                [Code::FontLocaFormatUndefined],
                "{format}"
            );
        }
        for (table, cause) in [
            (
                *b"loca",
                "head's indexToLocFormat is neither 0 nor 1, and loca fits neither format",
            ),
            (
                *b"maxp",
                "head's indexToLocFormat is neither 0 nor 1, and maxp, which loca's length is \
                 judged by, cannot be read",
            ),
        ] {
            let document = truetype(&font_file_with(&design, vec![(table, vec![0; 3])]));
            let font = font_of(&document);
            assert!(drawn_from_substitute(&font), "{format}");
            assert_eq!(broken_causes(&document), [Some(cause)], "{format}");
        }
    }
    let document = truetype(&font_file(&eight_letters()));
    let font = font_of(&document);
    assert!(same_box(
        drawn_box(&font, byte(b'A')).unwrap(),
        rectangle(1)
    ));
    assert_eq!(said(&document), []);
}

/// Verifies: REQ-PDF-210. Technique: boundary (16 and 16384, the values
/// beside them, 0). Oracle: specification (ISO/IEC 14496-22 section 5.2.4:
/// `unitsPerEm` is set to a value from 16 to 16384; a program outside the
/// range is refused, as FreeType refuses the face, and the font drawn from
/// a substitute, its cause said; one within it is drawn at its scale).
///
/// The class "FreeType refuses the face, atomos draws" of both tables, its
/// single mutations of `head` (`unitsPerEm` 31 drew a glyph 32 em tall).
#[test]
fn a_units_per_em_outside_16_to_16384_is_refused_and_one_within_drawn_at_its_scale() {
    for units in [0_u16, 15, 16_385, u16::MAX] {
        let mut design = eight_letters();
        design.units_per_em = units;
        let document = truetype(&font_file(&design));
        let font = font_of(&document);
        assert!(drawn_from_substitute(&font), "{units}");
        assert_eq!(
            broken_causes(&document),
            [Some("head's unitsPerEm lies outside 16 to 16384")],
            "{units}"
        );
    }
    for units in [16_u16, 16_384] {
        let mut design = eight_letters();
        design.units_per_em = units;
        let document = truetype(&font_file(&design));
        let font = font_of(&document);
        let scale = 1000.0 / f64::from(units);
        let own = rectangle(1);
        let expected = Rect::new(
            own.x0 * scale,
            own.y0 * scale,
            own.x1 * scale,
            own.y1 * scale,
        );
        let drawn = drawn_box(&font, byte(b'A')).unwrap();
        // skrifa scales by 26.6 fixed point: within a 64th of a unit.
        let within = (1.0 / 64.0) * scale.max(1.0);
        assert!(
            (drawn.x1 - expected.x1).abs() <= within && (drawn.y1 - expected.y1).abs() <= within,
            "{units}: {drawn:?} against {expected:?}"
        );
        assert_eq!(
            broken_causes(&document),
            Vec::<Option<&str>>::new(),
            "{units}"
        );
    }
}

/// Verifies: REQ-PDF-212. Technique: partition (versions beside the four
/// defined). Oracle: specification (ISO/IEC 14496-22 section 5.2.10: the
/// `post` table holds PostScript names and printer facts, nothing a glyph is
/// drawn by; a version it does not define is read as 3.0, no glyph names,
/// the program's own glyphs drawn and the reading said -- never the font
/// thrown away for a substitute).
///
/// The class "glyph: FreeType draws, atomos empty" of `q2diff-otf.tsv` and
/// "atomos draws, FreeType not" of its 181 single mutations of the `post`
/// version: atomos drew the substitute's glyph where the program's own was
/// blank.
#[test]
fn a_post_table_of_an_undefined_version_is_read_as_3_0_and_the_program_drawn() {
    for version in [0x0004_0000_u32, 0x0000_0000, 0x0001_8000] {
        let mut design = eight_letters();
        design.post = Post::Version(version);
        let document = truetype(&font_file(&design));
        let font = font_of(&document);
        for (c, glyph) in ['A', 'B', 'H'].into_iter().zip([1, 2, 8]) {
            let code = byte(u8::try_from(c).unwrap());
            assert_eq!(font.map_code(code), GlyphId::new(glyph), "{version:#x}");
            assert!(
                same_box(drawn_box(&font, code).unwrap(), rectangle(glyph)),
                "{version:#x}"
            );
        }
        assert_eq!(
            said(&document)
                .into_iter()
                .map(|diagnostic| (diagnostic.code, diagnostic.object.map(|o| o.number)))
                .collect::<Vec<_>>(),
            [(Code::FontPostVersionUndefined, Some(6))],
            "{version:#x}"
        );
    }
}

/// A simple glyph's data of the contours ending at `ends`, no
/// instructions, every point's flag `0x31` -- on the curve, the same x and
/// y as the point before, so that no coordinate follows -- and `extra`
/// bytes after.
fn simple_glyph(ends: &[u16], points: usize, extra: &[u8]) -> Vec<u8> {
    let mut data = i16::try_from(ends.len()).unwrap().to_be_bytes().to_vec();
    for field in [50_i16, 0, 100, 700] {
        data.extend_from_slice(&field.to_be_bytes());
    }
    for end in ends {
        data.extend_from_slice(&end.to_be_bytes());
    }
    data.extend_from_slice(&0_u16.to_be_bytes());
    data.extend(std::iter::repeat_n(0x31, points));
    data.extend_from_slice(extra);
    data
}

/// A composite glyph's data of one component, `component`, at no offset.
fn composite_glyph(component: u16) -> Vec<u8> {
    let mut data = (-1_i16).to_be_bytes().to_vec();
    for field in [50_i16, 0, 100, 700] {
        data.extend_from_slice(&field.to_be_bytes());
    }
    // ARGS_ARE_XY_VALUES, byte arguments 0 and 0.
    data.extend_from_slice(&0x0002_u16.to_be_bytes());
    data.extend_from_slice(&component.to_be_bytes());
    data.extend_from_slice(&[0, 0]);
    data
}

/// The program of a face of the letters `A` to `J`, glyphs 1 to 10, its
/// glyphs from 4 on `glyphs`.
fn with_glyphs(glyphs: Vec<Vec<u8>>) -> Vec<u8> {
    with_glyphs_and_entries(glyphs, &[])
}

/// [`with_glyphs`]' program, its long `loca` entries `entries` -- each the
/// entry and the offset it is set to -- set.
fn with_glyphs_and_entries(glyphs: Vec<Vec<u8>>, entries: &[(usize, usize)]) -> Vec<u8> {
    let design = Design::new(
        "Test Face",
        &['A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J'],
    );
    let mut all: Vec<Vec<u8>> = (0..4).map(rectangle_glyph).collect();
    all.extend(glyphs);
    assert_eq!(all.len(), 11);
    let (glyf, mut loca) = glyf_and_loca(&all);
    for &(entry, offset) in entries {
        loca[4 * entry..4 * entry + 4]
            .copy_from_slice(&u32::try_from(offset).unwrap().to_be_bytes());
    }
    font_file_with(&design, vec![(*b"glyf", glyf), (*b"loca", loca)])
}

/// A composite glyph's data of the components `components`, each at no
/// offset.
fn composite_of(components: &[u16]) -> Vec<u8> {
    let mut data = (-1_i16).to_be_bytes().to_vec();
    for field in [50_i16, 0, 100, 700] {
        data.extend_from_slice(&field.to_be_bytes());
    }
    for (i, component) in components.iter().enumerate() {
        // ARGS_ARE_XY_VALUES, and MORE_COMPONENTS but for the last.
        let flags: u16 = if i + 1 < components.len() {
            0x0022
        } else {
            0x0002
        };
        data.extend_from_slice(&flags.to_be_bytes());
        data.extend_from_slice(&component.to_be_bytes());
        data.extend_from_slice(&[0, 0]);
    }
    data
}

/// The glyphs and causes `document` recorded `code` of.
fn glyph_causes(document: &Document, code: Code) -> Vec<(u32, Option<&'static str>)> {
    said(document)
        .into_iter()
        .filter(|diagnostic| diagnostic.code == code)
        .map(|diagnostic| (diagnostic.glyph.unwrap(), diagnostic.cause))
        .collect()
}

/// Verifies: REQ-PDF-211. Technique: partition (each rule a glyph can
/// break, a composite over a glyph that breaks one, a composite naming
/// itself), boundary. Oracle: specification (ISO/IEC 14496-22 section
/// 5.3.3: contour ends increase, a glyph's flags and coordinates lie within
/// its data, a component names one of `maxp.numGlyphs` glyphs, and
/// components nest no deeper than the reader's bound; a glyph that breaks a
/// rule is drawn as nothing and said with its glyph and cause, as FreeType
/// refuses it and PDFium and MuPDF show nothing -- the consensus of
/// decision 0254 section 8 --, and a glyph that keeps them is drawn; each
/// glyph is judged once, as its program is read, and said whether drawn
/// or not).
///
/// The class "glyph: atomos draws, FreeType not" of `q2diff-tt.tsv`:
/// `Invalid_Outline` (354, up to 126,028 units drawn on a 2,048-unit em)
/// and `Invalid_Composite` (299).
#[test]
fn a_glyph_that_breaks_its_table_s_rules_is_drawn_as_nothing_and_said() {
    let program = with_glyphs(vec![
        // 4: two contours whose ends do not increase.
        simple_glyph(&[2, 2], 3, &[]),
        // 5: four points' flags, three there.
        simple_glyph(&[3], 3, &[]),
        // 6: a component past the program's eleven glyphs.
        composite_glyph(11),
        // 7: a component of the glyph that breaks a rule.
        composite_glyph(4),
        // 8: a component of itself.
        composite_glyph(8),
        // 9: a component of glyph 2, whole.
        composite_glyph(2),
        // 10: a whole glyph after them.
        rectangle_glyph(10),
    ]);
    let document = truetype(&program);
    let font = font_of(&document);
    // Each glyph is judged as the program is read: the glyphs that break a
    // rule are said before any of them is drawn.
    assert!(same_box(glyph_box(&font, 9).unwrap(), rectangle(2)));
    assert!(same_box(glyph_box(&font, 10).unwrap(), rectangle(10)));
    assert!(same_box(glyph_box(&font, 1).unwrap(), rectangle(1)));
    assert_eq!(
        glyph_causes(&document, Code::FontGlyphInvalid),
        [
            (4, Some("its contours' last points do not increase")),
            (
                5,
                Some("its contours, flags, coordinates or components run past its data")
            ),
            (
                6,
                Some("a component names a glyph past the program's glyphs")
            ),
            (7, Some("its contours' last points do not increase")),
            (8, Some("its components nest deeper than 64 glyphs")),
        ]
    );
    for glyph in 4..=8 {
        assert_eq!(glyph_box(&font, glyph), None, "glyph {glyph}");
    }
    // Said once for the program and the glyph, however often drawn.
    assert!(glyph_box(&font, 4).is_none());
    assert_eq!(
        glyphs_said(&document, Code::FontGlyphInvalid),
        [4, 5, 6, 7, 8]
    );
    assert_eq!(
        glyphs_said(&document, Code::FontGlyphBroken),
        Vec::<u32>::new()
    );
}

/// Verifies: REQ-PDF-213. Technique: fault-injection (a CFF glyph whose
/// charstring calls a subroutine the program has none of, where it would
/// end). Oracle: specification (CONTRIBUTING section 6a: nothing silent; a
/// glyph broken off where it is drawn keeps what it drew -- here the
/// rectangle's four sides -- and is said once for the program and the
/// glyph, with the reader's cause).
#[test]
fn a_glyph_broken_off_where_it_is_drawn_keeps_what_it_drew_and_is_said_once() {
    let mut program = cff::Program::named("TestCFF", &["A", "B", "C"]).bytes();
    let own = cff::charstring(2);
    let at = program
        .windows(own.len())
        .position(|window| window == own.as_slice())
        .unwrap();
    // `callsubr` in place of `endchar`.
    program[at + own.len() - 1] = 10;
    let document = Pdf::with_font(
        "<< /Type /Font /Subtype /Type1 /BaseFont /TestCFF /Encoding /WinAnsiEncoding \
         /FirstChar 65 /LastChar 67 /Widths [500 500 500] /FontDescriptor 5 0 R >>",
    )
    .object(5, &descriptor("TestCFF", 32, "/FontFile3 6 0 R"))
    .stream(6, "/Subtype /Type1C", &program)
    .open();
    let font = font_of(&document);
    for _ in 0..2 {
        let drawn = drawn_box(&font, byte(b'B')).unwrap();
        assert!(same_box(drawn, rectangle(2)), "{drawn:?}");
    }
    assert!(same_box(
        drawn_box(&font, byte(b'A')).unwrap(),
        rectangle(1)
    ));
    let broken: Vec<Diagnostic> = said(&document)
        .into_iter()
        .filter(|diagnostic| diagnostic.code == Code::FontGlyphBroken)
        .collect();
    assert_eq!(broken.len(), 1);
    assert_eq!(broken[0].glyph, Some(2));
    assert_eq!(broken[0].object.map(|object| object.number), Some(6));
    assert_eq!(broken[0].cause, Some("its data is malformed"));
}

/// Verifies: REQ-PDF-213, REQ-PDF-41. Technique: partition (a code of no
/// text, of text of two characters, of a character the face lacks, and of
/// one it has). Oracle: specification (ISO 32000-2 section 9.10.2 and
/// decision 0254 section 5: a substitute draws a code by the one character
/// its text gives; a code of none draws nothing -- the substitute's
/// `.notdef`, hidden -- and is said, never the substitute's glyph of the
/// CID's number, which is another face's).
#[test]
fn a_substitute_s_code_of_no_one_character_it_draws_is_a_hidden_notdef_said() {
    let to_unicode = b"/CIDInit /ProcSet findresource begin 12 dict begin begincmap \
        1 begincodespacerange <0000> <FFFF> endcodespacerange \
        3 beginbfchar <0024> <0041> <0025> <00410042> <0026> <4E00> endbfchar \
        endcmap CMapName currentdict /CMap defineresource pop end end";
    let document = Pdf::with_font(
        "<< /Type /Font /Subtype /Type0 /BaseFont /Helvetica /Encoding /Identity-H \
         /DescendantFonts [7 0 R] /ToUnicode 8 0 R >>",
    )
    .object(5, &descriptor("Helvetica", 32, ""))
    .object(
        7,
        "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /Helvetica /CIDSystemInfo \
         << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor 5 0 R >>",
    )
    .stream(8, "", to_unicode)
    .open();
    let font = font_of(&document);
    let code = |value: u32| CharacterCode { value, length: 2 };
    // A, which Helvetica's face draws.
    assert_ne!(font.map_code(code(0x24)), GlyphId::NOTDEF);
    assert!(drawn_box(&font, code(0x24)).is_some());
    // Two characters, a character the face lacks, and no text at all.
    for value in [0x25, 0x26, 0x27] {
        assert_eq!(font.map_code(code(value)), GlyphId::NOTDEF, "{value:#x}");
        assert_eq!(drawn_box(&font, code(value)), None, "{value:#x}");
    }
    let unmapped: Vec<Diagnostic> = said(&document)
        .into_iter()
        .filter(|diagnostic| diagnostic.code == Code::FontCodeUnmapped)
        .collect();
    assert_eq!(unmapped.len(), 1);
    assert_eq!(unmapped[0].object.map(|object| object.number), Some(4));
}

/// Verifies: REQ-PDF-209. Technique: boundary (the last offset four bytes
/// past the table, the budget's room on either side of the repair).
/// Oracle: specification (section 5.3.2: the last glyph's data ends at the
/// table's end, so a glyph whose pair ends past it is read by its own
/// length, as FreeType's `tt_face_get_location` reads the last entry to the
/// table's end, and said; where the budget refuses the repair, the glyph
/// skrifa cannot place is said broken, never drawn as nothing in silence).
///
/// The review's case of a subset whose last `loca` entry lies past `glyf`.
#[test]
fn a_last_offset_past_the_glyf_table_is_read_to_the_glyph_s_own_end_and_said() {
    let design = eight_letters();
    let program = with_entry(&design, 9, 9 * GLYPH_BYTES + 4);
    let document = truetype(&program);
    let font = font_of(&document);
    for glyph in 0..=8 {
        assert!(
            same_box(glyph_box(&font, glyph).unwrap(), rectangle(glyph)),
            "glyph {glyph}"
        );
    }
    assert_eq!(
        said(&document)
            .into_iter()
            .map(|diagnostic| (diagnostic.code, diagnostic.glyph))
            .collect::<Vec<_>>(),
        [(Code::FontGlyphRelocated, Some(8))]
    );
    let mut seen = Vec::new();
    for room in (0..4 * program.len()).step_by(8) {
        let said = said_with_room(&program, u64::try_from(room).unwrap(), b'H');
        // The fewest rooms stop the objects before the program.
        let class = match codes_in(&said).as_slice() {
            [Code::BudgetExhausted]
            | [.., Code::FontProgramBroken]
            | [Code::FontProgramBroken, ..] => "unread",
            [Code::BudgetExhausted, Code::FontGlyphBroken] => {
                assert_eq!(
                    said[1].cause,
                    Some(
                        "its data lies outside the glyf table, or it exceeds a limit of the reader's"
                    )
                );
                "unrepaired"
            }
            [Code::FontGlyphRelocated] => "repaired",
            codes => panic!("{room}: {codes:?}"),
        };
        if seen.last() != Some(&class) {
            seen.push(class);
        }
    }
    assert!(
        seen.ends_with(&["unread", "unrepaired", "repaired"]),
        "{seen:?}"
    );
}

/// Verifies: REQ-PDF-209, REQ-PDF-211. Technique: partition (a faulty
/// glyph whose pair descends, and one whose pair ascends). Oracle:
/// specification (section 5.3.3; a glyph that breaks the table's rules is
/// drawn as nothing whatever its length, so the repair copies none of it
/// and says it, and every glyph after it keeps its own data).
///
/// The review's case: the repair copied a faulty glyph's data to the end of
/// the table, and the glyphs after it met the copy's bound.
#[test]
fn a_glyph_the_repair_finds_faulty_is_left_empty_and_said_and_the_rest_kept() {
    let glyphs = vec![
        // 4: two contours whose ends do not increase.
        simple_glyph(&[2, 2], 3, &[]),
        rectangle_glyph(5),
        rectangle_glyph(6),
        rectangle_glyph(7),
        rectangle_glyph(8),
        // 9: a component past the program's eleven glyphs.
        composite_glyph(11),
        rectangle_glyph(10),
    ];
    // Glyph 10 begins at glyph 1's data: glyph 9's pair descends.
    let program = with_glyphs_and_entries(glyphs, &[(10, GLYPH_BYTES)]);
    let document = truetype(&program);
    let font = font_of(&document);
    for glyph in [4, 9] {
        assert_eq!(glyph_box(&font, glyph), None, "glyph {glyph}");
    }
    for glyph in [1, 2, 3, 5, 6, 7, 8] {
        assert!(
            same_box(glyph_box(&font, glyph).unwrap(), rectangle(glyph)),
            "glyph {glyph}"
        );
    }
    assert!(same_box(glyph_box(&font, 10).unwrap(), rectangle(1)));
    assert_eq!(
        glyph_causes(&document, Code::FontGlyphInvalid),
        [
            (4, Some("its contours' last points do not increase")),
            (
                9,
                Some("a component names a glyph past the program's glyphs")
            ),
        ]
    );
    assert_eq!(
        glyphs_said(&document, Code::FontGlyphRelocated),
        Vec::<u32>::new()
    );
}

/// Verifies: REQ-PDF-209, REQ-PDF-211. Technique: partition (one `loca`
/// read as written, and the same with its last offset past the table, which
/// the repair rewrites). Oracle: specification (sections 5.3.2 and 5.3.3:
/// a glyph's data lies between its offset and the next; a glyph its
/// ascending pair cuts short runs past its data, and is drawn as nothing
/// and said the same way whether or not its program is repaired -- one
/// reading of one defect).
///
/// The review's finding: the repair read such a glyph by its own length and
/// drew it, while the program read as written drew it as nothing.
#[test]
fn a_glyph_its_ascending_pair_cuts_short_is_read_alike_with_and_without_the_repair() {
    let glyphs: Vec<Vec<u8>> = (4..=10).map(rectangle_glyph).collect();
    // Entry 5 twenty bytes into glyph 4's 34; then entry 11 past the table.
    let cut = (5, 4 * GLYPH_BYTES + 20);
    let past = (11, 11 * GLYPH_BYTES + 4);
    let mut readings = Vec::new();
    for (entries, relocated) in [(&[cut][..], &[][..]), (&[cut, past][..], &[10][..])] {
        let document = truetype(&with_glyphs_and_entries(glyphs.clone(), entries));
        let font = font_of(&document);
        assert_eq!(glyph_box(&font, 4), None, "{entries:?}");
        for glyph in [1, 2, 3, 6, 7, 8, 9, 10] {
            assert!(
                same_box(glyph_box(&font, glyph).unwrap(), rectangle(glyph)),
                "{entries:?}: glyph {glyph}"
            );
        }
        let invalid = glyph_causes(&document, Code::FontGlyphInvalid);
        assert!(
            invalid.contains(&(
                4,
                Some("its contours, flags, coordinates or components run past its data")
            )),
            "{entries:?}: {invalid:?}"
        );
        assert_eq!(
            glyphs_said(&document, Code::FontGlyphRelocated),
            relocated,
            "{entries:?}"
        );
        readings.push(invalid);
    }
    assert_eq!(readings[0], readings[1]);
}

/// A face of the thirty letters `A` to `Z` and `a` to `d`, glyphs 1 to 30.
fn thirty_letters() -> Design {
    let letters: Vec<char> = ('A'..='Z').chain('a'..='d').collect();
    Design::new("Test Face", &letters)
}

/// Verifies: REQ-PDF-211, REQ-PDF-209. Technique: boundary (thirty-one
/// glyphs that break a rule, thirty a repair relocates: past the sixteen
/// said one by one). Oracle: specification (REQ-PDF-211: a program says
/// sixteen glyphs of each code one by one and one more diagnostic of the
/// code counting the rest, so that a broken program -- a CJK subset of
/// 5,000 glyphs whose `loca` descends -- fills no document's 4,096 kept
/// diagnostics; each glyph is still drawn as its reading gives).
#[test]
fn a_program_says_sixteen_glyphs_of_a_kind_and_counts_the_rest() {
    let broken: Vec<Vec<u8>> = (0..=30).map(|_| simple_glyph(&[2, 2], 3, &[])).collect();
    let (glyf, loca) = glyf_and_loca(&broken);
    let invalid = font_file_with(&thirty_letters(), vec![(*b"glyf", glyf), (*b"loca", loca)]);
    let mut descending = thirty_letters();
    descending.loca = Loca::Descending;
    for (program, code, count, drawn) in [
        (invalid, Code::FontGlyphInvalid, 31, false),
        (font_file(&descending), Code::FontGlyphRelocated, 30, true),
    ] {
        let document = truetype(&program);
        let font = font_of(&document);
        for glyph in 1..=30 {
            assert_eq!(glyph_box(&font, glyph).is_some(), drawn, "{code}: {glyph}");
        }
        let of_code: Vec<Diagnostic> = said(&document)
            .into_iter()
            .filter(|diagnostic| diagnostic.code == code)
            .collect();
        assert_eq!(
            of_code
                .iter()
                .filter_map(|diagnostic| diagnostic.glyph)
                .collect::<Vec<_>>(),
            (0..16).collect::<Vec<_>>(),
            "{code}"
        );
        assert_eq!(
            of_code
                .iter()
                .filter(|diagnostic| diagnostic.glyph.is_none())
                .map(|diagnostic| diagnostic.glyphs)
                .collect::<Vec<_>>(),
            [Some(count - 16)],
            "{code}"
        );
    }
}

/// Verifies: REQ-PDF-209. Technique: boundary (glyphs sharing one glyph's
/// data until the copy passes twice the table). Oracle: specification
/// (decision 0254 section 1: the repair's copy, and the walks that measure
/// it, are bounded by twice the `glyf` table; a glyph past the bound is
/// left empty and said, and those before it are kept).
#[test]
fn a_repair_whose_copy_would_pass_twice_the_table_leaves_the_glyph_past_it_said() {
    // 4: a glyph of 300 bytes, which glyphs 6, 8 and 10 begin at too.
    let big = simple_glyph(&[285], 286, &[]);
    assert_eq!(big.len(), 300);
    let at = 4 * GLYPH_BYTES;
    let glyphs = vec![
        big,
        rectangle_glyph(5),
        rectangle_glyph(6),
        rectangle_glyph(7),
        rectangle_glyph(8),
        rectangle_glyph(9),
        rectangle_glyph(10),
    ];
    let program = with_glyphs_and_entries(glyphs, &[(6, at), (8, at), (10, at)]);
    let document = truetype(&program);
    let font = font_of(&document);
    for glyph in [1, 5, 7, 9] {
        assert!(
            same_box(glyph_box(&font, glyph).unwrap(), rectangle(glyph)),
            "glyph {glyph}"
        );
    }
    // Glyphs 6, 8 and 10 ascend to offsets 368, 436 and 504 bytes on, and
    // each is copied as its own 300: the copy's 1,280 bytes end in glyph
    // 10.
    for glyph in [4, 6, 8] {
        assert!(glyph_box(&font, glyph).is_some(), "glyph {glyph}");
    }
    assert_eq!(glyph_box(&font, 10), None);
    assert_eq!(
        glyph_causes(&document, Code::FontGlyphInvalid),
        [(
            10,
            Some("its loca shares its data past twice the glyf table")
        )]
    );
    assert_eq!(glyphs_said(&document, Code::FontGlyphRelocated), [5, 7, 9]);
}

/// Verifies: REQ-PDF-210, REQ-PDF-209. Technique: boundary (every room from
/// none to more than the program and its copy need; a `loca` of long and
/// of short offsets). Oracle: specification (an `indexToLocFormat` other
/// than 0 or 1 is read by `loca`'s length and said; short offsets are read
/// as written, and long ones only as the repair rewrites them -- where the
/// budget refuses that, the program is refused with its cause, never read
/// as short offsets in silence).
#[test]
fn an_undefined_format_of_long_offsets_the_repair_cannot_rewrite_is_refused_and_said() {
    let mut design = eight_letters();
    design.loca = Loca::Format(2);
    for (program, classes) in [
        (font_file(&design), &["unread", "unrewritten", "read"][..]),
        (with_short_loca(&design), &["unread", "read"][..]),
    ] {
        let mut seen = Vec::new();
        for room in (0..4 * program.len()).step_by(8) {
            let said = said_with_room(&program, u64::try_from(room).unwrap(), b'A');
            let unrewritten = said.iter().any(|diagnostic| {
                diagnostic.code == Code::FontProgramBroken
                    && diagnostic.cause
                        == Some(
                            "head's indexToLocFormat is neither 0 nor 1, and its long loca \
                             could not be rewritten",
                        )
            });
            let class = match (codes_in(&said).as_slice(), unrewritten) {
                ([Code::FontLocaFormatUndefined], false) => "read",
                ([Code::BudgetExhausted, Code::FontProgramBroken, ..], true) => "unrewritten",
                // The fewest rooms stop the objects, or the program's
                // decode, before the program is read.
                ([Code::BudgetExhausted, ..], false) => "unread",
                (codes, _) => panic!("{room}: {codes:?}"),
            };
            if seen.last() != Some(&class) {
                seen.push(class);
            }
        }
        assert!(seen.ends_with(classes), "{seen:?}");
    }
}

/// Verifies: REQ-PDF-213, REQ-PDF-250, REQ-PDF-46. Technique: boundary (a
/// composite of one component more than `read-fonts` lets a drawing follow,
/// read as written and by the repair, and one whose components hold more
/// points than it lets an outline hold). Oracle: specification
/// (CONTRIBUTING section 6a: a glyph skrifa refuses to prepare is said
/// broken with its cause, never drawn as nothing in silence; a composite
/// whose records pass the bound a drawing reads is drawn as nothing and
/// said invalid as the program is read, alike with and without the
/// repair, the walk that judges it stopping at the same bound).
#[test]
fn a_glyph_past_the_reader_s_limits_is_drawn_as_nothing_and_said() {
    // 4 to 8: a glyph of 65,535 points each.
    let mut glyphs: Vec<Vec<u8>> = (0..5)
        .map(|_| simple_glyph(&[65_534], 65_535, &[]))
        .collect();
    // 9: the five together, more points than an outline may hold.
    glyphs.push(composite_of(&[4, 5, 6, 7, 8]));
    // 10: one component more than a drawing may read.
    glyphs.push(composite_of(&[1; 2049]));
    let drawn = "its data lies outside the glyf table, or it exceeds a limit of the reader's";
    let records = "its components hold more than 2048 records through every level";
    // As written, and with glyph 10's pair descending, its last offset
    // set to 0: the repair, which measures it by its own data, stops at
    // the same bound, and leaves it empty.
    for entries in [&[][..], &[(11, 0)][..]] {
        let document = truetype(&with_glyphs_and_entries(glyphs.clone(), entries));
        let font = font_of(&document);
        assert!(glyph_box(&font, 4).is_some());
        for glyph in [9, 10] {
            assert_eq!(glyph_box(&font, glyph), None, "glyph {glyph}");
        }
        assert_eq!(
            glyph_causes(&document, Code::FontGlyphBroken),
            [(9, Some(drawn))]
        );
        assert_eq!(
            glyph_causes(&document, Code::FontGlyphInvalid),
            [(10, Some(records))]
        );
    }
}

/// Verifies: REQ-PDF-250, REQ-PDF-211. Technique: boundary (the records a
/// drawing of a composite reads through two levels: 40 of a composite of 51
/// records, 2,080 in all, and 40 of one of 50, 2,040). Oracle:
/// specification (`read-fonts` 0.47.0 `src/tables/glyf/outline/plan.rs:
/// 209-235` reads every record of each composite it follows, each time it
/// follows it; a drawing reads no more than 2,048 records, so a glyph whose
/// drawing would read more is drawn as nothing and said -- attack-r30's
/// F12, 2,048 composites of two million records each), and the composite
/// within the bound is drawn.
#[test]
fn a_composite_whose_drawing_reads_more_records_than_the_bound_is_drawn_as_nothing() {
    let records = "its components hold more than 2048 records through every level";
    for (inner, within) in [(51, false), (50, true)] {
        let program = with_glyphs(vec![
            // 4: a composite of `inner` records of glyph 1.
            composite_of(&vec![1; inner]),
            // 5: 40 records of glyph 4.
            composite_of(&[4; 40]),
            rectangle_glyph(6),
            rectangle_glyph(7),
            rectangle_glyph(8),
            rectangle_glyph(9),
            rectangle_glyph(10),
        ]);
        let document = truetype(&program);
        let font = font_of(&document);
        assert!(glyph_box(&font, 4).is_some(), "{inner}");
        assert_eq!(glyph_box(&font, 5).is_some(), within, "{inner}");
        assert!(same_box(glyph_box(&font, 6).unwrap(), rectangle(6)));
        let said = glyph_causes(&document, Code::FontGlyphInvalid);
        if within {
            assert_eq!(said, [], "{inner}");
        } else {
            assert_eq!(said, [(5, Some(records))], "{inner}");
        }
    }
}

/// Verifies: REQ-PDF-250, REQ-PDF-211. Technique: equivalence partitioning
/// (a component naming its glyph in three bytes: one that breaks the
/// table's rules, one that keeps them). Oracle: `read-fonts` 0.47.0
/// `src/tables/glyf.rs:649-655`, by which `skrifa` draws a component whose
/// flags hold 0x2000 as the glyph its three bytes name; the glyph judged is
/// that glyph (attack-r30's F14: read in two bytes, the record named glyph
/// 0, and a broken glyph was drawn past the crate's checks).
#[test]
fn a_component_named_in_three_bytes_is_judged_as_the_glyph_drawn() {
    let three_bytes = |component: u8| {
        let mut data = (-1_i16).to_be_bytes().to_vec();
        for field in [50_i16, 0, 100, 700] {
            data.extend_from_slice(&field.to_be_bytes());
        }
        // GID_IS_24BIT and ARGS_ARE_XY_VALUES, byte arguments 0 and 0.
        data.extend_from_slice(&0x2002_u16.to_be_bytes());
        data.extend_from_slice(&[0, 0, component, 0, 0]);
        data
    };
    let program = with_glyphs(vec![
        // 4: two contours whose ends do not increase.
        simple_glyph(&[2, 2], 3, &[]),
        // 5: a component of glyph 4, named in three bytes.
        three_bytes(4),
        // 6: a component of glyph 2, named in three bytes.
        three_bytes(2),
        rectangle_glyph(7),
        rectangle_glyph(8),
        rectangle_glyph(9),
        rectangle_glyph(10),
    ]);
    let document = truetype(&program);
    let font = font_of(&document);
    assert_eq!(glyph_box(&font, 5), None);
    assert!(same_box(glyph_box(&font, 6).unwrap(), rectangle(2)));
    assert_eq!(
        glyph_causes(&document, Code::FontGlyphInvalid),
        [
            (4, Some("its contours' last points do not increase")),
            (5, Some("its contours' last points do not increase")),
        ]
    );
}

/// Verifies: REQ-PDF-211. Technique: boundary (a chain of composites, each
/// of the one below it, over one whole glyph: the composite 64 levels
/// above it and the one 65 levels above). Oracle: specification
/// (`read-fonts`' `MAX_RECURSION_DEPTH`, 64, the deepest its drawing
/// follows components: the composite past it is drawn as nothing and said
/// once, those within it judged whole).
#[test]
fn a_chain_of_components_past_64_levels_is_drawn_as_nothing_and_said() {
    let characters: Vec<char> = (0x100..0x143).filter_map(char::from_u32).collect();
    let design = Design::new("Test Face", &characters);
    // 0 and 1: whole glyphs; from 2 on, each a composite of the one before.
    let mut glyphs = vec![rectangle_glyph(0), rectangle_glyph(1)];
    glyphs.extend((2..=66).map(|glyph| composite_glyph(glyph - 1)));
    let (glyf, loca) = glyf_and_loca(&glyphs);
    let document = truetype(&font_file_with(
        &design,
        vec![(*b"glyf", glyf), (*b"loca", loca)],
    ));
    let font = font_of(&document);
    assert!(same_box(glyph_box(&font, 2).unwrap(), rectangle(1)));
    assert_eq!(glyph_box(&font, 66), None);
    assert_eq!(
        glyph_causes(&document, Code::FontGlyphInvalid),
        [(66, Some("its components nest deeper than 64 glyphs"))]
    );
}
