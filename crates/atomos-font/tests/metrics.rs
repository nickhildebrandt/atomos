// SPDX-License-Identifier: Apache-2.0

//! The faces held to their files and their files to what OpenType says
//! they hold: each face's bytes to the digest the release publishes, every
//! advance the reader answers to the advance the font's own `hmtx` table
//! holds for the glyph its own `cmap` maps the character to -- read here
//! straight from the bytes, by the specification's layout, as the oracle
//! -- and the widths to the metric compatibility the faces were made for.

use atomos_font::{Face, Malformed, Undrawn, read};
use skrifa::string::StringId;
use skrifa::{FontRef, MetadataProvider};

/// The big-endian `u16` at `at` in `bytes`.
fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

/// The big-endian `u32` at `at` in `bytes`.
fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// The bytes of the table `tag` of the font `font`, by its table directory
/// (OpenType, "Table directory": a 12-byte header, then 16-byte records
/// of tag, checksum, offset and length).
fn table(font: &[u8], tag: [u8; 4]) -> &[u8] {
    let (offset, length) = place(font, tag);
    &font[offset..offset + length]
}

/// Where the table `tag` of `font` lies: its offset and its length.
fn place(font: &[u8], tag: [u8; 4]) -> (usize, usize) {
    let count = usize::from(u16_at(font, 4));
    let record = (0..count)
        .map(|index| 12 + 16 * index)
        .find(|record| font[*record..*record + 4] == tag)
        .unwrap_or_else(|| panic!("no table {tag:?}"));
    let offset = usize::try_from(u32_at(font, record + 8)).unwrap_or(usize::MAX);
    let length = usize::try_from(u32_at(font, record + 12)).unwrap_or(usize::MAX);
    (offset, length)
}

/// The glyph `cmap`'s Windows Unicode BMP subtable (platform 3, encoding
/// 1, format 4: segments of end and start codes, deltas and range
/// offsets) maps `code` to; nought, the missing glyph, where none.
fn glyph(cmap: &[u8], code: u16) -> u16 {
    let count = usize::from(u16_at(cmap, 2));
    let subtable = (0..count)
        .map(|index| 4 + 8 * index)
        .find(|record| u16_at(cmap, *record) == 3 && u16_at(cmap, record + 2) == 1)
        .map_or_else(
            || panic!("no Windows Unicode BMP subtable"),
            |record| usize::try_from(u32_at(cmap, record + 4)).unwrap_or(usize::MAX),
        );
    let format4 = &cmap[subtable..];
    assert_eq!(u16_at(format4, 0), 4, "the BMP subtable is of format 4");
    let segments = usize::from(u16_at(format4, 6) / 2);
    let ends = 14;
    let starts = ends + 2 * segments + 2;
    let deltas = starts + 2 * segments;
    let range_offsets = deltas + 2 * segments;
    for segment in 0..segments {
        let end = u16_at(format4, ends + 2 * segment);
        if code > end {
            continue;
        }
        let start = u16_at(format4, starts + 2 * segment);
        if code < start {
            return 0;
        }
        let delta = u16_at(format4, deltas + 2 * segment);
        let range_offset = usize::from(u16_at(format4, range_offsets + 2 * segment));
        if range_offset == 0 {
            return code.wrapping_add(delta);
        }
        let at = range_offsets + 2 * segment + range_offset + 2 * usize::from(code - start);
        let found = u16_at(format4, at);
        return if found == 0 {
            0
        } else {
            found.wrapping_add(delta)
        };
    }
    0
}

/// The advance `hmtx` holds for `glyph`: its own long metric's, or the
/// last long metric's for a glyph past them (OpenType, "hmtx").
fn advance(font: &[u8], glyph: u16) -> u16 {
    let long_metrics = usize::from(u16_at(table(font, *b"hhea"), 34));
    let hmtx = table(font, *b"hmtx");
    let index = usize::from(glyph).min(long_metrics - 1);
    u16_at(hmtx, 4 * index)
}

/// Verifies: REQ-DIAGRAM-19. Technique: exhaustive. Oracle: reference.
#[test]
fn every_character_of_the_basic_plane_has_the_advance_the_font_s_own_tables_give_it() {
    for face in Face::ALL {
        let program = face.program();
        let metrics = face.metrics();
        let cmap = table(program, *b"cmap");
        let mut drawn = 0_u32;
        for code in 0..=u16::MAX {
            let Some(character) = char::from_u32(u32::from(code)) else {
                continue;
            };
            let glyph = glyph(cmap, code);
            let expected = (glyph != 0).then(|| advance(program, glyph));
            assert_eq!(
                metrics.advance(character),
                expected,
                "{face:?} U+{code:04X}"
            );
            drawn += u32::from(glyph != 0);
        }
        // Latin, Greek and Cyrillic at the least: more than two thousand.
        assert!(drawn > 2000, "{face:?} draws {drawn} characters");
    }
}

/// Verifies: REQ-DIAGRAM-19. Technique: partition. Oracle: reference.
#[test]
fn the_line_metrics_are_hhea_s_and_the_em_is_head_s() {
    for face in Face::ALL {
        let program = face.program();
        let metrics = face.metrics();
        let hhea = table(program, *b"hhea");
        let head = table(program, *b"head");
        assert_eq!(metrics.units_per_em(), u16_at(head, 18), "{face:?}");
        assert_eq!(
            metrics.ascender().to_be_bytes(),
            [hhea[4], hhea[5]],
            "{face:?}"
        );
        assert_eq!(
            metrics.descender().to_be_bytes(),
            [hhea[6], hhea[7]],
            "{face:?}"
        );
        assert_eq!(
            metrics.line_gap().to_be_bytes(),
            [hhea[8], hhea[9]],
            "{face:?}"
        );
    }
}

/// Verifies: REQ-DIAGRAM-19. Technique: partition. Oracle: specification.
#[test]
fn the_faces_keep_the_widths_they_were_made_compatible_with() {
    // Liberation Mono has Courier New's advance, 0.6 em, for every
    // character: 1229 of 2048 units.
    let mono = Face::MonoRegular.metrics();
    for character in ['i', 'W', ' ', '0', '/', ':', '\u{e9}'] {
        assert_eq!(mono.advance(character), Some(1229), "{character:?}");
    }
    // Liberation Sans has Arial's: the digits all 1139 units (0.556 em),
    // a space 569, `i` 455, `W` 1933; bold digits 1139 as well.
    let sans = Face::SansRegular.metrics();
    for digit in '0'..='9' {
        assert_eq!(sans.advance(digit), Some(1139), "{digit:?}");
        assert_eq!(
            Face::SansBold.metrics().advance(digit),
            Some(1139),
            "{digit:?}"
        );
    }
    assert_eq!(sans.advance(' '), Some(569));
    assert_eq!(sans.advance('i'), Some(455));
    assert_eq!(sans.advance('W'), Some(1933));
    assert_eq!(sans.units_per_em(), 2048);
}

/// Verifies: REQ-DIAGRAM-19. Technique: partition. Oracle: specification.
#[test]
fn a_width_is_the_sum_of_its_advances_or_the_first_character_not_drawn() {
    let sans = Face::SansRegular.metrics();
    assert_eq!(sans.width(""), Ok(0));
    assert_eq!(sans.width("10"), Ok(2278));
    assert_eq!(
        sans.width("a\u{2603}b\u{1f600}"),
        Err(Undrawn {
            character: '\u{2603}'
        })
    );
    assert_eq!(
        Undrawn {
            character: '\u{2603}'
        }
        .to_string(),
        "the font has no glyph for '\u{2603}' (U+2603)"
    );
}

/// Verifies: REQ-DIAGRAM-19. Technique: boundary. Oracle: reference.
#[test]
fn a_character_mapped_beyond_the_font_s_glyphs_is_not_drawn() {
    // Liberation Mono with `maxp` counting as many glyphs as the number
    // `cmap` gives the space's: the space's is the first beyond them.
    let mut cut = Face::MonoRegular.program().to_vec();
    let space = glyph(table(&cut, *b"cmap"), 0x20);
    assert!(space > 0, "the release maps the space");
    let at = place(&cut, *b"maxp").0 + 4;
    cut[at..at + 2].copy_from_slice(&space.to_be_bytes());
    let metrics =
        read(&cut).unwrap_or_else(|malformed| panic!("{}", atomos_error::said(&malformed)));
    assert_eq!(metrics.advance(' '), None);
    assert_eq!(metrics.width(" "), Err(Undrawn { character: ' ' }));
    // Unchanged, the space is drawn.
    assert_eq!(Face::MonoRegular.metrics().advance(' '), Some(1229));
}

/// Verifies: REQ-DIAGRAM-19. Technique: partition. Oracle: reference.
#[test]
fn each_face_is_the_release_s_file_and_names_its_family_and_weight() {
    // The SHA-256 of each file as the release publishes it.
    let published = [
        "76d04c18ea243f426b7de1f3ad208e927008f961dc5945e5aad352d0dfde8ee8",
        "788abee4c806d660e8aee46689dd8540cd4bb98da03dcc9d171ce3efd99a9173",
        "f2b83c763e8afd21709333370bed4774337fae82267937e2b5aea7e2fbd922c1",
    ];
    for (face, published) in Face::ALL.into_iter().zip(published) {
        let digest = atomos_cryptography::digest::content(face.program());
        assert_eq!(atomos_hexadecimal::encode(digest), published, "{face:?}");
    }
    // The family as each face's name table says it.
    let family = |face: Face| -> String {
        let font = FontRef::new(face.program())
            .unwrap_or_else(|error| panic!("{face:?}: {}", atomos_error::said(&error)));
        let names = font.localized_strings(StringId::FAMILY_NAME);
        let name = names
            .english_or_first()
            .unwrap_or_else(|| panic!("{face:?} names no family"));
        name.chars().collect()
    };
    assert_eq!(
        Face::ALL.map(family),
        ["Liberation Sans", "Liberation Sans", "Liberation Mono"]
    );
    assert_eq!(Face::ALL.map(Face::weight), [400, 700, 400]);
    assert!(format!("{:?}", Face::SansBold.metrics()).contains("units_per_em: 2048"));
}

/// Verifies: REQ-DIAGRAM-19. Technique: partition. Oracle: specification.
#[test]
fn what_is_no_font_or_lacks_a_table_is_refused_by_name() {
    assert!(matches!(read(b""), Err(Malformed::NoFont { .. })));
    assert!(matches!(
        read(b"not a font at all"),
        Err(Malformed::NoFont { .. })
    ));
    // A table directory of one table, `head`, and nothing it points at.
    let mut lone = vec![0, 1, 0, 0, 0, 1, 0, 16, 0, 0, 0, 0];
    lone.extend_from_slice(b"head");
    lone.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 28, 0, 0, 0, 54]);
    lone.resize(28 + 54, 0);
    let refused = read(&lone);
    assert!(
        matches!(
            refused,
            Err(Malformed::Table {
                table: "head" | "hhea"
            } | Malformed::Em { .. })
        ),
        "{refused:?}"
    );
    // The face with its em set to 4 units, below OpenType's 16.
    let program = Face::SansRegular.program();
    let mut small = program.to_vec();
    let (head, _) = place(program, *b"head");
    small[head + 18..head + 20].copy_from_slice(&4_u16.to_be_bytes());
    assert_eq!(read(&small).err(), Some(Malformed::Em { units: 4 }));
    assert_eq!(
        Malformed::Em { units: 4 }.to_string(),
        "the font's em is 4 units, outside OpenType's 16 to 16384"
    );
    // The face without its `hmtx`: its record's tag changed.
    let mut without = program.to_vec();
    let count = usize::from(u16_at(program, 4));
    let record = (0..count)
        .map(|index| 12 + 16 * index)
        .find(|record| &program[*record..*record + 4] == b"hmtx")
        .unwrap_or(0);
    without[record..record + 4].copy_from_slice(b"hmtz");
    assert_eq!(
        read(&without).err(),
        Some(Malformed::Table { table: "hmtx" })
    );
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-DIAGRAM-19. Technique: property. Oracle: invariant.
    #[test]
    fn any_bytes_are_read_or_refused_without_a_panic(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..512)) {
        let _ = read(&bytes);
    }

    /// Verifies: REQ-DIAGRAM-19. Technique: metamorphic. Oracle: relation.
    #[test]
    fn the_width_of_two_texts_set_together_is_the_sum_of_their_widths(
        first in "[ -~\u{a0}-\u{ff}]{0,24}",
        second in "[ -~\u{a0}-\u{ff}]{0,24}",
    ) {
        for face in Face::ALL {
            let metrics = face.metrics();
            let together = metrics.width(&format!("{first}{second}"));
            let apart = metrics.width(&first).and_then(|one| metrics.width(&second).map(|two| one + two));
            proptest::prop_assert_eq!(together, apart);
        }
    }
}
