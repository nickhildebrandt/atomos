// SPDX-License-Identifier: Apache-2.0

//! The faces as the release has them, and a subset of each cut by
//! `subset::cut`, read back by the one font reader and held to the face it
//! was cut from: its characters, its outlines, its metrics, its names and
//! its checksums.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use atomos_cryptography::digest::sha256;
use atomos_font::Face;
use atomos_font::subset::{self, Error, Names};
use proptest::prelude::*;
use skrifa::raw::tables::cmap::{Cmap, CmapSubtable, PlatformId};
use skrifa::raw::tables::glyf::Glyph;
use skrifa::raw::tables::loca::LocaGlyph;
use skrifa::raw::types::{GlyphId, Tag};
use skrifa::raw::{FontRef, TableProvider, TableRecord};

use common::latin;

/// The sum a font's checksum comes to (OpenType, `head`).
const FONT_CHECKSUM: u32 = 0xB1B0_AFBA;

/// The tables a subset holds, and no other.
const SUBSET_TABLES: [&[u8; 4]; 14] = [
    b"OS/2", b"cmap", b"cvt ", b"fpgm", b"gasp", b"glyf", b"head", b"hhea", b"hmtx", b"loca",
    b"maxp", b"name", b"post", b"prep",
];

/// The tables a subset copies byte for byte.
const VERBATIM: [&[u8; 4]; 7] = [
    b"cvt ", b"fpgm", b"gasp", b"hhea", b"hmtx", b"maxp", b"prep",
];

/// The face's own names a subset keeps.
const KEPT_NAMES: [u16; 10] = [0, 5, 7, 8, 9, 10, 11, 12, 13, 14];

/// The sum of `bytes` as big-endian 32-bit words, the last padded with
/// zeros, as the OpenType specification defines a table's checksum.
fn checksum(bytes: &[u8]) -> u32 {
    bytes.chunks(4).fold(0_u32, |sum, chunk| {
        let mut word = [0; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        sum.wrapping_add(u32::from_be_bytes(word))
    })
}

/// The font reader's reading of `bytes`.
fn read(bytes: &[u8]) -> FontRef<'_> {
    FontRef::new(bytes).expect("a font the font reader reads")
}

/// A table's bytes, as the font reader finds them.
fn table<'a>(font: &FontRef<'a>, tag: [u8; 4]) -> &'a [u8] {
    font.table_data(Tag::new(&tag))
        .map_or(&[], |data| data.as_bytes())
}

/// The subtable of `cmap` that `platform` and `encoding` name.
fn subtable<'a>(cmap: &Cmap<'a>, platform: PlatformId, encoding: u16) -> CmapSubtable<'a> {
    let record = cmap
        .encoding_records()
        .iter()
        .find(|record| record.platform_id() == platform && record.encoding_id() == encoding)
        .expect("an encoding record");
    record.subtable(cmap.offset_data()).expect("a subtable")
}

/// Every character a subtable maps, to its glyph, `.notdef` left out.
fn mapped(subtable: &CmapSubtable<'_>) -> BTreeMap<u32, u32> {
    subtable
        .iter()
        .map(|(code, glyph)| (code, glyph.to_u32()))
        .filter(|(_, glyph)| *glyph != 0)
        .collect()
}

/// What `characters` map to in `face`, by the Windows Unicode subtable the
/// release's faces carry: the characters a subset should map, U+FFFF and
/// those beyond the Basic Multilingual Plane left out, as `cut` says.
fn expected_mapping(face: &FontRef<'_>, characters: &BTreeSet<char>) -> BTreeMap<u32, u32> {
    let windows = subtable(&face.cmap().expect("a cmap"), PlatformId::Windows, 1);
    characters
        .iter()
        .map(|&character| u32::from(character))
        .filter(|code| *code < 0xFFFF)
        .filter_map(|code| Some((code, windows.map_codepoint(code)?.to_u32())))
        .filter(|(_, glyph)| *glyph != 0)
        .collect()
}

/// The glyphs a subset of `face` mapping `mapping` keeps: `.notdef`, the
/// mapped glyphs and their components, as the font reader reads them.
fn expected_glyphs(face: &FontRef<'_>, mapping: &BTreeMap<u32, u32>) -> BTreeSet<u32> {
    let loca = face.loca(None).expect("a loca");
    let glyf = face.glyf().expect("a glyf");
    let mut kept = BTreeSet::new();
    let mut pending: Vec<u32> = mapping.values().copied().chain([0]).collect();
    while let Some(glyph) = pending.pop() {
        if kept.insert(glyph)
            && let Some(LocaGlyph::Glyph(Glyph::Composite(composite))) =
                loca.get(GlyphId::new(glyph), &glyf)
        {
            pending.extend(
                composite
                    .components()
                    .map(|component| component.glyph.to_u32()),
            );
        }
    }
    kept
}

/// The bytes of glyph `glyph`'s outline in `font`, as its `loca` places
/// them.
fn outline<'a>(font: &FontRef<'a>, glyph: u32) -> &'a [u8] {
    let loca = font.loca(None).expect("a loca");
    let index = usize::try_from(glyph).expect("an index");
    let start = usize::try_from(loca.get_raw(index).expect("a start")).expect("an offset");
    let end = usize::try_from(loca.get_raw(index + 1).expect("an end")).expect("an offset");
    &table(font, *b"glyf")[start..end]
}

/// The names of `font`'s `name` table, in its order: each one's id, its
/// platform, encoding and language, and its text.
fn names_of(font: &FontRef<'_>) -> Vec<(u16, [u16; 3], String)> {
    let name = font.name().expect("a name table");
    name.name_record()
        .iter()
        .map(|record| {
            let text = record
                .string(name.string_data())
                .expect("a name")
                .chars()
                .collect();
            let place = [
                record.platform_id(),
                record.encoding_id(),
                record.language_id(),
            ];
            (record.name_id().to_u16(), place, text)
        })
        .collect()
}

/// `bytes` with the `head` table's `checkSumAdjustment` at `head` set to
/// zero.
fn unadjusted(bytes: &[u8], range: Range<usize>) -> Vec<u8> {
    let mut copy = bytes.to_vec();
    copy[range].fill(0);
    copy
}

/// Everything a subset of `face` for `characters` named `names` holds, per
/// the module's contract, held to the face as the font reader reads it.
#[expect(
    clippy::too_many_lines,
    reason = "one contract, checked table by table, reads best whole"
)]
fn holds_its_contract(face: Face, characters: &BTreeSet<char>) {
    let names = face.renamed();
    let cut = subset::cut(face.program(), characters, names).expect("a subset");
    let original = read(face.program());
    let subset = read(&cut);

    // The table directory: the tables, sorted, each at a word, each
    // checksum the table's, and the binary search fields per spec.
    let directory = subset.table_directory();
    assert_eq!(directory.sfnt_version(), 0x0001_0000);
    let tags: Vec<Tag> = directory
        .table_records()
        .iter()
        .map(TableRecord::tag)
        .collect();
    let wanted: Vec<Tag> = SUBSET_TABLES.iter().map(|tag| Tag::new(tag)).collect();
    assert_eq!(tags, wanted);
    assert_eq!(directory.num_tables(), 14);
    assert_eq!(directory.search_range(), 128);
    assert_eq!(directory.entry_selector(), 3);
    assert_eq!(directory.range_shift(), 14 * 16 - 128);
    let head = subset.head().expect("a head");
    let mut end: usize = 12 + 16 * 14;
    for record in directory.table_records() {
        let offset = usize::try_from(record.offset()).expect("an offset");
        assert_eq!(offset % 4, 0, "{} at {offset}", record.tag());
        assert_eq!(
            offset,
            end.next_multiple_of(4),
            "{} follows the one before",
            record.tag()
        );
        end = offset + usize::try_from(record.length()).expect("a length");
        let data = table(&subset, record.tag().to_be_bytes());
        let data = if record.tag() == Tag::new(b"head") {
            unadjusted(data, head.checksum_adjustment_byte_range())
        } else {
            data.to_vec()
        };
        assert_eq!(record.checksum(), checksum(&data), "{}", record.tag());
        assert!(
            cut[end..end.next_multiple_of(4)]
                .iter()
                .all(|byte| *byte == 0)
        );
    }
    assert_eq!(cut.len(), end.next_multiple_of(4));
    assert_eq!(checksum(&cut), FONT_CHECKSUM);

    // The characters: those the face maps, to the same glyph, and no other,
    // under both encoding records.
    let mapping = expected_mapping(&original, characters);
    let cmap = subset.cmap().expect("a cmap");
    let records: Vec<_> = cmap
        .encoding_records()
        .iter()
        .map(|record| {
            (
                record.platform_id(),
                record.encoding_id(),
                record.subtable_offset(),
            )
        })
        .collect();
    assert_eq!(records.len(), 2);
    assert_eq!((records[0].0, records[0].1), (PlatformId::Unicode, 3));
    assert_eq!((records[1].0, records[1].1), (PlatformId::Windows, 1));
    assert_eq!(records[0].2, records[1].2);
    let windows = subtable(&cmap, PlatformId::Windows, 1);
    assert!(matches!(windows, CmapSubtable::Format4(_)));
    assert_eq!(mapped(&windows), mapping);
    assert_eq!(mapped(&subtable(&cmap, PlatformId::Unicode, 3)), mapping);
    for character in characters {
        let found = windows.map_codepoint(*character).map(GlyphId::to_u32);
        let wanted = mapping.get(&u32::from(*character)).copied();
        assert_eq!(found.filter(|glyph| *glyph != 0), wanted, "{character:?}");
    }

    // The outlines: every kept glyph's bytes as the face has them, padded
    // to a word, every other glyph empty, offsets long.
    let glyph_count = original.maxp().expect("a maxp").num_glyphs();
    assert_eq!(subset.maxp().expect("a maxp").num_glyphs(), glyph_count);
    assert_eq!(head.index_to_loc_format(), 1);
    assert_eq!(
        table(&subset, *b"loca").len(),
        4 * (usize::from(glyph_count) + 1)
    );
    let kept = expected_glyphs(&original, &mapping);
    for glyph in 0..u32::from(glyph_count) {
        let found = outline(&subset, glyph);
        if kept.contains(&glyph) {
            let wanted = outline(&original, glyph);
            assert_eq!(&found[..wanted.len()], wanted, "glyph {glyph}");
            assert_eq!(
                found.len(),
                wanted.len().next_multiple_of(4),
                "glyph {glyph}"
            );
            assert!(
                found[wanted.len()..].iter().all(|byte| *byte == 0),
                "glyph {glyph}"
            );
        } else {
            assert!(found.is_empty(), "glyph {glyph} is not kept");
        }
    }

    // The metrics.
    let (original_metrics, subset_metrics) = (
        original.hmtx().expect("an hmtx"),
        subset.hmtx().expect("an hmtx"),
    );
    for glyph in 0..u32::from(glyph_count) {
        let glyph = GlyphId::new(glyph);
        assert_eq!(
            subset_metrics.advance(glyph),
            original_metrics.advance(glyph)
        );
        assert_eq!(
            subset_metrics.side_bearing(glyph),
            original_metrics.side_bearing(glyph)
        );
    }
    for tag in VERBATIM {
        assert_eq!(
            table(&subset, *tag),
            table(&original, *tag),
            "{}",
            Tag::new(tag)
        );
    }

    // The names: the face's own of the kept ids, and the new ones, all for
    // Windows in English.
    let windows_english = [3, 1, 0x0409];
    let full = format!("{} {}", names.family, names.style);
    let mut wanted: BTreeMap<u16, String> = names_of(&original)
        .into_iter()
        .filter(|(id, place, _)| KEPT_NAMES.contains(id) && *place == windows_english)
        .map(|(id, _, text)| (id, text))
        .collect();
    for (id, text) in [
        (1, names.family.to_owned()),
        (2, names.style.to_owned()),
        (3, format!("{full}; subset")),
        (4, full),
        (6, names.postscript.to_owned()),
    ] {
        wanted.insert(id, text);
    }
    let found = names_of(&subset);
    assert!(found.iter().all(|(_, place, _)| *place == windows_english));
    assert!(
        found.windows(2).all(|pair| pair[0].0 < pair[1].0),
        "sorted by name id, each once"
    );
    let found: BTreeMap<u16, String> = found.into_iter().map(|(id, _, text)| (id, text)).collect();
    assert_eq!(found, wanted);
    for id in [1, 2, 3, 4, 6] {
        assert!(
            !found[&id].contains("Liberation"),
            "name {id}: {}",
            found[&id]
        );
    }

    // OS/2: the face's own, but the first and the last character mapped.
    let os2 = subset.os2().expect("an OS/2");
    let first = mapping.keys().next().copied().unwrap_or(0xFFFF);
    let last = mapping.keys().next_back().copied().unwrap_or(0xFFFF);
    assert_eq!(u32::from(os2.us_first_char_index()), first);
    assert_eq!(u32::from(os2.us_last_char_index()), last);
    let mut os2_bytes = table(&subset, *b"OS/2").to_vec();
    os2_bytes[os2.us_first_char_index_byte_range()].copy_from_slice(
        &original
            .os2()
            .expect("an OS/2")
            .us_first_char_index()
            .to_be_bytes(),
    );
    os2_bytes[os2.us_last_char_index_byte_range()].copy_from_slice(
        &original
            .os2()
            .expect("an OS/2")
            .us_last_char_index()
            .to_be_bytes(),
    );
    assert_eq!(os2_bytes, table(&original, *b"OS/2"));

    // head: the face's own, but its adjustment and its offsets' format.
    let original_head = original.head().expect("a head");
    let mut head_bytes = unadjusted(
        table(&subset, *b"head"),
        head.checksum_adjustment_byte_range(),
    );
    head_bytes[head.index_to_loc_format_byte_range()]
        .copy_from_slice(&original_head.index_to_loc_format().to_be_bytes());
    assert_eq!(
        head_bytes,
        unadjusted(
            table(&original, *b"head"),
            original_head.checksum_adjustment_byte_range()
        )
    );

    // post: version 3.0, the face's angle, underline and pitch, no hints.
    let post = subset.post().expect("a post");
    let original_post = original.post().expect("a post");
    assert_eq!(table(&subset, *b"post").len(), 32);
    assert_eq!(post.version().to_major_minor(), (3, 0));
    assert_eq!(post.italic_angle(), original_post.italic_angle());
    assert_eq!(
        post.underline_position(),
        original_post.underline_position()
    );
    assert_eq!(
        post.underline_thickness(),
        original_post.underline_thickness()
    );
    assert_eq!(post.is_fixed_pitch(), original_post.is_fixed_pitch());
    assert!(table(&subset, *b"post")[16..].iter().all(|byte| *byte == 0));

    // The same characters, the same bytes.
    assert_eq!(
        subset::cut(face.program(), characters, names).expect("a subset"),
        cut
    );
}

/// A character a page may set: printable ASCII, Latin-1, Latin Extended-A,
/// Greek, punctuation and symbols the faces have, and characters they lack
/// -- controls, a private use, U+FFFF and beyond the Basic Multilingual
/// Plane.
fn character() -> impl Strategy<Value = char> {
    prop_oneof![
        4 => proptest::char::range('\u{20}', '\u{7E}'),
        2 => proptest::char::range('\u{A0}', '\u{FF}'),
        1 => proptest::char::range('\u{100}', '\u{17F}'),
        1 => proptest::char::range('\u{391}', '\u{3C9}'),
        1 => proptest::sample::select(vec![
            '\u{0}', '\u{9}', '\u{80}', '\u{9F}', '\u{2013}', '\u{2014}', '\u{201C}', '\u{201D}',
            '\u{2026}', '\u{20AC}', '\u{2192}', '\u{2264}', '\u{E000}', '\u{FFFD}', '\u{FFFF}',
            '\u{10000}', '\u{1F600}', '\u{10FFFF}',
        ]),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-DOCUMENT-14. Technique: property. Oracle: reference.
    /// The face's own cmap, glyf, hmtx, name, OS/2, head and post, read by
    /// `read-fonts`, and the OpenType specification's checksums.
    #[test]
    fn a_subset_of_any_characters_holds_what_the_face_holds_for_them(
        face in proptest::sample::select(Face::ALL.to_vec()),
        characters in proptest::collection::btree_set(character(), 0..48),
    ) {
        holds_its_contract(face, &characters);
    }
}

/// Verifies: REQ-DOCUMENT-14. Technique: partition. Oracle: specification.
/// The SHA-256 of each file of `liberation-fonts-ttf-2.1.5.tar.gz`.
#[test]
fn every_face_is_the_release_file_byte_for_byte() {
    let releases = [
        (
            Face::SansRegular,
            "76d04c18ea243f426b7de1f3ad208e927008f961dc5945e5aad352d0dfde8ee8",
        ),
        (
            Face::SansBold,
            "788abee4c806d660e8aee46689dd8540cd4bb98da03dcc9d171ce3efd99a9173",
        ),
        (
            Face::MonoRegular,
            "f2b83c763e8afd21709333370bed4774337fae82267937e2b5aea7e2fbd922c1",
        ),
    ];
    for (face, digest) in releases {
        assert_eq!(hex::encode(sha256(face.program())), digest, "{face:?}");
    }
}

/// Verifies: REQ-DOCUMENT-14. Technique: partition. Oracle: specification.
/// The release's licence, the SIL Open Font License 1.1 with its Reserved Font
/// Name.
#[test]
fn the_licence_is_the_open_font_licence_reserving_the_name_liberation() {
    let licence = Face::licence();
    assert!(licence.contains("Reserved Font Name Liberation"));
    assert!(licence.contains("SIL Open Font License"));
}

/// Verifies: REQ-DOCUMENT-14. Technique: partition. Oracle: specification.
/// The names a subset of each face is given, none of them the reserved
/// "Liberation".
#[test]
fn every_face_is_renamed_without_the_reserved_name() {
    let renamed: Vec<Names> = Face::ALL.iter().map(|face| *face.renamed()).collect();
    assert_eq!(
        renamed,
        [
            Names {
                family: "atomos Document Sans",
                style: "Regular",
                postscript: "atomosDocumentSans-Regular"
            },
            Names {
                family: "atomos Document Sans",
                style: "Bold",
                postscript: "atomosDocumentSans-Bold"
            },
            Names {
                family: "atomos Document Mono",
                style: "Regular",
                postscript: "atomosDocumentMono-Regular"
            },
        ]
    );
}

/// Verifies: REQ-DOCUMENT-14. Technique: partition. Oracle: reference.
/// Each face read by `read-fonts`, for the characters of a page in Latin
/// script.
#[test]
fn a_subset_of_a_page_s_latin_characters_holds_what_each_face_holds_for_them() {
    for face in Face::ALL {
        holds_its_contract(face, &latin());
    }
}

/// Verifies: REQ-DOCUMENT-14. Technique: boundary. Oracle: reference.
/// No character: `.notdef` alone, and a character map that maps nothing.
#[test]
fn a_subset_of_no_character_holds_notdef_alone() {
    for face in Face::ALL {
        holds_its_contract(face, &BTreeSet::new());
        let cut = subset::cut(face.program(), &BTreeSet::new(), face.renamed()).expect("a subset");
        let subset = read(&cut);
        let cmap = subset.cmap().expect("a cmap");
        assert!(mapped(&subtable(&cmap, PlatformId::Windows, 1)).is_empty());
        let glyph_count = subset.maxp().expect("a maxp").num_glyphs();
        let outlined: Vec<u32> = (0..u32::from(glyph_count))
            .filter(|glyph| !outline(&subset, *glyph).is_empty())
            .collect();
        assert_eq!(outlined, [0]);
    }
}

/// Verifies: REQ-DOCUMENT-14. Technique: boundary. Oracle: reference.
/// Every character the face's own character map holds, all of them mapped as
/// the face maps them.
#[test]
fn a_subset_of_every_character_of_the_face_maps_all_of_them() {
    for face in Face::ALL {
        let original = read(face.program());
        let windows = subtable(&original.cmap().expect("a cmap"), PlatformId::Windows, 1);
        let every = mapped(&windows);
        let characters: BTreeSet<char> = every
            .keys()
            .map(|code| char::from_u32(*code).expect("a character"))
            .collect();
        holds_its_contract(face, &characters);
        let cut = subset::cut(face.program(), &characters, face.renamed()).expect("a subset");
        let subset = read(&cut);
        let cmap = subset.cmap().expect("a cmap");
        assert_eq!(mapped(&subtable(&cmap, PlatformId::Windows, 1)), every);
    }
}

/// Verifies: REQ-DOCUMENT-14. Technique: partition. Oracle: reference.
/// The composite glyph of U+00C1, its components read by `read-fonts` from each
/// face; in the Sans faces one of them, the capital's acute, a glyph no
/// character maps.
#[test]
fn a_composite_glyph_keeps_its_components() {
    let mut unmapped_components = 0;
    for face in Face::ALL {
        let original = read(face.program());
        let characters = BTreeSet::from(['\u{C1}']);
        let cut = subset::cut(face.program(), &characters, face.renamed()).expect("a subset");
        let subset = read(&cut);
        let windows = subtable(&original.cmap().expect("a cmap"), PlatformId::Windows, 1);
        let glyph = windows.map_codepoint('\u{C1}').expect("a glyph for U+00C1");
        let loca = original.loca(None).expect("a loca");
        let glyf = original.glyf().expect("a glyf");
        let Some(LocaGlyph::Glyph(Glyph::Composite(composite))) = loca.get(glyph, &glyf) else {
            panic!("{face:?}: U+00C1 is no composite glyph");
        };
        let components: Vec<u32> = composite
            .components()
            .map(|component| component.glyph.to_u32())
            .collect();
        assert_eq!(components.len(), 2, "{face:?}");
        let every_mapped: BTreeSet<u32> = mapped(&windows).into_values().collect();
        unmapped_components += components
            .iter()
            .filter(|component| !every_mapped.contains(component))
            .count();
        for component in &components {
            let wanted = outline(&original, *component);
            assert!(!wanted.is_empty(), "{face:?}: component {component}");
            assert_eq!(&outline(&subset, *component)[..wanted.len()], wanted);
        }
        let outlined: BTreeSet<u32> = (0..u32::from(original.maxp().expect("a maxp").num_glyphs()))
            .filter(|glyph| !outline(&subset, *glyph).is_empty())
            .collect();
        let wanted: BTreeSet<u32> = [0, glyph.to_u32()].into_iter().chain(components).collect();
        assert_eq!(outlined, wanted, "{face:?}");
        holds_its_contract(face, &characters);
    }
    assert_eq!(unmapped_components, 2, "the Sans faces' acute for capitals");
}

/// `program` with the record of table `tag` in its directory changed by
/// `change`, which is handed the record's 16 bytes.
fn with_record(program: &[u8], tag: [u8; 4], change: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let index = read(program)
        .table_directory()
        .table_records()
        .iter()
        .position(|record| record.tag() == Tag::new(&tag))
        .expect("the table's record");
    let mut changed = program.to_vec();
    change(&mut changed[12 + 16 * index..12 + 16 * (index + 1)]);
    changed
}

/// `program` with the table `tag` renamed `to`, so that the font reader
/// finds no `tag`.
fn renamed(program: &[u8], tag: [u8; 4], to: [u8; 4]) -> Vec<u8> {
    with_record(program, tag, |record| record[..4].copy_from_slice(&to))
}

/// `program` with the length of the table `tag` set to `length`.
fn shortened(program: &[u8], tag: [u8; 4], length: u32) -> Vec<u8> {
    with_record(program, tag, |record| {
        record[12..].copy_from_slice(&length.to_be_bytes());
    })
}

/// `program` with each encoding record of its `cmap` that a rewrite's
/// first platform and encoding name naming its second instead.
fn reencoded(program: &[u8], rewrites: &[((PlatformId, u16), [u16; 2])]) -> Vec<u8> {
    let font = read(program);
    let start = usize::try_from(
        font.table_directory()
            .table_records()
            .iter()
            .find(|record| record.tag() == Tag::new(b"cmap"))
            .expect("a cmap")
            .offset(),
    )
    .expect("an offset");
    let cmap = font.cmap().expect("a cmap");
    let mut changed = program.to_vec();
    for (index, record) in cmap.encoding_records().iter().enumerate() {
        let found = (record.platform_id(), record.encoding_id());
        if let Some((_, to)) = rewrites.iter().find(|(from, _)| *from == found) {
            let at = start + 4 + 8 * index;
            changed[at..at + 2].copy_from_slice(&to[0].to_be_bytes());
            changed[at + 2..at + 4].copy_from_slice(&to[1].to_be_bytes());
        }
    }
    changed
}

/// The error `cut` gives for `program`, for printable ASCII.
fn refusal(program: &[u8]) -> Error {
    let characters: BTreeSet<char> = ('\u{20}'..='\u{7E}').collect();
    subset::cut(program, &characters, Face::SansRegular.renamed()).expect_err("a refusal")
}

/// Verifies: REQ-DOCUMENT-14. Technique: partition. Oracle: specification.
/// Bytes that are no sfnt are refused as no font, the font reader's reason its
/// source.
#[test]
fn bytes_that_are_no_font_are_refused_as_no_font() {
    for bytes in [&b""[..], b"no font at all, but text", &[0, 1, 0, 0, 0, 1]] {
        let error = refusal(bytes);
        assert!(
            matches!(error, Error::Unreadable(_)),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            "the font program is no font the font reader reads"
        );
        assert!(std::error::Error::source(&error).is_some());
    }
}

/// Verifies: REQ-DOCUMENT-14. Technique: partition. Oracle: specification.
/// A table the subset is cut from, read as a typed table or copied as it is,
/// missing.
#[test]
fn a_font_missing_a_table_a_subset_needs_is_refused_by_the_table_s_tag() {
    let program = Face::SansRegular.program();
    for tag in [
        b"head", b"maxp", b"cmap", b"loca", b"glyf", b"name", b"OS/2", b"post", b"hhea", b"hmtx",
    ] {
        let error = refusal(&renamed(program, *tag, *b"zzzz"));
        let wanted = Tag::new(tag).to_string();
        assert!(
            matches!(&error, Error::MissingTable { tag: found } if *found == wanted),
            "{wanted}: {}",
            atomos_error::said(&error)
        );
        assert_eq!(
            error.to_string(),
            format!(
                "the font has no `{wanted}` table within its bytes, which a subset is cut from"
            )
        );
    }
}

/// Verifies: REQ-DOCUMENT-14. Technique: partition. Oracle: reference.
/// A face without its optional hinting tables gives a subset without them,
/// which holds the rest.
#[test]
fn a_font_without_an_optional_table_gives_a_subset_without_it() {
    let program = renamed(Face::SansRegular.program(), *b"gasp", *b"zzzz");
    let cut = subset::cut(&program, &latin(), Face::SansRegular.renamed()).expect("a subset");
    let subset = read(&cut);
    assert!(subset.table_data(Tag::new(b"gasp")).is_none());
    assert_eq!(subset.table_directory().num_tables(), 13);
    assert_eq!(checksum(&cut), FONT_CHECKSUM);
}

/// Verifies: REQ-DOCUMENT-14. Technique: fault-injection. Oracle: specification.
/// A `head` cut shorter than its fields is malformed, the font reader's reason
/// the source.
#[test]
fn a_font_with_a_malformed_table_is_refused_by_the_table_s_tag() {
    let error = refusal(&shortened(Face::SansRegular.program(), *b"head", 10));
    assert!(
        matches!(&error, Error::UnreadableTable { tag, .. } if tag == "head"),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(error.to_string(), "the font's `head` table is malformed");
    assert!(std::error::Error::source(&error).is_some());
}

/// Verifies: REQ-DOCUMENT-14. Technique: fault-injection. Oracle: specification.
/// A `name` table whose strings lie beyond it is malformed.
#[test]
fn a_font_whose_names_lie_beyond_its_name_table_is_refused() {
    let program = Face::SansRegular.program();
    let storage = u32::from(read(program).name().expect("a name").storage_offset());
    let error = refusal(&shortened(program, *b"name", storage));
    assert!(
        matches!(&error, Error::UnreadableTable { tag, .. } if tag == "name"),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-DOCUMENT-14. Technique: partition. Oracle: specification.
/// A font that maps only Macintosh Roman codes, or only symbol codes, maps no
/// character.
#[test]
fn a_font_without_a_unicode_character_map_is_refused() {
    let program = Face::SansRegular.program();
    let macintosh_alone = reencoded(
        program,
        &[
            ((PlatformId::Unicode, 3), [0, 7]),
            ((PlatformId::Windows, 1), [3, 7]),
        ],
    );
    let symbol = reencoded(program, &[((PlatformId::Windows, 1), [3, 0])]);
    for changed in [macintosh_alone, symbol] {
        let error = refusal(&changed);
        assert!(
            matches!(error, Error::NoUnicodeCharacterMap),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(error.to_string(), "the font has no Unicode character map");
    }
}

/// Verifies: REQ-DOCUMENT-14. Technique: fault-injection. Oracle: specification.
/// A `glyf` table cut shorter than `.notdef`'s outline leaves glyph 0
/// unreadable.
#[test]
fn a_font_whose_kept_glyph_is_unreadable_is_refused_by_the_glyph() {
    let program = shortened(Face::SansRegular.program(), *b"glyf", 4);
    let error = subset::cut(&program, &BTreeSet::new(), Face::SansRegular.renamed())
        .expect_err("a refusal");
    assert!(
        matches!(error, Error::UnreadableGlyph { glyph: 0 }),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        error.to_string(),
        "glyph 0, which the subset keeps, is beyond the font's glyphs or unreadable"
    );
}
