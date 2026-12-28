// SPDX-License-Identifier: Apache-2.0

//! A face cut to the characters a page sets: a TrueType font that holds the
//! outlines of those characters alone, under names of its own, which a page
//! carries inside itself.
//!
//! What [`cut`] keeps:
//!
//! - **Glyphs.** `.notdef` (glyph 0), the glyph each given character maps to
//!   through the face's Unicode character map, and every component of a kept
//!   composite glyph, transitively. Every glyph keeps its id: an unkept
//!   glyph's outline is empty, so the horizontal metrics and every composite
//!   glyph's references stay as they are, and the hinting (`cvt `, `fpgm`,
//!   `prep` and each glyph's own instructions) stays too.
//! - **Tables.** `OS/2`, `cmap`, `cvt `, `fpgm`, `gasp`, `glyf`, `head`,
//!   `hhea`, `hmtx`, `loca`, `maxp`, `name`, `post` and `prep`, and no
//!   other: a page's text is set without kerning, and the diagram engine
//!   measures without it, so `GSUB`, `GPOS`, `GDEF`, `kern` and the rest go.
//! - **Characters.** Those of the Basic Multilingual Plane but U+FFFF, which
//!   one format-4 subtable maps: a character above U+FFFF, and the
//!   noncharacter U+FFFF, is mapped by none, nor is its glyph kept. The
//!   release's faces map no character above U+FFFF, so for them nothing is
//!   lost.
//! - **Names.** The licence reserves the name "Liberation" for the
//!   release's own files, and a subset is a Modified Version of a face (OFL
//!   1.1, condition 3): the subset's family, style, full and `PostScript`
//!   names are the [`Names`] given, and of the face's own names only the
//!   copyright, version, trademark, maker, designer, description, addresses
//!   and licence remain.
//!
//! The tables are read by the one font reader, `skrifa`'s `read-fonts`
//! (decision 0254); this module writes, and reads no table of its own. The
//! same face and characters give the same bytes.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use skrifa::raw::tables::cmap::Cmap;
use skrifa::raw::tables::glyf::{Glyf, Glyph};
use skrifa::raw::tables::loca::{Loca, LocaGlyph};
use skrifa::raw::tables::name::Name;
use skrifa::raw::tables::post::Post;
use skrifa::raw::types::{GlyphId, Tag};
use skrifa::raw::{FontRef, ReadError, TableProvider};

/// The names a subset is given in its `name` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Names {
    /// The family name (name id 1), as `atomos Document Sans`.
    pub family: &'static str,
    /// The style within the family (name id 2), as `Regular`.
    pub style: &'static str,
    /// The `PostScript` name (name id 6), as `atomosDocumentSans-Regular`.
    pub postscript: &'static str,
}

/// Why a face could not be cut.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The program is no font the font reader reads: not an sfnt, or its
    /// table directory out of its bytes.
    #[error("the font program is no font the font reader reads")]
    Unreadable(#[source] ReadError),
    /// A table the subset is cut from is not in the font, or lies beyond
    /// its bytes.
    #[error("the font has no `{tag}` table within its bytes, which a subset is cut from")]
    MissingTable {
        /// The table's tag.
        tag: String,
    },
    /// A table the subset is cut from is in the font, but the font reader
    /// reads it as malformed.
    #[error("the font's `{tag}` table is malformed")]
    UnreadableTable {
        /// The table's tag.
        tag: String,
        /// What the font reader found.
        #[source]
        source: ReadError,
    },
    /// The font maps characters through no Unicode subtable: it has none,
    /// or only a symbol or a Macintosh Roman one, whose codes are no
    /// characters.
    #[error("the font has no Unicode character map")]
    NoUnicodeCharacterMap,
    /// A glyph the subset keeps is beyond the font's glyph count, or its
    /// outline is unreadable.
    #[error("glyph {glyph}, which the subset keeps, is beyond the font's glyphs or unreadable")]
    UnreadableGlyph {
        /// The glyph's id.
        glyph: u32,
    },
    /// A value of the subset is larger than its field holds.
    #[error("the subset's {field} is larger than its field holds")]
    TooLarge {
        /// The field, as the OpenType specification names it.
        field: &'static str,
    },
}

/// The tables a subset copies as the face has them, where the face has
/// them: the hinting's control values, its programs and its sizes.
const OPTIONAL: [&[u8; 4]; 4] = [b"cvt ", b"fpgm", b"gasp", b"prep"];

/// The tables a subset copies as the face has them, which every face has:
/// the horizontal header, the horizontal metrics and the glyph count, all
/// valid for a subset whose glyphs keep their ids.
const VERBATIM: [&[u8; 4]; 3] = [b"hhea", b"hmtx", b"maxp"];

/// The face's own names a subset keeps: copyright (0), version (5),
/// trademark (7), manufacturer (8), designer (9), description (10), the
/// vendor's (11) and the designer's (12) addresses, the licence (13) and
/// its address (14).
const KEPT_NAMES: [u16; 10] = [0, 5, 7, 8, 9, 10, 11, 12, 13, 14];

/// The platform, encoding and language of every name a subset holds:
/// Windows, Unicode BMP, English (United States), the one a web browser
/// reads.
const NAME_PLATFORM: [u16; 3] = [3, 1, 0x0409];

/// The sum a font's checksum comes to, its `head` table's
/// `checkSumAdjustment` included (OpenType, `head`).
const FONT_CHECKSUM: u32 = 0xB1B0_AFBA;

/// The sfnt version of a font with TrueType outlines.
const TRUETYPE: u32 = 0x0001_0000;

/// A subset of `program`, a TrueType font, holding the glyphs of
/// `characters` and named by `names`, as the module says.
///
/// # Errors
///
/// [`Error::Unreadable`] where `program` is no font;
/// [`Error::MissingTable`] and [`Error::UnreadableTable`] where a table the
/// subset is cut from is absent or malformed; [`Error::NoUnicodeCharacterMap`]
/// where the font maps no Unicode characters; [`Error::UnreadableGlyph`]
/// where a kept glyph cannot be read; [`Error::TooLarge`] where a value
/// outgrows its field.
pub fn cut(program: &[u8], characters: &BTreeSet<char>, names: &Names) -> Result<Vec<u8>, Error> {
    let font = FontRef::new(program).map_err(Error::Unreadable)?;
    let head = table(font.head(), *b"head")?;
    let glyph_count = table(font.maxp(), *b"maxp")?.num_glyphs();
    let cmap = table(font.cmap(), *b"cmap")?;
    let loca = table(font.loca(None), *b"loca")?;
    let glyf = table(font.glyf(), *b"glyf")?;
    let name = table(font.name(), *b"name")?;
    let os2 = table(font.os2(), *b"OS/2")?;
    let post = table(font.post(), *b"post")?;

    let mapping = mapping(&cmap, characters)?;
    let kept = kept_glyphs(&loca, &glyf, glyph_count, mapping.values().copied())?;
    let (glyf_table, loca_table) = outlines(&kept, glyph_count)?;

    let mut tables = BTreeMap::new();
    for tag in OPTIONAL {
        if let Some(data) = font.table_data(Tag::new(tag)) {
            tables.insert(Tag::new(tag), data.as_bytes().to_vec());
        }
    }
    for tag in VERBATIM {
        let data = font
            .table_data(Tag::new(tag))
            .ok_or_else(|| Error::MissingTable {
                tag: Tag::new(tag).to_string(),
            })?;
        tables.insert(Tag::new(tag), data.as_bytes().to_vec());
    }
    tables.insert(Tag::new(b"cmap"), character_map(&mapping)?);
    tables.insert(Tag::new(b"glyf"), glyf_table);
    tables.insert(Tag::new(b"loca"), loca_table);
    tables.insert(Tag::new(b"name"), naming(&name, names)?);
    tables.insert(Tag::new(b"post"), postscript(&post));

    let mut os2_table = os2.offset_data().as_bytes().to_vec();
    let first = mapping.keys().next().copied().unwrap_or(u16::MAX);
    let last = mapping.keys().next_back().copied().unwrap_or(u16::MAX);
    put(
        &mut os2_table,
        os2.us_first_char_index_byte_range(),
        &first.to_be_bytes(),
    )?;
    put(
        &mut os2_table,
        os2.us_last_char_index_byte_range(),
        &last.to_be_bytes(),
    )?;
    tables.insert(Tag::new(b"OS/2"), os2_table);

    let mut head_table = head.offset_data().as_bytes().to_vec();
    let adjustment = head.checksum_adjustment_byte_range();
    put(&mut head_table, adjustment.clone(), &0_u32.to_be_bytes())?;
    put(
        &mut head_table,
        head.index_to_loc_format_byte_range(),
        &1_i16.to_be_bytes(),
    )?;

    assemble(&tables, &head_table, adjustment)
}

/// The sum of `bytes` as big-endian 32-bit words, the last one padded with
/// zeros: the checksum of a table, and of a whole font (OpenType, "Table
/// directory").
fn checksum(bytes: &[u8]) -> u32 {
    bytes.chunks(4).fold(0, |sum, chunk| {
        let mut word = [0; 4];
        word.iter_mut()
            .zip(chunk)
            .for_each(|(slot, byte)| *slot = *byte);
        sum.wrapping_add(u32::from_be_bytes(word))
    })
}

/// `read`, a typed table the font reader read, or the error that says why
/// the table named `tag` could not be.
fn table<T>(read: Result<T, ReadError>, tag: [u8; 4]) -> Result<T, Error> {
    read.map_err(|error| match error {
        ReadError::TableIsMissing(missing) => Error::MissingTable {
            tag: missing.to_string(),
        },
        source => Error::UnreadableTable {
            tag: Tag::new(&tag).to_string(),
            source,
        },
    })
}

/// `value` as the type of `field`, or [`Error::TooLarge`] where it does
/// not fit.
fn narrow<T: TryFrom<S>, S>(value: S, field: &'static str) -> Result<T, Error> {
    T::try_from(value).ok().ok_or(Error::TooLarge { field })
}

/// `length` rounded up to a whole number of 32-bit words.
fn padded(length: usize) -> Result<usize, Error> {
    length
        .checked_next_multiple_of(4)
        .ok_or(Error::TooLarge { field: "length" })
}

/// `value` written over `range` of `table`, which the font reader read the
/// field's place from.
fn put(table: &mut [u8], range: Range<usize>, value: &[u8]) -> Result<(), Error> {
    let field = table.get_mut(range).ok_or(Error::TooLarge {
        field: "field's place",
    })?;
    if field.len() != value.len() {
        return Err(Error::TooLarge {
            field: "field's place",
        });
    }
    field.copy_from_slice(value);
    Ok(())
}

/// Each of `characters` the font maps, by its code, to its glyph: through
/// the font's most comprehensive Unicode subtable, as a text engine picks
/// it, characters of the Basic Multilingual Plane but U+FFFF alone, and no
/// character the subtable maps to `.notdef`.
fn mapping(cmap: &Cmap<'_>, characters: &BTreeSet<char>) -> Result<BTreeMap<u16, u32>, Error> {
    let (_, _, subtable) = cmap
        .best_subtable()
        .filter(|(_, record, _)| !record.is_symbol() && !record.is_mac_roman())
        .ok_or(Error::NoUnicodeCharacterMap)?;
    Ok(characters
        .iter()
        .filter_map(|&character| {
            let code = u16::try_from(u32::from(character))
                .ok()
                .filter(|code| *code != u16::MAX)?;
            let glyph = subtable.map_codepoint(code)?.to_u32();
            (glyph != 0).then_some((code, glyph))
        })
        .collect())
}

/// The glyphs a subset keeps, each with its outline's bytes: `.notdef`,
/// `mapped`, and every component of a kept composite glyph.
fn kept_glyphs<'a>(
    loca: &Loca<'a>,
    glyf: &Glyf<'a>,
    glyph_count: u16,
    mapped: impl Iterator<Item = u32>,
) -> Result<BTreeMap<u32, &'a [u8]>, Error> {
    let mut kept = BTreeMap::new();
    let mut pending: Vec<u32> = mapped.collect();
    pending.push(0);
    while let Some(glyph) = pending.pop() {
        if kept.contains_key(&glyph) {
            continue;
        }
        let outline = (glyph < u32::from(glyph_count))
            .then(|| loca.get(GlyphId::new(glyph), glyf))
            .flatten()
            .ok_or(Error::UnreadableGlyph { glyph })?;
        if let LocaGlyph::Glyph(Glyph::Composite(composite)) = outline {
            pending.extend(
                composite
                    .components()
                    .map(|component| component.glyph.to_u32()),
            );
        }
        let bytes = outline_bytes(loca, glyf, glyph).ok_or(Error::UnreadableGlyph { glyph })?;
        kept.insert(glyph, bytes);
    }
    Ok(kept)
}

/// The bytes of `glyph`'s outline in `glyf`, as `loca` places them.
fn outline_bytes<'a>(loca: &Loca<'a>, glyf: &Glyf<'a>, glyph: u32) -> Option<&'a [u8]> {
    let index = usize::try_from(glyph).ok()?;
    let start = usize::try_from(loca.get_raw(index)?).ok()?;
    let end = usize::try_from(loca.get_raw(index.checked_add(1)?)?).ok()?;
    Some(glyf.offset_data().slice(start..end)?.as_bytes())
}

/// The subset's `glyf` and `loca` tables: every kept glyph's outline as
/// the face has it, padded to a 32-bit word, every other glyph empty, and
/// the long offsets to them.
fn outlines(kept: &BTreeMap<u32, &[u8]>, glyph_count: u16) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mut glyf = Vec::new();
    let mut loca = Vec::with_capacity(4 * (usize::from(glyph_count) + 1));
    for glyph in 0..u32::from(glyph_count) {
        loca.extend(narrow::<u32, _>(glyf.len(), "loca offset")?.to_be_bytes());
        if let Some(bytes) = kept.get(&glyph) {
            glyf.extend_from_slice(bytes);
            glyf.resize(padded(glyf.len())?, 0);
        }
    }
    loca.extend(narrow::<u32, _>(glyf.len(), "loca offset")?.to_be_bytes());
    Ok((glyf, loca))
}

/// The `searchRange`, `entrySelector` and `rangeShift` of a binary search
/// over `count` items of `size` bytes each, as the OpenType specification
/// defines them for the table directory and a format-4 subtable.
fn binary_search(count: u16, size: u32) -> Result<[u16; 3], Error> {
    let selector = count.checked_ilog2().unwrap_or(0);
    let range = (1_u32 << selector) * size;
    let shift = (u32::from(count) * size).saturating_sub(range);
    Ok([
        narrow(range, "searchRange")?,
        narrow(selector, "entrySelector")?,
        narrow(shift, "rangeShift")?,
    ])
}

/// A run of consecutive character codes whose glyph ids are consecutive
/// too: one segment of a format-4 subtable.
struct Segment {
    /// The run's first code.
    start: u16,
    /// The run's last code.
    end: u16,
    /// What each code's glyph id is less its code, modulo 65536.
    delta: u16,
}

/// The subset's `cmap` table: one format-4 subtable mapping `mapping`,
/// which the Unicode platform's BMP encoding (0, 3) and the Windows
/// platform's (3, 1) both name.
fn character_map(mapping: &BTreeMap<u16, u32>) -> Result<Vec<u8>, Error> {
    let mut segments: Vec<Segment> = Vec::new();
    for (&code, &glyph) in mapping {
        let delta = narrow::<u16, _>(glyph, "glyphId")?.wrapping_sub(code);
        match segments.last_mut() {
            Some(last) if last.delta == delta && last.end.checked_add(1) == Some(code) => {
                last.end = code;
            }
            _ => segments.push(Segment {
                start: code,
                end: code,
                delta,
            }),
        }
    }
    // The last segment maps U+FFFF to `.notdef`, as the specification asks.
    segments.push(Segment {
        start: u16::MAX,
        end: u16::MAX,
        delta: 1,
    });

    let doubled: u16 = narrow(2 * segments.len(), "segCountX2")?;
    let [search_range, entry_selector, range_shift] = binary_search(doubled / 2, 2)?;
    let length: u16 = narrow(16 + 8 * segments.len(), "format 4 length")?;
    let mut subtable = Vec::with_capacity(usize::from(length));
    for field in [
        4,
        length,
        0,
        doubled,
        search_range,
        entry_selector,
        range_shift,
    ] {
        subtable.extend(field.to_be_bytes());
    }
    subtable.extend(
        segments
            .iter()
            .flat_map(|segment| segment.end.to_be_bytes()),
    );
    subtable.extend(0_u16.to_be_bytes());
    subtable.extend(
        segments
            .iter()
            .flat_map(|segment| segment.start.to_be_bytes()),
    );
    subtable.extend(
        segments
            .iter()
            .flat_map(|segment| segment.delta.to_be_bytes()),
    );
    subtable.extend(segments.iter().flat_map(|_| 0_u16.to_be_bytes()));

    // Version 0, two encoding records, each 8 bytes, before the subtable.
    let offset = 4_u32 + 2 * 8;
    let mut cmap = Vec::with_capacity(subtable.len() + 20);
    cmap.extend(
        [0_u16, 2, 0, 3]
            .iter()
            .flat_map(|field| field.to_be_bytes()),
    );
    cmap.extend(offset.to_be_bytes());
    cmap.extend([3_u16, 1].iter().flat_map(|field| field.to_be_bytes()));
    cmap.extend(offset.to_be_bytes());
    cmap.extend(subtable);
    Ok(cmap)
}

/// The subset's `name` table: the face's own names of [`KEPT_NAMES`] and
/// `names`, each once, for Windows in English, sorted by name id.
fn naming(original: &Name<'_>, names: &Names) -> Result<Vec<u8>, Error> {
    let [platform, encoding, language] = NAME_PLATFORM;
    let storage = original.string_data();
    let mut texts: BTreeMap<u16, String> = BTreeMap::new();
    for record in original.name_record() {
        let id = record.name_id().to_u16();
        let ours = record.platform_id() == platform
            && record.encoding_id() == encoding
            && record.language_id() == language;
        if ours && KEPT_NAMES.contains(&id) {
            let text = record
                .string(storage)
                .map_err(|source| Error::UnreadableTable {
                    tag: "name".to_owned(),
                    source,
                })?;
            texts.insert(id, text.chars().collect());
        }
    }
    let full = format!("{} {}", names.family, names.style);
    texts.insert(1, names.family.to_owned());
    texts.insert(2, names.style.to_owned());
    texts.insert(3, format!("{full}; subset"));
    texts.insert(4, full);
    texts.insert(6, names.postscript.to_owned());

    let count: u16 = narrow(texts.len(), "name count")?;
    let storage_offset: u16 = narrow(6 + 12 * texts.len(), "storageOffset")?;
    let mut records = Vec::with_capacity(12 * texts.len());
    let mut strings = Vec::new();
    for (&id, text) in &texts {
        let offset: u16 = narrow(strings.len(), "name string offset")?;
        strings.extend(text.encode_utf16().flat_map(u16::to_be_bytes));
        let length: u16 = narrow(strings.len() - usize::from(offset), "name string length")?;
        for field in [platform, encoding, language, id, length, offset] {
            records.extend(field.to_be_bytes());
        }
    }
    let mut table = Vec::with_capacity(6 + records.len() + strings.len());
    for field in [0, count, storage_offset] {
        table.extend(field.to_be_bytes());
    }
    table.extend(records);
    table.extend(strings);
    Ok(table)
}

/// The subset's `post` table: version 3.0, which names no glyphs, with the
/// face's italic angle, underline and pitch, and no memory hints.
fn postscript(original: &Post<'_>) -> Vec<u8> {
    let mut post = Vec::with_capacity(32);
    post.extend(0x0003_0000_u32.to_be_bytes());
    post.extend(original.italic_angle().to_be_bytes());
    post.extend(original.underline_position().to_be_bytes());
    post.extend(original.underline_thickness().to_be_bytes());
    post.extend(original.is_fixed_pitch().to_be_bytes());
    // minMemType42, maxMemType42, minMemType1 and maxMemType1.
    post.extend([0; 16]);
    post
}

/// The font of `tables` and `head`, sorted by tag, each at a 32-bit word,
/// with the table directory before them; `head`'s `checkSumAdjustment`, at
/// `adjustment` in it and zero so far, is set as the OpenType
/// specification asks, after its own checksum is taken.
fn assemble(
    tables: &BTreeMap<Tag, Vec<u8>>,
    head: &[u8],
    adjustment: Range<usize>,
) -> Result<Vec<u8>, Error> {
    let head_tag = Tag::new(b"head");
    let mut ordered: BTreeMap<Tag, &[u8]> = tables
        .iter()
        .map(|(tag, data)| (*tag, data.as_slice()))
        .collect();
    ordered.insert(head_tag, head);

    let count: u16 = narrow(ordered.len(), "numTables")?;
    let [search_range, entry_selector, range_shift] = binary_search(count, 16)?;
    let mut directory = Vec::with_capacity(12 + 16 * ordered.len());
    directory.extend(TRUETYPE.to_be_bytes());
    for field in [count, search_range, entry_selector, range_shift] {
        directory.extend(field.to_be_bytes());
    }
    let mut offset = 12 + 16 * ordered.len();
    let mut sum: u32 = 0;
    for (tag, data) in &ordered {
        let table_sum = checksum(data);
        sum = sum.wrapping_add(table_sum);
        directory.extend(tag.to_be_bytes());
        directory.extend(table_sum.to_be_bytes());
        directory.extend(narrow::<u32, _>(offset, "table offset")?.to_be_bytes());
        directory.extend(narrow::<u32, _>(data.len(), "table length")?.to_be_bytes());
        offset = padded(offset + data.len())?;
    }
    // Every table begins at a word and is padded with zeros, so the whole
    // font's sum is the directory's and the tables' sums together.
    sum = sum.wrapping_add(checksum(&directory));
    let mut adjusted = head.to_vec();
    put(
        &mut adjusted,
        adjustment,
        &FONT_CHECKSUM.wrapping_sub(sum).to_be_bytes(),
    )?;

    let mut font = directory;
    font.reserve(offset - font.len());
    for (tag, data) in ordered {
        font.extend_from_slice(if tag == head_tag { &adjusted } else { data });
        font.resize(padded(font.len())?, 0);
    }
    Ok(font)
}

#[cfg(test)]
mod tests {
    use super::{Error, binary_search, checksum, narrow, padded, put};

    /// Verifies: REQ-DOCUMENT-14. Technique: partition. Oracle: specification.
    /// A word's sum is the word, a short last word is padded with zeros, and
    /// the sum wraps.
    #[test]
    fn a_checksum_sums_big_endian_words_padded_with_zeros() {
        assert_eq!(checksum(&[]), 0);
        assert_eq!(checksum(&[0x01, 0x02, 0x03, 0x04]), 0x0102_0304);
        assert_eq!(
            checksum(&[0x01, 0x02, 0x03, 0x04, 0xAA]),
            0x0102_0304 + 0xAA00_0000
        );
        assert_eq!(checksum(&[0xFF; 8]), 0xFFFF_FFFE);
    }

    /// Verifies: REQ-DOCUMENT-14. Technique: boundary. Oracle: specification.
    /// A value one beyond its field is refused with the field's name.
    #[test]
    fn a_value_beyond_its_field_is_refused_by_the_field_name() {
        assert_eq!(
            narrow::<u16, usize>(65_535, "segCountX2").ok(),
            Some(65_535)
        );
        let refused = narrow::<u16, usize>(65_536, "segCountX2");
        assert!(
            matches!(
                refused,
                Err(Error::TooLarge {
                    field: "segCountX2"
                })
            ),
            "{refused:?}"
        );
        assert_eq!(
            refused.map_err(|error| error.to_string()).err().as_deref(),
            Some("the subset's segCountX2 is larger than its field holds")
        );
    }

    /// Verifies: REQ-DOCUMENT-14. Technique: boundary. Oracle: specification.
    /// Lengths round up to a word, and one no word holds is refused.
    #[test]
    fn a_length_is_padded_to_a_word_or_refused_beyond_the_last() {
        assert_eq!(padded(0).ok(), Some(0));
        assert_eq!(padded(1).ok(), Some(4));
        assert_eq!(padded(4).ok(), Some(4));
        assert!(matches!(
            padded(usize::MAX),
            Err(Error::TooLarge { field: "length" })
        ));
    }

    /// Verifies: REQ-DOCUMENT-14. Technique: partition. Oracle: specification.
    /// A field is written at its place, and a place outside the table, or of
    /// another width, is refused.
    #[test]
    fn a_field_is_written_only_at_a_place_of_its_width_inside_the_table() {
        let mut table = [0_u8; 4];
        assert!(put(&mut table, 1..3, &[0xAB, 0xCD]).is_ok());
        assert_eq!(table, [0, 0xAB, 0xCD, 0]);
        assert!(matches!(
            put(&mut table, 3..5, &[1, 2]),
            Err(Error::TooLarge { .. })
        ));
        assert!(matches!(
            put(&mut table, 0..3, &[1, 2]),
            Err(Error::TooLarge { .. })
        ));
        assert_eq!(table, [0, 0xAB, 0xCD, 0]);
    }

    /// Verifies: REQ-DOCUMENT-14. Technique: boundary. Oracle: specification.
    /// The OpenType specification's values for the table directory of 1, 14 and
    /// 16 tables and for a format-4 subtable of 39 segments.
    #[test]
    fn a_binary_search_header_holds_the_largest_power_of_two() {
        assert_eq!(binary_search(1, 16).ok(), Some([16, 0, 0]));
        assert_eq!(binary_search(14, 16).ok(), Some([128, 3, 96]));
        assert_eq!(binary_search(16, 16).ok(), Some([256, 4, 0]));
        assert_eq!(binary_search(39, 2).ok(), Some([64, 5, 14]));
    }
}
