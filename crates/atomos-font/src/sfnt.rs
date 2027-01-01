// SPDX-License-Identifier: Apache-2.0

//! The one writer of a font file: a table directory and the tables it
//! names (OpenType 1.9.1, "Organization of an OpenType font"; ISO/IEC
//! 14496-22 section 4.5).
//!
//! The tables are laid out sorted by tag, each at a 32-bit word and padded
//! with zeros, every record carrying its table's checksum; a `head` table,
//! where there is one, has its `checkSumAdjustment` set as the
//! specification asks, so that the whole file sums to `0xB1B0AFBA`. The
//! version is the caller's: TrueType outlines ([`TRUETYPE`]) or CFF
//! ([`CFF`]). [`length`] says the bytes a font takes before it is written,
//! so that a caller can ask its budget for them first; the same tables give
//! the same bytes.
//!
//! A collection ([`collection`]; OpenType 1.9.1, "Font collections") is
//! its header -- `ttcf`, version 1.0, the count of its fonts and the offset
//! of each -- then each font as [`write()`] lays it, its tables' offsets
//! counted from the collection's first byte; no table is shared.
//!
//! ```
//! use atomos_font::sfnt;
//!
//! let maxp = [0, 0, 0x50, 0, 0, 1];
//! let tables: [([u8; 4], &[u8]); 1] = [(*b"maxp", &maxp)];
//! let font = sfnt::write(sfnt::TRUETYPE, &tables).expect("a font");
//! assert_eq!(font.len(), sfnt::length(&tables).expect("its length"));
//! assert_eq!(font.len(), 12 + 16 + 8);
//! ```

use std::ops::Range;

/// The version of a font with TrueType outlines.
pub const TRUETYPE: [u8; 4] = [0, 1, 0, 0];

/// The version of a font with CFF outlines.
pub const CFF: [u8; 4] = *b"OTTO";

/// The tag a collection's header begins with, and its version, 1.0.
const COLLECTION: [u8; 8] = *b"ttcf\x00\x01\x00\x00";

/// A table of a font: its tag and its bytes.
pub type Table<'t> = ([u8; 4], &'t [u8]);

/// The most tables a font is written with: the directory's `searchRange`,
/// sixteen times the largest power of two not above the count, holds no
/// more in its 16 bits.
pub const MOST_TABLES: usize = 4095;

/// The sum a font's checksum comes to, its `head` table's
/// `checkSumAdjustment` included (OpenType, `head`).
const FONT_CHECKSUM: u32 = 0xB1B0_AFBA;

/// Where `head` holds its `checkSumAdjustment`.
const ADJUSTMENT: Range<usize> = 8..12;

/// Why a font cannot be written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// More tables than [`MOST_TABLES`].
    #[error("the font holds {count} tables, more than its directory holds")]
    TooManyTables {
        /// The tables given.
        count: usize,
    },
    /// Two tables of one tag.
    #[error("the font holds the `{tag}` table twice")]
    TableTwice {
        /// The tag, as text.
        tag: String,
    },
    /// A `head` table too short to hold its `checkSumAdjustment`.
    #[error("the font's `head` table is {length} bytes, too short to hold its checkSumAdjustment")]
    ShortHead {
        /// Its length.
        length: usize,
    },
    /// A font longer than a table's 32-bit offset reaches.
    #[error("the font is longer than its directory's offsets reach")]
    TooLong,
}

/// The bytes a font of `tables` takes: its directory, then each table
/// padded to a word.
///
/// # Errors
///
/// [`Error::TooManyTables`] and [`Error::TooLong`], as [`write()`] gives them.
pub fn length(tables: &[([u8; 4], &[u8])]) -> Result<usize, Error> {
    spanned(tables.len(), tables.iter().map(|(_, table)| table.len()))
}

/// The font of `tables`, under `version`, as the module says.
///
/// # Errors
///
/// [`Error::TooManyTables`] where there are more than [`MOST_TABLES`];
/// [`Error::TableTwice`] where two tables share a tag; [`Error::ShortHead`]
/// where a `head` table holds no `checkSumAdjustment`; [`Error::TooLong`]
/// where the font would be longer than a 32-bit offset reaches.
pub fn write(version: [u8; 4], tables: &[([u8; 4], &[u8])]) -> Result<Vec<u8>, Error> {
    laid(version, tables, 0)
}

/// The collection of `fonts`, each its version and its tables, as the
/// module says: the fonts in the order given, each written as [`write()`]
/// writes it.
///
/// # Errors
///
/// What [`write()`] gives for a font; [`Error::TooLong`] where the
/// collection would be longer than a 32-bit offset reaches.
pub fn collection(fonts: &[([u8; 4], &[Table<'_>])]) -> Result<Vec<u8>, Error> {
    let bases = bases(
        COLLECTION.len() + 4 + 4 * fonts.len(),
        fonts.iter().map(|(_, tables)| length(tables)),
    )?;
    let mut file = COLLECTION.to_vec();
    file.extend_from_slice(&word(fonts.len()).to_be_bytes());
    for base in &bases {
        file.extend_from_slice(&word(*base).to_be_bytes());
    }
    for ((version, tables), base) in fonts.iter().zip(bases) {
        file.extend_from_slice(&laid(*version, tables, base)?);
    }
    Ok(file)
}

/// Where each font of `lengths` begins after a header of `header` bytes,
/// the last one's end held to what a 32-bit offset reaches.
fn bases(
    header: usize,
    lengths: impl Iterator<Item = Result<usize, Error>>,
) -> Result<Vec<usize>, Error> {
    let mut bases = Vec::new();
    let mut end = header;
    for length in lengths {
        bases.push(end);
        end = end
            .checked_add(length?)
            .filter(|end| u32::try_from(*end).is_ok())
            .ok_or(Error::TooLong)?;
    }
    Ok(bases)
}

/// The font of `tables` under `version`, as [`write()`] writes it, its
/// tables' offsets counted from `base` bytes before its directory: its
/// place in a collection.
fn laid(version: [u8; 4], tables: &[([u8; 4], &[u8])], base: usize) -> Result<Vec<u8>, Error> {
    let total = length(tables)?;
    let mut ordered: Vec<([u8; 4], &[u8])> = tables.to_vec();
    ordered.sort_by_key(|(tag, _)| *tag);
    let twice = ordered.windows(2).find_map(|pair| match pair {
        [(a, _), (b, _)] if a == b => Some(*a),
        _ => None,
    });
    if let Some(tag) = twice {
        return Err(Error::TableTwice {
            tag: String::from_utf8_lossy(&tag).into_owned(),
        });
    }
    let mut head = None;
    if let Some((_, table)) = ordered.iter().find(|(tag, _)| tag == b"head") {
        let mut zeroed = table.to_vec();
        zeroed
            .get_mut(ADJUSTMENT)
            .ok_or(Error::ShortHead {
                length: table.len(),
            })?
            .fill(0);
        head = Some(zeroed);
    }

    // At most MOST_TABLES, as `spanned` held them, so that the search
    // fields fit their 16 bits.
    let count = u16::try_from(ordered.len()).unwrap_or(u16::MAX);
    let selector = count.checked_ilog2().unwrap_or(0);
    let range = 16_u16 << selector;
    let shift = (count * 16).saturating_sub(range);
    let mut font = Vec::with_capacity(total);
    font.extend_from_slice(&version);
    for field in [count, range, u16::try_from(selector).unwrap_or(0), shift] {
        font.extend_from_slice(&field.to_be_bytes());
    }
    let mut offset = base + 12 + 16 * ordered.len();
    let mut sum: u32 = 0;
    for (tag, table) in &ordered {
        let table: &[u8] = if tag == b"head" {
            head.as_deref().unwrap_or(table)
        } else {
            table
        };
        let table_sum = checksum(table);
        sum = sum.wrapping_add(table_sum);
        font.extend_from_slice(tag);
        font.extend_from_slice(&table_sum.to_be_bytes());
        font.extend_from_slice(&word(offset).to_be_bytes());
        font.extend_from_slice(&word(table.len()).to_be_bytes());
        offset += table.len().next_multiple_of(4);
    }
    // Every table begins at a word and is padded with zeros, so the whole
    // font's sum is the directory's and the tables' sums together.
    sum = sum.wrapping_add(checksum(&font));
    if let Some(head) = &mut head
        && let Some(adjustment) = head.get_mut(ADJUSTMENT)
    {
        adjustment.copy_from_slice(&FONT_CHECKSUM.wrapping_sub(sum).to_be_bytes());
    }
    for (tag, table) in &ordered {
        let table: &[u8] = if tag == b"head" {
            head.as_deref().unwrap_or(table)
        } else {
            table
        };
        font.extend_from_slice(table);
        font.resize(font.len().next_multiple_of(4), 0);
    }
    Ok(font)
}

/// The bytes a font of `count` tables of `lengths` takes, held to what a
/// 32-bit offset reaches.
fn spanned(count: usize, mut lengths: impl Iterator<Item = usize>) -> Result<usize, Error> {
    if count > MOST_TABLES {
        return Err(Error::TooManyTables { count });
    }
    let total = lengths.try_fold(12 + 16 * count, |sum, length| {
        length
            .checked_next_multiple_of(4)
            .and_then(|padded| sum.checked_add(padded))
            .filter(|total| u32::try_from(*total).is_ok())
            .ok_or(Error::TooLong)
    })?;
    Ok(total)
}

/// `value`, which [`spanned`] held to 32 bits.
fn word(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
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

#[cfg(test)]
mod tests {
    use skrifa::Tag;
    use skrifa::raw::FileRef;

    use super::{
        CFF, Error, MOST_TABLES, TRUETYPE, bases, checksum, collection, length, spanned, write,
    };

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

    /// Verifies: REQ-DOCUMENT-14. Technique: partition. Oracle:
    /// specification (OpenType's table directory: the version, the count
    /// and its binary-search fields, the records sorted by tag with each
    /// table's checksum, offset and length; each table at a word, padded
    /// with zeros; the whole file summing to 0xB1B0AFBA through `head`'s
    /// `checkSumAdjustment`).
    #[test]
    fn a_font_is_its_directory_then_its_tables_sorted_and_summed() {
        let mut head = vec![0xAA; 54];
        head[..4].copy_from_slice(&[0, 1, 0, 0]);
        let post = [1, 2, 3, 4, 5];
        let tables: [([u8; 4], &[u8]); 3] = [(*b"post", &post), (*b"head", &head), (*b"cmap", &[])];
        let font = write(CFF, &tables).expect("written");
        assert_eq!(font.len(), length(&tables).expect("its length"));
        assert_eq!(font.len(), 12 + 3 * 16 + 56 + 8);
        let mut expected = b"OTTO".to_vec();
        expected.extend_from_slice(&[0, 3, 0, 32, 0, 1, 0, 16]);
        let records = [
            (b"cmap", checksum(&[]), 60_u32, 0_u32),
            (b"head", 0, 60, 54),
            (b"post", 0x0102_0304 + 0x0500_0000, 116, 5),
        ];
        for (tag, sum, offset, length) in records {
            expected.extend_from_slice(tag);
            let sum = if tag == b"head" {
                let mut zeroed = head.clone();
                zeroed[8..12].fill(0);
                checksum(&zeroed)
            } else {
                sum
            };
            expected.extend_from_slice(&sum.to_be_bytes());
            expected.extend_from_slice(&offset.to_be_bytes());
            expected.extend_from_slice(&length.to_be_bytes());
        }
        assert_eq!(font[..60], expected[..]);
        assert_eq!(font[60 + 54..60 + 56], [0, 0]);
        assert_eq!(font[116..124], [1, 2, 3, 4, 5, 0, 0, 0]);
        assert_eq!(checksum(&font), 0xB1B0_AFBA);
        assert_ne!(font[68..72], [0xAA; 4]);
        assert_eq!(write(CFF, &tables), Ok(font));
        let lone = write(TRUETYPE, &[(*b"maxp", &[0, 0, 0x50, 0, 0, 1][..])]).expect("written");
        assert_eq!(lone[..12], [0, 1, 0, 0, 0, 1, 0, 16, 0, 0, 0, 0]);
        assert_eq!(write(TRUETYPE, &[]).map(|font| font.len()), Ok(12));
    }

    /// Verifies: REQ-DOCUMENT-14. Technique: boundary. Oracle:
    /// specification (the directory's 16-bit search fields hold 4,095
    /// tables at most; a tag names one table; `head` holds its
    /// `checkSumAdjustment` at bytes 8 to 11; a table lies at a 32-bit
    /// offset).
    #[test]
    fn a_font_its_directory_cannot_say_is_refused() {
        let tags: Vec<[u8; 4]> = (0..=MOST_TABLES)
            .map(|place| u32::try_from(place).expect("small").to_be_bytes())
            .collect();
        let most: Vec<([u8; 4], &[u8])> = tags[..MOST_TABLES]
            .iter()
            .map(|tag| (*tag, &[][..]))
            .collect();
        let font = write(TRUETYPE, &most).expect("written");
        assert_eq!(font[4..12], [0x0F, 0xFF, 0x80, 0, 0, 11, 0x7F, 0xF0]);
        let more: Vec<([u8; 4], &[u8])> = tags.iter().map(|tag| (*tag, &[][..])).collect();
        assert_eq!(
            write(TRUETYPE, &more),
            Err(Error::TooManyTables { count: 4096 })
        );
        assert_eq!(
            write(TRUETYPE, &[(*b"name", &[1][..]), (*b"name", &[2][..])]),
            Err(Error::TableTwice {
                tag: "name".to_owned()
            })
        );
        assert_eq!(
            write(TRUETYPE, &[(*b"head", &[0; 11][..])]),
            Err(Error::ShortHead { length: 11 })
        );
        assert!(write(TRUETYPE, &[(*b"head", &[0; 12][..])]).is_ok());
        let reach = usize::try_from(u32::MAX).expect("64 bits");
        assert_eq!(spanned(1, [reach - 28 - 3].into_iter()), Ok(reach - 3));
        assert_eq!(spanned(1, [reach - 27].into_iter()), Err(Error::TooLong));
        assert_eq!(spanned(1, [usize::MAX].into_iter()), Err(Error::TooLong));
        let said: Vec<String> = [
            Error::TooManyTables { count: 4096 },
            Error::TableTwice {
                tag: "name".to_owned(),
            },
            Error::ShortHead { length: 11 },
            Error::TooLong,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "the font holds 4096 tables, more than its directory holds",
                "the font holds the `name` table twice",
                "the font's `head` table is 11 bytes, too short to hold its checkSumAdjustment",
                "the font is longer than its directory's offsets reach",
            ]
        );
    }

    /// Verifies: REQ-DOCUMENT-14. Technique: partition. Oracle:
    /// specification (OpenType's collection header: `ttcf`, version 1.0,
    /// the count of fonts and each font's offset; each font's tables at
    /// offsets from the collection's first byte), read back by skrifa.
    #[test]
    fn a_collection_is_its_header_then_each_font_its_offsets_from_the_file_s_start() {
        let first: [([u8; 4], &[u8]); 2] = [(*b"maxp", &[0, 0, 0x50, 0, 0, 1]), (*b"name", b"A")];
        let second: [([u8; 4], &[u8]); 1] = [(*b"name", b"second")];
        let file = collection(&[(TRUETYPE, &first), (CFF, &second)]).expect("written");
        let lone = length(&first).expect("its length");
        assert_eq!(file[..12], *b"ttcf\x00\x01\x00\x00\x00\x00\x00\x02");
        assert_eq!(file[12..16], 20_u32.to_be_bytes());
        let at = 20 + lone;
        assert_eq!(
            file[16..20],
            u32::try_from(at).expect("small").to_be_bytes()
        );
        assert_eq!(file.len(), at + length(&second).expect("its length"));
        assert_eq!(file[at..at + 4], *b"OTTO");
        let FileRef::Collection(read) = FileRef::new(&file).expect("a collection") else {
            panic!("read as a collection");
        };
        assert_eq!(read.len(), 2);
        let tables = |index| {
            let font = read.get(index).expect("its font");
            font.table_directory()
                .table_records()
                .iter()
                .map(|record| {
                    let tag = record.tag();
                    let data = font.table_data(tag).expect("its table");
                    (tag, data.as_bytes().to_vec())
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            tables(0),
            [
                (Tag::new(b"maxp"), vec![0, 0, 0x50, 0, 0, 1]),
                (Tag::new(b"name"), b"A".to_vec())
            ]
        );
        assert_eq!(tables(1), [(Tag::new(b"name"), b"second".to_vec())]);
        // A lone font laid in a collection is the same font, but where its
        // directory says its tables lie.
        let alone = write(CFF, &second).expect("written");
        // Its header and its record's tag and checksum alike; its offset
        // moved by the font's place; its length and its table alike.
        assert_eq!(file[at..at + 20], alone[..20]);
        let offset =
            |bytes: &[u8]| u32::from_be_bytes(bytes[20..24].try_into().expect("four bytes"));
        assert_eq!(
            offset(&file[at..]),
            offset(&alone) + u32::try_from(at).expect("small")
        );
        assert_eq!(file[at + 24..], alone[24..]);
        assert_eq!(
            collection(&[]),
            Ok(b"ttcf\x00\x01\x00\x00\x00\x00\x00\x00".to_vec())
        );
        let bad: [([u8; 4], &[u8]); 2] = [(*b"name", b"1"), (*b"name", b"2")];
        assert_eq!(
            collection(&[(TRUETYPE, &bad)]),
            Err(Error::TableTwice {
                tag: "name".to_owned()
            })
        );
    }

    /// Verifies: REQ-DOCUMENT-14. Technique: boundary. Oracle:
    /// specification (a collection's offsets are 32 bits).
    #[test]
    fn a_collection_longer_than_its_offsets_reach_is_refused() {
        let reach = usize::try_from(u32::MAX).expect("64 bits");
        assert_eq!(
            bases(20, [Ok(100), Ok(reach - 120)].into_iter()),
            Ok(vec![20, 120])
        );
        assert_eq!(
            bases(20, [Ok(100), Ok(reach - 119)].into_iter()),
            Err(Error::TooLong)
        );
        assert_eq!(
            bases(
                20,
                [Ok(1), Err(Error::TooManyTables { count: 4096 })].into_iter()
            ),
            Err(Error::TooManyTables { count: 4096 })
        );
        assert_eq!(bases(12, std::iter::empty()), Ok(vec![]));
        let tags: Vec<[u8; 4]> = (0..=MOST_TABLES)
            .map(|place| u32::try_from(place).expect("small").to_be_bytes())
            .collect();
        let more: Vec<([u8; 4], &[u8])> = tags.iter().map(|tag| (*tag, &[][..])).collect();
        assert_eq!(
            collection(&[(TRUETYPE, &more)]),
            Err(Error::TooManyTables { count: 4096 })
        );
    }
}
