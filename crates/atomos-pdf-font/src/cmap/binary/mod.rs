// SPDX-License-Identifier: Apache-2.0
//
// From hayro-cmap's `bcmap/mod.rs` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the form read only from the compiled-in set, never from a document, a
// base resolved among the predefined `CMap`s with its depth counted, and
// the checked arithmetic on every length and code are atomos's own.

//! hayro's binary form of a `CMap` (`LaurenzV/cmap-resources`, branch
//! `hayro`), in which the predefined `CMap`s are compiled in.
//!
//! An entry begins with a header of ten bytes -- `bcmap`, the version 1 and
//! the entry's length, four bytes big-endian -- followed by segments, each
//! a type byte, its length (four bytes, the five of its own header
//! included) and its payload: the name, the character collection, the
//! writing mode, the codespace ranges, the `.notdef` ranges, the base
//! (`usecmap`), and the CID and `bf` mappings of codes of one to four
//! bytes. The codes of consecutive mappings are stored as gaps and the
//! lengths of ranges as counts, each Huffman-coded by the two tables the
//! set shares ([`huffman`]); a CID of zero continues the previous
//! mapping's.

mod huffman;
mod predefined;
mod reader;

use std::sync::Arc;

use crate::cmap::binary::huffman::HuffmanTable;
use crate::cmap::binary::predefined::Set;
use crate::cmap::binary::reader::Reader;
use crate::cmap::{
    BfRange, CMap, CMapName, CharacterCollection, CidFamily, CidRange, CodespaceRange,
    MOST_NESTING, PARSED, PartitionedRanges, Range, WritingMode,
};
use crate::font::Shared;

/// The bytes an entry begins with: its magic and its version.
const MAGIC: &[u8] = b"bcmap\x01";

/// The length of an entry's header.
const HEADER_LENGTH: usize = 10;

/// The length of a segment's header: its type and its length.
const SEGMENT_HEADER_LENGTH: usize = 5;

/// The CID mappings of codes of one to four bytes, ranges and single
/// codes: the code's width is the type halved, rounded up.
const CID_RANGE_1: u8 = 0x01;
const CID_SINGLE_1: u8 = 0x02;
const CID_RANGE_2: u8 = 0x03;
const CID_SINGLE_2: u8 = 0x04;
const CID_RANGE_3: u8 = 0x05;
const CID_SINGLE_3: u8 = 0x06;
const CID_RANGE_4: u8 = 0x07;
const CID_SINGLE_4: u8 = 0x08;
/// The base, by its name.
const USE_CMAP: u8 = 0x09;
/// The `.notdef` ranges.
const NOTDEF: u8 = 0x0A;
/// The writing mode.
const WRITING_MODE: u8 = 0x0B;
/// The codespace ranges.
const CODESPACE: u8 = 0x0C;
/// The name.
const NAME: u8 = 0x0D;
/// The character collection: registry and ordering, each ended by a zero
/// byte, and the supplement.
const CHARACTER_COLLECTION: u8 = 0x0E;
/// `bf` mappings whose destinations each say their number of units.
const BF_RANGE_VARIABLE: u8 = 0x0F;
const BF_SINGLE_VARIABLE: u8 = 0x10;
/// `bf` mappings of single codes with destinations of one to four units.
const BF_SINGLE_1: u8 = 0x11;
const BF_SINGLE_2: u8 = 0x12;
const BF_SINGLE_3: u8 = 0x13;
const BF_SINGLE_4: u8 = 0x14;
/// `bf` mappings of ranges with destinations of one or two units.
const BF_RANGE_1: u8 = 0x15;
const BF_RANGE_2: u8 = 0x16;

/// The predefined `CMap` at `index` of the compiled-in set, read at
/// `depth` of a `usecmap` chain; its base is the one already read, or
/// read here.
pub(super) fn read_predefined(index: usize, depth: u32) -> Option<Arc<CMap>> {
    let set = Set::get()?;
    read(set.entry(index)?, set, &base, depth).map(Arc::new)
}

/// The predefined `CMap` named `name` as the base of one at `depth`: the
/// one the process keeps where it was read already -- never waited for, so
/// that no chain waits on itself --, else read here.
fn base(name: CMapName<'_>, depth: u32) -> Option<Arc<CMap>> {
    let index = name.predefined_index()?;
    match PARSED.get(index)?.get() {
        Some(parsed) => parsed.clone(),
        None => read_predefined(index, depth),
    }
}

/// The length an entry's header gives.
pub(super) fn file_length(data: &[u8]) -> Option<usize> {
    let length = data.get(6..HEADER_LENGTH)?.try_into().ok()?;
    usize::try_from(u32::from_be_bytes(length)).ok()
}

/// The binary `CMap` `data`, read at `depth` of a `usecmap` chain with the
/// tables of `set`; its base asked of `resolve` with the depth after.
fn read(
    data: &[u8],
    set: &Set,
    resolve: &dyn Fn(CMapName<'_>, u32) -> Option<Arc<CMap>>,
    depth: u32,
) -> Option<CMap> {
    if depth >= MOST_NESTING || !data.starts_with(MAGIC) {
        return None;
    }
    let mut cmap = CMap::empty();
    let mut reader = Reader::new(data.get(HEADER_LENGTH..file_length(data)?)?);
    while !reader.at_end() {
        let kind = reader.read_u8()?;
        let length = usize::try_from(reader.read_u32()?).ok()?;
        let payload = reader.read_bytes(length.checked_sub(SEGMENT_HEADER_LENGTH)?)?;
        match kind {
            NAME => cmap.metadata.name = Some(payload.to_vec()),
            CHARACTER_COLLECTION => {
                cmap.metadata.character_collection = Some(read_collection(payload)?);
            }
            USE_CMAP => {
                cmap.base = Some(Shared::Process(resolve(
                    CMapName::from_bytes(payload),
                    depth.checked_add(1)?,
                )?));
            }
            WRITING_MODE => {
                cmap.metadata.writing_mode = match payload.first()? {
                    0 => Some(WritingMode::Horizontal),
                    1 => Some(WritingMode::Vertical),
                    _ => None,
                };
            }
            CODESPACE => read_codespace(payload, &mut cmap.codespace_ranges)?,
            NOTDEF => read_notdef(payload, &mut cmap.notdef_ranges)?,
            CID_RANGE_1 | CID_RANGE_2 | CID_RANGE_3 | CID_RANGE_4 => {
                let width = usize::from(kind.div_ceil(2));
                let tables = Tables {
                    gaps: set.gaps(),
                    lengths: Some(set.lengths()),
                };
                read_cid_mappings(payload, &mut cmap.cid_ranges, width, &tables)?;
            }
            CID_SINGLE_1 | CID_SINGLE_2 | CID_SINGLE_3 | CID_SINGLE_4 => {
                let width = usize::from(kind.div_ceil(2));
                let tables = Tables {
                    gaps: set.gaps(),
                    lengths: None,
                };
                read_cid_mappings(payload, &mut cmap.cid_ranges, width, &tables)?;
            }
            BF_RANGE_VARIABLE | BF_SINGLE_VARIABLE | BF_SINGLE_1 | BF_SINGLE_2 | BF_SINGLE_3
            | BF_SINGLE_4 | BF_RANGE_1 | BF_RANGE_2 => {
                let tables = Tables {
                    gaps: set.gaps(),
                    lengths: matches!(kind, BF_RANGE_VARIABLE | BF_RANGE_1 | BF_RANGE_2)
                        .then(|| set.lengths()),
                };
                let units = match kind {
                    BF_SINGLE_1 | BF_RANGE_1 => Some(1),
                    BF_SINGLE_2 | BF_RANGE_2 => Some(2),
                    BF_SINGLE_3 => Some(3),
                    BF_SINGLE_4 => Some(4),
                    _ => None,
                };
                read_bf_mappings(payload, &mut cmap.bf_entries, &tables, units)?;
            }
            _ => return None,
        }
    }
    Some(cmap.finish())
}

/// The tables a segment of mappings is coded with: the gaps', and the
/// lengths' where the segment holds ranges.
#[derive(Debug)]
struct Tables<'a> {
    gaps: &'a HuffmanTable,
    lengths: Option<&'a HuffmanTable>,
}

/// A character collection's payload: registry and ordering, each ended by
/// a zero byte, and the supplement in two bytes.
fn read_collection(payload: &[u8]) -> Option<CharacterCollection> {
    let mut reader = Reader::new(payload);
    let registry = reader.read_until(|byte| byte == 0);
    reader.read_u8()?;
    let ordering = reader.read_until(|byte| byte == 0);
    reader.read_u8()?;
    let supplement = i32::from(reader.read_u16()?);
    Some(CharacterCollection {
        family: CidFamily::from_registry_ordering(registry, ordering),
        supplement,
    })
}

/// The codespace ranges' payload: their number, then each range's width
/// and its low and high codes.
fn read_codespace(payload: &[u8], ranges: &mut Vec<CodespaceRange>) -> Option<()> {
    let mut reader = Reader::new(payload);
    let count = reader.read_u8()?;
    for _ in 0..count {
        let number_bytes = reader.read_u8()?;
        let width = usize::from(number_bytes);
        let low = reader.read_n_bytes(width)?;
        let high = reader.read_n_bytes(width)?;
        ranges.push(CodespaceRange {
            number_bytes,
            low,
            high,
        });
    }
    Some(())
}

/// The `.notdef` ranges' payload: the codes' width, the number of ranges,
/// then each range's first and last code and its CID.
fn read_notdef(payload: &[u8], ranges: &mut PartitionedRanges) -> Option<()> {
    let mut reader = Reader::new(payload);
    let width = usize::from(reader.read_u8()?);
    let count = reader.read_u16()?;
    for _ in 0..count {
        let start = reader.read_n_bytes(width)?;
        let end = reader.read_n_bytes(width)?;
        let cid_start = u32::from(reader.read_u16()?);
        ranges.push(
            width,
            CidRange {
                range: Range { start, end },
                cid_start,
            },
        );
    }
    Some(())
}

/// The gaps -- and, for ranges, the lengths -- of a segment's `count`
/// mappings: each Huffman-coded in a block of its own, the block's length
/// before it.
fn read_coded(reader: &mut Reader<'_>, count: u16, tables: &Tables<'_>) -> Option<Vec<Coded>> {
    let gaps = read_block(reader, count, tables.gaps)?;
    let lengths = match tables.lengths {
        Some(table) => Some(read_block(reader, count, table)?),
        None => None,
    };
    let mut coded = Vec::with_capacity(gaps.len());
    let mut previous_end: Option<u32> = None;
    for (index, gap) in gaps.into_iter().enumerate() {
        // A first code is stored as such; every later one as its gap from
        // the previous mapping's last code, less one.
        let start = match previous_end {
            Some(end) => end.checked_add(1)?.checked_add(gap)?,
            None => gap,
        };
        // A range's length is stored less one.
        let end = match &lengths {
            Some(lengths) => start.checked_add(*lengths.get(index)?)?.checked_add(1)?,
            None => start,
        };
        coded.push(Coded { start, end });
        previous_end = Some(end);
    }
    Some(coded)
}

/// One block of `count` Huffman-coded symbols, its length in four bytes
/// before it.
fn read_block(reader: &mut Reader<'_>, count: u16, table: &HuffmanTable) -> Option<Vec<u32>> {
    let length = usize::try_from(reader.read_u32()?).ok()?;
    let mut block = Reader::new(reader.read_bytes(length)?);
    (0..count).map(|_| table.decode(&mut block)).collect()
}

/// A mapping's first and last code.
#[derive(Debug)]
struct Coded {
    start: u32,
    end: u32,
}

/// A segment of CID mappings of codes `width` bytes wide: their number,
/// their codes (coded), then each one's CID in two bytes, a zero
/// continuing the previous mapping's.
fn read_cid_mappings(
    payload: &[u8],
    ranges: &mut PartitionedRanges,
    width: usize,
    tables: &Tables<'_>,
) -> Option<()> {
    let mut reader = Reader::new(payload);
    let count = reader.read_u16()?;
    if count == 0 {
        return Some(());
    }
    let coded = read_coded(&mut reader, count, tables)?;
    let mut previous: Option<(u32, u32)> = None;
    for Coded { start, end } in coded {
        let stored = u32::from(reader.read_u16()?);
        let cid_start = match (stored, previous) {
            (0, Some((cid, length))) => cid.checked_add(length)?.checked_add(1)?,
            (0, None) => 0,
            (cid, _) => cid,
        };
        ranges.push(
            width,
            CidRange {
                range: Range { start, end },
                cid_start,
            },
        );
        previous = Some((cid_start, end.checked_sub(start)?));
    }
    Some(())
}

/// A segment of `bf` mappings: their number, their codes (coded), then
/// each one's destination -- its number of UTF-16 units where `units` is
/// none, then the units.
fn read_bf_mappings(
    payload: &[u8],
    entries: &mut Vec<BfRange>,
    tables: &Tables<'_>,
    units: Option<u8>,
) -> Option<()> {
    let mut reader = Reader::new(payload);
    let count = reader.read_u16()?;
    let coded = read_coded(&mut reader, count, tables)?;
    for Coded { start, end } in coded {
        let length = match units {
            Some(length) => length,
            None => reader.read_u8()?,
        };
        let destination = (0..length)
            .map(|_| reader.read_u16())
            .collect::<Option<Vec<u16>>>()?;
        entries.push(BfRange {
            range: Range { start, end },
            destination,
        });
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::cmap::binary::predefined::Set;
    use crate::cmap::binary::reader::Reader;
    use crate::cmap::binary::{
        BF_SINGLE_1, CID_RANGE_1, HEADER_LENGTH, MAGIC, SEGMENT_HEADER_LENGTH, WRITING_MODE,
        file_length, read,
    };
    use crate::cmap::{BfString, CMap, CMapName, WritingMode};

    /// A binary `CMap` of one segment: a `usecmap` naming `Foo`.
    const NAMES_ITS_BASE: &[u8] = b"bcmap\x01\x00\x00\x00\x12\x09\x00\x00\x00\x08Foo";

    /// Reads [`NAMES_ITS_BASE`] as its own base, at `depth`.
    fn itself(_: CMapName<'_>, depth: u32) -> Option<Arc<CMap>> {
        let set = Set::get()?;
        read(NAMES_ITS_BASE, set, &itself, depth).map(Arc::new)
    }

    /// Verifies: REQ-PDF-36. Technique: boundary value
    /// analysis (a `usecmap` chain that never ends; upstream's
    /// `bcmap_usecmap_cycle`). Oracle: specification (a chain is followed
    /// at most `MOST_NESTING` deep, then the `CMap` is none).
    #[test]
    fn a_binary_cmap_that_is_its_own_base_is_read_as_none() {
        let set = Set::get().expect("the compiled-in set decodes");
        assert!(read(NAMES_ITS_BASE, set, &itself, 0).is_none());
    }

    /// Verifies: REQ-PDF-36. Technique: equivalence
    /// partitioning (no magic, a header cut short, a segment of an
    /// unknown type, a segment longer than the entry). Oracle:
    /// specification (an entry is read whole or is none).
    #[test]
    fn a_binary_cmap_that_breaks_its_form_is_none() {
        let set = Set::get().expect("the compiled-in set decodes");
        let none = |_: CMapName<'_>, _: u32| None;
        assert!(read(b"bcmaq\x01\x00\x00\x00\x0A", set, &none, 0).is_none());
        assert!(read(b"bcmap\x01\x00\x00", set, &none, 0).is_none());
        assert!(
            read(
                b"bcmap\x01\x00\x00\x00\x10\x7F\x00\x00\x00\x06\x00",
                set,
                &none,
                0
            )
            .is_none()
        );
        assert!(
            read(
                b"bcmap\x01\x00\x00\x00\x10\x0D\x00\x00\x00\x40\x00",
                set,
                &none,
                0
            )
            .is_none()
        );
        assert_eq!(file_length(b"bcmap\x01\x00\x00\x01\x00"), Some(256));
        let empty = read(b"bcmap\x01\x00\x00\x00\x0A", set, &none, 0).expect("an empty entry");
        assert!(empty.codespace_ranges().is_empty());
    }

    /// An entry of the segments `segments`, each a type and its payload,
    /// with its header and each segment's.
    fn entry_of(segments: &[(u8, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        for (kind, payload) in segments {
            body.push(*kind);
            let length = u32::try_from(payload.len() + SEGMENT_HEADER_LENGTH)
                .expect("a segment of a test is short");
            body.extend_from_slice(&length.to_be_bytes());
            body.extend_from_slice(payload);
        }
        let length =
            u32::try_from(body.len() + HEADER_LENGTH).expect("an entry of a test is short");
        let mut data = MAGIC.to_vec();
        data.extend_from_slice(&length.to_be_bytes());
        data.extend_from_slice(&body);
        data
    }

    /// Verifies: REQ-PDF-36. Technique: equivalence partitioning (a
    /// writing mode of 0, of 1, of any other value). Oracle: specification
    /// (`/WMode` 0 horizontal, 1 vertical, section 9.7.4.3; another value
    /// names none).
    #[test]
    fn a_binary_cmap_s_writing_mode_is_horizontal_vertical_or_none() {
        let set = Set::get().expect("the compiled-in set decodes");
        let none = |_: CMapName<'_>, _: u32| None;
        let mode = |value: u8| {
            read(&entry_of(&[(WRITING_MODE, &[value])]), set, &none, 0)
                .expect("an entry of one writing mode")
                .metadata()
                .writing_mode
        };
        assert_eq!(mode(0), Some(WritingMode::Horizontal));
        assert_eq!(mode(1), Some(WritingMode::Vertical));
        assert_eq!(mode(2), None);
    }

    /// Verifies: REQ-PDF-36. Technique: boundary value analysis (a
    /// segment of CID mappings that holds none). Oracle: specification (no
    /// mapping read, the entry read whole).
    #[test]
    fn a_binary_cmap_segment_of_no_cid_mappings_maps_nothing() {
        let set = Set::get().expect("the compiled-in set decodes");
        let none = |_: CMapName<'_>, _: u32| None;
        let cmap = read(&entry_of(&[(CID_RANGE_1, &[0, 0])]), set, &none, 0)
            .expect("an entry of an empty segment");
        assert!(cmap.cid_ranges(1).is_empty());
    }

    /// Verifies: REQ-PDF-36. Technique: boundary value analysis (a `bf`
    /// mapping's destination whole, and cut one byte short). Oracle:
    /// specification (an entry is read whole or is none; the whole one maps
    /// its code to its unit).
    #[test]
    fn a_binary_cmap_bf_destination_cut_short_is_none() {
        let set = Set::get().expect("the compiled-in set decodes");
        let none = |_: CMapName<'_>, _: u32| None;
        // Two bytes that code one gap -- the first code -- in the set's
        // table.
        let (block, code) = (0..=u16::MAX)
            .map(u16::to_be_bytes)
            .find_map(|bytes| {
                let code = set.gaps().decode(&mut Reader::new(&bytes))?;
                Some((bytes, code))
            })
            .expect("the gaps' table codes some symbol in two bytes");
        let segment = |destination: &[u8]| {
            let mut payload = vec![0, 1, 0, 0, 0, 2];
            payload.extend_from_slice(&block);
            payload.extend_from_slice(destination);
            payload
        };
        let whole = read(
            &entry_of(&[(BF_SINGLE_1, &segment(&[0x00, 0x41]))]),
            set,
            &none,
            0,
        )
        .expect("an entry of one whole mapping");
        assert_eq!(whole.lookup_bf_string(code), Some(BfString::Char('A')));
        assert!(
            read(
                &entry_of(&[(BF_SINGLE_1, &segment(&[0x00]))]),
                set,
                &none,
                0
            )
            .is_none()
        );
    }
}
