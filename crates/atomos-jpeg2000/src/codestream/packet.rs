// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `j2c::segment` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the segments held of the budget, the work spent per
// packet, read or skipped, and per code-block a packet visits, the
// packets named twice skipped by the precinct's record, the reading
// without a strict mode, each packet's segments linked after its
// code-block's earlier ones, the bounds of 32 bits on Lblock and a
// segment's length and of 255 on a code-block's coding passes, refused
// by name, and whether every packet was read (the decode's completeness)
// are atomos's own.

//! The packets of a tile (T.800 B.9 and B.10): each packet header read --
//! the code-blocks included, their zero bit-planes, coding passes and
//! codeword segment lengths -- and the segments' bytes taken from the
//! packet body. A packet whose data end ends its tile-part; what was read
//! before stands, and the tile says it is not complete. A length or a
//! count past the decoder's bound is refused by name.

use atomos_budget::{Budget, HeldVec};

use super::header::{CodeBlockStyle, ComponentInfo, markers};
use super::progression::ProgressionData;
use super::structure::{CodeBlock, Segment, Storage};
use super::tile::{Tile, TilePart};
use crate::Error;
use crate::reader::CodestreamReader;

/// The most bits a codeword segment's length may have: it is read into a
/// `u32` (T.800 B.10.7.1 bounds it by the segment's bytes, which a tile-part
/// of Psot's 32 bits holds). A header whose Lblock and passes need more is
/// refused by name ([`Error::TooManyLengthBits`]).
const MAX_LENGTH_BITS: u32 = 32;

/// What became of a packet the progression named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Packet {
    /// It was read whole.
    Read,
    /// The progression names no packet more.
    NoneLeft,
    /// Its header or its body could not be read: the data end inside it,
    /// or say what cannot be.
    Unread,
}

/// Reads the packets of each of `tile`'s tile-parts in `progression`'s
/// order into `storage`. Whether every packet the progression names was
/// read whole: false where the data end before one, or one could not be
/// read; the packets read before stand.
pub(crate) fn read_packets<'a>(
    tile: &Tile<'a>,
    mut progression: Box<dyn Iterator<Item = ProgressionData> + '_>,
    storage: &mut Storage<'a>,
    budget: &Budget,
) -> Result<bool, Error> {
    let mut complete = true;
    for tile_part in tile.parts.iter() {
        let mut cursor = Cursor::new(tile_part);
        while !cursor.header().at_end() {
            budget.spend(1)?;
            match read_packet(
                &mut cursor,
                &mut progression,
                &tile.components,
                storage,
                budget,
            )? {
                Packet::Read => {}
                Packet::NoneLeft => break,
                Packet::Unread => {
                    complete = false;
                    break;
                }
            }
        }
    }
    // A packet named and not read is one the data did not reach.
    Ok(complete && next_unread(&mut progression, storage, budget)?.is_none())
}

/// The next packet of `progression` not read before, which its precinct
/// then records as read; a packet named again, and skipped, costs a unit
/// of work as one read does (REQ-PDF-18): changes of a few bytes each may
/// name the same packets over and over.
fn next_unread(
    progression: &mut dyn Iterator<Item = ProgressionData>,
    storage: &mut Storage<'_>,
    budget: &Budget,
) -> Result<Option<ProgressionData>, Error> {
    for data in progression {
        let read_before = precinct_index(&data, storage)
            .and_then(|index| storage.precincts.get_mut(index))
            .is_some_and(|record| {
                let before = data.layer < record.layers_read;
                record.layers_read = record.layers_read.max(data.layer.saturating_add(1));
                before
            });
        if !read_before {
            return Ok(Some(data));
        }
        budget.spend(1)?;
    }
    Ok(None)
}

/// Where a tile-part's packet headers and bodies are read: one reader
/// for both, or the headers apart, read one after the other.
struct Cursor<'t, 'a> {
    headers: &'t [&'a [u8]],
    active: usize,
    header: CodestreamReader<'a>,
    body: CodestreamReader<'a>,
}

impl<'t, 'a> Cursor<'t, 'a> {
    fn new(tile_part: &'t TilePart<'a>) -> Self {
        Self {
            headers: &tile_part.headers,
            active: 0,
            header: CodestreamReader::new(tile_part.headers.first().copied().unwrap_or_default()),
            body: CodestreamReader::new(tile_part.body),
        }
    }

    /// The reader of the packet headers.
    fn header(&mut self) -> &mut CodestreamReader<'a> {
        if self.headers.is_empty() {
            return &mut self.body;
        }
        if self.header.at_end()
            && let Some(next) = self.headers.get(self.active + 1)
        {
            self.active += 1;
            self.header = CodestreamReader::new(next);
        }
        &mut self.header
    }

    /// The reader of the packet bodies.
    fn body(&mut self) -> &mut CodestreamReader<'a> {
        &mut self.body
    }
}

/// The index in the storage of the precinct a packet names, where it has
/// one.
fn precinct_index(data: &ProgressionData, storage: &Storage<'_>) -> Option<usize> {
    let decompositions = storage
        .tile_decompositions
        .get(usize::from(data.component))?;
    let first = decompositions
        .sub_bands(data.resolution, &storage.decompositions)
        .next()?;
    let precincts = storage.sub_bands.get(first)?.precincts.clone();
    let index = precincts
        .start
        .checked_add(usize::try_from(data.precinct).ok()?)?;
    (index < precincts.end).then_some(index)
}

/// Reads the next packet not read before ([`next_unread`]).
fn read_packet<'a>(
    cursor: &mut Cursor<'_, 'a>,
    progression: &mut dyn Iterator<Item = ProgressionData>,
    components: &[ComponentInfo],
    storage: &mut Storage<'a>,
    budget: &Budget,
) -> Result<Packet, Error> {
    let Some(data) = next_unread(progression, storage, budget)? else {
        return Ok(Packet::NoneLeft);
    };
    // The progression names the tile's components only.
    let component = components
        .get(usize::from(data.component))
        .ok_or(Error::ProgressionInvalid)?;
    let sub_bands = storage
        .tile_decompositions
        .get(usize::from(data.component))
        .ok_or(Error::ProgressionInvalid)?
        .sub_bands(data.resolution, &storage.decompositions);
    let flags = component.coding_style.flags;

    let body = cursor.body();
    if flags.may_use_sop_markers() && body.peek_marker() == Some(markers::SOP) {
        // SOP and its Lsop and Nsop (T.800 A.8.1).
        if body.read_marker().is_err() || body.skip_bytes(4).is_none() {
            return Ok(Packet::Unread);
        }
    }

    let header = cursor.header();
    let Some(inclusion) = header.read_bits_with_stuffing(1) else {
        return Ok(Packet::Unread);
    };
    let empty = inclusion == 0;
    if !empty {
        for sub_band in sub_bands.clone() {
            if read_code_blocks(sub_band, &data, header, storage, component, budget)?.is_none() {
                return Ok(Packet::Unread);
            }
        }
    }
    header.align();
    if flags.uses_eph_marker() && header.read_marker() != Ok(markers::EPH) {
        return Ok(Packet::Unread);
    }

    if empty {
        return Ok(Packet::Read);
    }
    Ok(read_bodies(cursor.body(), &data, sub_bands, storage)
        .map_or(Packet::Unread, |()| Packet::Read))
}

/// Reads the bodies of a packet's code-blocks: the bytes of each segment
/// its header gave; none where the data run out.
fn read_bodies<'a>(
    body: &mut CodestreamReader<'a>,
    data: &ProgressionData,
    sub_bands: impl Iterator<Item = usize>,
    storage: &mut Storage<'a>,
) -> Option<()> {
    let precinct = usize::try_from(data.precinct).unwrap_or(usize::MAX);
    for sub_band in sub_bands {
        // The packet's header named the precinct of each sub-band.
        let code_blocks = storage
            .sub_bands
            .get(sub_band)
            .and_then(|band| storage.precincts.get(band.precincts.clone()))
            .and_then(|precincts| precincts.get(precinct))
            .and_then(|precinct| storage.code_blocks.get(precinct.code_blocks.clone()))
            .unwrap_or_default();
        for code_block in code_blocks {
            let segments = code_block.packet_segments.clone();
            for segment in storage.segments.get_mut(segments).unwrap_or_default() {
                segment.data = body.read_bytes(segment.length as usize)?;
            }
        }
    }
    Some(())
}

/// Reads the packet header's part for the code-blocks of `sub_band` in
/// the packet's precinct (T.800 B.10.4 to B.10.7); none where the bits
/// run out or say what cannot be.
fn read_code_blocks(
    sub_band: usize,
    data: &ProgressionData,
    reader: &mut CodestreamReader<'_>,
    storage: &mut Storage<'_>,
    component: &ComponentInfo,
    budget: &Budget,
) -> Result<Option<()>, Error> {
    // The progression names precincts each sub-band of the resolution
    // has.
    let precincts = storage
        .sub_bands
        .get(sub_band)
        .map_or_else(Default::default, |band| band.precincts.clone());
    let precinct = storage
        .precincts
        .get_mut(precincts)
        .and_then(|precincts| precincts.get_mut(usize::try_from(data.precinct).ok()?))
        .ok_or(Error::ProgressionInvalid)?;
    let code_blocks = storage
        .code_blocks
        .get_mut(precinct.code_blocks.clone())
        .unwrap_or_default();
    // A unit per code-block the packet visits, here and in its body: one
    // not yet included may cost no bit of the header once its tag tree's
    // root passes the layer (REQ-PDF-18).
    budget.spend(crate::work::wide(code_blocks.len()).max(1))?;
    let layer = u32::from(data.layer);
    let style = component.code_block_style();

    for code_block in code_blocks {
        let start = storage.segments.len();
        // A code-block this packet does not include adds no segment.
        code_block.packet_segments = start..start;
        // T.800 B.10.4: a code-block not yet included codes its first
        // layer in the inclusion tag tree, one already included a bit.
        let included = if code_block.has_been_included {
            reader.read_bits_with_stuffing(1) == Some(1)
        } else {
            let Some(first_layer) = precinct.code_inclusion_tree.read(
                code_block.x,
                code_block.y,
                reader,
                layer + 1,
                &mut storage.tag_tree_nodes,
            ) else {
                return Ok(None);
            };
            first_layer <= layer
        };
        if !included {
            continue;
        }
        // T.800 B.10.5: the zero bit-planes, the first time.
        if !code_block.has_been_included {
            let Some(missing) = precinct.zero_bitplane_tree.read(
                code_block.x,
                code_block.y,
                reader,
                u32::MAX,
                &mut storage.tag_tree_nodes,
            ) else {
                return Ok(None);
            };
            code_block.missing_bitplanes = u8::try_from(missing).unwrap_or(u8::MAX);
        }
        code_block.has_been_included = true;

        let Some(added) = coding_passes(reader) else {
            return Ok(None);
        };
        let Some(length_bits) = length_bits(reader, code_block.length_bits)? else {
            return Ok(None);
        };
        code_block.length_bits = length_bits;
        // Passes past those the code-block's bit-planes have are not
        // decoded (`BitPlaneDecoder`); a code-block using more bit-planes
        // than it may is refused by name there.
        let previous = code_block.coding_passes;
        let cumulative = previous
            .checked_add(added)
            .ok_or(Error::TooManyCodingPasses)?;

        if read_segments(
            reader,
            &mut storage.segments,
            code_block,
            style,
            (previous, cumulative),
        )?
        .is_none()
        {
            return Ok(None);
        }
        let end = storage.segments.len();
        link(code_block, &mut storage.segments, start..end);
        code_block.coding_passes = cumulative;
        code_block.non_empty_layers = code_block.non_empty_layers.saturating_add(1);
    }
    Ok(Some(()))
}

/// Links the segments `added` of `code_block`, which a packet just read,
/// after those it had, each after the one before.
fn link(code_block: &mut CodeBlock, segments: &mut [Segment<'_>], added: std::ops::Range<usize>) {
    code_block.packet_segments = added.clone();
    for index in added {
        if let Some(previous) = code_block
            .segments
            .and_then(|(_, last)| segments.get_mut(last))
        {
            previous.next = Some(index);
        }
        let first = code_block.segments.map_or(index, |(first, _)| first);
        code_block.segments = Some((first, index));
    }
}

/// Reads the ones that raise Lblock (T.800 B.10.7.1), each before a zero,
/// from `length_bits`; none where the bits run out.
///
/// # Errors
///
/// [`Error::TooManyLengthBits`] the moment Lblock passes
/// [`MAX_LENGTH_BITS`], past which no segment length can be read -- so a
/// run of ones is read no further than that.
fn length_bits(
    reader: &mut CodestreamReader<'_>,
    mut length_bits: u32,
) -> Result<Option<u32>, Error> {
    loop {
        match reader.read_bits_with_stuffing(1) {
            None => return Ok(None),
            Some(1) => {
                length_bits = length_bits
                    .checked_add(1)
                    .filter(|bits| *bits <= MAX_LENGTH_BITS)
                    .ok_or(Error::TooManyLengthBits)?;
            }
            Some(_) => return Ok(Some(length_bits)),
        }
    }
}

/// Reads the lengths of the codeword segments of `code_block`'s passes
/// from `previous` to before `cumulative` (T.800 B.10.7.2): a segment
/// ends after each pass with termination on each pass; with the bypass,
/// after the tenth and then as Table D.9 says; else a layer's passes are
/// one segment.
fn read_segments(
    reader: &mut CodestreamReader<'_>,
    segments: &mut HeldVec<Segment<'_>>,
    code_block: &CodeBlock,
    style: CodeBlockStyle,
    (previous, cumulative): (u8, u8),
) -> Result<Option<()>, Error> {
    let segment_of = |pass: u8| {
        if style.termination_on_each_pass {
            pass
        } else if style.selective_arithmetic_coding_bypass {
            segment_for_bypass(pass)
        } else {
            code_block.non_empty_layers
        }
    };
    let mut last = segment_of(previous);
    let mut passes_in_segment = 0;
    for pass in previous..cumulative {
        let segment = segment_of(pass);
        if segment != last {
            if push_segment(
                reader,
                segments,
                code_block.length_bits,
                (last, passes_in_segment),
            )?
            .is_none()
            {
                return Ok(None);
            }
            last = segment;
            passes_in_segment = 0;
        }
        passes_in_segment += 1;
    }
    // At least one pass was added (Table B.4): the last segment.
    push_segment(
        reader,
        segments,
        code_block.length_bits,
        (last, passes_in_segment),
    )
}

/// Reads the number of coding passes added (T.800 Table B.4).
fn coding_passes(reader: &mut CodestreamReader<'_>) -> Option<u8> {
    let (width, added) = if reader.peek_bits_with_stuffing(9) == Some(0x1FF) {
        reader.read_bits_with_stuffing(9)?;
        (7, 37)
    } else if reader.peek_bits_with_stuffing(4) == Some(0x0F) {
        reader.read_bits_with_stuffing(4)?;
        (5, 6)
    } else if reader.peek_bits_with_stuffing(4) == Some(0b1110) {
        (4, 5)
    } else if reader.peek_bits_with_stuffing(4) == Some(0b1101) {
        (4, 4)
    } else if reader.peek_bits_with_stuffing(4) == Some(0b1100) {
        (4, 3)
    } else if reader.peek_bits_with_stuffing(2) == Some(0b10) {
        (2, 2)
    } else if reader.peek_bits_with_stuffing(1) == Some(0) {
        (1, 1)
    } else {
        return None;
    };
    let value = reader.read_bits_with_stuffing(width)?;
    // The longer codes carry a value to add; the short ones are the value.
    if added >= 6 {
        u8::try_from(value + added).ok()
    } else {
        u8::try_from(added).ok()
    }
}

/// Reads a segment's length, Lblock plus the bits of its passes'
/// logarithm (T.800 B.10.7.1), and adds the segment; none where the bits
/// run out.
///
/// # Errors
///
/// [`Error::TooManyLengthBits`] where the length takes more than
/// [`MAX_LENGTH_BITS`].
fn push_segment(
    reader: &mut CodestreamReader<'_>,
    segments: &mut HeldVec<Segment<'_>>,
    length_bits: u32,
    (index, coding_passes): (u8, u8),
) -> Result<Option<()>, Error> {
    let width = length_bits
        .checked_add(coding_passes.max(1).ilog2())
        .filter(|width| *width <= MAX_LENGTH_BITS)
        .ok_or(Error::TooManyLengthBits)?;
    let Some(length) = u8::try_from(width)
        .ok()
        .and_then(|width| reader.read_bits_with_stuffing(width))
    else {
        return Ok(None);
    };
    segments.push(Segment {
        index,
        coding_passes,
        length,
        data: &[],
        next: None,
    })?;
    Ok(Some(()))
}

/// The segment of pass `pass` with the bypass (T.800 Table D.9): the
/// first ten passes one segment, then a segment for each clean-up pass
/// and one for each pair of raw passes.
fn segment_for_bypass(pass: u8) -> u8 {
    match pass.checked_sub(10) {
        None => 0,
        Some(after) => 1 + 2 * (after / 3) + u8::from(after % 3 == 2),
    }
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, HeldVec, Limits};

    use super::{MAX_LENGTH_BITS, coding_passes, length_bits, push_segment, segment_for_bypass};
    use crate::Error;
    use crate::reader::CodestreamReader;

    /// Verifies: REQ-PDF-19. Technique: partition. Oracle: specification.
    /// (T.800 Table B.4: the codewords of 1 to 164 coding passes.)
    #[test]
    fn each_codeword_of_table_b4_gives_its_number_of_passes() {
        for (bits, width, expected) in [
            (0b0_u32, 1, Some(1)),
            (0b10, 2, Some(2)),
            (0b1100, 4, Some(3)),
            (0b1101, 4, Some(4)),
            (0b1110, 4, Some(5)),
            (0b1111_00000, 9, Some(6)),
            (0b1111_11110, 9, Some(36)),
        ] {
            let shifted = bits << (32 - width);
            let bytes = shifted.to_be_bytes();
            let mut reader = CodestreamReader::new(&bytes);
            assert_eq!(coding_passes(&mut reader), expected, "{bits:b}");
        }
        // Nine ones and seven bits: after the byte of eight ones, a
        // stuffed zero bit (B.10.1) before the ninth.
        for (bytes, expected) in [
            ([0xFF, 0b0100_0000, 0x00], Some(37)),
            ([0xFF, 0b0111_1111, 0b1000_0000], Some(164)),
        ] {
            assert_eq!(coding_passes(&mut CodestreamReader::new(&bytes)), expected);
        }
        assert_eq!(coding_passes(&mut CodestreamReader::new(&[])), None);
    }

    /// Verifies: REQ-PDF-19. Technique: boundary. Oracle: specification.
    /// (T.800 Table D.9: passes 0 to 9 are one segment; then the raw
    /// significance and refinement passes share one and each clean-up has
    /// its own.)
    #[test]
    fn the_bypass_splits_passes_into_the_segments_of_table_d9() {
        let segments = (0..20).map(segment_for_bypass).collect::<Vec<_>>();
        assert_eq!(
            segments,
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3, 3, 4, 5, 5, 6, 7]
        );
    }

    /// Verifies: REQ-PDF-25. Technique: boundary. Oracle: specification.
    /// (T.800 B.10.7.1: Lblock, from 3, grows by each one before a zero; a
    /// segment's length of more than 32 bits is never read, so Lblock is
    /// refused by name the moment it passes 32 -- after 30 ones, not after
    /// the 2^32 a saturating count read -- and 29 ones end at 32. The ones
    /// run over stuffed bits: 0xFF, then 0x7F's seven ones after a stuffed
    /// 0. Bits that run out are no refusal: the packet is not read.)
    #[test]
    fn lblock_past_32_bits_is_refused_where_it_passes() {
        let mut reader = CodestreamReader::new(&[0xFF, 0x7F, 0xFF, 0x7E]);
        assert_eq!(length_bits(&mut reader, 3), Ok(Some(MAX_LENGTH_BITS)));
        let mut reader = CodestreamReader::new(&[0xFF, 0x7F, 0xFF, 0x7F, 0x00]);
        assert_eq!(length_bits(&mut reader, 3), Err(Error::TooManyLengthBits));
        assert_eq!(reader.offset(), 4, "read no further than the 30th one");
        let mut reader = CodestreamReader::new(&[0b1000_0000]);
        assert_eq!(
            length_bits(&mut reader, u32::MAX),
            Err(Error::TooManyLengthBits)
        );
        assert_eq!(length_bits(&mut CodestreamReader::new(&[]), 3), Ok(None));
    }

    /// Verifies: REQ-PDF-25. Technique: boundary. Oracle: specification.
    /// (T.800 B.10.7.1: a segment's length has Lblock plus the logarithm
    /// of its passes bits: 32 with one pass is read, 32 with two passes,
    /// and Lblock at `u32::MAX`, are refused by name without a sum that
    /// overflows; a length whose bits run out adds no segment.)
    #[test]
    fn a_segment_length_past_32_bits_is_refused_without_overflow() {
        let budget = Budget::new(Limits::UNLIMITED);
        let mut segments = HeldVec::new(&budget);
        let bytes = [0x12, 0x34, 0x56, 0x78];
        let mut reader = CodestreamReader::new(&bytes);
        assert_eq!(
            push_segment(&mut reader, &mut segments, 32, (0, 1)),
            Ok(Some(()))
        );
        assert_eq!(
            segments.first().map(|segment| segment.length),
            Some(0x1234_5678)
        );
        let mut reader = CodestreamReader::new(&bytes);
        for length_bits in [32, u32::MAX] {
            assert_eq!(
                push_segment(&mut reader, &mut segments, length_bits, (0, 2)),
                Err(Error::TooManyLengthBits)
            );
        }
        let mut reader = CodestreamReader::new(&bytes[..1]);
        assert_eq!(
            push_segment(&mut reader, &mut segments, 9, (0, 1)),
            Ok(None)
        );
        assert_eq!(segments.len(), 1);
    }
}
