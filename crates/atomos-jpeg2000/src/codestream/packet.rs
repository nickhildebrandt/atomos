// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `j2c::segment` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the segments held of the budget, the work spent per
// packet, read or skipped, the packets named twice skipped by the
// precinct's record and the reading without a strict mode are atomos's
// own.

//! The packets of a tile (T.800 B.9 and B.10): each packet header read --
//! the code-blocks included, their zero bit-planes, coding passes and
//! codeword segment lengths -- and the segments' bytes taken from the
//! packet body. A packet that cannot be read ends its tile-part; what was
//! read before stands.

use atomos_budget::Budget;

use super::header::{CodeBlockStyle, ComponentInfo, markers};
use super::progression::ProgressionData;
use super::structure::{CodeBlock, Segment, Storage};
use super::tile::{Tile, TilePart};
use crate::Error;
use crate::held::{Held, spend};
use crate::reader::BitReader;

/// The most bit-planes a code-block may have.
pub(crate) const MAX_BITPLANE_COUNT: u8 = 32;

/// The most coding passes: a clean-up pass for the first bit-plane and
/// three for each other (T.800 D.3).
const MAX_CODING_PASSES: u8 = 1 + 3 * (MAX_BITPLANE_COUNT - 1);

/// Reads the packets of each of `tile`'s tile-parts in `progression`'s
/// order into `storage`.
pub(crate) fn read_packets<'a>(
    tile: &Tile<'a>,
    mut progression: Box<dyn Iterator<Item = ProgressionData> + '_>,
    storage: &mut Storage<'a>,
    budget: &Budget,
) -> Result<(), Error> {
    for tile_part in tile.parts.iter() {
        let mut cursor = Cursor::new(tile_part);
        while !cursor.header().at_end() {
            budget.spend(1)?;
            if read_packet(
                &mut cursor,
                &mut progression,
                &tile.components,
                storage,
                budget,
            )?
            .is_none()
            {
                break;
            }
        }
    }
    Ok(())
}

/// Where a tile-part's packet headers and bodies are read: one reader
/// for both, or the headers apart, read one after the other.
struct Cursor<'t, 'a> {
    headers: &'t [&'a [u8]],
    active: usize,
    header: BitReader<'a>,
    body: BitReader<'a>,
}

impl<'t, 'a> Cursor<'t, 'a> {
    fn new(tile_part: &'t TilePart<'a>) -> Self {
        Self {
            headers: &tile_part.headers,
            active: 0,
            header: BitReader::new(tile_part.headers.first().copied().unwrap_or_default()),
            body: BitReader::new(tile_part.body),
        }
    }

    /// The reader of the packet headers.
    fn header(&mut self) -> &mut BitReader<'a> {
        if self.headers.is_empty() {
            return &mut self.body;
        }
        if self.header.at_end()
            && let Some(next) = self.headers.get(self.active + 1)
        {
            self.active += 1;
            self.header = BitReader::new(next);
        }
        &mut self.header
    }

    /// The reader of the packet bodies.
    fn body(&mut self) -> &mut BitReader<'a> {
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

/// Reads the next packet not read before; none where the progression
/// ends or the packet cannot be read. A packet named again, and skipped,
/// costs a unit of work as one read does (REQ-PDF-18): changes of a few
/// bytes each may name the same packets over and over.
fn read_packet<'a>(
    cursor: &mut Cursor<'_, 'a>,
    progression: &mut dyn Iterator<Item = ProgressionData>,
    components: &[ComponentInfo],
    storage: &mut Storage<'a>,
    budget: &Budget,
) -> Result<Option<()>, Error> {
    let data = loop {
        let Some(data) = progression.next() else {
            return Ok(None);
        };
        let bit = 1_u64 << (data.layer % 64);
        let read_before = precinct_index(&data, storage)
            .and_then(|index| storage.precincts.get_mut(index))
            .is_some_and(|record| {
                let before = record.layers_read;
                record.layers_read |= bit;
                before & bit != 0
            });
        if !read_before {
            break data;
        }
        budget.spend(1)?;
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
            return Ok(None);
        }
    }

    let header = cursor.header();
    let Some(inclusion) = header.read_bits_with_stuffing(1) else {
        return Ok(None);
    };
    let empty = inclusion == 0;
    if !empty {
        for sub_band in sub_bands.clone() {
            if read_code_blocks(sub_band, &data, header, storage, component, budget)?.is_none() {
                return Ok(None);
            }
        }
    }
    header.align();
    if flags.uses_eph_marker() && header.read_marker() != Ok(markers::EPH) {
        return Ok(None);
    }

    if empty {
        return Ok(Some(()));
    }
    Ok(read_bodies(cursor.body(), &data, sub_bands, storage))
}

/// Reads the bodies of a packet's code-blocks: the bytes of each segment
/// its header gave; none where the data run out.
fn read_bodies<'a>(
    body: &mut BitReader<'a>,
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
            let segments = storage
                .layers
                .get(code_block.layers.clone())
                .and_then(|layers| layers.get(usize::from(data.layer)))
                .and_then(|layer| layer.segments.clone())
                .unwrap_or_default();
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
    reader: &mut BitReader<'_>,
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
    spend(budget, crate::held::wide(code_blocks.len()))?;
    let layer = u32::from(data.layer);
    let style = component.code_block_style();

    for code_block in code_blocks {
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
        // T.800 B.10.7.1: Lblock grows by the ones before a zero.
        loop {
            match reader.read_bits_with_stuffing(1) {
                Some(1) => code_block.length_bits = code_block.length_bits.saturating_add(1),
                Some(_) => break,
                None => return Ok(None),
            }
        }
        let previous = code_block.coding_passes;
        let Some(cumulative) = previous
            .checked_add(added)
            .filter(|passes| *passes <= MAX_CODING_PASSES)
        else {
            return Ok(None);
        };

        let start = storage.segments.len();
        if read_segments(
            reader,
            &mut storage.segments,
            code_block,
            style,
            (previous, cumulative),
            budget,
        )?
        .is_none()
        {
            return Ok(None);
        }
        let end = storage.segments.len();
        // Each code-block has a record of each of the tile's layers.
        let record = storage
            .layers
            .get_mut(code_block.layers.clone())
            .and_then(|layers| layers.get_mut(usize::from(data.layer)))
            .ok_or(Error::ProgressionInvalid)?;
        record.segments = Some(start..end);
        code_block.coding_passes = cumulative;
        code_block.non_empty_layers = code_block.non_empty_layers.saturating_add(1);
    }
    Ok(Some(()))
}

/// Reads the lengths of the codeword segments of `code_block`'s passes
/// from `previous` to before `cumulative` (T.800 B.10.7.2): a segment
/// ends after each pass with termination on each pass; with the bypass,
/// after the tenth and then as Table D.9 says; else a layer's passes are
/// one segment.
fn read_segments(
    reader: &mut BitReader<'_>,
    segments: &mut Held<Segment<'_>>,
    code_block: &CodeBlock,
    style: CodeBlockStyle,
    (previous, cumulative): (u8, u8),
    budget: &Budget,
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
                budget,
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
        budget,
    )
}

/// Reads the number of coding passes added (T.800 Table B.4).
fn coding_passes(reader: &mut BitReader<'_>) -> Option<u8> {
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
/// logarithm (T.800 B.10.7.1), and adds the segment.
fn push_segment(
    reader: &mut BitReader<'_>,
    segments: &mut Held<Segment<'_>>,
    length_bits: u32,
    (index, coding_passes): (u8, u8),
    budget: &Budget,
) -> Result<Option<()>, Error> {
    let width = length_bits + coding_passes.max(1).ilog2();
    let Some(length) = u8::try_from(width)
        .ok()
        .filter(|width| *width <= 32)
        .and_then(|width| reader.read_bits_with_stuffing(width))
    else {
        return Ok(None);
    };
    segments.push(
        budget,
        Segment {
            index,
            coding_passes,
            length,
            data: &[],
        },
    )?;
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
    use super::{coding_passes, segment_for_bypass};
    use crate::reader::BitReader;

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
            let mut reader = BitReader::new(&bytes);
            assert_eq!(coding_passes(&mut reader), expected, "{bits:b}");
        }
        // Nine ones and seven bits: after the byte of eight ones, a
        // stuffed zero bit (B.10.1) before the ninth.
        for (bytes, expected) in [
            ([0xFF, 0b0100_0000, 0x00], Some(37)),
            ([0xFF, 0b0111_1111, 0b1000_0000], Some(164)),
        ] {
            assert_eq!(coding_passes(&mut BitReader::new(&bytes)), expected);
        }
        assert_eq!(coding_passes(&mut BitReader::new(&[])), None);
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
}
