// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `decode/halftone.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the skip mask and the grey values held to the budget,
// the fuel of every grid cell, the checked placement and the code base's
// names are atomos's own.

//! Halftone region decoding (T.88 section 6.6) and the halftone region
//! segment (section 7.4.5): a grid of cells, each painted with the
//! pattern its grey value names.

use atomos_budget::HeldVec;

use super::pattern::PatternDictionary;
use super::{
    CombinationOperator, RegionSegmentInfo, Template, ceil_log2, read_region_segment_info,
};
use crate::bitmap::{Bitmap, MAX_DIMENSION, WORD_BITS, Word};
use crate::error::Error;
use crate::fuel::{self, Fuel};
use crate::grey_scale::{self, GreyScaleImage, GreyScaleParameters};
use crate::segment_reader::SegmentReader;

/// Decodes a halftone region segment's data into `region`, with the
/// patterns of `dictionary`.
///
/// # Errors
///
/// What decoding the grey-scale image refuses: [`Error::Truncated`] when
/// its data are exhausted early or were `cut` and read past their end,
/// [`Error::MmrCode`] for broken MMR planes; [`Error::Stopped`] when the
/// budget refuses. The patterns are drawn only once every grey value is
/// read.
pub(crate) fn decode(
    header: &HalftoneRegionHeader<'_>,
    cut: bool,
    dictionary: &PatternDictionary,
    region: &mut Bitmap,
    budget: &Fuel<'_>,
) -> Result<(), Error> {
    let skip_mask = if header.flags.enable_skip {
        Some(skip_mask(header, dictionary, budget)?)
    } else {
        None
    };

    // At most 2^32 patterns, so the planes are at most 32.
    let pattern_count = u32::try_from(dictionary.patterns.len()).unwrap_or(u32::MAX);
    let parameters = GreyScaleParameters {
        mmr: header.flags.mmr,
        bits_per_pixel: ceil_log2(pattern_count),
        width: header.grid.width,
        height: header.grid.height,
        template: header.flags.template,
        skip_mask: skip_mask.as_deref(),
    };
    let image = grey_scale::decode(header.data, cut, &parameters, budget)?;

    render_patterns(region, &image, header, dictionary, budget)
}

/// A halftone region segment's header.
///
/// # Errors
///
/// [`Error::Truncated`] when the data ends in the header,
/// [`Error::GridTooLarge`] for a grid wider or higher than 2^22 cells, and
/// what the region segment information field refuses.
pub(crate) fn read<'a>(reader: &mut SegmentReader<'a>) -> Result<HalftoneRegionHeader<'a>, Error> {
    let region_info = read_region_segment_info(reader)?;
    let flags = reader.read_byte().ok_or(Error::Truncated)?;

    let flags = HalftoneRegionFlags {
        mmr: flags & 0x01 != 0,
        template: Template::from_byte(flags >> 1),
        enable_skip: flags & 0x08 != 0,
        combination_operator: CombinationOperator::from_value(flags >> 4)?,
        default_pixel: flags & 0x80 != 0,
    };

    let width = reader.read_u32().ok_or(Error::Truncated)?;
    let height = reader.read_u32().ok_or(Error::Truncated)?;

    if width > MAX_DIMENSION || height > MAX_DIMENSION {
        return Err(Error::GridTooLarge);
    }

    let grid = HalftoneGrid {
        width,
        height,
        horizontal_offset: reader.read_i32().ok_or(Error::Truncated)?,
        vertical_offset: reader.read_i32().ok_or(Error::Truncated)?,
        x_vector: reader.read_u16().ok_or(Error::Truncated)?,
        y_vector: reader.read_u16().ok_or(Error::Truncated)?,
    };

    let data = reader.tail().ok_or(Error::Truncated)?;

    Ok(HalftoneRegionHeader {
        region_info,
        flags,
        grid,
        data,
    })
}

/// A halftone region's flags (section 7.4.5.1.1).
#[derive(Debug, Clone, Copy)]
pub(crate) struct HalftoneRegionFlags {
    /// HMMR.
    pub(crate) mmr: bool,
    /// HTEMPLATE.
    pub(crate) template: Template,
    /// HENABLESKIP.
    pub(crate) enable_skip: bool,
    /// HCOMBOP: how a pattern combines with the region.
    pub(crate) combination_operator: CombinationOperator,
    /// HDEFPIXEL: the region's colour before the patterns.
    pub(crate) default_pixel: bool,
}

/// A halftone region's grid (sections 7.4.5.1.2 and 7.4.5.1.3).
#[derive(Debug, Clone, Copy)]
pub(crate) struct HalftoneGrid {
    /// HGW: the cells of a row.
    pub(crate) width: u32,
    /// HGH: the rows.
    pub(crate) height: u32,
    /// HGX: the grid's origin, in 256ths of a pixel.
    pub(crate) horizontal_offset: i32,
    /// HGY.
    pub(crate) vertical_offset: i32,
    /// HRX: the step from cell to cell, in 256ths of a pixel.
    pub(crate) x_vector: u16,
    /// HRY.
    pub(crate) y_vector: u16,
}

/// A halftone region segment's header (section 7.4.5.1) and its data.
#[derive(Debug, Clone)]
pub(crate) struct HalftoneRegionHeader<'a> {
    /// The region's information field.
    pub(crate) region_info: RegionSegmentInfo,
    /// The flags.
    pub(crate) flags: HalftoneRegionFlags,
    /// The grid.
    pub(crate) grid: HalftoneGrid,
    /// The coded grey-scale image.
    pub(crate) data: &'a [u8],
}

/// The place of the current cell on the region, in 256ths of a pixel
/// (section 6.6.5.2).
#[derive(Debug)]
struct GridCoordinates {
    x: i64,
    y: i64,
    row_x: i64,
    row_y: i64,
    x_vector: i64,
    y_vector: i64,
}

impl GridCoordinates {
    fn new(grid: &HalftoneGrid) -> Self {
        Self {
            x: i64::from(grid.horizontal_offset),
            y: i64::from(grid.vertical_offset),
            row_x: i64::from(grid.horizontal_offset),
            row_y: i64::from(grid.vertical_offset),
            x_vector: i64::from(grid.x_vector),
            y_vector: i64::from(grid.y_vector),
        }
    }

    /// The cell's pixel place.
    fn get(&self) -> (i64, i64) {
        (self.x >> 8, self.y >> 8)
    }

    /// Moves to the next cell of the row.
    fn advance_column(&mut self) {
        self.x += self.x_vector;
        self.y -= self.y_vector;
    }

    /// Moves to the first cell of the next row.
    fn advance_row(&mut self) {
        self.row_x += self.y_vector;
        self.row_y += self.x_vector;
        self.x = self.row_x;
        self.y = self.row_y;
    }
}

/// HSKIP (section 6.6.5.1): the cells whose pattern lies wholly outside
/// the region as its header states it, whatever part of it is made, one
/// bit a cell, held to the budget. Charges the work of a grid row each
/// row.
fn skip_mask(
    header: &HalftoneRegionHeader<'_>,
    dictionary: &PatternDictionary,
    budget: &Fuel<'_>,
) -> Result<HeldVec<u32>, Error> {
    let grid = &header.grid;
    let region_info = &header.region_info;
    let stride = grid.width.div_ceil(32) as usize;
    // Both are at most 2^22, so the cells fit `usize`.
    let mut mask = HeldVec::filled(budget, stride * grid.height as usize, 0_u32)?;
    let mut coordinates = GridCoordinates::new(grid);

    // One chunk a grid row; none where the grid has no column.
    for words in mask.chunks_exact_mut(stride.max(1)) {
        budget.charge(fuel::rows(grid.width, 1))?;
        for column in 0..grid.width as usize {
            let (x, y) = coordinates.get();

            if lies_outside(x, y, dictionary, (region_info.width, region_info.height))
                && let Some(word) = words.get_mut(column / 32)
            {
                *word |= 1 << (31 - column % 32);
            }

            coordinates.advance_column();
        }
        coordinates.advance_row();
    }

    Ok(mask)
}

/// Whether a pattern placed at `x`, `y` lies wholly outside a region of
/// `width` by `height` pixels.
fn lies_outside(
    x: i64,
    y: i64,
    dictionary: &PatternDictionary,
    (width, height): (u32, u32),
) -> bool {
    x + i64::from(dictionary.pattern_width) <= 0
        || x >= i64::from(width)
        || y + i64::from(dictionary.pattern_height) <= 0
        || y >= i64::from(height)
}

/// Paints each cell's pattern onto `region` (section 6.6.5.2): a grey
/// value past the patterns paints the last one. Charges each cell's
/// work, and the words of the pattern it places.
fn render_patterns(
    region: &mut Bitmap,
    image: &GreyScaleImage,
    header: &HalftoneRegionHeader<'_>,
    dictionary: &PatternDictionary,
    budget: &Fuel<'_>,
) -> Result<(), Error> {
    let grid = &header.grid;
    let operator = header.flags.combination_operator;
    let pattern_width = dictionary.pattern_width;
    let pattern_height = dictionary.pattern_height;
    let last_pattern = dictionary.patterns.len().saturating_sub(1);

    let mut coordinates = GridCoordinates::new(grid);
    let mut grey_values = HeldVec::filled(budget, grid.width as usize, 0_u32)?;

    for row in 0..grid.height {
        budget.charge(fuel::rows(grid.width, 1))?;
        image.row_values(row, &mut grey_values);

        for &grey_value in grey_values.iter() {
            budget.charge(fuel::CELL)?;
            let (x, y) = coordinates.get();
            coordinates.advance_column();
            // A dictionary has one pattern at least.
            let pattern = &dictionary.patterns[(grey_value as usize).min(last_pattern)];

            if lies_outside(x, y, dictionary, (region.width, region.height)) {
                continue;
            }

            match (u32::try_from(x), u32::try_from(y)) {
                (Ok(x), Ok(y))
                    if pattern_width <= WORD_BITS
                        && x + pattern_width <= region.width
                        && y + pattern_height <= region.height =>
                {
                    budget.charge(fuel::words(pattern_width, pattern_height))?;
                    blit(region, pattern, x, y, operator);
                }
                // The pattern overlaps the region, so its place lies
                // within 255 pixels of it, and within `i32`.
                _ => region.combine(
                    pattern,
                    i32::try_from(x).unwrap_or(i32::MAX),
                    i32::try_from(y).unwrap_or(i32::MAX),
                    operator,
                    budget,
                )?,
            }
        }
        coordinates.advance_row();
    }

    Ok(())
}

/// Combines a pattern of at most 32 pixels a row, which lies wholly
/// within `region` at `x`, `y`, word by word.
fn blit(region: &mut Bitmap, pattern: &Bitmap, x: u32, y: u32, operator: CombinationOperator) {
    let stride = region.stride as usize;
    let first_word = (x / WORD_BITS) as usize;
    let offset = x % WORD_BITS;
    let two = offset != 0 && first_word + 1 < stride;
    let width_mask = Word::MAX << (WORD_BITS - pattern.width);
    let first_mask = width_mask >> offset;
    let second_mask = if offset == 0 {
        0
    } else {
        width_mask << (WORD_BITS - offset)
    };

    let combine = |destination: Word, source: Word, mask: Word| match operator {
        CombinationOperator::Or => destination | source,
        CombinationOperator::Xor => destination ^ source,
        CombinationOperator::And => destination & (source | !mask),
        CombinationOperator::Replace => (destination & !mask) | source,
        CombinationOperator::Xnor => (destination & !mask) | (!(destination ^ source) & mask),
    };

    // The pattern lies within the region: its rows from `y` on, and in
    // each the word of `x`, and the next where the pattern reaches it.
    let rows = region
        .data
        .chunks_exact_mut(stride)
        .skip(y as usize)
        .zip(pattern.data.iter().take(pattern.height as usize));
    for (destination_row, &word) in rows {
        let words = destination_row
            .iter_mut()
            .enumerate()
            .skip(first_word)
            .take(if two { 2 } else { 1 });
        for (index, destination) in words {
            *destination = if index == first_word {
                combine(*destination, word >> offset, first_mask)
            } else {
                combine(*destination, word << (WORD_BITS - offset), second_mask)
            };
        }
    }
}
