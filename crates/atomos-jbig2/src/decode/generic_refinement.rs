// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `decode/generic_refinement.rs` at upstream commit
// abc33a272 by Laurenz Stampfl and the hayro authors, under Apache-2.0 OR
// MIT (ATTRIBUTION.md); the contexts held to the budget, the fuel of every
// row, the coordinates in `i64` and the code base's names are atomos's own.

//! Generic refinement region decoding (T.88 section 6.3) and the
//! generic refinement region segment (section 7.4.7).
//!
//! A refinement decodes a region against a reference bitmap: each
//! pixel's context reads pixels of the region decoded so far and of the
//! reference around the pixel's place in it. With the template's
//! adaptive pixels nominal, the region is decoded a word at a time from
//! windows of the rows; moved adaptive pixels go pixel by pixel.

use super::{
    AdaptivePixel, RefinementConfig, RefinementTemplate, RegionSegmentInfo,
    read_region_segment_info,
};
use crate::arithmetic_decoder::{ArithmeticDecoder, Context, Registers, Stream};
use crate::bitmap::{Bitmap, WORD_BITS, WORD_SHIFT, Word};
use crate::decode::generic::{self, ContextGatherer, pixel_at};
use crate::error::Error;
use crate::fuel::{self, Fuel};
use crate::segment_reader::SegmentReader;

/// Decodes a refinement region segment's data into `region`, against
/// `reference`.
///
/// # Errors
///
/// [`Error::RegionSize`] for a region larger than its reference,
/// [`Error::Truncated`] when the data is exhausted before the last row,
/// [`Error::Stopped`] when the budget refuses.
pub(crate) fn decode(
    header: &GenericRefinementRegionHeader<'_>,
    cut: bool,
    reference: &Bitmap,
    region: &mut Bitmap,
    budget: &Fuel<'_>,
) -> Result<(), Error> {
    if header.region_info.width > reference.width || header.region_info.height > reference.height {
        return Err(Error::RegionSize);
    }

    let mut decoder = ArithmeticDecoder::new(header.data).cut_short(cut);
    let mut contexts = generic::contexts(header.refinement.template.context_bits(), budget)?;

    decode_bitmap(
        &mut decoder,
        &mut contexts,
        region,
        &Refinement {
            reference,
            x_offset: i64::from(reference.x_location) - i64::from(header.region_info.x_location),
            y_offset: i64::from(reference.y_location) - i64::from(header.region_info.y_location),
            config: &header.refinement,
            typical_prediction: header.typical_prediction,
        },
        budget,
    )
}

/// A generic refinement region segment's header (section 7.4.7.1) and
/// its data.
#[derive(Debug, Clone)]
pub(crate) struct GenericRefinementRegionHeader<'a> {
    /// The region's information field.
    pub(crate) region_info: RegionSegmentInfo,
    /// The template and its adaptive pixels.
    pub(crate) refinement: RefinementConfig,
    /// TPGRON: whether pixels are typically predicted.
    pub(crate) typical_prediction: bool,
    /// The coded data.
    pub(crate) data: &'a [u8],
}

/// A generic refinement region segment's header.
///
/// # Errors
///
/// [`Error::Truncated`] when the data ends in the header, and what the
/// region segment information field refuses.
pub(crate) fn read<'a>(
    reader: &mut SegmentReader<'a>,
) -> Result<GenericRefinementRegionHeader<'a>, Error> {
    let region_info = read_region_segment_info(reader)?;
    let flags = reader.read_byte().ok_or(Error::Truncated)?;

    let typical_prediction = flags & 0x02 != 0;
    let refinement = RefinementConfig::read(reader, RefinementTemplate::from_byte(flags))?;
    let data = reader.tail().ok_or(Error::Truncated)?;

    Ok(GenericRefinementRegionHeader {
        region_info,
        refinement,
        typical_prediction,
        data,
    })
}

/// A refinement's reference and how the region lies on it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Refinement<'a> {
    /// The reference bitmap.
    pub(crate) reference: &'a Bitmap,
    /// GRREFERENCEDX: the reference's column of the region's column 0.
    pub(crate) x_offset: i64,
    /// GRREFERENCEDY: the reference's row of the region's row 0.
    pub(crate) y_offset: i64,
    /// The template and its adaptive pixels.
    pub(crate) config: &'a RefinementConfig,
    /// TPGRON.
    pub(crate) typical_prediction: bool,
}

/// Offsets past this put every reference pixel outside the reference:
/// four times the widest bitmap. Clamping keeps the arithmetic small.
const MAX_OFFSET: i64 = 1 << 24;

/// Decodes `region` by refinement (section 6.3.5), with `contexts` the
/// template's.
///
/// # Errors
///
/// [`Error::Truncated`] when the data is exhausted before the last row,
/// [`Error::Stopped`] when the budget refuses a row's work.
pub(crate) fn decode_bitmap(
    decoder: &mut ArithmeticDecoder<'_>,
    contexts: &mut [Context],
    region: &mut Bitmap,
    refinement: &Refinement<'_>,
    budget: &Fuel<'_>,
) -> Result<(), Error> {
    const NOMINAL: [AdaptivePixel; 2] = [AdaptivePixel { x: -1, y: -1 }; 2];

    let refinement = Refinement {
        x_offset: refinement.x_offset.clamp(-MAX_OFFSET, MAX_OFFSET),
        y_offset: refinement.y_offset.clamp(-MAX_OFFSET, MAX_OFFSET),
        ..*refinement
    };

    if refinement.config.template == RefinementTemplate::Template0
        && refinement.config.adaptive_pixels != NOMINAL
    {
        return decode_custom(decoder, contexts, region, &refinement, budget);
    }

    let (mut registers, stream) = decoder.split();
    let mut decode = DefaultRegion {
        registers: &mut registers,
        stream,
        budget,
    };
    let result = match refinement.config.template {
        RefinementTemplate::Template0 => {
            decode.decode::<8192>(contexts, region, &refinement, TEMPLATE0)
        }
        RefinementTemplate::Template1 => {
            decode.decode::<1024>(contexts, region, &refinement, TEMPLATE1)
        }
    };
    decoder.merge(registers);

    result
}

/// Decodes `region` with template 0 and its adaptive pixels moved, pixel
/// by pixel.
fn decode_custom(
    decoder: &mut ArithmeticDecoder<'_>,
    contexts: &mut [Context],
    region: &mut Bitmap,
    refinement: &Refinement<'_>,
    budget: &Fuel<'_>,
) -> Result<(), Error> {
    let reference = refinement.reference;
    let mut gatherer = RefinementContextGatherer::new(refinement);
    let width = region.width;
    let mut typical = false;

    for y in 0..region.height {
        budget.charge(fuel::rows(width, 1))?;
        if decoder.past_cut() {
            region.clear_rows_from((y as usize).saturating_sub(1));
        }
        decoder.ensure_data()?;

        if refinement.typical_prediction {
            typical ^= decoder.read_bit(&mut contexts[TEMPLATE0.typical_context]) != 0;
        }

        gatherer.start_row(region, reference, y);

        for x in 0..width {
            gatherer.maybe_reload_buffers(region, reference, x);
            let context = usize::from(gatherer.gather_template0_custom(region, reference, x));

            let value = if typical && gatherer.typical_neighbourhood(x) {
                gatherer.reference_centre_pixel(x)
            } else {
                u8::from(decoder.read_bit(&mut contexts[context]) != 0)
            };

            if value != 0 {
                region.set_pixel(x, y, value);
                gatherer.update_current_row(x, value);
            }
        }
    }

    generic::refuse_past_cut(decoder.past_cut(), region)
}

/// A template with its adaptive pixels nominal, as masks of the windows
/// over its context.
#[derive(Debug, Clone, Copy)]
struct DefaultTemplate {
    region_above: RowWindow,
    reference_above: RowWindow,
    reference_current: RowWindow,
    reference_below: RowWindow,
    current_bit: u32,
    typical_context: usize,
}

const TEMPLATE0: DefaultTemplate = DefaultTemplate {
    region_above: RowWindow {
        mask: 0x1C00,
        centre: 11,
    },
    reference_above: RowWindow {
        mask: 0x01C0,
        centre: 7,
    },
    reference_current: RowWindow {
        mask: 0x0038,
        centre: 4,
    },
    reference_below: RowWindow {
        mask: 0x0007,
        centre: 1,
    },
    current_bit: 9,
    typical_context: 0b0_0000_0001_0000,
};

const TEMPLATE1: DefaultTemplate = DefaultTemplate {
    region_above: RowWindow {
        mask: 0x0380,
        centre: 8,
    },
    reference_above: RowWindow {
        mask: 0x0020,
        centre: 5,
    },
    reference_current: RowWindow {
        mask: 0x001C,
        centre: 3,
    },
    reference_below: RowWindow {
        mask: 0x0003,
        centre: 1,
    },
    current_bit: 6,
    typical_context: 0b00_0000_1000,
};

/// The pixels of a row that a template reads, as a mask over the
/// context; `centre` is the context bit of the row's pixel in the
/// current column.
#[derive(Debug, Clone, Copy)]
struct RowWindow {
    mask: u32,
    centre: u32,
}

impl RowWindow {
    /// The template's bits of a window whose current column is bit 62.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the mask keeps the 16 bits a context has"
    )]
    fn bits(self, window: u64) -> u32 {
        ((window >> (62 - self.centre)) as u32) & self.mask
    }
}

/// The windows of the rows a pixel's context reads, each holding the
/// pixel of the current column at bit 62, and the current row's last
/// pixels.
#[derive(Debug, Clone, Copy)]
struct Neighbourhood {
    region_above: u64,
    reference_above: u64,
    reference_current: u64,
    reference_below: u64,
    current: Word,
}

impl DefaultTemplate {
    /// The context of the neighbourhood's current column.
    fn context(self, neighbourhood: Neighbourhood) -> usize {
        (self.region_above.bits(neighbourhood.region_above)
            | self.reference_above.bits(neighbourhood.reference_above)
            | self.reference_current.bits(neighbourhood.reference_current)
            | self.reference_below.bits(neighbourhood.reference_below)
            | ((neighbourhood.current & 1) << self.current_bit)) as usize
    }
}

impl Neighbourhood {
    /// Moves on by `count` columns, `pixels` decoded.
    fn push(&mut self, pixels: u32, count: u32) {
        self.region_above <<= count;
        self.reference_above <<= count;
        self.reference_current <<= count;
        self.reference_below <<= count;
        self.current = (self.current << count) | pixels;
    }
}

/// A refinement decoded a word at a time, the decoder's registers apart.
struct DefaultRegion<'a, 'b> {
    registers: &'a mut Registers,
    stream: &'a mut Stream<'b>,
    budget: &'a Fuel<'a>,
}

impl DefaultRegion<'_, '_> {
    /// Decodes `region` with `template`, whose contexts are the first `N`
    /// of `contexts`.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a window shifted by one holds the 32 pixels of its word in its low bits"
    )]
    fn decode<const N: usize>(
        &mut self,
        contexts: &mut [Context],
        region: &mut Bitmap,
        refinement: &Refinement<'_>,
        template: DefaultTemplate,
    ) -> Result<(), Error> {
        // The contexts were made for the template, `N` of them.
        let contexts = &mut contexts[..N];
        let reference = refinement.reference;
        let width = region.width;
        let stride = region.stride as usize;
        let full_words = (width / WORD_BITS) as usize;
        let rest_bits = width % WORD_BITS;
        let mut typical = false;

        for y in 0..region.height {
            self.budget.charge(fuel::rows(width, 1))?;
            if self.stream.past_cut() {
                region.clear_rows_from((y as usize).saturating_sub(1));
            }
            self.stream.ensure_data()?;

            if refinement.typical_prediction {
                typical ^= self
                    .registers
                    .read_bit(self.stream, &mut contexts[template.typical_context])
                    != 0;
            }

            let row = i64::from(y);
            let reference_row = row - refinement.y_offset;
            let mut current = 0;

            for index in 0..stride {
                let pixels = if index < full_words {
                    WORD_BITS
                } else {
                    rest_bits
                };
                // A word index of a row fits `i64`.
                let x = i64::try_from(index).unwrap_or(i64::MAX) * i64::from(WORD_BITS);
                let reference_x = x - refinement.x_offset;
                let reference_above = load_window(reference, reference_row - 1, reference_x);
                let reference_current = load_window(reference, reference_row, reference_x);
                let reference_below = load_window(reference, reference_row + 1, reference_x);
                let mut neighbourhood = Neighbourhood {
                    region_above: load_window(region, row - 1, x) << 30,
                    reference_above: reference_above << 30,
                    reference_current: reference_current << 30,
                    reference_below: reference_below << 30,
                    current,
                };

                if typical {
                    let typical_pixels =
                        typical_pixels(reference_above, reference_current, reference_below);

                    if pixels == WORD_BITS && typical_pixels == Word::MAX {
                        neighbourhood.current = (reference_current >> 1) as Word;
                    } else {
                        for pixel in 0..pixels {
                            if (typical_pixels << pixel) & 0x8000_0000 == 0 {
                                self.decode_bit(contexts, template, &mut neighbourhood);
                            } else {
                                let centre = (neighbourhood.reference_current >> 62) & 1;
                                neighbourhood.push(u32::from(centre != 0), 1);
                            }
                        }
                    }
                } else {
                    self.decode_word(contexts, template, &mut neighbourhood, pixels);
                }

                current = neighbourhood.current;
                region.data[y as usize * stride + index] = current << (WORD_BITS - pixels);
            }
        }

        generic::refuse_past_cut(self.stream.past_cut(), region)
    }

    /// Decodes the `pixels` pixels of a word: at once where every pixel
    /// read is white and so is the most probable symbol of context 0.
    fn decode_word(
        &mut self,
        contexts: &mut [Context],
        template: DefaultTemplate,
        neighbourhood: &mut Neighbourhood,
        pixels: u32,
    ) {
        let blank = neighbourhood.current & 1 == 0
            && (neighbourhood.region_above
                | neighbourhood.reference_above
                | neighbourhood.reference_current
                | neighbourhood.reference_below)
                == 0
            && contexts[0].mps() == 0;

        if blank && self.registers.decode_mps_run(contexts[0], pixels) {
            neighbourhood.current = 0;
            return;
        }

        for _ in 0..pixels / 2 {
            self.decode_pair(contexts, template, neighbourhood);
        }

        if pixels & 1 != 0 {
            self.decode_bit(contexts, template, neighbourhood);
        }
    }

    /// Decodes two pixels at once.
    fn decode_pair(
        &mut self,
        contexts: &mut [Context],
        template: DefaultTemplate,
        neighbourhood: &mut Neighbourhood,
    ) {
        let first = template.context(*neighbourhood);
        let mut next = *neighbourhood;
        next.push(0, 1);
        let second = template.context(next);
        let bits = self.registers.read_bit_pair(
            self.stream,
            contexts,
            first,
            [second, second | 1 << template.current_bit],
        );
        neighbourhood.push(bits, 2);
    }

    /// Decodes one pixel.
    fn decode_bit(
        &mut self,
        contexts: &mut [Context],
        template: DefaultTemplate,
        neighbourhood: &mut Neighbourhood,
    ) {
        let context = template.context(*neighbourhood);
        neighbourhood.push(
            self.registers.read_bit(self.stream, &mut contexts[context]),
            1,
        );
    }
}

/// The 34 pixels of `row` of `bitmap` from one left of column `x`, in the
/// low bits; white outside the bitmap.
fn load_window(bitmap: &Bitmap, row: i64, x: i64) -> u64 {
    const WINDOW: u64 = (1 << 34) - 1;

    let Some(words) = u32::try_from(row)
        .ok()
        .filter(|&row| row < bitmap.height)
        .and_then(|row| {
            let stride = bitmap.stride as usize;
            bitmap
                .data
                .get(row as usize * stride..(row as usize + 1) * stride)
        })
    else {
        return 0;
    };

    if let [word] = words {
        let word = u64::from(*word);
        let shift = u32::try_from((x + 1).unsigned_abs()).unwrap_or(u32::MAX);
        let window = if x >= -1 {
            word.unbounded_shl(shift)
        } else {
            word.unbounded_shr(shift)
        };

        return window & WINDOW;
    }

    let word = |index: i64| {
        usize::try_from(index)
            .ok()
            .and_then(|index| words.get(index))
            .map_or(0, |&word| u64::from(word))
    };

    let start = x - 1;
    let (index, bit) = (start >> 5, start & 31);
    let pair = (word(index) << 32) | word(index + 1);
    let window = if bit <= 30 {
        pair >> (30 - bit)
    } else {
        (pair << 1) | (word(index + 2) >> 31)
    };

    window & WINDOW
}

/// The pixels whose 3 by 3 neighbourhood in the reference is of one
/// colour (section 6.3.5.6), as a word.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the 34-bit windows shifted by one hold the word's 32 pixels in their low bits"
)]
fn typical_pixels(above: u64, current: u64, below: u64) -> Word {
    let rows = [above, current, below];
    let any = rows
        .iter()
        .fold(0, |acc, row| acc | (row >> 1) | row | (row << 1));
    let all = rows
        .iter()
        .fold(u64::MAX, |acc, row| acc & (row >> 1) & row & (row << 1));

    ((!any | all) >> 1) as Word
}

/// Template 0's mask of the context bits that move on with the column.
const SHIFT_MASK_T0_CUSTOM: u16 = 0b0_1000_1011_0110;

/// Gathers a pixel's context, template 0 with its adaptive pixels moved,
/// from words of the region and of the reference kept in registers.
#[derive(Debug)]
struct RefinementContextGatherer<'a> {
    adaptive_pixels: &'a [AdaptivePixel; 2],
    x_offset: i64,
    y_offset: i64,
    row: u32,
    region_x: u32,
    region_above: Word,
    region_current: Word,
    reference_x: i64,
    reference_above: Word,
    reference_current: Word,
    reference_below: Word,
    context: u16,
}

impl<'a> RefinementContextGatherer<'a> {
    fn new(refinement: &Refinement<'a>) -> Self {
        Self {
            adaptive_pixels: &refinement.config.adaptive_pixels,
            x_offset: refinement.x_offset,
            y_offset: refinement.y_offset,
            row: 0,
            region_x: 0,
            region_above: 0,
            region_current: 0,
            reference_x: 0,
            reference_above: 0,
            reference_current: 0,
            reference_below: 0,
            context: 0,
        }
    }

    /// Starts row `y`: the words of its start, and the context of its
    /// first pixel's left neighbours.
    fn start_row(&mut self, region: &Bitmap, reference: &Bitmap, y: u32) {
        self.row = y;
        self.region_x = 0;
        self.region_above = y
            .checked_sub(1)
            .map_or(0, |row| ContextGatherer::load_word(region, row, 0));
        self.region_current = 0;

        self.load_reference_words(reference, -self.x_offset - 1);
        let pixel = ContextGatherer::word_pixel;

        self.context = (pixel(self.region_above, 0) << 10)
            | (pixel(self.reference_above, 1) << 6)
            | (pixel(self.reference_current, 0) << 4)
            | (pixel(self.reference_current, 1) << 3)
            | (pixel(self.reference_below, 0) << 1)
            | pixel(self.reference_below, 1);
    }

    /// Reloads the words where the template would reach past them at `x`.
    fn maybe_reload_buffers(&mut self, region: &Bitmap, reference: &Bitmap, x: u32) {
        if x + 1 >= self.region_x + WORD_BITS {
            let start = x.saturating_sub(1);
            self.region_x = start;
            self.region_above = self
                .row
                .checked_sub(1)
                .map_or(0, |row| ContextGatherer::load_word(region, row, start));
            self.region_current = ContextGatherer::load_word(region, self.row, start);
        }

        let reference_x = i64::from(x) - self.x_offset;
        if reference_x + 1 >= self.reference_x + i64::from(WORD_BITS) {
            self.load_reference_words(reference, reference_x - 1);
        }
    }

    /// Loads the reference's three rows from column `start`.
    fn load_reference_words(&mut self, reference: &Bitmap, start: i64) {
        let reference_row = i64::from(self.row) - self.y_offset;
        let load = |row: i64| {
            // Rows above the reference lie outside it.
            let Ok(row) = u32::try_from(row) else {
                return 0;
            };
            if let Ok(start) = u32::try_from(start) {
                ContextGatherer::load_word(reference, row, start)
            } else if start > -i64::from(WORD_BITS) {
                ContextGatherer::load_word(reference, row, 0) >> start.unsigned_abs()
            } else {
                0
            }
        };

        self.reference_x = start;
        self.reference_above = load(reference_row - 1);
        self.reference_current = load(reference_row);
        self.reference_below = load(reference_row + 1);
    }

    /// The column of pixel `x`'s reference pixel in the reference words.
    fn reference_position(&self, x: u32) -> u32 {
        // The words are reloaded so that the pixel lies within them.
        u32::try_from(i64::from(x) - self.x_offset - self.reference_x).unwrap_or(u32::MAX)
    }

    /// Whether the 3 by 3 neighbourhood of pixel `x` in the reference is
    /// of one colour (section 6.3.5.6).
    fn typical_neighbourhood(&self, x: u32) -> bool {
        let position = self.reference_position(x);
        let three = |word: Word| {
            WORD_SHIFT
                .checked_sub(position.saturating_add(1))
                .map_or(0, |shift| (word >> shift) & 0b111)
        };

        let above = three(self.reference_above);
        let current = three(self.reference_current);
        let below = three(self.reference_below);

        above == current && current == below && (current == 0 || current == 0b111)
    }

    /// The reference pixel of pixel `x`.
    fn reference_centre_pixel(&self, x: u32) -> u8 {
        u8::from(
            ContextGatherer::word_pixel(self.reference_current, self.reference_position(x)) != 0,
        )
    }

    /// Records a black pixel decoded at `x` in the current row's word.
    fn update_current_row(&mut self, x: u32, value: u8) {
        let bit = WORD_SHIFT - (x - self.region_x);
        self.region_current = (self.region_current & !(1 << bit)) | (Word::from(value) << bit);
    }

    /// Template 0's context at `x` (Figure 12), its adaptive pixels moved.
    fn gather_template0_custom(&mut self, region: &Bitmap, reference: &Bitmap, x: u32) -> u16 {
        let pixel = ContextGatherer::word_pixel;
        let offset = x - self.region_x;
        let position = self.reference_position(x);
        let [region_adaptive, reference_adaptive] = *self.adaptive_pixels;
        let reference_pixel = {
            let x = i64::from(x) - self.x_offset + i64::from(reference_adaptive.x);
            let y = i64::from(self.row) - self.y_offset + i64::from(reference_adaptive.y);
            match (u32::try_from(x), u32::try_from(y)) {
                (Ok(x), Ok(y)) => u16::from(reference.get_pixel(x, y)),
                _ => 0,
            }
        };

        let new_pixels = (pixel_at(region, x, self.row, region_adaptive) << 12)
            | (pixel(self.region_above, offset + 1) << 10)
            | (pixel(self.region_current, offset.wrapping_sub(1)) << 9)
            | (reference_pixel << 8)
            | (pixel(self.reference_above, position.saturating_add(1)) << 6)
            | (pixel(self.reference_current, position.saturating_add(1)) << 3)
            | pixel(self.reference_below, position.saturating_add(1));

        self.context = ((self.context << 1) & SHIFT_MASK_T0_CUSTOM) | new_pixels;
        self.context
    }
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits};

    use super::{Refinement, decode_bitmap};
    use crate::arithmetic_decoder::{ArithmeticDecoder, Context};
    use crate::bitmap::Bitmap;
    use crate::decode::{AdaptivePixel, RefinementConfig, RefinementTemplate};
    use crate::error::Error;
    use crate::fuel::Fuel;

    /// Template 1, and template 0 with its first adaptive pixel moved:
    /// the default procedure and the pixel-by-pixel one.
    fn configs() -> [RefinementConfig; 2] {
        let pixel = |x, y| AdaptivePixel { x, y };
        [
            RefinementConfig {
                template: RefinementTemplate::Template1,
                adaptive_pixels: [pixel(-1, -1); 2],
            },
            RefinementConfig {
                template: RefinementTemplate::Template0,
                adaptive_pixels: [pixel(-2, -1), pixel(-1, -1)],
            },
        ]
    }

    /// Verifies: REQ-PDF-20. Technique: boundary. Oracle: specification.
    /// (TPGRON, section 6.3.5.6: no data, whose first decision of a fresh
    /// context is 1, makes the first row typical; over a white reference
    /// every pixel's neighbourhood is uniform, so the row is the
    /// reference's, white, a whole word at a time.)
    #[test]
    fn a_typical_row_over_a_uniform_reference_is_the_reference() {
        let budget = Budget::new(Limits::UNLIMITED);
        let fuel = Fuel::new(&budget);
        let reference = Bitmap::new(64, 4, &fuel).expect("a reference");
        let [config, _] = configs();
        let mut region = Bitmap::new(64, 4, &fuel).expect("a region");
        let mut contexts = vec![Context::default(); 1024];
        let refinement = Refinement {
            reference: &reference,
            x_offset: 0,
            y_offset: 0,
            config: &config,
            typical_prediction: true,
        };
        decode_bitmap(
            &mut ArithmeticDecoder::new(&[]),
            &mut contexts,
            &mut region,
            &refinement,
            &fuel,
        )
        .expect("the refinement decodes");
        assert_eq!(region.data[..2], [0, 0], "the first row");
    }

    /// Refines an 8 by 8 region against `reference` at `offset` from
    /// `decoder`'s data.
    fn refine(
        decoder: &mut ArithmeticDecoder<'_>,
        config: &RefinementConfig,
        reference: &Bitmap,
        (x_offset, y_offset): (i64, i64),
        budget: &Fuel<'_>,
    ) -> Result<Bitmap, Error> {
        let mut region = Bitmap::new(8, 8, budget)?;
        let mut contexts = vec![Context::default(); 8192];
        let refinement = Refinement {
            reference,
            x_offset,
            y_offset,
            config,
            typical_prediction: false,
        };
        decode_bitmap(decoder, &mut contexts, &mut region, &refinement, budget)?;
        Ok(region)
    }

    /// Verifies: REQ-PDF-25. Technique: state-transition. Oracle:
    /// specification. (A decoder that has read the data's end as often as
    /// a stream may, met at a row by the default and by the pixel-by-pixel
    /// procedure: the refinement stops rather than decode on.)
    #[test]
    fn an_exhausted_decoder_stops_the_refinement_at_its_next_row() {
        let budget = Budget::new(Limits::UNLIMITED);
        let fuel = Fuel::new(&budget);
        let reference = Bitmap::new(8, 8, &fuel).expect("a reference");
        for config in configs() {
            let mut decoder = ArithmeticDecoder::exhausted(&[]);
            assert_eq!(
                refine(&mut decoder, &config, &reference, (0, 0), &fuel).map(drop),
                Err(Error::Truncated),
                "{:?}",
                config.template
            );
        }
    }

    /// Verifies: REQ-PDF-20. Technique: metamorphic. Oracle: relation.
    /// (A black reference 64 columns or rows away, GRREFERENCEDX and
    /// GRREFERENCEDY of section 6.3.5.3, lies wholly outside the region's
    /// reach: the refinement reads 0s from it, so the same data decode as
    /// against a white reference at no offset.)
    #[test]
    fn a_reference_far_away_reads_as_white() {
        let budget = Budget::new(Limits::UNLIMITED);
        let fuel = Fuel::new(&budget);
        let data = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x0F, 0x1E];
        let black = Bitmap::new_with(8, 8, 0, 0, true, &fuel).expect("a reference");
        let white = Bitmap::new(8, 8, &fuel).expect("a reference");
        for config in configs() {
            let near = refine(
                &mut ArithmeticDecoder::new(&data),
                &config,
                &white,
                (0, 0),
                &fuel,
            )
            .expect("the refinement decodes");
            for offset in [(64, 0), (-64, 0), (0, 64), (0, -64)] {
                let far = refine(
                    &mut ArithmeticDecoder::new(&data),
                    &config,
                    &black,
                    offset,
                    &fuel,
                )
                .expect("the refinement decodes");
                assert_eq!(far.data, near.data, "{:?} at {offset:?}", config.template);
            }
        }
    }
}
