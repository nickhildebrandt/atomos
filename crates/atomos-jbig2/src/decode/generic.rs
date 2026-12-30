// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `decode/generic.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the contexts and the MMR rows held to the budget, the
// fuel of every row, MMR through atomos-ccitt, the checked adaptive
// pixels and the code base's names are atomos's own.

//! Generic region decoding (T.88 section 6.2) and the generic region
//! segment (section 7.4.6).
//!
//! A region of the four templates with their adaptive pixels at their
//! nominal places is decoded a word at a time: the rows above are read
//! as windows of 64 bits, and where every pixel of a template is the
//! context's more probable symbol, a run of such pixels is decoded at
//! once. Moved adaptive pixels, and the extended template of 12 adaptive
//! pixels (section 6.2.5.3), go pixel by pixel.

use atomos_budget::{HeldVec, Stop};
use atomos_ccitt::{Coding, Parameters, RowSink};

use super::{
    AdaptivePixel, RegionSegmentInfo, Template, read_adaptive_pixel, read_region_segment_info,
};
use crate::arithmetic_decoder::{ArithmeticDecoder, Context, Registers, Stream};
use crate::bitmap::{Bitmap, WORD_BITS, WORD_SHIFT, Word};
use crate::error::Error;
use crate::fuel::{self, Fuel};
use crate::segment_reader::SegmentReader;

/// Decodes a generic region segment's data into `bitmap`.
///
/// # Errors
///
/// [`Error::Truncated`] when the arithmetic data is exhausted before the
/// region's last row, or `cut` short of its stated length and read past
/// its end: the rows decoded from the data stand, the row the decoder
/// read past the end in is cleared. [`Error::Stopped`] when the budget
/// refuses.
pub(crate) fn decode(
    header: &GenericRegionHeader<'_>,
    cut: bool,
    bitmap: &mut Bitmap,
    budget: &Fuel<'_>,
) -> Result<(), Error> {
    if header.mmr {
        decode_bitmap_mmr(bitmap, header.data, budget)?;
        return Ok(());
    }

    let mut decoder = ArithmeticDecoder::new(header.data).cut_short(cut);
    let mut contexts = contexts(header.template.context_bits(), budget)?;
    let typical_prediction = header.typical_prediction;

    match &header.adaptive_pixels {
        GenericTemplatePixels::Regular(adaptive_pixels) => decode_bitmap_arithmetic_coding(
            bitmap,
            &mut decoder,
            &mut contexts,
            header.template,
            typical_prediction,
            adaptive_pixels,
            budget,
        ),
        GenericTemplatePixels::Extended(adaptive_pixels) => decode_bitmap_extended_template(
            bitmap,
            &mut decoder,
            &mut contexts,
            typical_prediction,
            adaptive_pixels,
            budget,
        ),
    }
}

/// The `1 << bits` contexts of a template, each in state 0, reserved
/// before they are allocated.
///
/// # Errors
///
/// [`Error::Stopped`] when the budget refuses them.
pub(crate) fn contexts(bits: u32, budget: &Fuel<'_>) -> Result<HeldVec<Context>, Error> {
    Ok(HeldVec::filled(budget, 1 << bits, Context::default())?)
}

/// A generic region segment's header (section 7.4.6.1) and its data.
#[derive(Debug, Clone)]
pub(crate) struct GenericRegionHeader<'a> {
    /// The region's information field.
    pub(crate) region_info: RegionSegmentInfo,
    /// Whether the region is MMR coded.
    pub(crate) mmr: bool,
    /// GBTEMPLATE.
    pub(crate) template: Template,
    /// TPGDON: whether rows are typically predicted.
    pub(crate) typical_prediction: bool,
    /// The adaptive pixels.
    pub(crate) adaptive_pixels: GenericTemplatePixels,
    /// The coded data.
    pub(crate) data: &'a [u8],
}

/// A generic region's adaptive pixels.
#[derive(Debug, Clone)]
pub(crate) enum GenericTemplatePixels {
    /// The template's own, up to four.
    Regular([AdaptivePixel; 4]),
    /// The twelve of the extended template 0 (section 6.2.5.3).
    Extended([AdaptivePixel; 12]),
}

/// The nominal places of the extended template's A1 to A12.
const EXTENDED_TEMPLATE_NOMINAL: [(i16, i8); 12] = [
    (-2, 0),
    (0, -2),
    (-2, -1),
    (-1, -2),
    (1, -2),
    (2, -1),
    (-3, 0),
    (-4, 0),
    (2, -2),
    (3, -1),
    (-2, -2),
    (-3, -1),
];

/// Template 0's context bits of A1 to A12 at their nominal places, so
/// that SLTP's context is template 0's.
const EXTENDED_TEMPLATE_BITS: [u32; 12] = [1, 13, 9, 14, 12, 5, 2, 3, 11, 4, 15, 10];

/// A generic region segment's header. `had_unknown_length`: the segment
/// is an immediate region whose length was found by its end marker, so
/// its data ends in its row count (section 7.2.7).
///
/// # Errors
///
/// [`Error::Truncated`] when the data ends in the header,
/// [`Error::AdaptivePixel`] for an adaptive pixel at or after the pixel
/// decoded, [`Error::RegionSize`] for a row count above the height, and
/// what the region segment information field refuses.
pub(crate) fn read<'a>(
    reader: &mut SegmentReader<'a>,
    had_unknown_length: bool,
) -> Result<GenericRegionHeader<'a>, Error> {
    let mut region_info = read_region_segment_info(reader)?;
    let flags = reader.read_byte().ok_or(Error::Truncated)?;

    let mmr = flags & 0x01 != 0;
    let template = Template::from_byte(flags >> 1);
    let typical_prediction = flags & 0x08 != 0;
    let extended = flags & 0x10 != 0 && !mmr && template == Template::Template0;
    let adaptive_pixels = if extended {
        let mut pixels = [AdaptivePixel::default(); 12];
        for pixel in &mut pixels {
            *pixel = read_adaptive_pixel(reader)?;
        }

        // At their nominal places, A1 to A12 make the contexts of
        // template 0 with its nominal adaptive pixels.
        let nominal = pixels
            .iter()
            .zip(EXTENDED_TEMPLATE_NOMINAL)
            .all(|(pixel, (x, y))| pixel.x == x && pixel.y == y);

        if nominal {
            GenericTemplatePixels::Regular(Template::Template0.nominal_adaptive_pixels())
        } else {
            GenericTemplatePixels::Extended(pixels)
        }
    } else if mmr {
        GenericTemplatePixels::Regular([AdaptivePixel::default(); 4])
    } else {
        GenericTemplatePixels::Regular(read_adaptive_pixels(reader, template)?)
    };
    let mut data = reader.tail().ok_or(Error::Truncated)?;

    if had_unknown_length {
        // The segment's reading found the end marker and the row count
        // after it, so at least six bytes follow the header.
        let (head, row_count) = data.split_last_chunk::<4>().ok_or(Error::Truncated)?;
        let row_count = u32::from_be_bytes(*row_count);

        if row_count > region_info.height {
            return Err(Error::RegionSize);
        }

        region_info.height = row_count;
        data = head;
    }

    Ok(GenericRegionHeader {
        region_info,
        mmr,
        template,
        typical_prediction,
        adaptive_pixels,
        data,
    })
}

/// The adaptive pixels of `template`, the rest at the origin.
///
/// # Errors
///
/// What [`read_adaptive_pixel`] refuses.
pub(crate) fn read_adaptive_pixels(
    reader: &mut SegmentReader<'_>,
    template: Template,
) -> Result<[AdaptivePixel; 4], Error> {
    let mut pixels = [AdaptivePixel::default(); 4];

    for pixel in pixels.iter_mut().take(template.adaptive_pixels()) {
        *pixel = read_adaptive_pixel(reader)?;
    }

    Ok(pixels)
}

/// Where the rows of an MMR region go: each row's colour changes filled
/// into the bitmap's words, each row charged a quarter of its pixels'
/// work and a row's.
struct MmrSink<'a> {
    bitmap: &'a mut Bitmap,
    row: u32,
    budget: &'a Fuel<'a>,
}

impl RowSink for MmrSink<'_> {
    fn row(&mut self, changes: &[u32]) -> Result<(), Stop> {
        // MMR fills a row from its runs at about 1.5 ns a pixel, a fifth of
        // what the arithmetic decoder takes (an A4 page of 8.7 megapixels in
        // 13 ms); a row is charged a quarter of its pixels, the margin of a
        // slower machine's.
        self.budget
            .charge(fuel::rows(self.bitmap.width.div_ceil(4), 1))?;
        let width = self.bitmap.width;
        let stride = self.bitmap.stride as usize;
        let start = self.row as usize * stride;
        // The decoder gives no more rows than the bitmap's height.
        let row = self
            .bitmap
            .data
            .get_mut(start..start + stride)
            .unwrap_or_default();

        for span in changes.chunks(2) {
            let start = span.first().copied().unwrap_or(width).min(width);
            let end = span.get(1).copied().unwrap_or(width).min(width);
            fill_span(row, start, end);
        }

        self.row += 1;
        Ok(())
    }
}

/// Sets the pixels `start` to `end` (not included) of `row` black; none
/// where `end` is not past `start`.
fn fill_span(row: &mut [Word], start: u32, end: u32) {
    let first_word = start / WORD_BITS;
    let words = row
        .iter_mut()
        .take(end.div_ceil(WORD_BITS) as usize)
        .skip(first_word as usize);

    for (word_index, word) in (first_word..).zip(words) {
        // The span's bits in this word, from `low` up to `high`: none
        // where `low` is not below `high`.
        let base = word_index * WORD_BITS;
        let low = start.saturating_sub(base);
        let high = end.saturating_sub(base).min(WORD_BITS);
        *word |= Word::MAX.unbounded_shr(low) & !Word::MAX.unbounded_shr(high);
    }
}

/// Refuses a region whose data were cut short and read past their end
/// in its last row, clearing that row: its pixels may be decoded from the
/// filler past the end instead of the segment's data.
///
/// # Errors
///
/// [`Error::Truncated`] where `past_cut`.
pub(crate) fn refuse_past_cut(past_cut: bool, bitmap: &mut Bitmap) -> Result<(), Error> {
    if past_cut {
        bitmap.clear_rows_from((bitmap.height as usize).saturating_sub(1));
        return Err(Error::Truncated);
    }
    Ok(())
}

/// Decodes MMR-coded `data` (section 6.2.6, a Group 4 picture of the
/// bitmap's width and height) into `bitmap`, and returns the bytes it
/// read. Data that break off leave the rows decoded before in `bitmap`.
///
/// # Errors
///
/// [`Error::Truncated`] when the data end inside a row or before the
/// bitmap's last row, [`Error::MmrCode`] for a pattern that is no code
/// where it stands, [`Error::Stopped`] when the budget refuses.
pub(crate) fn decode_bitmap_mmr(
    bitmap: &mut Bitmap,
    data: &[u8],
    budget: &Fuel<'_>,
) -> Result<usize, Error> {
    if bitmap.height == 0 {
        return Ok(0);
    }

    let parameters = Parameters {
        columns: bitmap.width,
        rows: Some(bitmap.height),
        coding: Coding::Group4,
        end_of_line: false,
        encoded_byte_align: false,
        // EOFB is optional where the data's length is known.
        end_of_block: true,
        damaged_rows_before_error: 0,
    };
    let height = bitmap.height;
    let mut sink = MmrSink {
        bitmap,
        row: 0,
        budget,
    };

    let error = match atomos_ccitt::decode(data, &parameters, &mut sink, budget) {
        Ok(extent) if !extent.truncated && extent.rows >= height => return Ok(extent.consumed),
        // Data that end inside a row or before the last.
        Ok(_) | Err(atomos_ccitt::Error::Truncated) => Error::Truncated,
        Err(atomos_ccitt::Error::InvalidCode | atomos_ccitt::Error::DamagedRows) => Error::MmrCode,
        Err(atomos_ccitt::Error::Stopped(stop)) => Error::Stopped(stop),
    };
    Err(error)
}

/// Decodes a region row by row, each row charged its pixels' work and a
/// row's: the pixel-by-pixel procedure of section 6.2.5.7. Each pixel's context is
/// `gatherer`'s template's with its adaptive pixels moved, or, given
/// `extended`, the extended template 0's with those twelve.
///
/// # Errors
///
/// [`Error::Truncated`] when the data is exhausted before the last row,
/// [`Error::Stopped`] when the budget refuses a row's work.
fn decode_pixel_by_pixel(
    bitmap: &mut Bitmap,
    decoder: &mut ArithmeticDecoder<'_>,
    contexts: &mut [Context],
    gatherer: &mut ContextGatherer<'_>,
    typical_context: Option<usize>,
    extended: Option<&[AdaptivePixel; 12]>,
    budget: &Fuel<'_>,
) -> Result<(), Error> {
    let width = bitmap.width;
    let mut typical = false;
    let price = match (extended, gatherer.template) {
        (Some(_), _) => fuel::GATHERED_EXTENDED,
        (None, Template::Template0) => fuel::GATHERED_TEMPLATE0,
        (None, _) => 1,
    };

    for y in 0..bitmap.height {
        budget.charge(fuel::rows(width, 1).saturating_mul(price))?;
        if decoder.past_cut() {
            bitmap.clear_rows_from((y as usize).saturating_sub(1));
        }
        decoder.ensure_data()?;

        if let Some(context) = typical_context {
            typical ^= decoder.read_bit(&mut contexts[context]) != 0;
        }

        if typical {
            copy_row_above(bitmap, y);
        } else {
            gatherer.start_row(bitmap, y);

            for x in 0..width {
                gatherer.maybe_reload_buffers(bitmap, x);
                let context = match extended {
                    Some(adaptive_pixels) => extended_context(bitmap, x, y, adaptive_pixels),
                    None => gatherer.gather_custom(bitmap, x),
                };
                if decoder.read_bit(&mut contexts[usize::from(context)]) != 0 {
                    bitmap.set_pixel(x, y, 1);
                    gatherer.update_current_row(x, 1);
                }
            }
        }
    }

    refuse_past_cut(decoder.past_cut(), bitmap)
}

/// The context of the extended template 0 (section 6.2.5.3, Figure 3a)
/// at `x`, `y`, its twelve adaptive pixels `adaptive_pixels`.
fn extended_context(bitmap: &Bitmap, x: u32, y: u32, adaptive_pixels: &[AdaptivePixel; 12]) -> u16 {
    let pixel = |x_offset: i16, y_offset: i8, bit: u32| {
        pixel_at(
            bitmap,
            x,
            y,
            AdaptivePixel {
                x: x_offset,
                y: y_offset,
            },
        ) << bit
    };

    let mut context = pixel(-1, 0, 0) | pixel(1, -1, 6) | pixel(0, -1, 7) | pixel(-1, -1, 8);
    for (adaptive, bit) in adaptive_pixels.iter().zip(EXTENDED_TEMPLATE_BITS) {
        context |= pixel(adaptive.x, adaptive.y, bit);
    }

    context
}

/// Copies row `y - 1` of `bitmap` to row `y`, as a typically predicted
/// row is (section 6.2.5.7, step 3 b); the first row stays white.
fn copy_row_above(bitmap: &mut Bitmap, y: u32) {
    if y > 0 {
        let stride = bitmap.stride as usize;
        let source = (y as usize - 1) * stride;
        bitmap
            .data
            .copy_within(source..source + stride, source + stride);
    }
}

/// Decodes an arithmetic-coded region of `template` (section 6.2.5)
/// into `bitmap`, with `contexts` the template's, and the context of
/// SLTP where `typical_prediction` (TPGDON) is set.
///
/// # Errors
///
/// [`Error::Truncated`] when the data is exhausted before the last row,
/// [`Error::Stopped`] when the budget refuses a row's work.
pub(crate) fn decode_bitmap_arithmetic_coding(
    bitmap: &mut Bitmap,
    decoder: &mut ArithmeticDecoder<'_>,
    contexts: &mut [Context],
    template: Template,
    typical_prediction: bool,
    adaptive_pixels: &[AdaptivePixel; 4],
    budget: &Fuel<'_>,
) -> Result<(), Error> {
    if bitmap.width == 0 || bitmap.height == 0 {
        return Ok(());
    }

    let mut gatherer = ContextGatherer::new(template, adaptive_pixels);
    let typical_context = typical_prediction.then(|| usize::from(typical_context(template)));

    if gatherer.use_default_pixels {
        let (mut registers, stream) = decoder.split();
        let mut region = DefaultRegion {
            registers: &mut registers,
            stream,
            typical_context,
            budget,
        };
        let result = match template {
            Template::Template0 => region.decode::<65_536>(bitmap, contexts, TEMPLATE0),
            Template::Template1 => region.decode::<8192>(bitmap, contexts, TEMPLATE1),
            Template::Template2 => region.decode::<1024>(bitmap, contexts, TEMPLATE2),
            Template::Template3 => region.decode::<1024>(bitmap, contexts, TEMPLATE3),
        };
        decoder.merge(registers);
        return result;
    }

    decode_pixel_by_pixel(
        bitmap,
        decoder,
        contexts,
        &mut gatherer,
        typical_context,
        None,
        budget,
    )
}

/// The pixel at `x`, `y` moved by `offset`; 0 where it lies outside.
pub(crate) fn pixel_at(bitmap: &Bitmap, x: u32, y: u32, offset: AdaptivePixel) -> u16 {
    match (
        x.checked_add_signed(i32::from(offset.x)),
        y.checked_add_signed(i32::from(offset.y)),
    ) {
        (Some(x), Some(y)) => u16::from(bitmap.get_pixel(x, y)),
        _ => 0,
    }
}

/// Gathers a pixel's context from words of the two rows above and of the
/// current row, kept in registers and reloaded as the pixel moves on.
#[derive(Debug)]
pub(crate) struct ContextGatherer<'a> {
    template: Template,
    adaptive_pixels: &'a [AdaptivePixel; 4],
    use_default_pixels: bool,
    max_right: u32,
    row: u32,
    buffer_x: u32,
    two_above: Word,
    one_above: Word,
    current: Word,
    context: u16,
}

impl<'a> ContextGatherer<'a> {
    /// A gatherer of `template`'s contexts with `adaptive_pixels`.
    pub(crate) fn new(template: Template, adaptive_pixels: &'a [AdaptivePixel; 4]) -> Self {
        let use_default_pixels = has_default_adaptive_pixels(template, adaptive_pixels);
        let max_right = match (template, use_default_pixels) {
            (Template::Template0 | Template::Template1, true) => 3,
            (Template::Template0 | Template::Template1, false)
            | (Template::Template2 | Template::Template3, true) => 2,
            (Template::Template2 | Template::Template3, false) => 1,
        };
        Self {
            template,
            adaptive_pixels,
            use_default_pixels,
            max_right,
            row: 0,
            buffer_x: 0,
            two_above: 0,
            one_above: 0,
            current: 0,
            context: 0,
        }
    }

    /// Starts row `y`: the words of its start, and the context of its
    /// first pixel's left neighbours (all white).
    pub(crate) fn start_row(&mut self, bitmap: &Bitmap, y: u32) {
        self.row = y;
        self.buffer_x = 0;
        self.two_above = y
            .checked_sub(2)
            .map_or(0, |row| Self::load_word(bitmap, row, 0));
        self.one_above = y
            .checked_sub(1)
            .map_or(0, |row| Self::load_word(bitmap, row, 0));
        self.current = 0;
        self.context = if self.use_default_pixels {
            self.initial_context_default()
        } else {
            self.initial_context_custom()
        };
    }

    /// The 32 pixels of row `row` from column `start_x`, white past the
    /// row's end.
    pub(crate) fn load_word(bitmap: &Bitmap, row: u32, start_x: u32) -> Word {
        let word = start_x / WORD_BITS;
        let bit_offset = start_x % WORD_BITS;

        if bit_offset == 0 {
            bitmap.get_word(row, word)
        } else {
            (bitmap.get_word(row, word) << bit_offset)
                | (bitmap.get_word(row, word + 1) >> (WORD_BITS - bit_offset))
        }
    }

    /// Pixel `position` of a word, 0 past it.
    pub(crate) fn word_pixel(word: Word, position: u32) -> u16 {
        if position < WORD_BITS {
            u16::from((word >> (WORD_SHIFT - position)) & 1 != 0)
        } else {
            0
        }
    }

    /// Reloads the words where the template would reach past them at `x`.
    pub(crate) fn maybe_reload_buffers(&mut self, bitmap: &Bitmap, x: u32) {
        if x + self.max_right >= self.buffer_x + WORD_BITS {
            let start = x.saturating_sub(4);
            self.buffer_x = start;
            self.two_above = self
                .row
                .checked_sub(2)
                .map_or(0, |row| Self::load_word(bitmap, row, start));
            self.one_above = self
                .row
                .checked_sub(1)
                .map_or(0, |row| Self::load_word(bitmap, row, start));
            self.current = Self::load_word(bitmap, self.row, start);
        }
    }

    const SHIFT_MASK_T0: u16 = 0b0110_0011_1100_1110;
    const SHIFT_MASK_T1: u16 = 0b0001_1101_1110_0110;
    const SHIFT_MASK_T2: u16 = 0b0000_0011_0111_0010;
    const SHIFT_MASK_T3: u16 = 0b0000_0011_1100_1110;

    const SHIFT_MASK_T0_DEFAULT: u16 = 0b1111_0111_1110_1110;
    const SHIFT_MASK_T1_DEFAULT: u16 = 0b0001_1101_1111_0110;
    const SHIFT_MASK_T2_DEFAULT: u16 = 0b0000_0011_0111_1010;
    const SHIFT_MASK_T3_DEFAULT: u16 = 0b0000_0011_1110_1110;

    /// Template 0's context at `x`, its adaptive pixels nominal.
    pub(crate) fn gather_template0_default(&mut self, _bitmap: &Bitmap, x: u32) -> u16 {
        let offset = x - self.buffer_x;
        let new_pixels = (Self::word_pixel(self.two_above, offset + 2) << 11)
            | (Self::word_pixel(self.one_above, offset + 3) << 4)
            | Self::word_pixel(self.current, offset.wrapping_sub(1));

        self.context = ((self.context << 1) & Self::SHIFT_MASK_T0_DEFAULT) | new_pixels;
        self.context
    }

    /// Template 1's context at `x`, its adaptive pixel nominal.
    pub(crate) fn gather_template1_default(&mut self, _bitmap: &Bitmap, x: u32) -> u16 {
        let offset = x - self.buffer_x;
        let new_pixels = (Self::word_pixel(self.two_above, offset + 2) << 9)
            | (Self::word_pixel(self.one_above, offset + 3) << 3)
            | Self::word_pixel(self.current, offset.wrapping_sub(1));

        self.context = ((self.context << 1) & Self::SHIFT_MASK_T1_DEFAULT) | new_pixels;
        self.context
    }

    /// Template 2's context at `x`, its adaptive pixel nominal.
    pub(crate) fn gather_template2_default(&mut self, _bitmap: &Bitmap, x: u32) -> u16 {
        let offset = x - self.buffer_x;
        let new_pixels = (Self::word_pixel(self.two_above, offset + 1) << 7)
            | (Self::word_pixel(self.one_above, offset + 2) << 2)
            | Self::word_pixel(self.current, offset.wrapping_sub(1));

        self.context = ((self.context << 1) & Self::SHIFT_MASK_T2_DEFAULT) | new_pixels;
        self.context
    }

    /// Template 3's context at `x`, its adaptive pixel nominal.
    pub(crate) fn gather_template3_default(&mut self, _bitmap: &Bitmap, x: u32) -> u16 {
        let offset = x - self.buffer_x;
        let new_pixels = (Self::word_pixel(self.one_above, offset + 2) << 4)
            | Self::word_pixel(self.current, offset.wrapping_sub(1));

        self.context = ((self.context << 1) & Self::SHIFT_MASK_T3_DEFAULT) | new_pixels;
        self.context
    }

    /// Records a black pixel decoded at `x` in the current row's word.
    pub(crate) fn update_current_row(&mut self, x: u32, value: u8) {
        let bit = WORD_SHIFT - (x - self.buffer_x);
        self.current = (self.current & !(1 << bit)) | (Word::from(value) << bit);
    }

    fn initial_context_custom(&self) -> u16 {
        let two = |position| Self::word_pixel(self.two_above, position);
        let one = |position| Self::word_pixel(self.one_above, position);
        match self.template {
            Template::Template0 => (two(0) << 12) | (((one(0) << 1) | one(1)) << 5),
            Template::Template1 => {
                (((two(0) << 1) | two(1)) << 9) | (((one(0) << 1) | one(1)) << 4)
            }
            Template::Template2 => (two(0) << 7) | (one(0) << 3),
            Template::Template3 => one(0) << 5,
        }
    }

    fn initial_context_default(&self) -> u16 {
        let two = |position| Self::word_pixel(self.two_above, position);
        let one = |position| Self::word_pixel(self.one_above, position);
        match self.template {
            Template::Template0 => {
                (two(0) << 12) | (two(1) << 11) | (one(0) << 6) | (one(1) << 5) | (one(2) << 4)
            }
            Template::Template1 => {
                (two(0) << 10) | (two(1) << 9) | (one(0) << 5) | (one(1) << 4) | (one(2) << 3)
            }
            Template::Template2 => (two(0) << 7) | (one(0) << 3) | (one(1) << 2),
            Template::Template3 => (one(0) << 5) | (one(1) << 4),
        }
    }

    /// The adaptive pixel `index` of the pixel at `x`.
    fn adaptive(&self, bitmap: &Bitmap, x: u32, index: usize) -> u16 {
        pixel_at(bitmap, x, self.row, self.adaptive_pixels[index])
    }

    /// The template's context at `x`, its adaptive pixels moved.
    fn gather_custom(&mut self, bitmap: &Bitmap, x: u32) -> u16 {
        match self.template {
            Template::Template0 => self.gather_template0_custom(bitmap, x),
            Template::Template1 => self.gather_template1_custom(bitmap, x),
            Template::Template2 => self.gather_template2_custom(bitmap, x),
            Template::Template3 => self.gather_template3_custom(bitmap, x),
        }
    }

    fn gather_template0_custom(&mut self, bitmap: &Bitmap, x: u32) -> u16 {
        let offset = x - self.buffer_x;
        let new_pixels = (Self::word_pixel(self.two_above, offset + 1) << 12)
            | (Self::word_pixel(self.one_above, offset + 2) << 5)
            | Self::word_pixel(self.current, offset.wrapping_sub(1))
            | (self.adaptive(bitmap, x, 3) << 15)
            | (self.adaptive(bitmap, x, 2) << 11)
            | (self.adaptive(bitmap, x, 1) << 10)
            | (self.adaptive(bitmap, x, 0) << 4);

        self.context = ((self.context << 1) & Self::SHIFT_MASK_T0) | new_pixels;
        self.context
    }

    fn gather_template1_custom(&mut self, bitmap: &Bitmap, x: u32) -> u16 {
        let offset = x - self.buffer_x;
        let new_pixels = (Self::word_pixel(self.two_above, offset + 2) << 9)
            | (Self::word_pixel(self.one_above, offset + 2) << 4)
            | Self::word_pixel(self.current, offset.wrapping_sub(1))
            | (self.adaptive(bitmap, x, 0) << 3);

        self.context = ((self.context << 1) & Self::SHIFT_MASK_T1) | new_pixels;
        self.context
    }

    fn gather_template2_custom(&mut self, bitmap: &Bitmap, x: u32) -> u16 {
        let offset = x - self.buffer_x;
        let new_pixels = (Self::word_pixel(self.two_above, offset + 1) << 7)
            | (Self::word_pixel(self.one_above, offset + 1) << 3)
            | Self::word_pixel(self.current, offset.wrapping_sub(1))
            | (self.adaptive(bitmap, x, 0) << 2);

        self.context = ((self.context << 1) & Self::SHIFT_MASK_T2) | new_pixels;
        self.context
    }

    fn gather_template3_custom(&mut self, bitmap: &Bitmap, x: u32) -> u16 {
        let offset = x - self.buffer_x;
        let new_pixels = (Self::word_pixel(self.one_above, offset + 1) << 5)
            | Self::word_pixel(self.current, offset.wrapping_sub(1))
            | (self.adaptive(bitmap, x, 0) << 4);

        self.context = ((self.context << 1) & Self::SHIFT_MASK_T3) | new_pixels;
        self.context
    }
}

/// Decodes a region of the extended template 0 (section 6.2.5.3), its
/// twelve adaptive pixels moved, pixel by pixel.
fn decode_bitmap_extended_template(
    bitmap: &mut Bitmap,
    decoder: &mut ArithmeticDecoder<'_>,
    contexts: &mut [Context],
    typical_prediction: bool,
    adaptive_pixels: &[AdaptivePixel; 12],
    budget: &Fuel<'_>,
) -> Result<(), Error> {
    let nominal = Template::Template0.nominal_adaptive_pixels();
    let mut gatherer = ContextGatherer::new(Template::Template0, &nominal);
    let typical_context =
        typical_prediction.then(|| usize::from(typical_context(Template::Template0)));

    decode_pixel_by_pixel(
        bitmap,
        decoder,
        contexts,
        &mut gatherer,
        typical_context,
        Some(adaptive_pixels),
        budget,
    )
}

/// The context SLTP is decoded in (Figures 8 to 11).
fn typical_context(template: Template) -> u16 {
    match template {
        Template::Template0 => 0b1001_1011_0010_0101,
        Template::Template1 => 0b0_0111_1001_0101,
        Template::Template2 => 0b00_1110_0101,
        Template::Template3 => 0b01_1001_0101,
    }
}

/// Whether the template's adaptive pixels are at their nominal places.
fn has_default_adaptive_pixels(template: Template, adaptive_pixels: &[AdaptivePixel; 4]) -> bool {
    let count = template.adaptive_pixels();
    adaptive_pixels.get(..count) == template.nominal_adaptive_pixels().get(..count)
}

/// A template with its adaptive pixels nominal, as masks of the rows
/// above and of the current row over its context.
#[derive(Debug, Clone, Copy)]
struct DefaultTemplate {
    two_above: RowWindow,
    one_above: RowWindow,
    current_mask: u32,
}

impl DefaultTemplate {
    /// The context of the windows' current pixels and the row's last
    /// pixels `word`.
    fn context(self, two_above: u64, one_above: u64, word: u32) -> usize {
        (self.two_above.bits(two_above)
            | self.one_above.bits(one_above)
            | (word & self.current_mask)) as usize
    }
}

const TEMPLATE0: DefaultTemplate = DefaultTemplate {
    two_above: RowWindow::new(0xF800, 13),
    one_above: RowWindow::new(0x07F0, 7),
    current_mask: 0x000F,
};

const TEMPLATE1: DefaultTemplate = DefaultTemplate {
    two_above: RowWindow::new(0x1E00, 11),
    one_above: RowWindow::new(0x01F8, 6),
    current_mask: 0x0007,
};

const TEMPLATE2: DefaultTemplate = DefaultTemplate {
    two_above: RowWindow::new(0x0380, 8),
    one_above: RowWindow::new(0x007C, 4),
    current_mask: 0x0003,
};

const TEMPLATE3: DefaultTemplate = DefaultTemplate {
    two_above: RowWindow::new(0, 0),
    one_above: RowWindow::new(0x03F0, 6),
    current_mask: 0x000F,
};

/// The pixels of a row above that a template reads, as a mask over the
/// context; `centre` is the context bit of the row's pixel in the
/// current column.
#[derive(Debug, Clone, Copy)]
struct RowWindow {
    mask: u32,
    centre: u32,
    byte_span: u64,
    word_span: u64,
}

impl RowWindow {
    const fn new(mask: u32, centre: u32) -> Self {
        Self {
            mask,
            centre,
            byte_span: Self::span(mask, 8),
            word_span: Self::span(mask, 32),
        }
    }

    /// The bits of the window the template reads over the next `pixels`
    /// pixels.
    const fn span(mask: u32, pixels: u32) -> u64 {
        let mut span = 0;
        let mut index = 0;

        while index < pixels {
            span |= ((mask as u64) << 32) >> index;
            index += 1;
        }

        span
    }

    /// The window of `row` around word `word`: its pixel of the current
    /// column at the context bit `centre` of the top half.
    fn load(self, row: &[Word], word: usize) -> u64 {
        if self.mask == 0 {
            return 0;
        }

        let at = |index: usize| u64::from(row.get(index).copied().unwrap_or(0));
        let previous = word.checked_sub(1).map_or(0, at);
        let shift = self.centre + 1;

        (previous << (shift + 32)) | (at(word) << shift) | (at(word + 1) >> (32 - shift))
    }

    /// The template's bits of `window`.
    fn bits(self, window: u64) -> u32 {
        ((window >> 32) as u32) & self.mask
    }
}

/// The windows of the rows above and the current row's last pixels.
#[derive(Debug, Clone, Copy)]
struct Neighbourhood {
    two_above: u64,
    one_above: u64,
    current: Word,
}

/// A region decoded a word at a time, the decoder's registers apart.
struct DefaultRegion<'a, 'b> {
    registers: &'a mut Registers,
    stream: &'a mut Stream<'b>,
    typical_context: Option<usize>,
    budget: &'a Fuel<'a>,
}

impl DefaultRegion<'_, '_> {
    /// Decodes `bitmap` with `template`, whose contexts are the first `N`
    /// of `contexts`.
    fn decode<const N: usize>(
        &mut self,
        bitmap: &mut Bitmap,
        contexts: &mut [Context],
        template: DefaultTemplate,
    ) -> Result<(), Error> {
        // The contexts were made for the template, `N` of them.
        let contexts = &mut contexts[..N];
        let width = bitmap.width;
        let stride = bitmap.stride as usize;
        let full_words = (width / WORD_BITS) as usize;
        let rest_bits = width % WORD_BITS;
        let mut typical = false;

        for y in 0..bitmap.height as usize {
            self.budget.charge(fuel::rows(width, 1))?;
            if self.stream.past_cut() {
                bitmap.clear_rows_from(y.saturating_sub(1));
            }
            self.stream.ensure_data()?;

            if let Some(context) = self.typical_context {
                typical ^= self.registers.read_bit(self.stream, &mut contexts[context]) != 0;
            }

            if typical {
                if y > 0 {
                    bitmap
                        .data
                        .copy_within((y - 1) * stride..y * stride, y * stride);
                }

                continue;
            }

            let (above, rest) = bitmap.data.split_at_mut(y * stride);
            let row = &mut rest[..stride];
            let one_above = y
                .checked_sub(1)
                .map_or(&[][..], |row| &above[row * stride..]);
            let two_above = y
                .checked_sub(2)
                .map_or(&[][..], |row| &above[row * stride..][..stride]);
            let mut word = 0;

            for (index, out) in row.iter_mut().enumerate() {
                let mut neighbourhood = Neighbourhood {
                    two_above: template.two_above.load(two_above, index),
                    one_above: template.one_above.load(one_above, index),
                    current: word,
                };
                let pixels = if index < full_words {
                    WORD_BITS
                } else {
                    rest_bits
                };

                self.decode_word(contexts, template, &mut neighbourhood, pixels);
                word = neighbourhood.current;
                *out = word << (WORD_BITS - pixels);
            }
        }

        refuse_past_cut(self.stream.past_cut(), bitmap)
    }

    /// Decodes the `pixels` pixels of a word.
    fn decode_word(
        &mut self,
        contexts: &mut [Context],
        template: DefaultTemplate,
        neighbourhood: &mut Neighbourhood,
        pixels: u32,
    ) {
        let spans = (template.two_above.word_span, template.one_above.word_span);
        if let Some(fill) = self.skip_uniform(contexts, template, *neighbourhood, spans, pixels) {
            neighbourhood.current = fill;
            return;
        }

        let mut left = pixels;

        while left >= 8 {
            let spans = (template.two_above.byte_span, template.one_above.byte_span);
            if let Some(fill) = self.skip_uniform(contexts, template, *neighbourhood, spans, 8) {
                neighbourhood.current = (neighbourhood.current << 8) | (fill & 0xFF);
                neighbourhood.two_above <<= 8;
                neighbourhood.one_above <<= 8;
            } else {
                for _ in 0..4 {
                    self.decode_pair(contexts, template, neighbourhood);
                }
            }

            left -= 8;
        }

        for _ in 0..left / 2 {
            self.decode_pair(contexts, template, neighbourhood);
        }

        if left & 1 != 0 {
            let context = template.context(
                neighbourhood.two_above,
                neighbourhood.one_above,
                neighbourhood.current,
            );
            neighbourhood.two_above <<= 1;
            neighbourhood.one_above <<= 1;
            neighbourhood.current = (neighbourhood.current << 1)
                | self.registers.read_bit(self.stream, &mut contexts[context]);
        }
    }

    /// Where every pixel the template reads over the next `pixels` pixels
    /// is the same colour, and that colour is its context's MPS, decoding
    /// keeps it so: decodes the run at once if none of it renormalises,
    /// and returns the word it fills.
    fn skip_uniform(
        &mut self,
        contexts: &[Context],
        template: DefaultTemplate,
        neighbourhood: Neighbourhood,
        (two_span, one_span): (u64, u64),
        pixels: u32,
    ) -> Option<u32> {
        let current = neighbourhood.current & template.current_mask;

        let (context, fill) = if current == 0
            && neighbourhood.two_above & two_span == 0
            && neighbourhood.one_above & one_span == 0
        {
            (0, 0)
        } else if current == template.current_mask
            && neighbourhood.two_above & two_span == two_span
            && neighbourhood.one_above & one_span == one_span
        {
            (
                (template.two_above.mask | template.one_above.mask | template.current_mask)
                    as usize,
                Word::MAX,
            )
        } else {
            return None;
        };

        let context = contexts[context];
        (context.mps() == fill & 1 && self.registers.decode_mps_run(context, pixels))
            .then_some(fill)
    }

    /// Decodes two pixels at once.
    fn decode_pair(
        &mut self,
        contexts: &mut [Context],
        template: DefaultTemplate,
        neighbourhood: &mut Neighbourhood,
    ) {
        let first = template.context(
            neighbourhood.two_above,
            neighbourhood.one_above,
            neighbourhood.current,
        );
        let second = template.context(
            neighbourhood.two_above << 1,
            neighbourhood.one_above << 1,
            neighbourhood.current << 1,
        );
        neighbourhood.two_above <<= 2;
        neighbourhood.one_above <<= 2;
        neighbourhood.current = (neighbourhood.current << 2)
            | self
                .registers
                .read_bit_pair(self.stream, contexts, first, [second, second | 1]);
    }
}

#[cfg(test)]
mod tests {
    use atomos_budget::{Budget, Limits};

    use super::{RowWindow, decode_bitmap_mmr};
    use crate::bitmap::Bitmap;
    use crate::error::Error;
    use crate::fuel::Fuel;

    /// Verifies: REQ-PDF-25. Technique: fault-injection (MMR data for 8 by
    /// 2 pixels: two white rows, a code each; no byte; one row and the data
    /// ending; nothing but zero bits; an extension code where a mode's
    /// begins). Oracle: specification (T.6: a white row against a white
    /// reference is the one-bit code V0; data that end before the last row
    /// are cut, zeros at the data's end too; T.4 table 4's extension code
    /// `0000001xxx` is no mode a Group 4 picture decodes).
    #[test]
    fn mmr_data_short_or_broken_are_refused_by_their_condition() {
        let budget = Budget::new(Limits::UNLIMITED);
        let fuel = Fuel::new(&budget);
        let decode = |data: &[u8]| {
            let mut bitmap = Bitmap::new(8, 2, &fuel).expect("a bitmap");
            decode_bitmap_mmr(&mut bitmap, data, &fuel)
        };
        assert_eq!(decode(&[0xC0]), Ok(1));
        assert_eq!(decode(&[]), Err(Error::Truncated));
        assert_eq!(decode(&[0x80]), Err(Error::Truncated));
        assert_eq!(decode(&[0; 8]), Err(Error::Truncated));
        assert_eq!(decode(&[0x03, 0xFF]), Err(Error::MmrCode));
        assert_eq!(
            Error::MmrCode.to_string(),
            "the MMR-coded data hold a pattern that is no code where it stands"
        );
    }

    /// Verifies: REQ-PDF-20. Technique: partition. Oracle: specification.
    /// (Template 2's row two above, its pixels -1 to 1 of section 6.2.5.3
    /// at context bits 7 to 9, over the next 8 and the next 32 columns;
    /// template 3, which reads no row two above, spans nothing.)
    #[test]
    fn a_window_spans_its_pixels_over_the_columns_it_moves_across() {
        let window = RowWindow::new(0x0380, 8);
        assert_eq!(window.byte_span, 0x03FF << 32);
        assert_eq!(window.word_span, 0x03FF_FFFF_FF00);
        let none = RowWindow::new(0, 0);
        assert_eq!((none.byte_span, none.word_span), (0, 0));
    }
}
