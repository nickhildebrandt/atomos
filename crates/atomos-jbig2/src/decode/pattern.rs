// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `decode/pattern.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the patterns held to the budget, the fuel of every
// pattern and the code base's names are atomos's own.

//! Pattern dictionary decoding (T.88 section 6.7) and the pattern
//! dictionary segment (section 7.4.4).
//!
//! The patterns are decoded as one collective bitmap, all of them side
//! by side, and cut apart.

use atomos_budget::HeldVec;

use super::{AdaptivePixel, Template, generic};
use crate::arithmetic_decoder::ArithmeticDecoder;
use crate::bitmap::{Bitmap, WORD_BITS, Word};
use crate::error::Error;
use crate::fuel::{self, Fuel};
use crate::segment_reader::SegmentReader;

/// Decodes a pattern dictionary segment's patterns.
///
/// # Errors
///
/// [`Error::BitmapTooLarge`] for a collective bitmap wider than a page may
/// be, [`Error::Truncated`] when the arithmetic data is exhausted early,
/// [`Error::Stopped`] when the budget refuses.
pub(crate) fn decode(
    header: &PatternDictionaryHeader<'_>,
    budget: &Fuel<'_>,
) -> Result<PatternDictionary, Error> {
    let pattern_width = u32::from(header.pattern_width);
    let pattern_height = u32::from(header.pattern_height);
    let pattern_count = header
        .largest_grey_value
        .checked_add(1)
        .ok_or(Error::BitmapTooLarge)?;
    let collective_width = pattern_count
        .checked_mul(pattern_width)
        .ok_or(Error::BitmapTooLarge)?;

    let mut collective = Bitmap::new(collective_width, pattern_height, budget)?;

    if header.mmr {
        generic::decode_bitmap_mmr(&mut collective, header.data, budget)?;
    } else {
        // The first adaptive pixel lies one pattern to the left (section
        // 6.7.5, step 2 a).
        let mut adaptive_pixels = header.template.nominal_adaptive_pixels();
        adaptive_pixels[0] = AdaptivePixel {
            x: -i16::from(header.pattern_width),
            y: 0,
        };

        let mut decoder = ArithmeticDecoder::new(header.data);
        let mut contexts = generic::contexts(header.template.context_bits(), budget)?;
        generic::decode_bitmap_arithmetic_coding(
            &mut collective,
            &mut decoder,
            &mut contexts,
            header.template,
            false,
            &adaptive_pixels,
            budget,
        )?;
    }

    let mut patterns = HeldVec::with_capacity(Some(&**budget), pattern_count as usize)?;
    let source_stride = collective.stride as usize;

    for grey in 0..pattern_count {
        budget.charge(fuel::STEP.saturating_add(fuel::words(pattern_width, pattern_height)))?;

        let start_x = grey * pattern_width;
        let mut pattern = Bitmap::new(pattern_width, pattern_height, budget)?;
        let source_word = (start_x / WORD_BITS) as usize;
        let bit_offset = start_x % WORD_BITS;
        let stride = pattern.stride as usize;
        let trailing = pattern_width % WORD_BITS;

        for (y, row) in pattern.data.chunks_exact_mut(stride).enumerate() {
            let source = y * source_stride + source_word;
            for (index, word) in row.iter_mut().enumerate() {
                let first = collective.data.get(source + index).copied().unwrap_or(0);
                let second = collective
                    .data
                    .get(source + index + 1)
                    .copied()
                    .unwrap_or(0);

                *word = if bit_offset == 0 {
                    first
                } else {
                    (first << bit_offset) | (second >> (WORD_BITS - bit_offset))
                };
            }

            if trailing != 0
                && let Some(last) = row.last_mut()
            {
                *last &= Word::MAX << (WORD_BITS - trailing);
            }
        }

        patterns.push(pattern)?;
    }

    Ok(PatternDictionary {
        patterns,
        pattern_width,
        pattern_height,
    })
}

/// A pattern dictionary: its patterns, indexed by grey value, each held
/// to the budget for as long as the dictionary lives.
#[derive(Debug)]
pub(crate) struct PatternDictionary {
    /// The patterns.
    pub(crate) patterns: HeldVec<Bitmap>,
    /// HDPW.
    pub(crate) pattern_width: u32,
    /// HDPH.
    pub(crate) pattern_height: u32,
}

/// A pattern dictionary segment's header (section 7.4.4.1) and its data.
#[derive(Debug, Clone)]
pub(crate) struct PatternDictionaryHeader<'a> {
    /// HDMMR.
    pub(crate) mmr: bool,
    /// HDTEMPLATE.
    pub(crate) template: Template,
    /// HDPW, more than 0.
    pub(crate) pattern_width: u8,
    /// HDPH, more than 0.
    pub(crate) pattern_height: u8,
    /// GRAYMAX: the patterns are one more.
    pub(crate) largest_grey_value: u32,
    /// The coded data.
    pub(crate) data: &'a [u8],
}

/// A pattern dictionary segment's header.
///
/// # Errors
///
/// [`Error::Truncated`] when the data ends in the header or a pattern
/// size is 0.
pub(crate) fn read<'a>(
    reader: &mut SegmentReader<'a>,
) -> Result<PatternDictionaryHeader<'a>, Error> {
    let flags = reader.read_byte().ok_or(Error::Truncated)?;
    let pattern_width = reader.read_nonzero_byte().ok_or(Error::Truncated)?;
    let pattern_height = reader.read_nonzero_byte().ok_or(Error::Truncated)?;
    let largest_grey_value = reader.read_u32().ok_or(Error::Truncated)?;
    let data = reader.tail().ok_or(Error::Truncated)?;

    Ok(PatternDictionaryHeader {
        mmr: flags & 0x01 != 0,
        template: Template::from_byte(flags >> 1),
        pattern_width,
        pattern_height,
        largest_grey_value,
        data,
    })
}
