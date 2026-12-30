// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jbig2's `decode/mod.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the lenient reading as the only one and the code
// base's names are atomos's own.

//! The decoding procedures of T.88 section 6 and the region segments of
//! section 7.4 that use them, with what they share: the region segment
//! information field, the combination operators, the templates and their
//! adaptive pixels.

pub(crate) mod generic;
pub(crate) mod generic_refinement;
pub(crate) mod halftone;
pub(crate) mod pattern;
pub(crate) mod symbol;
pub(crate) mod text;

use crate::error::Error;
use crate::segment_reader::SegmentReader;

/// How a region's pixels are combined with what lies beneath them
/// (section 7.4.1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum CombinationOperator {
    /// 0.
    #[default]
    Or,
    /// 1.
    And,
    /// 2.
    Xor,
    /// 3.
    Xnor,
    /// 4: the region's pixels replace those beneath.
    Replace,
}

impl CombinationOperator {
    /// The operator of the low 3 bits of `value`.
    ///
    /// # Errors
    ///
    /// [`Error::CombinationOperator`] for 5 to 7.
    fn from_value(value: u8) -> Result<Self, Error> {
        match value & 0x07 {
            0 => Ok(Self::Or),
            1 => Ok(Self::And),
            2 => Ok(Self::Xor),
            3 => Ok(Self::Xnor),
            4 => Ok(Self::Replace),
            _ => Err(Error::CombinationOperator),
        }
    }
}

/// A generic region's template (section 6.2.5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Template {
    /// Template 0: 16 pixels.
    Template0,
    /// Template 1: 13 pixels.
    Template1,
    /// Template 2: 10 pixels.
    Template2,
    /// Template 3: 10 pixels.
    Template3,
}

impl Template {
    /// The bits of a context, and so the contexts are `1 << bits`.
    pub(crate) fn context_bits(self) -> u32 {
        match self {
            Self::Template0 => 16,
            Self::Template1 => 13,
            Self::Template2 | Self::Template3 => 10,
        }
    }

    /// The adaptive pixels at their nominal places (Figures 3 to 6).
    pub(crate) fn nominal_adaptive_pixels(self) -> [AdaptivePixel; 4] {
        let pixel = |x, y| AdaptivePixel { x, y };
        let none = AdaptivePixel::default();

        match self {
            Self::Template0 => [pixel(3, -1), pixel(-3, -1), pixel(2, -2), pixel(-2, -2)],
            Self::Template1 => [pixel(3, -1), none, none, none],
            Self::Template2 | Self::Template3 => [pixel(2, -1), none, none, none],
        }
    }

    /// The template of the low 2 bits of `value`.
    fn from_byte(value: u8) -> Self {
        match value & 0x03 {
            0 => Self::Template0,
            1 => Self::Template1,
            2 => Self::Template2,
            _ => Self::Template3,
        }
    }

    /// The adaptive pixels the template has.
    fn adaptive_pixels(self) -> usize {
        match self {
            Self::Template0 => 4,
            Self::Template1 | Self::Template2 | Self::Template3 => 1,
        }
    }
}

/// A region segment's information field (section 7.4.1).
#[derive(Debug, Clone, Copy)]
pub(crate) struct RegionSegmentInfo {
    /// The region's width.
    pub(crate) width: u32,
    /// The region's height.
    pub(crate) height: u32,
    /// Its left edge on the page.
    pub(crate) x_location: i32,
    /// Its top edge on the page.
    pub(crate) y_location: i32,
    /// How it combines with the page.
    pub(crate) combination_operator: CombinationOperator,
}

/// An adaptive template pixel: its place relative to the pixel decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct AdaptivePixel {
    /// Its column offset.
    pub(crate) x: i16,
    /// Its row offset, 0 or above.
    pub(crate) y: i8,
}

/// A generic refinement region's template (section 6.3.5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefinementTemplate {
    /// Template 0: 13 pixels, two of them adaptive.
    Template0,
    /// Template 1: 10 pixels.
    Template1,
}

impl RefinementTemplate {
    /// The template of the low bit of `value`.
    fn from_byte(value: u8) -> Self {
        if value & 0x01 == 0 {
            Self::Template0
        } else {
            Self::Template1
        }
    }

    /// The bits of a context, and so the contexts are `1 << bits`.
    pub(crate) fn context_bits(self) -> u32 {
        match self {
            Self::Template0 => 13,
            Self::Template1 => 10,
        }
    }
}

/// A refinement's template and its adaptive pixels.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RefinementConfig {
    /// The template.
    pub(crate) template: RefinementTemplate,
    /// Its two adaptive pixels: in the region, then in the reference.
    pub(crate) adaptive_pixels: [AdaptivePixel; 2],
}

impl RefinementConfig {
    /// The configuration of `template`, its adaptive pixels read where
    /// template 0 has them.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when the data ends in them,
    /// [`Error::AdaptivePixel`] for a first pixel at or after the pixel
    /// decoded.
    fn read(reader: &mut SegmentReader<'_>, template: RefinementTemplate) -> Result<Self, Error> {
        let mut adaptive_pixels = [AdaptivePixel::default(); 2];

        if template == RefinementTemplate::Template0 {
            // The first lies in the region decoded, so it must be decoded
            // before the pixel it predicts; the second lies in the
            // reference, decoded whole, and may lie anywhere.
            let [in_region, in_reference] = &mut adaptive_pixels;
            *in_region = read_adaptive_pixel(reader)?;
            let x = signed(reader.read_byte().ok_or(Error::Truncated)?);
            let y = signed(reader.read_byte().ok_or(Error::Truncated)?);
            *in_reference = AdaptivePixel { x: i16::from(x), y };
        }

        Ok(Self {
            template,
            adaptive_pixels,
        })
    }
}

/// An adaptive pixel's two signed bytes (section 7.4.6.3), at a place
/// decoded before the pixel it predicts: a row above, or the same row to
/// its left. jbig2dec refuses a place outside that field ("adaptive
/// template pixel is out of field"); decoded, such a pixel reads one not
/// yet decoded.
///
/// # Errors
///
/// [`Error::Truncated`] when the data ends in it,
/// [`Error::AdaptivePixel`] for a place at or after the pixel decoded.
pub(crate) fn read_adaptive_pixel(reader: &mut SegmentReader<'_>) -> Result<AdaptivePixel, Error> {
    let x = signed(reader.read_byte().ok_or(Error::Truncated)?);
    let y = signed(reader.read_byte().ok_or(Error::Truncated)?);

    if y > 0 || (y == 0 && x >= 0) {
        return Err(Error::AdaptivePixel);
    }

    Ok(AdaptivePixel { x: i16::from(x), y })
}

/// A byte read as a two's complement number.
pub(crate) fn signed(byte: u8) -> i8 {
    i8::from_ne_bytes([byte])
}

/// The bits it takes to number `n` things: ceil(log2(n)), 0 for 0 and 1.
pub(crate) fn ceil_log2(n: u32) -> u32 {
    n.saturating_sub(1).bit_width()
}

/// A region segment's information field (section 7.4.1).
///
/// # Errors
///
/// [`Error::Truncated`] when the data is shorter than 17 bytes,
/// [`Error::CombinationOperator`] for an operator above 4,
/// [`Error::UnsupportedColourExtension`] where the colour extension is used.
fn read_region_segment_info(reader: &mut SegmentReader<'_>) -> Result<RegionSegmentInfo, Error> {
    let width = reader.read_u32().ok_or(Error::Truncated)?;
    let height = reader.read_u32().ok_or(Error::Truncated)?;
    let x_location = read_region_location(reader)?;
    let y_location = read_region_location(reader)?;

    let flags = reader.read_byte().ok_or(Error::Truncated)?;
    let combination_operator = CombinationOperator::from_value(flags)?;

    if flags & 0x08 != 0 {
        return Err(Error::UnsupportedColourExtension);
    }

    Ok(RegionSegmentInfo {
        width,
        height,
        x_location,
        y_location,
        combination_operator,
    })
}

/// A region's location, unsigned (section 7.4.1.3 and 7.4.1.4).
fn read_region_location(reader: &mut SegmentReader<'_>) -> Result<i32, Error> {
    let location = reader.read_u32().ok_or(Error::Truncated)?;

    // Pages are at most 2^22 pixels wide and high, so a location past
    // `i32` lies outside every page, as `i32::MAX` does.
    Ok(i32::try_from(location).unwrap_or(i32::MAX))
}

/// `size` changed by `delta`, as a height class, a symbol's width or a
/// refined instance's size is.
///
/// # Errors
///
/// [`Error::NegativeSize`] below 0, [`Error::BitmapTooLarge`] past
/// `u32::MAX`.
pub(crate) fn resized(size: u32, delta: i32) -> Result<u32, Error> {
    size.checked_add_signed(delta).ok_or(if delta < 0 {
        Error::NegativeSize
    } else {
        Error::BitmapTooLarge
    })
}

#[cfg(test)]
mod tests {
    use super::{AdaptivePixel, RefinementConfig, RefinementTemplate, ceil_log2, resized};
    use crate::error::Error;
    use crate::segment_reader::SegmentReader;

    /// Verifies: REQ-PDF-25. Technique: boundary value analysis (a delta
    /// to 0, to -1, to `u32::MAX` and past it). Oracle: specification (a
    /// size below 0 is malformed data, named so, never called too large).
    #[test]
    fn a_size_delta_below_0_is_refused_as_negative_and_past_u32_as_too_large() {
        assert_eq!(resized(5, -5), Ok(0));
        assert_eq!(resized(5, -6), Err(Error::NegativeSize));
        assert_eq!(resized(0, i32::MIN), Err(Error::NegativeSize));
        assert_eq!(resized(u32::MAX - 1, 1), Ok(u32::MAX));
        assert_eq!(resized(u32::MAX, 1), Err(Error::BitmapTooLarge));
        assert_eq!(
            Error::NegativeSize.to_string(),
            "a size delta makes a width or height less than 0"
        );
    }

    /// Verifies: REQ-PDF-25. Technique: boundary value analysis (the
    /// refinement's first adaptive pixel just left of the pixel, on it,
    /// just right of it, a row below, and the second anywhere in the
    /// reference). Oracle: specification and jbig2dec 0.20 ("adaptive
    /// template pixel is out of field"): the first lies in the region
    /// decoded, so only a place decoded before the pixel is read; the
    /// second lies in the reference, decoded whole, and may lie anywhere.
    #[test]
    fn a_refinement_s_first_adaptive_pixel_lies_where_the_region_is_decoded() {
        let read = |bytes: [u8; 4]| {
            RefinementConfig::read(
                &mut SegmentReader::new(&bytes),
                RefinementTemplate::Template0,
            )
            .map(|config| config.adaptive_pixels)
        };
        assert_eq!(
            read([0xFF, 0x00, 0x7F, 0x7F]),
            Ok([
                AdaptivePixel { x: -1, y: 0 },
                AdaptivePixel { x: 127, y: 127 }
            ])
        );
        assert_eq!(
            read([0x7F, 0xFF, 0x00, 0x00]),
            Ok([
                AdaptivePixel { x: 127, y: -1 },
                AdaptivePixel { x: 0, y: 0 }
            ])
        );
        for first in [[0x00, 0x00], [0x01, 0x00], [0x83, 0x10]] {
            assert_eq!(
                read([first[0], first[1], 0, 0]),
                Err(Error::AdaptivePixel),
                "{first:?}"
            );
        }
        let truncated = RefinementConfig::read(
            &mut SegmentReader::new(&[0xFF, 0xFF, 0x00]),
            RefinementTemplate::Template0,
        );
        assert_eq!(truncated.err(), Some(Error::Truncated));
    }

    /// Verifies: REQ-PDF-20. Technique: boundary. Oracle: specification.
    /// (The bits of SBSYMCODELEN and HBPP, T.88 sections 6.4.5 and
    /// 6.6.5: ceil(log2(n)) at 0, 1, 2, 3, a power of two and past it.)
    #[test]
    fn the_code_length_of_n_things_is_the_ceiling_of_their_logarithm() {
        for (n, bits) in [
            (0, 0),
            (1, 0),
            (2, 1),
            (3, 2),
            (1024, 10),
            (1025, 11),
            (u32::MAX, 32),
        ] {
            assert_eq!(ceil_log2(n), bits, "{n}");
        }
    }
}
