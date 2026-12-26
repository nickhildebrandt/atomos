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
use crate::reader::Reader;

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
    /// [`Error::Truncated`] when the data ends in them.
    fn read(reader: &mut Reader<'_>, template: RefinementTemplate) -> Result<Self, Error> {
        let mut adaptive_pixels = [AdaptivePixel::default(); 2];

        if template == RefinementTemplate::Template0 {
            for pixel in &mut adaptive_pixels {
                let x = signed(reader.read_byte().ok_or(Error::Truncated)?);
                let y = signed(reader.read_byte().ok_or(Error::Truncated)?);
                *pixel = AdaptivePixel { x: i16::from(x), y };
            }
        }

        Ok(Self {
            template,
            adaptive_pixels,
        })
    }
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
/// [`Error::ColourExtension`] where the colour extension is used.
fn read_region_segment_info(reader: &mut Reader<'_>) -> Result<RegionSegmentInfo, Error> {
    let width = reader.read_u32().ok_or(Error::Truncated)?;
    let height = reader.read_u32().ok_or(Error::Truncated)?;
    let x_location = read_region_location(reader)?;
    let y_location = read_region_location(reader)?;

    let flags = reader.read_byte().ok_or(Error::Truncated)?;
    let combination_operator = CombinationOperator::from_value(flags)?;

    if flags & 0x08 != 0 {
        return Err(Error::ColourExtension);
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
fn read_region_location(reader: &mut Reader<'_>) -> Result<i32, Error> {
    let location = reader.read_u32().ok_or(Error::Truncated)?;

    // Pages are at most 2^22 pixels wide and high, so a location past
    // `i32` lies outside every page, as `i32::MAX` does.
    Ok(i32::try_from(location).unwrap_or(i32::MAX))
}

#[cfg(test)]
mod tests {
    use super::ceil_log2;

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
