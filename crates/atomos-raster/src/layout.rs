// SPDX-License-Identifier: Apache-2.0

//! How a raster's samples lie in its planes: their kind ([`Sample`]), the
//! meaning of an alpha among them ([`Alpha`]), and the planes' order of
//! channels ([`Layout`]) -- interleaved in one plane, or Y', Cb and Cr in
//! planes of their own with the chroma subsampled and sited.

use std::fmt;

use crate::code_points::{ChromaLocation, Subsampling};
use crate::raster::Refused;

/// The bits of a sixteen-bit sample that carry its code: 9 to 16, the code
/// in the low bits, as FFmpeg's planar formats of more than eight bits hold
/// it (`yuv420p10le`: a 10-bit code from nought to 1023).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Significant(u8);

impl Significant {
    /// The fewest: a sample of eight bits or fewer is a [`Sample::U8`].
    pub const FEWEST: u8 = 9;

    /// The most: the whole sample.
    pub const MOST: u8 = 16;

    /// Every bit of the sample.
    pub const WHOLE: Self = Self(Self::MOST);

    /// `bits` significant bits.
    ///
    /// # Errors
    ///
    /// [`Refused::Significant`] outside [`Significant::FEWEST`] to
    /// [`Significant::MOST`].
    pub fn new(bits: u8) -> Result<Self, Refused> {
        if (Self::FEWEST..=Self::MOST).contains(&bits) {
            Ok(Self(bits))
        } else {
            Err(Refused::Significant { bits })
        }
    }

    /// The bits.
    #[must_use]
    pub fn bits(self) -> u8 {
        self.0
    }
}

/// The kind of a sample, each little-endian where it has more than one
/// byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Sample {
    /// An unsigned integer of eight bits.
    U8,
    /// An unsigned integer of sixteen bits, of which the low ones carry
    /// its code.
    U16(Significant),
    /// An IEEE 754 binary16 float.
    F16,
    /// An IEEE 754 binary32 float.
    F32,
}

impl Sample {
    /// A sixteen-bit sample of every bit.
    pub const U16_WHOLE: Self = Self::U16(Significant::WHOLE);

    /// The bytes of a sample.
    #[must_use]
    pub fn bytes(self) -> usize {
        match self {
            Self::U8 => 1,
            Self::U16(_) | Self::F16 => 2,
            Self::F32 => 4,
        }
    }

    /// The bits that carry its value: eight, the significant ones of a
    /// sixteen-bit integer, or the float's width.
    #[must_use]
    pub fn bits(self) -> u8 {
        match self {
            Self::U8 => 8,
            Self::U16(significant) => significant.bits(),
            Self::F16 => 16,
            Self::F32 => 32,
        }
    }

    /// Whether it is a float.
    #[must_use]
    pub fn float(self) -> bool {
        matches!(self, Self::F16 | Self::F32)
    }
}

impl fmt::Display for Sample {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::U8 => formatter.write_str("8-bit integers"),
            Self::U16(significant) => write!(
                formatter,
                "16-bit integers of {} significant bits",
                significant.bits()
            ),
            Self::F16 => formatter.write_str("16-bit floats"),
            Self::F32 => formatter.write_str("32-bit floats"),
        }
    }
}

/// What a raster's alpha is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alpha {
    /// It has none: every pixel is opaque.
    None,
    /// Its colours are as they would be opaque, the alpha beside them.
    Straight,
    /// Its colours are multiplied by their alpha.
    Premultiplied,
}

/// The colourants of an n-colourant layout: a PDF `DeviceN` or
/// `Separation` image's samples, 1 to 32 of them, each one ink's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Colourants(u8);

impl Colourants {
    /// The most colourants: PDF's limit for a `DeviceN` space (ISO 32000-2,
    /// Annex C, table C.1).
    pub const MOST: u8 = 32;

    /// `count` colourants.
    ///
    /// # Errors
    ///
    /// [`Refused::Colourants`] outside 1 to [`Colourants::MOST`].
    pub fn new(count: u8) -> Result<Self, Refused> {
        if (1..=Self::MOST).contains(&count) {
            Ok(Self(count))
        } else {
            Err(Refused::Colourants { count })
        }
    }

    /// How many.
    #[must_use]
    pub fn count(self) -> u8 {
        self.0
    }
}

/// The channels of an interleaved pixel, in their order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Channels {
    /// Grey.
    Grey,
    /// Grey and alpha.
    GreyAlpha,
    /// Red, green and blue.
    Rgb,
    /// Blue, green and red.
    Bgr,
    /// Red, green, blue and alpha.
    Rgba,
    /// Blue, green, red and alpha.
    Bgra,
    /// Alpha, red, green and blue.
    Argb,
    /// Alpha, blue, green and red.
    Abgr,
    /// Cyan, magenta, yellow and black: a page's process colours, never a
    /// picture decoder's for the screen, which answers grey or RGB.
    Cmyk,
    /// A page's own colourants, each one ink's.
    Colourants(Colourants),
}

impl Channels {
    /// Every order of grey and colour, with alpha or without.
    pub const ORDERS: [Self; 8] = [
        Self::Grey,
        Self::GreyAlpha,
        Self::Rgb,
        Self::Bgr,
        Self::Rgba,
        Self::Bgra,
        Self::Argb,
        Self::Abgr,
    ];

    /// The samples of a pixel.
    #[must_use]
    pub fn count(self) -> usize {
        match self {
            Self::Grey => 1,
            Self::GreyAlpha => 2,
            Self::Rgb | Self::Bgr => 3,
            Self::Rgba | Self::Bgra | Self::Argb | Self::Abgr | Self::Cmyk => 4,
            Self::Colourants(colourants) => usize::from(colourants.count()),
        }
    }

    /// Where its alpha is among its samples, where it has one.
    #[must_use]
    pub fn alpha(self) -> Option<usize> {
        match self {
            Self::GreyAlpha => Some(1),
            Self::Rgba | Self::Bgra => Some(3),
            Self::Argb | Self::Abgr => Some(0),
            _ => None,
        }
    }

    /// Where red, green and blue are among its samples -- grey's one
    /// sample three times -- for grey and colour; none for inks.
    #[must_use]
    pub fn colour(self) -> Option<[usize; 3]> {
        match self {
            Self::Grey | Self::GreyAlpha => Some([0; 3]),
            Self::Rgb | Self::Rgba => Some([0, 1, 2]),
            Self::Bgr | Self::Bgra => Some([2, 1, 0]),
            Self::Argb => Some([1, 2, 3]),
            Self::Abgr => Some([3, 2, 1]),
            Self::Cmyk | Self::Colourants(_) => None,
        }
    }

    /// Whether its colour is one channel of grey.
    #[must_use]
    pub fn grey(self) -> bool {
        matches!(self, Self::Grey | Self::GreyAlpha)
    }
}

impl fmt::Display for Channels {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Grey => formatter.write_str("grey"),
            Self::GreyAlpha => formatter.write_str("grey and alpha"),
            Self::Rgb => formatter.write_str("RGB"),
            Self::Bgr => formatter.write_str("BGR"),
            Self::Rgba => formatter.write_str("RGBA"),
            Self::Bgra => formatter.write_str("BGRA"),
            Self::Argb => formatter.write_str("ARGB"),
            Self::Abgr => formatter.write_str("ABGR"),
            Self::Cmyk => formatter.write_str("CMYK"),
            Self::Colourants(colourants) => write!(formatter, "{} colourants", colourants.count()),
        }
    }
}

/// Y', Cb and Cr in planes of their own -- or G', B' and R' by the identity
/// matrix -- an alpha plane after them where there is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Planar {
    /// How the chroma planes are subsampled.
    pub subsampling: Subsampling,
    /// Where a chroma sample lies among the luma samples it spans.
    pub siting: ChromaLocation,
    /// Whether a fourth plane, as large as the luma's, holds the alpha.
    pub alpha: bool,
}

/// How a raster's samples lie in its planes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Layout {
    /// One plane, each pixel's channels side by side in their order.
    Interleaved(Channels),
    /// Three or four planes of one channel each.
    Planar(Planar),
}

impl Layout {
    /// The planes it lays its samples in: one interleaved, three or four
    /// planar.
    #[must_use]
    pub fn planes(self) -> usize {
        match self {
            Self::Interleaved(_) => 1,
            Self::Planar(planar) => 3 + usize::from(planar.alpha),
        }
    }

    /// Whether it carries an alpha.
    #[must_use]
    pub fn has_alpha(self) -> bool {
        match self {
            Self::Interleaved(channels) => channels.alpha().is_some(),
            Self::Planar(planar) => planar.alpha,
        }
    }

    /// The samples across and the rows of the plane `plane` of a raster of
    /// `width` by `height` pixels: an interleaved plane's samples are its
    /// pixels' channels, a chroma plane is [`Subsampling::chroma_size`].
    #[must_use]
    pub fn plane_size(self, plane: usize, width: usize, height: usize) -> [usize; 2] {
        match self {
            Self::Interleaved(channels) => [width.saturating_mul(channels.count()), height],
            Self::Planar(planar) if plane == 1 || plane == 2 => {
                planar.subsampling.chroma_size(width, height)
            }
            Self::Planar(_) => [width, height],
        }
    }
}

impl fmt::Display for Layout {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Interleaved(channels) => write!(formatter, "interleaved {channels}"),
            Self::Planar(planar) => write!(
                formatter,
                "planar Y'CbCr{} at {}",
                if planar.alpha { " and alpha" } else { "" },
                planar.subsampling.word()
            ),
        }
    }
}
