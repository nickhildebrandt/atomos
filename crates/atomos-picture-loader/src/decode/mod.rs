// SPDX-License-Identifier: GPL-3.0-or-later

//! A picture decoded by the memory-safe decoders glycin uses (decisions
//! 0235 and 0247): JPEG by `zune-jpeg` through `atomos-jpeg`, the one
//! JPEG decoder, at the smallest scale of its inverse DCT that holds the
//! frame, and PNG by `png`, whole.
//!
//! Each decoder reads the picture's header first, and a picture that
//! declares a side longer than `LONGEST_SIDE` or more pixels than
//! `MOST_PIXELS` is refused before its pixels are allocated ([`bounded`]).
//! A picture the decoder refuses -- one cut short among them -- is
//! corrupt: shown in part it would be a picture the file is not. A JPEG
//! whose decode the helper's budget of bytes refuses holds too many
//! pixels.
//!
//! A picture's profile is gathered through the one door of an embedded
//! profile (`atomos_colour::Embedded`), never by the decoder: a JPEG's
//! `APP2` pieces joined, a PNG's `iCCP` inflated, each only up to the
//! bound of a profile's bytes. A profile past it is dropped and said
//! ([`Description::Dropped`]): an ancillary part's fault drops the part,
//! never the picture.

mod jpeg;
mod png;

use atomos_colour::Embedded;
use atomos_picture::protocol::{Dropped, Format, LONGEST_SIDE, MOST_PIXELS, MemoryFormat, Refusal};

/// A picture's pixels: rows packed, each `width` pixels of `memory`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raster {
    /// Its width.
    pub width: u32,
    /// Its height.
    pub height: u32,
    /// How its pixels lie.
    pub memory: MemoryFormat,
    /// Its rows, top to bottom; sixteen-bit samples little-endian.
    pub pixels: Vec<u8>,
}

/// How a file says the colours of its pixels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Description {
    /// It says nothing: sRGB, as the web and every viewer take it.
    Unmanaged,
    /// An ICC profile: a JPEG's `APP2` segments, a PNG's `iCCP`, gathered
    /// through the profile's one door within its bound.
    Icc(Embedded),
    /// A profile the file carries, dropped before it was gathered whole --
    /// past its bound --: the picture is taken as sRGB, and why is said.
    Dropped(Dropped),
    /// Coding-independent code points (ITU-T H.273): a PNG's `cICP`, which
    /// takes precedence over its profile -- primaries, transfer, matrix
    /// and the full-range flag.
    Cicp([u8; 4]),
}

/// A picture decoded: its pixels, the size it is stored at, how its
/// colours are described, and whether it is animated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    /// The pixels.
    pub raster: Raster,
    /// The width the picture is stored at.
    pub stored_width: u32,
    /// The height it is stored at.
    pub stored_height: u32,
    /// How the file describes its colours.
    pub description: Description,
    /// Whether the picture is animated -- a PNG's `acTL`, its frames
    /// beside the default picture decoded --, which no save keeps.
    pub animated: bool,
}

/// `bytes`, a picture of `format`, decoded for a frame fitted into
/// `within`, either way round: a JPEG at the smallest scale of its inverse
/// DCT that holds the frame shown upright or turned, any other picture --
/// and any picture where no box is given -- at its stored size.
///
/// # Errors
///
/// [`Refusal::TooManyPixels`] for a picture beyond the bounds, before its
/// pixels are allocated; [`Refusal::Corrupt`] for one the decoder refuses.
pub fn decode(
    format: Format,
    bytes: &[u8],
    within: Option<(u32, u32)>,
) -> Result<Decoded, Refusal> {
    match format {
        Format::Jpeg => jpeg::decode(bytes, within),
        Format::Png => png::decode(bytes),
    }
}

/// A picture of `width` by `height` held to the bounds: each side 1 to
/// `LONGEST_SIDE`, at most `MOST_PIXELS` in all.
///
/// # Errors
///
/// [`Refusal::TooManyPixels`] outside them.
pub fn bounded(width: u32, height: u32) -> Result<(), Refusal> {
    let side = |length: u32| (1..=LONGEST_SIDE).contains(&length);
    if side(width) && side(height) && u64::from(width) * u64::from(height) <= MOST_PIXELS {
        Ok(())
    } else {
        Err(Refusal::TooManyPixels)
    }
}
