// SPDX-License-Identifier: GPL-3.0-or-later

//! A picture decoded by the memory-safe decoders glycin uses (decisions
//! 0235 and 0247): JPEG by `zune-jpeg` through `atomos-jpeg`, the one
//! JPEG decoder, at the smallest scale of its inverse DCT whose region
//! holds the frame asked for, and PNG by `png`, whole; each into an
//! `atomos-raster` raster, the one description of pixels in memory
//! (decision 0421 point 1), the region asked for cut from it.
//!
//! Each decoder reads the picture's header first, and a picture that
//! declares a side longer than `LONGEST_SIDE` or more pixels than
//! `MOST_PIXELS` is refused before its pixels are allocated ([`bounded`]),
//! as is a region that does not lie within it. A picture the decoder
//! refuses -- one cut short among them -- is corrupt: shown in part it
//! would be a picture the file is not. A JPEG whose decode the helper's
//! budget of bytes refuses holds too many pixels.

mod jpeg;
mod png;

use atomos_picture::protocol::{self, Format, Refusal};
use atomos_raster::{Colour, ColourPrimaries, Raster, Region, TransferCharacteristics};

/// What a decode is asked for: the region of the picture, all of it where
/// none is named, and the box its frame fills, either way round, where one
/// is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wanted {
    /// The region, in the orientation the picture is stored in.
    pub region: Option<Region>,
    /// The box's width and height, in the orientation it is shown in.
    pub within: Option<(u32, u32)>,
    /// Whether the decoder's planes are asked for, as it makes them,
    /// rather than finished pixels.
    pub planes: bool,
}

/// A picture decoded: its region's pixels at the codec's reduction, the
/// size it is stored at, its ICC profile where its colour is only that,
/// and whether it is animated.
#[derive(Debug, Clone, PartialEq)]
pub struct Decoded {
    /// The region's pixels, their colour as the file says it by code
    /// points -- a PNG's `cICP` -- or sRGB's where it says nothing or only
    /// by a profile.
    pub raster: Raster<'static>,
    /// The width the picture is stored at.
    pub stored_width: u32,
    /// The height it is stored at.
    pub stored_height: u32,
    /// The region of the stored picture the raster is of.
    pub region: Region,
    /// The denominator of the scale it was decoded at.
    pub reduction: u8,
    /// The picture's ICC profile -- a JPEG's `APP2` segments, a PNG's
    /// `iCCP` -- where it has one and no code points, which take precedence
    /// over it.
    pub profile: Option<Vec<u8>>,
    /// Whether the picture is animated -- a PNG's `acTL`, its frames
    /// beside the default picture decoded --, which no save keeps.
    pub animated: bool,
}

/// `bytes`, a picture of `format`, decoded as `wanted` asks: at the
/// smallest of the codec's scales whose region holds the frame's fit of
/// the region into the box either way round -- a JPEG's eighth, quarter or
/// half -- the picture's own where none does, no box is given or the
/// codec has no other.
///
/// # Errors
///
/// [`Refusal::TooManyPixels`] for a picture beyond the bounds, before its
/// pixels are allocated; [`Refusal::Region`] for a region not within it;
/// [`Refusal::Corrupt`] for one the decoder refuses.
pub fn decode(format: Format, bytes: &[u8], wanted: Wanted) -> Result<Decoded, Refusal> {
    match format {
        Format::Jpeg => jpeg::decode(bytes, wanted),
        Format::Png => png::decode(bytes, wanted),
    }
}

/// A picture of `width` by `height` held to the bounds: each side 1 to
/// `LONGEST_SIDE`, at most `MOST_PIXELS` in all.
///
/// # Errors
///
/// [`Refusal::TooManyPixels`] outside them.
pub fn bounded(width: u32, height: u32) -> Result<(), Refusal> {
    if atomos_raster::bounded(width, height) {
        Ok(())
    } else {
        Err(Refusal::TooManyPixels)
    }
}

/// The region `wanted` names of a picture of `width` by `height`: all of
/// it where none is named.
///
/// # Errors
///
/// [`Refusal::Region`] for a region not within the picture.
pub fn region(wanted: Wanted, width: u32, height: u32) -> Result<Region, Refusal> {
    let region = wanted
        .region
        .unwrap_or_else(|| Region::whole(width, height));
    if region.within(width, height) {
        Ok(region)
    } else {
        Err(Refusal::Region)
    }
}

/// The largest of `reductions` -- the codec's, largest first -- at which
/// `region` holds the least frame that fills the box of `wanted` either
/// way round: the region's own sides divided by it, not the reduced
/// pixels it touches, which a region off the reduction's grid has one
/// more of; one where no box is given or none holds it.
#[must_use]
pub fn reduction(region: Region, wanted: Wanted, reductions: &[u8]) -> u8 {
    let Some((box_width, box_height)) = wanted.within else {
        return 1;
    };
    let (least_width, least_height) =
        protocol::least(region.width, region.height, box_width, box_height);
    reductions
        .iter()
        .copied()
        .find(|&reduction| {
            let reduction = u64::from(reduction);
            u64::from(region.width) >= u64::from(least_width) * reduction
                && u64::from(region.height) >= u64::from(least_height) * reduction
        })
        .unwrap_or(1)
}

/// The pixels of `region` of `raster`, a picture decoded at one in
/// `reduction`, packed: the raster itself where the region is all of it.
///
/// # Errors
///
/// [`Refusal::Corrupt`] where the decoder's raster is not the size its
/// reduction makes, which a decoder's never is not.
pub fn cut(
    raster: Raster<'static>,
    region: Region,
    reduction: u8,
) -> Result<Raster<'static>, Refusal> {
    let (x, y) = protocol::reduced_origin(region, reduction);
    let (width, height) = protocol::reduced(region, reduction);
    let wanted = Region {
        x,
        y,
        width,
        height,
    };
    if wanted == Region::whole(raster.width(), raster.height()) {
        return Ok(raster);
    }
    raster
        .region(wanted)
        .map(|cut| cut.packed_owned())
        .map_err(|_| Refusal::Corrupt)
}

/// The colour of code points a file states -- a PNG's `cICP`, in its
/// order -- as a raster of grey or RGB samples carries it: the code points
/// where they read, name the identity matrix, and specify the primaries
/// and the transfer; sRGB's otherwise, as every viewer takes a picture
/// whose description does not hold.
#[must_use]
pub fn stated(codes: [u8; 4]) -> Colour {
    match atomos_raster::CodePoints::from_codes(codes) {
        Ok(points)
            if points.matrix == atomos_raster::MatrixCoefficients::Identity
                && points.primaries != ColourPrimaries::Unspecified
                && points.transfer != TransferCharacteristics::Unspecified =>
        {
            Colour::CodePoints(points)
        }
        _ => Colour::SRGB,
    }
}
