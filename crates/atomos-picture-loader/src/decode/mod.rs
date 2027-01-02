// SPDX-License-Identifier: GPL-3.0-or-later

//! A picture decoded by the memory-safe decoders glycin uses (decisions
//! 0235 and 0247): JPEG by `zune-jpeg` through `atomos-jpeg`, the one
//! JPEG decoder, at the smallest scale of its inverse DCT whose region
//! holds the frame asked for, and PNG by `png`, whole; each into an
//! `atomos-raster` raster, the one description of pixels in memory
//! (decision 0421 point 1), the region asked for cut from it.
//!
//! Each decoder reads the picture's header first, and a picture that
//! declares a side longer than `LONGEST_SIDE`, or more pixels than
//! `MOST_PIXELS`, is refused by the bound it met, with the sides it
//! declares, before its pixels are allocated ([`bounded`]), as is a region
//! that does not lie within it. A picture the decoder refuses -- one cut
//! short among them -- is corrupt: shown in part it would be a picture the
//! file is not. A request that bounds its decode ([`Wanted::most`]) has a
//! picture that would hold more refused by its count at the same place:
//! from its header and its gathered profile, before its pixels are
//! allocated and before the profile is read ([`Wanted::bounded`]). A
//! picture whose decode the decoder's budget of bytes refuses holds too
//! many pixels: with its sides where its header was read, without them
//! where the decode stopped before.
//!
//! A picture's profile is gathered through the one door of an embedded
//! profile (`atomos_colour::Embedded`), never by the decoder: a JPEG's
//! `APP2` pieces joined, a PNG's `iCCP` inflated, each only up to the
//! bound of a profile's bytes. A profile past it is dropped and said
//! ([`Decoded::dropped`]): an ancillary part's fault drops the part,
//! never the picture.

mod jpeg;
mod png;

use atomos_colour::Embedded;
use atomos_picture::protocol::{self, Dropped, Format, Pixels, Refusal, Request, Sides, Size};
use atomos_raster::{
    Channels, Colour, ColourPrimaries, LONGEST_SIDE, MOST_PIXELS, Raster, Region, Sample,
    TransferCharacteristics,
};

/// What a decode is asked for: the region of the picture, all of it where
/// none is named; the box its frame fills, either way round, where one is;
/// the pixels asked for; and the most bytes the decode may hold, where the
/// request bounds them (attack-r30-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wanted {
    /// The region, in the orientation the picture is stored in.
    pub region: Option<Region>,
    /// The box's width and height, in the orientation it is shown in.
    pub within: Option<(u32, u32)>,
    /// The pixels asked for: finished, in a colour, or the decoder's
    /// planes as it makes them.
    pub pixels: Pixels,
    /// The most bytes, where the request bounds them.
    pub most: Option<u64>,
}

impl Wanted {
    /// What `request` asks of its decode.
    #[must_use]
    pub fn of(request: Request) -> Self {
        Self {
            region: request.region(),
            within: match request.size() {
                Size::Fitted { width, height } => Some((width, height)),
                Size::Whole => None,
            },
            pixels: request.pixels(),
            most: request.most_bytes(),
        }
    }

    /// Whether the decoder's planes are asked for, rather than finished
    /// pixels.
    #[must_use]
    pub fn planes(&self) -> bool {
        self.pixels == Pixels::Planes
    }

    /// The bytes a frame of `region` at one in `reduction` of a picture
    /// decoded at `decoded`, its pixels of `channels` and `sample` in
    /// `colour`, holds at once as the helper makes it: the decoded pixels;
    /// the region cut from them, where it is not all of them; their colours
    /// converted beside them, where a conversion may be made
    /// ([`crate::colour::kept`] says where none is), at the frame's size
    /// -- RGB, its alpha where it has one, of sixteen bits a sample where
    /// the pixels are or the space they are converted into is BT.2020's,
    /// of eight otherwise, as the conversion makes them; and an embedded
    /// profile's bytes as its door gathered them (attack-r74-1). A profile
    /// is not read to count it: where one is embedded, the conversion is
    /// counted as made into the widest pixels, sixteen bits a sample, so
    /// that the count judges before a byte of the profile is parsed. The
    /// decoders' own working memory and a stripe of the conversion are
    /// beside it.
    #[must_use]
    pub fn held(
        &self,
        decoded: (u32, u32),
        frame: (u32, u32),
        (channels, sample): (Channels, Sample),
        colour: &Colour,
        profile: Option<&Embedded>,
    ) -> u64 {
        let bytes = |(width, height): (u32, u32), pixel: usize| {
            (u64::from(width) * u64::from(height)).saturating_mul(pixel as u64)
        };
        let pixel = channels.count() * sample.bytes();
        let cut = if frame == decoded {
            0
        } else {
            bytes(frame, pixel)
        };
        let converted = if profile.is_none() && crate::colour::kept(colour, self.pixels) {
            0
        } else {
            // A picture of code points not kept is converted into BT.2020's
            // primaries where it is asked in its own space, else into the
            // space asked for.
            let sixteen = profile.is_some()
                || sample != Sample::U8
                || match self.pixels {
                    Pixels::Finished(protocol::Colour::Into(points)) => {
                        points.primaries == ColourPrimaries::Bt2020
                    }
                    Pixels::Finished(protocol::Colour::Native) | Pixels::Planes => true,
                };
            let rgb = if channels.alpha().is_some() { 4 } else { 3 };
            bytes(frame, rgb * if sixteen { 2 } else { 1 })
        };
        let embedded = profile.map_or(0, |profile| profile.bytes().len() as u64);
        bytes(decoded, pixel)
            .saturating_add(cut)
            .saturating_add(converted)
            .saturating_add(embedded)
    }

    /// A picture stored at `stored`, whose frame [`Self::held`] counts,
    /// held to the most bytes the request lets its decode hold, where it
    /// bounds them.
    ///
    /// # Errors
    ///
    /// [`Refusal::TooManyPixels`] with the stored sides past them.
    pub fn bounded(
        &self,
        stored: Sides,
        decoded: (u32, u32),
        frame: (u32, u32),
        pixels: (Channels, Sample),
        colour: &Colour,
        profile: Option<&Embedded>,
    ) -> Result<(), Refusal> {
        match self.most {
            Some(most) if self.held(decoded, frame, pixels, colour, profile) > most => {
                Err(Refusal::TooManyPixels(Some(stored)))
            }
            _ => Ok(()),
        }
    }
}

/// A picture decoded: its region's pixels at the codec's reduction, the
/// size it is stored at, its ICC profile where its colour is only that,
/// what of its file was dropped, and whether it is animated.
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
    /// `iCCP`, gathered through the profile's one door within its bound --
    /// where it has one and no code points, which take precedence over it.
    pub profile: Option<Embedded>,
    /// A profile the file carries, dropped before it was gathered whole --
    /// past its bound --: the picture is taken as sRGB, and why is said.
    pub dropped: Option<Dropped>,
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
/// [`Refusal::SideTooLong`] and [`Refusal::TooManyPixels`] for a picture
/// beyond the bounds or past the bytes `wanted` lets it hold, before its
/// pixels are allocated, and the latter for one whose decode its budget
/// refuses; [`Refusal::Region`] for a region not within it;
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
/// [`Refusal::Corrupt`] for a side of nought -- a picture of no pixels;
/// [`Refusal::SideTooLong`] for a side past `LONGEST_SIDE`, and else
/// [`Refusal::TooManyPixels`] past `MOST_PIXELS`, each with the sides.
pub fn bounded(width: u32, height: u32) -> Result<(), Refusal> {
    let sides = Sides { width, height };
    if width == 0 || height == 0 {
        Err(Refusal::Corrupt)
    } else if width.max(height) > LONGEST_SIDE {
        Err(Refusal::SideTooLong(sides))
    } else if u64::from(width) * u64::from(height) > MOST_PIXELS {
        Err(Refusal::TooManyPixels(Some(sides)))
    } else {
        Ok(())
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
