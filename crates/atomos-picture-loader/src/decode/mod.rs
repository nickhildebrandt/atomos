// SPDX-License-Identifier: GPL-3.0-or-later

//! A picture decoded by the memory-safe decoders glycin uses (decisions
//! 0235 and 0247): JPEG by `zune-jpeg` through `atomos-jpeg`, the one
//! JPEG decoder, at the smallest scale of its inverse DCT that holds the
//! frame, and PNG by `png`, whole.
//!
//! Each decoder reads the picture's header first, and a picture that
//! declares a side longer than `LONGEST_SIDE`, or more pixels than
//! `MOST_PIXELS`, is refused by the bound it met, with the sides it
//! declares, before its pixels are allocated ([`bounded`]). A picture the
//! decoder refuses -- one cut short among them -- is corrupt: shown in
//! part it would be a picture the file is not. A request that bounds its
//! decode ([`Holding`]) has a picture that would hold more refused by its
//! count at the same place: from its header and its gathered profile,
//! before its pixels are allocated and before the profile is read. A
//! picture whose decode the decoder's budget of bytes refuses holds too
//! many pixels: with its sides where its header was read, without them
//! where the decode stopped before.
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
use atomos_picture::protocol::{
    self, Colour, Dropped, Format, LONGEST_SIDE, MOST_PIXELS, MemoryFormat, Refusal, Request,
    Sides, Size,
};

use crate::colour;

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

/// What a request lets its decode hold (attack-r30-1): the box the frame
/// is fitted into, either way round, where one is asked for; the colour
/// asked for; and the most bytes, where the request bounds them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Holding {
    /// The box, where one is asked for.
    pub within: Option<(u32, u32)>,
    /// The colour asked for.
    pub colour: Colour,
    /// The most bytes, where the request bounds them.
    pub most: Option<u64>,
}

impl Holding {
    /// What `request` lets its decode hold.
    #[must_use]
    pub fn of(request: Request) -> Self {
        Self {
            within: match request.size() {
                Size::Fitted { width, height } => Some((width, height)),
                Size::Whole => None,
            },
            colour: request.colour(),
            most: request.most_bytes(),
        }
    }

    /// The bytes the frame of a picture stored at `stored`, decoded at
    /// `decoded` in pixels of `memory` that `description` describes, holds
    /// at once as the helper makes it: the decoded pixels; their colours
    /// converted beside them -- at the decoded size where the conversion
    /// comes before the resize, at the frame's where it comes after
    /// ([`colour::srgb_transfer`]) --; the frame resized, where the box
    /// asks for another size, at the larger of its two ways round; and an
    /// embedded profile's bytes as its door gathered them (attack-r74-1).
    /// A profile is not read to count it: where one is embedded, the
    /// conversion is counted as made, into the widest memory
    /// ([`colour::widest`]) at the larger of the decoded size and the
    /// frame's, so that the count judges before a byte of the profile is
    /// parsed. The decoders' own working memory, a stripe of the
    /// conversion and the resize's bands are beside it.
    #[must_use]
    pub fn held(
        &self,
        stored: Sides,
        decoded: (u32, u32),
        memory: MemoryFormat,
        description: &Description,
    ) -> u64 {
        let bytes = |(width, height): (u32, u32), memory: MemoryFormat| {
            (u64::from(width) * u64::from(height)).saturating_mul(memory.pixel_bytes() as u64)
        };
        let frame = self.within.map(|(width, height)| {
            let along = protocol::fitted(stored.width, stored.height, width, height);
            let across = protocol::fitted(stored.width, stored.height, height, width);
            if bytes(along, memory) >= bytes(across, memory) {
                along
            } else {
                across
            }
        });
        let embedded = match description {
            Description::Icc(embedded) => Some(embedded.bytes().len() as u64),
            Description::Unmanaged | Description::Dropped(_) | Description::Cicp(_) => None,
        };
        let into = if embedded.is_some() {
            colour::widest(memory)
        } else {
            colour::conversion(description, memory, self.colour)
        };
        let resized = frame
            .filter(|&frame| frame != decoded)
            .map_or(0, |frame| bytes(frame, into.unwrap_or(memory)));
        let converted = into.map_or(0, |into| {
            let at = match frame {
                Some(frame) if embedded.is_some() => {
                    if bytes(frame, into) > bytes(decoded, into) {
                        frame
                    } else {
                        decoded
                    }
                }
                Some(frame) if colour::srgb_transfer(description, memory) => frame,
                Some(_) | None => decoded,
            };
            bytes(at, into)
        });
        bytes(decoded, memory)
            .saturating_add(converted)
            .saturating_add(resized)
            .saturating_add(embedded.unwrap_or(0))
    }

    /// A picture stored at `stored`, decoded at `decoded` in pixels of
    /// `memory` that `description` describes, held to the most bytes the
    /// request lets its decode hold ([`Self::held`]), where it bounds them.
    ///
    /// # Errors
    ///
    /// [`Refusal::TooManyPixels`] with the stored sides past them.
    pub fn bounded(
        &self,
        stored: Sides,
        decoded: (u32, u32),
        memory: MemoryFormat,
        description: &Description,
    ) -> Result<(), Refusal> {
        match self.most {
            Some(most) if self.held(stored, decoded, memory, description) > most => {
                Err(Refusal::TooManyPixels(Some(stored)))
            }
            _ => Ok(()),
        }
    }
}

/// `bytes`, a picture of `format`, decoded for a frame fitted into
/// `within`, either way round, with no bound but the helper's own
/// ([`decode_held`]).
///
/// # Errors
///
/// As [`decode_held`]'s.
pub fn decode(
    format: Format,
    bytes: &[u8],
    within: Option<(u32, u32)>,
) -> Result<Decoded, Refusal> {
    decode_held(
        format,
        bytes,
        &Holding {
            within,
            colour: Colour::Native,
            most: None,
        },
    )
}

/// `bytes`, a picture of `format`, decoded as `holding` lets it: for a
/// frame fitted into its box, either way round -- a JPEG at the smallest
/// scale of its inverse DCT that holds the frame shown upright or turned,
/// any other picture, and any picture where no box is given, at its stored
/// size --, within the most bytes it lets the decode hold.
///
/// # Errors
///
/// [`Refusal::SideTooLong`] and [`Refusal::TooManyPixels`] for a picture
/// beyond the bounds or past the bytes `holding` lets it hold, before its
/// pixels are allocated, and the latter for one whose decode its budget
/// refuses; [`Refusal::Corrupt`] for one the decoder refuses.
pub fn decode_held(format: Format, bytes: &[u8], holding: &Holding) -> Result<Decoded, Refusal> {
    match format {
        Format::Jpeg => jpeg::decode(bytes, holding),
        Format::Png => png::decode(bytes, holding),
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
