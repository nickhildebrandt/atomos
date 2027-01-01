// SPDX-License-Identifier: GPL-3.0-or-later

//! A picture's colours managed in the helper, never in the program: its
//! ICC profile or code points read by the one reader of profiles,
//! `atomos-colour`, under the helper's confinement, and its pixels converted
//! into the space the image editor's colour policy asks for (the research's
//! §7.4; decision 0247). glycin reads the profile in the program, from a
//! file the program must not trust, and converts every picture into sRGB,
//! clipping a wider gamut; here the parsing is the confined helper's, and a
//! wide picture keeps its colours.
//!
//! A profile is judged by what it does, not by its name or its bytes: it is
//! the same as sRGB or Display P3 where converting a lattice of colours
//! from it into that space moves none by more than [`TOLERANCE`] -- a
//! profile a camera wrote, one an editor wrote, and the code points of a
//! PNG all say sRGB alike, in bytes that differ. Such a picture keeps its
//! pixels as they are; any other is converted, at sixteen bits so that a
//! wide space loses no step of an eight-bit source. A profile that does
//! not read, or that describes other pixels than the picture's -- a CMYK
//! profile beside RGB samples -- is no description, and the picture is
//! taken as sRGB, as every viewer takes it; one past the bound of a
//! profile's bytes, or whose tag table the reader's bounds refuse, is
//! dropped the same way and said in the frame's header ([`dropped`]).

use atomos_colour::{Kind, Layout, Profile, Unusable};
use atomos_picture::protocol::{Colour, Dropped, MemoryFormat, Refusal, Space};

use crate::decode::{Description, Raster};

/// The most a colour of the probe may move, in eight-bit steps, for a
/// profile to count as a space: the rounding of two conversions.
pub const TOLERANCE: u8 = 1;

/// The levels of each channel the probe's lattice takes: 0 to 255 in
/// steps of 51, six levels, 216 colours.
const LEVELS: [u8; 6] = [0, 51, 102, 153, 204, 255];

/// `raster`, described by `description`, in the space `colour` asks for:
/// its pixels as they are where they are in it already, converted where
/// not.
///
/// # Errors
///
/// [`Refusal::Colour`] where the conversion cannot be made.
pub fn managed(
    raster: Raster,
    description: &Description,
    colour: Colour,
) -> Result<(Raster, Space), Refusal> {
    let source = profile(description, raster.memory);
    let (space, unchanged) = planned(source.as_ref(), raster.memory, colour);
    if unchanged {
        return Ok((raster, space));
    }
    let source = source.unwrap_or_else(|| assumed(raster.memory));
    converted(&raster, &source, space).map(|raster| (raster, space))
}

/// The memory format the pixels of `memory` that `description` describes
/// are converted into for `colour` ([`managed`]): none where they are in
/// the space asked for already, so that a decode's bound counts the
/// conversion beside the pixels before either is allocated.
#[must_use]
pub fn conversion(
    description: &Description,
    memory: MemoryFormat,
    colour: Colour,
) -> Option<MemoryFormat> {
    let source = profile(description, memory);
    let (space, unchanged) = planned(source.as_ref(), memory, colour);
    if unchanged {
        None
    } else {
        converted_memory(memory, space)
    }
}

/// The memory format the widest conversion of pixels of `memory` gives --
/// into [`Space::Rec2020`], sixteen bits a sample --: what a decode's bound
/// counts for a picture whose embedded profile it has not read, so that the
/// count judges before the profile is parsed (attack-r74-1).
#[must_use]
pub fn widest(memory: MemoryFormat) -> Option<MemoryFormat> {
    converted_memory(memory, Space::Rec2020)
}

/// The space `colour` asks pixels of `memory` that `source` profiles --
/// sRGB where none does -- to be in, and whether they are in it already.
fn planned(source: Option<&Profile>, memory: MemoryFormat, colour: Colour) -> (Space, bool) {
    let space = match (colour, source) {
        (Colour::Into(space), _) => space,
        (Colour::Native, None) => Space::Srgb,
        (Colour::Native, Some(source)) => [Space::Srgb, Space::DisplayP3]
            .into_iter()
            .find(|&space| same(source, memory, space))
            .unwrap_or(Space::Rec2020),
    };
    let unchanged = source.map_or(space == Space::Srgb, |source| same(source, memory, space));
    (space, unchanged)
}

/// The memory format pixels of `memory` are converted into in `space`:
/// RGB, with their alpha where they have one, sixteen bits a sample where
/// they had sixteen or the space is [`Space::Rec2020`], eight otherwise.
fn converted_memory(memory: MemoryFormat, space: Space) -> Option<MemoryFormat> {
    let sixteen = memory.sixteen_bits() || space == Space::Rec2020;
    MemoryFormat::of(if memory.has_alpha() { 4 } else { 3 }, sixteen)
}

/// Whether the pixels of `memory` that `description` describes carry
/// sRGB's transfer as they are: no description -- sRGB, as every viewer
/// takes it -- or a profile that is sRGB or Display P3 by the probe. Such
/// a picture is resized before its colours are managed (decision 0247,
/// §8): its samples are taken out of that transfer to be averaged as
/// light, and a conversion after, pixel by pixel, is a linear map of that
/// light, which commutes with the resize. Any other picture is converted
/// first, into a space with that transfer.
#[must_use]
pub fn srgb_transfer(description: &Description, memory: MemoryFormat) -> bool {
    profile(description, memory).is_none_or(|source| {
        [Space::Srgb, Space::DisplayP3]
            .into_iter()
            .any(|space| same(&source, memory, space))
    })
}

/// The profile `description` names for pixels of `memory`: none where it
/// names none, does not read, describes other pixels, or is one no
/// conversion can be made from. Code points are a description only as PNG
/// writes them -- known primaries and transfer, the matrix nought (RGB) --
/// and only for colour pixels: a grey picture's code points are taken as
/// sRGB's grey.
#[must_use]
pub fn profile(description: &Description, memory: MemoryFormat) -> Option<Profile> {
    let profile = match description {
        Description::Unmanaged | Description::Dropped(_) => return None,
        Description::Icc(embedded) => embedded.profile().ok()?,
        Description::Cicp([primaries, transfer, matrix, full]) => {
            if *matrix != 0 {
                return None;
            }
            Profile::coded(*primaries, *transfer, *full == 1)?
        }
    };
    let (expected, layout) = if memory.grey() {
        (Kind::Grey, Layout::Grey)
    } else {
        (Kind::Rgb, Layout::Rgb)
    };
    let usable = profile.kind() == Some(expected)
        && profile
            .transform_8bit(layout, &Profile::srgb(), Layout::Rgb)
            .is_ok();
    usable.then_some(profile)
}

/// What the helper drops of the profile `description` names, and says:
/// one it dropped before it was gathered whole, past the bound of its
/// bytes, and one whose tag table the reader's bounds refuse
/// (`Profile::bounded`, the table walked, no tag read) -- a gathered
/// profile is within the bound of its bytes, as its door holds it; none
/// for any other description, a profile the engine then refuses among
/// them.
#[must_use]
pub fn dropped(description: &Description) -> Option<Dropped> {
    match description {
        Description::Dropped(dropped) => Some(*dropped),
        Description::Icc(embedded) => {
            matches!(Profile::bounded(embedded.bytes()), Err(Unusable::Table(_)))
                .then_some(Dropped::ProfileTable)
        }
        Description::Unmanaged | Description::Cicp(_) => None,
    }
}

/// The profile a picture of `memory` without a description is taken in:
/// sRGB, or sRGB's grey -- its transfer -- for a grey picture.
#[must_use]
pub fn assumed(memory: MemoryFormat) -> Profile {
    if memory.grey() {
        Profile::srgb_grey()
    } else {
        Profile::srgb()
    }
}

/// The profile of `space`.
#[must_use]
pub fn space_profile(space: Space) -> Profile {
    match space {
        Space::Srgb => Profile::srgb(),
        Space::DisplayP3 => Profile::display_p3(),
        Space::Rec2020 => Profile::rec2020_srgb_transfer(),
    }
}

/// Whether `source`, a profile of pixels of `memory`, is `space`: no colour
/// of the probe moves by more than [`TOLERANCE`] converted from it into the
/// space. A grey profile is `space` where its greys are the space's greys.
#[must_use]
pub fn same(source: &Profile, memory: MemoryFormat, space: Space) -> bool {
    let (layout, probe): (Layout, Vec<u8>) = if memory.grey() {
        (Layout::Grey, (0..=255).collect())
    } else {
        let lattice = LEVELS.iter().flat_map(|&red| {
            LEVELS
                .iter()
                .flat_map(move |&green| LEVELS.iter().map(move |&blue| [red, green, blue]))
        });
        (Layout::Rgb, lattice.flatten().collect())
    };
    let pixels = if memory.grey() {
        probe.len()
    } else {
        probe.len() / 3
    };
    let Ok(transform) = source.transform_8bit(layout, &space_profile(space), Layout::Rgb) else {
        return false;
    };
    let mut converted = vec![0; pixels * 3];
    let expected: Vec<u8> = if memory.grey() {
        probe.iter().flat_map(|&grey| [grey; 3]).collect()
    } else {
        probe.clone()
    };
    // The buffers are the transform's sizes, so that it converts them; a
    // transform that would not is no sameness either.
    transform.apply(&probe, &mut converted).is_ok()
        && expected
            .iter()
            .zip(&converted)
            .all(|(&wanted, &made)| wanted.abs_diff(made) <= TOLERANCE)
}

/// The rows converted at a time: a stripe's samples widened and
/// converted, so that a picture's conversion holds the source, the result
/// and a stripe, never a second whole copy.
const STRIPE: usize = 256;

/// `raster` converted from `source` into `space`: RGB, with its alpha
/// where it has one, sixteen bits a sample where it had sixteen or the
/// space is [`Space::Rec2020`], eight otherwise.
fn converted(raster: &Raster, source: &Profile, space: Space) -> Result<Raster, Refusal> {
    let memory = converted_memory(raster.memory, space).ok_or(Refusal::Colour)?;
    // The engine refuses a transform it cannot make and rows that do not
    // fill whole pixels -- one question, its answer the colours' refusal.
    let pixels =
        transformed(raster, source, &space_profile(space), memory).map_err(|_| Refusal::Colour)?;
    Ok(Raster {
        width: raster.width,
        height: raster.height,
        memory,
        pixels,
    })
}

/// The pixels of `raster`, profiled by `source`, transformed into `target`
/// as pixels of `memory`, in stripes of [`STRIPE`] rows.
fn transformed(
    raster: &Raster,
    source: &Profile,
    target: &Profile,
    memory: MemoryFormat,
) -> Result<Vec<u8>, Unusable> {
    let row = usize::try_from(raster.width).unwrap_or(usize::MAX);
    let stripe = row
        .saturating_mul(STRIPE * raster.memory.pixel_bytes())
        .max(1);
    let mut pixels = Vec::with_capacity(pixel_count(raster) * memory.pixel_bytes());
    if memory.sixteen_bits() {
        let transform = source.transform_16bit(layout(raster.memory), target, layout(memory))?;
        let mut out = Vec::new();
        for rows in raster.pixels.chunks(stripe) {
            let samples = widened(rows, raster.memory.sixteen_bits());
            out.resize(
                samples.len() / raster.memory.channels() * memory.channels(),
                0_u16,
            );
            transform.apply(&samples, &mut out)?;
            pixels.extend(out.iter().flat_map(|sample| sample.to_le_bytes()));
        }
    } else {
        let transform = source.transform_8bit(layout(raster.memory), target, layout(memory))?;
        let mut out = Vec::new();
        for rows in raster.pixels.chunks(stripe) {
            out.resize(
                rows.len() / raster.memory.channels() * memory.channels(),
                0_u8,
            );
            transform.apply(rows, &mut out)?;
            pixels.extend_from_slice(&out);
        }
    }
    Ok(pixels)
}

/// The layout of `memory`'s channels.
fn layout(memory: MemoryFormat) -> Layout {
    match memory.channels() {
        1 => Layout::Grey,
        2 => Layout::GreyAlpha,
        3 => Layout::Rgb,
        _ => Layout::Rgba,
    }
}

/// The pixels of `raster`.
fn pixel_count(raster: &Raster) -> usize {
    raster.pixels.len() / raster.memory.pixel_bytes()
}

/// `samples` as sixteen-bit numbers: as they are where they are
/// `sixteen` bits, little-endian; an eight-bit sample `v` as `v * 257`,
/// which maps 0 to 0 and 255 to 65535.
fn widened(samples: &[u8], sixteen: bool) -> Vec<u16> {
    if sixteen {
        samples
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&sample| u16::from_le_bytes(sample))
            .collect()
    } else {
        samples
            .iter()
            .map(|&sample| u16::from(sample) * 257)
            .collect()
    }
}
