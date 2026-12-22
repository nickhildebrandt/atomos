// SPDX-License-Identifier: GPL-3.0-or-later

//! A picture's colours managed in the helper, never in the program: its
//! ICC profile or code points read by `moxcms` and its pixels converted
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
//! taken as sRGB, as every viewer takes it.

use atomos_picture::protocol::{Colour, MemoryFormat, Refusal, Space};
use moxcms::{
    CicpColorPrimaries, CicpProfile, CmsError, ColorProfile, DataColorSpace, Layout,
    MatrixCoefficients, TransferCharacteristics, TransformOptions,
};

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
    let space = match (colour, &source) {
        (Colour::Into(space), _) => space,
        (Colour::Native, None) => Space::Srgb,
        (Colour::Native, Some(source)) => [Space::Srgb, Space::DisplayP3]
            .into_iter()
            .find(|&space| same(source, raster.memory, space))
            .unwrap_or(Space::Rec2020),
    };
    let unchanged = match &source {
        None => space == Space::Srgb,
        Some(source) => same(source, raster.memory, space),
    };
    if unchanged {
        return Ok((raster, space));
    }
    let source = source.unwrap_or_else(|| assumed(raster.memory));
    converted(&raster, &source, space).map(|raster| (raster, space))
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
pub fn profile(description: &Description, memory: MemoryFormat) -> Option<ColorProfile> {
    let profile = match description {
        Description::Unmanaged => return None,
        Description::Icc(bytes) => ColorProfile::new_from_slice(bytes).ok()?,
        Description::Cicp([primaries, transfer, matrix, full]) => {
            let primaries = CicpColorPrimaries::try_from(*primaries).ok()?;
            let transfer = TransferCharacteristics::try_from(*transfer).ok()?;
            let known = !matches!(
                primaries,
                CicpColorPrimaries::Reserved | CicpColorPrimaries::Unspecified
            ) && !matches!(
                transfer,
                TransferCharacteristics::Reserved | TransferCharacteristics::Unspecified
            );
            if !known || *matrix != 0 {
                return None;
            }
            ColorProfile::new_from_cicp(CicpProfile {
                color_primaries: primaries,
                transfer_characteristics: transfer,
                matrix_coefficients: MatrixCoefficients::Identity,
                full_range: *full == 1,
            })
        }
    };
    let (expected, layout) = if memory.grey() {
        (DataColorSpace::Gray, Layout::Gray)
    } else {
        (DataColorSpace::Rgb, Layout::Rgb)
    };
    let usable = profile.color_space == expected
        && profile
            .create_transform_8bit(
                layout,
                &ColorProfile::new_srgb(),
                Layout::Rgb,
                TransformOptions::default(),
            )
            .is_ok();
    usable.then_some(profile)
}

/// The profile a picture of `memory` without a description is taken in:
/// sRGB, or sRGB's grey -- its transfer -- for a grey picture.
#[must_use]
pub fn assumed(memory: MemoryFormat) -> ColorProfile {
    let mut srgb = ColorProfile::new_srgb();
    if memory.grey() {
        srgb.color_space = DataColorSpace::Gray;
        srgb.gray_trc = srgb.green_trc.clone();
    }
    srgb
}

/// The profile of `space`.
#[must_use]
pub fn space_profile(space: Space) -> ColorProfile {
    match space {
        Space::Srgb => ColorProfile::new_srgb(),
        Space::DisplayP3 => ColorProfile::new_display_p3(),
        Space::Rec2020 => ColorProfile::new_from_cicp(CicpProfile {
            color_primaries: CicpColorPrimaries::Bt2020,
            transfer_characteristics: TransferCharacteristics::Srgb,
            matrix_coefficients: MatrixCoefficients::Identity,
            full_range: true,
        }),
    }
}

/// Whether `source`, a profile of pixels of `memory`, is `space`: no colour
/// of the probe moves by more than [`TOLERANCE`] converted from it into the
/// space. A grey profile is `space` where its greys are the space's greys.
#[must_use]
pub fn same(source: &ColorProfile, memory: MemoryFormat, space: Space) -> bool {
    let (layout, probe): (Layout, Vec<u8>) = if memory.grey() {
        (Layout::Gray, (0..=255).collect())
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
    let Ok(transform) = source.create_transform_8bit(
        layout,
        &space_profile(space),
        Layout::Rgb,
        TransformOptions::default(),
    ) else {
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
    transform.transform(&probe, &mut converted).is_ok()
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
fn converted(raster: &Raster, source: &ColorProfile, space: Space) -> Result<Raster, Refusal> {
    let alpha = raster.memory.has_alpha();
    let sixteen = raster.memory.sixteen_bits() || space == Space::Rec2020;
    let memory = MemoryFormat::of(if alpha { 4 } else { 3 }, sixteen).ok_or(Refusal::Colour)?;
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
    source: &ColorProfile,
    target: &ColorProfile,
    memory: MemoryFormat,
) -> Result<Vec<u8>, CmsError> {
    let options = TransformOptions::default();
    let row = usize::try_from(raster.width).unwrap_or(usize::MAX);
    let stripe = row
        .saturating_mul(STRIPE * raster.memory.pixel_bytes())
        .max(1);
    let mut pixels = Vec::with_capacity(pixel_count(raster) * memory.pixel_bytes());
    if memory.sixteen_bits() {
        let transform = source.create_transform_16bit(
            layout(raster.memory),
            target,
            layout(memory),
            options,
        )?;
        let mut out = Vec::new();
        for rows in raster.pixels.chunks(stripe) {
            let samples = widened(rows, raster.memory.sixteen_bits());
            out.resize(
                samples.len() / raster.memory.channels() * memory.channels(),
                0_u16,
            );
            transform.transform(&samples, &mut out)?;
            pixels.extend(out.iter().flat_map(|sample| sample.to_le_bytes()));
        }
    } else {
        let transform =
            source.create_transform_8bit(layout(raster.memory), target, layout(memory), options)?;
        let mut out = Vec::new();
        for rows in raster.pixels.chunks(stripe) {
            out.resize(
                rows.len() / raster.memory.channels() * memory.channels(),
                0_u8,
            );
            transform.transform(rows, &mut out)?;
            pixels.extend_from_slice(&out);
        }
    }
    Ok(pixels)
}

/// The engine's layout of `memory`'s channels.
fn layout(memory: MemoryFormat) -> Layout {
    match memory.channels() {
        1 => Layout::Gray,
        2 => Layout::GrayAlpha,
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
