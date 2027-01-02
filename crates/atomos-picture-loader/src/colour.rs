// SPDX-License-Identifier: GPL-3.0-or-later

//! A picture's colours managed in the helper, never in the program: its
//! ICC profile or code points read by the one reader of profiles,
//! `atomos-colour`, under the helper's confinement, and its pixels
//! converted where the program asks for finished pixels in another space,
//! or where only a profile describes them (the research's §7.4; decision
//! 0247 §7 as decision 0421 amends it). glycin reads the profile in the
//! program, from a file the program must not trust, and converts every
//! picture into sRGB, clipping a wider gamut; here the parsing is the
//! confined helper's, and a wide picture keeps its colours.
//!
//! A profile is judged by what it does, not by its name or its bytes: it is
//! the same as a space where converting a lattice of colours from it into
//! that space moves none by more than [`TOLERANCE`] -- a profile a camera
//! wrote, one an editor wrote, and the code points of a PNG all say sRGB
//! alike, in bytes that differ. Such a picture keeps its pixels as they
//! are, said by the space's code points; any other is converted, at
//! sixteen bits so that a wide space loses no step of an eight-bit source.
//! A profile that does not read, or that describes other pixels than the
//! picture's -- a CMYK profile beside RGB samples -- is no description, and
//! the picture is taken as sRGB, as every viewer takes it; one past the
//! bound of a profile's bytes, or whose tag table the reader's bounds
//! refuse, is dropped the same way and said in the frame's header
//! ([`dropped`]).
//!
//! Planes keep their colour where code points say it: a picture without a
//! description or with a PNG's `cICP` is handed as it is, its code points
//! with it; one whose profile is sRGB or Display P3 by the probe is said
//! by theirs; one whose colour only a profile describes is converted into
//! BT.2020's primaries with sRGB's transfer, until a profile's closed form,
//! carried in the frame's memory (roadmap M22.687's addendum), says it
//! without a conversion.

use atomos_colour::{Embedded, Kind, Profile, Unusable, YcbcrConversion};
use atomos_picture::protocol::{Colour, Dropped, Pixels, Refusal};
use atomos_raster::{
    Alpha, Channels, CodePoints, Colour as RasterColour, Form, Layout, MatrixCoefficients, Raster,
    Sample, SampleRange,
};

/// The most a colour of the probe may move, in eight-bit steps, for a
/// profile to count as a space: the rounding of two conversions.
pub const TOLERANCE: u8 = 1;

/// The levels of each channel the probe's lattice takes: 0 to 255 in
/// steps of 51, six levels, 216 colours.
const LEVELS: [u8; 6] = [0, 51, 102, 153, 204, 255];

/// The spaces a picture's own pixels are kept in where its profile is
/// one of them: sRGB, Display P3 and BT.2020's primaries with sRGB's
/// transfer -- the spaces a program shows as they are.
const KEPT: [CodePoints; 3] = [
    CodePoints::SRGB,
    CodePoints::DISPLAY_P3,
    CodePoints::BT2020_SRGB_TRANSFER,
];

/// `raster`, its embedded ICC profile `profile` where it has one, as
/// `pixels` asks:
/// finished pixels in the space asked for -- converted where they are not
/// in it, of full range --, or planes with their colour.
///
/// # Errors
///
/// [`Refusal::Colour`] where the conversion cannot be made, or a space is
/// asked for that no profile can be made of.
pub fn managed(
    raster: Raster<'static>,
    profile: Option<&Embedded>,
    pixels: Pixels,
) -> Result<Raster<'static>, Refusal> {
    // A decoder hands planes of Y'CbCr only of a picture its code points
    // describe, with no profile beside them.
    let Some(bytes) = profile.map(Embedded::bytes) else {
        return match pixels {
            Pixels::Planes => Ok(raster),
            Pixels::Finished(colour) => finished(raster, None, colour),
        };
    };
    let channels = channels(&raster)?;
    let read = usable(bytes, channels);
    match pixels {
        Pixels::Planes => match read {
            None => Ok(raster),
            Some(source) => kept_or_converted(raster, &source, channels),
        },
        Pixels::Finished(colour) => finished(raster, read, colour),
    }
}

/// Whether pixels of `colour`, with no profile beside them, are handed as
/// `pixels` asks without a conversion ([`managed`]): planes always, and
/// finished pixels in the space they are asked in -- the picture's own
/// where it is one of the spaces kept, of full range -- so that a decode's
/// bound counts a conversion beside the pixels before either is
/// allocated wherever one may be made.
#[must_use]
pub fn kept(colour: &RasterColour, pixels: Pixels) -> bool {
    let Some(points) = colour.code_points() else {
        return false;
    };
    match pixels {
        Pixels::Planes => true,
        Pixels::Finished(Colour::Native) => KEPT.contains(&points),
        Pixels::Finished(Colour::Into(asked)) => points == asked,
    }
}

/// What the helper drops of a picture's profile, and says: `dropped`, one
/// the decoder dropped before it was gathered whole, past the bound of its
/// bytes; and `profile`, a gathered one, where its tag table the reader's
/// bounds refuse (`Profile::bounded`, the table walked, no tag read) -- a
/// gathered profile is within the bound of its bytes, as its door holds
/// it; none for any other, a profile the engine then refuses among them.
#[must_use]
pub fn dropped(profile: Option<&Embedded>, dropped: Option<Dropped>) -> Option<Dropped> {
    dropped.or_else(|| {
        profile.and_then(|profile| {
            matches!(Profile::bounded(profile.bytes()), Err(Unusable::Table(_)))
                .then_some(Dropped::ProfileTable)
        })
    })
}

/// `raster` finished in `colour`, of full range, its profile `read` where
/// one is usable.
fn finished(
    raster: Raster<'static>,
    read: Option<Profile>,
    colour: Colour,
) -> Result<Raster<'static>, Refusal> {
    let channels = channels(&raster)?;
    let raster = full_range(raster)?;
    let source = read.or_else(|| coded(raster.colour(), channels));
    match colour {
        Colour::Native => match source {
            None => relabelled(raster, CodePoints::SRGB),
            Some(source) => kept_or_converted(raster, &source, channels),
        },
        Colour::Into(points) => {
            let target = target(points, channels).ok_or(Refusal::Colour)?;
            let unchanged = match &source {
                None => points == CodePoints::SRGB,
                Some(source) => same(source, channels, &target),
            };
            if unchanged {
                relabelled(raster, points)
            } else {
                let source = source.unwrap_or_else(|| assumed(channels));
                converted(&raster, &source, &target, points)
            }
        }
    }
}

/// The channels of a raster the decoders made: grey or RGB, with alpha or
/// without, interleaved.
fn channels(raster: &Raster<'_>) -> Result<Channels, Refusal> {
    match raster.layout() {
        Layout::Interleaved(
            channels @ (Channels::Grey | Channels::GreyAlpha | Channels::Rgb | Channels::Rgba),
        ) => Ok(channels),
        _ => Err(Refusal::Colour),
    }
}

/// `raster` kept where `source`, a profile of its pixels, is sRGB or
/// Display P3, said by that space's code points; converted into BT.2020's
/// primaries with sRGB's transfer otherwise.
fn kept_or_converted(
    raster: Raster<'static>,
    source: &Profile,
    channels: Channels,
) -> Result<Raster<'static>, Refusal> {
    for space in KEPT {
        if let Some(target) = target(space, channels)
            && same(source, channels, &target)
        {
            return relabelled(raster, space);
        }
    }
    let points = CodePoints::BT2020_SRGB_TRANSFER;
    let target = target(points, channels).ok_or(Refusal::Colour)?;
    converted(&raster, source, &target, points)
}

/// `raster` said to be in `points`, its pixels as they are.
fn relabelled(raster: Raster<'static>, points: CodePoints) -> Result<Raster<'static>, Refusal> {
    raster
        .with_colour(RasterColour::CodePoints(points))
        .map_err(|_| Refusal::Colour)
}

/// The profile `bytes` hold where it describes pixels of `channels` and a
/// conversion can be made from it; none where it does not read, describes
/// other pixels, or is one no conversion can be made from.
#[must_use]
pub fn usable(bytes: &[u8], channels: Channels) -> Option<Profile> {
    let profile = Profile::read(bytes).ok()?;
    let (expected, layout) = if channels.grey() {
        (Kind::Grey, Channels::Grey)
    } else {
        (Kind::Rgb, Channels::Rgb)
    };
    let usable = profile.kind() == Some(expected)
        && profile
            .transform_8bit(layout, &Profile::srgb(), Channels::Rgb)
            .is_ok();
    usable.then_some(profile)
}

/// The profile code points describe for pixels of `channels`: none for a
/// grey picture's, which are taken as sRGB's grey, and for ones the
/// engine makes no profile of.
fn coded(colour: &RasterColour, channels: Channels) -> Option<Profile> {
    let points = colour.code_points()?;
    if channels.grey() {
        return None;
    }
    Profile::coded(points.primaries, points.transfer)
}

/// The profile of the space of `points` for pixels of `channels`: sRGB's
/// grey for grey pixels in sRGB, else the code points' own.
fn target(points: CodePoints, channels: Channels) -> Option<Profile> {
    if channels.grey() && points == CodePoints::SRGB {
        return Some(Profile::srgb_grey());
    }
    Profile::coded(points.primaries, points.transfer)
}

/// The profile a picture of `channels` without a description is taken in:
/// sRGB, or sRGB's grey -- its transfer -- for a grey picture.
#[must_use]
pub fn assumed(channels: Channels) -> Profile {
    if channels.grey() {
        Profile::srgb_grey()
    } else {
        Profile::srgb()
    }
}

/// Whether `source`, a profile of pixels of `channels`, is `target`: no
/// colour of the probe moves by more than [`TOLERANCE`] converted from it
/// into the target. A grey profile is the target where its greys are the
/// target's greys.
#[must_use]
pub fn same(source: &Profile, channels: Channels, target: &Profile) -> bool {
    let grey = channels.grey();
    let (layout, probe): (Channels, Vec<u8>) = if grey {
        (Channels::Grey, (0..=255).collect())
    } else {
        let lattice = LEVELS.iter().flat_map(|&red| {
            LEVELS
                .iter()
                .flat_map(move |&green| LEVELS.iter().map(move |&blue| [red, green, blue]))
        });
        (Channels::Rgb, lattice.flatten().collect())
    };
    let pixels = if grey { probe.len() } else { probe.len() / 3 };
    let Ok(transform) = source.transform_8bit(layout, target, Channels::Rgb) else {
        return false;
    };
    let mut converted = vec![0; pixels * 3];
    let expected: Vec<u8> = if grey {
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

/// H.273's identity in limited range at sixteen bits or at eight.
fn limited_identity(sixteen: bool) -> Option<YcbcrConversion> {
    let bits = if sixteen { 16 } else { 8 };
    YcbcrConversion::new(MatrixCoefficients::Identity, SampleRange::Limited, bits).ok()
}

/// `raster` brought to full range where its code points say its samples
/// are of limited range: each colour sample taken from 16 to 235 (times
/// 2^(n - 8)) to the whole depth by H.273's identity in limited range,
/// its alpha as it is. A profile carries no range (`atomos_colour::Profile`),
/// so the samples are brought to the range a profile's transform takes
/// first.
fn full_range(raster: Raster<'static>) -> Result<Raster<'static>, Refusal> {
    let Some(points) = raster.colour().code_points() else {
        return Ok(raster);
    };
    if points.range == SampleRange::Full {
        return Ok(raster);
    }
    let channels = channels(&raster)?;
    let sixteen = raster.sample() == Sample::U16_WHOLE;
    let conversion = limited_identity(sixteen).ok_or(Refusal::Colour)?;
    let colour_samples = if channels.grey() { 1 } else { 3 };
    let pixel = channels.count();
    let (form, planes) = raster.into_parts();
    let mut bytes = planes
        .into_iter()
        .next()
        .map_or_else(Vec::new, atomos_raster::Plane::into_bytes);
    let width = if sixteen { 2 } else { 1 };
    for samples in bytes.chunks_exact_mut(pixel * width) {
        let read = |at: usize| -> u16 {
            if sixteen {
                u16::from_le_bytes([samples[2 * at], samples[2 * at + 1]])
            } else {
                u16::from(samples[at])
            }
        };
        let codes: Vec<u16> = (0..colour_samples).map(read).collect();
        // The identity codes G', B' and R' in the planes of Y, Cb and Cr.
        let rgb = if colour_samples == 1 {
            conversion.rgb([codes[0]; 3])
        } else {
            conversion.rgb([codes[1], codes[2], codes[0]])
        };
        for (at, value) in rgb.into_iter().take(colour_samples).enumerate() {
            let most = if sixteen { 65_535.0 } else { 255.0 };
            let code = whole(value.clamp(0.0, 1.0) * most);
            if sixteen {
                samples[2 * at..2 * at + 2].copy_from_slice(&code.to_le_bytes());
            } else {
                samples[at] = u8::try_from(code).unwrap_or(u8::MAX);
            }
        }
    }
    let form = Form {
        colour: RasterColour::CodePoints(CodePoints {
            range: SampleRange::Full,
            ..points
        }),
        ..form
    };
    Raster::packed(form, bytes).map_err(|_| Refusal::Colour)
}

/// A value from nought to 65,535 rounded to a whole code.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a value clamped to nought to 65,535 before it is rounded"
)]
fn whole(value: f64) -> u16 {
    value.round() as u16
}

/// The rows converted at a time: a stripe's samples widened and
/// converted, so that a picture's conversion holds the source, the result
/// and a stripe, never a second whole copy.
const STRIPE: usize = 256;

/// `raster` converted from `source` into `target`, the profile of
/// `points`: RGB, with its alpha where it has one, sixteen bits a sample
/// where it had sixteen or the target's primaries are BT.2020's, eight
/// otherwise.
fn converted(
    raster: &Raster<'_>,
    source: &Profile,
    target: &Profile,
    points: CodePoints,
) -> Result<Raster<'static>, Refusal> {
    let channels = channels(raster)?;
    let alpha = channels.alpha().is_some();
    let sixteen = raster.sample() == Sample::U16_WHOLE
        || points.primaries == atomos_raster::ColourPrimaries::Bt2020;
    let to = if alpha { Channels::Rgba } else { Channels::Rgb };
    // The engine refuses a transform it cannot make and rows that do not
    // fill whole pixels -- one question, its answer the colours' refusal.
    let pixels =
        transformed(raster, channels, source, target, to, sixteen).map_err(|_| Refusal::Colour)?;
    let form = Form {
        layout: Layout::Interleaved(to),
        sample: if sixteen {
            Sample::U16_WHOLE
        } else {
            Sample::U8
        },
        alpha: if alpha { Alpha::Straight } else { Alpha::None },
        colour: RasterColour::CodePoints(points),
        ..raster.form().clone()
    };
    Raster::packed(form, pixels).map_err(|_| Refusal::Colour)
}

/// The pixels of `raster`, of `channels`, profiled by `source`,
/// transformed into `target` as pixels of `to`, sixteen bits a sample where
/// `sixteen`, in stripes of [`STRIPE`] rows.
fn transformed(
    raster: &Raster<'_>,
    channels: Channels,
    source: &Profile,
    target: &Profile,
    to: Channels,
    sixteen: bool,
) -> Result<Vec<u8>, Unusable> {
    let source_sixteen = raster.sample() == Sample::U16_WHOLE;
    let plane = raster
        .planes()
        .first()
        .map_or(&[][..], |plane| plane.bytes());
    let pixel_bytes = channels.count() * raster.sample().bytes();
    let row = usize::try_from(raster.width()).unwrap_or(usize::MAX);
    let stripe = row.saturating_mul(STRIPE * pixel_bytes).max(1);
    let pixels_count = plane.len() / pixel_bytes.max(1);
    let mut pixels = Vec::with_capacity(pixels_count * to.count() * if sixteen { 2 } else { 1 });
    if sixteen {
        let transform = source.transform_16bit(channels, target, to)?;
        let mut out = Vec::new();
        for rows in plane.chunks(stripe) {
            let samples = widened(rows, source_sixteen);
            out.resize(samples.len() / channels.count() * to.count(), 0_u16);
            transform.apply(&samples, &mut out)?;
            pixels.extend(out.iter().flat_map(|sample| sample.to_le_bytes()));
        }
    } else {
        let transform = source.transform_8bit(channels, target, to)?;
        let mut out = Vec::new();
        for rows in plane.chunks(stripe) {
            out.resize(rows.len() / channels.count() * to.count(), 0_u8);
            transform.apply(rows, &mut out)?;
            pixels.extend_from_slice(&out);
        }
    }
    Ok(pixels)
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
