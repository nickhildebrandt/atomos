// SPDX-License-Identifier: Apache-2.0

//! A raster's planes of Y'CbCr made RGB on the processor: the chroma
//! upsampled to a sample for each luma sample by where H.273 says it lies
//! (table 8), converted by [`YcbcrConversion`] and then from the frame's
//! profile into the caller's by a [`Transform`], in linear light as the
//! engine transforms. For two users: the converter on a machine without a
//! graphics card, which then scales, crops and turns the RGB by the one
//! resampler, `atomos-resample`; and the tests of the card's conversion,
//! whose oracle it is. A video's thumbnail is made on the card, as a
//! photograph's is.
//!
//! The upsampling is bilinear between the two nearest chroma samples each
//! way, an edge's sample repeated past the edge: what a graphics card's
//! sampler does with a chroma plane bound as a texture of its own size,
//! so that the converter's frame and the one a renderer draws are the
//! same picture, and the card's conversion can be held to this one. With the
//! chroma halved, every luma sample lies a whole, a half or a quarter of a
//! chroma sample from the one before it, so the weights are exact in a
//! float.
//!
//! Table 8 places 4:2:0 chroma. A 4:2:2 frame takes its location's place
//! across alone, its rows being whole, as FFmpeg carries a location for
//! 4:2:2 and libswscale reads its horizontal part (`libswscale/graph.c`);
//! H.264 and H.265 site 4:2:2 chroma with the even column, which is
//! `ChromaLocation::Left`'s place across. A side whose chroma sample spans
//! four luma samples (4:1:1) or two down alone (4:4:0) takes the
//! location's offset in halves of the span from its first luma sample to
//! its last (`ChromaLocation::offset_halves`): with four across, a luma
//! sample lies a whole number of eighths of a chroma sample from it, again
//! exact in a float.

use atomos_raster::{Channels, Layout, MatrixCoefficients, Raster, Sample, Subsampling};

use crate::Transform;
use crate::ycbcr::{Unconverted, YcbcrConversion};

/// One plane's samples as code values: eight bits, or a sixteen-bit
/// sample's code in its low bits, little-endian, never shifted. A format
/// that holds the code in the high bits (P010 and P016, a 10-bit code
/// times sixty-four) is shifted down before it is a raster: read as it is,
/// its codes would be 64 times too large and clipped.
#[derive(Debug, Clone, Copy)]
struct Plane<'a> {
    bytes: &'a [u8],
    stride: usize,
    wide: bool,
}

impl Plane<'_> {
    /// The code of the sample `at` samples into the row that starts at
    /// byte `row`.
    fn code(&self, row: usize, at: usize) -> f32 {
        if self.wide {
            let start = row + 2 * at;
            f32::from(u16::from_le_bytes([
                self.bytes[start],
                self.bytes[start + 1],
            ]))
        } else {
            f32::from(self.bytes[row + at])
        }
    }
}

/// The raster `raster`'s planes of Y'CbCr -- or G', B' and R' by the
/// identity -- as RGB, three samples of sixteen bits a pixel, row by row
/// without padding: the chroma upsampled where the raster's siting places
/// it, converted by `conversion` into R'G'B', clamped into nought to one,
/// and taken by `transform` -- the frame's profile, [`crate::Profile::coded`]
/// of its primaries and transfer, into the one the caller wants, RGB into
/// RGB -- made once for every frame of a stream.
///
/// # Errors
///
/// [`Unconverted::Raster`] for a raster not of three planes of integer
/// samples; [`Unconverted::Samples`] where its samples' bits are not the
/// conversion's depth; [`Unconverted::SubsampledIdentity`] where the
/// identity's planes are subsampled; [`Unconverted::Layouts`] where the
/// transform does not take and give RGB; [`Unconverted::Engine`] where the
/// engine refuses the samples.
pub fn rgb_of_planes(
    raster: &Raster<'_>,
    conversion: &YcbcrConversion,
    transform: &Transform<u16>,
) -> Result<Vec<u16>, Unconverted> {
    let refused = || Unconverted::Raster {
        layout: raster.layout(),
        sample: raster.sample(),
    };
    let Layout::Planar(planar) = raster.layout() else {
        return Err(refused());
    };
    let wide = match raster.sample() {
        Sample::U8 => false,
        Sample::U16(_) => true,
        Sample::F16 | Sample::F32 => return Err(refused()),
    };
    if planar.alpha {
        return Err(refused());
    }
    if raster.sample().bits() != conversion.bits() {
        return Err(Unconverted::Samples {
            held: raster.sample().bits(),
            bits: conversion.bits(),
        });
    }
    if conversion.matrix() == MatrixCoefficients::Identity
        && planar.subsampling != Subsampling::Chroma444
    {
        return Err(Unconverted::SubsampledIdentity {
            subsampling: planar.subsampling,
        });
    }
    if [transform.from(), transform.to()] != [Channels::Rgb; 2] {
        return Err(Unconverted::Layouts {
            from: transform.from(),
            to: transform.to(),
        });
    }
    let [width, height] = [raster.width() as usize, raster.height() as usize];
    let [luma, cb, cr] = [0, 1, 2].map(|index| {
        let plane = &raster.planes()[index];
        Plane {
            bytes: plane.bytes(),
            stride: plane.stride(),
            wide,
        }
    });
    let chroma = planar.subsampling.chroma_size(width, height);
    let [across, down] = taps(
        planar.subsampling,
        planar.siting.offset_halves(),
        [width, height],
        chroma,
    );
    let mut cb = Upsampled::new(cb, chroma[0], &across, &down);
    let mut cr = Upsampled::new(cr, chroma[0], &across, &down);
    let decoding = conversion.decoding();
    let linear = decoding.linear.map(|row| row.map(narrowed));
    let offset = decoding.offset.map(narrowed);
    // A row at a time: R'G'B' of the row into one buffer, which the
    // transform takes into the row of the result, so that the frame is
    // held once and each row is transformed while it is in the cache.
    let mut encoded = vec![0_u16; width * 3];
    let mut rgb = vec![0_u16; width * height * 3];
    for (y, out) in rgb.chunks_exact_mut(width * 3).enumerate() {
        let row = y * luma.stride;
        let cb = cb.row(y);
        let cr = cr.row(y);
        for (x, pixel) in encoded.as_chunks_mut::<3>().0.iter_mut().enumerate() {
            let codes = [luma.code(row, x), cb[x], cr[x]];
            for (sample, (row, offset)) in pixel.iter_mut().zip(linear.iter().zip(offset)) {
                let value = row[0].mul_add(codes[0], row[1].mul_add(codes[1], row[2] * codes[2]));
                *sample = sixteen_bits(value + offset);
            }
        }
        transform.apply(&encoded, out)?;
    }
    Ok(rgb)
}

/// Where a luma sample takes its chroma from along one side: the chroma
/// sample before it, the one after, and the weight of the one after.
#[derive(Debug, Clone, Copy)]
struct Tap {
    before: usize,
    after: usize,
    weight: f32,
}

/// The taps across and down of a raster of `luma` samples a side, whose
/// chroma is `chroma` large, subsampled by `subsampling` and sited by
/// `halves` ([`atomos_raster::ChromaLocation::offset_halves`]).
fn taps(
    subsampling: Subsampling,
    halves: [u8; 2],
    luma: [usize; 2],
    chroma: [usize; 2],
) -> [Vec<Tap>; 2] {
    let factors = subsampling.factors();
    [
        side(luma[0], chroma[0], factors[0], halves[0]),
        side(luma[1], chroma[1], factors[1], halves[1]),
    ]
}

/// The taps of `luma` samples along a side of `chroma` samples, a chroma
/// sample for each `factor` luma samples, the first's centre `halves`
/// halves of the span of `factor - 1` luma samples past the first luma
/// sample's. A luma sample `x` lies at `(x - halves (factor - 1) / 2) /
/// factor` in chroma samples: `q / (2 factor)` for `q = 2 x - halves
/// (factor - 1)`, here shifted by a whole chroma sample (`2 factor`) so
/// that it is never below nought.
fn side(luma: usize, chroma: usize, factor: usize, halves: u8) -> Vec<Tap> {
    let span = 2 * factor;
    let shift = span - usize::from(halves) * (factor - 1);
    let last = chroma.saturating_sub(1);
    (0..luma)
        .map(|at| {
            let place = 2 * at + shift;
            Tap {
                before: (place / span).saturating_sub(1).min(last),
                after: (place / span).min(last),
                weight: fraction(place % span, span),
            }
        })
        .collect()
}

/// `part` of `whole`, both below 2^24 and exact as single floats.
#[expect(
    clippy::cast_precision_loss,
    reason = "a part of eight at most, which a single float holds exactly"
)]
fn fraction(part: usize, whole: usize) -> f32 {
    part as f32 / whole as f32
}

/// A chroma plane upsampled to the luma's size, a row at a time.
struct Upsampled<'t, 'a> {
    plane: Plane<'a>,
    across: &'t [Tap],
    down: &'t [Tap],
    /// The row between the two chroma rows, as wide as the chroma.
    between: Vec<f32>,
    /// The row upsampled, as wide as the luma.
    row: Vec<f32>,
}

impl<'t, 'a> Upsampled<'t, 'a> {
    fn new(plane: Plane<'a>, chroma_width: usize, across: &'t [Tap], down: &'t [Tap]) -> Self {
        Self {
            plane,
            across,
            down,
            between: vec![0.0; chroma_width],
            row: vec![0.0; across.len()],
        }
    }

    /// The upsampled row `y`.
    fn row(&mut self, y: usize) -> &[f32] {
        let tap = self.down[y];
        let above = tap.before * self.plane.stride;
        let below = tap.after * self.plane.stride;
        for (at, out) in self.between.iter_mut().enumerate() {
            *out = mixed(
                self.plane.code(above, at),
                self.plane.code(below, at),
                tap.weight,
            );
        }
        for (out, tap) in self.row.iter_mut().zip(self.across) {
            *out = mixed(
                self.between[tap.before],
                self.between[tap.after],
                tap.weight,
            );
        }
        &self.row
    }
}

/// `before` and `after` mixed, `weight` of `after`.
fn mixed(before: f32, after: f32, weight: f32) -> f32 {
    (after - before).mul_add(weight, before)
}

/// A coefficient as a single float, for the processor's lanes.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a coefficient of the decoding, below ten in size, whose single float differs \
              from it by less than a millionth of its size: at a code of 65 535 an error \
              below a thousandth of a sixteen-bit step of the result"
)]
fn narrowed(value: f64) -> f32 {
    value as f32
}

/// A sample from nought to one, clamped there, as sixteen bits.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a whole number from nought to 65 535 by the clamp and the rounding"
)]
fn sixteen_bits(value: f32) -> u16 {
    (value.clamp(0.0, 1.0) * 65_535.0).round() as u16
}

#[cfg(test)]
mod tests;
