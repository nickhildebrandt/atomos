// SPDX-License-Identifier: Apache-2.0

//! A frame's planes of Y'CbCr made RGB on the processor: the chroma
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
//! same picture, and the card's conversion can be held to this one. With the chroma halved, every luma sample lies a whole, a
//! half or a quarter of a chroma sample from the one before it, so the
//! weights are exact in a float.
//!
//! Table 8 places 4:2:0 chroma. A 4:2:2 frame takes its location's place
//! across alone, its rows being whole, as FFmpeg carries a location for
//! 4:2:2 and libswscale reads its horizontal part (`libswscale/graph.c`);
//! H.264 and H.265 site 4:2:2 chroma with the even column, which is
//! [`ChromaLocation::Left`]'s place across.

use crate::code_points::MatrixCoefficients;
use crate::code_points::{ChromaLocation, Subsampling};
use crate::ycbcr::{Unconverted, YcbcrConversion};
use crate::{Layout, Transform};

/// A sample of a plane: eight bits, or up to sixteen held in sixteen.
///
/// A `u16` holds its code value in its low bits, as FFmpeg's planar
/// formats of more than eight bits do (`yuv420p10le`: a 10-bit code from
/// nought to 1023): the sample is the code, never shifted. A format that
/// holds the code in the high bits (P010 and P016, a 10-bit code times 64)
/// is shifted down by the caller first; read as it is, its codes would be
/// 64 times too large and clipped.
pub trait Sample: Copy {
    /// The bits it holds.
    const BITS: u8;

    /// Its code value, the sample as it is.
    fn code(self) -> f32;
}

impl Sample for u8 {
    const BITS: u8 = 8;

    fn code(self) -> f32 {
        f32::from(self)
    }
}

impl Sample for u16 {
    const BITS: u8 = 16;

    fn code(self) -> f32 {
        f32::from(self)
    }
}

/// One plane: its rows top to bottom, each `stride` samples from the one
/// before, each sample its code value in its low bits ([`Sample`]).
#[derive(Debug, Clone, Copy)]
pub struct Plane<'a, S> {
    /// Its samples.
    pub samples: &'a [S],
    /// The samples from a row's start to the next's.
    pub stride: usize,
}

/// A frame's three planes of Y'CbCr, or of G, B and R by the identity,
/// each sample its code value at the conversion's depth in its low bits
/// ([`Sample`]): a 10-bit frame in `u16` reaches 1023, not 65 472.
#[derive(Debug, Clone, Copy)]
pub struct Planes<'a, S> {
    /// The width of the luma plane, the frame's.
    pub width: usize,
    /// Its height.
    pub height: usize,
    /// How the chroma planes are subsampled; each is as large as
    /// [`Subsampling::chroma_size`] says.
    pub subsampling: Subsampling,
    /// Where a chroma sample lies.
    pub location: ChromaLocation,
    /// Luma, Y (or G).
    pub luma: Plane<'a, S>,
    /// Cb (or B).
    pub cb: Plane<'a, S>,
    /// Cr (or R).
    pub cr: Plane<'a, S>,
}

/// The frame `planes` as RGB, three samples of sixteen bits a pixel, row
/// by row without padding: converted by `conversion` into R'G'B',
/// clamped into nought to one, and taken by `transform` -- the frame's
/// profile, [`crate::Profile::coded`] of its primaries and transfer, into
/// the one the caller wants, RGB into RGB -- made once for every frame of
/// a stream.
///
/// # Errors
///
/// [`Unconverted::Samples`] where the samples are narrower than the
/// conversion's depth; [`Unconverted::SubsampledIdentity`] where the
/// identity's planes are subsampled; [`Unconverted::Layouts`] where the transform does
/// not take and give RGB; [`Unconverted::Plane`] where a plane does not
/// hold its rows; [`Unconverted::Engine`] where the engine refuses the
/// samples. A frame of no pixel is no sample.
pub fn rgb_of_planes<S: Sample>(
    planes: &Planes<'_, S>,
    conversion: &YcbcrConversion,
    transform: &Transform<u16>,
) -> Result<Vec<u16>, Unconverted> {
    if S::BITS < conversion.bits() {
        return Err(Unconverted::Samples {
            held: S::BITS,
            bits: conversion.bits(),
        });
    }
    if conversion.matrix() == MatrixCoefficients::Identity
        && planes.subsampling != Subsampling::Chroma444
    {
        return Err(Unconverted::SubsampledIdentity {
            subsampling: planes.subsampling,
        });
    }
    if [transform.from(), transform.to()] != [Layout::Rgb; 2] {
        return Err(Unconverted::Layouts {
            from: transform.from(),
            to: transform.to(),
        });
    }
    let [width, height] = [planes.width, planes.height];
    let [chroma_width, chroma_height] = planes.subsampling.chroma_size(width, height);
    held("luma", &planes.luma, width, height)?;
    held("Cb", &planes.cb, chroma_width, chroma_height)?;
    held("Cr", &planes.cr, chroma_width, chroma_height)?;
    if width == 0 || height == 0 {
        return Ok(Vec::new());
    }
    let [across, down] = taps(planes, [chroma_width, chroma_height]);
    let mut cb = Upsampled::new(planes.cb, chroma_width, &across, &down);
    let mut cr = Upsampled::new(planes.cr, chroma_width, &across, &down);
    let decoding = conversion.decoding();
    let linear = decoding.linear.map(|row| row.map(narrowed));
    let offset = decoding.offset.map(narrowed);
    // A row at a time: R'G'B' of the row into one buffer, which the
    // transform takes into the row of the result, so that the frame is
    // held once and each row is transformed while it is in the cache.
    let mut encoded = vec![0_u16; width * 3];
    let mut rgb = vec![0_u16; width * height * 3];
    for (y, out) in rgb.chunks_exact_mut(width * 3).enumerate() {
        let luma = &planes.luma.samples[y * planes.luma.stride..][..width];
        let cb = cb.row(y);
        let cr = cr.row(y);
        for (x, pixel) in encoded.as_chunks_mut::<3>().0.iter_mut().enumerate() {
            let codes = [luma[x].code(), cb[x], cr[x]];
            for (sample, (row, offset)) in pixel.iter_mut().zip(linear.iter().zip(offset)) {
                let value = row[0].mul_add(codes[0], row[1].mul_add(codes[1], row[2] * codes[2]));
                *sample = sixteen_bits(value + offset);
            }
        }
        transform.apply(&encoded, out)?;
    }
    Ok(rgb)
}

/// Whether `plane` holds `rows` rows of `width` samples.
fn held<S>(
    name: &'static str,
    plane: &Plane<'_, S>,
    width: usize,
    rows: usize,
) -> Result<(), Unconverted> {
    let needed = rows
        .checked_sub(1)
        .and_then(|before| before.checked_mul(plane.stride))
        .and_then(|start| start.checked_add(width));
    let holds = width == 0
        || rows == 0
        || (plane.stride >= width && needed.is_some_and(|needed| needed <= plane.samples.len()));
    if holds {
        Ok(())
    } else {
        Err(Unconverted::Plane {
            plane: name,
            samples: plane.samples.len(),
            stride: plane.stride,
            rows,
            width,
        })
    }
}

/// Where a luma sample takes its chroma from along one side: the chroma
/// sample before it, the one after, and the weight of the one after.
#[derive(Debug, Clone, Copy)]
struct Tap {
    before: usize,
    after: usize,
    weight: f32,
}

/// The taps across and down of `planes`, whose chroma is `chroma` large.
fn taps<S>(planes: &Planes<'_, S>, chroma: [usize; 2]) -> [Vec<Tap>; 2] {
    let factors = planes.subsampling.factors();
    let [across, down] = planes.location.offset_halves();
    [
        side(planes.width, chroma[0], factors[0], across),
        side(planes.height, chroma[1], factors[1], down),
    ]
}

/// The taps of `luma` samples along a side of `chroma` samples, a chroma
/// sample for each `factor` luma samples, the first `halves` half luma
/// samples past the first luma sample. A luma sample `x` lies at
/// `(x - halves / 2) / factor` in chroma samples; with `factor` 2 that is
/// `q / 4` for `q = 2 x - halves`, here shifted by a whole chroma sample
/// (four quarters) so that it is never below nought.
fn side(luma: usize, chroma: usize, factor: usize, halves: u8) -> Vec<Tap> {
    (0..luma)
        .map(|at| {
            if factor == 1 {
                return Tap {
                    before: at,
                    after: at,
                    weight: 0.0,
                };
            }
            let quarters = 2 * at + 4 - usize::from(halves);
            let last = chroma - 1;
            Tap {
                before: (quarters / 4).saturating_sub(1).min(last),
                after: (quarters / 4).min(last),
                weight: [0.0, 0.25, 0.5, 0.75][quarters % 4],
            }
        })
        .collect()
}

/// A chroma plane upsampled to the luma's size, a row at a time.
struct Upsampled<'t, 'a, S> {
    plane: Plane<'a, S>,
    across: &'t [Tap],
    down: &'t [Tap],
    /// The row between the two chroma rows, as wide as the chroma.
    between: Vec<f32>,
    /// The row upsampled, as wide as the luma.
    row: Vec<f32>,
}

impl<'t, 'a, S: Sample> Upsampled<'t, 'a, S> {
    fn new(plane: Plane<'a, S>, chroma_width: usize, across: &'t [Tap], down: &'t [Tap]) -> Self {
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
        let width = self.between.len();
        let above = &self.plane.samples[tap.before * self.plane.stride..][..width];
        let below = &self.plane.samples[tap.after * self.plane.stride..][..width];
        for (out, (above, below)) in self.between.iter_mut().zip(above.iter().zip(below)) {
            *out = mixed(above.code(), below.code(), tap.weight);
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
