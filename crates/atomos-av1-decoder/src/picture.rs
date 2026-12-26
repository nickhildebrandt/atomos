// SPDX-License-Identifier: Apache-2.0
//
// From gst-plugin-dav1d 0.15.4 (gst-plugins-rs), Copyright (C) 2019
// Philippe Normand and the gst-plugins-rs contributors, under MIT OR
// Apache-2.0, taken under Apache-2.0; the notices are in this crate's
// ATTRIBUTION.md. Adopted and changed for atomos as decision 0272 records:
// the format, colorimetry and chroma siting of `src/dav1ddec/imp.rs`,
// made pure; the copy of a picture's planes and the latency are atomos's
// own.

//! What a decoded picture is in `GStreamer`'s words, and its samples put
//! where `GStreamer` keeps them: pure, without an element, so that every
//! mapping is held by a test of its own.
//!
//! - [`format()`]: the video format a picture of a layout and a depth is
//!   handed on in -- monochrome as the 4:2:0 format of its depth, its
//!   chroma neutral ([`neutral`]), as AV1's reference decoder hands it on;
//! - [`colorimetry`] and [`chroma_site`]: what the stream's caps say,
//!   where they say it, and else what its sequence header says;
//! - [`plane`], [`copy`] and [`fill`]: a picture's planes copied out of
//!   dav1d's memory into the buffer handed on, row by row;
//! - [`FRAME_DELAY`] and [`latency`]: how many frames dav1d holds back,
//!   and the time that is;
//! - [`FRAME_SIZE_LIMIT`]: the most samples a picture dav1d decodes may
//!   have.
//!
//! A code point AV1 reserves -- colour primaries 0, 3, 13 to 21 and 23 and
//! up, transfer characteristics 0, 3 and 19 and up, matrix coefficients 3
//! and 15 and up, chroma sample position 3 -- comes from the `dav1d` crate
//! as unspecified, as ITU-T H.273 asks a reader to take a value it does
//! not know, and is handed on as an unspecified one is.

use dav1d::PixelLayout;
use dav1d::pixel::{ChromaLocation, ColorPrimaries, MatrixCoefficients};
use dav1d::pixel::{TransferCharacteristic, YUVRange};
use gstreamer as gst;
use gstreamer::prelude::*;
use gstreamer_video as video;

/// The video format a picture of `layout` and `bits` bits a sample is
/// handed on in, its planes in AV1's order -- an identity matrix's (`rgb`)
/// as green, blue and red, which AV1 allows at 4:4:4 alone; `None` for any
/// other form. Monochrome is handed on as the 4:2:0 format of its depth,
/// its chroma filled neutral by [`fill`].
#[must_use]
pub fn format(layout: PixelLayout, bits: usize, rgb: bool) -> Option<video::VideoFormat> {
    use video::VideoFormat as F;
    let formats = match bits {
        8 => [F::I420, F::Y42b, F::Y444, F::Gbr],
        10 => [F::I42010le, F::I42210le, F::Y44410le, F::Gbr10le],
        12 => [F::I42012le, F::I42212le, F::Y44412le, F::Gbr12le],
        _ => return None,
    };
    match (layout, rgb) {
        (PixelLayout::I400 | PixelLayout::I420, false) => Some(formats[0]),
        (PixelLayout::I422, false) => Some(formats[1]),
        (PixelLayout::I444, false) => Some(formats[2]),
        (PixelLayout::I444, true) => Some(formats[3]),
        (_, true) => None,
    }
}

/// The value of a chroma sample that carries no colour, at `bits` bits:
/// half the range.
#[must_use]
pub fn neutral(bits: usize) -> u16 {
    1 << bits.clamp(1, 16).saturating_sub(1)
}

/// What a stream's sequence header says of its colour: what a decoded
/// picture of it is coded in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coded {
    /// The range of its samples.
    pub range: YUVRange,
    /// The matrix from its colour to its samples.
    pub matrix: MatrixCoefficients,
    /// Its transfer function.
    pub transfer: TransferCharacteristic,
    /// Its primaries.
    pub primaries: ColorPrimaries,
    /// Where its chroma samples sit.
    pub location: ChromaLocation,
}

/// The colorimetry a picture is handed on with: each part as the stream's
/// caps say it (`given`, where they carry a colorimetry at all) unless
/// they leave it unknown, and else as its sequence header says it
/// (`coded`).
#[must_use]
pub fn colorimetry(
    coded: &Coded,
    given: Option<&video::VideoColorimetry>,
) -> video::VideoColorimetry {
    use video::VideoTransferFunction as T;
    use video::{VideoColorMatrix as M, VideoColorPrimaries as P, VideoColorRange as R};
    let range = match given.map(video::VideoColorimetry::range) {
        Some(given) if given != R::Unknown => given,
        _ => range(coded.range),
    };
    let matrix = match given.map(video::VideoColorimetry::matrix) {
        Some(given) if given != M::Unknown => given,
        _ => matrix(coded.matrix),
    };
    let transfer = match given.map(video::VideoColorimetry::transfer) {
        Some(given) if given != T::Unknown => given,
        _ => transfer(coded.transfer),
    };
    let primaries = match given.map(video::VideoColorimetry::primaries) {
        Some(given) if given != P::Unknown => given,
        _ => primaries(coded.primaries),
    };
    video::VideoColorimetry::new(range, matrix, transfer, primaries)
}

/// Whether a picture is RGB, not YUV: the stream's caps say so by their
/// matrix (`given`), or, where they leave it unknown, its sequence header
/// does by the identity matrix.
#[must_use]
pub fn rgb(coded: MatrixCoefficients, given: video::VideoColorMatrix) -> bool {
    given == video::VideoColorMatrix::Rgb
        || (given == video::VideoColorMatrix::Unknown && coded == MatrixCoefficients::Identity)
}

/// A sample range in `GStreamer`'s words.
#[must_use]
pub fn range(range: YUVRange) -> video::VideoColorRange {
    match range {
        YUVRange::Limited => video::VideoColorRange::Range16_235,
        YUVRange::Full => video::VideoColorRange::Range0_255,
    }
}

/// A matrix in `GStreamer`'s words, an unspecified one -- a reserved one
/// among them -- as BT.709's; one it has no word for is unknown.
#[must_use]
pub fn matrix(matrix: MatrixCoefficients) -> video::VideoColorMatrix {
    use video::VideoColorMatrix as M;
    match matrix {
        MatrixCoefficients::Identity => M::Rgb,
        MatrixCoefficients::BT709 | MatrixCoefficients::Unspecified => M::Bt709,
        MatrixCoefficients::BT470M => M::Fcc,
        MatrixCoefficients::BT470BG => M::Bt601,
        MatrixCoefficients::ST240M => M::Smpte240m,
        MatrixCoefficients::BT2020NonConstantLuminance => M::Bt2020,
        _ => M::Unknown,
    }
}

/// A transfer function in `GStreamer`'s words, an unspecified one -- a
/// reserved one among them -- as BT.709's; one it has no word for is
/// unknown.
#[must_use]
pub fn transfer(transfer: TransferCharacteristic) -> video::VideoTransferFunction {
    use TransferCharacteristic as T;
    use video::VideoTransferFunction as F;
    match transfer {
        T::BT1886 | T::Unspecified | T::BT470M => F::Bt709,
        T::BT470BG => F::Gamma28,
        T::ST170M => F::Bt601,
        T::ST240M => F::Smpte240m,
        T::Linear => F::Gamma10,
        T::Logarithmic100 => F::Log100,
        T::Logarithmic316 => F::Log316,
        T::SRGB => F::Srgb,
        T::BT2020Ten => F::Bt202010,
        T::BT2020Twelve => F::Bt202012,
        T::PerceptualQuantizer => F::Smpte2084,
        T::HybridLogGamma => F::AribStdB67,
        _ => F::Unknown,
    }
}

/// Primaries in `GStreamer`'s words, unspecified ones -- reserved ones
/// among them -- as BT.709's; ones it has no word for are unknown.
#[must_use]
pub fn primaries(primaries: ColorPrimaries) -> video::VideoColorPrimaries {
    use video::VideoColorPrimaries as P;
    match primaries {
        ColorPrimaries::BT709 | ColorPrimaries::Unspecified => P::Bt709,
        ColorPrimaries::BT470M => P::Bt470m,
        ColorPrimaries::BT470BG => P::Bt470bg,
        ColorPrimaries::ST240M => P::Smpte240m,
        ColorPrimaries::Film => P::Film,
        ColorPrimaries::BT2020 => P::Bt2020,
        ColorPrimaries::ST428 => P::Smptest428,
        ColorPrimaries::P3DCI => P::Smpterp431,
        ColorPrimaries::P3Display => P::Smpteeg432,
        ColorPrimaries::Tech3213 => P::Ebu3213,
        _ => P::Unknown,
    }
}

/// Where a picture's chroma samples sit: as the stream's caps say it
/// (`given`, where they say it at all), else, for a subsampled layout, as
/// its sequence header does, and else -- a layout without subsampled
/// chroma, or a site the header leaves unspecified, the reserved one
/// among them -- the site `default` the caps' video information takes.
#[must_use]
pub fn chroma_site(
    layout: PixelLayout,
    location: ChromaLocation,
    given: Option<video::VideoChromaSite>,
    default: video::VideoChromaSite,
) -> video::VideoChromaSite {
    let coded = match (layout, location) {
        (PixelLayout::I420 | PixelLayout::I422, ChromaLocation::Center) => {
            Some(video::VideoChromaSite::JPEG)
        }
        (PixelLayout::I420 | PixelLayout::I422, ChromaLocation::Left) => {
            Some(video::VideoChromaSite::MPEG2)
        }
        _ => None,
    };
    given.or(coded).unwrap_or(default)
}

/// The samples a row and the rows of plane `index` (0 luma or green, 1
/// and 2 chroma) of a picture of `layout`, `width` by `height`: chroma
/// halved, rounded up, where the layout subsamples it.
#[must_use]
pub fn plane(layout: PixelLayout, width: u32, height: u32, index: usize) -> (usize, usize) {
    let (across, down) = match (layout, index) {
        (_, 0) | (PixelLayout::I444, _) => (width, height),
        (PixelLayout::I422, _) => (width.div_ceil(2), height),
        _ => (width.div_ceil(2), height.div_ceil(2)),
    };
    (to_usize(across), to_usize(down))
}

/// `value` as a count of memory, which a `u32` always is on atomos's
/// targets.
fn to_usize(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// One plane's rows: the bytes they are in, and the bytes from a row's
/// start to the next's.
#[derive(Debug)]
pub struct Rows<T> {
    /// The plane's bytes.
    pub bytes: T,
    /// The bytes from one row's start to the next's.
    pub stride: usize,
}

/// Copies `rows` rows of `length` bytes from `from` to `to`: as many as
/// both hold, never past either's end.
pub fn copy(from: &Rows<&[u8]>, to: &mut Rows<&mut [u8]>, length: usize, rows: usize) {
    let source = from.bytes.chunks(from.stride.max(1));
    let target = to.bytes.chunks_mut(to.stride.max(1));
    for (source, target) in source.zip(target).take(rows) {
        let length = length.min(source.len()).min(target.len());
        target[..length].copy_from_slice(&source[..length]);
    }
}

/// Fills `rows` rows of `length` bytes of `to` with `value`, a sample of
/// two bytes, little-endian, where `wide`, else of one.
pub fn fill(to: &mut Rows<&mut [u8]>, length: usize, rows: usize, value: u16, wide: bool) {
    let [low, high] = value.to_le_bytes();
    for row in to.bytes.chunks_mut(to.stride.max(1)).take(rows) {
        let length = length.min(row.len());
        if wide {
            row[..length].as_chunks_mut::<2>().0.fill([low, high]);
        } else {
            row[..length].fill(low);
        }
    }
}

/// The frames dav1d holds back before it hands a picture on: one, for
/// every stream. dav1d decodes one frame at a time, its threads sharing
/// that frame's tiles and filters, since dav1d 1.5.1's frame threading
/// can wait forever at the end of a broken stream for a frame no thread
/// takes (measurement 0236, section 6). Frame threading comes back with
/// a dav1d whose scheduler is shown mended by the same test.
pub const FRAME_DELAY: u32 = 1;

/// The most samples a picture dav1d decodes may have, its width times its
/// height: the largest AV1 defines, levels 6.0 to 6.3's `MaxPicSize`
/// (AV1, annex A.3), such as 8192 by 4352 -- every film of 8K plays. A
/// stream that declares a picture of more samples -- up to AV1's 65,536
/// by 65,536, a gibibyte and more of memory a picture from a file of a
/// few kilobytes -- is refused by dav1d frame by frame before a picture's
/// memory is taken, each frame an error of the stream's.
///
/// It bounds a picture, not a stream: the pictures dav1d keeps for
/// reference are as many as the stream says. A file of 9,713 bytes whose
/// pictures are as large as the bound allows, 8192 by 4352 at 4:4:4 and
/// 10 bits -- two bytes a sample, as dav1d stores 12 bits too -- took
/// 1,711 MB in the process that decoded it (measurement 0422, section 5), as a legal stream of
/// level 6.3 may. What ends a greedier stream is the memory bound of the
/// program the element runs in, never the element.
pub const FRAME_SIZE_LIMIT: u32 = 35_651_584;

/// The latency `delay` frames are at `rate` frames a second, or at 30
/// where the rate is not known.
#[must_use]
pub fn latency(delay: u32, rate: gst::Fraction) -> gst::ClockTime {
    let (frames, seconds) = match (rate.numer(), rate.denom()) {
        (frames @ 1.., seconds @ 1..) => (frames.unsigned_abs(), seconds.unsigned_abs()),
        _ => (30, 1),
    };
    gst::ClockTime::SECOND
        .mul_div_floor(u64::from(delay) * u64::from(seconds), u64::from(frames))
        .unwrap_or(gst::ClockTime::ZERO)
}
