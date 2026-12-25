// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `filter::dct` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md),
// whose YCCK conversion follows pdf.js's `jpg.js` (Apache-2.0); the bytes
// reserved before the decode, its fuel spent at every row of blocks and
// the scale chosen exactly from the size drawn are atomos's own.

//! `DCTDecode` (ISO 32000-2 section 7.4.8): a JPEG, by the workspace's one
//! JPEG decoder, `zune-jpeg` (decision 0247).
//!
//! - **Colour transform** (Table 13). An Adobe `APP14` marker's transform
//!   code decides where the JPEG carries one, over `/ColorTransform`;
//!   without one, `/ColorTransform` decides, 1 for three components and 0
//!   for four where it is absent. A three-component JPEG under transform 1
//!   is YCbCr, converted to RGB; under 0 its components are given as they
//!   are stored. A four-component JPEG is given as stored (CMYK), and under
//!   transform 2 of the marker, or `/ColorTransform 1` without one, it is
//!   YCCK, converted to CMYK by pdf.js's formula. Colour stays in the space
//!   the data is in: the image dictionary's `/ColorSpace` is the
//!   interpreter's.
//! - **Size.** Some producers write a frame larger than the image
//!   dictionary's: where the frame's area exceeds the dictionary's, the
//!   frame is read at the dictionary's size, as hayro and pdf.js read it.
//! - **Scale.** Drawn small, a JPEG is decoded by its scaled inverse DCT at
//!   a half, a quarter or an eighth (`zune-jpeg`'s `JpegScale`): the
//!   smallest of those whose size is still at least the size drawn on both
//!   sides (REQ-PDF-23).
//! - **Budget.** `zune-jpeg` is a dependency as published and allocates
//!   within itself, so its working set is reserved from the frame's header
//!   before the decode starts (REQ-PDF-17): the output, and two bytes a
//!   sample of every frame component over the frame padded to whole MCUs
//!   of the largest sampling (32 samples a side) -- the coefficients a
//!   progressive JPEG holds until its last scan, the largest it keeps. Its fuel is spent at each row of
//!   blocks through the decoder's cancellation check, polled once a row,
//!   which stops the decode when the fuel or the request ends (REQ-PDF-18).

use std::borrow::Cow;
use std::num::NonZeroU32;
use std::sync::{Arc, OnceLock};

use atomos_budget::{Budget, Stop};
use atomos_pdf_syntax::filter::{DecodedImage, ImageDescription, ImageRefusal, SampleLayout};
use atomos_pdf_syntax::object::Dict;
use atomos_pdf_syntax::object::keys::COLOR_TRANSFORM;
use zune_jpeg::JpegDecoder;
use zune_jpeg::errors::DecodeErrors;
use zune_jpeg::zune_core::bytestream::{ZByteReaderTrait, ZCursor};
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::{DecoderOptions, JpegScale};

use crate::{ImageAttributes, Work, fuelled, samples};

/// The largest side a JPEG frame states (ITU-T T.81 B.2.2: sixteen bits).
const LARGEST_SIDE: u32 = 0xFFFF;

/// The scales of the inverse DCT a decode may take, the smallest first.
const SCALES: [JpegScale; 3] = [JpegScale::Eighth, JpegScale::Quarter, JpegScale::Half];

/// The rows of samples one row of blocks holds at most: a block of 8 rows
/// subsampled twice (ITU-T T.81 A.1.1).
const ROWS_PER_BLOCK_ROW: u64 = 16;

/// The bytes the decoder holds per sample of the frame beside its output:
/// a progressive JPEG's coefficients, two bytes each (T.81 G.1.2.1).
const WORKING_BYTES_PER_SAMPLE: u64 = 2;

/// The side, in samples, a frame's coefficients are padded to at most:
/// an MCU of 8 samples times the largest sampling factor, 4 (T.81 A.1.1,
/// B.2.2).
const MCU_SIDE: u64 = 32;

/// Decodes `data`, a JPEG, with the stream's `params`, for an image
/// `attributes` describe, drawn at `drawn`.
pub(crate) fn decode(
    data: &[u8],
    params: &Dict<'_>,
    attributes: &ImageAttributes,
    drawn: Option<(u32, u32)>,
    budget: &Budget,
) -> Result<DecodedImage, ImageRefusal> {
    let (data, _copy) = fitted(data, attributes, budget)?;
    let largest = usize::try_from(LARGEST_SIDE).unwrap_or(usize::MAX);
    let options = DecoderOptions::default()
        .set_max_width(largest)
        .set_max_height(largest);
    let mut decoder = JpegDecoder::new_with_options(ZCursor::new(&*data), options);
    decoder.decode_headers().map_err(|_| ImageRefusal::Broken)?;
    let (output, ycck) = out_colour(&decoder, adobe_transform(&data), params, attributes)?;
    let scale = drawn.and_then(|drawn| scale_for(&decoder, drawn));
    decoder.set_options(
        options
            .jpeg_set_out_colorspace(output)
            .jpeg_set_scale(scale),
    );
    let (width, height) = decoder.output_dimensions().ok_or(ImageRefusal::Broken)?;
    let (coded_width, coded_height) = decoder.dimensions().ok_or(ImageRefusal::Broken)?;
    let width = u32::try_from(width).map_err(|_| ImageRefusal::Broken)?;
    let height = u32::try_from(height).map_err(|_| ImageRefusal::Broken)?;
    let components = u8::try_from(output.num_components()).map_err(|_| ImageRefusal::Broken)?;
    let length = decoder.output_buffer_size().ok_or(ImageRefusal::Broken)?;
    let coded = samples(
        u32::try_from(coded_width).map_err(|_| ImageRefusal::Broken)?,
        u32::try_from(coded_height).map_err(|_| ImageRefusal::Broken)?,
        components,
    );
    let padded = |side: usize| {
        u64::try_from(side)
            .unwrap_or(u64::MAX)
            .div_ceil(MCU_SIDE)
            .saturating_mul(MCU_SIDE)
    };
    let frame_components = decoder
        .info()
        .map_or(u64::from(components), |info| u64::from(info.components));
    let working = padded(coded_width)
        .saturating_mul(padded(coded_height))
        .saturating_mul(frame_components)
        .saturating_mul(WORKING_BYTES_PER_SAMPLE);
    let held = u64::try_from(length)
        .unwrap_or(u64::MAX)
        .saturating_add(working);
    let mut reservation = budget.reserve(held)?;
    // The frame's samples and rows are reserved above, as its working
    // set, before they buy work; the dictionary's size buys none.
    let fuel = fuelled(
        budget,
        Work {
            samples: coded,
            rows: u64::try_from(coded_height)
                .unwrap_or(u64::MAX)
                .saturating_mul(frame_components),
            coded_bytes: crate::coded(&data),
        },
    );
    let stop = Arc::new(OnceLock::new());
    // A row of blocks is paid for by the frame's samples it decodes, not
    // the output's: at a scale of an eighth the decoder still reads every
    // coefficient of the row.
    decoder.set_cancel(spender(
        fuel,
        Arc::clone(&stop),
        u64::try_from(coded_width)
            .unwrap_or(u64::MAX)
            .saturating_mul(ROWS_PER_BLOCK_ROW)
            .saturating_mul(frame_components)
            .div_ceil(1024)
            .max(1),
    ));
    decoder.set_cancel_interval(1);
    let mut samples = vec![0; length];
    match decoder.decode_into(&mut samples) {
        Ok(()) => {}
        Err(DecodeErrors::Cancelled) => {
            return Err(stop
                .get()
                .copied()
                .map_or(ImageRefusal::Broken, ImageRefusal::Stopped));
        }
        Err(_) => return Err(ImageRefusal::Broken),
    }
    if ycck {
        ycck_to_cmyk(&mut samples);
    }
    // The working set is given back now the decoder is done with it.
    reservation.shrink_to(u64::try_from(samples.len()).unwrap_or(u64::MAX));
    Ok(DecodedImage {
        samples,
        reservation,
        description: ImageDescription {
            layout: SampleLayout {
                width,
                height,
                components,
                bits_per_component: 8,
            },
            alpha: None,
            colour: None,
        },
        complete: true,
    })
}

/// The decoder's cancellation check: spends `per_row` units of `fuel` at
/// each poll, once a row of blocks, and keeps the stop that ended it.
fn spender(
    fuel: Budget,
    stop: Arc<OnceLock<Stop>>,
    per_row: u64,
) -> impl Fn() -> bool + Send + Sync {
    move || match fuel.spend(per_row) {
        Ok(()) => false,
        Err(refusal) => {
            // Only the first stop is kept; a second poll cannot follow one
            // that stopped the decode.
            let _first = stop.set(refusal);
            true
        }
    }
}

/// The colour space the samples leave in, and whether they are YCCK to
/// be turned to CMYK after the decode: Table 13's transform, the
/// `APP14` marker's `adobe` code over `/ColorTransform`; a number of
/// components the image's colour space states other than 1, 3 and 4 as
/// that many bands.
fn out_colour<T: ZByteReaderTrait>(
    decoder: &JpegDecoder<T>,
    adobe: Option<u8>,
    params: &Dict<'_>,
    attributes: &ImageAttributes,
) -> Result<(ColorSpace, bool), ImageRefusal> {
    if let Some(components) = attributes.components
        && !matches!(components, 1 | 3 | 4)
    {
        let bands = NonZeroU32::new(u32::from(components)).ok_or(ImageRefusal::Broken)?;
        return Ok((ColorSpace::MultiBand(bands), false));
    }
    let input = decoder.input_colorspace().ok_or(ImageRefusal::Broken)?;
    let parameter = params.get::<u8>(COLOR_TRANSFORM);
    Ok(match decoder.info().map(|info| info.components) {
        Some(3) => {
            if adobe.or(parameter).unwrap_or(1) == 0 {
                // As stored: the decoder converts nothing it is asked to
                // give in the space it reads.
                (
                    if input == ColorSpace::YCbCr {
                        ColorSpace::YCbCr
                    } else {
                        ColorSpace::RGB
                    },
                    false,
                )
            } else {
                (ColorSpace::RGB, false)
            }
        }
        Some(4) => {
            let ycck = match adobe {
                Some(code) => code == 2,
                None => parameter == Some(1),
            };
            // As stored, whatever the decoder calls it, so that it
            // converts nothing; YCCK is turned to CMYK after.
            (
                if input == ColorSpace::YCCK {
                    ColorSpace::YCCK
                } else {
                    ColorSpace::CMYK
                },
                ycck,
            )
        }
        _ => (ColorSpace::Luma, false),
    })
}

/// The scale of the inverse DCT for an image drawn at `drawn`: the
/// smallest whose size is at least `drawn` on both sides; none where only
/// the whole frame is.
fn scale_for<T: ZByteReaderTrait>(
    decoder: &JpegDecoder<T>,
    (drawn_width, drawn_height): (u32, u32),
) -> Option<JpegScale> {
    SCALES.into_iter().find(|scale| {
        decoder
            .scaled_dimensions(*scale)
            .is_some_and(|(width, height)| {
                u64::try_from(width).is_ok_and(|width| width >= u64::from(drawn_width))
                    && u64::try_from(height).is_ok_and(|height| height >= u64::from(drawn_height))
            })
    })
}

/// The JPEG `data` at the image dictionary's size where its frame's area
/// exceeds the dictionary's, the copy's bytes reserved; as it is otherwise.
fn fitted<'d>(
    data: &'d [u8],
    attributes: &ImageAttributes,
    budget: &Budget,
) -> Result<(Cow<'d, [u8]>, Option<atomos_budget::Reservation>), ImageRefusal> {
    let unfitted = Ok((Cow::Borrowed(data), None));
    if attributes.width == 0
        || attributes.height == 0
        || attributes.width > LARGEST_SIDE
        || attributes.height > LARGEST_SIDE
    {
        return unfitted;
    }
    let Some(frame) = frame_marker(data) else {
        return unfitted;
    };
    // The frame's marker lies within `data`, so these cannot overflow.
    let (height_at, width_at) = (frame + 5, frame + 7);
    let (Some(height), Some(width)) = (side(data, height_at), side(data, width_at)) else {
        return unfitted;
    };
    let frame_area = u64::from(width) * u64::from(height);
    let image_area = u64::from(attributes.width) * u64::from(attributes.height);
    if frame_area <= image_area {
        return unfitted;
    }
    let reservation = budget.reserve(u64::try_from(data.len()).unwrap_or(u64::MAX))?;
    let mut copy = data.to_vec();
    for (at, value) in [(height_at, attributes.height), (width_at, attributes.width)] {
        let bytes = u16::try_from(value).unwrap_or(u16::MAX).to_be_bytes();
        // `side` read both bytes at `at`: they are there to write.
        for (byte, written) in copy.iter_mut().skip(at).zip(bytes) {
            *byte = written;
        }
    }
    Ok((Cow::Owned(copy), Some(reservation)))
}

/// The two bytes at `at`, big-endian.
fn side(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *data.get(at)?,
        *data.get(at.checked_add(1)?)?,
    ]))
}

/// The offset of the first start-of-frame marker (SOF0 to SOF15 but DHT,
/// JPG and DAC; T.81 Table B.1).
fn frame_marker(data: &[u8]) -> Option<usize> {
    marker(data, |_, marker| {
        matches!(marker, 0xC0..=0xCF) && !matches!(marker, 0xC4 | 0xC8 | 0xCC)
    })
}

/// The transform code of the first Adobe `APP14` marker before the scan:
/// its segment's identifier `Adobe`, then version, two flag words and the
/// code (Adobe's Technical Note 5116).
fn adobe_transform(data: &[u8]) -> Option<u8> {
    let at = marker(data, |at, marker| {
        marker == 0xEE && data.get(at.saturating_add(4)..at.saturating_add(9)) == Some(b"Adobe")
    })?;
    data.get(at.checked_add(15)?).copied()
}

/// The offset of the first marker before the first scan that `wanted`
/// takes, given its offset and its code; each marker segment before it
/// skipped by its length.
fn marker(data: &[u8], wanted: impl Fn(usize, u8) -> bool) -> Option<usize> {
    let mut at = 0_usize;
    while at.checked_add(1).is_some_and(|next| next < data.len()) {
        if data.get(at) != Some(&0xFF) {
            at += 1;
            continue;
        }
        let marker = *data.get(at.checked_add(1)?)?;
        if wanted(at, marker) {
            return Some(at);
        }
        match marker {
            // The scan: no marker of the header follows.
            0xDA => return None,
            // A fill byte before a marker.
            0xFF => at += 1,
            // Markers without a length: SOI, EOI, TEM, and a stuffed byte.
            0xD8 | 0xD9 | 0x01 | 0x00 => at = at.checked_add(2)?,
            _ => {
                let length = side(data, at.checked_add(2)?)?;
                at = at.checked_add(2)?.checked_add(usize::from(length))?;
            }
        }
    }
    None
}

/// Converts YCCK samples to CMYK in place, by pdf.js's formula (its
/// `jpg.js`, `_convertYcckToCmyk`): the YCbCr part turned to RGB and
/// subtracted from white; K kept.
fn ycck_to_cmyk(samples: &mut [u8]) {
    for sample in samples.as_chunks_mut::<4>().0 {
        let luma = f32::from(sample[0]);
        let blue = f32::from(sample[1]);
        let red = f32::from(sample[2]);
        sample[0] = byte(434.456 - luma - 1.402 * red);
        sample[1] = byte(119.541 - luma + 0.344 * blue + 0.714 * red);
        sample[2] = byte(481.816 - luma - 1.772 * blue);
    }
}

/// `value` clamped to a byte.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the value is clamped to 0..=255 first, so the conversion keeps it whole"
)]
fn byte(value: f32) -> u8 {
    value.clamp(0.0, 255.0) as u8
}
