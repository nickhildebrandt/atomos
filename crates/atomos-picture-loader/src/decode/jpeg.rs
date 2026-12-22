// SPDX-License-Identifier: GPL-3.0-or-later

//! A JPEG decoded by `zune-jpeg`, strictly: at the smallest scale of its
//! inverse DCT that still holds the frame asked for, or whole.
//!
//! The inverse DCT of a block's coefficients at a half, a quarter or an
//! eighth of its eight samples a side gives the block's picture at that
//! scale directly (libjpeg's `scale_num` over `scale_denom`; `zune-jpeg`'s
//! `JpegScale`): for a 24-megapixel photo shown on a screen, a half or a
//! quarter of the samples are decoded, and the resize to the frame (in
//! linear light, `resize`) runs from there. The scale is the smallest of
//! those whose size is at least the frame's on both sides, so that the
//! last step is always a reduction by the resize; a frame larger than the
//! half decodes whole (decision 0247, §6). The frame is the box's either
//! way round: the decode does not wait for the metadata that says which
//! way the picture is shown, which is read beside it.
//!
//! The reduced transform is a low-pass of the samples as they are stored:
//! it averages their code values, not their light, over the factor it
//! reduces by -- the error the linear resize avoids, made over that
//! factor alone (measurement 0173, its second addendum).
//!
//! Grey JPEGs stay grey, colour ones are RGB: YCbCr converted, and CMYK
//! and YCCK converted by the decoder's own formula. A JPEG whose data ends
//! early or breaks the standard is refused, not shown in part.

use atomos_image_viewer_model::picture::LONGEST_SIDE;
use atomos_picture::protocol::{self, MemoryFormat, Refusal};
use zune_jpeg::JpegDecoder;
use zune_jpeg::zune_core::bytestream::ZCursor;
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::{DecoderOptions, JpegScale};

use super::{Decoded, Description, Raster, bounded};

/// The scales of the inverse DCT a decode may take, the smallest first.
const SCALES: [JpegScale; 3] = [JpegScale::Eighth, JpegScale::Quarter, JpegScale::Half];

/// `bytes` decoded at the smallest scale whose size holds the frames of
/// its stored size fitted into `within` either way round, or whole where
/// none does or no box is given.
pub(super) fn decode(bytes: &[u8], within: Option<(u32, u32)>) -> Result<Decoded, Refusal> {
    let longest = usize::try_from(LONGEST_SIDE).unwrap_or(usize::MAX);
    let options = DecoderOptions::default()
        .set_strict_mode(true)
        .set_max_width(longest)
        .set_max_height(longest);
    let mut decoder = JpegDecoder::new_with_options(ZCursor::new(bytes), options);
    decoder.decode_headers().map_err(|_| Refusal::Corrupt)?;
    let (width, height) = decoder.dimensions().ok_or(Refusal::Corrupt)?;
    let width = u32::try_from(width).map_err(|_| Refusal::TooManyPixels)?;
    let height = u32::try_from(height).map_err(|_| Refusal::TooManyPixels)?;
    bounded(width, height)?;
    let grey = decoder.input_colorspace() == Some(ColorSpace::Luma);
    let (output, memory) = if grey {
        (ColorSpace::Luma, MemoryFormat::G8)
    } else {
        (ColorSpace::RGB, MemoryFormat::R8g8b8)
    };
    decoder.set_options(options.jpeg_set_out_colorspace(output));
    let description = decoder
        .icc_profile()
        .map_or(Description::Unmanaged, Description::Icc);
    let frame = within.map(|(box_width, box_height)| {
        let along = protocol::fitted(width, height, box_width, box_height);
        let across = protocol::fitted(width, height, box_height, box_width);
        (along.0.max(across.0), along.1.max(across.1))
    });
    let scaled = frame.and_then(|frame| {
        SCALES.into_iter().find_map(|scale| {
            let (scaled_width, scaled_height) = decoder.scaled_dimensions(scale)?;
            let scaled = (
                u32::try_from(scaled_width).ok()?,
                u32::try_from(scaled_height).ok()?,
            );
            (scaled.0 >= frame.0 && scaled.1 >= frame.1).then_some((scale, scaled))
        })
    });
    let raster = match scaled {
        Some((scale, (scaled_width, scaled_height))) => {
            let length = decoder
                .scaled_output_buffer_size(scale)
                .ok_or(Refusal::Corrupt)?;
            let mut pixels = vec![0; length];
            decoder
                .decode_scaled_into(scale, &mut pixels)
                .map_err(|_| Refusal::Corrupt)?;
            Raster {
                width: scaled_width,
                height: scaled_height,
                memory,
                pixels,
            }
        }
        None => Raster {
            width,
            height,
            memory,
            pixels: decoder.decode().map_err(|_| Refusal::Corrupt)?,
        },
    };
    Ok(Decoded {
        raster,
        stored_width: width,
        stored_height: height,
        description,
    })
}
