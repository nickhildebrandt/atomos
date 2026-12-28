// SPDX-License-Identifier: GPL-3.0-or-later

//! A PNG decoded by `png`: its palette and its transparency expanded, its
//! samples of fewer than eight bits widened to eight, sixteen-bit samples
//! kept and turned little-endian, so that its pixels are grey, grey and
//! alpha, RGB or RGBA, eight or sixteen bits each. An animated PNG's
//! default picture is decoded; its animation is no frame of this helper's,
//! and is said as more images (`Decoded::animated`, read from its `acTL`).
//!
//! Its colours are described by its `cICP` chunk where it has one, which
//! the third edition of PNG puts before every other, and by its `iCCP`
//! profile otherwise; `sRGB`, `gAMA` and `cHRM` alone are taken as sRGB, as
//! glycin and the web take them.

use std::io::Cursor;

use atomos_picture::protocol::{MOST_PIXELS, MemoryFormat, Refusal};

use super::{Decoded, Description, Raster, bounded};

/// The bytes the decoder may allocate: the largest picture allowed at
/// sixteen bits a sample with alpha, and a mebibyte for its chunks.
const DECODER_BYTES: u64 = MOST_PIXELS * 8 + (1 << 20);

/// `bytes` decoded whole.
pub(super) fn decode(bytes: &[u8]) -> Result<Decoded, Refusal> {
    let limits = png::Limits {
        bytes: usize::try_from(DECODER_BYTES).unwrap_or(usize::MAX),
    };
    let mut decoder = png::Decoder::new_with_limits(Cursor::new(bytes), limits);
    decoder.set_transformations(png::Transformations::EXPAND);
    decoder.set_ignore_text_chunk(true);
    let mut reader = decoder.read_info().map_err(|_| Refusal::Corrupt)?;
    let (width, height) = reader.info().size();
    bounded(width, height)?;
    // A palette of other than whole entries is corrupt: `png` 0.18.1
    // panics on the one to two bytes left over as it expands the first row
    // (found by the fuzz target `decode_picture_png`). A palette of more
    // than 256 entries `png` refuses itself, by its chunk's length.
    if reader
        .info()
        .palette
        .as_deref()
        .is_some_and(|palette| palette.len() % 3 != 0)
    {
        return Err(Refusal::Corrupt);
    }
    let description = described(reader.info());
    let animated = reader.info().animation_control.is_some();
    let length = reader.output_buffer_size().ok_or(Refusal::TooManyPixels)?;
    let mut pixels = vec![0; length];
    #[cfg(feature = "counted")]
    super::counted::decoded();
    let output = reader
        .next_frame(&mut pixels)
        .map_err(|_| Refusal::Corrupt)?;
    let sixteen = output.bit_depth == png::BitDepth::Sixteen;
    let channels = output.color_type.samples();
    let memory = MemoryFormat::of(channels, sixteen).ok_or(Refusal::Corrupt)?;
    pixels.truncate(output.buffer_size());
    if sixteen {
        // PNG's samples are big-endian; a frame's are little-endian.
        for sample in pixels.as_chunks_mut::<2>().0 {
            sample.swap(0, 1);
        }
    }
    Ok(Decoded {
        raster: Raster {
            width,
            height,
            memory,
            pixels,
        },
        stored_width: width,
        stored_height: height,
        description,
        animated,
    })
}

/// How `info` describes the picture's colours: its `cICP`, else its
/// profile, else nothing.
fn described(info: &png::Info<'_>) -> Description {
    if let Some(points) = info.coding_independent_code_points {
        return Description::Cicp([
            points.color_primaries,
            points.transfer_function,
            points.matrix_coefficients,
            u8::from(points.is_video_full_range_image),
        ]);
    }
    info.icc_profile
        .as_deref()
        .map_or(Description::Unmanaged, |profile| {
            Description::Icc(profile.to_vec())
        })
}
