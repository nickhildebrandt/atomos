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
//!
//! The profile is no byte of `png`'s: the decoder passes its `iCCP` over,
//! and the one reader of a PNG's framing finds it (`atomos_png::profile`),
//! its stream inflated by the one bounded decoder only as far as the
//! profile's door reads it (`atomos_colour::Embedded`), a byte past the
//! bound of a profile's bytes at the most. `png` would inflate it within
//! the whole decode's budget and drop one past it silently; here one past
//! the bound is dropped and said ([`Description::Dropped`]), and one that
//! does not inflate, or whose chunk is malformed, is no description.

use std::io::Cursor;

use atomos_colour::{Embedded, MOST_PROFILE_BYTES, Ungathered};
use atomos_picture::protocol::{Dropped, MOST_PIXELS, MemoryFormat, Refusal};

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
    decoder.set_ignore_iccp_chunk(true);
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
    let description = described(reader.info(), bytes);
    let animated = reader.info().animation_control.is_some();
    let length = reader.output_buffer_size().ok_or(Refusal::TooManyPixels)?;
    let mut pixels = vec![0; length];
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

/// How the picture `png`, whose chunks before its pixels `info` holds,
/// describes its colours: its `cICP`, else its profile, else nothing.
fn described(info: &png::Info<'_>, png: &[u8]) -> Description {
    if let Some(points) = info.coding_independent_code_points {
        return Description::Cicp([
            points.color_primaries,
            points.transfer_function,
            points.matrix_coefficients,
            u8::from(points.is_video_full_range_image),
        ]);
    }
    // The stream's own bound is the door's and a byte: past it, the door
    // has stopped reading.
    let bound = MOST_PROFILE_BYTES as u64 + 1;
    match atomos_png::profile::profile(png, bound) {
        Ok(Some(stream)) => match Embedded::gathered(stream) {
            Ok(profile) => Description::Icc(profile),
            Err(Ungathered::Past) => Description::Dropped(Dropped::ProfileBound),
            Err(Ungathered::Unread(_)) => Description::Unmanaged,
        },
        Ok(None) | Err(_) => Description::Unmanaged,
    }
}
