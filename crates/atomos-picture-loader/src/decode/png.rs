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
//! glycin and the web take them. PNG has no reduced decode: a frame is its
//! region at the picture's own scale.
//!
//! The profile is no byte of `png`'s: the decoder passes its `iCCP` over,
//! and the one reader of a PNG's framing finds it (`atomos_png::profile`),
//! its stream inflated by the one bounded decoder only as far as the
//! profile's door reads it (`atomos_colour::Embedded`), a byte past the
//! bound of a profile's bytes at the most. `png` would inflate it within
//! the whole decode's budget and drop one past it silently; here one past
//! the bound is dropped and said ([`Decoded::dropped`]), and one that
//! does not inflate, or whose chunk is malformed, is no description.

use std::io::Cursor;

use atomos_colour::{Embedded, MOST_PROFILE_BYTES, Ungathered};
use atomos_picture::protocol::{Dropped, Refusal, Sides};
use atomos_raster::{Alpha, Channels, Colour, Form, Layout, MOST_PIXELS, Raster, Sample};

use super::{Decoded, Wanted, bounded, cut, region, stated};

/// The bytes the decoder may allocate: the largest picture allowed at
/// sixteen bits a sample with alpha, and a mebibyte for its chunks.
const DECODER_BYTES: u64 = MOST_PIXELS * 8 + (1 << 20);

/// `bytes` decoded whole, the region `wanted` names cut from it, within
/// the most bytes `wanted` lets the decode hold: the decoder's own
/// allocations held to them as well.
pub(super) fn decode(bytes: &[u8], wanted: Wanted) -> Result<Decoded, Refusal> {
    let most = wanted
        .most
        .map_or(DECODER_BYTES, |most| most.min(DECODER_BYTES));
    let limits = png::Limits {
        bytes: usize::try_from(most).unwrap_or(usize::MAX),
    };
    let mut decoder = png::Decoder::new_with_limits(Cursor::new(bytes), limits);
    decoder.set_transformations(png::Transformations::EXPAND);
    decoder.set_ignore_text_chunk(true);
    decoder.set_ignore_iccp_chunk(true);
    // The header first, so that a picture past a bound is refused by its
    // kind with the sides it declares, before the chunks after it are read.
    let (width, height) = decoder
        .read_header_info()
        .map_err(|error| refusal(&error, None))?
        .size();
    bounded(width, height)?;
    let sides = Sides { width, height };
    let region = region(wanted, width, height)?;
    // Within the bounds, the pixels fit the decoder's bytes: what the
    // decoder refuses as it reads the chunks before the pixels -- their
    // profile and text skipped, the profile found by `atomos_png` -- is a
    // corrupt picture.
    let mut reader = decoder.read_info().map_err(|_| Refusal::Corrupt)?;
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
    let (colour, profile, dropped) = described(reader.info(), bytes);
    let animated = reader.info().animation_control.is_some();
    // Expanded, a PNG's samples are one to four a pixel, as the
    // transformations leave them: held to the request's bytes, with the
    // region cut from them and their colours' conversion, before the
    // buffer is allocated.
    let orders = [
        Channels::Grey,
        Channels::GreyAlpha,
        Channels::Rgb,
        Channels::Rgba,
    ];
    let (kind, depth) = reader.output_color_type();
    let sixteen = depth == png::BitDepth::Sixteen;
    let channels = *orders
        .get(kind.samples().wrapping_sub(1))
        .ok_or(Refusal::Corrupt)?;
    let sample = if sixteen {
        Sample::U16_WHOLE
    } else {
        Sample::U8
    };
    wanted.bounded(
        sides,
        (width, height),
        (region.width, region.height),
        (channels, sample),
        &colour,
        profile.as_ref(),
    )?;
    // A buffer past the address space's numbers is past the decoder's
    // bytes all the more.
    let length = reader
        .output_buffer_size()
        .ok_or(Refusal::TooManyPixels(Some(sides)))?;
    let mut pixels = vec![0; length];
    let output = reader
        .next_frame(&mut pixels)
        .map_err(|error| refusal(&error, Some(sides)))?;
    pixels.truncate(output.buffer_size());
    if sixteen {
        // PNG's samples are big-endian; a raster's are little-endian.
        for sample in pixels.as_chunks_mut::<2>().0 {
            sample.swap(0, 1);
        }
    }
    let form = Form {
        width,
        height,
        layout: Layout::Interleaved(channels),
        sample,
        alpha: if channels.alpha().is_some() {
            Alpha::Straight
        } else {
            Alpha::None
        },
        colour,
    };
    let raster = Raster::packed(form, pixels).map_err(|_| Refusal::Corrupt)?;
    Ok(Decoded {
        raster: cut(raster, region, 1)?,
        stored_width: width,
        stored_height: height,
        region,
        reduction: 1,
        profile,
        dropped,
        animated,
    })
}

/// What the helper answers for the decoder's `error`, the picture's
/// `sides` where its header was read: a decode past the decoder's bytes
/// holds more pixels than the helper may; every other is corrupt.
fn refusal(error: &png::DecodingError, sides: Option<Sides>) -> Refusal {
    match error {
        png::DecodingError::LimitsExceeded => Refusal::TooManyPixels(sides),
        png::DecodingError::IoError(_)
        | png::DecodingError::Format(_)
        | png::DecodingError::Parameter(_) => Refusal::Corrupt,
    }
}

/// How the picture `png`, whose chunks before its pixels `info` holds,
/// describes its colours: its `cICP`'s code points, else sRGB's with its
/// profile beside -- or what was dropped of it --, else sRGB's.
fn described(info: &png::Info<'_>, png: &[u8]) -> (Colour, Option<Embedded>, Option<Dropped>) {
    if let Some(points) = info.coding_independent_code_points {
        let colour = stated([
            points.color_primaries,
            points.transfer_function,
            points.matrix_coefficients,
            u8::from(points.is_video_full_range_image),
        ]);
        return (colour, None, None);
    }
    // The stream's own bound is the door's and a byte: past it, the door
    // has stopped reading.
    let bound = MOST_PROFILE_BYTES as u64 + 1;
    match atomos_png::profile::profile(png, bound) {
        Ok(Some(stream)) => match Embedded::gathered(stream) {
            Ok(profile) => (Colour::SRGB, Some(profile), None),
            Err(Ungathered::Past) => (Colour::SRGB, None, Some(Dropped::ProfileBound)),
            Err(Ungathered::Unread(_)) => (Colour::SRGB, None, None),
        },
        Ok(None) | Err(_) => (Colour::SRGB, None, None),
    }
}

#[cfg(test)]
mod tests {
    use atomos_picture::protocol::{Refusal, Sides};

    use super::refusal;

    /// Verifies: REQ-FORMAT-260's kind for PNG and REQ-FORMAT-283: the
    /// decoder's refusal of its bytes is the count's, carrying the sides
    /// where the header was read and none before it; every other refusal is
    /// a corrupt picture. Technique: partition of `png::DecodingError`'s
    /// kinds. Oracle: the refusal each kind is specified to give.
    #[test]
    fn a_refusal_of_the_decoder_is_the_count_s_where_its_bytes_end_and_else_corrupt() {
        let sides = Some(Sides {
            width: 3,
            height: 4,
        });
        assert_eq!(
            refusal(&png::DecodingError::LimitsExceeded, sides),
            Refusal::TooManyPixels(sides)
        );
        assert_eq!(
            refusal(&png::DecodingError::LimitsExceeded, None),
            Refusal::TooManyPixels(None)
        );
        let cut = png::DecodingError::IoError(std::io::ErrorKind::UnexpectedEof.into());
        assert_eq!(refusal(&cut, sides), Refusal::Corrupt);
    }
}
