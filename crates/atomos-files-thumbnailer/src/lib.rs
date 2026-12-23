// SPDX-License-Identifier: GPL-3.0-or-later

//! The thumbnailer's confinement and its work, a library so that the probe
//! of its tests (`tests/confined.rs`) lays the same layers with the same
//! limits and list and does the same work, and so that its tests make a
//! thumbnail in their own process (§5d rule 4). The program is
//! `src/main.rs`.
//!
//! The helper (decision 0139) is handed an image Files must not trust,
//! decodes it with the memory-safe decoders glycin uses -- `png` and
//! `zune-jpeg`, Rust, no C loader -- and answers a thumbnail in the
//! protocol of `atomos_files_model::thumbnail`. Before it reads a byte of
//! the image it has taken its descriptors ([`given`]) and confined itself
//! ([`confine`]) by its [`LIMITS`] and its list of system calls,
//! `data/system-calls`, the trace of its reference work.
//!
//! An image is refused before its pixels are allocated where it declares
//! more than `MAXIMUM_PIXELS`: each decoder reads the header first, and
//! the size it declares is checked before the pixels are decoded
//! ([`decode`]). The image is then decoded whole and scaled by the mean of
//! the box each thumbnail pixel covers, and turned as its Exif orientation
//! says ([`orientation`]), a JPEG's or a PNG's. An image longer than
//! `MAXIMUM_IMAGE_BYTES` is refused at the first byte beyond them; one the
//! decoder refuses -- a truncated one among them -- is corrupt.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, Cursor, Read, Write};
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;

use atomos_confinement::layers::{self, Confinement, Limits};
use atomos_confinement::system_calls::AllowList;
use atomos_files_model::thumbnail::{
    Answer, MAXIMUM_IMAGE_BYTES, MAXIMUM_PIXELS, REQUEST_LENGTH, Refusal, Request, Thumbnail,
};
use zune_jpeg::JpegDecoder;
use zune_jpeg::zune_core::bytestream::ZCursor;
use zune_jpeg::zune_core::options::DecoderOptions;

/// The helper's limits: the decoder's budget of a gibibyte and a quarter --
/// an image at `MAXIMUM_PIXELS` is 512 MiB decoded, and a progressive JPEG's
/// coefficients at most as much again -- no file grown, eight descriptors,
/// and four seconds of processor time: an image at the limit of pixels is
/// decoded and scaled in under one on the development host.
pub const LIMITS: Limits = Limits {
    address_space: (1 << 30) + (256 << 20),
    file_size: 0,
    descriptors: 8,
    processor_seconds: 4,
};

/// The helper's list of system calls, compiled in: the trace of its
/// reference work (`tests/confined.rs` makes it again with
/// `ATOMOS_BLESS=1`).
pub const SYSTEM_CALLS: &str = include_str!("../data/system-calls");

/// The bytes a format is told by: PNG's signature is eight.
const SIGNATURE: u64 = 8;

/// PNG's signature.
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

/// The bytes every JPEG begins with: the start of the image, and the
/// first marker's.
const JPEG: &[u8] = b"\xff\xd8\xff";

/// The helper's list: [`SYSTEM_CALLS`] read. A list that did not read
/// would be no list at all -- every call ends the helper -- and the tests
/// read it, so that none ships.
#[must_use]
pub fn system_calls() -> AllowList {
    AllowList::read(SYSTEM_CALLS).unwrap_or_else(|_| AllowList::of([]))
}

/// What the helper is handed: the image, descriptor 0, and the channel,
/// descriptor 1.
#[derive(Debug)]
pub struct Given {
    /// The image, read-only.
    pub image: File,
    /// The channel to Files.
    pub channel: UnixStream,
}

/// The helper's descriptors taken, while a descriptor may still be copied.
///
/// # Errors
///
/// What the kernel answered where one could not be copied.
#[expect(
    clippy::disallowed_methods,
    reason = "standard output is the helper's channel to the app that started it, no person's (CONTRIBUTING.md §6b)"
)]
pub fn given() -> Result<Given, io::Error> {
    let image = io::stdin().as_fd().try_clone_to_owned()?;
    let channel = io::stdout().as_fd().try_clone_to_owned()?;
    Ok(Given {
        image: File::from(image),
        channel: UnixStream::from(channel),
    })
}

/// The helper confined by its limits and its list, for good: first thing
/// after [`given`], while it has one thread. A layer that
/// cannot be laid ends it (`layers::confine`).
pub fn confine() {
    layers::confine(&Confinement {
        limits: LIMITS,
        system_calls: &system_calls(),
    });
}

/// The helper's work on what it was handed: [`serve`]d, or nothing where
/// its descriptors could not be taken -- there is nothing to answer on --
/// and why it ended said to the journal (`layers::ended`). `given` is
/// borrowed and never dropped: closing a descriptor is a call off the
/// helper's list.
pub fn work(given: &mut Result<Given, io::Error>) {
    match given {
        Ok(Given { image, channel }) => {
            let failed = serve(image, channel);
            layers::ended("the thumbnailer's work ended", &failed);
        }
        Err(error) => layers::ended("the thumbnailer's descriptors could not be taken", error),
    }
}

/// The helper's work: the request read from `channel`, the thumbnail of
/// `image` made or refused, the answer written, and the channel waited on
/// until the parent ends the helper. A channel that fails, or that the
/// parent closes without ending the helper, ends the work: what it
/// answered is returned -- an unexpected end of file for the one closed.
pub fn serve(image: &mut impl Read, channel: &mut (impl Read + Write)) -> io::Error {
    let answer = requested(channel).map_or(Answer::Refused(Refusal::Request), |size| {
        thumbnail(image, size)
    });
    // A parent that is gone hears nothing: the failed answer ends the work.
    if let Err(error) = channel.write_all(&answer.bytes()) {
        return error;
    }
    let mut byte = [0; 1];
    loop {
        match channel.read(&mut byte) {
            Ok(0) => return io::ErrorKind::UnexpectedEof.into(),
            Ok(_) => {}
            Err(error) => return error,
        }
    }
}

/// The size the request on `channel` asks for: none where it is no
/// request.
fn requested(channel: &mut impl Read) -> Option<u32> {
    let mut request = [0; REQUEST_LENGTH];
    channel.read_exact(&mut request).ok()?;
    Request::read(&request).ok().map(Request::size)
}

/// The answer for `image` at `size`: its thumbnail, or why there is none.
pub fn thumbnail(image: &mut impl Read, size: u32) -> Answer {
    match made(image, size) {
        Ok(thumbnail) => Answer::Made(thumbnail),
        Err(refusal) => Answer::Refused(refusal),
    }
}

/// The thumbnail of `image` whose longest side is at most `size` pixels:
/// its format told by its first bytes, then all of it read, up to
/// [`MAXIMUM_IMAGE_BYTES`], and [`decode`]d.
fn made(image: &mut impl Read, size: u32) -> Result<Thumbnail, Refusal> {
    let mut bytes = Vec::new();
    image
        .take(SIGNATURE)
        .read_to_end(&mut bytes)
        .map_err(|_| Refusal::Unreadable)?;
    format(&bytes).ok_or(Refusal::Unsupported)?;
    image
        .take(MAXIMUM_IMAGE_BYTES + 1 - SIGNATURE)
        .read_to_end(&mut bytes)
        .map_err(|_| Refusal::Unreadable)?;
    if u64::try_from(bytes.len()).map_or(true, |length| length > MAXIMUM_IMAGE_BYTES) {
        return Err(Refusal::TooLarge);
    }
    decode(&bytes, size)
}

/// The thumbnail of the image `bytes` whose longest side is at most `size`
/// pixels, decoded by the memory-safe decoders glycin uses -- `png` and
/// `zune-jpeg` -- after its header: an image that declares no pixels or
/// more than [`MAXIMUM_PIXELS`] is refused before its pixels are
/// allocated, and one the decoder refuses, a truncated one among them, is
/// [`Refusal::Corrupt`].
///
/// # Errors
///
/// [`Refusal::Unsupported`] where `bytes` are no PNG and no JPEG,
/// [`Refusal::TooManyPixels`] and [`Refusal::Corrupt`] as above.
pub fn decode(bytes: &[u8], size: u32) -> Result<Thumbnail, Refusal> {
    match format(bytes).ok_or(Refusal::Unsupported)? {
        Format::Png => png(bytes, size),
        Format::Jpeg => jpeg(bytes, size),
    }
}

/// The formats the helper decodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    /// PNG.
    Png,
    /// JPEG.
    Jpeg,
}

/// The format `first` -- the image's first bytes -- begins: PNG or JPEG,
/// by its signature, never by a name the image's file was given.
fn format(first: &[u8]) -> Option<Format> {
    if first.starts_with(PNG) {
        Some(Format::Png)
    } else if first.starts_with(JPEG) {
        Some(Format::Jpeg)
    } else {
        None
    }
}

/// A PNG decoded: its palette and grey expanded and its samples cut to
/// eight bits, so that its pixels are grey, grey and alpha, RGB or RGBA.
fn png(bytes: &[u8], size: u32) -> Result<Thumbnail, Refusal> {
    let mut decoder = png::Decoder::new(Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    decoder.set_ignore_text_chunk(true);
    decoder.set_ignore_iccp_chunk(true);
    let mut reader = decoder.read_info().map_err(|_| Refusal::Corrupt)?;
    let (width, height) = reader.info().size();
    let turned = reader
        .info()
        .exif_metadata
        .as_deref()
        .map_or(1, orientation);
    let target = fitted(width, height, size).ok_or(Refusal::TooManyPixels)?;
    let length = reader.output_buffer_size().ok_or(Refusal::Corrupt)?;
    let mut pixels = vec![0; length];
    let output = reader
        .next_frame(&mut pixels)
        .map_err(|_| Refusal::Corrupt)?;
    scaled(
        &Decoded {
            width,
            height,
            // Eight bits a sample: a row's bytes are its pixels' samples.
            channels: output.line_size / usize::try_from(width).map_err(|_| Refusal::Corrupt)?,
            line: output.line_size,
            pixels: &pixels,
        },
        target,
    )
    .map(|thumbnail| oriented(&thumbnail, turned))
}

/// A JPEG decoded as RGB, strictly: a JPEG whose data ends early or breaks
/// the standard is refused rather than shown in part. Its header is read
/// first, its pixels allocated only within [`MAXIMUM_PIXELS`].
fn jpeg(bytes: &[u8], size: u32) -> Result<Thumbnail, Refusal> {
    let options = DecoderOptions::default()
        .set_strict_mode(true)
        .set_max_width(usize::from(u16::MAX))
        .set_max_height(usize::from(u16::MAX));
    let mut decoder = JpegDecoder::new_with_options(ZCursor::new(bytes), options);
    decoder.decode_headers().map_err(|_| Refusal::Corrupt)?;
    let info = decoder.info().ok_or(Refusal::Corrupt)?;
    let turned = decoder.exif().map_or(1, |exif| orientation(exif));
    let (width, height) = (u32::from(info.width), u32::from(info.height));
    let target = fitted(width, height, size).ok_or(Refusal::TooManyPixels)?;
    let pixels = decoder.decode().map_err(|_| Refusal::Corrupt)?;
    scaled(
        &Decoded {
            width,
            height,
            channels: 3,
            line: usize::try_from(width).map_err(|_| Refusal::Corrupt)? * 3,
            pixels: &pixels,
        },
        target,
    )
    .map(|thumbnail| oriented(&thumbnail, turned))
}

/// The orientation tag of Exif, TIFF's 0x0112, in the first image file
/// directory of `tiff` -- the Exif data from its TIFF header on, as a
/// JPEG's APP1 segment after `Exif\0\0` and a PNG's eXIf chunk hold it:
/// how the stored pixels are turned to be shown, 1 to 8. Read by a bounded
/// parser of its own, in either byte order, every read checked against the
/// length; data that is no TIFF, malformed or without the tag is 1, as it
/// is stored, never an error.
#[must_use]
pub fn orientation(tiff: &[u8]) -> u8 {
    tagged(tiff)
        .filter(|turned| (1..=8).contains(turned))
        .unwrap_or(1)
}

/// The orientation tag's value in `tiff`, if it is there and is a SHORT.
fn tagged(tiff: &[u8]) -> Option<u8> {
    let little = match tiff.get(..2)? {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let bytes = |at: usize| -> Option<[u8; 4]> {
        let mut four = [0; 4];
        four.copy_from_slice(tiff.get(at..at.checked_add(4)?)?);
        Some(four)
    };
    let short = |at: usize| -> Option<u16> {
        let [first, second] = tiff.get(at..at.checked_add(2)?)?.try_into().ok()?;
        Some(if little {
            u16::from_le_bytes([first, second])
        } else {
            u16::from_be_bytes([first, second])
        })
    };
    let long = |at: usize| -> Option<u32> {
        let four = bytes(at)?;
        Some(if little {
            u32::from_le_bytes(four)
        } else {
            u32::from_be_bytes(four)
        })
    };
    if short(2)? != 42 {
        return None;
    }
    let directory = usize::try_from(long(4)?).ok()?;
    let entries = short(directory)?;
    for index in 0..usize::from(entries) {
        let entry = directory.checked_add(2 + index * 12)?;
        if short(entry)? == 0x0112 {
            // A SHORT, its value in the first two bytes of the field.
            return if short(entry + 2)? == 3 {
                u8::try_from(short(entry + 8)?).ok()
            } else {
                None
            };
        }
    }
    None
}

/// `thumbnail` turned as Exif's `orientation` says to show it: 2 mirrored
/// left to right, 3 turned half round, 4 mirrored top to bottom, 5
/// transposed, 6 turned a quarter clockwise, 7 transversed, 8 a quarter
/// anticlockwise -- 5 to 8 with width and height swapped -- and 1 as it
/// is. Turned once it is scaled, so that the work is the thumbnail's size;
/// the size it was fitted to bounds both sides, so a turned thumbnail fits
/// as well.
fn oriented(thumbnail: &Thumbnail, orientation: u8) -> Thumbnail {
    let (wide, high) = (thumbnail.width, thumbnail.height);
    let (width, height) = if orientation >= 5 {
        (high, wide)
    } else {
        (wide, high)
    };
    let mut pixels = Vec::with_capacity(thumbnail.pixels.len());
    for y in 0..height {
        for x in 0..width {
            let (from_x, from_y) = match orientation {
                2 => (wide - 1 - x, y),
                3 => (wide - 1 - x, high - 1 - y),
                4 => (x, high - 1 - y),
                5 => (y, x),
                6 => (y, high - 1 - x),
                7 => (wide - 1 - y, high - 1 - x),
                8 => (wide - 1 - y, x),
                _ => (x, y),
            };
            let at = usize::try_from(from_y * thumbnail.stride + from_x * 4).unwrap_or(usize::MAX);
            let pixel = thumbnail
                .pixels
                .get(at..at.saturating_add(4))
                .unwrap_or(&[0; 4]);
            pixels.extend_from_slice(pixel);
        }
    }
    Thumbnail {
        width,
        height,
        stride: width * 4,
        pixels,
    }
}

/// An image's pixels as a decoder left them: eight bits a sample, grey (1
/// sample), grey and alpha (2), RGB (3) or RGBA (4), rows of `line` bytes.
#[derive(Debug)]
struct Decoded<'a> {
    /// The pixels of a row.
    width: u32,
    /// The rows.
    height: u32,
    /// The samples of a pixel.
    channels: usize,
    /// The bytes of a row.
    line: usize,
    /// The rows, top to bottom.
    pixels: &'a [u8],
}

/// The size an image of `width` by `height` pixels is scaled to for a
/// thumbnail whose longest side is at most `size`: its own where it is no
/// larger, the longest side `size` and the other in proportion, at least a
/// pixel, where it is -- and none where it declares no pixels or more than
/// [`MAXIMUM_PIXELS`].
#[must_use]
pub fn fitted(width: u32, height: u32, size: u32) -> Option<(u32, u32)> {
    let wide = u64::from(width);
    let high = u64::from(height);
    // Both below 2^32: the product holds.
    if wide == 0 || high == 0 || wide * high > MAXIMUM_PIXELS {
        return None;
    }
    let size = u64::from(size);
    let longest = wide.max(high);
    if longest <= size {
        return Some((width, height));
    }
    let scaled = |side: u64| u32::try_from(((side * size + longest / 2) / longest).max(1));
    Some((scaled(wide).ok()?, scaled(high).ok()?))
}

/// The samples of a box taken at most along each side: a thumbnail's pixel
/// is the mean of at most sixteen of the image's, evenly spread over the
/// box, so that the work is bounded by the thumbnail's size, not the
/// image's.
const SAMPLES: usize = 4;

/// `decoded` scaled to `target`, `(width, height)`, as a thumbnail's pixels:
/// RGBA, straight alpha, a pixel without alpha opaque, the rows packed. Each
/// pixel is the mean of the box of the image it covers -- of at most
/// [`SAMPLES`] by [`SAMPLES`] of its pixels -- its colour weighted by alpha,
/// so that a transparent pixel lends a neighbour no colour; at the image's
/// own size each box is one pixel, kept as it is.
fn scaled(decoded: &Decoded<'_>, target: (u32, u32)) -> Result<Thumbnail, Refusal> {
    let corrupt = |_| Refusal::Corrupt;
    let width = usize::try_from(decoded.width).map_err(corrupt)?;
    let height = usize::try_from(decoded.height).map_err(corrupt)?;
    let columns = usize::try_from(target.0).map_err(corrupt)?;
    let rows = usize::try_from(target.1).map_err(corrupt)?;
    let channels = decoded.channels;
    let mut pixels = Vec::with_capacity(columns * rows * 4);
    for row in 0..rows {
        let ys = spread(row, rows, height);
        for column in 0..columns {
            let xs = spread(column, columns, width);
            let mut sums = [0_u64; 4];
            let mut count = 0_u64;
            for y in ys.clone() {
                for x in xs.clone() {
                    let start = y * decoded.line + x * channels;
                    let pixel = decoded
                        .pixels
                        .get(start..start + channels)
                        .ok_or(Refusal::Corrupt)?;
                    let [red, green, blue, alpha] = rgba(pixel);
                    let alpha = u64::from(alpha);
                    sums[0] += u64::from(red) * alpha;
                    sums[1] += u64::from(green) * alpha;
                    sums[2] += u64::from(blue) * alpha;
                    sums[3] += alpha;
                    count += 1;
                }
            }
            let alpha = sums[3];
            for sum in &sums[..3] {
                pixels.push(u8::try_from((sum + alpha / 2) / alpha.max(1)).map_err(corrupt)?);
            }
            pixels.push(u8::try_from((alpha + count / 2) / count.max(1)).map_err(corrupt)?);
        }
    }
    Ok(Thumbnail {
        width: target.0,
        height: target.1,
        stride: target.0 * 4,
        pixels,
    })
}

/// The image's pixels along a side of `length` that the thumbnail's pixel
/// `at` of `count` takes: its box, at least one pixel, at most [`SAMPLES`]
/// of them evenly spread.
fn spread(at: usize, count: usize, length: usize) -> std::iter::StepBy<std::ops::Range<usize>> {
    let start = at * length / count;
    let end = ((at + 1) * length / count).max(start + 1);
    (start..end).step_by((end - start).div_ceil(SAMPLES))
}

/// A decoded `pixel` of one to four samples as RGBA: grey spread to the
/// three colours, a pixel without alpha opaque.
fn rgba(pixel: &[u8]) -> [u8; 4] {
    match *pixel {
        [grey, alpha] => [grey, grey, grey, alpha],
        [red, green, blue] => [red, green, blue, u8::MAX],
        [red, green, blue, alpha, ..] => [red, green, blue, alpha],
        // Grey, the one sample left.
        _ => {
            let grey = pixel.first().copied().unwrap_or_default();
            [grey, grey, grey, u8::MAX]
        }
    }
}
