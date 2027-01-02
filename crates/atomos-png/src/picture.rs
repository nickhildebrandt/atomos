// SPDX-License-Identifier: Apache-2.0

//! A PNG's pixels, read and written (W3C PNG Specification, third
//! edition): eight bits of red, green and blue, with opacity or without,
//! not interlaced -- the pictures atomos makes itself, a screenshot or a
//! window's golden picture of the workspace, and the ones it publishes. A
//! picture from anyone else is the decode helper's, which reads every
//! colour type and depth in a confined process of its own (decision 0247).
//!
//! [`read`] reads the colour types 2 (RGB) and 6 (RGB with opacity) at
//! eight bits a sample, not interlaced, which is every picture of the
//! workspace, and refuses every other with what it is: a palette, grey,
//! fewer or more bits a sample, Adam7's interlacing (section 11.2.1). Its
//! header is the first chunk, read as the one [`Header`] is, and it is
//! judged before anything else is read: a picture wider or taller than its
//! caller's bound is refused there, before a byte of its pixels is
//! inflated, and its rows are then inflated by the one bounded decoder
//! (roadmap M4.80) to exactly the bytes the header says they are, refused
//! at the byte past them. Each row's filter is undone by PNG's five
//! (section 9.2). A critical chunk such a picture has not is refused
//! (section 5.4); an ancillary one is passed over, and so is what follows
//! `IEND`, which no picture read here is published with: what [`encoded`]
//! writes of it is its pixels alone.
//!
//! [`encoded`] writes a picture without its opacity where every pixel is
//! opaque, its rows filtered six ways -- by each of PNG's five filters
//! throughout, and each row by the filter whose bytes, read as signed, sum
//! to the least, the heuristic the specification suggests (section 12.8),
//! the first of the least on a tie -- each deflated by zlib at its best,
//! Debian's (decision 0039), and the shortest kept, the first of the six on
//! a tie. Of the 236 reference pictures of the workspace, no filter at all
//! was the smallest for 182, whose long runs of one colour deflate's
//! matches find whole, and the six together are 15 % smaller than the
//! least sum alone (measurement 0181). What each filter predicts is worked
//! out without a branch: the encoder and the decoder ask it once a byte,
//! and a branch there is a counter of the coverage build at every byte
//! (measurement 0181).
//!
//! Each chunk is read by [`crate::read`], held to its length, its letters
//! and its CRC-32, and framed as [`crate::framed`] frames it.

use std::borrow::Cow;
use std::io::Write as _;
use std::sync::Arc;

use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Zlib;

use crate::{ColourType, Header, Interlace};

/// Eight bits a sample, the one depth read and written.
const DEPTH: u8 = 8;

/// The filters PNG has, numbered from 0 (section 9.2): None, Sub, Up,
/// Average and Paeth.
const FILTERS: usize = 5;

/// A picture: `width` by `height` pixels, each red, green, blue and
/// opacity, eight bits each, row after row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pixels {
    /// Its width.
    pub width: u32,
    /// Its height.
    pub height: u32,
    /// Its pixels, four bytes each.
    pub rgba: Vec<u8>,
}

atomos_error::error! {
    /// Why a picture was not read or not written.
    #[derive(Debug, Clone)]
    pub enum Error {
        /// Its framing, which [`crate::read`] refused.
        #[error(transparent)]
        Framing(#[from] crate::Error),
        /// No header as its first chunk.
        #[error("has no header as its first chunk")]
        First,
        /// A header PNG does not allow (section 11.2.1), or a picture to write
        /// that none could say.
        #[error(transparent)]
        Header(#[from] crate::Malformed),
        /// A depth, colour type or interlacing PNG has and not read here.
        #[error(
            "is {bit_depth} bits a sample of the colour type {}, interlaced by the method {}: only \
         eight bits of RGB or RGB with opacity, not interlaced, are read",
            colour_type.code(),
            interlace.code()
        )]
        Unread {
            /// Its bits a sample.
            bit_depth: u8,
            /// Its colour type.
            colour_type: ColourType,
            /// How its pixels are ordered.
            interlace: Interlace,
        },
        /// A size past its caller's bound.
        #[error("is {width} by {height} pixels, where a picture is 1 to {largest} each way")]
        Size {
            /// Its width.
            width: u32,
            /// Its height.
            height: u32,
            /// The widest and tallest taken.
            largest: u32,
        },
        /// A critical chunk a picture of eight-bit RGB has not.
        #[error(
            "has a critical chunk `{}` at byte {at}, which a picture read here has not",
            kind.escape_ascii()
        )]
        Critical {
            /// The chunk's type.
            kind: [u8; 4],
            /// Where the chunk begins.
            at: usize,
        },
        /// Rows that do not inflate, or inflate past what the header says.
        #[error("has pixels that do not inflate")]
        Inflated(#[source] atomos_archive_decoder::Error),
        /// Rows that inflate short of what the header says.
        #[error("has {found} bytes of rows once inflated, where its header says {expected}")]
        Rows {
            /// The bytes inflated.
            found: u64,
            /// The bytes the header says: each row's filter and its pixels.
            expected: u64,
        },
        /// A row's filter that PNG has not.
        #[error("names the filter {filter} for its row {row}, which PNG has not")]
        Filter {
            /// The row, counted from 0.
            row: u32,
            /// The filter's byte.
            filter: u8,
        },
        /// Pixels to write fewer or more than the picture's size says.
        #[error("is {found} bytes of pixels, where {width} by {height} pixels are four bytes each")]
        Unmatched {
            /// The bytes given.
            found: usize,
            /// Its width.
            width: u32,
            /// Its height.
            height: u32,
        },
        /// The rows could not be deflated.
        #[error("could not be deflated")]
        Deflated(#[source] Arc<std::io::Error>),
    }
}

/// The picture of the PNG `png`, at most `largest` pixels each way.
///
/// # Errors
///
/// [`Error::Framing`] for a framing [`crate::read`] refuses; then, in the
/// order they are found, [`Error::First`] where the first chunk is no
/// header, [`Error::Header`] for a header PNG does not allow,
/// [`Error::Unread`] for one not read here, [`Error::Size`] for a size past
/// `largest`, [`Error::Critical`] for a critical chunk other than the
/// palette, the pixels and the end, [`Error::Inflated`] and [`Error::Rows`]
/// where the pixels do not inflate to what the header says, and
/// [`Error::Filter`] where a row names a filter PNG has not.
pub fn read(png: &[u8], largest: u32) -> Result<Pixels, Error> {
    let mut chunks = crate::read(png)?;
    let first = chunks
        .next()
        .transpose()?
        .filter(|chunk| &chunk.kind == b"IHDR")
        .ok_or(Error::First)?;
    let header = Header::read(first.data)?;
    let (bit_depth, colour_type, interlace) =
        (header.bit_depth(), header.colour_type(), header.interlace());
    let channels: usize = match (bit_depth, colour_type, interlace) {
        (DEPTH, ColourType::Rgb, Interlace::None) => 3,
        (DEPTH, ColourType::RgbAlpha, Interlace::None) => 4,
        _ => {
            return Err(Error::Unread {
                bit_depth,
                colour_type,
                interlace,
            });
        }
    };
    let (width, height) = (header.width(), header.height());
    if width > largest || height > largest {
        return Err(Error::Size {
            width,
            height,
            largest,
        });
    }
    let mut compressed = Vec::new();
    for chunk in chunks {
        let chunk = chunk?;
        match &chunk.kind {
            b"IDAT" => compressed.extend_from_slice(chunk.data),
            // The end, after which the walk hands on nothing; and the
            // palette a picture of RGB may suggest, which no pixel names.
            b"IEND" | b"PLTE" => {}
            kind if kind[0].is_ascii_uppercase() => {
                return Err(Error::Critical {
                    kind: chunk.kind,
                    at: chunk.at,
                });
            }
            _ => {}
        }
    }
    let stride = width as usize * channels;
    // Each row's filter and its pixels: no more, refused at the byte past
    // them by the one bounded decoder. Within u64 by the bound on each side.
    let expected = u64::from(height) * (u64::from(width) * channels as u64 + 1);
    let bounds = Bounds {
        expanded_bytes: expected,
        memory_bytes: PRESET_MEMORY,
    };
    let filtered = decode(Zlib::default(), &compressed, bounds).map_err(Error::Inflated)?;
    let found = filtered.len() as u64;
    if found != expected {
        return Err(Error::Rows { found, expected });
    }
    let raw = unfiltered(&filtered, stride, channels)?;
    let rgba = if channels == 4 {
        raw
    } else {
        raw.as_chunks::<3>()
            .0
            .iter()
            .flat_map(|&[red, green, blue]| [red, green, blue, u8::MAX])
            .collect()
    };
    Ok(Pixels {
        width,
        height,
        rgba,
    })
}

/// The PNG of `pixels`: RGB where every pixel is opaque and RGB with
/// opacity otherwise, eight bits a sample, not interlaced; its rows
/// filtered six ways, each deflated by zlib at its best and the shortest
/// kept (the module's paragraph), in one `IDAT` but where they are longer
/// than a chunk may be.
///
/// # Errors
///
/// [`Error::Header`] for a side of no pixel or past
/// [`Header::LARGEST_SIDE`], [`Error::Unmatched`] for pixels fewer or more
/// than the size says, and
/// [`Error::Deflated`] where zlib cannot deflate the rows.
pub fn encoded(pixels: &Pixels) -> Result<Vec<u8>, Error> {
    let Pixels {
        width,
        height,
        rgba,
    } = pixels;
    let (width, height) = (*width, *height);
    // Its pixels four bytes each, whole: bytes past the last whole pixel
    // are refused with the count below.
    let (whole, _) = rgba.as_chunks::<4>();
    let opaque = whole.iter().all(|&[.., opacity]| opacity == u8::MAX);
    let colour_type = if opaque {
        ColourType::Rgb
    } else {
        ColourType::RgbAlpha
    };
    let header = Header::new(width, height, DEPTH, colour_type, Interlace::None)?;
    if u64::try_from(rgba.len()).ok() != Some(u64::from(width) * u64::from(height) * 4) {
        return Err(Error::Unmatched {
            found: rgba.len(),
            width,
            height,
        });
    }
    let (samples, channels): (Cow<'_, [u8]>, usize) = if opaque {
        let rgb = whole
            .iter()
            .flat_map(|&[red, green, blue, _]| [red, green, blue])
            .collect();
        (Cow::Owned(rgb), 3)
    } else {
        (Cow::Borrowed(rgba), 4)
    };
    let stride = width as usize * channels;
    let compressed = smallest(&filtered(&samples, stride, channels))?;
    let mut png = crate::SIGNATURE.to_vec();
    png.reserve(compressed.len() + 3 * crate::FRAMING + Header::LENGTH);
    png.extend(header.framed());
    for data in compressed.chunks(crate::LONGEST_CHUNK) {
        crate::frame(&mut png, *b"IDAT", data);
    }
    crate::frame(&mut png, *b"IEND", &[]);
    Ok(png)
}

/// What each of PNG's five filters predicts a byte from, by the filter's
/// number: nothing, the byte before it in its row (`a`), the one above it
/// (`b`), their mean rounded down, and Paeth's choice of the three of them
/// and the one before the one above (`c`) that is nearest `a + b - c`, `a`
/// then `b` on a tie (section 9.4).
///
/// Without a branch: the encoder and the decoder ask it once a byte of every
/// picture, and a branch there is a counter of the coverage build at every
/// byte, which the threads that make the manual's pictures share. With a
/// branch in each filter, the instrumented build of the manual took 96 s on
/// 64 cores (measurement 0181).
fn predictions(a: u8, b: u8, c: u8) -> [u8; FILTERS] {
    let (wide_a, wide_b, wide_c) = (i16::from(a), i16::from(b), i16::from(c));
    let estimate = wide_a + wide_b - wide_c;
    let (to_a, to_b, to_c) = (
        (estimate - wide_a).unsigned_abs(),
        (estimate - wide_b).unsigned_abs(),
        (estimate - wide_c).unsigned_abs(),
    );
    // One of the three is 1, the others 0.
    let is_a = u8::from(to_a <= to_b) * u8::from(to_a <= to_c);
    let is_b = (1 - is_a) * u8::from(to_b <= to_c);
    let is_c = 1 - is_a - is_b;
    [0, a, b, a.midpoint(b), a * is_a + b * is_b + c * is_c]
}

/// `rows` rows of `stride` bytes from `bytes`, each after `channels` zeros,
/// under a row of zeros: so that every byte has a byte before it and one
/// above, as PNG's filters read zeros where a picture has none (section
/// 9.2).
fn padded(bytes: &[u8], rows: usize, stride: usize, channels: usize) -> Vec<u8> {
    let width = stride + channels;
    let mut padded = vec![0_u8; (rows + 1) * width];
    for (row, into) in bytes.chunks(stride).zip(padded.chunks_mut(width).skip(1)) {
        into[channels..].copy_from_slice(row);
    }
    padded
}

/// The bytes of a picture's rows, `stride` bytes each of pixels of
/// `channels` bytes, from `filtered`, each row its filter's byte and its
/// bytes, each row's filter undone.
///
/// # Errors
///
/// [`Error::Filter`] for a row that names a filter PNG has not.
fn unfiltered(filtered: &[u8], stride: usize, channels: usize) -> Result<Vec<u8>, Error> {
    let rows = filtered.len() / (stride + 1);
    let width = stride + channels;
    let mut raw = padded(&[], rows, stride, channels);
    for (y, row) in filtered.chunks(stride + 1).enumerate() {
        let kind = usize::from(row[0]);
        if kind >= FILTERS {
            return Err(Error::Filter {
                // No more rows than the header's height, a u32.
                row: u32::try_from(y).unwrap_or(u32::MAX),
                filter: row[0],
            });
        }
        let (above, here) = (y * width, (y + 1) * width);
        for x in 0..stride {
            let guesses = predictions(raw[here + x], raw[above + channels + x], raw[above + x]);
            raw[here + channels + x] = row[1 + x].wrapping_add(guesses[kind]);
        }
    }
    Ok(raw
        .chunks(width)
        .skip(1)
        .flat_map(|row| &row[channels..])
        .copied()
        .collect())
}

/// The rows of `raw`, `stride` bytes each of pixels of `channels` bytes,
/// filtered six ways, each row after its filter's number: by each of PNG's
/// five filters throughout, by their numbers, then each row by the filter
/// whose bytes, read as signed, sum to the least, the first of the least.
fn filtered(raw: &[u8], stride: usize, channels: usize) -> [Vec<u8>; FILTERS + 1] {
    let rows = raw.len() / stride;
    let width = stride + channels;
    let padded = padded(raw, rows, stride, channels);
    let mut ways: [Vec<u8>; FILTERS + 1] = std::array::from_fn(|_| vec![0_u8; rows * (stride + 1)]);
    for y in 0..rows {
        let (above, here, start) = (y * width, (y + 1) * width, y * (stride + 1));
        let mut costs = [0_u64; FILTERS];
        for x in 0..stride {
            let byte = padded[here + channels + x];
            let guesses = predictions(
                padded[here + x],
                padded[above + channels + x],
                padded[above + x],
            );
            // The five filters written out, not looped over: a loop here
            // is a counter of the coverage build at every byte of every
            // filter (measurement 0181).
            let filtered = [
                byte.wrapping_sub(guesses[0]),
                byte.wrapping_sub(guesses[1]),
                byte.wrapping_sub(guesses[2]),
                byte.wrapping_sub(guesses[3]),
                byte.wrapping_sub(guesses[4]),
            ];
            let at = start + 1 + x;
            ways[0][at] = filtered[0];
            ways[1][at] = filtered[1];
            ways[2][at] = filtered[2];
            ways[3][at] = filtered[3];
            ways[4][at] = filtered[4];
            costs[0] += u64::from(filtered[0].cast_signed().unsigned_abs());
            costs[1] += u64::from(filtered[1].cast_signed().unsigned_abs());
            costs[2] += u64::from(filtered[2].cast_signed().unsigned_abs());
            costs[3] += u64::from(filtered[3].cast_signed().unsigned_abs());
            costs[4] += u64::from(filtered[4].cast_signed().unsigned_abs());
        }
        let (fixed, adaptive) = ways.split_at_mut(FILTERS);
        for (kind, way) in (0_u8..).zip(fixed.iter_mut()) {
            way[start] = kind;
        }
        // The first of the least: `min_by_key` keeps the first of equals.
        let least = (0..FILTERS).min_by_key(|&kind| costs[kind]).unwrap_or(0);
        let end = start + stride + 1;
        adaptive[0][start..end].copy_from_slice(&fixed[least][start..end]);
    }
    ways
}

/// Of `ways`, each deflated by zlib at its best, the shortest stream: the
/// first of them where two are as short.
///
/// # Errors
///
/// [`Error::Deflated`] where zlib cannot deflate a way.
fn smallest(ways: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
    let mut shortest: Option<Vec<u8>> = None;
    for filtered in ways {
        let compressed = deflated(filtered).map_err(|error| Error::Deflated(Arc::new(error)))?;
        if shortest
            .as_ref()
            .is_none_or(|shortest| compressed.len() < shortest.len())
        {
            shortest = Some(compressed);
        }
    }
    Ok(shortest.unwrap_or_default())
}

/// `filtered` deflated by zlib at its best, level 9, through the one encoder
/// of a compressed stream (decision 0251 as amended 2026-12-28).
///
/// # Errors
///
/// What the encoder said where it could not deflate.
fn deflated(filtered: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    let mut compressor = Encoder::new(
        Encoding::Zlib(Zlib(9)),
        Vec::with_capacity(filtered.len() / 2),
    )?;
    compressor.write_all(filtered)?;
    compressor.finish()
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
    use atomos_archive_methods::Zlib;
    use proptest::prelude::{Just, Strategy, any, prop_assert_eq, prop_oneof, proptest};

    use super::{Error, Pixels, encoded, filtered, predictions, read, smallest, unfiltered};
    use crate::{ColourType, Header, Interlace, Malformed, SIGNATURE, framed};

    /// A PNG of the chunks given, each framed with its length and CRC-32.
    fn file(chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let mut file = SIGNATURE.to_vec();
        for (kind, data) in chunks {
            file.extend(framed(**kind, data).expect("a chunk"));
        }
        file
    }

    /// `bytes` deflated by zlib at its default level, 6, not the level
    /// `encoded` writes at, as another writer would.
    fn deflated(bytes: &[u8]) -> Vec<u8> {
        let mut compressor = atomos_archive_encoder::Encoder::new(
            atomos_archive_encoder::Encoding::Zlib(Zlib(6)),
            Vec::new(),
        )
        .expect("a level zlib has");
        compressor.write_all(bytes).expect("in memory");
        compressor.finish().expect("in memory")
    }

    /// The header's bytes of a picture `width` by `height`, `bit_depth` bits
    /// a sample of `colour_type`, its pixels ordered by `interlace`.
    fn header(
        width: u32,
        height: u32,
        bit_depth: u8,
        colour_type: ColourType,
        interlace: Interlace,
    ) -> Vec<u8> {
        Header::new(width, height, bit_depth, colour_type, interlace)
            .expect("a header PNG allows")
            .bytes()
            .to_vec()
    }

    /// The header's bytes of eight bits of RGB `width` by `height`, not
    /// interlaced.
    fn rgb(width: u32, height: u32) -> Vec<u8> {
        header(width, height, 8, ColourType::Rgb, Interlace::None)
    }

    /// The header of the PNG `png`, its first chunk.
    fn first(png: &[u8]) -> Header {
        let chunk = crate::read(png)
            .expect("a PNG")
            .next()
            .expect("a chunk")
            .expect("a chunk whole");
        assert_eq!(&chunk.kind, b"IHDR", "the header first");
        Header::read(chunk.data).expect("a header PNG allows")
    }

    /// A PNG of `header` and the rows `rows`, filtered already, deflated.
    fn picture(header: &[u8], rows: &[u8]) -> Vec<u8> {
        file(&[
            (b"IHDR", header),
            (b"IDAT", &deflated(rows)),
            (b"IEND", &[]),
        ])
    }

    /// Verifies: M14.47. Technique: partition. Oracle: specification -- PNG
    /// (W3C, third edition) section 11.2.1: eight bits of the colour type
    /// RGB, or RGB with opacity, not interlaced; a picture read back is the
    /// picture written.
    #[test]
    fn a_picture_is_written_and_read_back_whole_with_or_without_its_opacity() {
        // Rows each of PNG's filters is the best for: flat, rising across,
        // the same as above, and noise.
        let mut rgba = Vec::new();
        for y in 0..6_u8 {
            for x in 0..5_u8 {
                rgba.extend(match y {
                    0 | 3 => [9, 9, 9, 255],
                    1 => [x * 40, x * 40, x * 40, 255],
                    4 => [x.wrapping_mul(97) ^ 0x5a, x * 13, 200 - x, 255],
                    _ => [x * 40 + y, 7 * x, 3, 255],
                });
            }
        }
        let opaque = Pixels {
            width: 5,
            height: 6,
            rgba,
        };
        let png = encoded(&opaque).expect("encoded");
        assert!(png.starts_with(&SIGNATURE), "a PNG");
        assert_eq!(
            first(&png),
            Header::new(5, 6, 8, ColourType::Rgb, Interlace::None).expect("a header"),
            "eight bits of RGB"
        );
        assert_eq!(read(&png, 6).expect("read"), opaque);
        let mut clear = opaque;
        clear.rgba[3] = 0;
        let png = encoded(&clear).expect("encoded");
        assert_eq!(
            first(&png).colour_type(),
            ColourType::RgbAlpha,
            "eight bits of RGB and opacity"
        );
        assert_eq!(read(&png, 6).expect("read"), clear);
    }

    /// Verifies: M14.47. Technique: partition. Oracle: specification -- PNG
    /// section 9.2's five filters, each row's bytes worked out by hand
    /// from its formulas (None, Sub, Up, Average, Paeth) for one picture,
    /// the first row's too, whose row above is nought.
    #[test]
    fn every_filter_png_has_is_undone() {
        // Two rows of two RGB pixels, (10,20,30) (40,50,60) over
        // (70,80,90) (100,110,120), each filtered by each filter.
        let filtered: [[[u8; 7]; 2]; 5] = [
            [[0, 10, 20, 30, 40, 50, 60], [0, 70, 80, 90, 100, 110, 120]],
            [[1, 10, 20, 30, 30, 30, 30], [1, 70, 80, 90, 30, 30, 30]],
            [[2, 10, 20, 30, 40, 50, 60], [2, 60, 60, 60, 60, 60, 60]],
            [[3, 10, 20, 30, 35, 40, 45], [3, 65, 70, 75, 45, 45, 45]],
            [[4, 10, 20, 30, 30, 30, 30], [4, 60, 60, 60, 30, 30, 30]],
        ];
        for rows in filtered {
            let png = file(&[
                (b"IHDR", &rgb(2, 2)),
                (b"tEXt", b"kept\0aside"),
                (b"IDAT", &deflated(&rows.concat())),
                (b"IEND", &[]),
            ]);
            assert_eq!(
                read(&png, 2).expect("read").rgba,
                [
                    10, 20, 30, 255, 40, 50, 60, 255, 70, 80, 90, 255, 100, 110, 120, 255
                ],
                "the filter {}",
                rows[0][0]
            );
        }
    }

    /// Verifies: M14.47. Technique: partition. Oracle: specification -- PNG
    /// section 11.2.1's colour type 6, four samples a pixel, read as they
    /// are, and the pixel data split over several `IDAT` chunks, which
    /// section 5.6 reads as one stream; a palette suggested to a picture
    /// of RGB, which section 11.2.3 allows, is passed over, and so is what
    /// follows the end.
    #[test]
    fn rgb_with_opacity_and_pixels_split_over_chunks_are_read_whole() {
        // One row of two pixels by Sub: the second pixel each byte of the
        // first more, modulo 256.
        let rows = deflated(&[1, 1, 2, 3, 4, 250, 251, 252, 253]);
        let (first, second) = rows.split_at(5);
        let mut png = file(&[
            (
                b"IHDR",
                &header(2, 1, 8, ColourType::RgbAlpha, Interlace::None),
            ),
            (b"PLTE", &[0, 0, 0]),
            (b"IDAT", first),
            (b"IDAT", second),
            (b"IEND", &[]),
        ]);
        png.extend_from_slice(b"after the end");
        assert_eq!(
            read(&png, 2).expect("read").rgba,
            [1, 2, 3, 4, 251, 253, 255, 1]
        );
    }

    /// Verifies: M14.47. Technique: partition (every header PNG allows but
    /// for its sides). Oracle: specification -- PNG section 11.2.1's colour
    /// types, each with every depth it allows, and its interlace methods;
    /// every one but eight-bit RGB and RGB with opacity, not interlaced,
    /// refused by what it is, before its pixels are read.
    #[test]
    fn every_depth_colour_type_and_interlacing_but_eight_bit_rgb_is_refused_by_what_it_is() {
        let mut refused = 0;
        for colour_type in ColourType::ALL {
            for bit_depth in [1, 2, 4, 8, 16]
                .into_iter()
                .filter(|depth| colour_type.allows(*depth))
            {
                for interlace in [Interlace::None, Interlace::Adam7] {
                    let read_here = bit_depth == 8
                        && matches!(colour_type, ColourType::Rgb | ColourType::RgbAlpha)
                        && interlace == Interlace::None;
                    // No pixel at all: the header alone refuses it.
                    let png = file(&[
                        (b"IHDR", &header(1, 1, bit_depth, colour_type, interlace)),
                        (b"IEND", &[]),
                    ]);
                    let error = read(&png, 1).expect_err("refused");
                    let unread = matches!(
                        error,
                        Error::Unread { bit_depth: d, colour_type: c, interlace: i }
                            if (d, c, i) == (bit_depth, colour_type, interlace)
                    );
                    assert_eq!(
                        unread, !read_here,
                        "{bit_depth} bits of {colour_type:?}, {interlace:?}"
                    );
                    refused += usize::from(unread);
                }
            }
        }
        // Of the fifteen pairs of table 11.1, each either way interlaced.
        assert_eq!(refused, 15 * 2 - 2);
        let png = file(&[
            (
                b"IHDR",
                &header(1, 1, 8, ColourType::Indexed, Interlace::None),
            ),
            (b"IEND", &[]),
        ]);
        assert_eq!(
            read(&png, 1).expect_err("refused").to_string(),
            "is 8 bits a sample of the colour type 3, interlaced by the method 0: only eight \
             bits of RGB or RGB with opacity, not interlaced, are read"
        );
    }

    /// Verifies: M14.47. Technique: partition, boundary. Oracle:
    /// specification -- PNG section 5.2's signature, section 5.3's CRC-32,
    /// section 5.6's header first, section 11.2.1's header as the one
    /// [`Header`] refuses it -- its length, its methods 0 and a size of one
    /// pixel or more --, section 5.4's critical chunks, section 9.2's five
    /// filters, and the rows exactly as many bytes as the header says; the
    /// caller's bound, judged from the header.
    #[test]
    fn a_file_that_is_no_such_picture_is_refused_by_why() {
        let pixel = deflated(&[0, 1, 2, 3]);
        let sound = |header: &[u8]| file(&[(b"IHDR", header), (b"IDAT", &pixel), (b"IEND", &[])]);
        let mut summed = sound(&rgb(1, 1));
        summed[29] ^= 1;
        // A header written and then broken, at its compression method and
        // at its width.
        let mut methods = rgb(1, 1);
        methods[10] = 1;
        let mut empty = rgb(1, 1);
        empty[..4].fill(0);
        // The unknown chunk after the signature, the header and the pixels.
        let unknown = 8 + (12 + 13) + (12 + pixel.len());
        let cases = [
            (
                b"GIF89a".to_vec(),
                "is no PNG: it does not begin with PNG's signature".to_owned(),
            ),
            (
                summed,
                "has a chunk `IHDR` at byte 8 that is not the CRC-32 it carries".to_owned(),
            ),
            (
                file(&[(b"IDAT", &pixel), (b"IEND", &[])]),
                "has no header as its first chunk".to_owned(),
            ),
            (
                file(&[(b"IHDR", &rgb(1, 1)[..12]), (b"IEND", &[])]),
                "has a header of 12 bytes, where PNG's is 13".to_owned(),
            ),
            (
                sound(&methods),
                "names the compression method 1 and the filter method 0, where PNG has method \
                 0 of each alone"
                    .to_owned(),
            ),
            (
                sound(&empty),
                "is 0 by 1 pixels, where a picture is 1 to 2147483647 each way".to_owned(),
            ),
            (
                sound(&rgb(1, 5)),
                "is 1 by 5 pixels, where a picture is 1 to 4 each way".to_owned(),
            ),
            (
                file(&[
                    (b"IHDR", &rgb(1, 1)),
                    (b"IDAT", &pixel),
                    (b"ABCD", &[]),
                    (b"IEND", &[]),
                ]),
                format!(
                    "has a critical chunk `ABCD` at byte {unknown}, which a picture read here \
                     has not"
                ),
            ),
            (
                picture(&rgb(1, 1), &[5, 1, 2, 3]),
                "names the filter 5 for its row 0, which PNG has not".to_owned(),
            ),
            (
                picture(&rgb(2, 1), &[0, 1, 2, 3]),
                "has 4 bytes of rows once inflated, where its header says 7".to_owned(),
            ),
        ];
        for (png, why) in cases {
            assert_eq!(read(&png, 4).expect_err("refused").to_string(), why);
        }
        // A header PNG does not allow is the one header's refusal, handed on.
        assert!(matches!(
            read(&sound(&methods), 4),
            Err(Error::Header(Malformed::Methods {
                compression: 1,
                filter: 0
            }))
        ));
        // Rows longer than the header says, refused at the byte past them,
        // and a stream that is no zlib: the bounded decoder's refusals.
        for (png, cause) in [
            (
                picture(&rgb(1, 1), &[0, 1, 2, 3, 4]),
                "the zlib stream decodes to more than the 4 bytes it may",
            ),
            (
                file(&[(b"IHDR", &rgb(1, 1)), (b"IDAT", b"no zlib"), (b"IEND", &[])]),
                "the zlib stream does not decode",
            ),
        ] {
            let error = read(&png, 4).expect_err("refused");
            assert!(matches!(error, Error::Inflated(_)), "{cause}");
            assert_eq!(error.to_string(), "has pixels that do not inflate");
            assert_eq!(
                std::error::Error::source(&error).map(ToString::to_string),
                Some(cause.to_owned())
            );
        }
    }

    /// Verifies: M14.47. Technique: boundary. Oracle: specification -- PNG
    /// section 11.2.1: a side of 2^31 - 1 pixels at the most, and the
    /// caller's bound below it; judged from the header alone, so that a
    /// picture of the largest size the bound takes is read past it, and
    /// one a pixel larger is refused before its pixels are inflated.
    #[test]
    fn a_picture_past_its_bound_is_refused_by_its_header_alone() {
        // A mebibyte of rows, a kilobyte deflated, under a header of the
        // largest size PNG says: past the caller's bound, refused before
        // they are inflated; within PNG's, inflated as far as they go and
        // refused for being fewer than the header says, never allocated
        // for what the header says.
        let flood = deflated(&vec![0; 1 << 20]);
        let huge = file(&[
            (
                b"IHDR",
                &header(
                    Header::LARGEST_SIDE,
                    Header::LARGEST_SIDE,
                    8,
                    ColourType::RgbAlpha,
                    Interlace::None,
                ),
            ),
            (b"IDAT", &flood),
            (b"IEND", &[]),
        ]);
        assert!(matches!(read(&huge, 8_192), Err(Error::Size { .. })));
        assert!(matches!(
            read(&huge, u32::MAX),
            Err(Error::Rows {
                found: 1_048_576,
                ..
            })
        ));
        // A header of the largest width, a pixel wider.
        let mut wider = rgb(Header::LARGEST_SIDE, 1);
        wider[..4].copy_from_slice(&(Header::LARGEST_SIDE + 1).to_be_bytes());
        let beyond = file(&[(b"IHDR", &wider), (b"IEND", &[])]);
        assert_eq!(
            read(&beyond, u32::MAX).expect_err("refused").to_string(),
            "is 2147483648 by 1 pixels, where a picture is 1 to 2147483647 each way"
        );
        // A picture the bound takes is read past its header, where its
        // pixels inflate to fewer bytes than its header says.
        let wide = picture(&rgb(8_192, 1), &[0, 1, 2, 3]);
        assert!(
            matches!(read(&wide, 8_192), Err(Error::Rows { .. })),
            "judged by its pixels, not its size"
        );
    }

    /// Verifies: M14.47. Technique: partition. Oracle: specification -- a
    /// PNG's pixels are exactly its width by its height (section 11.2.1),
    /// each side one pixel or more and at most 2^31 - 1.
    #[test]
    fn pixels_other_than_their_size_says_are_not_written() {
        let cases = [
            (
                2,
                2,
                12,
                "is 12 bytes of pixels, where 2 by 2 pixels are four bytes each",
            ),
            (
                0,
                1,
                0,
                "is 0 by 1 pixels, where a picture is 1 to 2147483647 each way",
            ),
            (
                1,
                Header::LARGEST_SIDE + 1,
                0,
                "is 1 by 2147483648 pixels, where a picture is 1 to 2147483647 each way",
            ),
        ];
        for (width, height, bytes, why) in cases {
            let pixels = Pixels {
                width,
                height,
                rgba: vec![9; bytes],
            };
            assert_eq!(encoded(&pixels).expect_err("refused").to_string(), why);
        }
    }

    /// The bytes of `stream`, inflated, `most` of them at the most.
    fn inflated(stream: &[u8], most: u64) -> Vec<u8> {
        let bounds = Bounds {
            expanded_bytes: most,
            memory_bytes: PRESET_MEMORY,
        };
        decode(Zlib::default(), stream, bounds).expect("a zlib stream")
    }

    /// A picture of 1 to 16 pixels each way, opaque throughout or not, its
    /// channels black, white or any value: runs of one colour beside noise,
    /// so that every filter is the least somewhere.
    fn any_picture() -> impl Strategy<Value = Pixels> {
        (1..=16_u32, 1..=16_u32, any::<bool>()).prop_flat_map(|(width, height, opaque)| {
            let bytes = usize::try_from(width * height * 4).expect("at most 1024");
            proptest::collection::vec(prop_oneof![Just(0_u8), Just(u8::MAX), any::<u8>()], bytes)
                .prop_map(move |mut rgba| {
                    if opaque {
                        for pixel in rgba.chunks_mut(4) {
                            pixel[3] = u8::MAX;
                        }
                    }
                    Pixels {
                        width,
                        height,
                        rgba,
                    }
                })
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: M14.47. Technique: property. Oracle: round trip --
        /// lossless and reproducible: any picture reads back as its pixels,
        /// is written alike twice, and each of the six ways its rows are
        /// filtered undoes to the same bytes -- one pixel wide, one row
        /// high, and each filter at the edges among them.
        #[test]
        fn any_picture_reads_back_whole_and_is_written_alike_twice(picture in any_picture()) {
            let png = encoded(&picture).expect("a PNG");
            prop_assert_eq!(encoded(&picture).expect("a PNG"), png.clone());
            prop_assert_eq!(read(&png, Header::LARGEST_SIDE).expect("read"), picture.clone());
            let stride = picture.width as usize * 4;
            for way in filtered(&picture.rgba, stride, 4) {
                prop_assert_eq!(unfiltered(&way, stride, 4).expect("undone"), picture.rgba.clone());
            }
        }
    }

    /// Verifies: M14.47. Technique: partition. Oracle: specification -- PNG
    /// section 9.2's five filters worked out by hand for two rows, each
    /// throughout; and the heuristic of section 12.8, each row by the
    /// filter whose bytes read as signed sum to the least, the first of
    /// equals.
    #[test]
    fn a_picture_is_filtered_by_each_filter_throughout_and_by_each_rows_least() {
        // Two rows of two RGB pixels: a flat row, and one rising across
        // under it.
        let raw = [9, 9, 9, 9, 9, 9, 10, 20, 30, 40, 50, 60];
        let ways = filtered(&raw, 6, 3);
        for (kind, way) in ways.iter().take(5).enumerate() {
            assert_eq!(way.len(), 14);
            let kind = u8::try_from(kind).expect("five");
            assert_eq!([way[0], way[7]], [kind; 2], "way {kind}");
        }
        assert_eq!(ways[0][1..7], raw[..6], "no filter: the bytes as they are");
        assert_eq!(
            ways[1][8..14],
            [10, 20, 30, 30, 30, 30],
            "sub: less the pixel before"
        );
        // The least sum: the flat row is least as sub's 9 9 9 0 0 0 (Paeth's
        // the same, and the first of two kept), the second as Paeth's
        // 1 11 21 30 30 30 -- every row as one of the five.
        assert_eq!(ways[5][..7], ways[1][..7]);
        assert_eq!(ways[5][7..], ways[4][7..]);
    }

    /// Verifies: M14.47. Technique: partition. Oracle: specification of
    /// this writer (measurement 0181) -- of the ways, the one zlib deflates
    /// shortest is kept wherever it stands, and the first of two as short.
    #[test]
    fn of_the_ways_the_one_that_deflates_shortest_is_kept() {
        let noise: Vec<u8> = (0..4096_u32)
            .map(|at| at.wrapping_mul(2_654_435_761).to_be_bytes()[1])
            .collect();
        let flat = vec![7_u8; 4096];
        for ways in [[noise.clone(), flat.clone()], [flat.clone(), noise.clone()]] {
            let kept = smallest(&ways).expect("deflated");
            assert_eq!(inflated(&kept, 4096), flat, "the flat way, wherever it is");
        }
        // Two ways as short: the first.
        let one = vec![1_u8; 64];
        let other = vec![2_u8; 64];
        let kept = smallest(&[one.clone(), other]).expect("deflated");
        assert_eq!(inflated(&kept, 64), one);
    }

    /// Verifies: M14.47. Technique: partition, boundary. Oracle:
    /// specification -- PNG section 9.4's predictors worked out by hand:
    /// the mean rounded down; of the byte before (a), the one above (b)
    /// and the one above that one (c), Paeth's the nearest to a + b - c, a
    /// before b and b before c on a tie.
    #[test]
    fn each_filter_predicts_as_png_says_paeth_the_one_before_first() {
        assert_eq!(predictions(10, 21, 15), [0, 10, 21, 15, 15]);
        assert_eq!(predictions(255, 255, 0), [0, 255, 255, 255, 255]);
        for ((a, b, c), predicted) in [
            ((10, 200, 10), 200),
            ((200, 10, 10), 200),
            ((50, 60, 100), 50),
            ((100, 60, 50), 100),
            ((60, 100, 50), 100),
            ((10, 20, 15), 15),
            ((20, 20, 20), 20),
            // Ties of distinct neighbours: `a` as near as `c`, and `b` as
            // near as `c`.
            ((10, 25, 20), 10),
            ((25, 10, 20), 10),
            ((30, 10, 20), 20),
            // 12: a 2 away, c 6, b 8.
            ((10, 20, 18), 10),
            // 10: b 10 away, c 30, a 40.
            ((50, 0, 40), 0),
            // 1: a and c 1 away, b 2: a.
            ((0, 3, 2), 0),
            // 1: b and c 1 away, a 2: b.
            ((3, 0, 2), 0),
        ] {
            assert_eq!(predictions(a, b, c)[4], predicted, "{a} {b} {c}");
        }
    }
}
