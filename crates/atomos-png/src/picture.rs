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
//! header is the first chunk, and it is judged before anything else is
//! read: a picture wider or taller than its caller's bound is refused
//! there, before a byte of its pixels is inflated, and its rows are then
//! inflated by the one bounded decoder (roadmap M4.80) to exactly the
//! bytes the header says they are, refused at the byte past them. Each
//! row's filter is undone by PNG's five (section 9.2). A critical chunk
//! such a picture has not is refused (section 5.4); an ancillary one is
//! passed over, and so is what follows `IEND`, which no picture read here
//! is published with: what [`encoded`] writes of it is its pixels alone.
//!
//! [`encoded`] writes a picture without its opacity where every pixel is
//! opaque, each row by the filter whose bytes, read as signed, sum to the
//! least -- the heuristic the specification suggests (section 12.8) -- of
//! the four that predict, Up, Sub, Average and Paeth in that order, the
//! later on a tie and the first that leaves nothing at all, as the `png`
//! crate chooses, so that a picture is the same file whichever wrote it;
//! its rows deflated by zlib at its best, Debian's (decision 0039).
//!
//! Each chunk is read by [`crate::read`], held to its length, its letters
//! and its CRC-32, and framed as [`crate::framed`] frames it.

use std::borrow::Cow;
use std::io::Write as _;
use std::sync::Arc;

use atomos_archive_decoder::{Bounds, PRESET_MEMORY, Zlib, decode};
use atomos_archive_encoder::{Encoder, Encoding};

/// The widest and tallest a PNG may say it is: 2^31 - 1 pixels (section
/// 11.2.1).
pub const LARGEST: u32 = 0x7fff_ffff;

/// The bytes of a header's data (section 11.2.1).
const HEADER: usize = 13;

/// Eight bits a sample, the one depth read and written.
const DEPTH: u8 = 8;

/// The colour type of RGB (section 11.2.1).
const RGB: u8 = 2;

/// The colour type of RGB with opacity (section 11.2.1).
const RGB_AND_OPACITY: u8 = 6;

/// The filter that predicts nothing (section 9.2).
const NONE: u8 = 0;

/// The filter that predicts a byte by the one a pixel before it.
const SUB: u8 = 1;

/// The filter that predicts a byte by the one above it.
const UP: u8 = 2;

/// The filter that predicts a byte by the mean of those two.
const AVERAGE: u8 = 3;

/// The filter that predicts a byte by whichever of those two and the one
/// above the one before it is nearest their sum less the third.
const PAETH: u8 = 4;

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

/// Why a picture was not read or not written.
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    /// Its framing, which [`crate::read`] refused.
    #[error(transparent)]
    Framing(#[from] crate::Error),
    /// No header of thirteen bytes as its first chunk.
    #[error("has no header of 13 bytes as its first chunk")]
    Header,
    /// A compression or filter method PNG has not.
    #[error(
        "names the compression method {compression} and the filter method {filter}, \
         where PNG has method 0 of each alone"
    )]
    Methods {
        /// The compression method it names.
        compression: u8,
        /// The filter method it names.
        filter: u8,
    },
    /// A depth, colour type or interlacing not read here.
    #[error(
        "is {depth} bits a sample of the colour type {colour}, interlaced by the method \
         {interlace}: only eight bits of RGB or RGB with opacity, not interlaced, are read"
    )]
    Unread {
        /// Its bits a sample.
        depth: u8,
        /// Its colour type.
        colour: u8,
        /// Its interlace method.
        interlace: u8,
    },
    /// A size of no pixel, or past the bound.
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
        .kind.escape_ascii()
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

/// The picture of the PNG `png`, at most `largest` pixels each way.
///
/// # Errors
///
/// [`Error::Framing`] for a framing [`crate::read`] refuses; then, in the
/// order they are found, [`Error::Header`] where the first chunk is no
/// header, [`Error::Methods`] and [`Error::Unread`] for what its header
/// names, [`Error::Size`] for a size of no pixel or past `largest`,
/// [`Error::Critical`] for a critical chunk other than the palette, the
/// pixels and the end, [`Error::Inflated`] and [`Error::Rows`] where the
/// pixels do not inflate to what the header says, and [`Error::Filter`]
/// where a row names a filter PNG has not.
pub fn read(png: &[u8], largest: u32) -> Result<Pixels, Error> {
    let mut chunks = crate::read(png)?;
    let header = chunks
        .next()
        .transpose()?
        .filter(|chunk| &chunk.kind == b"IHDR" && chunk.data.len() == HEADER)
        .ok_or(Error::Header)?
        .data;
    let number = |at: usize| {
        u32::from_be_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
    };
    let (width, height) = (number(0), number(4));
    let [depth, colour, compression, filter, interlace] =
        [header[8], header[9], header[10], header[11], header[12]];
    if (compression, filter) != (0, 0) {
        return Err(Error::Methods {
            compression,
            filter,
        });
    }
    let channels: usize = match (depth, colour, interlace) {
        (DEPTH, RGB, 0) => 3,
        (DEPTH, RGB_AND_OPACITY, 0) => 4,
        _ => {
            return Err(Error::Unread {
                depth,
                colour,
                interlace,
            });
        }
    };
    let largest = largest.min(LARGEST);
    if !(1..=largest).contains(&width) || !(1..=largest).contains(&height) {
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
    let filtered = decode(Zlib, &compressed, bounds).map_err(Error::Inflated)?;
    let found = filtered.len() as u64;
    if found != expected {
        return Err(Error::Rows { found, expected });
    }
    let mut raw = vec![0; filtered.len() - height as usize];
    for (row, line) in (0..height).zip(filtered.chunks_exact(stride + 1)) {
        let start = row as usize * stride;
        let (done, rest) = raw.split_at_mut(start);
        let current = &mut rest[..stride];
        current.copy_from_slice(&line[1..]);
        let above = start.checked_sub(stride).map(|above| &done[above..]);
        if !unfiltered(line[0], current, above, channels) {
            return Err(Error::Filter {
                row,
                filter: line[0],
            });
        }
    }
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
/// opacity otherwise, eight bits a sample, not interlaced; each row by the
/// filter whose bytes sum to the least, the rows deflated by zlib at its
/// best, in one `IDAT` but where they are longer than a chunk may be.
///
/// # Errors
///
/// [`Error::Size`] for a side of no pixel or past [`LARGEST`],
/// [`Error::Unmatched`] for pixels fewer or more than the size says, and
/// [`Error::Deflated`] where zlib cannot deflate the rows.
pub fn encoded(pixels: &Pixels) -> Result<Vec<u8>, Error> {
    let Pixels {
        width,
        height,
        rgba,
    } = pixels;
    let (width, height) = (*width, *height);
    if !(1..=LARGEST).contains(&width) || !(1..=LARGEST).contains(&height) {
        return Err(Error::Size {
            width,
            height,
            largest: LARGEST,
        });
    }
    if u64::try_from(rgba.len()).ok() != Some(u64::from(width) * u64::from(height) * 4) {
        return Err(Error::Unmatched {
            found: rgba.len(),
            width,
            height,
        });
    }
    // Four bytes a pixel, whole, by the count above.
    let (whole, _) = rgba.as_chunks::<4>();
    let opaque = whole.iter().all(|&[.., opacity]| opacity == u8::MAX);
    let (samples, channels, colour): (Cow<'_, [u8]>, usize, u8) = if opaque {
        let rgb = whole
            .iter()
            .flat_map(|&[red, green, blue, _]| [red, green, blue])
            .collect();
        (Cow::Owned(rgb), 3, RGB)
    } else {
        (Cow::Borrowed(rgba), 4, RGB_AND_OPACITY)
    };
    let stride = width as usize * channels;
    let mut filtered = Vec::with_capacity(samples.len() + height as usize);
    // The row above the first: nought, as PNG reads it (section 9.2).
    let nought = vec![0; stride];
    let mut trial = vec![0; stride];
    let mut above = nought.as_slice();
    for row in samples.chunks_exact(stride) {
        let mut least = (u64::MAX, NONE);
        for kind in [UP, SUB, AVERAGE, PAETH] {
            predicted(kind, row, above, channels, &mut trial);
            let cost = trial
                .iter()
                .map(|byte| u64::from(byte.cast_signed().unsigned_abs()))
                .sum();
            if cost <= least.0 {
                least = (cost, kind);
                if cost == 0 {
                    break;
                }
            }
        }
        filtered.push(least.1);
        let start = filtered.len();
        filtered.resize(start + stride, 0);
        predicted(least.1, row, above, channels, &mut filtered[start..]);
        above = row;
    }
    // zlib at its best, level 9, through the one encoder of a compressed
    // stream (decision 0251 as amended 2026-12-28).
    let mut compressor = Encoder::new(Encoding::Zlib(9), Vec::with_capacity(filtered.len() / 2))
        .map_err(|error| Error::Deflated(Arc::new(error)))?;
    compressor
        .write_all(&filtered)
        .map_err(|error| Error::Deflated(Arc::new(error)))?;
    let compressed = compressor
        .finish()
        .map_err(|error| Error::Deflated(Arc::new(error)))?;
    let mut header = [0; HEADER];
    header[..4].copy_from_slice(&width.to_be_bytes());
    header[4..8].copy_from_slice(&height.to_be_bytes());
    // Its depth and colour type; deflate, PNG's filters, no interlacing.
    header[8..].copy_from_slice(&[DEPTH, colour, 0, 0, 0]);
    let mut png = crate::SIGNATURE.to_vec();
    png.reserve(compressed.len() + 3 * crate::FRAMING + HEADER);
    crate::frame(&mut png, *b"IHDR", &header);
    for data in compressed.chunks(crate::LONGEST_CHUNK) {
        crate::frame(&mut png, *b"IDAT", data);
    }
    crate::frame(&mut png, *b"IEND", &[]);
    Ok(png)
}

/// `row` written as the filter `kind` predicts it -- Sub, Up, Average, or
/// Paeth for any other -- into `into`, its bytes `channels` to a pixel and
/// `above` the row before it (section 9.2): each byte less what the filter
/// predicts of it, modulo 256.
fn predicted(kind: u8, row: &[u8], above: &[u8], channels: usize, into: &mut [u8]) {
    let first = channels.min(row.len());
    match kind {
        SUB => {
            into[..first].copy_from_slice(&row[..first]);
            for x in first..row.len() {
                into[x] = row[x].wrapping_sub(row[x - channels]);
            }
        }
        UP => {
            for x in 0..row.len() {
                into[x] = row[x].wrapping_sub(above[x]);
            }
        }
        AVERAGE => {
            for x in 0..first {
                into[x] = row[x].wrapping_sub(above[x] / 2);
            }
            for x in first..row.len() {
                into[x] = row[x].wrapping_sub(row[x - channels].midpoint(above[x]));
            }
        }
        _ => {
            for x in 0..first {
                into[x] = row[x].wrapping_sub(above[x]);
            }
            for x in first..row.len() {
                into[x] =
                    row[x].wrapping_sub(paeth(row[x - channels], above[x], above[x - channels]));
            }
        }
    }
}

/// Undoes the filter `kind` on `row` in place, its bytes `channels` to a
/// pixel, `above` the row before it as already undone, none for the first
/// (section 9.2): whether PNG has the filter.
fn unfiltered(kind: u8, row: &mut [u8], above: Option<&[u8]>, channels: usize) -> bool {
    let first = channels.min(row.len());
    match (kind, above) {
        (NONE, _) | (UP, None) => {}
        (SUB, _) | (PAETH, None) => {
            for x in first..row.len() {
                row[x] = row[x].wrapping_add(row[x - channels]);
            }
        }
        (UP, Some(above)) => {
            for x in 0..row.len() {
                row[x] = row[x].wrapping_add(above[x]);
            }
        }
        (AVERAGE, None) => {
            for x in first..row.len() {
                row[x] = row[x].wrapping_add(row[x - channels] / 2);
            }
        }
        (AVERAGE, Some(above)) => {
            for x in 0..first {
                row[x] = row[x].wrapping_add(above[x] / 2);
            }
            for x in first..row.len() {
                row[x] = row[x].wrapping_add(row[x - channels].midpoint(above[x]));
            }
        }
        (PAETH, Some(above)) => {
            for x in 0..first {
                row[x] = row[x].wrapping_add(above[x]);
            }
            for x in first..row.len() {
                row[x] =
                    row[x].wrapping_add(paeth(row[x - channels], above[x], above[x - channels]));
            }
        }
        _ => return false,
    }
    true
}

/// Paeth's predictor (section 9.4): of the byte before, `a`, the one
/// above, `b`, and the one above the one before, `c`, the nearest to
/// `a + b - c`, `a` first and then `b` on a tie.
fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let (wide_a, wide_b, wide_c) = (i16::from(a), i16::from(b), i16::from(c));
    let estimate = wide_a + wide_b - wide_c;
    let (to_a, to_b, to_c) = (
        (estimate - wide_a).abs(),
        (estimate - wide_b).abs(),
        (estimate - wide_c).abs(),
    );
    if to_a <= to_b && to_a <= to_c {
        a
    } else if to_b <= to_c {
        b
    } else {
        c
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::{Error, LARGEST, Pixels, encoded, read};
    use crate::{SIGNATURE, framed};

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
            atomos_archive_encoder::Encoding::Zlib(6),
            Vec::new(),
        )
        .expect("a level zlib has");
        compressor.write_all(bytes).expect("in memory");
        compressor.finish().expect("in memory")
    }

    /// The header of a picture `width` by `height`, `depth` bits a sample
    /// of the colour type `colour`, interlaced by `interlace`.
    fn header(width: u32, height: u32, depth: u8, colour: u8, interlace: u8) -> Vec<u8> {
        let mut header = width.to_be_bytes().to_vec();
        header.extend(height.to_be_bytes());
        header.extend([depth, colour, 0, 0, interlace]);
        header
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
    /// (W3C, third edition) section 11.2.1: the colour type 2 is RGB and 6
    /// RGB with opacity, the byte after the header's depth; a picture read
    /// back is the picture written.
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
        assert_eq!(&png[12..16], b"IHDR", "the header first");
        assert_eq!(png[24..29], [8, 2, 0, 0, 0], "eight bits of RGB");
        assert_eq!(read(&png, 6).expect("read"), opaque);
        let mut clear = opaque;
        clear.rgba[3] = 0;
        let png = encoded(&clear).expect("encoded");
        assert_eq!(
            png[24..29],
            [8, 6, 0, 0, 0],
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
                (b"IHDR", &header(2, 2, 8, 2, 0)),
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
            (b"IHDR", &header(2, 1, 8, 6, 0)),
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

    /// Verifies: M14.47. Technique: partition. Oracle: specification -- PNG
    /// section 11.2.1's allowed combinations of depth and colour type (grey
    /// 1 to 16 bits, RGB 8 and 16, a palette 1 to 8, grey with opacity 8
    /// and 16, RGB with opacity 8 and 16) and its interlace methods; every
    /// one but eight-bit RGB and RGB with opacity, not interlaced, refused
    /// by what it is, before its pixels are read.
    #[test]
    fn every_depth_colour_type_and_interlacing_but_eight_bit_rgb_is_refused_by_what_it_is() {
        let refused = [
            (1, 0, 0),
            (8, 0, 0),
            (16, 0, 0),
            (16, 2, 0),
            (1, 3, 0),
            (8, 3, 0),
            (8, 4, 0),
            (16, 6, 0),
            (8, 2, 1),
            (8, 6, 1),
            (7, 2, 0),
            (8, 5, 0),
            (8, 2, 2),
        ];
        for (depth, colour, interlace) in refused {
            // No pixel at all: the header alone refuses it.
            let png = file(&[
                (b"IHDR", &header(1, 1, depth, colour, interlace)),
                (b"IEND", &[]),
            ]);
            let error = read(&png, 1).expect_err("refused");
            assert!(
                matches!(
                    error,
                    Error::Unread { depth: d, colour: c, interlace: i }
                        if (d, c, i) == (depth, colour, interlace)
                ),
                "{depth} bits, colour type {colour}, interlace {interlace}"
            );
        }
        let png = file(&[(b"IHDR", &header(1, 1, 8, 3, 0)), (b"IEND", &[])]);
        assert_eq!(
            read(&png, 1).expect_err("refused").to_string(),
            "is 8 bits a sample of the colour type 3, interlaced by the method 0: only eight \
             bits of RGB or RGB with opacity, not interlaced, are read"
        );
    }

    /// Verifies: M14.47. Technique: partition, boundary. Oracle:
    /// specification -- PNG section 5.2's signature, section 5.3's CRC-32,
    /// section 5.6's header first, section 11.2.1's methods 0 and a size of
    /// one pixel or more, section 5.4's critical chunks, section 9.2's five
    /// filters, and the rows exactly as many bytes as the header says; the
    /// caller's bound, judged from the header.
    #[test]
    fn a_file_that_is_no_such_picture_is_refused_by_why() {
        let pixel = deflated(&[0, 1, 2, 3]);
        let sound = |header: &[u8]| file(&[(b"IHDR", header), (b"IDAT", &pixel), (b"IEND", &[])]);
        let mut summed = sound(&header(1, 1, 8, 2, 0));
        summed[29] ^= 1;
        let mut methods = header(1, 1, 8, 2, 0);
        methods[10] = 1;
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
                "has no header of 13 bytes as its first chunk".to_owned(),
            ),
            (
                file(&[(b"IHDR", &[0; 12]), (b"IEND", &[])]),
                "has no header of 13 bytes as its first chunk".to_owned(),
            ),
            (
                sound(&methods),
                "names the compression method 1 and the filter method 0, where PNG has method \
                 0 of each alone"
                    .to_owned(),
            ),
            (
                sound(&header(0, 1, 8, 2, 0)),
                "is 0 by 1 pixels, where a picture is 1 to 4 each way".to_owned(),
            ),
            (
                sound(&header(1, 5, 8, 2, 0)),
                "is 1 by 5 pixels, where a picture is 1 to 4 each way".to_owned(),
            ),
            (
                file(&[
                    (b"IHDR", &header(1, 1, 8, 2, 0)),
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
                picture(&header(1, 1, 8, 2, 0), &[5, 1, 2, 3]),
                "names the filter 5 for its row 0, which PNG has not".to_owned(),
            ),
            (
                picture(&header(2, 1, 8, 2, 0), &[0, 1, 2, 3]),
                "has 4 bytes of rows once inflated, where its header says 7".to_owned(),
            ),
        ];
        for (png, why) in cases {
            assert_eq!(read(&png, 4).expect_err("refused").to_string(), why);
        }
        // Rows longer than the header says, refused at the byte past them,
        // and a stream that is no zlib: the bounded decoder's refusals.
        for (png, cause) in [
            (
                picture(&header(1, 1, 8, 2, 0), &[0, 1, 2, 3, 4]),
                "the zlib stream decodes to more than the 4 bytes it may",
            ),
            (
                file(&[
                    (b"IHDR", &header(1, 1, 8, 2, 0)),
                    (b"IDAT", b"no zlib"),
                    (b"IEND", &[]),
                ]),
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
            (b"IHDR", &header(LARGEST, LARGEST, 8, 6, 0)),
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
        let beyond = file(&[(b"IHDR", &header(LARGEST + 1, 1, 8, 6, 0)), (b"IEND", &[])]);
        assert_eq!(
            read(&beyond, u32::MAX).expect_err("refused").to_string(),
            "is 2147483648 by 1 pixels, where a picture is 1 to 2147483647 each way"
        );
        // A picture the bound takes is read past its header, where its
        // pixels inflate to fewer bytes than its header says.
        let wide = picture(&header(8_192, 1, 8, 2, 0), &[0, 1, 2, 3]);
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
                LARGEST + 1,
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

    /// Verifies: M14.47. Technique: partition. Oracle: specification -- the
    /// heuristic of PNG section 12.8, each row's filter the one whose bytes
    /// read as signed sum to the least, worked out by hand: a flat first
    /// row leaves nothing to Sub, a row as the one above nothing to Up, a
    /// rise across after a flat row is Average's or Paeth's, and a tie goes
    /// to the later of Up, Sub, Average and Paeth.
    #[test]
    fn each_row_is_written_by_the_filter_that_leaves_the_least() {
        let grey = |values: &[u8]| -> Vec<u8> {
            values
                .iter()
                .flat_map(|value| [*value, *value, *value, 255])
                .collect()
        };
        // Rows: flat; the same; 0 10 20 30 over 7 7 7 7.
        let rgba = [
            grey(&[7, 7, 7, 7]),
            grey(&[7, 7, 7, 7]),
            grey(&[0, 10, 20, 30]),
        ]
        .concat();
        let png = encoded(&Pixels {
            width: 4,
            height: 3,
            rgba,
        })
        .expect("encoded");
        let data = crate::read(&png)
            .expect("a PNG")
            .map(|chunk| chunk.expect("a chunk"))
            .find(|chunk| &chunk.kind == b"IDAT")
            .expect("its pixels")
            .data
            .to_vec();
        let bounds = atomos_archive_decoder::Bounds {
            expanded_bytes: 3 * 13,
            memory_bytes: atomos_archive_decoder::PRESET_MEMORY,
        };
        let rows = atomos_archive_decoder::decode(atomos_archive_decoder::Zlib, &data, bounds)
            .expect("inflated");
        let filters: Vec<u8> = rows.chunks(13).map(|row| row[0]).collect();
        // The first row: Up leaves 7 on each byte (84), Sub 7 on three
        // (21), Average 7 then 4 (21 + 36 = 57), Paeth as Sub (21): Paeth,
        // the later of the tie. The second: Up leaves nothing. The third,
        // a pixel's bytes each, over 7s: Up leaves -7 3 13 23 (138), Sub 0
        // 10 10 10 (90), Average -3 7 12 17 (117), Paeth -7 and then as Sub
        // (111): Sub.
        assert_eq!(filters, [4, 2, 1]);
    }

    /// Verifies: M14.47. Technique: partition, boundary. Oracle:
    /// specification -- PNG section 9.4's predictor worked out by hand:
    /// of the byte before (a), the one above (b) and the one above that
    /// one (c), the nearest to a + b - c, a before b and b before c on a
    /// tie.
    #[test]
    fn paeth_s_predictor_takes_the_nearest_the_one_before_first() {
        for ((a, b, c), predicted) in [
            // 15: a and b 5 away, c none.
            ((10, 20, 15), 15),
            // 20: b.
            ((10, 20, 10), 20),
            // 12: a 2 away, c 6, b 8.
            ((10, 20, 18), 10),
            // 10: b 10 away, c 30, a 40.
            ((50, 0, 40), 0),
            // 1: a and c 1 away, b 2: a.
            ((0, 3, 2), 0),
            // 1: b and c 1 away, a 2: b.
            ((3, 0, 2), 0),
            // All alike: a.
            ((7, 7, 7), 7),
        ] {
            assert_eq!(super::paeth(a, b, c), predicted, "{a} {b} {c}");
        }
    }
}
