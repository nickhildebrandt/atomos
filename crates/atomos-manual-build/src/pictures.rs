// SPDX-License-Identifier: Apache-2.0

//! The pictures of the site and of the manual, made at the build: a
//! screenshot or a window's golden picture of the workspace, read as PNG --
//! or a machine's screen as a QEMU test holds it to its reference, a binary
//! PPM compressed by gzip, as QEMU's `screendump` writes it -- and written
//! as PNG again: for the site made as narrow as each width a page offers it
//! at -- the preview card and the icon too -- and for the manual at the size
//! the test drew it (`manual::pictures`). A picture is made smaller in linear light, each pixel
//! weighed by its opacity, as a camera would have taken it smaller: an
//! average of sRGB's numbers darkens every edge. Each row is written with
//! the filter that leaves the least to compress, as PNG's specification
//! suggests (§12.8), and an opaque picture without its opacity. Each width
//! is also written as lossless WebP (RFC 9649), which a browser loads
//! where it reads it, the PNG staying for one that does not.

use std::io::Write as _;

use atomos_archive_decoder::{Bounds, Gzip, PRESET_MEMORY, Zlib, decode};

/// The widest and tallest picture read: more is no screenshot of a page.
const LARGEST: u32 = 8_192;

/// One width a picture is made at: its size, and the same pixels as PNG
/// and as lossless WebP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Made {
    /// Its width.
    pub(crate) width: u32,
    /// Its height.
    pub(crate) height: u32,
    /// Its PNG file.
    pub(crate) png: Vec<u8>,
    /// Its lossless WebP file.
    pub(crate) webp: Vec<u8>,
}

/// A picture: `width` by `height` pixels, each red, green, blue and
/// opacity, eight bits each, row after row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pixels {
    /// Its width.
    pub(crate) width: u32,
    /// Its height.
    pub(crate) height: u32,
    /// Its pixels.
    pub(crate) rgba: Vec<u8>,
}

/// The filters PNG has, numbered from 0 (W3C PNG Specification, third
/// edition, section 9.2).
const FILTERS: usize = 5;

/// What each of PNG's five filters predicts a byte from, by the filter's
/// number: nothing, the byte before it in its row (`a`), the one above it
/// (`b`), their mean rounded down, and Paeth's choice of the three of them
/// and the one before the one above (`c`) that is nearest `a + b - c`, `a`
/// then `b` on a tie (section 9.4).
///
/// Without a branch: the encoder and the decoder ask it once a byte of every
/// picture, and a branch there is a counter of the coverage build at every
/// byte, which the threads that make the pictures share. With a branch in
/// each filter, the instrumented build of the manual took 96 s on 64 cores
/// (measurement 0181).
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

/// The header and the pixels, still compressed, of the PNG file `file`,
/// or why it is no PNG file: its chunks walked by the one reader of a
/// PNG's framing (decision 0251), each held to its CRC-32, those this
/// build does not need passed over.
fn chunks(file: &[u8]) -> Result<(Option<&[u8]>, Vec<u8>), String> {
    let walk = atomos_png::read(file).map_err(|_| "it does not start as a PNG file does")?;
    let (mut header, mut data) = (None, Vec::new());
    for chunk in walk {
        let chunk = chunk.map_err(|error| format!("it {}", atomos_error::said(&error)))?;
        match &chunk.kind {
            b"IHDR" => header = Some(chunk.data),
            b"IDAT" => data.extend_from_slice(chunk.data),
            _ => {}
        }
    }
    Ok((header, data))
}

/// The bytes of a picture's rows, `stride` bytes each of pixels of
/// `channels` bytes, from `filtered`, each row's filter undone.
fn unfiltered(filtered: &[u8], stride: usize, channels: usize) -> Result<Vec<u8>, String> {
    let rows = filtered.len() / (stride + 1);
    let width = stride + channels;
    let mut raw = padded(&[], rows, stride, channels);
    for (y, row) in filtered.chunks(stride + 1).enumerate() {
        let kind = usize::from(row[0]);
        if kind >= FILTERS {
            return Err(format!(
                "its row {y} names the filter {kind}, which PNG has not"
            ));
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

/// The picture of the PNG file `file`, or why it is none this build reads:
/// eight bits a channel, RGB or RGBA, not interlaced, every chunk's CRC
/// its own.
pub(crate) fn decoded(file: &[u8]) -> Result<Pixels, String> {
    let (header, data) = chunks(file)?;
    let header = header
        .filter(|header| header.len() == 13)
        .ok_or("it has no header of PNG's 13 bytes")?;
    let number = |at: usize| {
        u32::from_be_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
    };
    let (width, height) = (number(0), number(4));
    let channels = match header[8..] {
        [8, 2, 0, 0, 0] => 3,
        [8, 6, 0, 0, 0] => 4,
        _ => {
            return Err(
                "it is read only as eight bits a channel, RGB or RGBA, not interlaced".to_owned(),
            );
        }
    };
    if !(1..=LARGEST).contains(&width) || !(1..=LARGEST).contains(&height) {
        return Err(format!(
            "it is {width} by {height} pixels, and a picture is 1 to {LARGEST} each way"
        ));
    }
    let stride = width as usize * channels;
    // Its rows, each its filter's byte and its pixels: no more, refused at
    // the byte past them by the one bounded decoder.
    let bounds = Bounds {
        expanded_bytes: u64::from(height) * (stride as u64 + 1),
        memory_bytes: PRESET_MEMORY,
    };
    let filtered = decode(Zlib, &data, bounds)
        .map_err(|error| format!("its pixels do not inflate: {}", atomos_error::said(&error)))?;
    if filtered.len() != height as usize * (stride + 1) {
        return Err(format!(
            "its pixels are {} bytes, and its header says {}",
            filtered.len(),
            height as usize * (stride + 1)
        ));
    }
    let raw = unfiltered(&filtered, stride, channels)?;
    let rgba = if channels == 4 {
        raw
    } else {
        raw.chunks(3)
            .flat_map(|pixel| [pixel[0], pixel[1], pixel[2], u8::MAX])
            .collect()
    };
    Ok(Pixels {
        width,
        height,
        rgba,
    })
}

/// The rows of `raw`, `stride` bytes each of pixels of `channels` bytes,
/// filtered six ways, each row after its filter's number: by each of PNG's
/// five filters throughout, by their numbers, then each row by the filter
/// whose bytes, read as signed, sum to the least.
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

/// Of `ways`, each compressed by zlib at its best, the shortest stream:
/// the first of them where two are as short.
fn smallest(ways: &[Vec<u8>]) -> Vec<u8> {
    ways.iter()
        .map(|filtered| {
            let mut compressor =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
            // Writing to memory cannot fail.
            let _ = compressor.write_all(filtered);
            compressor.finish().unwrap_or_default()
        })
        .min_by_key(Vec::len)
        .unwrap_or_default()
}

/// `pixels` as a PNG file: without opacity where every pixel is opaque,
/// its rows filtered six ways -- by each of PNG's five filters throughout,
/// and each row by the filter whose bytes, read as signed, sum to the
/// least, as PNG's specification suggests (§12.8) -- each compressed by
/// zlib at its best, and the smallest kept, the first of the six on a tie;
/// every chunk with its CRC. Of the 236 reference pictures of the
/// workspace, no filter at all was the smallest for 182, whose long runs of
/// one colour deflate's matches find whole, and the six together are 15 %
/// smaller than the least sum alone (measurement 0181).
///
/// # Errors
///
/// A picture of no pixels one way or of more than [`LARGEST`], which PNG
/// does not take (section 11.2.1) or this build does not write, or whose
/// pixels are not four bytes each of its size.
pub(crate) fn encoded(pixels: &Pixels) -> Result<Vec<u8>, String> {
    let (width, height) = (pixels.width, pixels.height);
    if !(1..=LARGEST).contains(&width) || !(1..=LARGEST).contains(&height) {
        return Err(format!(
            "it is {width} by {height} pixels, and a picture is 1 to {LARGEST} each way"
        ));
    }
    let size = width as usize * height as usize * 4;
    if pixels.rgba.len() != size {
        return Err(format!(
            "its pixels are {} bytes, and its size says {size}",
            pixels.rgba.len()
        ));
    }
    let opaque = pixels.rgba.chunks(4).all(|pixel| pixel[3] == u8::MAX);
    let channels = if opaque { 3 } else { 4 };
    let raw: Vec<u8> = if opaque {
        pixels
            .rgba
            .chunks(4)
            .flat_map(|pixel| [pixel[0], pixel[1], pixel[2]])
            .collect()
    } else {
        pixels.rgba.clone()
    };
    let compressed = smallest(&filtered(&raw, pixels.width as usize * channels, channels));
    let mut header = Vec::with_capacity(13);
    header.extend(pixels.width.to_be_bytes());
    header.extend(pixels.height.to_be_bytes());
    // Eight bits a channel, RGB or RGBA; deflate; PNG's filters; no
    // interlacing.
    header.extend([8, if opaque { 2 } else { 6 }, 0, 0, 0]);
    let mut file = atomos_png::SIGNATURE.to_vec();
    for (kind, data) in [
        (*b"IHDR", header.as_slice()),
        (*b"IDAT", &compressed),
        (*b"IEND", &[]),
    ] {
        // A picture of at most 8,192 pixels a side is far below the
        // longest a chunk may be.
        file.extend(atomos_png::framed(kind, data).unwrap_or_default());
    }
    Ok(file)
}

/// An sRGB value from 0 to 1 in linear light.
fn linear(value: f32) -> f32 {
    if value <= 0.040_45 {
        value / 12.92
    } else {
        ((value + 0.055) / 1.055).powf(2.4)
    }
}

/// A fraction from 0 to 1 as a byte from 0 to 255, rounded.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a value from 0 to 255 by the clamp, rounded"
)]
fn byte(fraction: f32) -> u8 {
    (fraction.clamp(0.0, 1.0) * 255.0).round() as u8
}

/// A value of linear light from 0 to 1 as sRGB's byte.
fn encoded_srgb(value: f32) -> u8 {
    let value = value.clamp(0.0, 1.0);
    byte(if value <= 0.003_130_8 {
        value * 12.92
    } else {
        1.055 * value.powf(1.0 / 2.4) - 0.055
    })
}

/// For each of `to` pixels made of `from`, the pixels it covers and how
/// much of it each is.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    reason = "pixel counts of at most 8192, and their non-negative fractions"
)]
fn spans(from: u32, to: u32) -> Vec<Vec<(usize, f32)>> {
    let scale = f64::from(from) / f64::from(to);
    (0..to)
        .map(|index| {
            let (start, end) = (f64::from(index) * scale, f64::from(index + 1) * scale);
            (start.floor() as usize..end.ceil() as usize)
                .map(|source| {
                    let covered = end.min(source as f64 + 1.0) - start.max(source as f64);
                    (source, (covered / scale) as f32)
                })
                .collect()
        })
        .collect()
}

/// `pixels` made `width` wide, as tall as keeps its proportions, each
/// pixel the average in linear light of those it covers, weighed by how
/// much of it each covers and by its opacity; `pixels` as they are where
/// they are no wider.
pub(crate) fn resized(pixels: &Pixels, width: u32) -> Pixels {
    if width >= pixels.width {
        return pixels.clone();
    }
    let height = u32::try_from(
        (u64::from(pixels.height) * u64::from(width) + u64::from(pixels.width) / 2)
            / u64::from(pixels.width),
    )
    .unwrap_or(1)
    .max(1);
    let table: Vec<f32> = (0..=255_u8)
        .map(|byte| linear(f32::from(byte) / 255.0))
        .collect();
    let premultiplied: Vec<[f32; 4]> = pixels
        .rgba
        .chunks(4)
        .map(|pixel| {
            let opacity = f32::from(pixel[3]) / 255.0;
            [
                table[usize::from(pixel[0])] * opacity,
                table[usize::from(pixel[1])] * opacity,
                table[usize::from(pixel[2])] * opacity,
                opacity,
            ]
        })
        .collect();
    let mixed = |sources: &[(usize, f32)], at: &dyn Fn(usize) -> [f32; 4]| {
        sources
            .iter()
            .fold([0.0_f32; 4], |mut sum, (source, weight)| {
                let pixel = at(*source);
                for channel in 0..4 {
                    sum[channel] += pixel[channel] * weight;
                }
                sum
            })
    };
    let (across, down) = (spans(pixels.width, width), spans(pixels.height, height));
    let (from, to) = (pixels.width as usize, width as usize);
    let narrowed: Vec<[f32; 4]> = (0..pixels.height as usize)
        .flat_map(|y| {
            across
                .iter()
                .map(|sources| mixed(sources, &|x| premultiplied[y * from + x]))
                .collect::<Vec<_>>()
        })
        .collect();
    let rgba = down
        .iter()
        .flat_map(|sources| {
            (0..to)
                .map(|x| mixed(sources, &|y| narrowed[y * to + x]))
                .collect::<Vec<_>>()
        })
        .flat_map(|[red, green, blue, opacity]| {
            if opacity <= 0.0 {
                [0; 4]
            } else {
                [
                    encoded_srgb(red / opacity),
                    encoded_srgb(green / opacity),
                    encoded_srgb(blue / opacity),
                    byte(opacity),
                ]
            }
        })
        .collect();
    Pixels {
        width,
        height,
        rgba,
    }
}

/// What a QEMU test's reference picture of a screen ends in: a binary
/// PPM, compressed by gzip (`atomos_testkit::screen::held_to`).
pub(crate) const SCREEN: &str = ".ppm.gz";

/// The most a binary PPM's header takes: `P6`, a width and a height of at
/// most ten digits each, `255`, and the white space after each.
const PPM_HEADER: u64 = 2 + 10 + 10 + 3 + 4;

/// The picture of the screen `file`, a binary PPM compressed by gzip as a
/// QEMU test holds a screen to it -- `P6`, its width and height, the
/// largest value 255, then three bytes a pixel, row after row -- or why it
/// is none.
fn screen(file: &[u8]) -> Result<Pixels, String> {
    // A header and three bytes a pixel of the largest picture a page holds,
    // no more: refused at the byte past it by the one bounded decoder.
    let largest = u64::from(LARGEST);
    let bounds = Bounds {
        expanded_bytes: PPM_HEADER + 3 * largest * largest,
        memory_bytes: PRESET_MEMORY,
    };
    let ppm = decode(Gzip, file, bounds)
        .map_err(|error| format!("it does not inflate: {}", atomos_error::said(&error)))?;
    // The header's four fields, each ended by one byte of white space.
    let mut fields = Vec::new();
    let mut at = 0;
    while fields.len() < 4 {
        let start = at;
        while ppm.get(at).is_some_and(|byte| !byte.is_ascii_whitespace()) {
            at += 1;
        }
        if at == start || at >= ppm.len() {
            return Err("its header ends before its four fields".to_owned());
        }
        fields.push(String::from_utf8_lossy(&ppm[start..at]).into_owned());
        at += 1;
    }
    let number = |field: &str| {
        field
            .parse::<u32>()
            .ok()
            .filter(|number| (1..=LARGEST).contains(number))
    };
    let (Some(width), Some(height)) = (number(&fields[1]), number(&fields[2])) else {
        return Err(format!(
            "it is {} by {} pixels, and a picture is 1 to {LARGEST} each way",
            fields[1], fields[2]
        ));
    };
    if fields[0] != "P6" || fields[3] != "255" {
        return Err(format!(
            "it is {} with a largest value of {}, and a screen is a binary PPM of eight bits \
             a channel, P6 and 255",
            fields[0], fields[3]
        ));
    }
    let pixels = &ppm[at..];
    if pixels.len() != width as usize * height as usize * 3 {
        return Err(format!(
            "its pixels are {} bytes, and its header says {}",
            pixels.len(),
            width as usize * height as usize * 3
        ));
    }
    Ok(Pixels {
        width,
        height,
        rgba: pixels
            .chunks(3)
            .flat_map(|pixel| [pixel[0], pixel[1], pixel[2], u8::MAX])
            .collect(),
    })
}

/// The picture of `file`, named `name`: a screen as a QEMU test holds it
/// to its reference, where its name ends in [`SCREEN`], and otherwise a PNG
/// file.
pub(crate) fn read(name: &str, file: &[u8]) -> Result<Pixels, String> {
    if name.ends_with(SCREEN) {
        screen(file)
    } else {
        decoded(file)
    }
}

/// The picture `pixels` at each of `widths` it is wider than, and as it is
/// at the first it is not wider than, after which none is made: each its
/// width, its height and its PNG file.
///
/// # Errors
///
/// A width at which the picture is none PNG takes ([`encoded`]).
pub(crate) fn made(pixels: &Pixels, widths: &[u32]) -> Result<Vec<Made>, String> {
    let mut made = Vec::new();
    for width in widths {
        let picture = resized(pixels, *width);
        let whole = picture.width == pixels.width;
        made.push(Made {
            width: picture.width,
            height: picture.height,
            png: encoded(&picture)?,
            webp: webp(&picture),
        });
        if whole {
            break;
        }
    }
    Ok(made)
}

/// `pixels` as a lossless WebP file, without their opacity where every
/// pixel is opaque.
fn webp(pixels: &Pixels) -> Vec<u8> {
    let opaque = pixels.rgba.chunks(4).all(|pixel| pixel[3] == u8::MAX);
    let (data, colour) = if opaque {
        let rgb: Vec<u8> = pixels
            .rgba
            .chunks(4)
            .flat_map(|pixel| [pixel[0], pixel[1], pixel[2]])
            .collect();
        (rgb, image_webp::ColorType::Rgb8)
    } else {
        (pixels.rgba.clone(), image_webp::ColorType::Rgba8)
    };
    let mut file = Vec::new();
    // Writing to memory cannot fail, and the pixels are as large as the
    // picture says, the only other thing the encoder refuses.
    let _ =
        image_webp::WebPEncoder::new(&mut file).encode(&data, pixels.width, pixels.height, colour);
    file
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Read as _, Write as _};

    use proptest::prelude::{Just, Strategy, any, prop_assert_eq, prop_oneof, proptest};

    use super::{
        LARGEST, Pixels, decoded, encoded, filtered, made, predictions, resized, smallest,
        unfiltered, webp,
    };

    /// A PNG file of the chunks given, each written with its length and
    /// its CRC -- `wrong` its CRC changed, where it is the chunk's index.
    pub(crate) fn file(chunks: &[(&[u8; 4], &[u8])], wrong: Option<usize>) -> Vec<u8> {
        let mut file = atomos_png::SIGNATURE.to_vec();
        for (index, (kind, data)) in chunks.iter().enumerate() {
            let mut chunk = atomos_png::framed(**kind, data).expect("a chunk");
            if let Some(sum) = chunk.last_mut() {
                *sum ^= u8::from(wrong == Some(index));
            }
            file.extend(chunk);
        }
        file
    }

    /// `bytes` compressed by zlib.
    fn deflated(bytes: &[u8]) -> Vec<u8> {
        let mut compressor =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        compressor.write_all(bytes).expect("in memory");
        compressor.finish().expect("in memory")
    }

    /// The header of a picture `width` by `height`, of `colour`, eight bits
    /// a channel.
    fn header(width: u32, height: u32, colour: u8) -> Vec<u8> {
        let mut header = width.to_be_bytes().to_vec();
        header.extend(height.to_be_bytes());
        header.extend([8, colour, 0, 0, 0]);
        header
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
        /// Lossless and reproducible: any picture reads back as its pixels,
        /// is written alike twice, and each of the six ways its rows are
        /// filtered undoes to the same bytes -- one pixel wide, one row
        /// high, and each filter at the edges among them.
        #[test]
        fn any_picture_reads_back_whole_and_is_written_alike_twice(picture in any_picture()) {
            let file = encoded(&picture).expect("a PNG");
            prop_assert_eq!(encoded(&picture).expect("a PNG"), file.clone());
            prop_assert_eq!(decoded(&file), Ok(picture.clone()));
            let stride = picture.width as usize * 4;
            for way in filtered(&picture.rgba, stride, 4) {
                prop_assert_eq!(unfiltered(&way, stride, 4), Ok(picture.rgba.clone()));
            }
        }
    }

    #[test]
    fn a_picture_of_no_pixels_one_way_too_large_or_short_of_pixels_is_refused() {
        for (width, height) in [(0, 1), (1, 0), (LARGEST + 1, 1), (1, LARGEST + 1)] {
            assert_eq!(
                encoded(&Pixels {
                    width,
                    height,
                    rgba: Vec::new(),
                }),
                Err(format!(
                    "it is {width} by {height} pixels, and a picture is 1 to {LARGEST} each way"
                ))
            );
        }
        assert_eq!(
            encoded(&Pixels {
                width: 2,
                height: 1,
                rgba: vec![0; 7],
            }),
            Err("its pixels are 7 bytes, and its size says 8".to_owned())
        );
    }

    #[test]
    fn a_picture_is_written_and_read_back_whole_with_or_without_its_opacity() {
        // Rows that each of PNG's filters is the best for: flat, rising
        // across, the same as above, and noise.
        let mut rgba = Vec::new();
        for y in 0..6_u8 {
            for x in 0..5_u8 {
                let pixel = match y {
                    0 | 3 => [9, 9, 9, 255],
                    1 => [x * 40, x * 40, x * 40, 255],
                    4 => [x.wrapping_mul(97) ^ 0x5a, x * 13, 200 - x, 255],
                    _ => [x * 40 + y, 7 * x, 3, 255],
                };
                rgba.extend(pixel);
            }
        }
        let opaque = Pixels {
            width: 5,
            height: 6,
            rgba,
        };
        let file = encoded(&opaque).expect("a PNG");
        assert_eq!(file[25], 2, "no opacity written");
        assert_eq!(decoded(&file), Ok(opaque.clone()));
        let mut clear = opaque;
        clear.rgba[3] = 0;
        let file = encoded(&clear).expect("a PNG");
        assert_eq!(file[25], 6, "the opacity written");
        assert_eq!(decoded(&file), Ok(clear));
    }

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

    #[test]
    fn of_the_ways_the_one_that_compresses_least_is_kept() {
        let noise: Vec<u8> = (0..4096_u32)
            .map(|at| at.wrapping_mul(2_654_435_761).to_be_bytes()[1])
            .collect();
        let flat = vec![7_u8; 4096];
        for ways in [[noise.clone(), flat.clone()], [flat.clone(), noise.clone()]] {
            let kept = smallest(&ways);
            let mut inflated = Vec::new();
            flate2::read::ZlibDecoder::new(kept.as_slice())
                .read_to_end(&mut inflated)
                .expect("a zlib stream");
            assert_eq!(inflated, flat, "the flat way, wherever it is");
        }
        // Two ways as short: the first.
        let one = vec![1_u8; 64];
        let other = vec![2_u8; 64];
        let kept = smallest(&[one.clone(), other]);
        let mut inflated = Vec::new();
        flate2::read::ZlibDecoder::new(kept.as_slice())
            .read_to_end(&mut inflated)
            .expect("a zlib stream");
        assert_eq!(inflated, one);
    }

    #[test]
    fn every_filter_png_has_is_undone_and_one_it_has_not_is_named() {
        // One pixel of RGB in two rows of two, each row under each filter.
        let raw = [[10_u8, 20, 30, 40, 50, 60], [70, 80, 90, 100, 110, 120]];
        for kind in 0..=4_u8 {
            let mut filtered = Vec::new();
            for (y, row) in raw.iter().enumerate() {
                filtered.push(kind);
                for x in 0..6 {
                    let a = if x >= 3 { row[x - 3] } else { 0 };
                    let b = if y > 0 { raw[y - 1][x] } else { 0 };
                    let c = if y > 0 && x >= 3 {
                        raw[y - 1][x - 3]
                    } else {
                        0
                    };
                    filtered.push(row[x].wrapping_sub(predictions(a, b, c)[usize::from(kind)]));
                }
            }
            let picture = decoded(&file(
                &[
                    (b"IHDR", &header(2, 2, 2)),
                    (b"tEXt", b"kept aside"),
                    (b"IDAT", &deflated(&filtered)),
                    (b"IEND", &[]),
                ],
                None,
            ))
            .expect("read");
            assert_eq!(
                picture.rgba,
                [
                    10, 20, 30, 255, 40, 50, 60, 255, 70, 80, 90, 255, 100, 110, 120, 255
                ],
                "the filter {kind}"
            );
        }
        // Each filter's prediction, the mean rounded down; Paeth chooses
        // each of its three neighbours where it is nearest, `a` then `b`
        // on a tie.
        assert_eq!(predictions(10, 21, 15), [0, 10, 21, 15, 15]);
        assert_eq!(predictions(255, 255, 0), [0, 255, 255, 255, 255]);
        assert_eq!(predictions(10, 200, 10)[4], 200);
        assert_eq!(predictions(200, 10, 10)[4], 200);
        assert_eq!(predictions(50, 60, 100)[4], 50);
        assert_eq!(predictions(100, 60, 50)[4], 100);
        assert_eq!(predictions(60, 100, 50)[4], 100);
        assert_eq!(predictions(10, 20, 15)[4], 15);
        assert_eq!(predictions(20, 20, 20)[4], 20);
        // Ties of distinct neighbours: `a` as near as `c`, and `b` as near
        // as `c`.
        assert_eq!(predictions(10, 25, 20)[4], 10);
        assert_eq!(predictions(25, 10, 20)[4], 10);
        assert_eq!(predictions(30, 10, 20)[4], 20);
        let unknown = file(
            &[
                (b"IHDR", &header(1, 1, 2)),
                (b"IDAT", &deflated(&[5, 1, 2, 3])),
                (b"IEND", &[]),
            ],
            None,
        );
        assert_eq!(
            decoded(&unknown),
            Err("its row 0 names the filter 5, which PNG has not".to_owned())
        );
    }

    #[test]
    fn a_file_this_build_does_not_read_says_why() {
        let pixel = deflated(&[0, 1, 2, 3]);
        let sound = |header: &[u8]| {
            file(
                &[(b"IHDR", header), (b"IDAT", &pixel), (b"IEND", &[])],
                None,
            )
        };
        let mut sixteen = header(1, 1, 2);
        sixteen[8] = 16;
        let mut interlaced = header(1, 1, 6);
        interlaced[12] = 1;
        let truncated = sound(&header(1, 1, 2))[..30].to_vec();
        for (file, why) in [
            (b"GIF89a".to_vec(), "it does not start as a PNG file does"),
            (truncated, "it is cut short in the chunk at byte 8"),
            (
                file(&[(b"IHDR", &header(1, 1, 2)), (b"IEND", &[])], Some(0)),
                "it has a chunk `IHDR` at byte 8 that is not the CRC-32 it carries",
            ),
            (
                file(&[(b"IDAT", &pixel), (b"IEND", &[])], None),
                "it has no header of PNG's 13 bytes",
            ),
            (
                sound(&sixteen),
                "it is read only as eight bits a channel, RGB or RGBA, not interlaced",
            ),
            (
                sound(&interlaced),
                "it is read only as eight bits a channel, RGB or RGBA, not interlaced",
            ),
            (
                sound(&header(0, 1, 2)),
                "it is 0 by 1 pixels, and a picture is 1 to 8192 each way",
            ),
            (
                sound(&header(1, LARGEST + 1, 2)),
                "it is 1 by 8193 pixels, and a picture is 1 to 8192 each way",
            ),
            (
                sound(&header(2, 1, 2)),
                "its pixels are 4 bytes, and its header says 7",
            ),
        ] {
            assert_eq!(decoded(&file), Err(why.to_owned()));
        }
        let broken = file(
            &[
                (b"IHDR", &header(1, 1, 2)),
                (b"IDAT", b"not zlib"),
                (b"IEND", &[]),
            ],
            None,
        );
        assert!(
            decoded(&broken).is_err_and(|why| why.starts_with("its pixels do not inflate: ")),
            "refused"
        );
    }

    #[test]
    fn a_picture_is_made_smaller_in_linear_light_weighed_by_opacity() {
        // Black beside white: their mean in linear light is sRGB's 188, not
        // the 128 an average of the numbers darkens it to.
        let halves = Pixels {
            width: 2,
            height: 1,
            rgba: vec![0, 0, 0, 255, 255, 255, 255, 255],
        };
        assert_eq!(resized(&halves, 1).rgba, [188, 188, 188, 255]);
        // A clear pixel's colour is not mixed in: blue beside a clear red
        // stays blue, half as opaque.
        let clear = Pixels {
            width: 2,
            height: 2,
            rgba: [[255, 0, 0, 0], [0, 0, 255, 255]].repeat(2).concat(),
        };
        assert_eq!(resized(&clear, 1).rgba, [0, 0, 255, 128]);
        let gone = Pixels {
            width: 2,
            height: 1,
            rgba: vec![255, 0, 0, 0, 0, 255, 0, 0],
        };
        assert_eq!(resized(&gone, 1).rgba, [0, 0, 0, 0]);
        // Three pixels into two: the middle one shared, half each, so a third
        // of the first is white, which is sRGB's 156; the height kept in
        // proportion, and never below one.
        let three = Pixels {
            width: 3,
            height: 1,
            rgba: [[0, 0, 0, 255], [255, 255, 255, 255], [255, 255, 255, 255]].concat(),
        };
        let two = resized(&three, 2);
        assert_eq!((two.width, two.height), (2, 1));
        assert_eq!(two.rgba, [156, 156, 156, 255, 255, 255, 255, 255]);
        assert_eq!(resized(&three, 3), three);
        assert_eq!(resized(&three, 9), three);
    }

    /// The pixels of the lossless WebP file `file`, read by the crate's
    /// own decoder.
    fn unpacked(file: &[u8]) -> Pixels {
        let mut decoder =
            image_webp::WebPDecoder::new(std::io::Cursor::new(file)).expect("a WebP file");
        let (width, height) = decoder.dimensions();
        let mut read = vec![0; decoder.output_buffer_size().expect("small")];
        decoder.read_image(&mut read).expect("read");
        let rgba = if decoder.has_alpha() {
            read
        } else {
            read.chunks(3)
                .flat_map(|pixel| [pixel[0], pixel[1], pixel[2], u8::MAX])
                .collect()
        };
        Pixels {
            width,
            height,
            rgba,
        }
    }

    #[test]
    fn a_picture_is_written_as_webp_without_a_bit_lost_with_or_without_its_opacity() {
        let mut rgba = Vec::new();
        for y in 0..5_u8 {
            for x in 0..7_u8 {
                rgba.extend([x * 30, y * 50, x ^ y, u8::MAX]);
            }
        }
        let opaque = Pixels {
            width: 7,
            height: 5,
            rgba,
        };
        let file = webp(&opaque);
        assert!(
            file.starts_with(b"RIFF") && &file[8..16] == b"WEBPVP8L",
            "{file:?}"
        );
        assert_eq!(unpacked(&file), opaque);
        let mut seen = opaque.clone();
        seen.rgba[3] = 128;
        seen.rgba[7] = 0;
        assert_eq!(unpacked(&webp(&seen)), seen);
    }

    #[test]
    fn a_picture_is_made_at_each_width_it_is_wider_than_and_once_whole() {
        let wide = Pixels {
            width: 8,
            height: 4,
            rgba: [40, 90, 200, 255].repeat(32),
        };
        let made = made(&wide, &[2, 4, 8, 16, 32]).expect("made");
        let sizes: Vec<(u32, u32)> = made.iter().map(|made| (made.width, made.height)).collect();
        assert_eq!(sizes, [(2, 1), (4, 2), (8, 4)]);
        assert_eq!(decoded(&made[2].png), Ok(wide.clone()));
        assert_eq!(unpacked(&made[2].webp), wide);
        assert_eq!(
            super::read("a.png", b"no PNG"),
            Err("it does not start as a PNG file does".to_owned())
        );
    }

    /// `bytes` compressed by gzip.
    fn gzipped(bytes: &[u8]) -> Vec<u8> {
        let mut compressor =
            flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        compressor.write_all(bytes).expect("in memory");
        compressor.finish().expect("in memory")
    }

    #[test]
    fn a_screen_a_qemu_test_holds_is_read_as_its_reference_is_written() {
        // Two pixels, as QEMU's `screendump` writes them and the test's
        // reference keeps them, compressed.
        let mut ppm = b"P6\n2 1\n255\n".to_vec();
        ppm.extend([10, 20, 30, 250, 251, 252]);
        assert_eq!(
            super::read("golden/screen.ppm.gz", &gzipped(&ppm)),
            Ok(Pixels {
                width: 2,
                height: 1,
                rgba: vec![10, 20, 30, 255, 250, 251, 252, 255],
            })
        );
        for (wrong, why) in [
            (
                b"P6\n2 1\n255\n\x01".to_vec(),
                "its pixels are 1 bytes, and its header says 6",
            ),
            (
                b"P6\n2 1".to_vec(),
                "its header ends before its four fields",
            ),
            (
                b"P6\n\n2 1 255\n".to_vec(),
                "its header ends before its four fields",
            ),
            (
                b"P6 0 1 255\n".to_vec(),
                "it is 0 by 1 pixels, and a picture is 1 to 8192 each way",
            ),
            (
                b"P3 1 1 255\n".to_vec(),
                "it is P3 with a largest value of 255, and a screen is a binary PPM of eight \
                 bits a channel, P6 and 255",
            ),
            (
                b"P6 1 1 65535\n".to_vec(),
                "it is P6 with a largest value of 65535, and a screen is a binary PPM of eight \
                 bits a channel, P6 and 255",
            ),
        ] {
            assert_eq!(
                super::read("s.ppm.gz", &gzipped(&wrong)),
                Err(why.to_owned()),
                "{wrong:?}"
            );
        }
        let why = super::read("s.ppm.gz", b"no gzip").expect_err("refused");
        assert!(why.starts_with("it does not inflate: "), "{why}");
    }
}
