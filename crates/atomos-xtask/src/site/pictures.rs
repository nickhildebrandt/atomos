// SPDX-License-Identifier: Apache-2.0

//! The site's pictures, made at the build: a screenshot or a window's
//! golden picture of the workspace, read as PNG -- or a machine's screen as
//! a QEMU test holds it to its reference, a binary PPM compressed by gzip,
//! as QEMU's `screendump` writes it -- made as narrow as each
//! width a page offers it at, and written as PNG again -- the preview card
//! and the icon too. A picture is made smaller in linear light, each pixel
//! weighed by its opacity, as a camera would have taken it smaller: an
//! average of sRGB's numbers darkens every edge. Each row is written with
//! the filter that leaves the least to compress, as PNG's specification
//! suggests (§12.8), and an opaque picture without its opacity. Each width
//! is also written as lossless WebP (RFC 9649), which a browser loads
//! where it reads it, the PNG staying for one that does not.

use std::io::{Read as _, Write as _};

/// A PNG file's first eight bytes.
const SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

/// The widest and tallest picture read: more is no screenshot of a page.
const LARGEST: u32 = 8_192;

/// One width a picture is made at: its size, and the same pixels as PNG
/// and as lossless WebP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Made {
    /// Its width.
    pub(super) width: u32,
    /// Its height.
    pub(super) height: u32,
    /// Its PNG file.
    pub(super) png: Vec<u8>,
    /// Its lossless WebP file.
    pub(super) webp: Vec<u8>,
}

/// A picture: `width` by `height` pixels, each red, green, blue and
/// opacity, eight bits each, row after row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Pixels {
    /// Its width.
    pub(super) width: u32,
    /// Its height.
    pub(super) height: u32,
    /// Its pixels.
    pub(super) rgba: Vec<u8>,
}

/// What PNG predicts a byte from: the byte before it in its row (`a`), the
/// one above it (`b`) and the one above that one (`c`), by the filter
/// `kind`; `None` for a filter PNG does not have.
fn predicted(kind: u8, a: u8, b: u8, c: u8) -> Option<u8> {
    Some(match kind {
        0 => 0,
        1 => a,
        2 => b,
        3 => a.midpoint(b),
        4 => {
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
        _ => return None,
    })
}

/// The header and the pixels, still compressed, of the PNG file `file`,
/// or why it is no PNG file: every chunk's CRC checked, those this build
/// does not need passed over.
fn chunks(file: &[u8]) -> Result<(Option<&[u8]>, Vec<u8>), String> {
    let mut rest = file
        .strip_prefix(SIGNATURE)
        .ok_or("it does not start as a PNG file does")?;
    let (mut header, mut data) = (None, Vec::new());
    loop {
        let length = rest
            .get(..4)
            .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize);
        let Some((kind, body, sum)) = length.and_then(|length| {
            Some((
                rest.get(4..8)?,
                rest.get(8..8 + length)?,
                rest.get(8 + length..12 + length)?,
            ))
        }) else {
            return Err("it ends within a chunk, before its end".to_owned());
        };
        let mut checked = flate2::Crc::new();
        checked.update(kind);
        checked.update(body);
        if checked.sum().to_be_bytes() != sum {
            return Err(format!(
                "its {} chunk's CRC is not the chunk's",
                String::from_utf8_lossy(kind)
            ));
        }
        match kind {
            b"IHDR" => header = Some(body),
            b"IDAT" => data.extend_from_slice(body),
            b"IEND" => return Ok((header, data)),
            _ => {}
        }
        rest = &rest[12 + body.len()..];
    }
}

/// The bytes of a picture's rows, `stride` bytes each of pixels of
/// `channels` bytes, from `filtered`, each row's filter undone.
fn unfiltered(filtered: &[u8], stride: usize, channels: usize) -> Result<Vec<u8>, String> {
    let mut raw = vec![0_u8; filtered.len() / (stride + 1) * stride];
    for (y, row) in filtered.chunks(stride + 1).enumerate() {
        for x in 0..stride {
            let a = if x >= channels {
                raw[y * stride + x - channels]
            } else {
                0
            };
            let b = if y > 0 { raw[(y - 1) * stride + x] } else { 0 };
            let c = if y > 0 && x >= channels {
                raw[(y - 1) * stride + x - channels]
            } else {
                0
            };
            let guess = predicted(row[0], a, b, c).ok_or_else(|| {
                format!("its row {y} names the filter {}, which PNG has not", row[0])
            })?;
            raw[y * stride + x] = row[1 + x].wrapping_add(guess);
        }
    }
    Ok(raw)
}

/// The picture of the PNG file `file`, or why it is none this build reads:
/// eight bits a channel, RGB or RGBA, not interlaced, every chunk's CRC
/// its own.
pub(super) fn decoded(file: &[u8]) -> Result<Pixels, String> {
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
            "it is {width} by {height} pixels, and a picture of the site is 1 to {LARGEST} each way"
        ));
    }
    let mut filtered = Vec::new();
    flate2::read::ZlibDecoder::new(data.as_slice())
        .read_to_end(&mut filtered)
        .map_err(|error| {
            format!(
                "its pixels do not inflate: {}",
                atomos_journal::said(&error)
            )
        })?;
    let stride = width as usize * channels;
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

/// `pixels` as a PNG file: without opacity where every pixel is opaque,
/// each row by the filter whose bytes, read as signed, sum to the least,
/// the whole compressed by zlib at its best, every chunk with its CRC.
pub(super) fn encoded(pixels: &Pixels) -> Vec<u8> {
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
    let stride = pixels.width as usize * channels;
    let mut filtered = Vec::with_capacity(raw.len() + pixels.height as usize);
    for (y, row) in raw.chunks(stride.max(1)).enumerate() {
        let above = y
            .checked_sub(1)
            .map(|above| &raw[above * stride..][..stride]);
        let candidates = (0..=4_u8).map(|kind| {
            let bytes: Vec<u8> = (0..stride)
                .map(|x| {
                    let a = if x >= channels { row[x - channels] } else { 0 };
                    let b = above.map_or(0, |above| above[x]);
                    let c = match above {
                        Some(above) if x >= channels => above[x - channels],
                        _ => 0,
                    };
                    row[x].wrapping_sub(predicted(kind, a, b, c).unwrap_or(0))
                })
                .collect();
            let cost: u64 = bytes
                .iter()
                .map(|byte| u64::from(byte.cast_signed().unsigned_abs()))
                .sum();
            (cost, kind, bytes)
        });
        // Five filters, so there is always a least.
        let (_, kind, bytes) = candidates
            .min_by_key(|(cost, kind, _)| (*cost, *kind))
            .unwrap_or_default();
        filtered.push(kind);
        filtered.extend(bytes);
    }
    let mut compressor = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    // Writing to memory cannot fail.
    let _ = compressor.write_all(&filtered);
    let compressed = compressor.finish().unwrap_or_default();
    let mut header = Vec::with_capacity(13);
    header.extend(pixels.width.to_be_bytes());
    header.extend(pixels.height.to_be_bytes());
    // Eight bits a channel, RGB or RGBA; deflate; PNG's filters; no
    // interlacing.
    header.extend([8, if opaque { 2 } else { 6 }, 0, 0, 0]);
    let mut file = SIGNATURE.to_vec();
    for (kind, data) in [
        (b"IHDR", header.as_slice()),
        (b"IDAT", &compressed),
        (b"IEND", &[]),
    ] {
        file.extend(u32::try_from(data.len()).unwrap_or(u32::MAX).to_be_bytes());
        let mut checked = flate2::Crc::new();
        checked.update(kind);
        checked.update(data);
        file.extend(kind);
        file.extend(data);
        file.extend(checked.sum().to_be_bytes());
    }
    file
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
pub(super) fn resized(pixels: &Pixels, width: u32) -> Pixels {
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
pub(super) const SCREEN: &str = ".ppm.gz";

/// The picture of the screen `file`, a binary PPM compressed by gzip as a
/// QEMU test holds a screen to it -- `P6`, its width and height, the
/// largest value 255, then three bytes a pixel, row after row -- or why it
/// is none.
fn screen(file: &[u8]) -> Result<Pixels, String> {
    let mut ppm = Vec::new();
    flate2::read::GzDecoder::new(file)
        .read_to_end(&mut ppm)
        .map_err(|error| format!("it does not inflate: {}", atomos_journal::said(&error)))?;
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
            "it is {} by {} pixels, and a picture of the site is 1 to {LARGEST} each way",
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
pub(super) fn read(name: &str, file: &[u8]) -> Result<Pixels, String> {
    if name.ends_with(SCREEN) {
        screen(file)
    } else {
        decoded(file)
    }
}

/// The picture `pixels` at each of `widths` it is wider than, and as it is
/// at the first it is not wider than, after which none is made: each its
/// width, its height and its PNG file.
pub(super) fn made(pixels: &Pixels, widths: &[u32]) -> Vec<Made> {
    let mut made = Vec::new();
    for width in widths {
        let picture = resized(pixels, *width);
        let whole = picture.width == pixels.width;
        made.push(Made {
            width: picture.width,
            height: picture.height,
            png: encoded(&picture),
            webp: webp(&picture),
        });
        if whole {
            break;
        }
    }
    made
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
pub(super) mod tests {
    use std::io::Write as _;

    use super::{LARGEST, Pixels, SIGNATURE, decoded, encoded, made, predicted, resized, webp};

    /// A PNG file of the chunks given, each written with its length and
    /// its CRC -- `wrong` its CRC changed, where it is the chunk's index.
    pub(in crate::site) fn file(chunks: &[(&[u8; 4], &[u8])], wrong: Option<usize>) -> Vec<u8> {
        let mut file = SIGNATURE.to_vec();
        for (index, (kind, data)) in chunks.iter().enumerate() {
            file.extend(u32::try_from(data.len()).expect("small").to_be_bytes());
            let mut checked = flate2::Crc::new();
            checked.update(*kind);
            checked.update(data);
            file.extend(*kind);
            file.extend(*data);
            let sum = checked.sum() ^ u32::from(wrong == Some(index));
            file.extend(sum.to_be_bytes());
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
        let file = encoded(&opaque);
        assert_eq!(file[25], 2, "no opacity written");
        assert_eq!(decoded(&file), Ok(opaque.clone()));
        let mut clear = opaque;
        clear.rgba[3] = 0;
        let file = encoded(&clear);
        assert_eq!(file[25], 6, "the opacity written");
        assert_eq!(decoded(&file), Ok(clear));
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
                    filtered.push(row[x].wrapping_sub(predicted(kind, a, b, c).expect("PNG's")));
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
        // Paeth chooses each of its three neighbours where it is nearest.
        assert_eq!(predicted(4, 10, 200, 10), Some(200));
        assert_eq!(predicted(4, 200, 10, 10), Some(200));
        assert_eq!(predicted(4, 50, 60, 100), Some(50));
        assert_eq!(predicted(4, 100, 60, 50), Some(100));
        assert_eq!(predicted(4, 60, 100, 50), Some(100));
        assert_eq!(predicted(4, 10, 20, 15), Some(15));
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
            (truncated, "it ends within a chunk, before its end"),
            (
                file(&[(b"IHDR", &header(1, 1, 2)), (b"IEND", &[])], Some(0)),
                "its IHDR chunk's CRC is not the chunk's",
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
                "it is 0 by 1 pixels, and a picture of the site is 1 to 8192 each way",
            ),
            (
                sound(&header(1, LARGEST + 1, 2)),
                "it is 1 by 8193 pixels, and a picture of the site is 1 to 8192 each way",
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
        let made = made(&wide, &[2, 4, 8, 16, 32]);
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
                "it is 0 by 1 pixels, and a picture of the site is 1 to 8192 each way",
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
