// SPDX-License-Identifier: Apache-2.0

//! The site's pictures, made at the build: a screenshot or a window's
//! golden picture of the workspace, read as PNG -- or a machine's screen as
//! a QEMU test holds it to its reference, a binary PPM compressed by gzip,
//! as QEMU's `screendump` writes it -- made as narrow as each
//! width a page offers it at, and written as PNG again -- the preview card
//! and the icon too. A picture is made smaller in linear light, each pixel
//! weighed by its opacity, as a camera would have taken it smaller: an
//! average of sRGB's numbers darkens every edge. A PNG file is read and
//! written by `png`, the workspace's PNG codec (decision 0235): each row
//! with the filter that leaves the least to compress, as PNG's
//! specification suggests (§12.8), and an opaque picture without its
//! opacity. Each width
//! is also written as lossless WebP (RFC 9649), which a browser loads
//! where it reads it, the PNG staying for one that does not.

use atomos_archive_decoder::{Bounds, Gzip, PRESET_MEMORY, decode};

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

/// The picture of the PNG file `file`, or why it is none this build reads:
/// decoded by `png` (decision 0235), which holds every chunk to its length,
/// its type and its CRC-32 and undoes PNG's filters and its deflate, every
/// colour type and depth made eight bits of red, green, blue and opacity --
/// a palette and grey expanded, sixteen bits cut, a picture without
/// opacity made opaque -- and at most [`LARGEST`] pixels each way, judged
/// from its header before its pixels are decoded.
pub(super) fn decoded(file: &[u8]) -> Result<Pixels, String> {
    let undecoded = |error: png::DecodingError| {
        format!(
            "it is no PNG file this build reads: {}",
            atomos_error::said(&error)
        )
    };
    let mut decoder = png::Decoder::new(std::io::Cursor::new(file));
    decoder.set_transformations(png::Transformations::ALPHA | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().map_err(undecoded)?;
    let (width, height) = (reader.info().width, reader.info().height);
    if width > LARGEST || height > LARGEST {
        return Err(format!(
            "it is {width} by {height} pixels, and a picture of the site is 1 to {LARGEST} each way"
        ));
    }
    // Four bytes a pixel at the most, which the bound above keeps within
    // memory: the decoder's own count, none where its rows' bytes are more
    // than an address counts.
    let size = reader
        .output_buffer_size()
        .ok_or("its pixels are more bytes than this machine can address")?;
    let mut samples = vec![0; size];
    let frame = reader.next_frame(&mut samples).map_err(undecoded)?;
    samples.truncate(frame.buffer_size());
    // Every colour type is grey or RGB with opacity once expanded.
    let rgba = if frame.color_type == png::ColorType::GrayscaleAlpha {
        samples
            .chunks(2)
            .flat_map(|pixel| [pixel[0], pixel[0], pixel[0], pixel[1]])
            .collect()
    } else {
        samples
    };
    Ok(Pixels {
        width,
        height,
        rgba,
    })
}

/// `pixels` as a PNG file, written by `png` (decision 0235): without
/// opacity where every pixel is opaque, each row by the filter whose bytes,
/// read as signed, sum to the least (its adaptive filter, the heuristic
/// PNG's specification suggests, §12.8), the whole compressed by zlib at
/// its best.
///
/// # Errors
///
/// What `png` refuses to write: pixels fewer or more than the picture's
/// size says, or a size of no pixel.
pub(super) fn encoded(pixels: &Pixels) -> Result<Vec<u8>, png::EncodingError> {
    let opaque = pixels.rgba.chunks(4).all(|pixel| pixel[3] == u8::MAX);
    let (data, colour) = if opaque {
        let rgb: Vec<u8> = pixels
            .rgba
            .chunks(4)
            .flat_map(|pixel| [pixel[0], pixel[1], pixel[2]])
            .collect();
        (rgb, png::ColorType::Rgb)
    } else {
        (pixels.rgba.clone(), png::ColorType::Rgba)
    };
    let mut file = Vec::new();
    let mut encoder = png::Encoder::new(&mut file, pixels.width, pixels.height);
    encoder.set_color(colour);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_compression(png::Compression::High);
    let mut writer = encoder.write_header()?;
    writer.write_image_data(&data)?;
    writer.finish()?;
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
/// width, its height and its PNG and WebP files.
///
/// # Errors
///
/// What [`encoded`] or [`webp`] refuses, as the site says it.
pub(super) fn made(pixels: &Pixels, widths: &[u32]) -> Result<Vec<Made>, super::Error> {
    let mut made = Vec::new();
    for width in widths {
        let picture = resized(pixels, *width);
        let whole = picture.width == pixels.width;
        made.push(Made {
            width: picture.width,
            height: picture.height,
            png: encoded(&picture)?,
            webp: webp(&picture)?,
        });
        if whole {
            break;
        }
    }
    Ok(made)
}

/// `pixels` as a lossless WebP file, without their opacity where every
/// pixel is opaque.
///
/// # Errors
///
/// What `image-webp` refuses to write: a side of no pixel or of more than
/// 16,384, which a lossless WebP's header, 14 bits a side, cannot say
/// (RFC 9649, the lossless bitstream's header).
fn webp(pixels: &Pixels) -> Result<Vec<u8>, image_webp::EncodingError> {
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
    image_webp::WebPEncoder::new(&mut file).encode(&data, pixels.width, pixels.height, colour)?;
    Ok(file)
}

#[cfg(test)]
pub(super) mod tests {
    use std::io::Write as _;

    use proptest::prelude::*;

    use super::{LARGEST, Pixels, decoded, encoded, made, resized, webp};

    /// A PNG file of the chunks given, each written with its length and
    /// its CRC -- `wrong` its CRC changed, where it is the chunk's index.
    fn file(chunks: &[(&[u8; 4], &[u8])], wrong: Option<usize>) -> Vec<u8> {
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

    /// A picture `width` by `height` of `samples`, written by `png`'s own
    /// encoder as `colour` of `depth` bits, `palette` its palette.
    fn written(
        (width, height): (u32, u32),
        colour: png::ColorType,
        depth: png::BitDepth,
        palette: Option<&[u8]>,
        samples: &[u8],
    ) -> Vec<u8> {
        let mut file = Vec::new();
        let mut encoder = png::Encoder::new(&mut file, width, height);
        encoder.set_color(colour);
        encoder.set_depth(depth);
        if let Some(palette) = palette {
            encoder.set_palette(palette.to_vec());
        }
        let mut writer = encoder.write_header().expect("a header");
        writer.write_image_data(samples).expect("the samples");
        writer.finish().expect("written");
        file
    }

    /// Verifies: M14.47. Technique: partition. Oracle: specification -- PNG
    /// (W3C, third edition) section 11.2.1: colour type 2 is RGB and 6 RGB
    /// with opacity, the byte after the header's bit depth; and the file
    /// read back is the picture written.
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
        let file = encoded(&opaque).expect("encoded");
        assert!(file.starts_with(&atomos_png::SIGNATURE), "a PNG file");
        assert_eq!(file[25], 2, "no opacity written");
        assert_eq!(decoded(&file), Ok(opaque.clone()));
        let mut clear = opaque;
        clear.rgba[3] = 0;
        let file = encoded(&clear).expect("encoded");
        assert_eq!(file[25], 6, "the opacity written");
        assert_eq!(decoded(&file), Ok(clear));
    }

    /// Verifies: M14.47. Technique: partition. Oracle: specification -- PNG
    /// section 9.2's five filters, each row's bytes worked out by hand from
    /// its formulas (None, Sub, Up, Average, Paeth) for one picture.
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
            let picture = decoded(&file(
                &[
                    (b"IHDR", &header(2, 2, 2)),
                    (b"tEXt", b"kept\0aside"),
                    (b"IDAT", &deflated(&rows.concat())),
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
                "the filter {}",
                rows[0][0]
            );
        }
    }

    /// Verifies: M14.47. Technique: partition. Oracle: specification -- PNG
    /// section 13.13's conversions to eight bits of RGB with opacity: grey
    /// repeated in each channel, a palette's entry, a sixteen-bit sample's
    /// most significant byte, and full opacity where the file has none.
    #[test]
    fn every_colour_type_and_depth_is_read_as_eight_bits_of_rgb_and_opacity() {
        use png::{BitDepth, ColorType};
        for (file, rgba) in [
            (
                written(
                    (2, 1),
                    ColorType::Grayscale,
                    BitDepth::Eight,
                    None,
                    &[0, 200],
                ),
                vec![0, 0, 0, 255, 200, 200, 200, 255],
            ),
            (
                written(
                    (1, 1),
                    ColorType::GrayscaleAlpha,
                    BitDepth::Eight,
                    None,
                    &[90, 30],
                ),
                vec![90, 90, 90, 30],
            ),
            (
                written(
                    (2, 1),
                    ColorType::Indexed,
                    BitDepth::Eight,
                    Some(&[1, 2, 3, 4, 5, 6]),
                    &[1, 0],
                ),
                vec![4, 5, 6, 255, 1, 2, 3, 255],
            ),
            (
                written(
                    (1, 1),
                    ColorType::Rgb,
                    BitDepth::Sixteen,
                    None,
                    &[0x12, 0x34, 0xab, 0xcd, 0xff, 0x00],
                ),
                vec![0x12, 0xab, 0xff, 255],
            ),
        ] {
            assert_eq!(decoded(&file).map(|picture| picture.rgba), Ok(rgba));
        }
    }

    /// Verifies: M14.47. Technique: partition, boundary. Oracle:
    /// specification -- PNG section 5.2's signature, section 5.3's CRC-32
    /// of every chunk, section 11.2.1's header first and its width and
    /// height of one or more; the site's bound of [`LARGEST`] pixels.
    #[test]
    fn a_file_this_build_does_not_read_says_why() {
        let pixel = deflated(&[0, 1, 2, 3]);
        let sound = |header: &[u8]| {
            file(
                &[(b"IHDR", header), (b"IDAT", &pixel), (b"IEND", &[])],
                None,
            )
        };
        let truncated = sound(&header(1, 1, 2))[..30].to_vec();
        for refused in [
            b"GIF89a".to_vec(),
            truncated,
            file(&[(b"IHDR", &header(1, 1, 2)), (b"IEND", &[])], Some(0)),
            file(&[(b"IDAT", &pixel), (b"IEND", &[])], None),
            sound(&header(0, 1, 2)),
            sound(&header(2, 1, 2)),
            file(
                &[
                    (b"IHDR", &header(1, 1, 2)),
                    (b"IDAT", b"not zlib"),
                    (b"IEND", &[]),
                ],
                None,
            ),
            file(
                &[
                    (b"IHDR", &header(1, 1, 2)),
                    (b"IDAT", &deflated(&[5, 1, 2, 3])),
                    (b"IEND", &[]),
                ],
                None,
            ),
        ] {
            assert!(
                decoded(&refused)
                    .is_err_and(|why| why.starts_with("it is no PNG file this build reads: ")),
                "{refused:?}"
            );
        }
        for (width, height) in [(LARGEST + 1, 1), (1, LARGEST + 1)] {
            assert_eq!(
                decoded(&sound(&header(width, height, 2))),
                Err(format!(
                    "it is {width} by {height} pixels, and a picture of the site is 1 to 8192 each way"
                ))
            );
        }
        // The largest picture the site takes is read past its header.
        assert!(
            decoded(&sound(&header(LARGEST, 1, 2)))
                .is_err_and(|why| why.starts_with("it is no PNG file this build reads: ")),
            "judged by its pixels, not its size"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: M14.47. Technique: property. Oracle: relation -- any
        /// picture written as PNG reads back as itself.
        #[test]
        fn any_picture_written_reads_back_as_itself(
            (width, height, rgba) in (1..9_u32, 1..9_u32).prop_flat_map(|(width, height)| {
                let length = usize::try_from(width * height * 4).expect("small");
                (Just(width), Just(height), proptest::collection::vec(any::<u8>(), length))
            }),
            opaque in any::<bool>(),
        ) {
            let mut rgba = rgba;
            if opaque {
                for pixel in rgba.chunks_mut(4) {
                    pixel[3] = u8::MAX;
                }
            }
            let pixels = Pixels { width, height, rgba };
            prop_assert_eq!(decoded(&encoded(&pixels).expect("encoded")), Ok(pixels));
        }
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
        let file = webp(&opaque).expect("written");
        assert!(
            file.starts_with(b"RIFF") && &file[8..16] == b"WEBPVP8L",
            "{file:?}"
        );
        assert_eq!(unpacked(&file), opaque);
        let mut seen = opaque.clone();
        seen.rgba[3] = 128;
        seen.rgba[7] = 0;
        assert_eq!(unpacked(&webp(&seen).expect("written")), seen);
    }

    /// Verifies: M14.51. Technique: boundary. Oracle: specification -- a
    /// lossless WebP's header says each side less one in 14 bits (RFC
    /// 9649): 16,384 pixels at the most, and at least one.
    #[test]
    fn a_picture_webp_cannot_say_is_refused_and_said_by_the_site() {
        let row = |width: u32| Pixels {
            width,
            height: 1,
            rgba: [9, 9, 9, 255].repeat(width as usize),
        };
        assert!(webp(&row(16_384)).is_ok(), "the widest WebP says");
        for pixels in [row(16_385), row(0)] {
            let refused = webp(&pixels).expect_err("refused");
            assert!(
                matches!(refused, image_webp::EncodingError::InvalidDimensions),
                "{refused:?}"
            );
            assert_eq!(
                crate::site::Error::from(refused).to_string(),
                "a picture of the site not written as a WebP file",
                "{}",
                pixels.width
            );
        }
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
        assert!(
            super::read("a.png", b"no PNG")
                .is_err_and(|why| why.starts_with("it is no PNG file this build reads: ")),
            "a file named PNG is read as one"
        );
    }

    /// Verifies: M14.51. Technique: partition. Oracle: specification -- a
    /// PNG's image data holds exactly its header's width by height pixels
    /// (PNG §7.1), and a width or height of nought is no image (§11.2.1).
    #[test]
    fn pixels_other_than_the_size_says_are_refused_and_said_by_the_site() {
        let few = Pixels {
            width: 2,
            height: 2,
            rgba: [9, 9, 9, 255].repeat(3),
        };
        let none = Pixels {
            width: 0,
            height: 1,
            rgba: Vec::new(),
        };
        for pixels in [few, none] {
            let refused = encoded(&pixels).expect_err("refused");
            assert_eq!(
                crate::site::Error::from(refused).to_string(),
                "a picture of the site not written as a PNG file",
                "{pixels:?}"
            );
        }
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
