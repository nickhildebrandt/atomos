// SPDX-License-Identifier: Apache-2.0

//! The pictures of the site and of the manual, made at the build: a
//! screenshot or a window's golden picture of the workspace, read as PNG --
//! or a machine's screen as a QEMU test holds it to its reference, a binary
//! PPM compressed by gzip, as QEMU's `screendump` writes it -- and written
//! as PNG again: for the site made as narrow as each width a page offers it
//! at -- the preview card and the icon too -- and for the manual at the size
//! the test drew it (`manual::pictures`). A picture is made smaller in linear light, each pixel
//! weighed by its opacity, as a camera would have taken it smaller: an
//! average of sRGB's numbers darkens every edge. A PNG is read and written
//! by the one owner of PNG, `atomos_png::picture` (decision 0251), which
//! writes an opaque picture without its opacity and keeps the shortest of
//! six ways its rows are filtered (measurement 0181): no filter, chunk or
//! zlib stream of a PNG is this crate's own. Each width is also written as
//! lossless WebP (RFC 9649), which a browser loads where it reads it, the
//! PNG staying for one that does not.

use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
use atomos_archive_methods::Gzip;
use atomos_png::picture;

pub(crate) use atomos_png::picture::Pixels;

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

/// The picture of the PNG file `file`, or why it is none this build reads:
/// eight bits a channel, RGB or RGBA, not interlaced, at most [`LARGEST`]
/// pixels each way, every chunk's CRC its own (`atomos_png::picture::read`).
pub(crate) fn decoded(file: &[u8]) -> Result<Pixels, String> {
    picture::read(file, LARGEST).map_err(|error| format!("it {}", atomos_error::said(&error)))
}

/// `pixels` as a PNG file (`atomos_png::picture::encoded`): without
/// opacity where every pixel is opaque, the shortest of six ways its rows
/// are filtered, every chunk with its CRC.
///
/// # Errors
///
/// A picture of no pixels one way or of more than PNG takes, or whose
/// pixels are not four bytes each of its size.
pub(crate) fn encoded(pixels: &Pixels) -> Result<Vec<u8>, String> {
    picture::encoded(pixels).map_err(|error| format!("it {}", atomos_error::said(&error)))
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
/// PPM, compressed by gzip (`atomos_testkit_machines::screen::held_to`).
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
    let ppm = decode(Gzip::default(), file, bounds)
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
    use std::io::Write as _;

    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Gzip;

    use super::{Pixels, decoded, encoded, made, resized, webp};

    /// Verifies: M14.47. Technique: partition. Oracle: specification of
    /// this crate -- what `atomos_png::picture` refuses to read or write,
    /// said of the file as the site's and the manual's faults say it.
    #[test]
    fn a_picture_not_read_or_not_written_says_why() {
        assert_eq!(
            decoded(b"GIF89a"),
            Err("it is no PNG: it does not begin with PNG's signature".to_owned())
        );
        assert_eq!(
            encoded(&Pixels {
                width: 2,
                height: 1,
                rgba: vec![0; 7],
            }),
            Err("it is 7 bytes of pixels, where 2 by 1 pixels are four bytes each".to_owned())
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
            Err("it is no PNG: it does not begin with PNG's signature".to_owned())
        );
    }

    /// `bytes` compressed by gzip.
    fn gzipped(bytes: &[u8]) -> Vec<u8> {
        let mut compressor = Encoder::new(Encoding::Gzip(Gzip(6)), Vec::new()).expect("an encoder");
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
