// SPDX-License-Identifier: GPL-3.0-or-later

//! The pictures the tests open, each written by the test that needs it,
//! none of anybody's (rules R22.56): PNGs written by the `png` crate, an
//! EXIF orientation put into a PNG's `eXIf` chunk by the model's own
//! writer -- the one reader's (decision 0233) -- and the broken forms.
//!
//! A test picture is four quadrants of four colours, so that a test reads
//! from the screen which way it is shown; a photo is a smooth gradient
//! with grain, so that it is no cheaper to hold than a camera's.

use std::path::{Path, PathBuf};

use atomos_image_viewer_model::metadata::Record;
use atomos_image_viewer_model::metadata::png::with_exif;
use atomos_image_viewer_model::saving::Location;

/// The quadrants' colours, as stored: top left, top right, bottom left,
/// bottom right.
pub(crate) const QUADRANTS: [[u8; 3]; 4] = [[255, 0, 0], [0, 255, 0], [0, 0, 255], [255, 255, 0]];

/// The RGB pixels of `width` by `height` quadrants.
#[must_use]
pub(crate) fn quadrant_pixels(width: u32, height: u32) -> Vec<u8> {
    let mut pixels = Vec::with_capacity(rgb_length(width, height));
    for y in 0..height {
        for x in 0..width {
            let index = usize::from(y >= height / 2) * 2 + usize::from(x >= width / 2);
            pixels.extend_from_slice(&QUADRANTS[index]);
        }
    }
    pixels
}

/// The RGB pixels of a photo of `width` by `height`: a gradient each way
/// with a grain of its own, the same each time.
#[must_use]
pub(crate) fn photo_pixels(width: u32, height: u32) -> Vec<u8> {
    let mut pixels = Vec::with_capacity(rgb_length(width, height));
    let mut state: u32 = 0x9e37_79b9;
    for y in 0..height {
        for x in 0..width {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let grain = state.to_le_bytes()[0] / 16;
            let across = scaled(x, width);
            let down = scaled(y, height);
            pixels.extend_from_slice(&[
                across.saturating_add(grain),
                down.saturating_add(grain),
                (255 - across / 2).saturating_sub(grain),
            ]);
        }
    }
    pixels
}

/// `position` of `length` as a level 0 to 255.
fn scaled(position: u32, length: u32) -> u8 {
    u8::try_from(u64::from(position) * 255 / u64::from(length.max(1))).unwrap_or(u8::MAX)
}

/// The bytes of `width` by `height` RGB pixels.
fn rgb_length(width: u32, height: u32) -> usize {
    usize::try_from(u64::from(width) * u64::from(height) * 3).unwrap_or(usize::MAX)
}

/// The PNG of `pixels`, RGB of `width` by `height`.
#[must_use]
pub(crate) fn png(width: u32, height: u32, pixels: &[u8]) -> Vec<u8> {
    let mut written = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut written, width, height);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder
            .write_header()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        writer
            .write_image_data(pixels)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    written
}

/// `png` with an `eXIf` chunk that asks for the EXIF orientation
/// `orientation`, written by the one metadata reader's writer.
#[must_use]
pub(crate) fn turned(png: &[u8], orientation: u16) -> Vec<u8> {
    let block = Record::default()
        .exif(Location::Kept, orientation)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    with_exif(png, &block).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Writes `bytes` as `name` in `folder`, and returns its path.
#[must_use]
pub(crate) fn written(folder: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = folder.join(name);
    std::fs::write(&path, bytes).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    path
}
