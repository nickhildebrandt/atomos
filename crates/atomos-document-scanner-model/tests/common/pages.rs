// SPDX-License-Identifier: GPL-3.0-or-later

//! Pages as a scanner sends them, for the tests of what the app does with
//! one: JPEGs made by `cjpeg` (`tests/fixtures/pages/make-fixtures.sh`),
//! PNGs encoded here by the `png` crate in each of its colour types, and
//! pixels of a pattern in which a turn or a crop shows.

use atomos_document_scanner_model::page::{Page, Scan};
use atomos_document_scanner_model::pixels::{Colour, Pixels};

/// A grey JPEG of 16 by 8 pixels, a gradient.
pub(crate) const GREY_JPEG: &[u8] = include_bytes!("../fixtures/pages/grey.jpg");

/// A colour JPEG of 16 by 8 pixels, a gradient.
pub(crate) const RGB_JPEG: &[u8] = include_bytes!("../fixtures/pages/rgb.jpg");

/// `samples` of a `width` by `height` PNG of `colour` and `depth`, with
/// `palette` where it is indexed.
pub(crate) fn png_of(
    (width, height): (u32, u32),
    (colour, depth): (png::ColorType, png::BitDepth),
    palette: Option<&[u8]>,
    samples: &[u8],
) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, width, height);
    encoder.set_color(colour);
    encoder.set_depth(depth);
    if let Some(palette) = palette {
        encoder.set_palette(palette.to_vec());
    }
    let mut writer = encoder
        .write_header()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    writer
        .write_image_data(samples)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    writer
        .finish()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    bytes
}

/// `pixels` as an eight-bit PNG.
pub(crate) fn png(pixels: &Pixels) -> Vec<u8> {
    let colour = match pixels.colour {
        Colour::Grey => png::ColorType::Grayscale,
        Colour::Rgb => png::ColorType::Rgb,
    };
    png_of(
        (pixels.width, pixels.height),
        (colour, png::BitDepth::Eight),
        None,
        &pixels.samples,
    )
}

/// Pixels of `width` by `height` in `colour`, each sample different from
/// its neighbours'.
pub(crate) fn pattern(width: u32, height: u32, colour: Colour) -> Pixels {
    let mut samples = Vec::new();
    for y in 0..height {
        for x in 0..width {
            for channel in 0..colour.samples() {
                let channel = u32::try_from(channel).expect("a channel");
                samples.push(u8::try_from((x * 7 + y * 13 + channel * 29) % 256).expect("a byte"));
            }
        }
    }
    Pixels {
        width,
        height,
        colour,
        samples,
    }
}

/// `pixels` scanned at `resolution`, as a page of the document.
pub(crate) fn page_of(pixels: &Pixels, resolution: u32) -> Page {
    Page::new(
        Scan::new("image/png", png(pixels), resolution)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    )
}

/// The JPEG `bytes` as a page scanned at `resolution`.
pub(crate) fn jpeg_page(bytes: &[u8], resolution: u32) -> Page {
    Page::new(
        Scan::new("image/jpeg", bytes.to_vec(), resolution)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    )
}
