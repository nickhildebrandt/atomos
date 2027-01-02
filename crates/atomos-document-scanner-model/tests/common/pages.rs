// SPDX-License-Identifier: GPL-3.0-or-later

//! Pages as a scanner sends them, for the tests of what the app does with
//! one: JPEGs made by `cjpeg` (`tests/fixtures/pages/make-fixtures.sh`),
//! pixels of a pattern in which a turn or a crop shows, and the stand-in
//! the model's tests decode pages by ([`StandIn`]).
//!
//! The model decodes no page itself: the program hands it the decode
//! helper (`pixels::Helper`), whose decoding is held by the helper's own
//! tests (`atomos-picture-loader`'s `tests/scanned.rs`, which run it on
//! real pages). What the model does with a page's pixels -- its header,
//! its turn, its crop, its file -- is held here, with pages whose bytes
//! the stand-in reads back as the pixels they were made of.

use atomos_document_scanner_model::page::{Page, Scan};
use atomos_document_scanner_model::pixels::{
    Colour, Decoded, Decoder, Format, Pixels, Undecodable,
};
use atomos_picture::protocol::Refusal;

/// A grey JPEG of 16 by 8 pixels, a gradient.
pub(crate) const GREY_JPEG: &[u8] = include_bytes!("../fixtures/pages/grey.jpg");

/// A colour JPEG of 16 by 8 pixels, a gradient.
pub(crate) const RGB_JPEG: &[u8] = include_bytes!("../fixtures/pages/rgb.jpg");

/// The bytes a stand-in page begins with.
const MAGIC: &[u8; 4] = b"PAGE";

/// The stand-in decoder of the model's tests: a page of [`encoded`]'s
/// bytes is the pixels they were made of, [`GREY_JPEG`] and [`RGB_JPEG`]
/// are their pattern of 16 by 8 in grey and in colour, a media type the
/// app takes nothing of is refused by name as the helper's client is, and
/// every other page is refused as corrupt.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct StandIn;

impl Decoder for StandIn {
    fn decoded(&self, media: &str, bytes: &[u8]) -> Result<Decoded, Undecodable> {
        StandIn::pixels(media, bytes).map(Decoded::stored)
    }
}

impl StandIn {
    /// The pixels of `bytes` in `media`, as [`StandIn`] reads them.
    pub(crate) fn pixels(media: &str, bytes: &[u8]) -> Result<Pixels, Undecodable> {
        let format = Format::of(media).ok_or_else(|| Undecodable::Format {
            media: media.to_owned(),
        })?;
        let refused = Undecodable::Refused {
            format,
            refusal: Refusal::Corrupt,
        };
        if bytes == GREY_JPEG {
            return Ok(pattern(16, 8, Colour::Grey));
        }
        if bytes == RGB_JPEG {
            return Ok(pattern(16, 8, Colour::Rgb));
        }
        let Some(rest) = bytes.strip_prefix(MAGIC) else {
            return Err(refused);
        };
        let word = |at: usize| {
            rest.get(at..at + 4)
                .and_then(|four| four.try_into().ok())
                .map(u32::from_le_bytes)
        };
        let (Some(width), Some(height)) = (word(0), word(4)) else {
            return Err(refused);
        };
        let colour = match rest.get(8) {
            Some(1) => Colour::Grey,
            Some(3) => Colour::Rgb,
            _ => return Err(refused),
        };
        let samples = rest.get(9..).unwrap_or_default().to_vec();
        let count = |length: usize| u64::try_from(length).expect("a length");
        if count(samples.len()) != u64::from(width) * u64::from(height) * count(colour.samples()) {
            return Err(refused);
        }
        Ok(Pixels {
            width,
            height,
            colour,
            samples,
        })
    }
}

/// `pixels` as the bytes of a stand-in page: [`MAGIC`], the width and
/// height little-endian, the samples of a pixel, and the samples.
pub(crate) fn encoded(pixels: &Pixels) -> Vec<u8> {
    let mut bytes = MAGIC.to_vec();
    bytes.extend_from_slice(&pixels.width.to_le_bytes());
    bytes.extend_from_slice(&pixels.height.to_le_bytes());
    bytes.push(u8::try_from(pixels.colour.samples()).expect("one or three"));
    bytes.extend_from_slice(&pixels.samples);
    bytes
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

/// The page of `bytes` in `media`, taken in by the stand-in at
/// `resolution`.
pub(crate) fn taken(media: &str, bytes: &[u8], resolution: u32) -> Page {
    let (scan, _) = Scan::taken(&StandIn, media, bytes.to_vec(), resolution)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    Page::new(scan)
}

/// `pixels` scanned at `resolution`, as a page of the document.
pub(crate) fn page_of(pixels: &Pixels, resolution: u32) -> Page {
    taken("image/png", &encoded(pixels), resolution)
}

/// The JPEG `bytes` as a page scanned at `resolution`.
pub(crate) fn jpeg_page(bytes: &[u8], resolution: u32) -> Page {
    taken("image/jpeg", bytes, resolution)
}
