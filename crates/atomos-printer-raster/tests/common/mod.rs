// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share (§5d rule 30): a page of a
//! size in pixels, a stream written of pages and their bands, and the
//! stream read back by the IPP printer simulator's one reader; and the
//! compression's cases ([`cases`]).

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

pub(crate) mod cases;

use std::num::NonZeroU32;

use atomos_printer_raster::{Encoding, Format, Media, Page, Resolution, Source, Writer};
use atomos_testkit_servers::printer_raster::{self, Stream};

/// The resolution a test page is drawn at: 254 pixels per inch, ten
/// hundredths of a millimetre a pixel, so that a sheet's size in pixels
/// is its size in hundredths over ten.
pub(crate) const RESOLUTION: u32 = 254;

/// A page `columns` by `lines` pixels in `encoding`, every other field
/// its default.
pub(crate) fn page(columns: u32, lines: u32, encoding: Encoding) -> Page {
    let media = Media {
        width: columns * 10,
        length: lines * 10,
        name: String::new(),
        kind: String::new(),
        colour: String::new(),
        source: Source::AUTO,
        weight: 0,
    };
    let resolution = Resolution {
        cross_feed: RESOLUTION,
        feed: RESOLUTION,
    };
    Page::new(media, resolution, encoding)
}

/// A stream in `format` of `pages`, each given whole as one band, the
/// count stated.
pub(crate) fn written(format: Format, pages: &[(Page, Vec<u8>)]) -> Vec<u8> {
    let count = NonZeroU32::new(u32::try_from(pages.len()).expect("a count of pages"))
        .expect("at least one page");
    let mut writer = match format {
        Format::Apple => Writer::apple(Vec::new(), count),
        Format::Pwg => Writer::pwg(Vec::new(), Some(count)),
    }
    .expect("the stream begins");
    for (page, band) in pages {
        writer.page(page).expect("the page begins");
        writer.band(band).expect("the band is written");
    }
    writer.finish().expect("the stream ends")
}

/// `stream` read by the printer simulator's reader, which must take it.
pub(crate) fn read(stream: &[u8]) -> Stream {
    printer_raster::read(stream, 1 << 28)
        .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)))
}
