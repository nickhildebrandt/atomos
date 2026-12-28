// SPDX-License-Identifier: Apache-2.0

//! The two formats' beginnings: each stream's own, and each page's header.
//!
//! PWG Raster (PWG 5102.4): the synchronisation word `RaS2`, then before
//! each page the 1796-byte header of Table 1, every number a 32-bit
//! integer in network byte order, every reserved byte 0 -- among them the
//! bytes CUPS's own writer fills from its larger CUPS Raster header
//! (`ImagingBoundingBox`, `ManualFeed`), which the standard reserves.
//! `AlternatePrimary` is 0xFFFFFF, as CUPS writes it for every page
//! (`raster-stream.c`, `_cupsRasterWriteHeader` and `cupsRasterInitHeader`),
//! so that it is the value every printer of PWG Raster has met. Section
//! 4.3.2.10 reads the field as the colour a set bit of one-bit black stands
//! for, which would make it 0, black; a printer that took CUPS's white as
//! that colour would print every CUPS job inverted, so the printers in the
//! field ignore it or read it as CUPS writes it. A real printer decides
//! between the two readings (roadmap M12.120, a hardware check).
//!
//! Apple Raster, which no public specification describes, as CUPS's
//! `raster-stream.c` writes and reads it, the one description there is:
//! `UNIRAST` and a NUL, the stream's count of pages, then before each page
//! a header of 32 bytes -- bits a pixel, the colour space, the sides, the
//! quality, the media's type and source, the width, the height and the one
//! resolution, the rest 0. The count must be the true one: a printer that
//! takes Apple Raster alone refuses a stream that says 0 (libcupsfilters
//! issue 435, a Samsung C43x).

use crate::page::{Bitmap, Encoding, Page, Sides};

/// PWG Raster's synchronisation word.
pub(crate) const PWG_SYNCHRONISATION: &[u8; 4] = b"RaS2";

/// The length of PWG Raster's page header.
pub(crate) const PWG_HEADER: usize = 1796;

/// `AlternatePrimary` as CUPS writes it: white, 0xFFFFFF.
const ALTERNATE_PRIMARY: u32 = 0x00ff_ffff;

/// Apple Raster's beginning, before its count of pages.
pub(crate) const APPLE_SYNCHRONISATION: &[u8; 8] = b"UNIRAST\0";

/// The length of Apple Raster's page header.
pub(crate) const APPLE_HEADER: usize = 32;

/// The media types Apple Raster numbers, in its order (CUPS's
/// `apple_media_types`); a page of another type is written as the first,
/// the printer's own choice, as CUPS writes it.
const APPLE_MEDIA_TYPES: [&str; 14] = [
    "auto",
    "stationery",
    "transparency",
    "envelope",
    "cardstock",
    "labels",
    "stationery-letterhead",
    "disc",
    "photographic-matte",
    "photographic-satin",
    "photographic-semi-gloss",
    "photographic-glossy",
    "photographic-high-gloss",
    "other",
];

/// PWG Raster's header of `page`, whose bitmap is `bitmap`, in a stream of
/// `total` pages (0 where not known).
pub(crate) fn pwg(page: &Page, bitmap: &Bitmap, total: u32) -> [u8; PWG_HEADER] {
    let mut header = [0; PWG_HEADER];
    let (space, components, depth) = match page.encoding {
        Encoding::Grey(_) => (18, 1, 8),
        Encoding::Rgb(_) => (19, 3, 8),
        Encoding::Cmyk(_) => (6, 4, 8),
        Encoding::Black(_) => (3, 1, 1),
    };
    let (box_left, box_top, box_right, box_bottom) = page.image_box.map_or((0, 0, 0, 0), |image| {
        (image.left, image.top, image.right, image.bottom)
    });
    let (page_width, page_length) = page.points();
    text(&mut header, 0, "PwgRaster");
    text(&mut header, 64, &page.media.colour);
    text(&mut header, 128, &page.media.kind);
    text(&mut header, 192, &page.content);
    for (at, value) in [
        (268, page.cut.number()),
        (272, u32::from(page.sides != Sides::One)),
        (276, page.resolution.cross_feed),
        (280, page.resolution.feed),
        (300, u32::from(page.insert_sheet)),
        (304, page.jog.number()),
        (308, page.leading_edge.number()),
        (324, u32::from(page.media.source.number())),
        (328, page.media.weight),
        (340, page.copies),
        (344, page.orientation.number()),
        (352, page_width),
        (356, page_length),
        (368, u32::from(page.sides == Sides::TwoShortEdge)),
        (372, bitmap.columns),
        (376, bitmap.lines),
        (384, depth),
        (388, page.encoding.bits()),
        (392, bitmap.bytes),
        (400, space),
        (420, components),
        (452, total),
        (456, bitmap.transform.0.cast_unsigned()),
        (460, bitmap.transform.1.cast_unsigned()),
        (464, box_left),
        (468, box_top),
        (472, box_right),
        (476, box_bottom),
        (480, ALTERNATE_PRIMARY),
        (484, u32::from(page.quality.number())),
    ] {
        header[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }
    text(&mut header, 1668, &page.rendering_intent);
    text(&mut header, 1732, &page.media.name);
    header
}

/// `value`, checked to be at most 63 bytes, written at `at` as a `CString`:
/// the rest of its 64 bytes NUL.
fn text(header: &mut [u8], at: usize, value: &str) {
    header[at..at + value.len()].copy_from_slice(value.as_bytes());
}

/// Apple Raster's beginning of a stream of `pages` pages.
pub(crate) fn apple_stream(pages: u32) -> [u8; 12] {
    let mut beginning = [0; 12];
    beginning[..8].copy_from_slice(APPLE_SYNCHRONISATION);
    beginning[8..].copy_from_slice(&pages.to_be_bytes());
    beginning
}

/// Apple Raster's header of `page`, whose bitmap is `bitmap`.
pub(crate) fn apple(page: &Page, bitmap: &Bitmap) -> [u8; APPLE_HEADER] {
    let mut header = [0; APPLE_HEADER];
    // Black reaches no Apple Raster page (`Page::bitmap` refuses it); its
    // bands are grey, and grey is what it would be.
    let (bits, space) = match page.encoding {
        Encoding::Grey(_) | Encoding::Black(_) => (8, 0),
        Encoding::Rgb(_) => (24, 1),
        Encoding::Cmyk(_) => (32, 6),
    };
    header[0] = bits;
    header[1] = space;
    header[2] = match page.sides {
        Sides::One => 1,
        Sides::TwoShortEdge => 2,
        Sides::TwoLongEdge => 3,
    };
    header[3] = page.quality.number();
    header[4] = APPLE_MEDIA_TYPES
        .iter()
        .position(|kind| *kind == page.media.kind)
        .and_then(|position| u8::try_from(position).ok())
        .unwrap_or(0);
    header[5] = page.media.source.number();
    header[12..16].copy_from_slice(&bitmap.columns.to_be_bytes());
    header[16..20].copy_from_slice(&bitmap.lines.to_be_bytes());
    header[20..24].copy_from_slice(&page.resolution.cross_feed.to_be_bytes());
    header
}
