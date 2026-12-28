// SPDX-License-Identifier: Apache-2.0

//! The printers' raster formats: PWG Raster and Apple Raster, written page
//! by page from 8-bit bands. Every printer is sent raster, never PDF
//! (D-20261227-2100): the print service draws each page itself and this
//! crate writes it in what the printer takes.
//!
//! - **The formats.** PWG Raster (PWG 5102.4), which IPP Everywhere
//!   requires, and Apple Raster ("URF"), that of Apple's `AirPrint`, which no public
//!   specification describes and which is written as CUPS's
//!   `raster-stream.c` writes it: there are printers that take it alone (a
//!   Samsung C43x takes `image/urf` and no PWG Raster). Each page's header
//!   says its sheet, resolution, sides, the transform of a back side
//!   (Table 9), quality and every field PWG 5102.4's Table 1 has a client
//!   set ([`Page`]); its lines are compressed as both formats compress
//!   them (section 4.4), band by band into any [`std::io::Write`], one line
//!   held at a time, never a page ([`Writer`]).
//! - **The encodings.** sGray, sRGB and device CMYK at 8 bits (`sgray_8`,
//!   `srgb_8`, `cmyk_8`; Apple's `W8`, `SRGB24`, `DEVCMYK32`) as the drawer
//!   hands them, its colour conversion done; and one-bit black (`black_1`)
//!   from grey by one stated ordered dither, a blue-noise threshold array
//!   ([`inked`]), or by a threshold for IPP's `bi-level` ([`Encoding`]).
//!   Nothing per printer maker.
//! - **The choice.** One rule, from what a printer states and the job's
//!   colour mode, chooses the format and the encoding ([`choose`]); its
//!   order and its sources are its own documentation.
//! - **The bounds.** A page is refused, never cut or wrapped, past
//!   [`MEDIA_LIMIT`] or [`RESOLUTION_LIMIT`], so that no size the print
//!   service is handed overflows the arithmetic of a line (cups-filters'
//!   CVE-2025-64503). These are the format's bounds, not the printer's: a
//!   custom sheet of 5 m by 5 m at 600 pixels per inch is taken here. The
//!   printer's own range -- its `media-size-supported` and the resolutions
//!   it states -- is the print service's to hold a job to before it
//!   describes a page (roadmap M12.74), as this crate holds no printer's
//!   description.
//!
//! A page of A4 at 300 pixels per inch in grey, white but for a black
//! line, written as PWG Raster:
//!
//! ```
//! use std::num::NonZeroU32;
//!
//! use atomos_printer_raster::{Encoding, Media, Page, Resolution, Source, Tone, Writer};
//!
//! let media = Media {
//!     width: 21_000,
//!     length: 29_700,
//!     name: "iso_a4_210x297mm".to_owned(),
//!     kind: "stationery".to_owned(),
//!     colour: String::new(),
//!     source: Source::AUTO,
//!     weight: 0,
//! };
//! let resolution = Resolution { cross_feed: 300, feed: 300 };
//! let page = Page::new(media, resolution, Encoding::Grey(Tone::Continuous));
//! let mut writer = Writer::pwg(Vec::new(), NonZeroU32::new(1))?;
//! let bitmap = writer.page(&page)?;
//! let width = usize::try_from(bitmap.columns)?;
//! for line in 0..bitmap.lines {
//!     let grey = if line == 100 { 0 } else { 255 };
//!     writer.band(&vec![grey; width])?;
//! }
//! let stream = writer.finish()?;
//! assert_eq!(&stream[..4], b"RaS2");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod choice;
mod dither;
mod headers;
mod lines;
mod page;
mod thresholds;
mod writer;

pub use choice::{Choice, Mode, Notice, Stated, Unprintable, choose};
pub use dither::{PERIOD, inked};
pub use page::{
    Bitmap, Edge, Encoding, Format, Halftone, ImageBox, MEDIA_LIMIT, Media, Orientation, Page,
    Quality, RESOLUTION_LIMIT, Refused, Resolution, SheetBack, Side, Sides, Source, Space, Tone,
    When,
};
pub use writer::{Error, Writer};
