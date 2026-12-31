// SPDX-License-Identifier: Apache-2.0

//! A stream of PWG Raster or Apple Raster as the IPP printer simulator's
//! one reader reads it (`atomos_testkit_servers::printer_raster`, roadmap
//! M12.119): any bytes read or refused within a bound on what they decode
//! to, never a panic; a stream read has every page's lines whole; each page
//! of a type atomos writes is written again by `atomos-printer-raster`
//! and read as the same pixels -- the writer and the reader, written apart,
//! held to each other from the reader's side. Its seeds are streams of
//! each type in both formats, a page of repeated lines, Apple Raster's
//! code 128, and the standard's own samples. The stream is a test's
//! printer's, and what `atomos-printer-raster` writes into it.
//!
//! Checksums: none.

use std::num::NonZeroU32;

use atomos_printer_raster::{
    Encoding, Format, Halftone, Media, Page, Resolution, Source, Tone, Writer,
};
use atomos_testkit_servers::printer_raster::{self, Header, read};

/// The most bytes a stream may decode to: a mebibyte, which a page of
/// one-bit black widens eightfold to the band it is written again from.
const LIMIT: usize = 1 << 20;

/// The encoding atomos writes a page of `header` in, if any.
fn encoding(header: &Header) -> Option<Encoding> {
    match header {
        Header::Pwg(header) => match (header.colour_space, header.bits_per_colour) {
            (18, 8) => Some(Encoding::Grey(Tone::Continuous)),
            (19, 8) => Some(Encoding::Rgb(Tone::Continuous)),
            (6, 8) => Some(Encoding::Cmyk(Tone::Continuous)),
            (3, 1) => Some(Encoding::Black(Halftone::Threshold)),
            _ => None,
        },
        Header::Apple(header) => match (header.colour_space, header.bits_per_pixel) {
            (0, 8) => Some(Encoding::Grey(Tone::Continuous)),
            (1, 24) => Some(Encoding::Rgb(Tone::Continuous)),
            (6, 32) => Some(Encoding::Cmyk(Tone::Continuous)),
            _ => None,
        },
    }
}

/// One run: the input read, and each page atomos could have written
/// written again.
fn exercise(data: &[u8]) {
    let Ok(stream) = read(data, LIMIT) else {
        return;
    };
    for page in &stream.pages {
        let header = &page.header;
        assert_eq!(
            page.pixels.len(),
            header.bytes() * usize::try_from(header.height()).expect("lines")
        );
        let Some(encoding) = encoding(header) else {
            continue;
        };
        let (columns, lines) = match header {
            Header::Pwg(header) => (header.width, header.height),
            Header::Apple(header) => (header.width, header.height),
        };
        if columns > 50_000 || lines > 50_000 {
            continue;
        }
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
            cross_feed: 254,
            feed: 254,
        };
        let band: Vec<u8> = match encoding {
            Encoding::Black(_) => {
                let width = usize::try_from(columns).expect("columns");
                page.pixels
                    .chunks(header.bytes())
                    .flat_map(|line| {
                        (0..width).map(move |x| {
                            if line[x / 8] & (0x80 >> (x % 8)) == 0 {
                                255
                            } else {
                                0
                            }
                        })
                    })
                    .collect()
            }
            _ => page.pixels.clone(),
        };
        let format = match header {
            Header::Pwg(_) => Format::Pwg,
            Header::Apple(_) => Format::Apple,
        };
        let mut writer = match format {
            Format::Pwg => Writer::pwg(Vec::new(), None),
            Format::Apple => Writer::apple(Vec::new(), NonZeroU32::MIN),
        }
        .expect("a stream into memory");
        writer
            .page(&Page::new(media, resolution, encoding))
            .expect("a page of its size is written");
        writer.band(&band).expect("its lines are written");
        let again = writer.finish().expect("the stream ends");
        let again =
            printer_raster::read(&again, LIMIT).expect("the reader reads what atomos writes");
        let line = header.bytes();
        let unpadded = |pixels: &[u8]| -> Vec<u8> {
            // A one-bit line's bits past its last pixel may be any value.
            let keep = usize::try_from(columns).expect("columns") % 8;
            pixels
                .chunks(line)
                .flat_map(|bytes| {
                    let mut bytes = bytes.to_vec();
                    if matches!(encoding, Encoding::Black(_)) && keep != 0 {
                        let last = bytes.len() - 1;
                        bytes[last] &= 0xff << (8 - keep);
                    }
                    bytes
                })
                .collect()
        };
        assert_eq!(unpadded(&again.pages[0].pixels), unpadded(&page.pixels));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
