// SPDX-License-Identifier: Apache-2.0

//! A stream written band by band: read back by the printer simulator's
//! reader as the bands it was written from, for random bands of every
//! encoding in both formats, the same bytes however the bands are cut;
//! and the writer's refusals of a stream used out of its order.
//!
//! Oracle: the bands themselves, through the reader written apart from
//! the writer; a one-bit page against the dither's own verdict, pixel by
//! pixel, and the threshold at half.

mod common;

use std::io::Write;
use std::num::NonZeroU32;

use atomos_printer_raster::{Encoding, Error, Format, Halftone, Tone, Writer, inked};
use proptest::prelude::*;

/// The pixels a stream holds of `band`, a page `columns` wide in
/// `encoding`, as the standard and the dither say they must be.
fn expected(encoding: Encoding, columns: usize, band: &[u8]) -> Vec<u8> {
    let threshold = |sample: &u8| if *sample >= 128 { 255 } else { 0 };
    match encoding {
        Encoding::Grey(Tone::Continuous)
        | Encoding::Rgb(Tone::Continuous)
        | Encoding::Cmyk(Tone::Continuous) => band.to_vec(),
        Encoding::Grey(Tone::Thresholded)
        | Encoding::Rgb(Tone::Thresholded)
        | Encoding::Cmyk(Tone::Thresholded) => band.iter().map(threshold).collect(),
        Encoding::Black(halftone) => band
            .chunks(columns)
            .enumerate()
            .flat_map(|(y, line)| {
                let mut bytes = vec![0_u8; columns.div_ceil(8)];
                for (x, &grey) in line.iter().enumerate() {
                    let ink = match halftone {
                        Halftone::Dither => inked(x, y, grey),
                        Halftone::Threshold => grey < 128,
                    };
                    if ink {
                        bytes[x / 8] |= 0x80 >> (x % 8);
                    }
                }
                bytes
            })
            .collect(),
    }
}

/// Every encoding atomos writes.
const ENCODINGS: [Encoding; 8] = [
    Encoding::Grey(Tone::Continuous),
    Encoding::Grey(Tone::Thresholded),
    Encoding::Rgb(Tone::Continuous),
    Encoding::Rgb(Tone::Thresholded),
    Encoding::Cmyk(Tone::Continuous),
    Encoding::Cmyk(Tone::Thresholded),
    Encoding::Black(Halftone::Dither),
    Encoding::Black(Halftone::Threshold),
];

/// A page's size, encoding, and samples from a small set of values, so
/// that runs and repeated lines come often; and where its bands are cut.
fn pages() -> impl Strategy<Value = (u32, u32, Encoding, Vec<u8>, Vec<usize>)> {
    (1_u32..70, 1_u32..40, 0..ENCODINGS.len()).prop_flat_map(|(columns, lines, encoding)| {
        let encoding = ENCODINGS[encoding];
        let size = usize::try_from(columns * lines).expect("a size") * encoding.space().samples();
        (
            Just(columns),
            Just(lines),
            Just(encoding),
            proptest::collection::vec(
                prop_oneof![Just(0_u8), Just(255), Just(127), Just(128), any::<u8>()],
                size,
            ),
            proptest::collection::vec(0..usize::try_from(lines).expect("lines"), 0..4),
        )
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn a_page_of_any_encoding_reads_back_as_its_bands_in_either_format(
        (columns, lines, encoding, band, cuts) in pages(),
    ) {
        let page = common::page(columns, lines, encoding);
        let columns = usize::try_from(columns).expect("a width");
        let line = columns * encoding.space().samples();
        let expected = expected(encoding, columns, &band);
        let mut whole = Vec::new();
        for format in [Format::Pwg, Format::Apple] {
            if encoding.word(format).is_none() {
                continue;
            }
            let stream = common::written(format, &[(page.clone(), band.clone()), (page.clone(), band.clone())]);
            let read = common::read(&stream);
            prop_assert_eq!(read.pages.len(), 2);
            prop_assert_eq!(&read.pages[0].pixels, &expected);
            prop_assert_eq!(&read.pages[1].pixels, &expected);
            if format == Format::Pwg {
                whole = stream;
            }
        }
        // The same page in bands cut anywhere: the same bytes.
        let mut cuts: Vec<usize> = cuts.into_iter().map(|cut| cut * line).collect();
        cuts.push(0);
        cuts.push(band.len());
        cuts.sort_unstable();
        let mut writer = Writer::pwg(Vec::new(), NonZeroU32::new(2)).expect("the stream begins");
        for _ in 0..2 {
            writer.page(&page).expect("the page begins");
            for pair in cuts.windows(2) {
                writer.band(&band[pair[0]..pair[1]]).expect("the band is written");
            }
        }
        prop_assert_eq!(writer.finish().expect("the stream ends"), whole);
    }
}

/// A grey page of 4 by 2 pixels.
fn small() -> atomos_printer_raster::Page {
    common::page(4, 2, Encoding::Grey(Tone::Continuous))
}

#[test]
fn a_stream_used_out_of_its_order_is_refused_and_says_why() {
    let mut writer = Writer::pwg(Vec::new(), None).expect("the stream begins");
    assert_eq!(writer.format(), Format::Pwg);
    let refused = writer.band(&[0; 4]).expect_err("no page");
    assert!(matches!(refused, Error::NoPage));
    assert_eq!(
        refused.to_string(),
        "a band was given with no page under way"
    );
    writer.page(&small()).expect("the page begins");
    let refused = writer.band(&[0; 3]).expect_err("uneven");
    assert!(matches!(refused, Error::Uneven { length: 3, line: 4 }));
    assert_eq!(
        refused.to_string(),
        "a band of 3 bytes is no whole number of lines of 4 bytes"
    );
    let refused = writer.band(&[0; 12]).expect_err("past the page");
    assert!(matches!(refused, Error::PastPage { count: 3, left: 2 }));
    assert_eq!(
        refused.to_string(),
        "a band of 3 lines is past the 2 lines its page has left"
    );
    writer.band(&[0; 4]).expect("a line");
    let refused = writer.page(&small()).expect_err("unfinished");
    assert!(matches!(refused, Error::Unfinished { given: 1, lines: 2 }));
    assert_eq!(
        refused.to_string(),
        "the page under way has 1 of its 2 lines"
    );
    writer.band(&[]).expect("a band of no lines");
    let refused = writer.finish().expect_err("unfinished");
    assert!(matches!(refused, Error::Unfinished { given: 1, lines: 2 }));
}

#[test]
fn a_stream_holds_as_many_pages_as_it_states() {
    let mut writer = Writer::pwg(Vec::new(), NonZeroU32::new(1)).expect("the stream begins");
    writer.page(&small()).expect("the page begins");
    writer.band(&[0; 8]).expect("the page's lines");
    let refused = writer.page(&small()).expect_err("past the count");
    assert!(matches!(
        refused,
        Error::Count {
            stated: 1,
            begun: 2
        }
    ));
    assert_eq!(refused.to_string(), "the stream states 1 pages and holds 2");
    let writer =
        Writer::apple(Vec::new(), NonZeroU32::new(2).expect("two")).expect("the stream begins");
    let refused = writer.finish().expect_err("fewer pages");
    assert!(matches!(
        refused,
        Error::Count {
            stated: 2,
            begun: 0
        }
    ));
    let mut unknown = Writer::pwg(Vec::new(), None).expect("the stream begins");
    for _ in 0..3 {
        unknown.page(&small()).expect("the page begins");
        unknown.band(&[9; 8]).expect("the page's lines");
    }
    let stream = unknown.finish().expect("the stream ends");
    let read = common::read(&stream);
    assert_eq!(read.pages.len(), 3);
    let atomos_testkit_servers::printer_raster::Header::Pwg(header) = &read.pages[0].header else {
        panic!("a PWG header");
    };
    assert_eq!(header.total_pages, 0, "a count not known is 0");
}

/// A sink that takes `room` bytes and then no more.
#[derive(Debug)]
struct Full {
    room: usize,
    flushed: bool,
}

impl Write for Full {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.room == 0 {
            return Err(std::io::Error::other("the disk is full"));
        }
        let taken = bytes.len().min(self.room);
        self.room -= taken;
        Ok(taken)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.flushed {
            Ok(())
        } else {
            Err(std::io::Error::other("the disk is gone"))
        }
    }
}

/// A sink that counts the writes it is handed.
#[derive(Default)]
struct Counted {
    writes: usize,
    bytes: Vec<u8>,
}

impl Write for Counted {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.writes += 1;
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn each_band_reaches_the_sink_in_one_write_whatever_its_lines() {
    let (columns, lines) = (5, 300);
    let band: Vec<u8> = (0..columns * lines)
        .map(|index| u8::try_from(index / columns % 7 * 30).expect("a grey"))
        .collect();
    let page = common::page(
        u32::try_from(columns).expect("columns"),
        u32::try_from(lines).expect("lines"),
        Encoding::Grey(Tone::Continuous),
    );
    for (format, bands) in [(Format::Pwg, 1), (Format::Pwg, 3), (Format::Apple, 4)] {
        let mut writer = match format {
            Format::Pwg => Writer::pwg(Counted::default(), None),
            Format::Apple => Writer::apple(Counted::default(), NonZeroU32::MIN),
        }
        .expect("the stream begins");
        writer.page(&page).expect("the page begins");
        for part in band.chunks(columns * lines / bands) {
            writer.band(part).expect("the band is written");
        }
        let sink = writer.finish().expect("the stream ends");
        // The stream's beginning, the page's header, then a write a band.
        assert_eq!(sink.writes, 2 + bands, "{format:?} in {bands} band(s)");
        let read = common::read(&sink.bytes);
        assert_eq!(read.pages[0].pixels, band, "{format:?} in {bands} band(s)");
    }
}

#[test]
fn a_sink_that_takes_no_more_leaves_the_stream_broken_and_says_so() {
    for (format, room) in [
        (Format::Pwg, 0),
        (Format::Pwg, 4),
        (Format::Pwg, 4 + 1796),
        (Format::Pwg, 4 + 1796 + 2),
        (Format::Apple, 0),
        (Format::Apple, 12),
    ] {
        let sink = Full {
            room,
            flushed: true,
        };
        let begun = match format {
            Format::Pwg => Writer::pwg(sink, None),
            Format::Apple => Writer::apple(sink, NonZeroU32::MIN),
        };
        let outcome = begun.and_then(|mut writer| {
            writer.page(&small())?;
            writer.band(&[0; 8])?;
            writer.finish()
        });
        let refused = outcome.expect_err("the sink is full");
        assert_eq!(
            atomos_error::said(&refused),
            "the stream could not be written: the disk is full",
            "{format:?} {room}"
        );
    }
    let mut writer = Writer::apple(
        Full {
            room: 12 + 32 + 2,
            flushed: true,
        },
        NonZeroU32::MIN,
    )
    .expect("the stream begins");
    writer.page(&small()).expect("the page begins");
    // The band's two lines go in one write, past the sink's room.
    assert!(matches!(
        writer.band(&[1, 2, 3, 4, 1, 2, 3, 5]),
        Err(Error::Unwritten(_))
    ));
    for refused in [
        writer.band(&[1, 2, 3, 4]).expect_err("broken"),
        writer.page(&small()).expect_err("broken"),
        writer.finish().expect_err("broken"),
    ] {
        assert!(matches!(refused, Error::Broken), "{refused:?}");
        assert_eq!(
            refused.to_string(),
            "the stream was left broken by a write that failed"
        );
    }
    let mut unflushed = Writer::pwg(
        Full {
            room: usize::MAX,
            flushed: false,
        },
        None,
    )
    .expect("the stream begins");
    unflushed.page(&small()).expect("the page begins");
    unflushed.band(&[0; 8]).expect("the page's lines");
    let refused = unflushed.finish().expect_err("no flush");
    assert_eq!(
        atomos_error::said(&refused),
        "the stream could not be written: the disk is gone"
    );
}
