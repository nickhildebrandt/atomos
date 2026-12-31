// SPDX-License-Identifier: Apache-2.0

//! A page as the print service describes it to `atomos-printer-raster`
//! (roadmap M12.119), every field from the input: its sheet, resolution,
//! encoding, sides and side, the texts and the box of its header -- refused
//! or taken, never a panic; a page whose resolution or sheet lies past
//! its bound (1 to `RESOLUTION_LIMIT` pixels per inch, 1 to `MEDIA_LIMIT`
//! hundredths of a millimetre) refused for that bound, the resolution's
//! first; a page taken has a bitmap of at least a pixel,
//! within the bounds a sheet at the finest resolution makes, its line the
//! formula's bytes; a small one is written, its lines from the rest of the
//! input, and read back by the printer simulator's reader as that bitmap,
//! the lines of a continuous encoding as they were given. The bitmap held
//! within those bounds answers CVE-2025-64503. The page comes from the
//! print service's job, from a caller's attributes and the printer's.
//!
//! Its seeds are a grey and a black page of PWG Raster, the black one a
//! rotated back with an image box, a colour page of Apple Raster, and four
//! refused: a resolution past its bound, a sheet past its own, a name of
//! 64 bytes, black in Apple Raster.
//!
//! Checksums: none.

use std::num::NonZeroU32;

use atomos_printer_raster::{
    Edge, Encoding, Format, Halftone, ImageBox, MEDIA_LIMIT, Media, Orientation, Page, Quality,
    RESOLUTION_LIMIT, Refused, Resolution, SheetBack, Side, Sides, Source, Tone, When, Writer,
};
use atomos_testkit_servers::printer_raster::{Header, read};

/// The input, taken a few bytes at a time; zeros once it is spent.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    /// The next byte.
    fn byte(&mut self) -> u8 {
        let Some((&first, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        first
    }

    /// The next four bytes as a number, most of them near the bounds.
    fn number(&mut self) -> u32 {
        let value = u32::from_be_bytes([self.byte(), self.byte(), self.byte(), self.byte()]);
        match value % 4 {
            0 => value % 64,
            1 => value % 4096,
            // Either bound, give or take two.
            2 if value & 4 == 0 => MEDIA_LIMIT + 2 - value / 8 % 5,
            2 => RESOLUTION_LIMIT + 2 - value / 8 % 5,
            _ => value,
        }
    }

    /// A text of up to 70 bytes, mostly printable.
    fn text(&mut self) -> String {
        let length = usize::from(self.byte() % 71);
        (0..length)
            .map(|_| char::from(self.byte() % 0x80))
            .collect()
    }
}

/// One run: a page read from the input, judged, and written where small.
fn exercise(data: &[u8]) {
    let mut input = Input(data);
    let format = if input.byte() % 2 == 0 {
        Format::Pwg
    } else {
        Format::Apple
    };
    let tone = if input.byte() % 2 == 0 {
        Tone::Continuous
    } else {
        Tone::Thresholded
    };
    let halftone = if input.byte() % 2 == 0 {
        Halftone::Dither
    } else {
        Halftone::Threshold
    };
    let encoding = match input.byte() % 4 {
        0 => Encoding::Grey(tone),
        1 => Encoding::Rgb(tone),
        2 => Encoding::Cmyk(tone),
        _ => Encoding::Black(halftone),
    };
    let media = Media {
        width: input.number(),
        length: input.number(),
        name: input.text(),
        kind: input.text(),
        colour: input.text(),
        source: Source::of(&input.text()).unwrap_or(Source::AUTO),
        weight: input.number(),
    };
    let resolution = Resolution {
        cross_feed: input.number(),
        feed: input.number(),
    };
    let sides =
        [Sides::One, Sides::TwoLongEdge, Sides::TwoShortEdge][usize::from(input.byte() % 3)];
    let backs = [
        SheetBack::Normal,
        SheetBack::Flipped,
        SheetBack::Rotated,
        SheetBack::ManualTumble,
    ];
    let side = match input.byte() % 5 {
        4 => Side::Front,
        back => Side::Back(backs[usize::from(back)]),
    };
    let image_box = (input.byte() % 2 == 0).then(|| ImageBox {
        left: input.number(),
        top: input.number(),
        right: input.number(),
        bottom: input.number(),
    });
    let page = Page {
        sides,
        side,
        orientation: Orientation::Landscape,
        quality: Quality::Draft,
        leading_edge: Edge::Long,
        copies: input.number(),
        image_box,
        content: input.text(),
        rendering_intent: input.text(),
        cut: When::AfterPage,
        jog: When::Never,
        insert_sheet: input.byte() % 2 == 0,
        ..Page::new(media, resolution, encoding)
    };
    let within = |value: u32, limit: u32| (1..=limit).contains(&value);
    let resolution_within = within(page.resolution.cross_feed, RESOLUTION_LIMIT)
        && within(page.resolution.feed, RESOLUTION_LIMIT);
    let media_within =
        within(page.media.width, MEDIA_LIMIT) && within(page.media.length, MEDIA_LIMIT);
    let judged = page.bitmap(format);
    // The bounds come first: a page past one is refused for it, whatever
    // else is wrong with it.
    if !resolution_within {
        assert_eq!(
            judged,
            Err(Refused::Resolution {
                cross_feed: page.resolution.cross_feed,
                feed: page.resolution.feed,
            })
        );
    } else if !media_within {
        assert_eq!(
            judged,
            Err(Refused::Media {
                width: page.media.width,
                length: page.media.length,
            })
        );
    }
    let Ok(bitmap) = judged else {
        return;
    };
    assert!(bitmap.columns >= 1 && bitmap.lines >= 1);
    let widest = u64::from(MEDIA_LIMIT) * u64::from(RESOLUTION_LIMIT) / 2540;
    assert!(u64::from(bitmap.columns) <= widest && u64::from(bitmap.lines) <= widest);
    assert_eq!(
        u64::from(bitmap.bytes),
        (u64::from(bitmap.columns) * u64::from(encoding.bits())).div_ceil(8)
    );
    if u64::from(bitmap.columns) * u64::from(bitmap.lines) > 4096 {
        return;
    }
    let size = usize::try_from(bitmap.columns * bitmap.lines).expect("a small page")
        * encoding.space().samples();
    let band: Vec<u8> = input
        .0
        .iter()
        .copied()
        .chain(std::iter::repeat(0x80))
        .take(size)
        .collect();
    let mut writer = match format {
        Format::Pwg => Writer::pwg(Vec::new(), NonZeroU32::new(1)),
        Format::Apple => Writer::apple(Vec::new(), NonZeroU32::MIN),
    }
    .expect("a stream into memory");
    assert_eq!(writer.page(&page).expect("a page taken is written"), bitmap);
    writer.band(&band).expect("its lines are written");
    let stream = writer.finish().expect("the stream ends");
    let read = read(&stream, 1 << 20).expect("the simulator reads what atomos writes");
    let written = &read.pages[0];
    let (columns, lines) = match &written.header {
        Header::Pwg(header) => (header.width, header.height),
        Header::Apple(header) => (header.width, header.height),
    };
    assert_eq!((columns, lines), (bitmap.columns, bitmap.lines));
    if tone == Tone::Continuous && !matches!(encoding, Encoding::Black(_)) {
        assert_eq!(written.pixels, band);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
