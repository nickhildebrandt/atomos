// SPDX-License-Identifier: Apache-2.0

//! Each format's page header: every field a client sets where its format
//! puts it, read back by the printer simulator's reader, which holds a PWG
//! header to Table 1 and refuses a reserved byte that is not 0; the back
//! side's transform by Table 9; and a page refused at each bound.
//!
//! Oracle: PWG 5102.4 Tables 1 and 3 to 9 and sections 4.3.2 and 4.3.3;
//! for Apple Raster, CUPS's `raster-stream.c`.

mod common;

use std::num::NonZeroU32;

use atomos_printer_raster::{
    Edge, Encoding, Error, Format, Halftone, ImageBox, MEDIA_LIMIT, Media, Orientation, Page,
    Quality, RESOLUTION_LIMIT, Refused, Resolution, SheetBack, Side, Sides, Source, Space, Tone,
    When, Writer,
};
use atomos_testkit_servers::printer_raster::Header;

/// A4 at `resolution` pixels per inch both ways, in `encoding`, every
/// field of its header a value other than its default.
fn page(resolution: u32, encoding: Encoding) -> Page {
    let media = Media {
        width: 21_000,
        length: 29_700,
        name: "iso_a4_210x297mm".to_owned(),
        kind: "photographic-glossy".to_owned(),
        colour: "white".to_owned(),
        source: Source::of("tray-2").expect("a source of Table 5"),
        weight: 80,
    };
    let resolution = Resolution {
        cross_feed: resolution,
        feed: resolution,
    };
    Page {
        sides: Sides::TwoShortEdge,
        side: Side::Back(SheetBack::Flipped),
        orientation: Orientation::ReverseLandscape,
        quality: Quality::High,
        leading_edge: Edge::Long,
        copies: 3,
        image_box: Some(ImageBox {
            left: 1,
            top: 2,
            right: 30,
            bottom: 40,
        }),
        content: "text-and-graphic".to_owned(),
        rendering_intent: "relative".to_owned(),
        cut: When::AfterJob,
        jog: When::AfterSet,
        insert_sheet: true,
        ..Page::new(media, resolution, encoding)
    }
}

/// The header of the one page of `stream`'s streams, in `format`, of
/// `page`, its lines white.
fn header_of(format: Format, page: &Page) -> Header {
    let bitmap = page.bitmap(format).expect("the page is written");
    let band = vec![
        255;
        usize::try_from(bitmap.columns * bitmap.lines).expect("a size")
            * page.encoding.space().samples()
    ];
    let stream = common::written(format, &[(page.clone(), band)]);
    common::read(&stream).pages.remove(0).header
}

#[test]
fn every_field_a_client_sets_is_written_where_table_1_puts_it() {
    let Header::Pwg(header) = header_of(Format::Pwg, &page(150, Encoding::Cmyk(Tone::Continuous)))
    else {
        panic!("a PWG header");
    };
    assert_eq!(
        (
            header.media_colour.as_str(),
            header.media_type.as_str(),
            header.content.as_str(),
            header.rendering_intent.as_str(),
            header.page_size_name.as_str(),
        ),
        (
            "white",
            "photographic-glossy",
            "text-and-graphic",
            "relative",
            "iso_a4_210x297mm"
        )
    );
    assert_eq!(
        (header.cut_media, header.jog, header.insert_sheet),
        (2, 3, true)
    );
    assert_eq!(
        (header.duplex, header.tumble),
        (true, true),
        "Table 10: two-sided short edge"
    );
    assert_eq!((header.resolution, header.leading_edge), ((150, 150), 1));
    assert_eq!((header.media_position, header.media_weight), (21, 80));
    assert_eq!(
        (header.copies, header.orientation, header.quality),
        (3, 3, 5)
    );
    // 210 by 297 millimetres: 595.3 by 841.9 points and, at 150 pixels per
    // inch, 1240.2 by 1753.9 pixels, each truncated.
    assert_eq!(header.page_size, (595, 841));
    assert_eq!((header.width, header.height), (1240, 1753));
    assert_eq!(
        (
            header.bits_per_colour,
            header.bits_per_pixel,
            header.colour_space,
            header.colours
        ),
        (8, 32, 6, 4)
    );
    assert_eq!(header.bytes_per_line, 1240 * 4);
    assert_eq!(header.total_pages, 1);
    assert_eq!(
        (header.cross_feed_transform, header.feed_transform),
        (-1, 1)
    );
    assert_eq!(header.image_box, (1, 2, 30, 40));
    assert_eq!(
        header.alternate_primary, 0x00ff_ffff,
        "white, as CUPS writes it for every page (roadmap M12.120)"
    );
    assert_eq!((header.vendor, header.vendor_length), (0, 0));
}

#[test]
fn every_value_of_tables_6_7_and_8_is_written_as_its_number() {
    let grey = Encoding::Grey(Tone::Continuous);
    for (orientation, number) in [
        (Orientation::Portrait, 0),
        (Orientation::Landscape, 1),
        (Orientation::ReversePortrait, 2),
        (Orientation::ReverseLandscape, 3),
    ] {
        let page = Page {
            orientation,
            ..common::page(2, 2, grey)
        };
        let Header::Pwg(header) = header_of(Format::Pwg, &page) else {
            panic!("a PWG header");
        };
        assert_eq!(header.orientation, number, "{orientation:?}");
    }
    for (quality, number) in [
        (Quality::Default, 0),
        (Quality::Draft, 3),
        (Quality::Normal, 4),
        (Quality::High, 5),
    ] {
        let page = Page {
            quality,
            ..common::page(2, 2, grey)
        };
        let Header::Pwg(pwg) = header_of(Format::Pwg, &page) else {
            panic!("a PWG header");
        };
        let Header::Apple(apple) = header_of(Format::Apple, &page) else {
            panic!("an Apple header");
        };
        assert_eq!(
            (pwg.quality, apple.quality),
            (number, u8::try_from(number).expect("a byte")),
            "{quality:?}"
        );
    }
    for (when, number) in [
        (When::Never, 0),
        (When::AfterDocument, 1),
        (When::AfterJob, 2),
        (When::AfterSet, 3),
        (When::AfterPage, 4),
    ] {
        let page = Page {
            cut: when,
            jog: when,
            ..common::page(2, 2, grey)
        };
        let Header::Pwg(header) = header_of(Format::Pwg, &page) else {
            panic!("a PWG header");
        };
        assert_eq!((header.cut_media, header.jog), (number, number), "{when:?}");
    }
}

#[test]
fn each_encoding_is_written_as_its_type_of_table_12() {
    for (encoding, (bits_per_colour, bits_per_pixel, colour_space, colours), bytes) in [
        (Encoding::Grey(Tone::Continuous), (8, 8, 18, 1), 1240),
        (Encoding::Grey(Tone::Thresholded), (8, 8, 18, 1), 1240),
        (Encoding::Rgb(Tone::Continuous), (8, 24, 19, 3), 3720),
        (Encoding::Cmyk(Tone::Thresholded), (8, 32, 6, 4), 4960),
        (Encoding::Black(Halftone::Dither), (1, 1, 3, 1), 155),
    ] {
        let Header::Pwg(header) = header_of(Format::Pwg, &page(150, encoding)) else {
            panic!("a PWG header");
        };
        assert_eq!(
            (
                header.bits_per_colour,
                header.bits_per_pixel,
                header.colour_space,
                header.colours
            ),
            (bits_per_colour, bits_per_pixel, colour_space, colours),
            "{encoding:?}"
        );
        assert_eq!(header.bytes_per_line, bytes, "{encoding:?}");
    }
}

#[test]
fn a_back_side_is_transformed_as_table_9_says() {
    for (sides, sheet_back, transform) in [
        (Sides::TwoLongEdge, SheetBack::Flipped, (1, -1)),
        (Sides::TwoLongEdge, SheetBack::ManualTumble, (1, 1)),
        (Sides::TwoLongEdge, SheetBack::Normal, (1, 1)),
        (Sides::TwoLongEdge, SheetBack::Rotated, (-1, -1)),
        (Sides::TwoShortEdge, SheetBack::Flipped, (-1, 1)),
        (Sides::TwoShortEdge, SheetBack::ManualTumble, (-1, -1)),
        (Sides::TwoShortEdge, SheetBack::Normal, (1, 1)),
        (Sides::TwoShortEdge, SheetBack::Rotated, (1, 1)),
        (Sides::One, SheetBack::Rotated, (1, 1)),
    ] {
        assert_eq!(
            sheet_back.transform(sides),
            transform,
            "{sides:?} {sheet_back:?}"
        );
        if sides != Sides::One {
            let back = Page {
                sides,
                side: Side::Back(sheet_back),
                ..page(100, Encoding::Grey(Tone::Continuous))
            };
            let Header::Pwg(header) = header_of(Format::Pwg, &back) else {
                panic!("a PWG header");
            };
            assert_eq!(
                (header.cross_feed_transform, header.feed_transform),
                transform
            );
            assert!(header.duplex);
            assert_eq!(header.tumble, sides == Sides::TwoShortEdge);
            let front = Page {
                side: Side::Front,
                ..back
            };
            let Header::Pwg(header) = header_of(Format::Pwg, &front) else {
                panic!("a PWG header");
            };
            assert_eq!((header.cross_feed_transform, header.feed_transform), (1, 1));
        }
    }
}

#[test]
fn a_one_sided_page_is_written_with_neither_duplex_nor_tumble() {
    let one = Page {
        sides: Sides::One,
        side: Side::Front,
        ..page(100, Encoding::Grey(Tone::Continuous))
    };
    let Header::Pwg(header) = header_of(Format::Pwg, &one) else {
        panic!("a PWG header");
    };
    assert_eq!((header.duplex, header.tumble), (false, false));
    let long = Page {
        sides: Sides::TwoLongEdge,
        ..one
    };
    let Header::Pwg(header) = header_of(Format::Pwg, &long) else {
        panic!("a PWG header");
    };
    assert_eq!((header.duplex, header.tumble), (true, false));
}

#[test]
fn every_field_apple_raster_has_is_written_where_cups_puts_it() {
    for (encoding, kind, sides, (bits, space, duplex, media_type)) in [
        (
            Encoding::Rgb(Tone::Continuous),
            "photographic-glossy",
            Sides::TwoShortEdge,
            (24, 1, 2, 11),
        ),
        (
            Encoding::Grey(Tone::Continuous),
            "stationery",
            Sides::TwoLongEdge,
            (8, 0, 3, 1),
        ),
        (
            Encoding::Cmyk(Tone::Continuous),
            "a-kind-of-its-own",
            Sides::One,
            (32, 6, 1, 0),
        ),
    ] {
        let mut apple = Page {
            sides,
            side: Side::Front,
            ..page(100, encoding)
        };
        apple.media.kind = kind.to_owned();
        let Header::Apple(header) = header_of(Format::Apple, &apple) else {
            panic!("an Apple header");
        };
        assert_eq!(
            (
                header.bits_per_pixel,
                header.colour_space,
                header.duplex,
                header.media_type
            ),
            (bits, space, duplex, media_type),
            "{encoding:?}"
        );
        assert_eq!((header.quality, header.media_position), (5, 21));
        assert_eq!(
            (header.width, header.height, header.resolution),
            (826, 1169, 100)
        );
    }
}

#[test]
fn an_apple_stream_states_its_count_of_pages_first() {
    let page = common::page(2, 1, Encoding::Grey(Tone::Continuous));
    let stream = common::written(
        Format::Apple,
        &[
            (page.clone(), vec![0, 0]),
            (page.clone(), vec![1, 1]),
            (page, vec![2, 2]),
        ],
    );
    assert_eq!(&stream[..12], b"UNIRAST\0\0\0\0\x03");
    let read = common::read(&stream);
    assert_eq!((read.stated, read.pages.len()), (Some(3), 3));
    assert_eq!(read.pages[2].pixels, [2, 2]);
}

#[test]
fn a_page_is_refused_at_each_bound_and_taken_within_it() {
    let refused = |page: &Page, format: Format| page.bitmap(format).expect_err("refused");
    let taken = |page: &Page, format: Format| page.bitmap(format).expect("taken");
    let grey = Page {
        image_box: None,
        ..page(100, Encoding::Grey(Tone::Continuous))
    };
    for (cross_feed, feed) in [
        (0, 100),
        (100, 0),
        (RESOLUTION_LIMIT + 1, 100),
        (100, RESOLUTION_LIMIT + 1),
    ] {
        let page = Page {
            resolution: Resolution { cross_feed, feed },
            ..grey.clone()
        };
        assert_eq!(
            refused(&page, Format::Pwg),
            Refused::Resolution { cross_feed, feed }
        );
    }
    let finest = Page {
        resolution: Resolution {
            cross_feed: RESOLUTION_LIMIT,
            feed: 1,
        },
        ..grey.clone()
    };
    assert_eq!(
        taken(&finest, Format::Pwg).columns,
        21_000 * RESOLUTION_LIMIT / 2540
    );
    for (width, length) in [
        (0, 100),
        (100, 0),
        (MEDIA_LIMIT + 1, 100),
        (100, MEDIA_LIMIT + 1),
    ] {
        let mut page = grey.clone();
        (page.media.width, page.media.length) = (width, length);
        assert_eq!(
            refused(&page, Format::Pwg),
            Refused::Media { width, length }
        );
    }
    let mut largest = grey.clone();
    (largest.media.width, largest.media.length) = (MEDIA_LIMIT, MEDIA_LIMIT);
    largest.resolution = Resolution {
        cross_feed: RESOLUTION_LIMIT,
        feed: RESOLUTION_LIMIT,
    };
    largest.encoding = Encoding::Cmyk(Tone::Continuous);
    let bitmap = taken(&largest, Format::Pwg);
    assert_eq!(
        (bitmap.columns, bitmap.lines, bitmap.bytes),
        (1_889_763, 1_889_763, 7_559_052)
    );
    let mut speck = grey.clone();
    (speck.media.width, speck.resolution.cross_feed) = (100, 1);
    assert_eq!(
        refused(&speck, Format::Pwg),
        Refused::Empty {
            columns: 0,
            lines: 1169
        }
    );
}

#[test]
fn a_text_of_the_header_is_up_to_sixty_three_printable_characters() {
    let grey = page(100, Encoding::Grey(Tone::Continuous));
    let mut longest = grey.clone();
    longest.media.name = "x".repeat(63);
    let Header::Pwg(header) = header_of(Format::Pwg, &longest) else {
        panic!("a PWG header");
    };
    assert_eq!(header.page_size_name, "x".repeat(63));
    for (change, field) in [
        (
            (|page: &mut Page| page.media.name = "x".repeat(64)) as fn(&mut Page),
            "its size's name",
        ),
        (
            |page| page.media.kind = "glossy\u{e9}".to_owned(),
            "its media's type",
        ),
        (
            |page| page.media.colour = "\u{7f}".to_owned(),
            "its media's colour",
        ),
        (
            |page| page.content = "line\nbreak".to_owned(),
            "its content",
        ),
        (
            |page| page.rendering_intent = "\0".to_owned(),
            "its rendering intent",
        ),
    ] {
        let mut page = grey.clone();
        change(&mut page);
        assert_eq!(page.bitmap(Format::Pwg), Err(Refused::Text { field }));
    }
}

#[test]
fn an_image_box_is_taken_up_to_the_bitmap_s_edges_and_refused_past_them() {
    let grey = page(100, Encoding::Grey(Tone::Continuous));
    let whole = ImageBox {
        left: 0,
        top: 0,
        right: 826,
        bottom: 1169,
    };
    let at = |image_box: ImageBox| Page {
        image_box: Some(image_box),
        ..grey.clone()
    };
    assert!(at(whole).bitmap(Format::Pwg).is_ok());
    for image_box in [
        ImageBox {
            right: 827,
            ..whole
        },
        ImageBox {
            bottom: 1170,
            ..whole
        },
        ImageBox { left: 826, ..whole },
        ImageBox { top: 1169, ..whole },
    ] {
        assert_eq!(
            at(image_box).bitmap(Format::Pwg),
            Err(Refused::ImageBox {
                image_box,
                columns: 826,
                lines: 1169
            })
        );
    }
}

#[test]
fn what_one_format_cannot_say_is_refused() {
    let grey = page(100, Encoding::Grey(Tone::Continuous));
    let one_sided_back = Page {
        sides: Sides::One,
        ..grey.clone()
    };
    assert_eq!(
        one_sided_back.bitmap(Format::Pwg),
        Err(Refused::BackOfOneSided)
    );
    let unsquare = Page {
        resolution: Resolution {
            cross_feed: 600,
            feed: 300,
        },
        ..grey.clone()
    };
    assert!(unsquare.bitmap(Format::Pwg).is_ok());
    assert_eq!(
        unsquare.bitmap(Format::Apple),
        Err(Refused::Unsquare {
            cross_feed: 600,
            feed: 300
        })
    );
    let black = Page {
        encoding: Encoding::Black(Halftone::Threshold),
        ..grey
    };
    assert!(black.bitmap(Format::Pwg).is_ok());
    assert_eq!(black.bitmap(Format::Apple), Err(Refused::AppleBlack));
    let mut writer = Writer::apple(Vec::new(), NonZeroU32::MIN).expect("the stream begins");
    let refused = writer.page(&black).expect_err("refused");
    assert!(
        matches!(refused, Error::Refused(Refused::AppleBlack)),
        "{refused:?}"
    );
    assert_eq!(
        atomos_error::said(&refused),
        "the page cannot be written: Apple Raster has no one-bit black"
    );
}

#[test]
fn every_refusal_says_what_it_refuses() {
    let image_box = ImageBox {
        left: 1,
        top: 2,
        right: 3,
        bottom: 4,
    };
    for (refused, said) in [
        (
            Refused::Resolution {
                cross_feed: 0,
                feed: 1,
            },
            "the page's resolution 0x1 is not between 1 and 9600 pixels per inch",
        ),
        (
            Refused::Media {
                width: 0,
                length: 1,
            },
            "the page's sheet of 0 by 1 hundredths of a millimetre is not between 1 and 500000 each way",
        ),
        (
            Refused::Empty {
                columns: 0,
                lines: 1,
            },
            "the page's bitmap of 0 by 1 pixels holds no pixel",
        ),
        (
            Refused::Text {
                field: "its content",
            },
            "the page's text of its content is not up to 63 printable ASCII characters",
        ),
        (
            Refused::ImageBox {
                image_box,
                columns: 5,
                lines: 6,
            },
            "the page's image box from 1, 2 to 3, 4 is not inside its bitmap of 5 by 6 pixels",
        ),
        (
            Refused::BackOfOneSided,
            "the page is the back of a sheet printed on one side",
        ),
        (
            Refused::Unsquare {
                cross_feed: 1,
                feed: 2,
            },
            "Apple Raster has one resolution, and the page's is 1x2",
        ),
        (Refused::AppleBlack, "Apple Raster has no one-bit black"),
    ] {
        assert_eq!(refused.to_string(), said);
    }
}

#[test]
fn the_words_of_formats_encodings_sources_and_backs_are_the_printers_own() {
    assert_eq!(
        (Format::Apple.word(), Format::Pwg.word()),
        ("image/urf", "image/pwg-raster")
    );
    for (encoding, apple, pwg, space) in [
        (
            Encoding::Grey(Tone::Continuous),
            Some("W8"),
            Some("sgray_8"),
            Space::Grey,
        ),
        (
            Encoding::Rgb(Tone::Thresholded),
            Some("SRGB24"),
            Some("srgb_8"),
            Space::Rgb,
        ),
        (
            Encoding::Cmyk(Tone::Continuous),
            Some("DEVCMYK32"),
            Some("cmyk_8"),
            Space::Cmyk,
        ),
        (
            Encoding::Black(Halftone::Dither),
            None,
            Some("black_1"),
            Space::Grey,
        ),
    ] {
        assert_eq!(
            (
                encoding.word(Format::Apple),
                encoding.word(Format::Pwg),
                encoding.space()
            ),
            (apple, pwg, space)
        );
    }
    assert_eq!(
        (
            Space::Grey.samples(),
            Space::Rgb.samples(),
            Space::Cmyk.samples()
        ),
        (1, 3, 4)
    );
    for (word, position) in [
        ("auto", 0),
        ("main", 1),
        ("by-pass-tray", 19),
        ("tray-20", 39),
        ("roll-10", 49),
    ] {
        let source = Source::of(word).expect("a source of Table 5");
        assert_eq!(source.word(), word);
        let mut media = page(100, Encoding::Grey(Tone::Continuous));
        media.media.source = source;
        let Header::Pwg(header) = header_of(Format::Pwg, &media) else {
            panic!("a PWG header");
        };
        assert_eq!(header.media_position, position);
    }
    assert_eq!(Source::of("tray-21"), None);
    assert_eq!(Source::AUTO.word(), "auto");
    for (word, back) in [
        ("normal", SheetBack::Normal),
        ("flipped", SheetBack::Flipped),
        ("rotated", SheetBack::Rotated),
        ("manual-tumble", SheetBack::ManualTumble),
    ] {
        assert_eq!(SheetBack::of_pwg(word), Some(back));
    }
    assert_eq!(SheetBack::of_pwg("tumbled"), None);
    let urf = |words: &[&str]| {
        words
            .iter()
            .map(|&word| word.to_owned())
            .collect::<Vec<_>>()
    };
    for (words, back) in [
        (urf(&["V1.4", "W8", "DM1"]), Some(SheetBack::Normal)),
        (urf(&["DM2", "RS300"]), Some(SheetBack::Flipped)),
        (urf(&["DM3"]), Some(SheetBack::Rotated)),
        (urf(&["CP99", "DM4"]), Some(SheetBack::ManualTumble)),
        (urf(&["W8", "RS600"]), None),
    ] {
        assert_eq!(SheetBack::of_apple(&words), back, "{words:?}");
    }
}
