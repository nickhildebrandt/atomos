// SPDX-License-Identifier: GPL-3.0-or-later

//! A scanned page's pixels: PNG in each of its colour types and depths and
//! JPEG in grey and colour decoded to eight-bit grey or RGB, a page beyond
//! the bound refused by its header before its pixels, a page its decoder
//! refuses said to be corrupt -- and the page turned, cropped and reduced,
//! each held to what it must keep.

#[expect(
    dead_code,
    reason = "the pages the other test targets make, which this one does not need"
)]
mod common {
    pub(crate) mod pages;
}

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_document_scanner_model::pixels::{
    self, Colour, Format, Header, MAXIMUM_PIXELS, Pixels, Rectangle, Rotation, Undecodable,
};
use proptest::prelude::{Strategy, any, prop, prop_assert, prop_assert_eq, proptest};

use common::pages::{GREY_JPEG, RGB_JPEG, pattern, png, png_of};

/// A grey page of `samples`, `width` wide.
fn grey(width: u32, samples: &[u8]) -> Pixels {
    let count = u32::try_from(samples.len()).expect("a count");
    Pixels {
        width,
        height: count / width,
        colour: Colour::Grey,
        samples: samples.to_vec(),
    }
}

/// A chunk of a PNG: its length, its type, its data and their CRC.
fn chunk(kind: [u8; 4], data: &[u8]) -> Vec<u8> {
    let mut bytes = u32::try_from(data.len())
        .expect("a length")
        .to_be_bytes()
        .to_vec();
    bytes.extend_from_slice(&kind);
    bytes.extend_from_slice(data);
    // The CRC of the type and the data, the length left out.
    let crc = atomos_crc::IEEE.checksum(&bytes[4..]);
    bytes.extend_from_slice(&crc.to_be_bytes());
    bytes
}

/// A PNG that says it is `width` by `height` grey pixels, its data a
/// stream of nothing.
fn png_saying(width: u32, height: u32) -> Vec<u8> {
    let mut header = width.to_be_bytes().to_vec();
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[8, 0, 0, 0, 0]);
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    bytes.extend(chunk(*b"IHDR", &header));
    bytes.extend(chunk(
        *b"IDAT",
        &[0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01],
    ));
    bytes.extend(chunk(*b"IEND", &[]));
    bytes
}

/// `jpeg` saying it is `width` by `height` in its start of frame.
fn jpeg_saying(jpeg: &[u8], width: u16, height: u16) -> Vec<u8> {
    let frame = jpeg
        .windows(2)
        .position(|marker| marker == [0xff, 0xc0])
        .expect("a baseline start of frame");
    let mut bytes = jpeg.to_vec();
    bytes[frame + 5..frame + 7].copy_from_slice(&height.to_be_bytes());
    bytes[frame + 7..frame + 9].copy_from_slice(&width.to_be_bytes());
    bytes
}

#[test]
fn the_formats_are_named_by_their_media_types() {
    assert_eq!(Format::of("image/png"), Some(Format::Png));
    assert_eq!(Format::of("image/jpeg"), Some(Format::Jpeg));
    assert_eq!(Format::of("image/tiff"), None);
    assert_eq!(Format::Png.word(), "PNG");
    assert_eq!(Format::Jpeg.word(), "JPEG");
    assert_eq!(Colour::Grey.samples(), 1);
    assert_eq!(Colour::Rgb.samples(), 3);
}

#[test]
fn a_png_of_every_colour_type_is_decoded_to_eight_bit_grey_or_rgb() {
    let size = (2, 1);
    let eight = png::BitDepth::Eight;
    let cases: [(Vec<u8>, Colour, Vec<u8>); 7] = [
        (
            png_of(size, (png::ColorType::Grayscale, eight), None, &[10, 20]),
            Colour::Grey,
            vec![10, 20],
        ),
        (
            png_of(
                size,
                (png::ColorType::GrayscaleAlpha, eight),
                None,
                &[10, 255, 20, 0],
            ),
            Colour::Grey,
            vec![10, 20],
        ),
        (
            png_of(
                size,
                (png::ColorType::Rgb, eight),
                None,
                &[1, 2, 3, 4, 5, 6],
            ),
            Colour::Rgb,
            vec![1, 2, 3, 4, 5, 6],
        ),
        (
            png_of(
                size,
                (png::ColorType::Rgba, eight),
                None,
                &[1, 2, 3, 255, 4, 5, 6, 0],
            ),
            Colour::Rgb,
            vec![1, 2, 3, 4, 5, 6],
        ),
        (
            png_of(
                size,
                (png::ColorType::Indexed, eight),
                Some(&[9, 8, 7, 6, 5, 4]),
                &[1, 0],
            ),
            Colour::Rgb,
            vec![6, 5, 4, 9, 8, 7],
        ),
        // Sixteen bits cut to their high eight.
        (
            png_of(
                size,
                (png::ColorType::Grayscale, png::BitDepth::Sixteen),
                None,
                &[0x12, 0x34, 0xab, 0xcd],
            ),
            Colour::Grey,
            vec![0x12, 0xab],
        ),
        // A bit a pixel expanded to a byte, the row's padding dropped.
        (
            png_of(
                (3, 2),
                (png::ColorType::Grayscale, png::BitDepth::One),
                None,
                &[0b1010_0000, 0b0100_0000],
            ),
            Colour::Grey,
            vec![255, 0, 255, 0, 255, 0],
        ),
    ];
    for (bytes, colour, samples) in cases {
        let header = pixels::header("image/png", &bytes)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(header.colour, colour);
        let decoded = pixels::decode("image/png", &bytes)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            (decoded.width, decoded.height),
            (header.width, header.height)
        );
        assert_eq!(decoded.colour, colour);
        assert_eq!(decoded.samples, samples);
    }
}

#[test]
fn a_jpeg_in_grey_and_in_colour_is_decoded_as_it_was_drawn() {
    let header = pixels::header("image/jpeg", GREY_JPEG)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        header,
        Header {
            width: 16,
            height: 8,
            colour: Colour::Grey
        }
    );
    let decoded = pixels::decode("image/jpeg", GREY_JPEG)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(decoded.samples.len(), 16 * 8);
    // The gradient make-fixtures.sh draws, within JPEG's loss.
    for y in 0..8_u32 {
        for x in 0..16_u32 {
            let drawn = i32::try_from(x * 16 + y * 2).expect("a sample");
            let index = usize::try_from(y * 16 + x).expect("an index");
            let read = i32::from(decoded.samples[index]);
            assert!((read - drawn).abs() <= 8, "({x}, {y}): {read} for {drawn}");
        }
    }
    let decoded = pixels::decode("image/jpeg", RGB_JPEG)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!((decoded.width, decoded.height), (16, 8));
    assert_eq!(decoded.colour, Colour::Rgb);
    assert_eq!(decoded.samples.len(), 16 * 8 * 3);
    let blue: Vec<u8> = decoded
        .samples
        .as_chunks::<3>()
        .0
        .iter()
        .map(|pixel| pixel[2])
        .collect();
    // Its chroma halved across, as cjpeg keeps it.
    assert!(
        blue.iter().all(|sample| sample.abs_diff(128) <= 20),
        "{blue:?}"
    );
    let mean = blue.iter().map(|sample| u32::from(*sample)).sum::<u32>() / 128;
    assert!(mean.abs_diff(128) <= 4, "{mean}");
}

#[test]
fn a_page_in_a_format_the_app_does_not_decode_is_refused_by_its_media_type() {
    let refused = Some(Undecodable::Format {
        media: "image/tiff".to_owned(),
    });
    assert_eq!(pixels::header("image/tiff", b"II*\0").err(), refused);
    assert_eq!(pixels::decode("image/tiff", b"II*\0").err(), refused);
}

#[test]
fn a_page_beyond_the_bound_is_refused_by_its_header() {
    let too_large = Undecodable::TooLarge {
        width: 20_000,
        height: 20_000,
    };
    const { assert!(20_000 * 20_000 > MAXIMUM_PIXELS) };
    let png = png_saying(20_000, 20_000);
    assert_eq!(pixels::header("image/png", &png), Err(too_large.clone()));
    assert_eq!(pixels::decode("image/png", &png), Err(too_large.clone()));
    let jpeg = jpeg_saying(GREY_JPEG, 20_000, 20_000);
    assert_eq!(pixels::header("image/jpeg", &jpeg), Err(too_large.clone()));
    assert_eq!(pixels::decode("image/jpeg", &jpeg), Err(too_large));
    // At the bound, a page is taken.
    let at = png_saying(16_384, 16_384);
    assert_eq!(
        pixels::header("image/png", &at).map(|header| (header.width, header.height)),
        Ok((16_384, 16_384))
    );
}

#[test]
fn a_page_its_decoder_refuses_is_corrupt() {
    for (media, bytes, format) in [
        ("image/png", b"not a png".to_vec(), Format::Png),
        ("image/jpeg", b"not a jpeg".to_vec(), Format::Jpeg),
        // A JPEG of no lines, which no later marker gives it.
        ("image/jpeg", jpeg_saying(GREY_JPEG, 16, 0), Format::Jpeg),
    ] {
        assert_eq!(
            pixels::header(media, &bytes),
            Err(Undecodable::Corrupt(format))
        );
        assert_eq!(
            pixels::decode(media, &bytes),
            Err(Undecodable::Corrupt(format))
        );
    }
    // Headers whole, pixels cut short: the header reads, the page does not.
    let png = png_saying(4, 4);
    assert!(pixels::header("image/png", &png).is_ok());
    assert_eq!(
        pixels::decode("image/png", &png),
        Err(Undecodable::Corrupt(Format::Png))
    );
    let scan = GREY_JPEG
        .windows(2)
        .position(|marker| marker == [0xff, 0xda])
        .expect("a start of scan");
    let cut = &GREY_JPEG[..scan + 12];
    assert!(pixels::header("image/jpeg", cut).is_ok());
    assert_eq!(
        pixels::decode("image/jpeg", cut),
        Err(Undecodable::Corrupt(Format::Jpeg))
    );
}

/// An indexed PNG of 4 by 4 pixels, every one the palette's first entry,
/// whose palette chunk holds `palette`, framed whole.
fn indexed_with(palette: &[u8]) -> Vec<u8> {
    let mut header = 4_u32.to_be_bytes().to_vec();
    header.extend_from_slice(&4_u32.to_be_bytes());
    header.extend_from_slice(&[8, 3, 0, 0, 0]);
    let mut stream = Encoder::new(Encoding::Zlib(6), Vec::new()).expect("an encoder");
    // Four rows, each unfiltered and four indices of nought.
    std::io::Write::write_all(&mut stream, &[0; 20]).expect("a stream in memory");
    let stream = stream.finish().expect("a stream in memory");
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    bytes.extend(chunk(*b"IHDR", &header));
    bytes.extend(chunk(*b"PLTE", palette));
    bytes.extend(chunk(*b"IDAT", &stream));
    bytes.extend(chunk(*b"IEND", &[]));
    bytes
}

#[test]
fn a_palette_of_broken_or_too_many_entries_is_refused_as_corrupt() {
    // Boundary values of PNG's palette (W3C PNG third edition, 11.2.3): a
    // length a multiple of three of 1 to 256 entries is a palette, and
    // decodes; 11 bytes, 4 bytes and 257 entries are none, and are refused,
    // never a panic -- the first two by the model's guard, on which png
    // 0.18.1 panics (the decode helper's fuzzing found it), the third by
    // png's own bound on the chunk's length.
    for entries in [1, 256] {
        let page = indexed_with(&vec![200; entries * 3]);
        let decoded = pixels::decode("image/png", &page).expect("a palette decodes");
        assert_eq!(decoded.samples, vec![200; 4 * 4 * 3]);
    }
    for palette in [vec![255_u8; 11], vec![255_u8; 4], vec![255_u8; 257 * 3]] {
        let page = indexed_with(&palette);
        assert_eq!(
            pixels::header("image/png", &page),
            Err(Undecodable::Corrupt(Format::Png)),
            "a palette of {} bytes",
            palette.len()
        );
        assert_eq!(
            pixels::decode("image/png", &page),
            Err(Undecodable::Corrupt(Format::Png)),
            "a palette of {} bytes",
            palette.len()
        );
    }
}

#[test]
fn an_undecodable_page_says_why() {
    assert_eq!(
        Undecodable::Format {
            media: "image/tiff".to_owned()
        }
        .to_string(),
        "a page in image/tiff cannot be shown"
    );
    assert_eq!(
        Undecodable::TooLarge {
            width: 1,
            height: 2
        }
        .to_string(),
        "a page of 1 by 2 pixels is larger than the app takes"
    );
    assert_eq!(
        Undecodable::Corrupt(Format::Jpeg).to_string(),
        "a page's JPEG could not be decoded"
    );
}

#[test]
fn a_rotation_turns_a_quarter_at_a_time() {
    assert_eq!(Rotation::default(), Rotation::Upright);
    let turns = [
        Rotation::Upright,
        Rotation::Right,
        Rotation::Half,
        Rotation::Left,
    ];
    for (index, rotation) in turns.iter().enumerate() {
        assert_eq!(rotation.right(), turns[(index + 1) % 4]);
        assert_eq!(rotation.left(), turns[(index + 3) % 4]);
        assert_eq!(
            rotation.degrees(),
            90 * u32::try_from(index).expect("a turn")
        );
        assert_eq!(rotation.sideways(), index % 2 == 1);
    }
}

#[test]
fn a_page_is_turned_each_way_pixel_by_pixel() {
    // 1 2 3
    // 4 5 6
    let page = grey(3, &[1, 2, 3, 4, 5, 6]);
    assert_eq!(page.rotated(Rotation::Upright), page);
    assert_eq!(page.rotated(Rotation::Right), grey(2, &[4, 1, 5, 2, 6, 3]));
    assert_eq!(page.rotated(Rotation::Half), grey(3, &[6, 5, 4, 3, 2, 1]));
    assert_eq!(page.rotated(Rotation::Left), grey(2, &[3, 6, 2, 5, 1, 4]));
    let colour = Pixels {
        width: 2,
        height: 1,
        colour: Colour::Rgb,
        samples: vec![1, 2, 3, 4, 5, 6],
    };
    assert_eq!(
        colour.rotated(Rotation::Right),
        Pixels {
            width: 1,
            height: 2,
            colour: Colour::Rgb,
            samples: vec![1, 2, 3, 4, 5, 6],
        }
    );
}

#[test]
fn a_crop_keeps_what_lies_within_the_page_and_none_where_nothing_does() {
    let page = grey(3, &[1, 2, 3, 4, 5, 6]);
    assert_eq!(
        page.cropped(Rectangle {
            x: 1,
            y: 0,
            width: 2,
            height: 2
        }),
        Some(grey(2, &[2, 3, 5, 6]))
    );
    // Clipped to the page.
    assert_eq!(
        page.cropped(Rectangle {
            x: 2,
            y: 1,
            width: u32::MAX,
            height: 9
        }),
        Some(grey(1, &[6]))
    );
    for outside in [
        Rectangle {
            x: 3,
            y: 0,
            width: 1,
            height: 1,
        },
        Rectangle {
            x: 0,
            y: 2,
            width: 1,
            height: 1,
        },
        Rectangle {
            x: 0,
            y: 0,
            width: 0,
            height: 1,
        },
    ] {
        assert_eq!(page.cropped(outside), None, "{outside:?}");
    }
    let colour = pattern(4, 3, Colour::Rgb);
    let kept = colour
        .cropped(Rectangle {
            x: 1,
            y: 1,
            width: 2,
            height: 1,
        })
        .expect("within");
    assert_eq!(kept.samples, colour.samples[15..21].to_vec());
}

#[test]
fn a_page_is_reduced_to_the_mean_of_what_each_pixel_covers() {
    let page = grey(4, &[10, 20, 30, 40, 50, 60, 70, 80]);
    assert_eq!(page.reduced(2), grey(2, &[35, 55]));
    // Rounded to the nearest.
    assert_eq!(grey(2, &[1, 2]).reduced(1), grey(1, &[2]));
    // A page that fits, or a bound of nothing, is the page as it is.
    assert_eq!(page.reduced(4), page);
    assert_eq!(page.reduced(0), page);
    let colour = Pixels {
        width: 2,
        height: 1,
        colour: Colour::Rgb,
        samples: vec![0, 100, 200, 10, 110, 210],
    };
    assert_eq!(
        colour.reduced(1),
        Pixels {
            width: 1,
            height: 1,
            colour: Colour::Rgb,
            samples: vec![5, 105, 205],
        }
    );
}

#[test]
fn a_page_as_rgb_repeats_a_grey_sample_three_times() {
    assert_eq!(grey(2, &[7, 9]).rgb(), vec![7, 7, 7, 9, 9, 9]);
    let colour = pattern(2, 2, Colour::Rgb);
    assert_eq!(colour.rgb(), colour.samples);
}

/// Pixels of any size up to `most` a side, of any samples.
fn any_pixels(most: u32) -> impl Strategy<Value = Pixels> {
    (
        1..=most,
        1..=most,
        prop::sample::select(vec![Colour::Grey, Colour::Rgb]),
    )
        .prop_flat_map(|(width, height, colour)| {
            let length = usize::try_from(width * height).expect("a length") * colour.samples();
            prop::collection::vec(any::<u8>(), length).prop_map(move |samples| Pixels {
                width,
                height,
                colour,
                samples,
            })
        })
}

/// A rotation.
fn any_rotation() -> impl Strategy<Value = Rotation> {
    prop::sample::select(vec![
        Rotation::Upright,
        Rotation::Right,
        Rotation::Half,
        Rotation::Left,
    ])
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn four_turns_the_same_way_leave_a_page_as_it_was(page in any_pixels(12), rotation in any_rotation()) {
        let turned = page
            .rotated(rotation)
            .rotated(rotation)
            .rotated(rotation)
            .rotated(rotation);
        prop_assert_eq!(&turned, &page);
        prop_assert_eq!(page.rotated(Rotation::Right).rotated(Rotation::Left), page.clone());
        prop_assert_eq!(
            page.rotated(Rotation::Right).rotated(Rotation::Right),
            page.rotated(Rotation::Half)
        );
        let once = page.rotated(rotation);
        let sides = if rotation.sideways() {
            (page.height, page.width)
        } else {
            (page.width, page.height)
        };
        prop_assert_eq!((once.width, once.height), sides);
        let mut before = page.samples.clone();
        let mut after = once.samples.clone();
        before.sort_unstable();
        after.sort_unstable();
        prop_assert_eq!(before, after);
    }

    #[test]
    fn a_reduced_page_never_exceeds_its_bound_and_a_constant_page_stays_constant(
        (width, height) in (1..=64_u32, 1..=64_u32),
        colour in prop::sample::select(vec![Colour::Grey, Colour::Rgb]),
        value in any::<u8>(),
        longest in 1..=80_u32,
    ) {
        let length = usize::try_from(width * height).expect("a length") * colour.samples();
        let page = Pixels { width, height, colour, samples: vec![value; length] };
        let reduced = page.reduced(longest);
        prop_assert!(reduced.width >= 1 && reduced.height >= 1);
        if width.max(height) > longest {
            prop_assert!(reduced.width.max(reduced.height) <= longest);
        } else {
            prop_assert_eq!(&reduced, &page);
        }
        prop_assert_eq!(reduced.colour, colour);
        prop_assert_eq!(
            reduced.samples.len(),
            usize::try_from(reduced.width * reduced.height).expect("a length") * colour.samples()
        );
        prop_assert!(reduced.samples.iter().all(|sample| *sample == value));
    }

    #[test]
    fn a_crop_is_the_pixels_of_the_rectangle_clipped_to_the_page(
        page in any_pixels(10),
        (x, y, width, height) in (0..12_u32, 0..12_u32, 0..12_u32, 0..12_u32),
    ) {
        let cropped = page.cropped(Rectangle { x, y, width, height });
        let right = (x + width).min(page.width);
        let bottom = (y + height).min(page.height);
        if x >= right || y >= bottom {
            prop_assert_eq!(cropped, None);
        } else {
            let cropped = cropped.expect("within");
            prop_assert_eq!((cropped.width, cropped.height), (right - x, bottom - y));
            let samples = page.colour.samples();
            let stride = usize::try_from(page.width).expect("a width") * samples;
            let mut expected = Vec::new();
            for row in y..bottom {
                let start = usize::try_from(row).expect("a row") * stride
                    + usize::try_from(x).expect("a column") * samples;
                let end = start + usize::try_from(right - x).expect("a width") * samples;
                expected.extend_from_slice(&page.samples[start..end]);
            }
            prop_assert_eq!(cropped.samples, expected);
        }
    }

    #[test]
    fn a_png_written_of_any_pixels_decodes_to_them(page in any_pixels(20)) {
        let decoded = pixels::decode("image/png", &png(&page));
        prop_assert_eq!(decoded, Ok(page));
    }
}
