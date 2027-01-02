// SPDX-License-Identifier: GPL-3.0-or-later

//! A scanned page's pixels: the decode helper's frame in each of its
//! memory formats kept as eight-bit grey or RGB, a page in a format the app
//! does not take refused before a helper starts, the helper's refusal kept
//! and said -- and the page turned, cropped and reduced, each held to what
//! it must keep. The helper's decoding of real pages is held by its own
//! tests (`atomos-picture-loader`'s `tests/scanned.rs`).

#[expect(
    dead_code,
    reason = "the pages the other test targets make, which this one does not need"
)]
mod common {
    pub(crate) mod pages;
}

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use atomos_document_scanner_model::pixels::{
    self, Colour, Decoder, Format, Header, Helper, Pixels, Rectangle, Rotation, Undecodable,
};
use atomos_picture::client;
use atomos_picture::protocol::{self, Refusal, Sides};
use atomos_raster::{Alpha, Channels, CodePoints, Layout, Region, Sample};
use proptest::prelude::{Strategy, any, prop, prop_assert, prop_assert_eq, prop_assume, proptest};

use common::pages::pattern;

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

/// How a frame's pixels lie: its channels, interleaved, and its samples.
type Memory = (Channels, Sample);

/// Grey at eight bits.
const G8: Memory = (Channels::Grey, Sample::U8);
/// Grey and alpha at eight bits.
const G8A8: Memory = (Channels::GreyAlpha, Sample::U8);
/// RGB at eight bits.
const R8G8B8: Memory = (Channels::Rgb, Sample::U8);
/// RGBA at eight bits.
const R8G8B8A8: Memory = (Channels::Rgba, Sample::U8);
/// Grey at sixteen bits.
const G16: Memory = (Channels::Grey, Sample::U16_WHOLE);
/// Grey and alpha at sixteen bits.
const G16A16: Memory = (Channels::GreyAlpha, Sample::U16_WHOLE);
/// RGB at sixteen bits.
const R16G16B16: Memory = (Channels::Rgb, Sample::U16_WHOLE);
/// RGBA at sixteen bits.
const R16G16B16A16: Memory = (Channels::Rgba, Sample::U16_WHOLE);
/// Every way a finished frame's pixels lie.
const ALL: [Memory; 8] = [
    G8,
    G8A8,
    R8G8B8,
    R8G8B8A8,
    G16,
    G16A16,
    R16G16B16,
    R16G16B16A16,
];

/// The bytes of a pixel laid as `memory` says.
fn pixel_bytes((channels, sample): Memory) -> usize {
    channels.count() * sample.bytes()
}

/// The header of a PNG frame of `width` by `height` in `memory`, as the
/// helper answers a whole page in sRGB.
fn frame_header(width: u32, height: u32, (channels, sample): Memory) -> protocol::Header {
    protocol::Header {
        format: protocol::Format::Png,
        stored_width: width,
        stored_height: height,
        region: Region::whole(width, height),
        reduction: 1,
        width,
        height,
        layout: Layout::Interleaved(channels),
        sample,
        alpha: if channels.alpha().is_some() {
            Alpha::Straight
        } else {
            Alpha::None
        },
        colour: CodePoints::SRGB,
        more_images: false,
        dropped: None,
    }
}

/// The frame of `pixels` in `memory`, as the helper lays it out: each
/// sample of the page widened to sixteen bits little-endian where `memory`
/// holds sixteen, its low byte `low`; grey spread to red, green and blue
/// where `memory` holds colour; an alpha of `alpha` after each pixel where
/// `memory` holds one.
fn frame_of(pixels: &Pixels, memory: Memory, low: u8, alpha: u8) -> Vec<u8> {
    let colour = if memory.0.grey() { 1 } else { 3 };
    let wide = memory.1.bytes();
    let alphas = pixel_bytes(memory) / wide - colour;
    let mut frame = Vec::new();
    for each in pixels.samples.chunks_exact(pixels.colour.samples()) {
        let samples: Vec<u8> = if colour == 1 {
            each.to_vec()
        } else {
            each.iter().copied().cycle().take(3).collect()
        };
        for sample in samples.iter().chain(std::iter::repeat_n(&alpha, alphas)) {
            if wide == 2 {
                frame.push(low);
            }
            frame.push(*sample);
        }
    }
    frame
}

/// Verifies: a page's format is named by its media type, by its word, and
/// by the decode helper's name of the same format, and a colour by its
/// samples a pixel (decision 0246). Technique: equivalence classes, every
/// format and colour and a media type outside the two the app takes.
/// Oracle: the media types of RFC 2046's registry and the protocol's own
/// formats.
#[test]
fn the_formats_are_named_by_their_media_types() {
    assert_eq!(Format::of("image/png"), Some(Format::Png));
    assert_eq!(Format::of("image/jpeg"), Some(Format::Jpeg));
    assert_eq!(Format::of("image/tiff"), None);
    assert_eq!(Format::Png.word(), "PNG");
    assert_eq!(Format::Jpeg.word(), "JPEG");
    assert_eq!(Format::Png.picture(), protocol::Format::Png);
    assert_eq!(Format::Jpeg.picture(), protocol::Format::Jpeg);
    assert_eq!(Colour::Grey.samples(), 1);
    assert_eq!(Colour::Rgb.samples(), 3);
}

/// Verifies: the decode helper's frame in each of its eight memory
/// formats is kept as eight-bit grey or RGB, its alpha dropped and a
/// sixteen-bit sample's most significant byte kept, its header the
/// frame's size and samples, and its rows the frame's height (decision
/// 0246 as amended 2026-12-30). Technique: equivalence classes, every
/// memory format, with opaque and clear alphas and low bytes unlike the
/// high. Oracle: the samples written by hand from the protocol's layout
/// of each format, its sixteen-bit samples little-endian.
#[test]
fn a_frame_of_every_memory_format_is_kept_in_eight_bit_grey_or_rgb() {
    // Two pixels: sixteen-bit samples little-endian, their high byte kept;
    // an alpha, opaque or clear, dropped.
    let cases: [(Memory, &[u8], Colour, &[u8]); 8] = [
        (G8, &[10, 20], Colour::Grey, &[10, 20]),
        (G8A8, &[10, 255, 20, 0], Colour::Grey, &[10, 20]),
        (
            R8G8B8,
            &[1, 2, 3, 4, 5, 6],
            Colour::Rgb,
            &[1, 2, 3, 4, 5, 6],
        ),
        (
            R8G8B8A8,
            &[1, 2, 3, 255, 4, 5, 6, 0],
            Colour::Rgb,
            &[1, 2, 3, 4, 5, 6],
        ),
        (G16, &[0x34, 0x12, 0xcd, 0xab], Colour::Grey, &[0x12, 0xab]),
        (
            G16A16,
            &[0x34, 0x12, 0xff, 0xff, 0xcd, 0xab, 0, 0],
            Colour::Grey,
            &[0x12, 0xab],
        ),
        (
            R16G16B16,
            &[0, 1, 0, 2, 0, 3, 0xff, 4, 0xff, 5, 0xff, 6],
            Colour::Rgb,
            &[1, 2, 3, 4, 5, 6],
        ),
        (
            R16G16B16A16,
            &[0, 1, 0, 2, 0, 3, 9, 9, 0xff, 4, 0xff, 5, 0xff, 6, 0, 0],
            Colour::Rgb,
            &[1, 2, 3, 4, 5, 6],
        ),
    ];
    for (memory, frame, colour, samples) in cases {
        let kept = Pixels::of_frame(&frame_header(2, 1, memory), frame);
        assert_eq!(
            kept,
            Pixels {
                width: 2,
                height: 1,
                colour,
                samples: samples.to_vec()
            },
            "{memory:?}"
        );
        assert_eq!(
            kept.header(),
            Header {
                width: 2,
                height: 1,
                colour
            }
        );
    }
    // Rows past the frame's height are left out.
    let kept = Pixels::of_frame(&frame_header(2, 1, G8), &[1, 2, 3, 4]);
    assert_eq!(kept.samples, [1, 2]);
}

/// Verifies: each way a page fails to decode is said as a sentence naming
/// the page's format and, for a refusal, the helper's reason, and a
/// failed helper says its cause under it (decision 0246, section 5d rule
/// 39). Technique: equivalence classes, one of each kind of
/// `Undecodable`. Oracle: the sentences written out in full.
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
        Undecodable::Refused {
            format: Format::Png,
            refusal: Refusal::SideTooLong(Sides {
                width: 70_000,
                height: 10
            })
        }
        .to_string(),
        "a page's PNG could not be decoded: the picture declares a side longer than the helper decodes"
    );
    assert_eq!(
        Undecodable::Refused {
            format: Format::Jpeg,
            refusal: Refusal::Corrupt
        }
        .to_string(),
        "a page's JPEG could not be decoded: the decoder refused the picture"
    );
    assert_eq!(
        Undecodable::Mislabelled {
            format: Format::Jpeg
        }
        .to_string(),
        "a page named JPEG holds a picture of another format"
    );
    let failed = Undecodable::Helper {
        format: Format::Png,
        source: Arc::new(client::Error::Memory(io::Error::other(
            "the memory is gone",
        ))),
    };
    assert_eq!(failed.to_string(), "a page's PNG could not be decoded");
    assert_eq!(
        atomos_error::said(&failed),
        "a page's PNG could not be decoded: the frame's memory could not be made or checked: the memory is gone"
    );
}

/// Verifies: the client's refusal is kept with its reason and sides, and
/// every other failure of the client is kept as the helper's, with the
/// client's error as its source, and said to be the helper's failure
/// rather than a judgement of the page (decision 0246 as amended
/// 2026-12-30). Technique: equivalence classes, refusals of each bound and
/// a corrupt page, and a frame's memory that could not be made. Oracle: the refusal and
/// the error handed in.
#[test]
fn a_refusal_of_the_helper_is_kept_and_any_other_failure_is_the_helper_s() {
    for refusal in [
        Refusal::Corrupt,
        Refusal::TooLarge,
        Refusal::TooManyPixels(None),
        Refusal::SideTooLong(Sides {
            width: 70_000,
            height: 10,
        }),
    ] {
        let said = Undecodable::of_client(Format::Jpeg, client::Error::Refused { refusal });
        assert!(
            matches!(said, Undecodable::Refused { format: Format::Jpeg, refusal: kept } if kept == refusal),
            "{said:?}"
        );
        assert!(!said.helper_failed());
    }
    let said = Undecodable::of_client(
        Format::Png,
        client::Error::Memory(io::Error::other("no memory")),
    );
    assert!(
        matches!(&said, Undecodable::Helper { format: Format::Png, source } if matches!(**source, client::Error::Memory(_))),
        "{said:?}"
    );
    assert!(said.helper_failed());
}

/// Verifies: the program's decoder is the decode helper at the path an
/// image installs it, given a frame the processor time the helper allows
/// itself, as the protocol names it once (decisions 0246, 0247 section 9
/// and 0264). Technique: a single fixed case. Oracle:
/// `atomos_picture::client::PROGRAM` and `protocol::PROCESSOR_SECONDS`.
#[test]
fn the_helper_is_the_one_an_image_installs_given_its_answer_s_time() {
    let processor = Duration::from_secs(protocol::PROCESSOR_SECONDS);
    assert_eq!(
        Helper::installed(),
        Helper::new(Path::new(client::PROGRAM), processor)
    );
    assert_eq!(Helper::ANSWER, processor);
}

/// Verifies: a page in a media type outside PNG and JPEG is said by its
/// media type before any helper starts, and a PNG is handed to a helper,
/// whose failure to start is said as the helper's (decision 0246 as
/// amended 2026-12-30). Technique: error guessing, a helper at a path
/// that is empty, asked a TIFF and a PNG. Oracle: the media type asked,
/// and the helper's failure only where a helper was started.
#[test]
fn a_page_in_a_format_the_app_does_not_decode_is_refused_before_a_helper_starts() {
    // No program at this path: a helper started would fail, a page refused
    // by its media type never starts one.
    let missing = Helper::new(
        Path::new("/nonexistent/atomos-picture-loader"),
        Helper::ANSWER,
    );
    let refused = missing.decoded("image/tiff", b"II*\0");
    assert!(
        matches!(&refused, Err(Undecodable::Format { media }) if media == "image/tiff"),
        "{refused:?}"
    );
    let failed = missing.decoded("image/png", b"\x89PNG");
    assert!(
        matches!(
            &failed,
            Err(Undecodable::Helper {
                format: Format::Png,
                ..
            })
        ),
        "{failed:?}"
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

    /// Verifies: any page laid out as the helper lays out a frame, in any
    /// memory format that holds its colour, is kept as the page again
    /// (decision 0246 as amended 2026-12-30). Technique: property-based,
    /// pages of any size and colour in every memory format, with any low byte
    /// and any alpha. Oracle: the page itself, as RGB where the frame holds
    /// colour.
    #[test]
    fn a_frame_of_any_page_in_any_memory_format_keeps_the_page(
        page in any_pixels(12),
        memory in prop::sample::select(ALL.to_vec()),
        low in any::<u8>(),
        alpha in any::<u8>(),
    ) {
        // A colour page in grey memory is none the helper answers.
        prop_assume!(page.colour == Colour::Grey || !memory.0.grey());
        let kept = Pixels::of_frame(
            &frame_header(page.width, page.height, memory),
            &frame_of(&page, memory, low, alpha),
        );
        if memory.0.grey() {
            prop_assert_eq!(kept, page);
        } else {
            prop_assert_eq!(kept.colour, Colour::Rgb);
            prop_assert_eq!(kept.samples, page.rgb());
        }
    }
}

/// Verifies: the coordinator's ruling of 2026-12-31 on the interdiff
/// review's decision 1: the resolution a page refused for its size is told
/// to be scanned at is lower than it was scanned at and one at which the
/// page is taken whatever its colour depth and profile -- its pixels at
/// sixteen bytes each, RGBA at sixteen bits converted beside, within 768
/// MiB, its longer side within `LONGEST_SIDE` -- and the highest such; at
/// least one. Technique: boundary value analysis: A4 at 1200 dpi (9,921 by
/// 14,031), whose bound is its pixels, a strip of 70,000 by 10 at 300 dpi,
/// whose bound is its side, and the largest picture at 1 dpi. Oracle: the
/// arithmetic written here: at 721 dpi the page is 5,960 by 8,430 pixels,
/// 50,242,800 of them, 803,884,800 bytes at sixteen, within 805,306,368,
/// and the count at 722, 1,161,016,660,983,744 against 1,159,641,169,920,000
/// (both times 1200 squared), past it; at 280 dpi the strip's side is
/// 65,333, at 281 65,566.
#[test]
fn a_page_too_large_is_told_a_resolution_it_is_taken_at() {
    let side = |width, height| Sides { width, height };
    assert_eq!(pixels::fitting(side(9_921, 14_031), 1_200), 721);
    let held = |at: u64| 9_921 * 14_031 * at * at * 16;
    let bound = (u64::from(pixels::MOST_MEBIBYTES.get()) << 20) * 1_200 * 1_200;
    assert!(held(721) <= bound && held(722) > bound);
    assert_eq!(pixels::fitting(side(70_000, 10), 300), 280);
    let longer = |at: u32| 70_000 * at;
    assert!(longer(280) <= 65_535 * 300);
    assert!(longer(281) > 65_535 * 300);
    assert_eq!(pixels::fitting(side(65_535, 65_535), 1), 1);
}
