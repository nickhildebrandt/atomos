// SPDX-License-Identifier: Apache-2.0

//! `DCTDecode` (ISO 32000-2 section 7.4.8) through the syntax and the
//! crate's codec, as the interpreter decodes an image.
//!
//! The JPEGs are the one JPEG decoder's (`atomos-jpeg`'s
//! `data/pictures/`), written by Pillow 11.1.0 (libjpeg-turbo
//! 6.2's API) from pictures of 8-by-8 blocks of flat colour (its README
//! says how); [`source`] draws the same pictures, and a decode is held to
//! them within the error a JPEG of quality 100 makes of a flat block,
//! [`TOLERANCE`]. What the decoder itself does at every scale, in every
//! output and under every budget is its own tests'; these hold what PDF
//! asks of it: Table 13, the dictionary's size, the size drawn, and the
//! document's budget.

mod common;

use atomos_budget::{Budget, Cancellation, Limits as BudgetLimits, Resource, Stop};
use atomos_pdf_image::{Decoder, FUEL_FLOOR, ImageAttributes};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::filter::{ImageCodec, ImageFilter, ImageRefusal, SampleLayout};
use atomos_pdf_syntax::object::Dictionary;

use common::{context, context_with, decode_inline, image};

/// The bytes of the one JPEG decoder's fixture `name`.
fn jpeg(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../atomos-jpeg/data/pictures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("a fixture")
}

/// The colours of the blocks, in the order the fixtures' writer used.
const COLOURS: [[u8; 3]; 8] = [
    [200, 30, 40],
    [20, 180, 60],
    [30, 40, 210],
    [240, 240, 20],
    [10, 10, 10],
    [250, 250, 250],
    [128, 64, 192],
    [90, 200, 200],
];

/// How far a sample of a flat block of a quality-100 JPEG may lie from the
/// block's colour: the rounding of the colour transform and of the
/// quantisation by ones (ITU-T T.81 A.3.4), for every fixture here.
const TOLERANCE: u8 = 3;

/// The colour of the block that holds pixel (`x`, `y`) of a picture of
/// blocks `size` pixels a side.
fn colour(x: u32, y: u32, size: u32) -> [u8; 3] {
    let index = usize::try_from(x / size + 3 * (y / size)).expect("small");
    COLOURS[index % COLOURS.len()]
}

/// The picture the fixtures were written from, `width` by `height`, in
/// `components` components: RGB as it is, grey by ITU-R BT.601's weights
/// as Pillow converts, CMYK as Pillow converts (C, M, Y the complements of
/// R, G, B; K nought).
fn source(width: u32, height: u32, components: u8) -> Vec<u8> {
    let mut samples = Vec::new();
    for y in 0..height {
        for x in 0..width {
            let [red, green, blue] = colour(x, y, 8);
            match components {
                1 => {
                    let grey = (u32::from(red) * 299
                        + u32::from(green) * 587
                        + u32::from(blue) * 114
                        + 500)
                        / 1000;
                    samples.push(u8::try_from(grey).expect("a byte"));
                }
                3 => samples.extend_from_slice(&[red, green, blue]),
                _ => samples.extend_from_slice(&[255 - red, 255 - green, 255 - blue, 0]),
            }
        }
    }
    samples
}

/// Whether every sample of `decoded` lies within [`TOLERANCE`] of
/// `expected`'s.
fn close(decoded: &[u8], expected: &[u8]) -> bool {
    decoded.len() == expected.len()
        && decoded
            .iter()
            .zip(expected)
            .all(|(decoded, expected)| decoded.abs_diff(*expected) <= TOLERANCE)
}

/// What an image dictionary of `width` by `height` says.
fn jpeg_image(width: u32, height: u32) -> ImageAttributes {
    ImageAttributes {
        width,
        height,
        bits_per_component: Some(8),
        ..ImageAttributes::default()
    }
}

/// Verifies: REQ-PDF-22. Technique: partition. Oracle: specification.
/// The classes of a JPEG's components and transform: YCbCr turned to RGB,
/// baseline and progressive; grey as grey; RGB stored without a transform
/// (an Adobe marker of transform 0); CMYK as its components are stored --
/// Pillow stores them inverted, as Adobe does, under an Adobe marker. Each
/// decoded to the picture it was written from, within a JPEG's rounding.
#[test]
fn a_jpeg_decodes_to_its_picture_in_the_space_its_data_is_in() {
    for (name, components) in [
        ("rgb.jpg", 3),
        ("progressive.jpg", 3),
        ("grey.jpg", 1),
        ("rgb-stored.jpg", 3),
        ("cmyk.jpg", 4),
    ] {
        let (decoded, codes) =
            decode_inline(&context(), "/F /DCT", &jpeg(name), jpeg_image(32, 24), None);
        assert_eq!(codes, [], "{name}");
        let image = image(decoded);
        assert!(image.complete, "{name}");
        assert_eq!(
            image.description.layout,
            SampleLayout {
                width: 32,
                height: 24,
                components,
                bits_per_component: 8,
            },
            "{name}"
        );
        let mut expected = source(32, 24, components);
        if name == "cmyk.jpg" {
            for sample in &mut expected {
                *sample = 255 - *sample;
            }
        }
        assert!(close(&image.samples, &expected), "{name}");
        assert_eq!(image.description.alpha, None);
        assert_eq!(image.description.colour, None);
    }
}

/// Verifies: REQ-PDF-22. Technique: decision-table. Oracle: specification.
/// `/ColorTransform` 0 on a YCbCr JPEG leaves its components as stored:
/// the picture's YCbCr by T.871's equations; 1, or no entry, turns them to
/// RGB (Table 13).
#[test]
fn colour_transform_0_keeps_the_stored_components() {
    let data = jpeg("rgb.jpg");
    let (decoded, _) = decode_inline(
        &context(),
        "/F /DCT /DP << /ColorTransform 0 >>",
        &data,
        jpeg_image(32, 24),
        None,
    );
    let ycbcr: Vec<u8> = source(32, 24, 3)
        .as_chunks::<3>()
        .0
        .iter()
        .flat_map(|rgb| {
            // T.871's equations in millionths, rounded to the nearest.
            let [red, green, blue] = [rgb[0], rgb[1], rgb[2]].map(i64::from);
            let luma = 299_000 * red + 587_000 * green + 114_000 * blue;
            let blue_difference = 128_000_000 - 168_736 * red - 331_264 * green + 500_000 * blue;
            let red_difference = 128_000_000 + 500_000 * red - 418_688 * green - 81_312 * blue;
            [luma, blue_difference, red_difference].map(|value| {
                u8::try_from(((value + 500_000) / 1_000_000).clamp(0, 255)).expect("a byte")
            })
        })
        .collect();
    assert!(close(&image(decoded).samples, &ycbcr));
    let (decoded, _) = decode_inline(
        &context(),
        "/F /DCT /DP << /ColorTransform 1 >>",
        &data,
        jpeg_image(32, 24),
        None,
    );
    assert!(close(&image(decoded).samples, &source(32, 24, 3)));
}

/// Verifies: REQ-PDF-23. Technique: boundary, metamorphic. Oracle: relation.
/// A picture of 64 by 64 drawn at sizes about each scale's: at 8 by 8 and
/// below an eighth, at 9 a quarter, at 16 a quarter, at 17 a half, at 33
/// whole. A block of 8 decoded at a scale is its flat colour, so the
/// reduced picture is the full one taken every `1 / scale` pixels.
#[test]
fn a_picture_drawn_small_decodes_at_the_smallest_scale_that_holds_it() {
    let data = jpeg("rgb-64.jpg");
    for (drawn, side) in [
        (1, 8),
        (8, 8),
        (9, 16),
        (16, 16),
        (17, 32),
        (32, 32),
        (33, 64),
    ] {
        let (decoded, codes) = decode_inline(
            &context(),
            "/F /DCT",
            &data,
            jpeg_image(64, 64),
            Some((drawn, drawn)),
        );
        assert_eq!(codes, []);
        let image = image(decoded);
        assert_eq!(
            (
                image.description.layout.width,
                image.description.layout.height
            ),
            (side, side),
            "drawn at {drawn}"
        );
        let step = 64 / side;
        let mut expected = Vec::new();
        for y in 0..side {
            for x in 0..side {
                expected.extend_from_slice(&colour(x * step, y * step, 8));
            }
        }
        assert!(close(&image.samples, &expected), "drawn at {drawn}");
    }
    // One side drawn larger than a scale holds decides it whole.
    let (decoded, _) = decode_inline(
        &context(),
        "/F /DCT",
        &data,
        jpeg_image(64, 64),
        Some((4, 40)),
    );
    assert_eq!(image(decoded).description.layout.width, 64);
}

/// Verifies: REQ-PDF-22. Technique: partition. Oracle: specification.
/// A frame larger than the image dictionary says is read at the
/// dictionary's size, as hayro and pdf.js read it; one smaller, or a
/// dictionary that says no size, leaves the frame as it is.
#[test]
fn a_frame_larger_than_its_image_is_read_at_the_image_s_size() {
    let data = jpeg("rgb.jpg");
    for (said, decoded_size) in [
        ((16, 16), (16, 16)),
        ((64, 48), (32, 24)),
        ((0, 0), (32, 24)),
    ] {
        let (decoded, codes) = decode_inline(
            &context(),
            "/F /DCT",
            &data,
            jpeg_image(said.0, said.1),
            None,
        );
        assert_eq!(codes, []);
        let layout = image(decoded).description.layout;
        assert_eq!((layout.width, layout.height), decoded_size, "said {said:?}");
    }

    // Fill bytes before the frame's marker (T.81 B.1.1.2) are read past
    // to find it.
    let frame = data
        .windows(2)
        .position(|window| window == [0xFF, 0xC0])
        .expect("a baseline frame");
    let filled = [&data[..frame], &[0xFF, 0xFF][..], &data[frame..]].concat();
    let (decoded, codes) = decode_inline(&context(), "/F /DCT", &filled, jpeg_image(16, 16), None);
    assert_eq!(codes, []);
    let layout = image(decoded).description.layout;
    assert_eq!((layout.width, layout.height), (16, 16));
}

/// The bytes a decode of `rgb.jpg` holds while it runs: its output, 32 by
/// 24 by 3, and its rows -- for each of its three components sampled
/// alike 27 rows of its 32 samples, and 8 rows for the upsampler, two
/// bytes each. A sequential JPEG of one scan keeps no coefficients.
const RGB_HELD: u64 = 32 * 24 * 3 + 32 * (27 * 3 + 8) * 2;

/// The bytes the filter holds of `rgb.jpg`'s frame while it is decoded:
/// its samples, a byte each, which buy its work.
const RGB_FRAME: u64 = 32 * 24 * 3;

/// Verifies: REQ-PDF-17. Technique: boundary. Oracle: specification.
/// The filter's decode holds of the budget it is handed what the decoder
/// reserves and the frame's samples it holds while it runs: those bytes,
/// granted, decode the picture and keep the output's alone once it is
/// done; one byte fewer refuses it before the decode as the budget's
/// refusal; and every byte comes back when the image is dropped. Through
/// the syntax, which holds bytes of its own beside the codec's (its list
/// of filters), twice those bytes decode the inline image and every byte
/// comes back, and a byte fewer than the codec's is said as the budget's
/// end.
#[test]
fn a_jpeg_s_working_set_is_reserved_before_it_is_decoded() {
    let data = jpeg("rgb.jpg");
    let document = context();
    let adapter = Decoder::new(&document, jpeg_image(32, 24));
    let exact = Budget::new(BudgetLimits {
        bytes: RGB_HELD + RGB_FRAME,
        work: u64::MAX,
    });
    let decoded = adapter
        .decode(ImageFilter::Dct, &data, &Dictionary::empty(), &exact)
        .expect("decoded");
    assert_eq!(decoded.reservation.bytes(), 32 * 24 * 3);
    assert_eq!(exact.most_held(), RGB_HELD + RGB_FRAME);
    drop(decoded);
    assert_eq!(exact.drawn(Resource::Bytes), 0);

    let short = Budget::new(BudgetLimits {
        bytes: RGB_HELD + RGB_FRAME - 1,
        work: u64::MAX,
    });
    assert!(matches!(
        adapter.decode(ImageFilter::Dct, &data, &Dictionary::empty(), &short),
        Err(ImageRefusal::Stopped(Stop::Exhausted(_)))
    ));

    let context = context_with(BudgetLimits {
        bytes: 2 * (RGB_HELD + RGB_FRAME),
        work: u64::MAX,
    });
    let (decoded, codes) = decode_inline(&context, "/F /DCT", &data, jpeg_image(32, 24), None);
    assert_eq!(codes, []);
    assert_eq!(decoded.reserved(), 32 * 24 * 3);
    drop(decoded);
    assert_eq!(context.budget().drawn(Resource::Bytes), 0);
    let context = context_with(BudgetLimits {
        bytes: RGB_HELD + RGB_FRAME - 1,
        work: u64::MAX,
    });
    let (decoded, codes) = decode_inline(&context, "/F /DCT", &data, jpeg_image(32, 24), None);
    assert!(decoded.is_exhausted());
    assert_eq!(codes, [Code::BudgetExhausted]);
    assert!(decoded.into_image().is_err());
}

/// Verifies: REQ-PDF-17, REQ-PDF-18. Technique: boundary. Oracle:
/// specification. A JPEG of a few hundred bytes whose frame states 65,535
/// by 65,535 samples of three components, drawn at an eighth: the decode's
/// own working set at that scale would fit a budget of a gigabyte, but the
/// frame's samples, which its work is reckoned from, are held first -- 12.9
/// GB -- so it is refused before a row is decoded, no work spent.
#[test]
fn a_frame_stated_larger_than_its_bytes_hold_buys_no_work() {
    let mut data = jpeg("rgb.jpg");
    let frame = data
        .windows(2)
        .position(|window| window == [0xFF, 0xC0])
        .expect("a baseline frame");
    data[frame + 5..frame + 9].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
    let document = context();
    let adapter = Decoder::new(&document, jpeg_image(65_535, 65_535)).drawn_at(8_192, 8_192);
    let budget = Budget::new(BudgetLimits {
        bytes: 1 << 30,
        work: u64::MAX,
    });
    assert!(matches!(
        adapter.decode(ImageFilter::Dct, &data, &Dictionary::empty(), &budget),
        Err(ImageRefusal::Stopped(Stop::Exhausted(_)))
    ));
    assert_eq!(budget.drawn(Resource::Work), 0);
    assert_eq!(budget.drawn(Resource::Bytes), 0);
}

/// Verifies: REQ-PDF-17. Technique: boundary. Oracle: specification.
/// A frame read at the image's size is a copy of the JPEG, whose bytes are
/// reserved beside the decoder's: one byte fewer refuses it.
#[test]
fn the_copy_of_a_frame_read_at_its_image_s_size_is_reserved() {
    let data = jpeg("rgb.jpg");
    let copy = u64::try_from(data.len()).expect("small");
    // The frame read at 16 by 16: its samples held, its output and its
    // rows, 16 samples wide.
    let held = copy + 16 * 16 * 3 + 16 * 16 * 3 + 16 * (27 * 3 + 8) * 2;
    let context = context_with(BudgetLimits {
        bytes: held - 1,
        work: u64::MAX,
    });
    let (decoded, codes) = decode_inline(&context, "/F /DCT", &data, jpeg_image(16, 16), None);
    assert_eq!(codes, [Code::BudgetExhausted]);
    assert!(decoded.is_exhausted());
}

/// Verifies: REQ-PDF-18. Technique: boundary, fault-injection. Oracle:
/// specification. The fuel a document's budget has left decides: enough
/// for the decode's rows of blocks decodes it; none stops it at its first
/// row, said as the budget's stop; a request gone stale stops the codec
/// with the request's stop.
#[test]
fn a_jpeg_s_decode_stops_when_its_fuel_or_its_request_ends() {
    let data = jpeg("rgb.jpg");
    let context = context_with(BudgetLimits {
        bytes: u64::MAX,
        work: FUEL_FLOOR,
    });
    let (decoded, codes) = decode_inline(&context, "/F /DCT", &data, jpeg_image(32, 24), None);
    assert_eq!(codes, []);
    assert!(decoded.is_complete());
    let spent = context.budget().drawn(Resource::Work);
    assert!(spent >= 3, "one unit a row of blocks at least: {spent}");

    let context = context_with(BudgetLimits {
        bytes: u64::MAX,
        work: 0,
    });
    let (decoded, codes) = decode_inline(&context, "/F /DCT", &data, jpeg_image(32, 24), None);
    assert_eq!(codes, [Code::BudgetExhausted]);
    assert!(decoded.is_exhausted());

    let cancellation = Cancellation::new();
    let stale = Budget::new(BudgetLimits::UNLIMITED).with_ticket(cancellation.ticket());
    cancellation.advance();
    let unlimited = common::context();
    let adapter = Decoder::new(&unlimited, jpeg_image(32, 24));
    assert!(matches!(
        adapter.decode(ImageFilter::Dct, &data, &Dictionary::empty(), &stale),
        Err(ImageRefusal::Stopped(Stop::Cancelled(_)))
    ));
}

/// Verifies: REQ-PDF-25. Technique: partition. Oracle: specification.
/// Data that is no JPEG gives no image, said as malformed; a JPEG cut
/// before its frame, one cut inside its frame's header and one cut before
/// its scan give none, said as truncated, no row decoded.
#[test]
fn data_that_is_no_jpeg_gives_no_image() {
    let data = jpeg("rgb.jpg");
    let frame = data
        .windows(2)
        .position(|window| window == [0xFF, 0xC0])
        .expect("a baseline frame");
    let scan = data
        .windows(2)
        .position(|window| window == [0xFF, 0xDA])
        .expect("a scan");
    for (broken, code) in [
        (&b"no jpeg at all"[..], Code::ImageMalformed),
        (&data[..20], Code::ImageTruncated),
        (&data[..frame + 6], Code::ImageTruncated),
        (&data[..scan], Code::ImageTruncated),
    ] {
        let (decoded, codes) =
            decode_inline(&context(), "/F /DCT", broken, jpeg_image(32, 24), None);
        assert_eq!(codes, [code], "{} bytes", broken.len());
        assert!(!decoded.is_complete());
        assert!(decoded.into_image().is_err());
    }
}

/// Verifies: REQ-PDF-22. Technique: partition. Oracle: specification.
/// A four-component JPEG whose Adobe marker says YCCK (transform 2) is
/// turned to CMYK: its Y, Cb and Cr to RGB by T.871's equations and each
/// subtracted from white, K kept (Adobe's YCCK, pdf.js's conversion). The
/// fixture is Pillow's CMYK JPEG with its marker's transform set to 2, so
/// its stored components are read as Y, Cb, Cr and K.
#[test]
fn a_ycck_jpeg_is_turned_to_cmyk() {
    let mut data = jpeg("cmyk.jpg");
    let adobe = data
        .windows(5)
        .position(|window| window == b"Adobe")
        .expect("Pillow's CMYK JPEG carries an Adobe marker");
    // "Adobe", the version (2 bytes), two flag words (4), the transform.
    data[adobe + 11] = 2;
    let (decoded, codes) = decode_inline(&context(), "/F /DCT", &data, jpeg_image(32, 24), None);
    assert_eq!(codes, []);
    let image = image(decoded);
    assert_eq!(image.description.layout.components, 4);
    // Stored: Pillow writes CMYK inverted, so R, G, B and 255.
    let stored: Vec<u8> = source(32, 24, 4)
        .iter()
        .map(|sample| 255 - sample)
        .collect();
    let expected: Vec<u8> = stored
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|ycck| {
            let [luma, blue, red] = [ycck[0], ycck[1], ycck[2]].map(i64::from);
            let rgb = [
                luma * 1_000_000 + 1_402_000 * (red - 128),
                luma * 1_000_000 - 344_136 * (blue - 128) - 714_136 * (red - 128),
                luma * 1_000_000 + 1_772_000 * (blue - 128),
            ];
            let [cyan, magenta, yellow] = rgb.map(|value| {
                u8::try_from(255 - (value / 1_000_000).clamp(0, 255)).expect("a byte")
            });
            [cyan, magenta, yellow, ycck[3]]
        })
        .collect();
    assert!(close(&image.samples, &expected));
}

/// Verifies: REQ-PDF-22. Technique: decision-table. Oracle: specification.
/// An image whose colour space states two components -- a `DeviceN` space
/// of two colourants, neither grey, RGB nor CMYK -- takes its JPEG's two
/// bands as stored (upstream's reading), every sample of the fixture's
/// T.81's inverse DCT of its one coefficient a block (200 and 40, its
/// README); an image of one component takes the first band as grey, as
/// other readers draw it (the coordinator's ruling, 2026-12-26), 200
/// each. A JPEG of three components has no two to give, a JPEG of two
/// fills no image of three or four components nor one that states none,
/// and an image of five components no JPEG fills: each refused as a
/// broken filter.
#[test]
fn two_bands_fill_an_image_of_two_components_and_one_by_the_first() {
    let of = |components: Option<u8>, width: u32| ImageAttributes {
        components,
        ..jpeg_image(width, width)
    };
    let bands = jpeg("two-bands.jpg");
    let (decoded, codes) = decode_inline(&context(), "/F /DCT", &bands, of(Some(2), 8), None);
    assert_eq!(codes, []);
    let stored = image(decoded);
    assert_eq!(stored.description.layout.components, 2);
    assert_eq!(stored.samples, [200, 40].repeat(64));
    assert_eq!(stored.reservation.bytes(), 128);
    let (decoded, codes) = decode_inline(&context(), "/F /DCT", &bands, of(Some(1), 8), None);
    assert_eq!(codes, []);
    let grey = image(decoded);
    assert_eq!(grey.description.layout.components, 1);
    assert_eq!(grey.samples, [200; 64]);
    assert_eq!(grey.reservation.bytes(), 64);
    for (data, attributes) in [
        (jpeg("rgb.jpg"), of(Some(2), 32)),
        (bands.clone(), of(Some(3), 8)),
        (bands.clone(), of(Some(4), 8)),
        (bands, of(None, 8)),
        (jpeg("rgb.jpg"), of(Some(5), 32)),
    ] {
        let (decoded, codes) = decode_inline(&context(), "/F /DCT", &data, attributes, None);
        assert_eq!(codes, [Code::ImageMalformed], "{attributes:?}");
        assert!(decoded.into_image().is_err());
    }
}

/// `data` with its Adobe `APP14` marker's transform code set to `code`, or
/// the marker taken out where `code` is `None`.
fn with_adobe(mut data: Vec<u8>, code: Option<u8>) -> Vec<u8> {
    let adobe = data
        .windows(5)
        .position(|window| window == b"Adobe")
        .expect("the fixture carries an Adobe marker");
    if let Some(code) = code {
        // "Adobe", the version (2 bytes), two flag words (4), the code.
        data[adobe + 11] = code;
    } else {
        // The marker (2 bytes) and its length (2), which counts itself.
        let length = usize::from(u16::from_be_bytes([data[adobe - 2], data[adobe - 1]]));
        data.drain(adobe - 4..adobe - 2 + length);
    }
    data
}

/// The samples of `data` decoded with `entries`, which must decode.
fn samples_of(data: &[u8], entries: &str) -> Vec<u8> {
    let (decoded, codes) = decode_inline(&context(), entries, data, jpeg_image(32, 24), None);
    assert_eq!(codes, [], "{entries}");
    image(decoded).samples
}

/// Verifies: REQ-PDF-22. Technique: decision-table. Oracle: relation.
/// Table 13: an Adobe marker's transform code decides over
/// `/ColorTransform` -- three components stored as RGB under code 0 stay
/// as stored whatever `/ColorTransform` says, and under code 1 are
/// converted whatever it says; without a marker, a four-component JPEG
/// is CMYK as stored, and YCCK under `/ColorTransform 1`, as under the
/// marker's code 2 -- and under its code 1, any code but 0 being a
/// transform, as libjpeg and pdf.js read it.
#[test]
fn an_adobe_marker_decides_over_the_colour_transform() {
    let stored = jpeg("rgb-stored.jpg");
    let as_stored = samples_of(&stored, "/F /DCT");
    assert!(close(&as_stored, &source(32, 24, 3)));
    assert_eq!(
        samples_of(&stored, "/F /DCT /DP << /ColorTransform 1 >>"),
        as_stored
    );

    let converted = with_adobe(stored, Some(1));
    let by_marker = samples_of(&converted, "/F /DCT");
    assert_ne!(by_marker, as_stored);
    assert_eq!(
        samples_of(&converted, "/F /DCT /DP << /ColorTransform 0 >>"),
        by_marker
    );

    let cmyk = jpeg("cmyk.jpg");
    let unmarked = with_adobe(cmyk.clone(), None);
    assert_eq!(
        samples_of(&unmarked, "/F /DCT"),
        samples_of(&with_adobe(cmyk.clone(), Some(0)), "/F /DCT")
    );
    let ycck = samples_of(&with_adobe(cmyk.clone(), Some(2)), "/F /DCT");
    assert_ne!(ycck, samples_of(&unmarked, "/F /DCT"));
    assert_eq!(
        samples_of(&unmarked, "/F /DCT /DP << /ColorTransform 1 >>"),
        ycck
    );
    assert_eq!(samples_of(&with_adobe(cmyk, Some(1)), "/F /DCT"), ycck);
}

/// Verifies: REQ-PDF-22. Technique: boundary. Oracle: specification.
/// A frame that states no height, its height said by a DNL marker after
/// its first scan (T.81 B.2.5), is read at the image dictionary's height,
/// which PDF says before it: the same samples as the frame that states
/// it.
#[test]
fn a_frame_without_a_height_is_read_at_the_image_s_height() {
    let data = jpeg("rgb.jpg");
    let frame = data
        .windows(2)
        .position(|window| window == [0xFF, 0xC0])
        .expect("a baseline frame");
    let mut stated = data.clone();
    stated[frame + 5..frame + 7].copy_from_slice(&[0, 0]);
    // The DNL marker of a height of 24 after the scan, before EOI.
    let end = stated.len() - 2;
    let heightless = [
        &stated[..end],
        &[0xFF, 0xDC, 0x00, 0x04, 0x00, 0x18],
        &stated[end..],
    ]
    .concat();
    let (decoded, codes) =
        decode_inline(&context(), "/F /DCT", &heightless, jpeg_image(32, 24), None);
    assert_eq!(codes, []);
    let image = image(decoded);
    assert_eq!(
        (
            image.description.layout.width,
            image.description.layout.height
        ),
        (32, 24)
    );
    assert_eq!(image.samples, samples_of(&data, "/F /DCT"));
}

/// Verifies: REQ-PDF-22, REQ-PDF-25. Technique: fault-injection. Oracle:
/// reference (the whole stream's decode). A JPEG cut inside its scan's
/// coded data gives an image said incomplete -- the decoder's own word
/// that its data ended, never a constant -- whose rows before the cut are
/// the whole stream's, row by row.
#[test]
fn a_jpeg_cut_inside_its_scan_keeps_the_rows_before_the_cut() {
    let data = jpeg("rgb-64.jpg");
    let (whole, codes) = decode_inline(&context(), "/F /DCT", &data, jpeg_image(64, 64), None);
    assert_eq!(codes, []);
    assert!(whole.is_complete());
    let whole = image(whole);
    let cut = &data[..data.len() - 300];
    let (decoded, codes) = decode_inline(&context(), "/F /DCT", cut, jpeg_image(64, 64), None);
    assert_eq!(codes, [Code::ImageIncomplete]);
    assert!(!decoded.is_complete());
    let part = image(decoded);
    let budget = Budget::new(BudgetLimits::UNLIMITED);
    let ended_at = atomos_jpeg::Jpeg::read(cut, atomos_jpeg::Damage::Concealed, &budget)
        .and_then(|jpeg| {
            jpeg.decode(
                atomos_jpeg::Output::Components { transformed: true },
                atomos_jpeg::Size::Whole,
                &budget,
            )
        })
        .expect("concealed")
        .ended_at
        .expect("the data end inside the scan");
    assert!(ended_at > 0 && ended_at < 64, "{ended_at} rows");
    let row_bytes = 64 * 3;
    let standing = usize::try_from(ended_at).expect("rows fit") * row_bytes;
    assert_eq!(part.samples[..standing], whole.samples[..standing]);
    assert_ne!(part.samples, whole.samples);
    // The line end a stream's stated length takes in after the marker
    // leaves whole data whole.
    let padded = [&data[..], b"\r\n"].concat();
    let (decoded, codes) = decode_inline(&context(), "/F /DCT", &padded, jpeg_image(64, 64), None);
    assert_eq!(codes, []);
    assert!(decoded.is_complete());
}
