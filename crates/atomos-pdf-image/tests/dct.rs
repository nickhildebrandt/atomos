// SPDX-License-Identifier: Apache-2.0

//! `DCTDecode` (ISO 32000-2 section 7.4.8) through the syntax and the
//! crate's codec, as the interpreter decodes an image.
//!
//! The JPEGs of `tests/fixtures/dct/` were written by Pillow 11.1.0
//! (libjpeg-turbo 6.2's API) from pictures of 8-by-8 blocks of flat
//! colour (its README says how); [`source`] draws the same pictures, and
//! a decode is held to them within the error a JPEG of quality 100 makes
//! of a flat block, [`TOLERANCE`].

mod common;

use atomos_budget::{Budget, Cancellation, Limits as BudgetLimits, Resource, Stop};
use atomos_pdf_image::{Decoder, FUEL_FLOOR, ImageAttributes};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::filter::{ImageCodec, ImageFilter, ImageRefusal, SampleLayout};
use atomos_pdf_syntax::object::Dict;

use common::{context, context_with, decode_inline, fixture, image};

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
        let (decoded, codes) = decode_inline(
            &context(),
            "/F /DCT",
            &fixture(&format!("dct/{name}")),
            jpeg_image(32, 24),
            None,
        );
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
    let data = fixture("dct/rgb.jpg");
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
    let data = fixture("dct/rgb-64.jpg");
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

/// Verifies: REQ-PDF-18. Technique: metamorphic. Oracle: relation.
/// A picture decoded at an eighth spends at least the work of the whole:
/// each row of blocks is paid for by the frame's samples it decodes, every
/// coefficient read whatever the scale, not by the fewer samples it
/// gives. (The decoder polls more often at a scale than whole, so the
/// relation is "at least"; paid by the samples given, an eighth of this
/// picture would cost a unit a poll, a third of the whole's.)
#[test]
fn a_picture_drawn_small_spends_the_work_of_its_frame() {
    let data = fixture("dct/rgb-64.jpg");
    let spent = |drawn: Option<(u32, u32)>| {
        let measured = context();
        let (decoded, codes) =
            decode_inline(&measured, "/F /DCT", &data, jpeg_image(64, 64), drawn);
        assert_eq!(codes, []);
        drop(decoded);
        measured.budget().drawn(Resource::Work)
    };
    let (small, whole) = (spent(Some((8, 8))), spent(None));
    assert!(small >= whole, "{small} units at an eighth, {whole} whole");
}

/// Verifies: REQ-PDF-22. Technique: partition. Oracle: specification.
/// A frame larger than the image dictionary says is read at the
/// dictionary's size, as hayro and pdf.js read it; one smaller, or a
/// dictionary that says no size, leaves the frame as it is.
#[test]
fn a_frame_larger_than_its_image_is_read_at_the_image_s_size() {
    let data = fixture("dct/rgb.jpg");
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
/// 24 by 3, and two bytes a sample of its three frame components over the
/// frame padded to whole MCUs of 32 samples a side.
const RGB_HELD: u64 = 32 * 24 * 3 + 32 * 32 * 3 * 2;

/// Verifies: REQ-PDF-17. Technique: boundary. Oracle: specification.
/// The bytes the decoder's working set needs, granted, decode the picture
/// and keep the output's alone once it is done; one byte fewer refuses it
/// before the decode, said, with no image; and every byte comes back when
/// the image is dropped.
#[test]
fn a_jpeg_s_working_set_is_reserved_before_it_is_decoded() {
    let data = fixture("dct/rgb.jpg");
    let context = context_with(BudgetLimits {
        bytes: RGB_HELD,
        work: u64::MAX,
    });
    let (decoded, codes) = decode_inline(&context, "/F /DCT", &data, jpeg_image(32, 24), None);
    assert_eq!(codes, []);
    assert_eq!(decoded.reserved(), 32 * 24 * 3);
    drop(decoded);
    assert_eq!(context.budget().drawn(Resource::Bytes), 0);

    let context = context_with(BudgetLimits {
        bytes: RGB_HELD - 1,
        work: u64::MAX,
    });
    let (decoded, codes) = decode_inline(&context, "/F /DCT", &data, jpeg_image(32, 24), None);
    assert!(decoded.is_exhausted());
    assert_eq!(codes, [Code::BudgetExhausted]);
    assert!(decoded.into_image().is_err());
}

/// Verifies: REQ-PDF-17. Technique: boundary. Oracle: specification.
/// A frame read at the image's size is a copy of the JPEG, whose bytes are
/// reserved beside the decoder's: one byte fewer refuses it.
#[test]
fn the_copy_of_a_frame_read_at_its_image_s_size_is_reserved() {
    let data = fixture("dct/rgb.jpg");
    let copy = u64::try_from(data.len()).expect("small");
    // The frame read at 16 by 16: its output and its padded working set.
    let held = copy + 16 * 16 * 3 + 32 * 32 * 3 * 2;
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
    let data = fixture("dct/rgb.jpg");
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
        adapter.decode(ImageFilter::Dct, &data, &Dict::empty(), &stale),
        Err(ImageRefusal::Stopped(Stop::Cancelled(_)))
    ));
}

/// Verifies: REQ-PDF-25. Technique: partition. Oracle: specification.
/// Data that is no JPEG, a JPEG cut before its frame, one cut inside its
/// frame's header and one cut before its scan give no image and say a
/// broken filter.
#[test]
fn data_that_is_no_jpeg_gives_no_image() {
    let data = fixture("dct/rgb.jpg");
    let frame = data
        .windows(2)
        .position(|window| window == [0xFF, 0xC0])
        .expect("a baseline frame");
    let scan = data
        .windows(2)
        .position(|window| window == [0xFF, 0xDA])
        .expect("a scan");
    for broken in [
        &b"no jpeg at all"[..],
        &data[..20],
        &data[..frame + 6],
        &data[..scan],
    ] {
        let (decoded, codes) =
            decode_inline(&context(), "/F /DCT", broken, jpeg_image(32, 24), None);
        assert_eq!(codes, [Code::FilterBroken]);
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
    let mut data = fixture("dct/cmyk.jpg");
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

/// Verifies: REQ-PDF-22. Technique: fault-injection. Oracle: specification.
/// An image whose colour space states two components -- neither grey, RGB
/// nor CMYK -- asks its JPEG for that many bands (upstream's reading); a
/// JPEG of three components has no two to give, and the image is refused
/// as a broken filter.
#[test]
fn a_colour_space_the_jpeg_cannot_fill_refuses_the_image() {
    let attributes = ImageAttributes {
        components: Some(2),
        ..jpeg_image(32, 24)
    };
    let (decoded, codes) = decode_inline(
        &context(),
        "/F /DCT",
        &fixture("dct/rgb.jpg"),
        attributes,
        None,
    );
    assert_eq!(codes, [Code::FilterBroken]);
    assert!(decoded.into_image().is_err());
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
/// marker's code 2.
#[test]
fn an_adobe_marker_decides_over_the_colour_transform() {
    let stored = fixture("dct/rgb-stored.jpg");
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

    let cmyk = fixture("dct/cmyk.jpg");
    let unmarked = with_adobe(cmyk.clone(), None);
    assert_eq!(
        samples_of(&unmarked, "/F /DCT"),
        samples_of(&with_adobe(cmyk.clone(), Some(0)), "/F /DCT")
    );
    assert_eq!(
        samples_of(&unmarked, "/F /DCT /DP << /ColorTransform 1 >>"),
        samples_of(&with_adobe(cmyk, Some(2)), "/F /DCT")
    );
}
