// SPDX-License-Identifier: Apache-2.0

//! The size a decode gives: whole, or by the scaled inverse DCT at the
//! smallest of an eighth, a quarter and a half that still holds the size
//! asked for.

mod common;

use atomos_jpeg::{Damage, Jpeg, Output, Size};

use common::{close, colour, decoded, fixture, unlimited};

/// Verifies: REQ-FORMAT-259, REQ-PDF-23. Technique: boundary,
/// metamorphic. Oracle: relation. A picture of 64 by 64 asked for at
/// sizes about each scale's: at 8 by 8 and below an eighth, at 9 a
/// quarter, at 16 a quarter, at 17 a half, at 33 whole. A block of 8
/// decoded at a scale is its flat colour, so the reduced picture is the
/// full one taken every `1 / scale` pixels -- and `size_at` says the size
/// before the decode gives it, `reduction` the scale's denominator.
#[test]
fn a_picture_asked_small_decodes_at_the_smallest_scale_that_holds_it() {
    let data = fixture("rgb-64.jpg");
    for (asked, side) in [
        (1, 8),
        (8, 8),
        (9, 16),
        (16, 16),
        (17, 32),
        (32, 32),
        (33, 64),
    ] {
        let size = Size::AtLeast {
            width: asked,
            height: asked,
        };
        let jpeg = Jpeg::read(&data, Damage::Refused, &unlimited()).expect("read");
        assert_eq!(jpeg.size_at(size), Some((side, side)), "asked {asked}");
        assert_eq!(u32::from(jpeg.reduction(size)), 64 / side, "asked {asked}");
        let decoded = decoded(&data, Output::Screen, size).expect("decoded");
        assert_eq!(
            (decoded.width, decoded.height),
            (side, side),
            "asked {asked}"
        );
        let step = 64 / side;
        let mut expected = Vec::new();
        for y in 0..side {
            for x in 0..side {
                expected.extend_from_slice(&colour(x * step, y * step, 8));
            }
        }
        assert!(close(&decoded.samples, &expected), "asked {asked}");
    }
}

/// Verifies: REQ-FORMAT-259, REQ-PDF-23. Technique: boundary. Oracle:
/// specification. One side asked larger than a scale holds decides it
/// whole, either way round; a size asked larger than the frame is whole,
/// never enlarged; and a frame's side not a multiple of 8 is rounded up at
/// a scale, as libjpeg's `jdiv_round_up` rounds (32 by 24 at an eighth is
/// 4 by 3, at a quarter 8 by 6).
#[test]
fn a_side_no_scale_holds_decides_the_whole_and_a_scaled_side_rounds_up() {
    let square = fixture("rgb-64.jpg");
    let jpeg = Jpeg::read(&square, Damage::Refused, &unlimited()).expect("read");
    for size in [
        Size::AtLeast {
            width: 4,
            height: 40,
        },
        Size::AtLeast {
            width: 40,
            height: 4,
        },
        Size::AtLeast {
            width: 65,
            height: 65,
        },
        Size::Whole,
    ] {
        assert_eq!(jpeg.size_at(size), Some((64, 64)), "{size:?}");
        assert_eq!(jpeg.reduction(size), 1, "{size:?}");
    }
    let oblong = fixture("rgb.jpg");
    let jpeg = Jpeg::read(&oblong, Damage::Refused, &unlimited()).expect("read");
    let at = |width, height| jpeg.size_at(Size::AtLeast { width, height });
    assert_eq!(at(4, 3), Some((4, 3)));
    assert_eq!(at(5, 3), Some((8, 6)));
    assert_eq!(at(9, 3), Some((16, 12)));
}

/// Verifies: REQ-FORMAT-259. Technique: metamorphic. Oracle: relation.
/// The scale a size picks gives every output the same size: grey, for a
/// screen and as components alike, a progressive JPEG as a baseline one.
#[test]
fn every_output_and_coding_decodes_at_the_size_the_scale_gives() {
    let size = Size::AtLeast {
        width: 7,
        height: 5,
    };
    for name in ["grey.jpg", "progressive.jpg", "cmyk.jpg", "rgb-stored.jpg"] {
        for output in [
            Output::Screen,
            Output::Components { transformed: false },
            Output::Components { transformed: true },
        ] {
            let decoded = decoded(&fixture(name), output, size).expect("decoded");
            assert_eq!((decoded.width, decoded.height), (8, 6), "{name} {output:?}");
            assert_eq!(
                decoded.samples.len(),
                8 * 6 * usize::from(decoded.components),
                "{name} {output:?}"
            );
        }
    }
}
