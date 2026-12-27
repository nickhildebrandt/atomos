// SPDX-License-Identifier: GPL-3.0-or-later

//! The last capture's thumbnail: how a frame of any shape covers the
//! gallery's square, its middle shown, and an empty one shown not at all.

use atomos_camera_model::thumbnail::{Cover, SIDE, cover};
use proptest::prelude::*;

/// Verifies: R4.1. Technique: partition. Oracle: specification.
#[test]
fn a_frame_wider_than_tall_is_drawn_at_the_square_s_height_and_cut_at_both_sides() {
    // A camera's 640 by 480: drawn 64 by 48, eight pixels cut off each
    // side.
    assert_eq!(
        cover(640, 480, SIDE),
        Some(Cover {
            width: 64.0,
            height: 48.0,
            left: 8.0,
            top: 0.0,
        })
    );
    // 16:9 into a square of 108: 192 by 108, 42 cut off each side.
    assert_eq!(
        cover(1920, 1080, 108),
        Some(Cover {
            width: 192.0,
            height: 108.0,
            left: 42.0,
            top: 0.0,
        })
    );
}

/// Verifies: R4.1. Technique: partition. Oracle: specification.
#[test]
fn a_frame_taller_than_wide_is_drawn_at_the_square_s_width_and_cut_at_top_and_bottom() {
    // A turned camera's 480 by 640.
    assert_eq!(
        cover(480, 640, SIDE),
        Some(Cover {
            width: 48.0,
            height: 64.0,
            left: 0.0,
            top: 8.0,
        })
    );
}

/// Verifies: R4.1. Technique: partition, boundary. Oracle: specification.
#[test]
fn a_square_frame_is_the_square_whatever_its_size() {
    let whole = Some(Cover {
        width: 48.0,
        height: 48.0,
        left: 0.0,
        top: 0.0,
    });
    for side in [1, 48, 1080, u16::MAX] {
        assert_eq!(cover(side, side, SIDE), whole, "{side}");
    }
}

/// Verifies: R4.1. Technique: boundary. Oracle: specification.
#[test]
fn an_empty_frame_or_square_shows_nothing() {
    assert_eq!(cover(0, 480, SIDE), None);
    assert_eq!(cover(640, 0, SIDE), None);
    assert_eq!(cover(0, 0, SIDE), None);
    assert_eq!(cover(640, 480, 0), None);
    // One pixel each is no longer empty.
    assert!(cover(1, 1, 1).is_some());
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: R4.1. Technique: property. Oracle: invariant.
    #[test]
    fn a_frame_covers_the_square_exactly_by_its_shorter_side_its_middle_centred(
        width in 1_u16..=u16::MAX,
        height in 1_u16..=u16::MAX,
        side in 1_u16..=1024,
    ) {
        let drawn = cover(width, height, side);
        prop_assert!(drawn.is_some());
        let Some(drawn) = drawn else { return Ok(()) };
        let square = f32::from(side);
        // The shorter side is the square's, exactly; the longer one at
        // least the square's, so that nothing of the square is left
        // empty.
        let (shorter, longer) = if width <= height {
            (drawn.width, drawn.height)
        } else {
            (drawn.height, drawn.width)
        };
        #[expect(
            clippy::float_cmp,
            reason = "the shorter side is the square's by construction, exactly"
        )]
        let exact = shorter == square;
        prop_assert!(exact, "{shorter} against {square}");
        prop_assert!(longer >= square, "{longer} < {square}");
        // In proportion: the frame is scaled, never stretched.
        let (wide, tall) = (f64::from(width), f64::from(height));
        let ratio = f64::from(drawn.width) / f64::from(drawn.height);
        prop_assert!(
            (ratio - wide / tall).abs() <= wide / tall * 1e-6,
            "{ratio} against {}",
            wide / tall
        );
        // Centred: as much is cut off one side as off the other.
        prop_assert!(drawn.left >= 0.0 && drawn.top >= 0.0);
        let centred = |offset: f32, length: f32| {
            (f64::from(offset) * 2.0 + f64::from(square) - f64::from(length)).abs()
                <= f64::from(length) * 1e-6
        };
        prop_assert!(centred(drawn.left, drawn.width), "{drawn:?}");
        prop_assert!(centred(drawn.top, drawn.height), "{drawn:?}");
    }
}
