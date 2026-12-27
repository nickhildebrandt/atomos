// SPDX-License-Identifier: Apache-2.0

//! Logical edges snapped to device pixels, over generated edges and
//! scales: an edge shared in logical units is shared in device pixels, a
//! later edge never snaps before an earlier one, a whole number of device
//! pixels on its side of nought moves an edge by exactly that, and at a
//! scale of one a whole logical edge is its own pixel.

use atomos_display_scale::Scale;
use atomos_scene::{Area, Fault};
use atomos_testkit::floats::within;
use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, prop_oneof, proptest};

/// A screen's scale: one, the fractional ones `wp_fractional_scale_v1`
/// gives in steps of 1/120 between one and three, or two.
fn screen_scale() -> impl Strategy<Value = Scale> {
    prop_oneof![Just(120_u32), 121..=360_u32]
        .prop_map(|value| Scale::from_120ths(value).expect("from 1 to 4"))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Two areas that meet at a logical edge meet at its device pixel:
    /// the right edge of the one and the left edge of the next are one,
    /// and an area never ends before it begins.
    ///
    /// Verifies: REQ-SCENE-2. Technique: property, metamorphic. Oracle: relation.
    #[test]
    fn areas_that_meet_in_logical_units_meet_in_device_pixels(
        scale in screen_scale(),
        left in within(-5_000.0_f32..=5_000.0),
        first in within(0.0_f32..=800.0),
        second in within(0.0_f32..=800.0),
    ) {
        let middle = left + first;
        let right = middle + second;
        let one = Area::snapped(scale, left, 0.0, middle, 1.0).expect("ordered");
        let next = Area::snapped(scale, middle, 0.0, right, 1.0).expect("ordered");
        prop_assert_eq!(one.right(), next.left());
        prop_assert!(one.left() <= one.right() && next.left() <= next.right());
    }

    /// An edge moved by a whole number of device pixels, on its side of
    /// nought, snaps to the pixel the same number further: a half rounds
    /// away from nought, so the relation holds on each side, not across.
    ///
    /// Verifies: REQ-SCENE-2. Technique: property, metamorphic. Oracle: relation.
    #[test]
    fn an_edge_moved_by_whole_device_pixels_snaps_as_far(
        steps in 0_i32..=1_048_576,
        pixels in 0_i32..=1_000,
        below in proptest::bool::ANY,
    ) {
        // At a scale of two a logical unit is two device pixels and half a
        // unit one. An edge in 1,024ths of a unit below 1,024 units, moved
        // by half units, is held exactly by a float.
        let scale = Scale::from_120ths(240).expect("from 1 to 4");
        let edge_at = |logical: f32| -> Result<i32, Fault> {
            Area::snapped(scale, logical, 0.0, logical, 0.0).map(Area::left)
        };
        let (steps, pixels) = if below { (-steps, -pixels) } else { (steps, pixels) };
        #[expect(clippy::cast_precision_loss, reason = "whole numbers below 2^21, exact in a float")]
        let (edge, moved) = (
            steps as f32 / 1_024.0,
            steps as f32 / 1_024.0 + pixels as f32 / 2.0,
        );
        prop_assert_eq!(
            edge_at(moved).map(|pixel| pixel - pixels),
            edge_at(edge)
        );
    }

    /// At a scale of one every whole logical edge is its own pixel, and a
    /// glyph's place across its pixel times four.
    ///
    /// Verifies: REQ-SCENE-2, REQ-SCENE-3. Technique: property. Oracle: specification.
    #[test]
    fn at_a_scale_of_one_a_whole_edge_is_its_own_pixel(pixel in -16_777_216_i32..=16_777_216) {
        #[expect(clippy::cast_precision_loss, reason = "a whole number no larger than 2^24")]
        let logical = pixel as f32;
        let area = Area::snapped(Scale::ONE, logical, logical, logical, logical);
        prop_assert_eq!(area.map(|area| (area.left(), area.bottom())), Ok((pixel, pixel)));
        prop_assert_eq!(Scale::ONE.physical_in_parts(logical, 4), Some(pixel * 4));
    }
}
