// SPDX-License-Identifier: Apache-2.0

//! A scene's areas land on the pixels the compositor places the same
//! logical edges on: every edge [`Area::snapped`] gives is
//! `atomos-display-scale`'s `Scale::physical` of it -- the one rounding of
//! a scale in atomos, which the compositor's views apply to each edge --
//! at every scale from 1 to 4, ties included (the coordinator's ruling of
//! 2026-12-26, D-20261226-2153). A difference would be a seam between an
//! application's layer and the subsurface the compositor places for it.

use atomos_display_scale::Scale;
use atomos_scene::Area;
use proptest::prelude::{prop_assert_eq, proptest};

/// The scale of `value` 120ths.
fn scale_of(value: u32) -> Scale {
    Scale::from_120ths(value).expect("from 1 to 4")
}

/// `logical`, a whole logical coordinate a float holds exactly.
#[expect(
    clippy::cast_precision_loss,
    reason = "whole numbers no larger than 2^24, exact in a float"
)]
fn exactly(logical: i32) -> f32 {
    logical as f32
}

/// The edges of `area`: left, top, right, bottom.
fn edges_of(area: Area) -> (i32, i32, i32, i32) {
    (area.left(), area.top(), area.right(), area.bottom())
}

/// Verifies: REQ-SCENE-2. Technique: differential, exhaustive. Oracle: reference.
#[test]
fn every_scale_snaps_an_area_as_the_one_rounding_does() {
    // Every scale from 1 to 4 in 120ths, over every edge within two
    // scales' cycles of nought on both sides: every tie each scale has.
    for value in 120..=480 {
        let scale = scale_of(value);
        for logical in -240..=240 {
            let area = Area::snapped(
                scale,
                exactly(logical),
                exactly(-logical - 1),
                exactly(logical + 1),
                exactly(-logical),
            )
            .expect("ordered");
            assert_eq!(
                edges_of(area),
                (
                    scale.physical(logical),
                    scale.physical(-logical - 1),
                    scale.physical(logical + 1),
                    scale.physical(-logical),
                ),
                "{logical} logical units at {value}/120"
            );
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Any area of whole logical edges, at any scale from 1 to 4, has the
    /// edges the one rounding gives each.
    ///
    /// Verifies: REQ-SCENE-2. Technique: differential, property. Oracle: reference.
    #[test]
    fn any_area_snaps_as_the_one_rounding_does(
        value in 120_u32..=480,
        left in -4_194_304_i32..=4_194_304,
        top in -4_194_304_i32..=4_194_304,
        width in 0_i32..=65_536,
        height in 0_i32..=65_536,
    ) {
        let scale = scale_of(value);
        let area = Area::snapped(
            scale,
            exactly(left),
            exactly(top),
            exactly(left + width),
            exactly(top + height),
        )
        .expect("ordered, within a coordinate");
        prop_assert_eq!(
            edges_of(area),
            (
                scale.physical(left),
                scale.physical(top),
                scale.physical(left + width),
                scale.physical(top + height),
            )
        );
    }
}
