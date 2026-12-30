// SPDX-License-Identifier: Apache-2.0

//! A group's fixed-point transform and the plane geometry's: converted
//! exactly one way and back, and a geometry transform the fixed point
//! cannot hold refused.

use atomos_scene::{Affine, Fault};
use atomos_testkit::floats::within;
use proptest::prelude::*;

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Any fixed-point transform, converted to the plane geometry's and
    /// back, is itself.
    ///
    /// Verifies: REQ-SCENE-13. Technique: property. Oracle: relation.
    #[test]
    fn a_group_s_transform_comes_back_from_the_geometry_exactly(
        coefficients in prop::array::uniform6(any::<i32>()),
    ) {
        let [xx, yx, xy, yy, x, y] = coefficients;
        let affine = Affine { xx, yx, xy, yy, x, y };
        prop_assert_eq!(Affine::from_geometry(affine.geometry()), Ok(affine));
    }

    /// A geometry transform within what the fixed point holds is held to
    /// its nearest step: within half a step of each coefficient.
    ///
    /// Verifies: REQ-SCENE-13. Technique: property. Oracle: specification.
    #[test]
    fn a_geometry_transform_is_held_to_its_nearest_step(
        linear in prop::array::uniform4(within(-32_000.0..=32_000.0)),
        translation in prop::array::uniform2(within(-3.0e7..=3.0e7)),
    ) {
        let [a, b, c, d] = linear;
        let [tx, ty] = translation;
        let geometry = atomos_geometry::Affine::new([a, b, c, d, tx, ty]);
        let held = Affine::from_geometry(geometry);
        prop_assert!(held.is_ok(), "{geometry:?}");
        let back = held.map(Affine::geometry).map(atomos_geometry::Affine::as_coeffs);
        let back = back.unwrap_or_default();
        for (index, (got, want)) in back.into_iter().zip([a, b, c, d, tx, ty]).enumerate() {
            let step = if index < 4 { 1.0 / 65_536.0 } else { 1.0 / 64.0 };
            prop_assert!((got - want).abs() <= step / 2.0, "{index}: {got} {want}");
        }
    }
}

/// Verifies: REQ-SCENE-13. Technique: boundary, partition. Oracle: specification.
#[test]
fn a_geometry_transform_beyond_the_fixed_point_is_refused() {
    let held =
        |coefficients: [f64; 6]| Affine::from_geometry(atomos_geometry::Affine::new(coefficients));
    let identity = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0];
    assert_eq!(held(identity), Ok(Affine::IDENTITY));
    // A half step rounds away from nought, each way.
    let half = [
        0.5 / 65_536.0,
        -0.5 / 65_536.0,
        0.0,
        1.0,
        0.5 / 64.0,
        -0.5 / 64.0,
    ];
    assert_eq!(
        held(half),
        Ok(Affine {
            xx: 1,
            yx: -1,
            xy: 0,
            yy: 65_536,
            x: 1,
            y: -1
        })
    );
    // The ends of 32 bits: -32,768 and -2^25 hold, their opposites do not.
    let lowest = [-32_768.0, 0.0, 0.0, 1.0, -33_554_432.0, 0.0];
    assert_eq!(
        held(lowest),
        Ok(Affine {
            xx: i32::MIN,
            yx: 0,
            xy: 0,
            yy: 65_536,
            x: i32::MIN,
            y: 0
        })
    );
    for index in 0..6 {
        for value in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            1e300,
            if index < 4 { 32_768.0 } else { 33_554_432.0 },
        ] {
            let mut coefficients = identity;
            coefficients[index] = value;
            assert_eq!(
                held(coefficients),
                Err(Fault::TransformUnrepresentable),
                "{index}: {value}"
            );
        }
    }
}
