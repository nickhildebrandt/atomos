// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/affine.rs` by the Kurbo Authors, under the
// Apache-2.0 or MIT licence (ATTRIBUTION.md); trimmed to what atomos calls.
// The conversion of the scene's fixed-point transform is atomos's own.

//! Affine transforms of the plane.

use std::ops::{Mul, MulAssign};

use crate::{Point, Rect, Vec2};

/// How many of the scene's fixed-point steps make one in a linear
/// coefficient: 16 fractional bits.
const LINEAR_STEPS: f64 = 65_536.0;

/// How many of the scene's fixed-point steps make one device pixel of a
/// translation: sixty-fourths.
const TRANSLATION_STEPS: f64 = 64.0;

/// An affine transform of the plane.
///
/// Its coefficients `[a, b, c, d, e, f]` are the augmented matrix
///
/// ```text
/// | a c e |
/// | b d f |
/// | 0 0 1 |
/// ```
///
/// (transposed from PostScript's order), so that `(A * B) * p` is
/// `A * (B * p)`: the transform on the right applies first.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Affine([f64; 6]);

impl Affine {
    /// The transform that moves nothing.
    pub const IDENTITY: Affine = Affine::scale(1.0);

    /// The transform of the coefficients `[a, b, c, d, e, f]`.
    #[must_use]
    pub const fn new(coefficients: [f64; 6]) -> Affine {
        Affine(coefficients)
    }

    /// A scale by `s` about the origin.
    #[must_use]
    pub const fn scale(s: f64) -> Affine {
        Affine([s, 0.0, 0.0, s, 0.0, 0.0])
    }

    /// A scale by `s_x` across and `s_y` down, about the origin.
    #[must_use]
    pub const fn scale_non_uniform(s_x: f64, s_y: f64) -> Affine {
        Affine([s_x, 0.0, 0.0, s_y, 0.0, 0.0])
    }

    /// A rotation by `th` radians about the origin: a positive angle turns
    /// the positive x axis towards the positive y axis, clockwise where y
    /// points down.
    #[must_use]
    pub fn rotate(th: f64) -> Affine {
        let (s, c) = th.sin_cos();
        Affine([c, s, -s, c, 0.0, 0.0])
    }

    /// A rotation by `th` radians about `centre`.
    #[must_use]
    pub fn rotate_about(th: f64, centre: impl Into<Point>) -> Affine {
        let centre = centre.into().to_vec2();
        let [a, b, c, d, tx, ty] = (Affine::rotate(th) * Affine::translate(-centre)).0;
        Affine([a, b, c, d, tx + centre.x, ty + centre.y])
    }

    /// A translation by `p`.
    #[must_use]
    pub fn translate(p: impl Into<Vec2>) -> Affine {
        let p = p.into();
        Affine([1.0, 0.0, 0.0, 1.0, p.x, p.y])
    }

    /// The scene's fixed-point transform `[xx, yx, xy, yy, x, y]` -- four
    /// linear coefficients in 65,536ths, the translation in sixty-fourths of
    /// a device pixel, in this type's order of coefficients -- exactly.
    #[must_use]
    pub fn from_fixed(fixed: [i32; 6]) -> Affine {
        let [xx, yx, xy, yy, x, y] = fixed.map(f64::from);
        Affine([
            xx / LINEAR_STEPS,
            yx / LINEAR_STEPS,
            xy / LINEAR_STEPS,
            yy / LINEAR_STEPS,
            x / TRANSLATION_STEPS,
            y / TRANSLATION_STEPS,
        ])
    }

    /// This transform as the scene's fixed-point one, `[xx, yx, xy, yy, x,
    /// y]` as [`Affine::from_fixed`] takes it, each coefficient rounded to
    /// its nearest step, a half away from nought as the scene rounds its
    /// edges; `None` where a coefficient is no finite number or its steps
    /// lie beyond 32 bits.
    #[must_use]
    pub fn to_fixed(self) -> Option<[i32; 6]> {
        let [a, b, c, d, tx, ty] = self.0;
        Some([
            steps(a * LINEAR_STEPS)?,
            steps(b * LINEAR_STEPS)?,
            steps(c * LINEAR_STEPS)?,
            steps(d * LINEAR_STEPS)?,
            steps(tx * TRANSLATION_STEPS)?,
            steps(ty * TRANSLATION_STEPS)?,
        ])
    }

    /// The coefficients `[a, b, c, d, e, f]`.
    #[must_use]
    pub const fn as_coeffs(self) -> [f64; 6] {
        self.0
    }

    /// The determinant: the factor the transform scales an area by,
    /// negative where it reverses orientation.
    #[must_use]
    pub const fn determinant(self) -> f64 {
        let [a, b, c, d, _, _] = self.0;
        a * d - b * c
    }

    /// The inverse transform; of a transform whose determinant is nought,
    /// coefficients that are infinite or NaN.
    #[must_use]
    pub const fn inverse(self) -> Affine {
        let [a, b, c, d, tx, ty] = self.0;
        let inverse_determinant = self.determinant().recip();
        Affine([
            inverse_determinant * d,
            -inverse_determinant * b,
            -inverse_determinant * c,
            inverse_determinant * a,
            inverse_determinant * (c * ty - d * tx),
            inverse_determinant * (b * tx - a * ty),
        ])
    }

    /// The smallest rectangle that holds `rect` transformed, of no negative
    /// width or height; the transformed rectangle itself where the
    /// transform keeps the axes.
    #[must_use]
    pub fn transform_rect_bbox(self, rect: Rect) -> Rect {
        let p00 = self * Point::new(rect.x0, rect.y0);
        let p01 = self * Point::new(rect.x0, rect.y1);
        let p10 = self * Point::new(rect.x1, rect.y0);
        let p11 = self * Point::new(rect.x1, rect.y1);
        Rect::from_points(p00, p01).union(Rect::from_points(p10, p11))
    }

    /// The translation, `(e, f)`.
    pub(crate) const fn translation(self) -> Vec2 {
        let [_, _, _, _, tx, ty] = self.0;
        Vec2::new(tx, ty)
    }

    /// The singular values of the linear part, the larger first: the radii
    /// the transform makes of the unit circle.
    ///
    /// With `S1 = sqrt((a + d)^2 + (b - c)^2)` and
    /// `S2 = sqrt((a - d)^2 + (b + c)^2)`, they are `(S1 + S2) / 2` and
    /// `|S1 - S2| / 2`, without the nested square roots of the eigenvalues
    /// of `A^T A`.
    pub(crate) fn svd_singular_values(self) -> Vec2 {
        let [a, b, c, d, _, _] = self.0;
        let s1 = ((a + d).powi(2) + (b - c).powi(2)).sqrt();
        let s2 = ((a - d).powi(2) + (b + c).powi(2)).sqrt();
        Vec2::new(f64::midpoint(s1, s2), 0.5 * (s1 - s2).abs())
    }

    /// The rotation, in radians, that follows the scale in the singular
    /// value decomposition `U S V^T` of the linear part: `U`'s. A rotation
    /// of the unit circle before the scale changes nothing, so `V^T` is not
    /// computed.
    pub(crate) fn svd_post_scale_rotation(self) -> f64 {
        let [a, b, c, d, _, _] = self.0;
        0.5 * (2.0 * (a * b + c * d)).atan2(a * a - b * b + c * c - d * d)
    }
}

/// `value`, rounded to the nearest whole number a half away from nought,
/// where it is finite and 32 bits hold it.
fn steps(value: f64) -> Option<i32> {
    let rounded = value.round();
    if rounded >= f64::from(i32::MIN) && rounded <= f64::from(i32::MAX) {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a whole number within the range of an i32"
        )]
        let whole = rounded as i32;
        Some(whole)
    } else {
        None
    }
}

impl Default for Affine {
    fn default() -> Affine {
        Affine::IDENTITY
    }
}

impl Mul<Point> for Affine {
    type Output = Point;

    fn mul(self, other: Point) -> Point {
        let [a, b, c, d, tx, ty] = self.0;
        Point::new(
            a * other.x + c * other.y + tx,
            b * other.x + d * other.y + ty,
        )
    }
}

impl Mul for Affine {
    type Output = Affine;

    fn mul(self, other: Affine) -> Affine {
        let [a, b, c, d, tx, ty] = self.0;
        let [oa, ob, oc, od, otx, oty] = other.0;
        Affine([
            a * oa + c * ob,
            b * oa + d * ob,
            a * oc + c * od,
            b * oc + d * od,
            a * otx + c * oty + tx,
            b * otx + d * oty + ty,
        ])
    }
}

impl MulAssign for Affine {
    fn mul_assign(&mut self, other: Affine) {
        *self = *self * other;
    }
}

#[cfg(test)]
mod tests {
    use std::f64::consts::{FRAC_PI_2, PI};

    use super::Affine;
    use crate::{Point, Rect, Vec2};

    /// Asserts that `p0` and `p1` are within 1e-9 of each other.
    fn assert_near(p0: Point, p1: Point) {
        assert!((p1 - p0).hypot() < 1e-9, "{p0:?} != {p1:?}");
    }

    /// Asserts that every coefficient of `a0` is within 1e-9 of `a1`'s.
    fn affine_assert_near(a0: Affine, a1: Affine) {
        for (c0, c1) in a0.as_coeffs().iter().zip(a1.as_coeffs()) {
            assert!((c0 - c1).abs() < 1e-9, "{a0:?} != {a1:?}");
        }
    }

    mod transforms {
        use super::{Affine, FRAC_PI_2, PI, Point, Rect, Vec2, affine_assert_near, assert_near};

        /// Ported from kurbo's `affine::tests::affine_basic`, but for its
        /// skews, which atomos does not keep.
        ///
        /// Verifies: REQ-GEOMETRY-1. Technique: partition. Oracle: specification.
        #[test]
        fn each_transform_moves_a_point_as_it_says() {
            let p = Point::new(3.0, 4.0);
            assert_near(Affine::default() * p, p);
            assert_near(Affine::scale(2.0) * p, Point::new(6.0, 8.0));
            assert_near(
                Affine::scale_non_uniform(2.0, -1.0) * p,
                Point::new(6.0, -4.0),
            );
            assert_near(Affine::rotate(0.0) * p, p);
            assert_near(Affine::rotate(PI / 2.0) * p, Point::new(-4.0, 3.0));
            assert_near(Affine::translate((5.0, 6.0)) * p, Point::new(8.0, 10.0));
            assert_near(
                Affine::new([1.0, 2.0, 3.0, 4.0, 5.0, 6.0]) * p,
                Point::new(20.0, 28.0),
            );
        }

        /// Ported from kurbo's `affine::tests::affine_mul`.
        ///
        /// Verifies: REQ-GEOMETRY-1. Technique: partition. Oracle: relation.
        #[test]
        fn a_product_applies_its_right_factor_first() {
            let a1 = Affine::new([1.0, 2.0, 3.0, 4.0, 5.0, 6.0]);
            let a2 = Affine::new([0.1, 1.2, 2.3, 3.4, 4.5, 5.6]);
            for p in [
                Point::new(1.0, 0.0),
                Point::new(0.0, 1.0),
                Point::new(1.0, 1.0),
            ] {
                assert_near(a1 * (a2 * p), (a1 * a2) * p);
            }
            let mut assigned = a1;
            assigned *= a2;
            assert_eq!(assigned, a1 * a2);
        }

        /// Ported from kurbo's `affine::tests::affine_inv`.
        ///
        /// Verifies: REQ-GEOMETRY-1. Technique: partition. Oracle: relation.
        #[test]
        fn the_inverse_undoes_the_transform_both_ways() {
            let a = Affine::new([0.1, 1.2, 2.3, 3.4, 4.5, 5.6]);
            let a_inverse = a.inverse();
            for p in [
                Point::new(1.0, 0.0),
                Point::new(0.0, 1.0),
                Point::new(1.0, 1.0),
            ] {
                assert_near(a * (a_inverse * p), p);
                assert_near(a_inverse * (a * p), p);
            }
            assert!((a.determinant() - (0.1 * 3.4 - 1.2 * 2.3)).abs() < 1e-15);
        }

        /// Ported from kurbo's `affine::tests::rotate_about_composition`,
        /// but for its `then_` and `pre_` forms, which atomos does not
        /// keep.
        ///
        /// Verifies: REQ-GEOMETRY-1. Technique: partition. Oracle: specification.
        #[test]
        fn a_rotation_about_a_centre_keeps_the_centre_and_composes_in_order() {
            let centre = Point::new(-1., 0.);
            let rotate_about = Affine::rotate_about(FRAC_PI_2, centre);
            let translate = Affine::translate(Vec2::new(0., 1.));
            assert_near(rotate_about * centre, centre);
            assert_near(
                (translate * rotate_about) * Point::ORIGIN,
                Point::new(-1., 2.),
            );
            assert_near(
                (rotate_about * translate) * Point::ORIGIN,
                Point::new(-2., 1.),
            );
            affine_assert_near(
                rotate_about,
                Affine::translate((-1., 0.))
                    * Affine::rotate(FRAC_PI_2)
                    * Affine::translate((1., 0.)),
            );
        }

        /// Verifies: REQ-GEOMETRY-1. Technique: partition. Oracle: specification.
        #[test]
        fn a_rectangle_s_bounds_hold_its_transformed_corners() {
            let rect = Rect::new(0.0, 0.0, 2.0, 1.0);
            assert_eq!(
                Affine::translate((1.0, 1.0)).transform_rect_bbox(rect),
                Rect::new(1.0, 1.0, 3.0, 2.0)
            );
            assert_eq!(
                Affine::scale(-1.0).transform_rect_bbox(rect),
                Rect::new(-2.0, -1.0, 0.0, 0.0)
            );
            let turned = Affine::rotate(FRAC_PI_2).transform_rect_bbox(rect);
            for (got, want) in [
                (turned.x0, -1.0),
                (turned.y0, 0.0),
                (turned.x1, 0.0),
                (turned.y1, 2.0),
            ] {
                assert!((got - want).abs() < 1e-12, "{turned:?}");
            }
            assert_eq!(
                Affine::translate((3.0, -2.0)).translation(),
                Vec2::new(3.0, -2.0)
            );
        }
    }

    mod decomposition {
        use super::{Affine, Point, Vec2, assert_near};

        /// Ported from kurbo's `affine::tests::svd`.
        ///
        /// Verifies: REQ-GEOMETRY-3. Technique: partition. Oracle: specification.
        #[test]
        fn the_decomposition_ignores_the_translation() {
            let a = Affine::new([1., 2., 3., 4., 5., 6.]);
            let unmoved = Affine::new([1., 2., 3., 4., 0., 0.]);
            assert_near(
                a.svd_singular_values().to_point(),
                unmoved.svd_singular_values().to_point(),
            );
            assert!(
                (a.svd_post_scale_rotation() - unmoved.svd_post_scale_rotation()).abs() <= 1e-9
            );
            assert_near(
                a.svd_singular_values().to_point(),
                Point::new(5.464_985_704_219, 0.365_966_190_626),
            );
            assert!((a.svd_post_scale_rotation() - 0.956_910_133_607_8).abs() <= 1e-9);
            let singular = Affine::new([0., 0., 0., 0., 5., 6.]);
            assert_eq!(singular.determinant(), 0.);
            assert_eq!(singular.svd_singular_values(), Vec2::new(0., 0.));
            assert_eq!(singular.svd_post_scale_rotation(), 0.);
        }

        /// Ported from kurbo's `affine::tests::svd_singular_values`.
        ///
        /// Verifies: REQ-GEOMETRY-3. Technique: partition. Oracle: specification.
        #[test]
        fn the_singular_values_are_the_scales_of_the_transform() {
            let matrix = |a, b, c, d| Affine::new([a, b, c, d, 0., 0.]);
            let near =
                |m: Affine, x, y| assert_near(m.svd_singular_values().to_point(), Point::new(x, y));
            near(matrix(1., 0., 0., 1.), 1., 1.);
            near(matrix(1., 0., 0., -1.), 1., 1.);
            near(matrix(1., 1., 1., 1.), 2., 0.);
            near(matrix(0., 0., 1., 0.), 1., 0.);
            near(
                Affine::rotate_about(42_f64.to_radians(), (-2., 50.))
                    * Affine::scale_non_uniform(4., 8.),
                8.,
                4.,
            );
            near(Affine::scale_non_uniform(-20., 3.), 20., 3.);
            near(Affine::scale_non_uniform(-20., -3.), 20., 3.);
            near(Affine::scale_non_uniform(20., -3.), 20., 3.);
            let m = matrix(10., 9., -2.5, 3.3333);
            let s = m.svd_singular_values();
            assert!((s.x * s.y - m.determinant().abs()).abs() < 1e-9);
        }
    }

    mod fixed {
        use super::Affine;

        /// Verifies: REQ-GEOMETRY-4. Technique: partition, boundary. Oracle: specification.
        #[test]
        fn the_scene_s_fixed_point_transform_is_read_in_its_steps() {
            assert_eq!(
                Affine::from_fixed([65_536, 0, 0, 65_536, 64, -128]),
                Affine::new([1.0, 0.0, 0.0, 1.0, 1.0, -2.0])
            );
            assert_eq!(
                Affine::from_fixed([32_768, -1, i32::MIN, i32::MAX, 1, i32::MIN]),
                Affine::new([
                    0.5,
                    -1.0 / 65_536.0,
                    -32_768.0,
                    32_768.0 - 1.0 / 65_536.0,
                    1.0 / 64.0,
                    -33_554_432.0
                ])
            );
        }

        /// Verifies: REQ-GEOMETRY-4. Technique: boundary. Oracle: specification.
        #[test]
        fn a_coefficient_rounds_to_its_nearest_step_a_half_away_from_nought() {
            let step = 1.0 / 65_536.0;
            let fixed = |a: f64, tx: f64| Affine::new([a, 0.0, 0.0, 1.0, tx, 0.0]).to_fixed();
            assert_eq!(fixed(1.4 * step, 0.0), Some([1, 0, 0, 65_536, 0, 0]));
            assert_eq!(fixed(1.5 * step, 0.0), Some([2, 0, 0, 65_536, 0, 0]));
            assert_eq!(fixed(-1.5 * step, 0.0), Some([-2, 0, 0, 65_536, 0, 0]));
            assert_eq!(fixed(0.0, 0.5 / 64.0), Some([0, 0, 0, 65_536, 1, 0]));
            assert_eq!(fixed(0.0, -0.5 / 64.0), Some([0, 0, 0, 65_536, -1, 0]));
        }

        /// Verifies: REQ-GEOMETRY-4, REQ-GEOMETRY-8. Technique: boundary, partition. Oracle: specification.
        #[test]
        fn a_coefficient_not_finite_or_beyond_32_bits_has_no_fixed_point() {
            let largest = f64::from(i32::MAX) / 65_536.0;
            let smallest = f64::from(i32::MIN) / 65_536.0;
            let with = |index: usize, value: f64| {
                let mut coefficients = Affine::IDENTITY.as_coeffs();
                coefficients[index] = value;
                Affine::new(coefficients).to_fixed()
            };
            assert_eq!(with(0, largest).map(|f| f[0]), Some(i32::MAX));
            assert_eq!(with(0, smallest).map(|f| f[0]), Some(i32::MIN));
            assert_eq!(with(0, largest + 1.0 / 65_536.0), None);
            assert_eq!(with(3, smallest - 1.0 / 65_536.0), None);
            assert_eq!(with(4, f64::from(i32::MAX) / 64.0 + 1.0), None);
            for index in 0..6 {
                for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1e300] {
                    assert_eq!(with(index, value), None, "{index} {value}");
                }
            }
        }
    }

    mod hostile {
        use super::{Affine, Point};

        /// Verifies: REQ-GEOMETRY-8. Technique: partition. Oracle: specification.
        #[test]
        fn a_transform_without_an_inverse_inverts_to_non_finite_coefficients() {
            let flat = Affine::new([1.0, 1.0, 1.0, 1.0, 0.0, 0.0]);
            assert_eq!(flat.determinant(), 0.0);
            assert!(flat.inverse().as_coeffs().iter().all(|c| !c.is_finite()));
            let nan = Affine::new([f64::NAN, 0.0, 0.0, 1.0, 0.0, 0.0]);
            assert!(nan.determinant().is_nan());
            let moved = nan * Point::new(1.0, 2.0);
            assert!(moved.x.is_nan());
            assert_eq!(moved.y, 2.0);
        }
    }

    /// Verifies: REQ-GEOMETRY-1. Technique: partition. Oracle: reference (kurbo 0.13.2's derived `Debug` of `Affine`, which the frozen display lists were written with).
    #[test]
    fn a_transform_is_written_as_kurbo_wrote_it() {
        assert_eq!(
            format!("{:?}", Affine::new([20.0, 0.0, 0.0, -20.0, 10.0, 40.5])),
            "Affine([20.0, 0.0, 0.0, -20.0, 10.0, 40.5])"
        );
        assert_eq!(
            format!("{:?}", Affine::IDENTITY),
            "Affine([1.0, 0.0, 0.0, 1.0, 0.0, 0.0])"
        );
    }
}
