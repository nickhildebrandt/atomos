// SPDX-License-Identifier: Apache-2.0

//! Follows `kurbo`: `src/vec2.rs`; trimmed to what atomos calls,
//! `normalize` named `normalise`.
//!
//! A vector of the plane: a displacement, a direction, a derivative.

use std::ops::{Add, AddAssign, Div, Mul, Neg, Sub};

use crate::Point;

/// A vector of the plane: a displacement, where a [`Point`] is a place.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Vec2 {
    /// The x coordinate.
    pub x: f64,
    /// The y coordinate.
    pub y: f64,
}

impl Vec2 {
    /// The vector (0, 0).
    pub const ZERO: Vec2 = Vec2::new(0., 0.);

    /// The vector of `x` and `y`.
    #[must_use]
    pub const fn new(x: f64, y: f64) -> Vec2 {
        Vec2 { x, y }
    }

    /// The point this vector leads to from the origin.
    #[must_use]
    pub const fn to_point(self) -> Point {
        Point::new(self.x, self.y)
    }

    /// The dot product with `other`.
    #[must_use]
    pub const fn dot(self, other: Vec2) -> f64 {
        self.x * other.x + self.y * other.y
    }

    /// The cross product with `other`, signed so that `(1, 0) x (0, 1)` is
    /// 1: `u.cross(v) == -v.cross(u)`, and `v.cross(v)` is nought.
    #[must_use]
    pub const fn cross(self, other: Vec2) -> f64 {
        self.x * other.y - self.y * other.x
    }

    /// The length.
    pub(crate) fn hypot(self) -> f64 {
        // Not f64::hypot, which calls a slow library function.
        self.hypot2().sqrt()
    }

    /// The square of the length.
    #[must_use]
    pub const fn hypot2(self) -> f64 {
        self.dot(self)
    }

    /// The angle in radians from the positive x axis towards the positive
    /// y axis: the argument, the vector read as a complex number.
    pub(crate) fn atan2(self) -> f64 {
        self.y.atan2(self.x)
    }

    /// The vector `t` of the way from this vector to `other`.
    pub(crate) fn lerp(self, other: Vec2, t: f64) -> Vec2 {
        self + t * (other - self)
    }

    /// The vector of length one in this one's direction; NaN where this one
    /// has no length.
    pub(crate) fn normalise(self) -> Vec2 {
        self / self.hypot()
    }

    /// The vector turned by a quarter turn, clockwise where y points down:
    /// `u.dot(v) == u.cross(v.turn_90())` and
    /// `u.cross(v) == u.turn_90().dot(v)`.
    pub(crate) const fn turn_90(self) -> Vec2 {
        Vec2::new(-self.y, self.x)
    }
}

impl From<(f64, f64)> for Vec2 {
    fn from((x, y): (f64, f64)) -> Vec2 {
        Vec2 { x, y }
    }
}

impl Add for Vec2 {
    type Output = Vec2;

    fn add(self, other: Vec2) -> Vec2 {
        Vec2::new(self.x + other.x, self.y + other.y)
    }
}

impl AddAssign for Vec2 {
    fn add_assign(&mut self, other: Vec2) {
        *self = *self + other;
    }
}

impl Sub for Vec2 {
    type Output = Vec2;

    fn sub(self, other: Vec2) -> Vec2 {
        Vec2::new(self.x - other.x, self.y - other.y)
    }
}

impl Mul<f64> for Vec2 {
    type Output = Vec2;

    fn mul(self, other: f64) -> Vec2 {
        Vec2::new(self.x * other, self.y * other)
    }
}

impl Mul<Vec2> for f64 {
    type Output = Vec2;

    fn mul(self, other: Vec2) -> Vec2 {
        other * self
    }
}

impl Div<f64> for Vec2 {
    type Output = Vec2;

    /// Multiplied by the reciprocal, as kurbo divides: two products for
    /// two quotients, rounded a little otherwise than two divisions.
    #[expect(
        clippy::suspicious_arithmetic_impl,
        reason = "a division is a product by the reciprocal"
    )]
    fn div(self, other: f64) -> Vec2 {
        self * other.recip()
    }
}

impl Neg for Vec2 {
    type Output = Vec2;

    fn neg(self) -> Vec2 {
        Vec2::new(-self.x, -self.y)
    }
}

#[cfg(test)]
mod tests {
    use std::f64::consts::FRAC_PI_2;

    use super::Vec2;
    use crate::Point;

    /// Ported from kurbo's `vec2::tests::cross_sign`.
    ///
    /// Verifies: REQ-GEOMETRY-1. Technique: partition. Oracle: specification.
    #[test]
    fn the_cross_product_of_x_and_y_is_one() {
        assert_eq!(Vec2::new(1., 0.).cross(Vec2::new(0., 1.)), 1.);
        assert_eq!(Vec2::new(0., 1.).cross(Vec2::new(1., 0.)), -1.);
    }

    /// Ported from kurbo's `vec2::tests::turn_90`.
    ///
    /// Verifies: REQ-GEOMETRY-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_quarter_turn_keeps_the_length_and_adds_a_right_angle() {
        let u = Vec2::new(0.1, 0.2);
        let turned = u.turn_90();
        assert_eq!(u.hypot(), turned.hypot());
        assert!((u.atan2() + FRAC_PI_2 - turned.atan2()).abs() < 1e-12);
        let v = Vec2::new(-3.0, 0.5);
        assert!((u.dot(v) - u.cross(v.turn_90())).abs() < 1e-15);
    }

    /// Verifies: REQ-GEOMETRY-1. Technique: partition. Oracle: specification.
    #[test]
    fn vectors_add_scale_and_divide_componentwise() {
        let (a, b) = (Vec2::new(3., 4.), Vec2::from((1., -2.)));
        assert_eq!(a + b, Vec2::new(4., 2.));
        assert_eq!(a - b, Vec2::new(2., 6.));
        assert_eq!(a * 2., Vec2::new(6., 8.));
        assert_eq!(0.5 * a, Vec2::new(1.5, 2.));
        assert_eq!(a / 2., Vec2::new(1.5, 2.));
        assert_eq!(-a, Vec2::new(-3., -4.));
        assert_eq!((a.hypot(), a.hypot2()), (5., 25.));
        assert_eq!(a.lerp(b, 0.5), Vec2::new(2., 1.));
        let unit = a.normalise();
        assert!((unit.x - 0.6).abs() < 1e-15 && (unit.y - 0.8).abs() < 1e-15);
        assert_eq!(a.to_point(), Point::new(3., 4.));
        assert_eq!(Vec2::default(), Vec2::ZERO);
    }

    /// Verifies: REQ-GEOMETRY-8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_vector_of_no_length_normalises_to_nan() {
        let unit = Vec2::ZERO.normalise();
        assert!(unit.x.is_nan() && unit.y.is_nan());
    }

    /// Verifies: REQ-GEOMETRY-1. Technique: partition. Oracle: reference (kurbo 0.13.2's derived `Debug` of `Vec2`, which the frozen display lists were written with).
    #[test]
    fn a_vector_is_written_as_kurbo_wrote_it() {
        assert_eq!(
            format!("{:?}", Vec2::new(667.0, -0.5)),
            "Vec2 { x: 667.0, y: -0.5 }"
        );
    }
}
