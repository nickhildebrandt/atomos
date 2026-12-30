// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/point.rs` by the Kurbo Authors, under the
// Apache-2.0 or MIT licence (ATTRIBUTION.md); trimmed to what atomos calls.

//! A point of the plane.

use std::fmt;
use std::ops::{Add, AddAssign, Sub, SubAssign};

use crate::Vec2;

/// A point of the plane.
///
/// A point is a place, a [`Vec2`] a displacement: a point and a vector add
/// to a point, two points differ by a vector, and two points neither add
/// nor scale.
#[derive(Clone, Copy, PartialEq, Default)]
pub struct Point {
    /// The x coordinate.
    pub x: f64,
    /// The y coordinate.
    pub y: f64,
}

impl Point {
    /// The point (0, 0).
    pub const ORIGIN: Point = Point::new(0., 0.);

    /// The point at `x` and `y`.
    #[must_use]
    pub const fn new(x: f64, y: f64) -> Self {
        Point { x, y }
    }

    /// The vector from the origin to this point.
    pub(crate) const fn to_vec2(self) -> Vec2 {
        Vec2::new(self.x, self.y)
    }

    /// The point `t` of the way from this point to `other`.
    pub(crate) fn lerp(self, other: Point, t: f64) -> Point {
        self.to_vec2().lerp(other.to_vec2(), t).to_point()
    }

    /// The point halfway between this point and `other`.
    pub(crate) const fn midpoint(self, other: Point) -> Point {
        Point::new(
            f64::midpoint(self.x, other.x),
            f64::midpoint(self.y, other.y),
        )
    }
}

impl From<(f64, f64)> for Point {
    fn from((x, y): (f64, f64)) -> Point {
        Point { x, y }
    }
}

impl Add<Vec2> for Point {
    type Output = Point;

    fn add(self, other: Vec2) -> Self {
        Point::new(self.x + other.x, self.y + other.y)
    }
}

impl AddAssign<Vec2> for Point {
    fn add_assign(&mut self, other: Vec2) {
        *self = *self + other;
    }
}

impl Sub<Vec2> for Point {
    type Output = Point;

    fn sub(self, other: Vec2) -> Self {
        Point::new(self.x - other.x, self.y - other.y)
    }
}

impl SubAssign<Vec2> for Point {
    fn sub_assign(&mut self, other: Vec2) {
        *self = *self - other;
    }
}

impl Sub<Point> for Point {
    type Output = Vec2;

    fn sub(self, other: Point) -> Vec2 {
        Vec2::new(self.x - other.x, self.y - other.y)
    }
}

/// kurbo's form, `(x, y)`, which the frozen goldens of display lists read.
impl fmt::Debug for Point {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "({:?}, {:?})", self.x, self.y)
    }
}

#[cfg(test)]
mod tests {
    use super::Point;
    use crate::Vec2;

    impl Point {
        /// The Euclidean distance to `other`: the stroker's tests measure
        /// by it.
        pub(crate) fn distance(self, other: Point) -> f64 {
            (self - other).hypot()
        }
    }

    /// Ported from kurbo's `point::tests::point_arithmetic`.
    ///
    /// Verifies: REQ-GEOMETRY-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_point_moves_by_a_vector_and_two_points_differ_by_one() {
        assert_eq!(
            Point::new(0., 0.) - Vec2::new(10., 0.),
            Point::new(-10., 0.)
        );
        assert_eq!(
            Point::new(0., 0.) - Point::new(-5., 101.),
            Vec2::new(5., -101.)
        );
        assert_eq!(Point::new(1., 2.) + Vec2::new(3., 4.), Point::new(4., 6.));
        let mut moved = Point::ORIGIN;
        moved += Vec2::new(2., 3.);
        moved -= Vec2::new(1., 1.);
        assert_eq!(moved, Point::from((1., 2.)));
        assert_eq!(Point::default(), Point::ORIGIN);
    }

    /// Ported from kurbo's `point::tests::distance`.
    ///
    /// Verifies: REQ-GEOMETRY-1. Technique: partition. Oracle: specification.
    #[test]
    fn the_distance_of_two_points_is_their_euclidean_one() {
        assert_eq!(Point::new(0., 10.).distance(Point::new(0., 5.)), 5.);
        assert_eq!(Point::new(-11., 1.).distance(Point::new(-7., -2.)), 5.);
    }

    /// Verifies: REQ-GEOMETRY-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_point_between_two_is_their_weighted_mean() {
        let (a, b) = (Point::new(1., 2.), Point::new(5., -2.));
        assert_eq!(a.midpoint(b), Point::new(3., 0.));
        assert_eq!(a.lerp(b, 0.25), Point::new(2., 1.));
        assert_eq!(a.to_vec2(), Vec2::new(1., 2.));
    }

    /// Verifies: REQ-GEOMETRY-1. Technique: partition. Oracle: reference (kurbo 0.13.2's `Debug` of `Point`, which the frozen display lists were written with).
    #[test]
    fn a_point_is_written_as_kurbo_wrote_it() {
        assert_eq!(format!("{:?}", Point::new(1.0, 2.5)), "(1.0, 2.5)");
        assert_eq!(format!("{:?}", Point::new(-0.0, f64::NAN)), "(-0.0, NaN)");
        assert_eq!(format!("{:#?}", Point::new(1e300, 3.0)), "(1e300, 3.0)");
    }
}
