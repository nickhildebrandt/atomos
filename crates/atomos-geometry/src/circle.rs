// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/circle.rs` by the Kurbo Authors, under the
// Apache-2.0 or MIT licence (ATTRIBUTION.md); trimmed to what atomos calls,
// `center` named `centre`. The bound on a circle's segments is atomos's own.

//! A circle.

use std::f64::consts::{FRAC_PI_2, PI};
use std::iter;

use crate::arc::{radius_over_tolerance, turn_divisions, whole};
use crate::{PathEl, Point, Rect, Shape};

/// The ratio of radius to tolerance below which four segments of
/// Mortensen's handles hold a circle (their error is 1.9608e-4 of the
/// radius; <http://spencermortensen.com/articles/bezier-circle/>).
const FOUR_SEGMENTS_BELOW: f64 = 1.0 / 1.9608e-4;

/// The handle length, over the radius, of a quarter circle of least error.
const MORTENSEN_ARM: f64 = 0.551_915_024_494;

/// A circle.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Circle {
    /// The centre.
    pub centre: Point,
    /// The radius; a negative one draws the same circle.
    pub radius: f64,
}

impl Circle {
    /// The circle about `centre` of `radius`.
    pub fn new(centre: impl Into<Point>, radius: f64) -> Self {
        Self {
            centre: centre.into(),
            radius,
        }
    }
}

impl Shape for Circle {
    /// The circle from its rightmost point towards positive angles, closed:
    /// four cubic segments where they hold it within `tolerance`, else
    /// `ceil((1.1163 r / tolerance)^(1/6))`, the ratio `r / tolerance` taken
    /// at most 2^52 (a tolerance of nought, below nought or NaN as that), so
    /// at most 414 segments.
    fn path_elements(&self, tolerance: f64) -> impl Iterator<Item = PathEl> {
        let ratio = radius_over_tolerance(self.radius.abs(), tolerance);
        let (n, arm_len) = if ratio < FOUR_SEGMENTS_BELOW {
            (4, MORTENSEN_ARM)
        } else {
            let n = whole(turn_divisions(ratio).ceil());
            (n, (4.0 / 3.0) * (FRAC_PI_2 / f64::from(n)).tan())
        };
        let delta = 2.0 * PI / f64::from(n);
        let (centre, r) = (self.centre, self.radius);
        let curves = (1..=n).map(move |index| {
            let th1 = delta * f64::from(index);
            let (s0, c0) = (th1 - delta).sin_cos();
            let (s1, c1) = if index == n {
                (0.0, 1.0)
            } else {
                th1.sin_cos()
            };
            PathEl::CurveTo(
                Point::new(
                    centre.x + r * (c0 - arm_len * s0),
                    centre.y + r * (s0 + arm_len * c0),
                ),
                Point::new(
                    centre.x + r * (c1 + arm_len * s1),
                    centre.y + r * (s1 - arm_len * c1),
                ),
                Point::new(centre.x + r * c1, centre.y + r * s1),
            )
        });
        iter::once(PathEl::MoveTo(Point::new(centre.x + r, centre.y)))
            .chain(curves)
            .chain(iter::once(PathEl::ClosePath))
    }

    fn area(&self) -> f64 {
        PI * self.radius.powi(2)
    }

    fn bounding_box(&self) -> Rect {
        let r = self.radius.abs();
        Rect::new(
            self.centre.x - r,
            self.centre.y - r,
            self.centre.x + r,
            self.centre.y + r,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::f64::consts::PI;

    use crate::{Circle, PathEl, Point, Rect, Shape};

    /// Ported from kurbo's `circle::tests::area_sign`, its winding numbers
    /// not taken.
    ///
    /// Verifies: REQ-GEOMETRY-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_circle_s_area_is_its_path_s_whatever_the_radius_sign() {
        let centre = Point::new(5.0, 5.0);
        for radius in [5.0, -5.0] {
            let circle = Circle::new(centre, radius);
            assert!((circle.area() - 25.0 * PI).abs() < 1e-7);
            assert!((circle.area() - circle.to_path(1e-9).area()).abs() < 1e-7);
            assert_eq!(circle.bounding_box(), Rect::new(0.0, 0.0, 10.0, 10.0));
        }
    }

    /// Verifies: REQ-GEOMETRY-3. Technique: boundary. Oracle: specification.
    #[test]
    fn a_coarse_tolerance_takes_four_segments_of_least_error() {
        let circle = Circle::new((1.0, 2.0), 1.0);
        let elements: Vec<PathEl> = circle.path_elements(1e-3).collect();
        assert_eq!(elements.len(), 6);
        assert_eq!(elements[0], PathEl::MoveTo(Point::new(2.0, 2.0)));
        let arm = 0.551_915_024_494;
        let near = |element: PathEl, expected: [(f64, f64); 3]| {
            let close =
                |point: Point, (x, y): (f64, f64)| (point - Point::new(x, y)).hypot() < 1e-15;
            let [first, second, third] = expected;
            assert!(
                matches!(
                    element,
                    PathEl::CurveTo(p1, p2, p3)
                        if close(p1, first) && close(p2, second) && close(p3, third)
                ),
                "{element:?}"
            );
        };
        near(
            elements[1],
            [(2.0, 2.0 + arm), (1.0 + arm, 3.0), (1.0, 3.0)],
        );
        near(
            elements[4],
            [(1.0 + arm, 1.0), (2.0, 2.0 - arm), (2.0, 2.0)],
        );
        assert_eq!(elements[5], PathEl::ClosePath);
        // Just below the ratio four segments hold, and at it.
        assert_eq!(
            Circle::new(Point::ORIGIN, 1.0)
                .path_elements(1.9609e-4)
                .count(),
            6
        );
        assert_eq!(
            Circle::new(Point::ORIGIN, 1.0)
                .path_elements(1.9608e-4)
                .count(),
            7
        );
    }

    /// Verifies: REQ-GEOMETRY-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_circle_s_segments_stay_within_the_tolerance() {
        use crate::CubicBez;
        use crate::param_curve::ParamCurve;

        for tolerance in [1e-3, 1e-6, 1e-9] {
            let circle = Circle::new((3.0, -4.0), 100.0);
            let mut from = Point::ORIGIN;
            for element in circle.path_elements(tolerance) {
                match element {
                    PathEl::MoveTo(p) => from = p,
                    PathEl::CurveTo(p1, p2, p3) => {
                        let cubic = CubicBez::new(from, p1, p2, p3);
                        for step in 0..=16 {
                            let point = cubic.eval(f64::from(step) / 16.0);
                            let miss = ((point - circle.centre).hypot() - 100.0).abs();
                            assert!(miss < tolerance, "{tolerance}: {miss}");
                        }
                        from = p3;
                    }
                    other => assert_eq!(other, PathEl::ClosePath),
                }
            }
            assert_eq!(from, Point::new(103.0, -4.0));
        }
    }

    /// Verifies: REQ-GEOMETRY-3, REQ-GEOMETRY-8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_circle_s_segments_are_bounded_whatever_its_tolerance_or_radius() {
        let count = |radius: f64, tolerance: f64| {
            Circle::new(Point::ORIGIN, radius)
                .path_elements(tolerance)
                .count()
        };
        // The finest: 414 segments, a move and a close.
        for tolerance in [0.0, -1.0, f64::NAN, 1e-300] {
            assert_eq!(count(1.0, tolerance), 416);
        }
        assert_eq!(count(f64::INFINITY, 1.0), 416);
        assert_eq!(count(f64::NAN, 1.0), 416);
        assert_eq!(count(1.0, f64::INFINITY), 6);
        assert_eq!(count(0.0, 1.0), 6);
        let nan = Circle::new(Point::ORIGIN, f64::NAN);
        assert!(nan.area().is_nan());
        let bounds = nan.bounding_box();
        assert!(bounds.x0.is_nan() && bounds.y1.is_nan());
    }
}
