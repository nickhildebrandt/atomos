// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/quadbez.rs` by the Kurbo Authors, under the
// Apache-2.0 or MIT licence (ATTRIBUTION.md); trimmed to what the crate
// calls, the extrema held without `arrayvec`.

//! A quadratic Bezier segment.

use std::ops::Range;

use crate::param_curve::{
    MAX_EXTREMA, ParamCurve, ParamCurveArclen, ParamCurveArea, ParamCurveDeriv, ParamCurveExtrema,
};
use crate::roots::Roots;
use crate::{CubicBez, Line, Point};

/// A quadratic Bezier segment from `p0` to `p2`, its control point `p1`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct QuadBez {
    /// The start point.
    pub(crate) p0: Point,
    /// The control point.
    pub(crate) p1: Point,
    /// The end point.
    pub(crate) p2: Point,
}

impl QuadBez {
    /// The segment from `p0` to `p2` with the control point `p1`.
    pub(crate) fn new(p0: impl Into<Point>, p1: impl Into<Point>, p2: impl Into<Point>) -> Self {
        QuadBez {
            p0: p0.into(),
            p1: p1.into(),
            p2: p2.into(),
        }
    }

    /// The cubic segment that is exactly this one.
    pub(crate) fn raise(&self) -> CubicBez {
        CubicBez::new(
            self.p0,
            self.p0 + (2.0 / 3.0) * (self.p1 - self.p0),
            self.p2 + (2.0 / 3.0) * (self.p1 - self.p2),
            self.p2,
        )
    }
}

impl ParamCurve for QuadBez {
    fn eval(&self, t: f64) -> Point {
        let mt = 1.0 - t;
        (self.p0.to_vec2() * (mt * mt)
            + (self.p1.to_vec2() * (mt * 2.0) + self.p2.to_vec2() * t) * t)
            .to_point()
    }

    fn subsegment(&self, range: Range<f64>) -> QuadBez {
        let (t0, t1) = (range.start, range.end);
        let p0 = self.eval(t0);
        let p2 = self.eval(t1);
        let p1 = p0 + (self.p1 - self.p0).lerp(self.p2 - self.p1, t0) * (t1 - t0);
        QuadBez { p0, p1, p2 }
    }

    fn start(&self) -> Point {
        self.p0
    }

    fn end(&self) -> Point {
        self.p2
    }
}

impl ParamCurveDeriv for QuadBez {
    type DerivResult = Line;

    fn deriv(&self) -> Line {
        Line::new(
            (2.0 * (self.p1 - self.p0)).to_point(),
            (2.0 * (self.p2 - self.p1)).to_point(),
        )
    }
}

impl ParamCurveArclen for QuadBez {
    /// By the closed form of
    /// <http://www.malczak.linuxpl.com/blog/quadratic-bezier-curve-length/>,
    /// with Legendre-Gauss quadrature where the segment is nearly straight
    /// and the closed form loses its precision; better than 1e-13 over the
    /// whole range, whatever `accuracy` asks.
    fn arclen(&self, _accuracy: f64) -> f64 {
        let d2 = self.p0.to_vec2() - 2.0 * self.p1.to_vec2() + self.p2.to_vec2();
        let a = d2.hypot2();
        let d1 = self.p1 - self.p0;
        let c = d1.hypot2();
        if a < 5e-4 * c {
            // Nearly straight: three-point quadrature, after Behdad in
            // https://github.com/Pomax/BezierInfo-2/issues/77
            let v0 = (-0.492_943_519_233_745 * self.p0.to_vec2()
                + 0.430_331_482_911_935 * self.p1.to_vec2()
                + 0.062_612_036_321_810_2 * self.p2.to_vec2())
            .hypot();
            let v1 = ((self.p2 - self.p0) * 0.444_444_444_444_444_4).hypot();
            let v2 = (-0.062_612_036_321_810_2 * self.p0.to_vec2()
                - 0.430_331_482_911_935 * self.p1.to_vec2()
                + 0.492_943_519_233_745 * self.p2.to_vec2())
            .hypot();
            return v0 + v1 + v2;
        }
        let b = 2.0 * d2.dot(d1);
        let sabc = (a + b + c).sqrt();
        let a2 = a.powf(-0.5);
        let a32 = a2.powi(3);
        let c2 = 2.0 * c.sqrt();
        let ba_c2 = b * a2 + c2;
        let v0 = 0.25 * a2 * a2 * b * (2.0 * sabc - c2) + sabc;
        // Whether ba_c2 is small, scale-invariantly: a2 is unchanged by
        // reversing the parametrisation.
        if ba_c2 * a2 < 1e-13 {
            // A sharp kink.
            v0
        } else {
            v0 + 0.25
                * a32
                * (4.0 * c * a - b * b)
                * (((2.0 * a + b) * a2 + 2.0 * sabc) / ba_c2).ln()
        }
    }
}

impl ParamCurveArea for QuadBez {
    fn signed_area(&self) -> f64 {
        (self.p0.x * (2.0 * self.p1.y + self.p2.y) + 2.0 * self.p1.x * (self.p2.y - self.p0.y)
            - self.p2.x * (self.p0.y + 2.0 * self.p1.y))
            * (1.0 / 6.0)
    }
}

impl ParamCurveExtrema for QuadBez {
    fn extrema(&self) -> Roots<MAX_EXTREMA> {
        let mut result = Roots::new();
        let d0 = self.p1 - self.p0;
        let d1 = self.p2 - self.p1;
        let dd = d1 - d0;
        for (first, change) in [(d0.x, dd.x), (d0.y, dd.y)] {
            // Written so that a NaN yields no extremum.
            let t = -first / change;
            if t > 0.0 && t < 1.0 {
                result.push(t);
            }
        }
        result.sort();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::QuadBez;
    use crate::param_curve::{
        ParamCurve, ParamCurveArclen, ParamCurveArea, ParamCurveDeriv, ParamCurveExtrema,
    };
    use crate::{Affine, Point, Rect};

    /// Asserts that `p0` and `p1` are within `epsilon` of each other.
    fn assert_near(p0: Point, p1: Point, epsilon: f64) {
        assert!((p1 - p0).hypot() < epsilon, "{p0:?} != {p1:?}");
    }

    /// `q` with each of its points transformed by `a`.
    fn transformed(a: Affine, q: QuadBez) -> QuadBez {
        QuadBez::new(a * q.p0, a * q.p1, a * q.p2)
    }

    /// Ported from kurbo's `quadbez::tests::quadbez_deriv`.
    ///
    /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: relation (the difference quotient).
    #[test]
    fn the_derivative_is_the_limit_of_the_difference_quotient() {
        let q = QuadBez::new((0.0, 0.0), (0.0, 0.5), (1.0, 1.0));
        let deriv = q.deriv();
        let delta = 1e-6;
        for i in 0..=10 {
            let t = f64::from(i) / 10.0;
            let approximated = (q.eval(t + delta) - q.eval(t)) * delta.recip();
            assert!((deriv.eval(t).to_vec2() - approximated).hypot() < delta * 2.0);
        }
    }

    /// Ported from kurbo's `quadbez::tests::quadbez_arclen` and
    /// `quadbez_arclen_pathological`.
    ///
    /// Verifies: REQ-GEOMETRY-2. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn the_arc_length_is_the_closed_form_s_within_any_accuracy() {
        let q = QuadBez::new((0.0, 0.0), (0.0, 0.5), (1.0, 1.0));
        let length = 0.5 * 5.0f64.sqrt() + 0.25 * (2.0 + 5.0f64.sqrt()).ln();
        for i in 0..12 {
            let accuracy = 0.1f64.powi(i);
            assert!((q.arclen(accuracy) - length).abs() < accuracy);
        }
        // A kink: the control point just beyond the end.
        let kinked = QuadBez::new((-1.0, 0.0), (1.03, 0.0), (1.0, 0.0));
        assert!((kinked.arclen(1e-11) - 2.000_873_786_416_73).abs() < 1e-11);
        // Nearly straight: the quadrature, against the sum of 100,000
        // chords.
        let straight = QuadBez::new((0.0, 0.0), (1.0, 0.001), (2.0, 0.0));
        let chords: f64 = (0..100_000)
            .map(|i| {
                let t = f64::from(i) / 100_000.0;
                (straight.eval(t + 1e-5) - straight.eval(t)).hypot()
            })
            .sum();
        assert!((straight.arclen(1e-9) - chords).abs() < 1e-9);
        // An exact cusp, where the closed form's ba_c2 vanishes.
        let cusp = QuadBez::new((0.0, 0.0), (1.0, 0.0), (0.0, 0.0));
        assert!((cusp.arclen(1e-9) - 1.0).abs() < 1e-12);
    }

    /// Ported from kurbo's `quadbez::tests::perimeter_not_nan` (its
    /// regression of kurbo issue 477).
    ///
    /// Verifies: REQ-GEOMETRY-8. Technique: boundary. Oracle: invariant.
    #[test]
    fn a_segment_with_its_control_point_on_its_end_has_a_finite_length() {
        let q = QuadBez::new((2685., -1251.), (2253., -1303.), (2253., -1303.));
        let length = q.arclen(1e-6);
        assert!((length - (2685.0f64 - 2253.0).hypot(52.0)).abs() < 1e-6);
    }

    /// Ported from kurbo's `quadbez::tests::quadbez_subsegment`.
    ///
    /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: relation.
    #[test]
    fn a_piece_runs_through_the_points_of_its_range() {
        let q = QuadBez::new((3.1, 4.1), (5.9, 2.6), (5.3, 5.8));
        let (t0, t1) = (0.1, 0.8);
        let piece = q.subsegment(t0..t1);
        for i in 0..=10 {
            let t = f64::from(i) / 10.0;
            assert_near(q.eval(t0 + t * (t1 - t0)), piece.eval(t), 1e-12);
        }
        assert_eq!((q.start(), q.end()), (q.p0, q.p2));
    }

    /// Ported from kurbo's `quadbez::tests::quadbez_raise`.
    ///
    /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: relation.
    #[test]
    fn the_raised_cubic_is_the_same_curve() {
        let q = QuadBez::new((3.1, 4.1), (5.9, 2.6), (5.3, 5.8));
        let c = q.raise();
        let (qd, cd) = (q.deriv(), c.deriv());
        for i in 0..=10 {
            let t = f64::from(i) / 10.0;
            assert_near(q.eval(t), c.eval(t), 1e-12);
            assert_near(qd.eval(t), cd.eval(t), 1e-12);
        }
    }

    /// Ported from kurbo's `quadbez::tests::quadbez_signed_area`.
    ///
    /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: specification.
    #[test]
    fn the_signed_area_is_that_under_the_parabola_and_moves_with_it() {
        // y = 1 - x^2
        let q = QuadBez::new((1.0, 0.0), (0.5, 1.0), (0.0, 1.0));
        let area = |a: Affine| transformed(a, q).signed_area();
        assert!((q.signed_area() - 2.0 / 3.0).abs() < 1e-12);
        assert!((area(Affine::rotate(0.5)) - 2.0 / 3.0).abs() < 1e-12);
        assert!((area(Affine::translate((0.0, 1.0))) - 3.5 / 3.0).abs() < 1e-12);
        assert!((area(Affine::translate((1.0, 0.0))) - 3.5 / 3.0).abs() < 1e-12);
    }

    /// Ported from kurbo's `quadbez::tests::quadbez_extrema`.
    ///
    /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: specification.
    #[test]
    fn the_extrema_are_where_a_coordinate_turns_in_order() {
        // y = x^2
        let q = QuadBez::new((-1.0, 1.0), (0.0, -1.0), (1.0, 1.0));
        let extrema = q.extrema();
        assert_eq!(extrema.len(), 1);
        assert!((extrema[0] - 0.5).abs() < 1e-6);
        assert_eq!(q.bounding_box(), Rect::new(-1.0, 0.0, 1.0, 1.0));
        for q in [
            QuadBez::new((0.0, 0.5), (1.0, 1.0), (0.5, 0.0)),
            QuadBez::new((0.5, 0.0), (1.0, 1.0), (0.0, 0.5)),
        ] {
            let extrema = q.extrema();
            assert_eq!(extrema.len(), 2);
            assert!((extrema[0] - 1.0 / 3.0).abs() < 1e-6);
            assert!((extrema[1] - 2.0 / 3.0).abs() < 1e-6);
        }
    }

    /// Verifies: REQ-GEOMETRY-8. Technique: partition. Oracle: specification.
    #[test]
    fn a_segment_of_nan_points_has_no_extremum_and_a_nan_length() {
        let q = QuadBez::new((f64::NAN, 0.0), (1.0, f64::NAN), (2.0, 0.0));
        assert!(q.extrema().is_empty());
        assert!(q.arclen(1e-9).is_nan());
        let straight = QuadBez::new((0.0, 0.0), (1.0, 0.0), (2.0, 0.0));
        assert!(straight.extrema().is_empty());
    }
}
