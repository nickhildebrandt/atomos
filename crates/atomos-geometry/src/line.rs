// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/line.rs` by the Kurbo Authors, under the
// Apache-2.0 or MIT licence (ATTRIBUTION.md); trimmed to what the crate
// calls, its inverse arc length bounded to the line.

//! A line segment.

use std::ops::Range;

use crate::param_curve::{
    MAX_EXTREMA, ParamCurve, ParamCurveArclen, ParamCurveArea, ParamCurveExtrema,
};
use crate::roots::Roots;
use crate::{Point, Vec2};

/// A line segment from `p0` to `p1`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Line {
    /// The start point.
    pub(crate) p0: Point,
    /// The end point.
    pub(crate) p1: Point,
}

impl Line {
    /// The line from `p0` to `p1`.
    pub(crate) fn new(p0: impl Into<Point>, p1: impl Into<Point>) -> Line {
        Line {
            p0: p0.into(),
            p1: p1.into(),
        }
    }

    /// The displacement from the start to the end.
    fn displacement(&self) -> Vec2 {
        self.p1 - self.p0
    }
}

impl ParamCurve for Line {
    fn eval(&self, t: f64) -> Point {
        self.p0.lerp(self.p1, t)
    }

    fn subsegment(&self, range: Range<f64>) -> Line {
        Line {
            p0: self.eval(range.start),
            p1: self.eval(range.end),
        }
    }

    fn start(&self) -> Point {
        self.p0
    }

    fn end(&self) -> Point {
        self.p1
    }
}

impl ParamCurveArclen for Line {
    fn arclen(&self, _accuracy: f64) -> f64 {
        self.displacement().hypot()
    }

    /// The share of the length, 0 at or below nought and 1 at or beyond
    /// the length, so that a line of no length answers a parameter too.
    fn inv_arclen(&self, arclen: f64, _accuracy: f64) -> f64 {
        let length = self.displacement().hypot();
        if arclen <= 0.0 {
            0.0
        } else if arclen >= length {
            1.0
        } else {
            arclen / length
        }
    }
}

impl ParamCurveArea for Line {
    fn signed_area(&self) -> f64 {
        self.p0.to_vec2().cross(self.p1.to_vec2()) * 0.5
    }
}

impl ParamCurveExtrema for Line {
    /// None: a line's coordinates are extreme at its ends.
    fn extrema(&self) -> Roots<MAX_EXTREMA> {
        Roots::new()
    }
}

#[cfg(test)]
mod tests {
    use super::Line;
    use crate::param_curve::{ParamCurve, ParamCurveArclen, ParamCurveArea, ParamCurveExtrema};
    use crate::{Point, Rect};

    /// Ported from kurbo's `line::tests::line_arclen`.
    ///
    /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_line_s_length_and_the_parameter_of_a_length_are_its_share() {
        let l = Line::new((0.0, 0.0), (1.0, 1.0));
        let length = 2.0f64.sqrt();
        assert!((l.arclen(1e-9) - length).abs() < 1e-15);
        assert!((l.inv_arclen(length / 3.0, 1e-9) - 1.0 / 3.0).abs() < 1e-15);
        assert_eq!(l.inv_arclen(-1.0, 1e-9), 0.0);
        assert_eq!(l.inv_arclen(2.0, 1e-9), 1.0);
    }

    /// Verifies: REQ-GEOMETRY-8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_line_of_no_length_answers_its_ends_for_any_length() {
        let point = Line::new((2.0, 2.0), (2.0, 2.0));
        assert_eq!(point.inv_arclen(0.5, 1e-9), 1.0);
        assert_eq!(point.inv_arclen(0.0, 1e-9), 0.0);
        assert!(point.inv_arclen(f64::NAN, 1e-9).is_nan());
    }

    /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_line_s_points_pieces_area_and_bounds_are_its_ends() {
        let l = Line::new((1.0, 4.0), (3.0, 0.0));
        assert_eq!(l.eval(0.5), Point::new(2.0, 2.0));
        assert_eq!((l.start(), l.end()), (l.p0, l.p1));
        assert_eq!(l.subsegment(0.25..0.75), Line::new((1.5, 3.0), (2.5, 1.0)));
        // The triangle with the origin: (1 * 0 - 4 * 3) / 2.
        assert_eq!(l.signed_area(), -6.0);
        assert!(l.extrema().is_empty());
        assert_eq!(l.bounding_box(), Rect::new(1.0, 0.0, 3.0, 4.0));
    }
}
