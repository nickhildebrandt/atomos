// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/param_curve.rs` by the Kurbo Authors, under the
// Apache-2.0 or MIT licence (ATTRIBUTION.md); trimmed to what the crate
// calls, the extrema held without `arrayvec`.

//! What a curve parametrised from 0 to 1 answers: its points, its pieces,
//! its derivative, its arc length, its signed area and its extrema.

use std::ops::Range;

use crate::roots::{self, Roots};
use crate::{Point, Rect};

/// The most extrema a segment reports: two in x and two in y, a cubic's.
pub(crate) const MAX_EXTREMA: usize = 4;

/// A curve parametrised by `t` from 0 to 1.
pub(crate) trait ParamCurve: Sized {
    /// The point at `t`.
    fn eval(&self, t: f64) -> Point;

    /// The piece of the curve from `range.start` to `range.end`.
    fn subsegment(&self, range: Range<f64>) -> Self;

    /// The point at 0, exactly the first point.
    fn start(&self) -> Point;

    /// The point at 1, exactly the last point.
    fn end(&self) -> Point;
}

/// A curve whose derivative is a curve.
pub(crate) trait ParamCurveDeriv {
    /// The derivative's type: of a cubic a quadratic, of a quadratic a
    /// line.
    type DerivResult: ParamCurve;

    /// The derivative, its points read as vectors.
    fn deriv(&self) -> Self::DerivResult;
}

/// A curve whose arc length is measured.
pub(crate) trait ParamCurveArclen: ParamCurve {
    /// The arc length, within `accuracy` (but for rounding where it is
    /// finer than an `f64` resolves).
    fn arclen(&self, accuracy: f64) -> f64;

    /// The parameter at arc length `arclen` from the start, within
    /// `accuracy`: 0 at or below nought, 1 at or beyond the whole length.
    ///
    /// The ITP method, measuring each step's piece from the last rather
    /// than from the start; it takes a bounded number of steps whatever the
    /// curve.
    fn inv_arclen(&self, arclen: f64, accuracy: f64) -> f64 {
        if arclen <= 0.0 {
            return 0.0;
        }
        let total = self.arclen(accuracy);
        if arclen >= total {
            return 1.0;
        }
        let mut t_last = 0.0;
        let mut arclen_last = 0.0;
        let epsilon = (accuracy / total).max(f64::EPSILON);
        let n = 1.0 - epsilon.log2().ceil().min(0.0);
        let inner_accuracy = accuracy / n;
        let f = |t: f64| {
            let (range, direction) = if t > t_last {
                (t_last..t, 1.0)
            } else {
                (t..t_last, -1.0)
            };
            let piece = self.subsegment(range).arclen(inner_accuracy);
            arclen_last += piece * direction;
            t_last = t;
            arclen_last - arclen
        };
        roots::solve_itp(f, 0.0, 1.0, epsilon, -arclen, total - arclen)
    }
}

/// A curve whose signed area is measured.
pub(crate) trait ParamCurveArea {
    /// The signed area between the curve and the origin, by Green's
    /// theorem: the sum over a closed path's segments is the path's signed
    /// area, positive where it runs clockwise and y points down (the
    /// shoelace formula's variant of
    /// <https://github.com/Pomax/bezierinfo/issues/44>).
    fn signed_area(&self) -> f64;
}

/// A curve that reports its extrema.
pub(crate) trait ParamCurveExtrema: ParamCurve {
    /// The parameters inside (0, 1) at which x or y is extreme, in
    /// increasing order.
    fn extrema(&self) -> Roots<MAX_EXTREMA>;

    /// The smallest rectangle that holds the curve from 0 to 1: its end
    /// points and its extrema.
    fn bounding_box(&self) -> Rect {
        let mut bounds = Rect::from_points(self.start(), self.end());
        for t in self.extrema() {
            bounds = bounds.union_pt(self.eval(t));
        }
        bounds
    }
}
