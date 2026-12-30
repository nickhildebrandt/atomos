// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/offset.rs` by the Kurbo Authors, under the
// Apache-2.0 or MIT licence (ATTRIBUTION.md): its fits and its geometric
// bounds; the directions of the hull bound kept without a fixed-capacity
// vector, and the file of their own, are atomos's.

//! The fits of an offset's piece and the strict bounds of their error.
//!
//! Each fit gives the parameters `(a, b)` of an approximation in the form
//! [`CubicOffset::apply`](super::CubicOffset) takes; none depends on the
//! offset distance.

use super::{Fit, OffsetRec};
use crate::roots::solve_quadratic;
use crate::{CubicBez, ParamCurve, ParamCurveDeriv, Vec2};

/// The least determinant for which a linear fit is tried.
///
/// The determinant of the one-point fit is `sin(theta)`, `theta` the angle
/// between the endpoint tangents, so the fit is singular both for a
/// straight piece and for a half turn.
const DET_EPSILON: f64 = 1e-9;

/// Arc drawing.
///
/// `D` is the standard cubic approximation of the arc of the unit circle
/// from one endpoint normal to the other. It is always defined, and exact
/// for a straight piece; its error is of the fourth order in the piece's
/// length.
pub(super) fn draw_arc(utan0: Vec2, utan1: Vec2) -> (f64, f64) {
    // With theta the angle from utan1 to utan0, the handle of the standard
    // arc approximation is
    // 4/3 tan(theta / 4) = 4/3 sin(theta / 2) / (1 + cos(theta / 2)).
    let cos_th = utan1.dot(utan0);
    let sin_th = utan1.cross(utan0);
    let cos_half = f64::midpoint(1.0, cos_th).max(0.0).sqrt();
    let sin_half = (0.5 * (1.0 - cos_th)).max(0.0).sqrt().copysign(sin_th);
    let a = (4.0 / 3.0) * sin_half / (1.0 + cos_half);
    (a, -a)
}

/// One-point shape control.
///
/// It solves `D(1/2) = n(1/2)`, so that at `t = 1/2` the approximation
/// passes through the offset's point at that parameter, with no tangential
/// error there; its error is of the fifth order in the piece's length. It
/// is the shape control of Yang and Huang, "A New Shape Control and
/// Classification for Cubic Bezier Curves" (1993).
///
/// None where the endpoint tangents are parallel, where the system is
/// singular, as for a symmetric S-shaped piece, or where the derivative of
/// the source vanishes at the midpoint.
pub(super) fn one_point(seg: &CubicBez, rec: &OffsetRec) -> Option<(f64, f64)> {
    let det = rec.utan0.cross(rec.utan1);
    if det.abs() < DET_EPSILON {
        return None;
    }
    let n0 = rec.utan0.turn_90();
    let n1 = rec.utan1.turn_90();
    let n_mid = unit_normal(seg, 0.5)?;
    // D(1/2) = (n0 + n1) / 2 + 3/8 (a utan0 + b utan1), which must equal
    // n_mid.
    let rhs = (8.0 / 3.0) * (n_mid - 0.5 * (n0 + n1));
    let a = rhs.cross(rec.utan1) / det;
    let b = rec.utan0.cross(rhs) / det;
    Some((a, b))
}

/// Two-point linear.
///
/// It solves `D(t) . n(t) = 1` at `t = 1/3` and `t = 2/3`: the part of `D`
/// along the source's normal at the same parameter is one. Unlike
/// one-point it stays well conditioned where the endpoint tangents are
/// parallel, as they can be where the piece holds an inflection. It does
/// not control the tangential error, and its error is of the fourth order
/// in the piece's length in general, but of the fifth where the piece holds
/// an inflection, which is where it is used: the error of the slip is in
/// proportion to the curvature, which vanishes there.
///
/// None where the system is singular, as where the source is a parabola.
pub(super) fn two_point(seg: &CubicBez, rec: &OffsetRec) -> Option<(f64, f64)> {
    let n0 = rec.utan0.turn_90();
    let n1 = rec.utan1.turn_90();
    let mut matrix = [[0.0; 2]; 2];
    let mut rhs = [0.0; 2];
    for (i, t) in [1.0 / 3.0, 2.0 / 3.0].into_iter().enumerate() {
        let n = unit_normal(seg, t)?;
        let mt = 1.0 - t;
        // The Bernstein basis of the four control points at t.
        let w0 = mt * mt * mt;
        let w1 = 3.0 * mt * mt * t;
        let w2 = 3.0 * mt * t * t;
        let w3 = t * t * t;
        matrix[i] = [w1 * rec.utan0.dot(n), w2 * rec.utan1.dot(n)];
        rhs[i] = 1.0 - ((w0 + w1) * n0 + (w2 + w3) * n1).dot(n);
    }
    let det = matrix[0][0] * matrix[1][1] - matrix[0][1] * matrix[1][0];
    if det.abs() < DET_EPSILON {
        return None;
    }
    let a = (rhs[0] * matrix[1][1] - matrix[0][1] * rhs[1]) / det;
    let b = (matrix[0][0] * rhs[1] - rhs[0] * matrix[1][0]) / det;
    Some((a, b))
}

/// The unit normal of a cubic at `t`; none where its derivative vanishes.
fn unit_normal(c: &CubicBez, t: f64) -> Option<Vec2> {
    const TAN_EPSILON: f64 = 1e-12;
    let tan = c.deriv().eval(t).to_vec2();
    let len = tan.hypot();
    if len < TAN_EPSILON {
        return None;
    }
    Some(tan.turn_90() / len)
}

/// A bound on the distance between the approximation and the offset at
/// equal parameter, from convex hulls alone.
///
/// The error at equal parameter is `|d| |D(t) - n(t)|`. `D(t)` lies in the
/// convex hull of its control points. The direction of `C'(t)` lies in the
/// cone the control points of the hodograph span, so `n(t)` lies on an arc
/// of the unit circle between the normals they give. The distance between
/// a point of the hull and a point of the arc is greatest at a vertex of the
/// one and an endpoint of the other.
///
/// The bound is of the first order in the piece's turning, so it serves
/// only a piece nearly straight against the tolerance. It depends on
/// directions alone, so it stays valid where the derivative vanishes at an
/// endpoint, given robust endpoint tangents. None where the cone spans a
/// quarter turn or more.
#[expect(
    clippy::neg_cmp_op_on_partial_ord,
    reason = "written so that a NaN fails each test the bound depends on"
)]
pub(super) fn hull_bound(seg: &CubicBez, rec: &OffsetRec, delta: &CubicBez, d: f64) -> Option<f64> {
    const TAN_EPSILON: f64 = 1e-12;
    // The directions of the hodograph's control points: the outer ones are
    // the endpoint tangents, the middle one is taken where it is not nought.
    let middle = seg.p2 - seg.p1;
    let middle_len = middle.hypot();
    let middle = (middle_len > TAN_EPSILON).then(|| middle / middle_len);
    let directions = [Some(rec.utan0), middle, Some(rec.utan1)];
    let directions = directions.iter().flatten();
    for (i, later) in directions.clone().enumerate() {
        for earlier in directions.clone().take(i) {
            if !(later.dot(*earlier) > 0.0) {
                return None;
            }
        }
    }

    let mut worst = 0.0_f64;
    for direction in directions {
        let normal = direction.turn_90();
        for vertex in [delta.p0, delta.p1, delta.p2, delta.p3] {
            let vertex = vertex.to_vec2();
            // The argument needs each vertex within a quarter turn of each
            // normal.
            if !(vertex.dot(normal) > 0.0) {
                return None;
            }
            worst = worst.max((vertex - normal).hypot2());
        }
    }
    Some(d.abs() * worst.sqrt())
}

/// A bound on the distance between any approximation and the offset at
/// equal parameter, by the triangle inequality alone.
///
/// `D(t)` lies in the convex hull of its control points, and `n(t)` has unit
/// length, so `|d D(t) - d n(t)|` is at most `|d|` times one plus the
/// largest norm of a control point. That holds for any piece and any fit,
/// across cusps and whatever the turning, but it is never less than `2 |d|`,
/// so it serves only a stroke thin against the tolerance. There it accepts,
/// even at the root, pieces that turn too far for [`hull_bound`].
pub(super) fn hairline_bound(delta: &CubicBez, d: f64) -> f64 {
    let mut largest = 0.0_f64;
    for p in [delta.p0, delta.p1, delta.p2, delta.p3] {
        largest = largest.max(p.to_vec2().hypot2());
    }
    d.abs() * (largest.sqrt() + 1.0)
}

/// A bound on the error of arc drawing on a small piece.
///
/// Suppose the source's tangent turns monotonically over the piece. Then
/// the source's normal traverses the arc of the unit circle from one
/// endpoint normal to the other exactly once. Arc drawing makes `D` the
/// standard cubic approximation of that arc, whose direction traverses the
/// same arc once, and whose length is within `epsilon` of one. Pair each
/// point of the approximation with the offset's point whose normal has the
/// same direction: the two differ by the distance between two points of the
/// source piece at most, plus `|d| epsilon`.
///
/// The Frechet distance is therefore the diameter of the source piece plus
/// `|d| epsilon` at most. The bound does not depend on the parametrisation,
/// which is essential: near a cusp of the source the tangent turns very
/// unevenly in the parameter, and every bound comparing the curves at
/// related parameters fails.
///
/// None where the tangent might not turn monotonically, turns through more
/// than about a right angle, or the approximation is not plain arc
/// drawing.
#[expect(
    clippy::neg_cmp_op_on_partial_ord,
    reason = "written so that a NaN fails each test the bound depends on"
)]
pub(super) fn small_piece_bound(
    seg: &CubicBez,
    rec: &OffsetRec,
    middle: Vec2,
    arc: &Fit,
    d: f64,
) -> Option<f64> {
    if arc.clamped {
        return None;
    }
    // The tangent turns monotonically where the hodograph's control points
    // are in angular order. The outer ones may vanish, so the endpoint
    // tangents give their directions. `middle` is the middle one, up to
    // scale (`CubicOffset::hodograph_middle`).
    let turn_0 = rec.utan0.cross(middle);
    let turn_1 = middle.cross(rec.utan1);
    let turn = rec.utan0.cross(rec.utan1);
    let all_one_way = (turn_0 >= 0.0 && turn_1 >= 0.0 && turn >= 0.0)
        || (turn_0 <= 0.0 && turn_1 <= 0.0 && turn <= 0.0);
    // Only turns whose angular order is unambiguous.
    let cos_th = rec.utan0.dot(rec.utan1);
    if !all_one_way || !(cos_th > 0.0) || !(rec.utan0.dot(middle) >= 0.0) {
        return None;
    }

    // The piece's diameter is at most the largest distance between two of
    // its control points.
    let points = [seg.p0, seg.p1, seg.p2, seg.p3];
    let mut diameter_squared = 0.0_f64;
    for (i, later) in points.iter().enumerate() {
        for earlier in &points[..i] {
            diameter_squared = diameter_squared.max((*later - *earlier).hypot2());
        }
    }

    // The largest radial error of the standard approximation of an arc of
    // angle theta is 2/27 sin^6(theta / 4) / cos^2(theta / 4).
    let cos_half = f64::midpoint(1.0, cos_th).sqrt();
    let cos_quarter_squared = f64::midpoint(1.0, cos_half);
    let sin_quarter_squared = 0.5 * (1.0 - cos_half);
    let epsilon = (2.0 / 27.0) * sin_quarter_squared.powi(3) / cos_quarter_squared;
    Some(diameter_squared.sqrt() + d.abs() * epsilon)
}

/// How far `c` runs past its end, along the direction from its end to its
/// last control point but one.
#[expect(
    clippy::neg_cmp_op_on_partial_ord,
    reason = "written so that a NaN length is no direction"
)]
pub(super) fn overshoot(c: &CubicBez) -> f64 {
    let dir = c.p2 - c.p3;
    let length = dir.hypot();
    if !(length > 0.0) {
        return 0.0;
    }
    let dir = dir / length;
    let x = [(c.p0 - c.p3).dot(dir), (c.p1 - c.p3).dot(dir), length, 0.0];
    let at = |u: f64| {
        let mu = 1.0 - u;
        x[0] * mu * mu * mu + 3.0 * mu * u * (x[1] * mu + x[2] * u) + x[3] * u * u * u
    };
    // The derivative, over 3, in the power basis.
    let (a, b, last) = (x[1] - x[0], x[2] - x[1], x[3] - x[2]);
    let mut most = x[0].max(0.0);
    for u in solve_quadratic(a, 2.0 * (b - a), a - 2.0 * b + last) {
        if u > 0.0 && u < 1.0 {
            most = most.max(at(u));
        }
    }
    most
}
