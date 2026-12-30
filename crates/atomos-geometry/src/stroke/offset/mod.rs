// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/offset.rs` by the Kurbo Authors, under the
// Apache-2.0 or MIT licence (ATTRIBUTION.md): the offset of a cubic on
// both sides at once and its recursion; the room a stroke's bound leaves
// it, which stops the recursion once it is spent, the sides written as
// segments that each have an end, and each tip kept in the slot of its
// minimum of the speed are atomos's own.

//! The offset curves of a cubic Bezier on both sides of a stroke.
//!
//! The design and its origins are in kurbo's issue 627
//! (linebender/kurbo#627).
//!
//! # The approximation
//!
//! Every approximation here is a linear perturbation of the source curve,
//! `A(t) = C(t) + d D(t)`, where `C` is the source piece, `d` the offset
//! distance, and the delta `D` a cubic Bezier approximating the unit normal
//! of `C`. The endpoints of `D` are the unit normals at the endpoints of
//! `C`, and its inner control points are displaced from them along the
//! endpoint tangents, so that `A` is G1 continuous with the true offset.
//! That leaves two parameters, the displacements `a` and `b`, and the three
//! approximations ([`fits`]) differ only in how they are found:
//!
//! - arc drawing, in which `D` is the standard cubic approximation of the
//!   unit circular arc between the endpoint normals;
//! - one-point shape control, which solves `D(1/2) = n(1/2)`;
//! - two-point linear, which solves `D(t) . n(t) = 1` at `t = 1/3` and
//!   `t = 2/3`, used where the piece holds an inflection.
//!
//! As `D` does not depend on `d`, both sides of a stroke share it wherever
//! no handle is clamped.
//!
//! # Error estimation and subdivision
//!
//! The error of an approximation is estimated from the osculating parabola
//! of the offset at eight samples ([`estimate`]). A piece that holds a cusp
//! of the offset is judged instead by the distance at equal parameter at
//! those samples, which stays valid across the cusp. Arc drawing can also
//! be accepted on geometric bounds, where the piece is small, thin, or
//! nearly straight against the tolerance.
//!
//! Before the recursion begins, the source is split at each sharp turn --
//! each near-cusp among them -- and on either side of it (the root
//! subdivision, [`regularise_and_split_tips`]). A piece that is not
//! accepted is split at a cusp of the offset where it holds one, and
//! otherwise at its parameter midpoint, but for a piece reaching toward a
//! near-cusp from some distance ([`CubicOffset::split_toward_tip`]).
//!
//! # The bound
//!
//! A piece at [`MAX_DEPTH`] is emitted whether or not it was accepted, so
//! the recursion of one cubic ends; and the stroke's bound leaves it room
//! for so many segments ([`Outputs`]), past which it stops at once: the
//! stroke is then refused, and what it holds is dropped.

mod estimate;
mod fits;

use std::cell::OnceCell;

use self::estimate::{
    ESTIMATE_SAFETY, FALLBACK_MAX_CUSP_RATIO, OSCULATING_MAX_CUSP_RATIO, OSCULATING_MAX_SLIP,
    Osculating, Samples,
};
use self::fits::{
    draw_arc, hairline_bound, hull_bound, one_point, overshoot, small_piece_bound, two_point,
};
use super::Side;
use crate::roots::Roots;
use crate::{CubicBez, ParamCurve, ParamCurveDeriv, PathSeg, QuadBez, Vec2};

/// The least distance between a subdivision point and either endpoint of
/// the piece, as a fraction of its parameter range.
const SPLIT_MARGIN: f64 = 1e-6;

/// The allowance for rounding added to every bound, in units in the last
/// place of the largest coordinate; see [`CubicOffset::accepts`].
const ROUND_ULPS: f64 = 8.0;

/// The deepest the recursion goes.
///
/// A guard of robustness: a piece at this depth is emitted whether or not
/// it was accepted, so the limit is reached only by input that cannot be
/// approximated. Tight tolerances need a fairly deep limit all the same:
/// near a sharp turn of the source the offset traces an arc of radius `|d|`
/// over a very small parameter interval, and repeated bisection takes many
/// levels to resolve it. Upstream found the value on a corpus of random
/// curves.
const MAX_DEPTH: usize = 12;

/// The least absolute value a cusp value is given.
const CUSP_EPSILON: f64 = 1e-12;

/// The largest parameter distance between an endpoint at which the
/// derivative vanishes and the cusp of the offset beside it, for which the
/// leading-order estimate of the stub is used; see
/// [`CubicOffset::end_cusp`].
const STUB_MAX_PARAM: f64 = 0.05;

/// The largest estimated extent of a stub, as a fraction of the tolerance,
/// for which the stub is smoothed over rather than fitted. The estimate is
/// of the leading order only, so this leaves a margin for the higher-order
/// terms.
const STUB_MAX_EXTENT: f64 = 1.0 / 8.0;

/// The sign of the offset distance of each side, against `d`: side 0 is the
/// offset by `d`, side 1 by `-d`.
const SIDE_SIGNS: [f64; 2] = [1.0, -1.0];

/// The largest width of a tip, in parameter units; see [`TipSplits`].
const TIP_MAX_WIDTH: f64 = 0.01;

/// The largest width of a sharp turn, in parameter units; see
/// [`regularise_and_split_tips`].
///
/// The samples of the error estimate are an eighth of the piece apart, so
/// a turn narrower than about 0.06 can fall between them. The value weighs
/// the cost of the further splits against accuracy; upstream found it on
/// the strokes of the Ghostscript tiger.
const TURN_MAX_WIDTH: f64 = 0.03;

/// The distance from a tip to the root subdivision points on either side
/// of it, as a multiple of the tip's width; see [`TipSplits`].
const TIP_REACH: f64 = 8.0;

/// The counterpart of [`TIP_REACH`] for a sharp turn that is no tip.
///
/// Were the curve split at the turn alone, the pieces beside it would have
/// nearly all their curvature at that endpoint, before the first sample of
/// the error estimate. Upstream found the value on a corpus of random
/// curves with sharp turns.
const TURN_REACH: f64 = 4.0;

/// The largest ratio between the distances of a piece's two endpoints from
/// a tip for which the piece is split at its midpoint; see
/// [`CubicOffset::split_toward_tip`].
const TIP_SPLIT_RATIO: f64 = 2.0;

/// The dimension below which a cusp of the source is regularised, as a
/// fraction of the tolerance. Regularising moves the control points so
/// that the derivative does not vanish inside the curve; too large a value
/// distorts the curve.
const DIM_TUNE: f64 = 0.25;

/// The tips of a curve that has none.
const NO_TIPS: [f64; 2] = [f64::NAN; 2];

/// Appends the offset of `c` by `d` to `positive` and by `-d` to
/// `negative`, as curves; at most one curve past `room` in all, after which
/// the recursion stops.
///
/// Each side must already start where its offset starts: `c.p0` plus `d`
/// or `-d` times the unit normal there. The work that does not depend on
/// the side is shared: regularising and splitting the source, the fits,
/// and the samples of the error estimate. An offset distance of nought
/// gives the source curve on both sides. For any other, the control
/// points of `c` must not all coincide: such a curve has no normal. The
/// stroker hands none (a segment that is a point is a degenerate one to
/// it).
pub(super) fn offset_cubic_pair(
    c: CubicBez,
    d: f64,
    tolerance: f64,
    positive: &mut Side,
    negative: &mut Side,
    room: usize,
) {
    if d == 0.0 {
        positive.curve_to(c.p1, c.p2, c.p3);
        negative.curve_to(c.p1, c.p2, c.p3);
        return;
    }
    let mut out = Outputs {
        sides: [positive, negative],
        room,
        past: false,
    };
    if c.may_have_slow_point(TURN_MAX_WIDTH, tolerance * DIM_TUNE) {
        offset_sides_at_slow_point(c, d, tolerance, &mut out);
    } else {
        let mut co = CubicOffset::new(c, d, tolerance, NO_TIPS);
        let whole = co.root(&c);
        co.offset_rec(&whole, [true; 2], &mut out);
    }
}

/// The two sides an offset writes to, and the room the stroke's bound
/// leaves them.
struct Outputs<'a> {
    /// Side 0, the offset by `d`, and side 1, by `-d`.
    sides: [&'a mut Side; 2],
    /// How many more curves the sides may take within the bound.
    room: usize,
    /// Whether they took one more than the room had: the stroke is past its
    /// bound, and the recursion stops.
    past: bool,
}

impl Outputs<'_> {
    /// Appends `approx` to `side`, counting it against the room; nothing
    /// once the room is passed.
    fn emit(&mut self, side: usize, approx: &CubicBez) {
        if self.past {
            return;
        }
        match self.room.checked_sub(1) {
            Some(left) => self.room = left,
            None => self.past = true,
        }
        self.sides[side].curve_to(approx.p1, approx.p2, approx.p3);
    }
}

/// [`offset_cubic_pair`] for a curve that may hold a sharp turn; see
/// [`regularise_and_split_tips`].
#[cold]
#[inline(never)]
fn offset_sides_at_slow_point(c: CubicBez, d: f64, tolerance: f64, out: &mut Outputs<'_>) {
    let (regularised, tips) = regularise_and_split_tips(&c, tolerance);
    let mut co = CubicOffset::new(regularised, d, tolerance, tips.tips);
    let root = co.root(&c);
    // The pieces of the root subdivision. Depth 0 is the whole curve, so
    // these are at depth 1, which `split` gives them.
    let mut rest = root;
    for &t in &tips.splits {
        let q_t = co.q.eval(t).to_vec2();
        // At an exact cusp of the source there is no tangent, so no
        // subdivision is made there.
        if q_t.hypot2() > 0.0 {
            let (piece, after) = rest.split(t, q_t.normalise(), co.curvature_times_d(t));
            co.offset_rec(&OffsetRec { depth: 1, ..piece }, [true; 2], out);
            rest = after;
        }
    }
    co.offset_rec(&OffsetRec { depth: 1, ..rest }, [true; 2], out);
}

/// Regularises the curve and finds its root subdivision (tip detection).
///
/// This is called only for a curve whose speed may have a pronounced local
/// minimum, `c.may_have_slow_point(TURN_MAX_WIDTH, tolerance * DIM_TUNE)`;
/// for every other curve, nearly all of them, the result would be the curve
/// itself with no subdivision points.
///
/// The curve returned is the input regularised. Its root subdivision points
/// are at each sharp turn, and [`TURN_REACH`] widths on either side of it,
/// or [`TIP_REACH`] widths for a tip.
///
/// A sharp turn is an interior minimum of the speed `|C'|` at which the
/// tangent's direction changes fast. At the minimum, `C'` is perpendicular
/// to `C''`, and nearby the tangent turns through `atan(s / w)` over a
/// parameter distance `s`, where `w = |C'| / |C''|` is the width of the
/// minimum: nearly a half turn in all, most of it within a few widths. The
/// minimum is a sharp turn where its width is below [`TURN_MAX_WIDTH`], and
/// a tip where it is below [`TIP_MAX_WIDTH`]; see [`TipSplits`].
///
/// A sharp turn inside a piece is invisible to the recursion: the samples
/// of the error estimate can straddle it, and the guards on the estimate
/// compare the cusp values at the piece's endpoints while the curvature
/// peaks between them; the offset may even hold two cusps with the same
/// sign of the cusp value at both endpoints. So the turns are found once,
/// here, and made endpoints of pieces. The further points on either side
/// are needed because a piece that ends at a turn and reaches far from it
/// is no easier: nearly all its curvature lies at that endpoint, before the
/// first sample, and a split at the midpoint leaves one half beside the
/// turn again. Each piece between a turn and the points beside it turns
/// through most of a quarter turn, spread evenly enough in the parameter
/// for the estimate and for splits at the midpoint. The tips' parameters
/// are kept too, for the subdivision of pieces further away
/// ([`CubicOffset::split_toward_tip`]).
///
/// Regularising looks for a cusp at the same minima of the speed, so they
/// are computed once for both.
fn regularise_and_split_tips(c: &CubicBez, tolerance: f64) -> (CubicBez, TipSplits) {
    let dimension = tolerance * DIM_TUNE;
    let minima = c.slow_points(c.cusp_speed_squared(dimension).max(turn_speed_squared(c)));
    if minima.is_empty() {
        return (*c, TipSplits::none());
    }
    match c.regularise_cusp_at(dimension, &minima) {
        None => (*c, tip_splits_at(c, &minima)),
        // Regularising moved the control points, and with them the minima
        // of the speed.
        Some(regularised) => {
            let minima = regularised.slow_points(turn_speed_squared(&regularised));
            (regularised, tip_splits_at(&regularised, &minima))
        }
    }
}

/// The tips of a curve, and its root subdivision points for the tips and
/// for its other sharp turns.
///
/// A tip is the point of a near-cusp of the source: an interior minimum of
/// the speed `|C'|` whose width `w = |C'| / |C''|` is below
/// [`TIP_MAX_WIDTH`]. It lies very near the maximum of the curvature; the
/// two coincide to the leading order in the width. Within a few widths of
/// the tip the tangent turns through nearly a half turn, so that the curve
/// looks like a cusp with a rounded point, and outside the turn the offset
/// traces an arc of radius `|d|` about the tip. A sharp turn is defined
/// alike with a width below [`TURN_MAX_WIDTH`], so every tip is a sharp
/// turn too.
#[derive(Debug)]
struct TipSplits {
    /// The parameters of the tips, each in the slot of its minimum of the
    /// speed; NaN where there is none.
    tips: [f64; 2],
    /// The root subdivision points, rising.
    splits: Vec<f64>,
}

impl TipSplits {
    /// Neither tip nor split.
    fn none() -> Self {
        Self {
            tips: NO_TIPS,
            splits: Vec::new(),
        }
    }
}

/// An upper bound on `|C'|^2` at a minimum of the speed that is a sharp
/// turn: there `|C'| < TURN_MAX_WIDTH |C''|`, and `|C''|` is largest at an
/// endpoint.
fn turn_speed_squared(c: &CubicBez) -> f64 {
    let c2_start = (c.p2 - c.p1) - (c.p1 - c.p0);
    let c2_end = (c.p3 - c.p2) - (c.p2 - c.p1);
    (36.0 * TURN_MAX_WIDTH * TURN_MAX_WIDTH) * c2_start.hypot2().max(c2_end.hypot2())
}

/// Classifies the given minima of the speed -- at most two, as a cubic has
/// -- and finds the root subdivision points for the tips and the other
/// sharp turns among them; see [`regularise_and_split_tips`].
#[expect(
    clippy::neg_cmp_op_on_partial_ord,
    reason = "written so that a NaN width is no turn"
)]
fn tip_splits_at(c: &CubicBez, minima: &Roots<2>) -> TipSplits {
    // Subdivision points closer together than this are merged.
    const MIN_GAP: f64 = 1e-14;
    let q = c.deriv();
    let mut result = TipSplits::none();
    let mut last = 0.0;
    // A tip takes the slot of its minimum.
    for (&t, tip) in minima.iter().zip(&mut result.tips) {
        let speed_squared = q.eval(t).to_vec2().hypot2();
        let width_squared = speed_squared / q.deriv().eval(t).to_vec2().hypot2();
        // Written so that a NaN is no turn.
        if !(width_squared < TURN_MAX_WIDTH * TURN_MAX_WIDTH) {
            continue;
        }
        let reach = if width_squared < TIP_MAX_WIDTH * TIP_MAX_WIDTH {
            *tip = t;
            TIP_REACH
        } else {
            TURN_REACH
        } * width_squared.sqrt();
        for split in [t - reach, t, t + reach] {
            if split > last + MIN_GAP && split < 1.0 - MIN_GAP {
                result.splits.push(split);
                last = split;
            }
        }
    }
    result
}

/// What the offsets of one cubic need, on one side or on both.
struct CubicOffset {
    /// The cubic being offset, regularised.
    c: CubicBez,
    /// The derivative of `c`.
    q: QuadBez,
    /// The offset distance of side 0; side 1 is offset by `-d`.
    d: f64,
    /// `c0 + c1 t + c2 t^2` is the cross product of the second and first
    /// derivatives of the source, times `d`.
    c0: f64,
    /// See `c0`.
    c1: f64,
    /// See `c0`.
    c2: f64,
    /// The tolerance.
    tolerance: f64,
    /// Whether the offset has a stub smoothed over rather than fitted, by
    /// [`EndpointSide`] and then by side; see [`CubicOffset::end_cusp`].
    smoothed_stub: [[bool; 2]; 2],
    /// The parameters of the tips of the curve, NaN in a slot that holds
    /// none; see [`TipSplits`].
    tips: [f64; 2],
}

/// One endpoint of a curve or of a piece.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointSide {
    /// The start, at the lesser parameter.
    Start,
    /// The end, at the greater parameter.
    End,
}

/// A piece of the source curve in the recursive subdivision.
#[derive(Debug, Clone, Copy)]
struct OffsetRec {
    /// Where the piece starts on the curve.
    t0: f64,
    /// Where it ends.
    t1: f64,
    /// The unit tangent at `t0`.
    utan0: Vec2,
    /// The unit tangent at `t1`.
    utan1: Vec2,
    /// The cusp value (the curvature times the offset distance, plus one)
    /// at `t0`, of each side.
    cusp0: [f64; 2],
    /// The cusp values at `t1`.
    cusp1: [f64; 2],
    /// The depth of the recursion.
    depth: usize,
}

impl OffsetRec {
    /// The two pieces this one is split into at `t`, where the unit tangent
    /// is `utan_t` and the curvature times `d` is `kappa_d`.
    fn split(&self, t: f64, utan_t: Vec2, kappa_d: f64) -> (Self, Self) {
        let cusp_t = [kappa_d + 1.0, -kappa_d + 1.0];
        (
            Self {
                t1: t,
                utan1: utan_t,
                cusp1: cusp_t,
                depth: self.depth + 1,
                ..*self
            },
            Self {
                t0: t,
                utan0: utan_t,
                cusp0: cusp_t,
                depth: self.depth + 1,
                ..*self
            },
        )
    }
}

/// The decision of [`CubicOffset::accept_fit`] on the fit of a piece.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Acceptance {
    /// Whether the fit is accepted.
    accepted: bool,
    /// Where to split the piece, as a parameter of its own, where the
    /// estimate found two cusps of the offset inside it.
    split: Option<f64>,
}

/// An approximation of the offset of one piece, with its delta.
#[derive(Debug, Clone, Copy)]
struct Fit {
    /// The approximation itself.
    approx: CubicBez,
    /// The delta `D`, where the approximation is `A = C + d D`; its control
    /// points are vectors, held as points.
    delta: CubicBez,
    /// Whether a handle was clamped to no length, so that the approximation
    /// differs from the one its parameters describe.
    clamped: bool,
}

impl CubicOffset {
    /// What offsetting `c` by `d` within `tolerance` needs, given its tips.
    fn new(c: CubicBez, d: f64, tolerance: f64, tips: [f64; 2]) -> Self {
        let q = c.deriv();
        let d2 = 2.0 * d;
        let p1xp0 = q.p1.to_vec2().cross(q.p0.to_vec2());
        let p2xp0 = q.p2.to_vec2().cross(q.p0.to_vec2());
        let p2xp1 = q.p2.to_vec2().cross(q.p1.to_vec2());
        Self {
            c,
            q,
            d,
            c0: d2 * p1xp0,
            c1: d2 * (p2xp0 - 2.0 * p1xp0),
            c2: d2 * (p2xp1 - p2xp0 + p1xp0),
            tolerance,
            smoothed_stub: [[false; 2]; 2],
            tips,
        }
    }

    /// The piece that is the whole curve, with the endpoint tangents of
    /// `c`, the curve before it was regularised.
    fn root(&mut self, c: &CubicBez) -> OffsetRec {
        let (tan0, tan1) = PathSeg::Cubic(*c).tangents();
        OffsetRec {
            t0: 0.0,
            t1: 1.0,
            utan0: tan0.normalise(),
            utan1: tan1.normalise(),
            cusp0: self.end_cusp(EndpointSide::Start),
            cusp1: self.end_cusp(EndpointSide::End),
            depth: 0,
        }
    }

    /// The curvature of the source at `t` times `d`.
    ///
    /// One plus it is the cusp value of side 0, and one minus it that of
    /// side 1, as the offset has a cusp where it crosses nought: where the
    /// radius of curvature of the source equals the offset distance. The
    /// cusp value is one at an inflection of the source. It divides by
    /// nought where the derivative vanishes; regularising the curve first
    /// keeps that from interior points, and [`Self::end_cusp`] from
    /// endpoints.
    fn curvature_times_d(&self, t: f64) -> f64 {
        let ds2 = self.q.eval(t).to_vec2().hypot2();
        ((self.c2 * t + self.c1) * t + self.c0) / (ds2 * ds2.sqrt())
    }

    /// The cusp values of both sides at the start (`t = 0`) or the end
    /// (`t = 1`) of the curve.
    ///
    /// Where the derivative vanishes at the endpoint, the curvature there is
    /// infinite, and so is the cusp value. Its numerator `c0 + c1 t + c2 t^2`
    /// is then exactly `c2 (t - t_end)^2`, so the cusp value of side 0 tends
    /// to infinity with the sign of `c2`, and that of side 1 with the other
    /// sign. On the side where it is negative, the inside of the curve, the
    /// offset has a cusp near the endpoint, and between the cusp and the
    /// endpoint it runs backward: a stub. Only the sign of the cusp value
    /// matters to the recursion, so its magnitude is taken as 1.
    ///
    /// The stub is given as a negative cusp value, so that the cusp is found
    /// and the stub fitted, unless the stub is too small to matter. The
    /// osculating parabola estimate does not see it otherwise, and the result
    /// can then be far out of tolerance. This also records whether the stub
    /// at that endpoint is smoothed over, for [`Self::handles`].
    fn end_cusp(&mut self, end: EndpointSide) -> [f64; 2] {
        const TAN_DIST_EPSILON: f64 = 1e-12;
        let (tan, y) = match end {
            EndpointSide::Start => (self.q.p0.to_vec2(), self.c0),
            EndpointSide::End => (self.q.p2.to_vec2(), self.c0 + self.c1 + self.c2),
        };
        let tan_dist = tan.hypot();
        if tan_dist >= TAN_DIST_EPSILON {
            let rsqrt = 1.0 / tan_dist;
            let kappa_d = y * (rsqrt * rsqrt * rsqrt);
            return [kappa_d + 1.0, -kappa_d + 1.0];
        }
        self.end_cusp_of_stub(end)
    }

    /// [`Self::end_cusp`] for an endpoint at which the derivative vanishes.
    #[cold]
    #[inline(never)]
    fn end_cusp_of_stub(&mut self, end: EndpointSide) -> [f64; 2] {
        let mut cusp = [1.0; 2];
        // The side on the inside of the curve, if there is one.
        if self.c2 != 0.0 && !self.c2.is_nan() {
            let side = usize::from(self.c2 > 0.0);
            if self.smooths_stub(end) {
                self.smoothed_stub[end as usize][side] = true;
            } else {
                cusp[side] = -1.0;
            }
        }
        cusp
    }

    /// Whether the stub of the offset at the given endpoint, where the
    /// derivative vanishes, is small enough to be smoothed over.
    ///
    /// Let `q1` be the middle control point of the derivative and `q_other`
    /// the one at the other endpoint. To the leading order, the offset moves
    /// along the endpoint tangent by `|q1| u^2 - d k u`, where `u` is the
    /// parameter distance from the endpoint and
    /// `k = (q1 x q_other) / (2 |q1|^2)` the rate at which the tangent
    /// turns. The offset turns back at the cusp, `u = d k / (2 |q1|)`,
    /// having travelled `(d k)^2 / (4 |q1|)`.
    ///
    /// A smoothed stub keeps the cusp value 1 at that endpoint, but the fit
    /// keeps a handle pointing back along the stub rather than clamping it.
    /// With the handle clamped, the fit would fall back to arc drawing,
    /// which could exceed the tolerance several times over even for a stub
    /// much smaller than it.
    fn smooths_stub(&self, end: EndpointSide) -> bool {
        let q1 = self.q.p1.to_vec2();
        let other = match end {
            EndpointSide::Start => self.q.p2,
            EndpointSide::End => self.q.p0,
        }
        .to_vec2();
        // With `m = |d (q1 x q_other)|`, the cusp is at `u = m / (4 |q1|^3)`
        // and the stub's extent is `m^2 / (16 |q1|^5)`; both are compared
        // without a division.
        let len2 = q1.hypot2();
        let len = len2.sqrt();
        let m = (self.d * q1.cross(other)).abs();
        len2 > 0.0
            && m <= 4.0 * STUB_MAX_PARAM * len2 * len
            && m * m <= 16.0 * STUB_MAX_EXTENT * self.tolerance * len2 * len2 * len
    }

    /// Whether the offset of `side` has a smoothed stub at the given
    /// endpoint of `rec`, which is then an endpoint of the curve too.
    #[expect(
        clippy::float_cmp,
        reason = "a piece ends at 1 only where it is the curve's end: the constant itself, never a sum"
    )]
    fn smoothed_at(&self, rec: &OffsetRec, end: EndpointSide, side: usize) -> bool {
        let at_curve_end = match end {
            EndpointSide::Start => rec.t0 == 0.0,
            EndpointSide::End => rec.t1 == 1.0,
        };
        at_curve_end && self.smoothed_stub[end as usize][side]
    }

    /// The offset distance of a side.
    fn distance(&self, side: usize) -> f64 {
        SIDE_SIGNS[side] * self.d
    }

    /// Offsets one piece of the source for the sides in `sides`, split as
    /// far as the side that is harder to satisfy needs.
    ///
    /// A side that accepts the piece emits its approximation and takes no
    /// further part. The subdivision point depends only on the source, so
    /// the sides left share the two halves, but where the offset of a side
    /// has a cusp in a piece that side rejects: that side goes on alone,
    /// split at the cusp ([`Self::split_at_cusp`]).
    fn offset_rec(&self, rec: &OffsetRec, mut sides: [bool; 2], out: &mut Outputs<'_>) {
        if out.past {
            return;
        }
        let seg = self.piece(rec);

        // Arc drawing is tried first, on the bounds that need nothing but
        // the fit; see `accept_arc`.
        let tries_arc = self.tries_arc(rec);
        let is_small = (seg.p3 - seg.p0).hypot2() <= self.tolerance * self.tolerance;
        let mut arc = None;
        if tries_arc || is_small {
            let params = draw_arc(rec.utan0, rec.utan1);
            arc = Some(params);
            let hull = OnceCell::new();
            for (side, pending) in sides.iter_mut().enumerate() {
                if *pending {
                    let trial = ArcTrial {
                        params,
                        tries_arc,
                        is_small,
                    };
                    if let Some(approx) = self.accept_arc(side, &seg, rec, trial, &hull) {
                        out.emit(side, &approx);
                        *pending = false;
                    }
                }
            }
            if sides == [false; 2] {
                return;
            }
        }

        // An inflection is a change of the curvature's sign, which shows as
        // the cusp value crossing one. Where the piece holds one its endpoint
        // tangents may be parallel, where one-point is singular, so two-point
        // linear is used; otherwise one-point, as it is of higher order and
        // controls the tangential error too.
        let has_inflection =
            (0..2).any(|side| (rec.cusp0[side] - 1.0) * (rec.cusp1[side] - 1.0) < 0.0);
        let linear_fit = if has_inflection {
            two_point(&seg, rec)
        } else {
            one_point(&seg, rec)
        };
        let two_point = has_inflection && linear_fit.is_some();

        // The samples of the error estimate depend on the side only through
        // `D`, the same on both sides unless a handle was clamped, so the
        // second side mostly finds the samples it needs.
        let first = usize::from(!sides[0]);
        let fit = self.fit(first, &seg, rec, linear_fit, &mut arc);
        let mut samples = Samples::new(&seg, &fit.delta, self.d);
        self.decide(first, rec, &fit, &samples, two_point, &mut sides, out);
        if first == 0 && sides[1] {
            let delta = fit.delta;
            let fit = self.fit(1, &seg, rec, linear_fit, &mut arc);
            if fit.delta != delta {
                samples = Samples::new(&seg, &fit.delta, self.d);
            }
            self.decide(1, rec, &fit, &samples, two_point, &mut sides, out);
        }
        if sides == [false; 2] {
            return;
        }
        let (t, utan) = self.find_subdivision_point(rec);
        let (rec0, rec1) = rec.split(t, utan, self.curvature_times_d(t));
        self.offset_rec(&rec0, sides, out);
        self.offset_rec(&rec1, sides, out);
    }

    /// Decides, for `side`, what becomes of the fit of a piece: emitted,
    /// split at a cusp or at a sample on its own, or left to the shared
    /// subdivision (`sides[side]` stays set). At the maximum depth a fit is
    /// emitted though it was not accepted.
    #[expect(
        clippy::too_many_arguments,
        reason = "the two sides share the fit's samples and the recursion's state"
    )]
    fn decide(
        &self,
        side: usize,
        rec: &OffsetRec,
        fit: &Fit,
        samples: &Samples,
        two_point: bool,
        sides: &mut [bool; 2],
        out: &mut Outputs<'_>,
    ) {
        let Acceptance {
            mut accepted,
            split,
        } = self.accept_fit(side, rec, fit, samples, two_point);
        if accepted && self.at_stub(side, rec) {
            accepted = !self.overshoots_stub(side, rec, &fit.approx);
        }
        if !accepted && rec.cusp0[side] * rec.cusp1[side] < 0.0 {
            sides[side] = false;
            self.split_at_cusp(side, rec, out);
        } else if accepted || rec.depth >= MAX_DEPTH {
            count_unaccepted(accepted);
            out.emit(side, &fit.approx);
            sides[side] = false;
        } else if let Some(u) = split
            && self.split_at_sample(side, rec, u, out)
        {
            sides[side] = false;
        }
    }

    /// The cusp value of `side` times `|C'|^3`, and its derivative in `t`.
    ///
    /// It has the sign of the cusp value, but unlike the cusp value no pole
    /// where the derivative of the source vanishes, which suits Newton's
    /// method better.
    fn scaled_cusp_and_deriv(&self, side: usize, t: f64) -> (f64, f64) {
        let q = self.q.eval(t).to_vec2();
        let q_deriv = self.q.deriv().eval(t).to_vec2();
        let m = q.hypot2();
        let m_deriv = 2.0 * q.dot(q_deriv);
        let sign = SIDE_SIGNS[side];
        let n = sign * ((self.c2 * t + self.c1) * t + self.c0);
        let n_deriv = sign * (2.0 * self.c2 * t + self.c1);
        let speed = m.sqrt();
        (n + m * speed, n_deriv + 1.5 * speed * m_deriv)
    }

    /// A nought of the cusp value of `side` in `[a, b]`, given that `s`
    /// times that cusp value is negative at `a` and positive at `b`.
    ///
    /// Newton's method on [`Self::scaled_cusp_and_deriv`], guarded by
    /// bisection, to about `1e-12` in `t`, in at most 100 evaluations.
    #[expect(
        clippy::many_single_char_names,
        reason = "the bracket a, b, the sign s, the parameter t and the value y, as kurbo names them"
    )]
    fn find_cusp(&self, side: usize, mut a: f64, mut b: f64, s: f64) -> f64 {
        const EPS: f64 = 1e-12;
        let mut t = f64::midpoint(a, b);
        let mut step_old = b - a;
        for _ in 0..100 {
            let (y, dy) = self.scaled_cusp_and_deriv(side, t);
            let (y, dy) = (s * y, s * dy);
            if y > 0.0 {
                b = t;
            } else if y < 0.0 {
                a = t;
            } else {
                return t;
            }
            if b - a <= 2.0 * EPS {
                break;
            }
            let step = y / dy;
            // A step this small ends the search wherever it leads. Newton's
            // method mostly nears the root from one side, leaving the other
            // end of the bracket where it began, and its last steps are lost
            // to rounding; taking those as leaving the bracket would fall back
            // to bisecting the whole bracket long after the root was found.
            if step.abs() < EPS {
                return (t - step).clamp(a, b);
            }
            let newton = t - step;
            // Bisect where the Newton step leaves the bracket, or converges
            // no faster than bisection would.
            if newton > a && newton < b && (2.0 * y).abs() <= (step_old * dy).abs() {
                step_old = step.abs();
                t = newton;
            } else {
                step_old = 0.5 * (b - a);
                t = f64::midpoint(a, b);
            }
        }
        f64::midpoint(a, b)
    }

    /// Splits a piece at the cusp of the offset of `side` it holds, and
    /// offsets both halves for that side alone, without counting the split
    /// toward the depth limit.
    ///
    /// Neither half holds that cusp, so these splits are as many as the
    /// offset's cusps at most; counting them would leave the pieces beside a
    /// cusp short of depth where the offset has several. Depth 0 stays the
    /// whole curve's. The cusp value just before and after the cusp is
    /// nought in exact arithmetic; it is taken as a signed infinitesimal,
    /// `CUSP_EPSILON` with the sign of the endpoint beside it.
    #[inline(never)]
    fn split_at_cusp(&self, side: usize, rec: &OffsetRec, out: &mut Outputs<'_>) {
        // The derivative may vanish near an endpoint of the piece, and the
        // solver converge there: the endpoint's tangent is taken then.
        const UTAN_EPSILON: f64 = 1e-12;
        let mut only = [false; 2];
        only[side] = true;
        let (a, b) = (rec.t0, rec.t1);
        let t = self.find_cusp(side, a, b, rec.cusp1[side].signum());
        // A root at an endpoint of the piece says that the sign there is
        // spurious, as where the derivative vanishes and the stub was
        // smoothed over: the whole piece lies past the cusp. Rather than
        // splitting off a piece of no length, that endpoint is given the
        // other one's sign.
        let margin = SPLIT_MARGIN * (b - a);
        if t <= a + margin || t >= b - margin {
            let mut rec = *rec;
            if t <= a + margin {
                rec.cusp0[side] = CUSP_EPSILON.copysign(rec.cusp1[side]);
            } else {
                rec.cusp1[side] = CUSP_EPSILON.copysign(rec.cusp0[side]);
            }
            self.offset_rec(&rec, only, out);
            return;
        }
        let q_t = self.q.eval(t).to_vec2();
        let utan = if q_t.hypot2() >= UTAN_EPSILON {
            q_t.normalise()
        } else if t - a < b - t {
            rec.utan0
        } else {
            rec.utan1
        };
        let (mut rec0, mut rec1) = rec.split(t, utan, self.curvature_times_d(t));
        rec0.cusp1[side] = CUSP_EPSILON.copysign(rec.cusp0[side]);
        rec1.cusp0[side] = CUSP_EPSILON.copysign(rec.cusp1[side]);
        rec0.depth = rec.depth.max(1);
        rec1.depth = rec0.depth;
        self.offset_rec(&rec0, only, out);
        self.offset_rec(&rec1, only, out);
    }

    /// Splits a piece for `side` alone at the local parameter `u` of a
    /// sample whose cusp value has the sign opposite both endpoints', so
    /// that each half holds a change of sign it can see. False, leaving the
    /// piece to the shared subdivision, where the derivative vanishes there.
    #[cold]
    #[inline(never)]
    fn split_at_sample(&self, side: usize, rec: &OffsetRec, u: f64, out: &mut Outputs<'_>) -> bool {
        const UTAN_EPSILON: f64 = 1e-12;
        let t = rec.t0 + u * (rec.t1 - rec.t0);
        let q_t = self.q.eval(t).to_vec2();
        if q_t.hypot2() < UTAN_EPSILON {
            return false;
        }
        let mut only = [false; 2];
        only[side] = true;
        let (rec0, rec1) = rec.split(t, q_t.normalise(), self.curvature_times_d(t));
        self.offset_rec(&rec0, only, out);
        self.offset_rec(&rec1, only, out);
        true
    }

    /// The fit of a piece on one side: the linear fit, or arc drawing where
    /// there is none or it would clamp a handle.
    fn fit(
        &self,
        side: usize,
        seg: &CubicBez,
        rec: &OffsetRec,
        linear_fit: Option<(f64, f64)>,
        arc: &mut Option<(f64, f64)>,
    ) -> Fit {
        match linear_fit {
            Some((a, b)) if !self.clamps(side, seg, rec, a, b) => self.apply(side, seg, rec, a, b),
            _ => {
                let (a, b) = *arc.get_or_insert_with(|| draw_arc(rec.utan0, rec.utan1));
                self.apply(side, seg, rec, a, b)
            }
        }
    }

    /// Whether the fit of a piece is accepted on one side, by the error
    /// estimate at the samples ([`Acceptance`]). `two_point` is whether there
    /// is a two-point linear fit, which is the fit unless a handle would be
    /// clamped.
    fn accept_fit(
        &self,
        side: usize,
        rec: &OffsetRec,
        fit: &Fit,
        samples: &Samples,
        two_point: bool,
    ) -> Acceptance {
        let (cusp0, cusp1) = (rec.cusp0[side], rec.cusp1[side]);
        let limit = self.tolerance / (ESTIMATE_SAFETY * self.d.abs());
        let side_sign = SIDE_SIGNS[side];
        // A piece that holds a cusp of the offset is judged by the distance
        // at equal parameter, which stays a bound across the cusp. It counts
        // the slip along the offset as error, and so is pessimistic near the
        // cusp, but it accepts a piece across a swallowtail or a stub small
        // against the tolerance, which splitting at each cusp would cover
        // with several pieces. A piece it rejects is split at the cusp.
        if cusp0 * cusp1 < 0.0 {
            return Acceptance {
                accepted: samples.equal_parameter_within(limit),
                split: None,
            };
        }
        // The osculating parabola estimate is trusted where its model of the
        // leading order holds: the curvature times `d` varies little over the
        // piece, no sample is at a cusp, and a two-point fit does not slip far
        // along the offset.
        let cusp_sign = 1.0_f64.copysign(cusp0);
        if Self::tries_osculating(cusp0, cusp1) {
            // Only the two-point fit leaves the slip free. With one-point and
            // with arc drawing, a large slip was not seen to make the estimate
            // fall short, and limiting it sent most pieces whose derivative
            // vanishes at an endpoint to the fallback.
            let max_slip = if two_point && !fit.clamped {
                OSCULATING_MAX_SLIP
            } else {
                f64::INFINITY
            };
            match samples.osculating(side_sign, limit, max_slip, cusp_sign) {
                Osculating::Decided(accepted) => {
                    return Acceptance {
                        accepted,
                        split: None,
                    };
                }
                // The cusp value at a sample has the sign opposite the one at
                // both endpoints, so the piece holds two cusps at least; it is
                // split at that sample.
                Osculating::Cusp(u) => {
                    return Acceptance {
                        accepted: false,
                        split: Some(u),
                    };
                }
                Osculating::Untrusted => {}
            }
        }
        let accepted = Self::accept_fallback(cusp0, cusp1)
            && samples.osculating(side_sign, limit, OSCULATING_MAX_SLIP, cusp_sign)
                == Osculating::Decided(true);
        Acceptance {
            accepted,
            split: None,
        }
    }

    /// Whether a piece starts or ends, on `side`, at a stub smoothed over;
    /// see [`Self::overshoots_stub`].
    fn at_stub(&self, side: usize, rec: &OffsetRec) -> bool {
        self.smoothed_at(rec, EndpointSide::Start, side)
            || self.smoothed_at(rec, EndpointSide::End, side)
    }

    /// Whether the approximation of a piece that starts or ends at a
    /// smoothed stub runs past that endpoint by more than the tolerance.
    ///
    /// The handle there points back along the stub, so the approximation
    /// runs past the endpoint and returns to it. The offset does the same,
    /// but only by the stub's extent, which is small
    /// ([`Self::smooths_stub`]). The osculating parabola estimate carries
    /// the offset on past the endpoint and does not see the overshoot, so it
    /// is checked for an approximation the estimate accepts. The test is
    /// conservative: where part of the piece lies beyond the endpoint along
    /// the handle, that part counts as overshoot, and the piece may be split
    /// needlessly.
    #[cold]
    #[inline(never)]
    fn overshoots_stub(&self, side: usize, rec: &OffsetRec, approx: &CubicBez) -> bool {
        let runs_past = |c: &CubicBez| {
            // Where the other two control points lie behind the endpoint
            // along the handle, the overshoot is 4/9 of the handle's length
            // at most.
            let handle = c.p2 - c.p3;
            let behind = (c.p0 - c.p3).dot(handle) <= 0.0 && (c.p1 - c.p3).dot(handle) <= 0.0;
            let short =
                (4.0 / 9.0) * (4.0 / 9.0) * handle.hypot2() <= self.tolerance * self.tolerance;
            !(behind && short) && overshoot(c) > self.tolerance
        };
        let reversed = CubicBez::new(approx.p3, approx.p2, approx.p1, approx.p0);
        (self.smoothed_at(rec, EndpointSide::Start, side) && runs_past(&reversed))
            || (self.smoothed_at(rec, EndpointSide::End, side) && runs_past(approx))
    }

    /// Whether [`Self::accept_arc`] is worth trying on a piece whose chord
    /// is not small.
    ///
    /// Its bounds for such a piece measure the distance at equal parameter,
    /// and the hull bound can succeed only where the endpoint normals, scaled
    /// by `d`, are within the tolerance of each other. The hairline bound
    /// succeeds for any piece of a stroke thin enough.
    fn tries_arc(&self, rec: &OffsetRec) -> bool {
        self.d * self.d * (rec.utan1 - rec.utan0).hypot2() <= self.tolerance * self.tolerance
            || 2.0 * self.d.abs() <= self.tolerance
    }

    /// The arc drawing approximation of a piece on one side, where one of
    /// the strict geometric bounds, which need no error estimate, accepts
    /// it; see [`ArcTrial`].
    ///
    /// For a thin stroke, a piece of any shape can be accepted: the hairline
    /// bound is `2 |d|` at least, so it is tried only where that is within
    /// the tolerance. A piece that turns very little can be accepted by the
    /// hull bound, which covers straight and nearly straight pieces too, for
    /// which the linear fits are ill-conditioned. Both bound the distance at
    /// equal parameter, which stays valid across cusps of the offset, so
    /// this comes before a split at a cusp. A piece whose chord is shorter
    /// than the tolerance lies at or near the tip of a near-cusp of the
    /// source; its offset is nearly a circular arc about the tip, however
    /// poorly parametrised, which [`small_piece_bound`] bounds.
    ///
    /// With no handle clamped, `D` is the same on both sides of the source,
    /// and so is the hull bound; `hull` keeps it for the other side.
    fn accept_arc(
        &self,
        side: usize,
        seg: &CubicBez,
        rec: &OffsetRec,
        trial: ArcTrial,
        hull: &OnceCell<Option<f64>>,
    ) -> Option<CubicBez> {
        let d = self.distance(side);
        let arc = self.apply(side, seg, rec, trial.params.0, trial.params.1);
        let within =
            |bound: Option<f64>| bound.is_some_and(|bound| self.accepts(bound, seg, &arc.approx));
        let accepted = (trial.tries_arc
            && ((2.0 * d.abs() <= self.tolerance && within(Some(hairline_bound(&arc.delta, d))))
                || within(if arc.clamped {
                    hull_bound(seg, rec, &arc.delta, d)
                } else {
                    *hull.get_or_init(|| hull_bound(seg, rec, &arc.delta, d))
                })))
            || (trial.is_small
                && within(small_piece_bound(
                    seg,
                    rec,
                    self.hodograph_middle(rec),
                    &arc,
                    d,
                )));
        accepted.then_some(arc.approx)
    }

    /// Whether to trust the osculating parabola estimate on a piece: the
    /// cusp value has one sign at both endpoints, and its magnitude varies
    /// by a factor of [`OSCULATING_MAX_CUSP_RATIO`] at most between them.
    ///
    /// Where the cusp value is negative at both endpoints, the piece lies
    /// past a cusp of the offset, which runs backward there; the estimate
    /// holds alike, its signs turned.
    fn tries_osculating(cusp0: f64, cusp1: f64) -> bool {
        let cusp_min = cusp0.abs().min(cusp1.abs());
        let cusp_max = cusp0.abs().max(cusp1.abs());
        // A piece made by a split at a cusp has the cusp value
        // `CUSP_EPSILON` at that endpoint, to which the ratio does not apply.
        cusp0 * cusp1 > 0.0
            && (cusp_max <= OSCULATING_MAX_CUSP_RATIO * cusp_min || cusp_min == CUSP_EPSILON)
    }

    /// Whether a piece that [`Self::tries_osculating`] leaves out, or whose
    /// estimate was not trusted, may still be accepted by the osculating
    /// parabola estimate with the limit on the slip applied to every fit.
    ///
    /// This applies a looser limit on the ratio of the cusp values
    /// ([`FALLBACK_MAX_CUSP_RATIO`]), and only where the cusp value is
    /// positive at both endpoints: a piece past a cusp of the offset is not
    /// held to it. Upstream found it needed in that case alone: applied past
    /// a cusp it added segments on near-cusps and sharp turns without
    /// lessening the error.
    fn accept_fallback(cusp0: f64, cusp1: f64) -> bool {
        // Where the curvature times `d` gathers at one endpoint, so does the
        // error, and it can fall between the samples.
        let cusp_min = cusp0.min(cusp1);
        let cusp_max = cusp0.max(cusp1);
        if cusp_min > 0.0
            && cusp_min != CUSP_EPSILON
            && cusp_max > FALLBACK_MAX_CUSP_RATIO * cusp_min
        {
            return false;
        }
        // The estimate needs one sign of the cusp value at both endpoints.
        cusp0 * cusp1 > 0.0
    }

    /// Whether a `bound` on the error of `approx` shows it within the
    /// tolerance, allowing for the rounding of its control points.
    ///
    /// The bounds are computed for the exact `D`, but the control points of
    /// `approx` are rounded in absolute coordinates, which no bound on `D`
    /// covers. As bezfit's `bound/cheap.rs` does (`ROUND_ULPS`), a few ulps
    /// of the largest coordinate of the source and of the approximation are
    /// allowed; this matters only where the tolerance nears that floor.
    fn accepts(&self, bound: f64, seg: &CubicBez, approx: &CubicBez) -> bool {
        let mut largest = 0.0_f64;
        for p in [
            seg.p0, seg.p1, seg.p2, seg.p3, approx.p0, approx.p1, approx.p2, approx.p3,
        ] {
            largest = largest.max(p.x.abs()).max(p.y.abs());
        }
        bound + ROUND_ULPS * f64::EPSILON * largest <= self.tolerance
    }

    /// The piece of the source curve `rec` covers.
    fn piece(&self, rec: &OffsetRec) -> CubicBez {
        if rec.depth == 0 {
            self.c
        } else {
            self.c.subsegment(rec.t0..rec.t1)
        }
    }

    /// The approximation on one side that the parameters `a` and `b`
    /// describe.
    ///
    /// The control points of `D` are `n0`, `n0 + a utan0`, `n1 + b utan1`
    /// and `n1`, where `n0` and `n1` are the endpoint normals. A handle of
    /// the approximation that would point against the offset's direction of
    /// travel is clamped to no length.
    fn apply(&self, side: usize, seg: &CubicBez, rec: &OffsetRec, a: f64, b: f64) -> Fit {
        let d = self.distance(side);
        let n0 = rec.utan0.turn_90();
        let n1 = rec.utan1.turn_90();
        let p0 = seg.p0 + d * n0;
        let p3 = seg.p3 + d * n1;
        let (l0, l1, clamp0, clamp1) = self.handles(side, seg, rec, a, b);

        // `D` is formed directly, rather than by subtracting control points
        // of `A` and `C`, whose coordinates may be far larger than the
        // offset distance.
        let mut p1 = p0 + l0 * rec.utan0;
        let mut delta1 = n0 + a * rec.utan0;
        if clamp0 {
            p1 = p0;
            delta1 = (p1 - seg.p1) / d;
        }
        let mut p2 = p3 - l1 * rec.utan1;
        let mut delta2 = n1 + b * rec.utan1;
        if clamp1 {
            p2 = p3;
            delta2 = (p2 - seg.p2) / d;
        }
        Fit {
            approx: CubicBez::new(p0, p1, p2, p3),
            delta: CubicBez::new(
                n0.to_point(),
                delta1.to_point(),
                delta2.to_point(),
                n1.to_point(),
            ),
            clamped: clamp0 || clamp1,
        }
    }

    /// The handle lengths of the approximation for the given parameters,
    /// and whether [`Self::apply`] clamps each of them to nought.
    fn handles(
        &self,
        side: usize,
        seg: &CubicBez,
        rec: &OffsetRec,
        a: f64,
        b: f64,
    ) -> (f64, f64, bool, bool) {
        let d = self.distance(side);
        // The handle lengths of the source piece and of the approximation.
        let source_l0 = (seg.p1 - seg.p0).dot(rec.utan0);
        let source_l1 = (seg.p3 - seg.p2).dot(rec.utan1);
        let l0 = source_l0 + a * d;
        let l1 = source_l1 - b * d;
        // Where the cusp value is negative the offset runs backward, and so
        // does the handle. At a smoothed stub the offset arrives running
        // backward, whatever the cusp value.
        let flip0 = self.smoothed_at(rec, EndpointSide::Start, side);
        let flip1 = self.smoothed_at(rec, EndpointSide::End, side);
        let clamp0 = l0 * rec.cusp0[side] * if flip0 { -1.0 } else { 1.0 } <= 0.0;
        let clamp1 = l1 * rec.cusp1[side] * if flip1 { -1.0 } else { 1.0 } <= 0.0;
        (l0, l1, clamp0, clamp1)
    }

    /// Whether [`Self::apply`] would clamp a handle for these parameters,
    /// far cheaper to tell than the fit itself.
    fn clamps(&self, side: usize, seg: &CubicBez, rec: &OffsetRec, a: f64, b: f64) -> bool {
        let (_, _, clamp0, clamp1) = self.handles(side, seg, rec, a, b);
        clamp0 || clamp1
    }

    /// The subdivision point of a piece that was not accepted, and the unit
    /// tangent there: the parameter midpoint, but for a piece reaching toward
    /// a tip of the curve from some distance ([`Self::split_toward_tip`]).
    ///
    /// Upstream's earlier version split where the tangent bisects the
    /// endpoint tangents, and by the integral of the absolute curvature where
    /// the piece held an inflection. Near-cusps were the worst case for those
    /// uneven splits, and with them left to the root subdivision the midpoint
    /// does as well, on the strokes of the Ghostscript tiger and on a corpus
    /// of random curves with sharp turns.
    fn find_subdivision_point(&self, rec: &OffsetRec) -> (f64, Vec2) {
        if self.tips.iter().any(|tip| !tip.is_nan())
            && let Some(point) = self.split_toward_tip(rec)
        {
            return point;
        }
        let t = f64::midpoint(rec.t0, rec.t1);
        let q_t = self.q.eval(t).to_vec2();
        // Near a tip the speed is very small, but the tangent is still well
        // defined, so only an exact nought is refused.
        let utan = if q_t.hypot2() > 0.0 {
            q_t.normalise()
        } else {
            rec.utan0
        };
        (t, utan)
    }

    /// The subdivision point of a piece reaching toward a tip of the curve
    /// from some distance, if the piece is of that kind.
    ///
    /// Beyond a few widths from a tip, the curvature falls as the inverse
    /// cube of the parameter distance from it. What matters of a piece is
    /// therefore the ratio of its endpoints' distances from the tip, and a
    /// piece spanning a large ratio is split at the geometric mean of the two
    /// distances. A split at the midpoint would halve the distance from the
    /// far endpoint at each level, and take many levels to resolve the region
    /// near the tip, where most of the turning is.
    #[cold]
    #[inline(never)]
    fn split_toward_tip(&self, rec: &OffsetRec) -> Option<(f64, Vec2)> {
        // The tip nearest the piece, with the distances of the piece's
        // endpoints from it and the direction away from it. No tip lies
        // inside a piece, as the root subdivision holds it.
        let mut nearest: Option<(f64, f64, f64, f64)> = None;
        for tip in self.tips {
            let (near, far, away) = if tip <= rec.t0 {
                (rec.t0 - tip, rec.t1 - tip, 1.0)
            } else if tip >= rec.t1 {
                (tip - rec.t1, tip - rec.t0, -1.0)
            } else {
                // No tip (NaN), or one inside the piece.
                continue;
            };
            if nearest.is_none_or(|(nearest, ..)| near < nearest) {
                nearest = Some((near, far, tip, away));
            }
        }
        let (near, far, tip, away) = nearest?;
        // A piece that starts at the tip, or is not long against its distance
        // from the tip, is split at its midpoint.
        if !(near > 0.0 && far > TIP_SPLIT_RATIO * near) {
            return None;
        }
        let t = tip + away * (near * far).sqrt();
        let q_t = self.q.eval(t).to_vec2();
        (q_t.hypot2() > 0.0).then(|| (t, q_t.normalise()))
    }

    /// The middle control point of the piece's hodograph, up to scale: the
    /// derivative at its start, plus half its parameter length times the
    /// second derivative there.
    ///
    /// The piece's control points give the same by subtraction, but rounding
    /// rules that for a piece a few ulps across, as near the tip of a
    /// near-cusp.
    fn hodograph_middle(&self, rec: &OffsetRec) -> Vec2 {
        self.q.eval(rec.t0).to_vec2()
            + (0.5 * (rec.t1 - rec.t0)) * self.q.deriv().eval(rec.t0).to_vec2()
    }
}

/// What [`CubicOffset::accept_arc`] tries on a piece: the parameters of arc
/// drawing, which depend only on the endpoint tangents and so are the same
/// on both sides of the source, and which bounds apply.
#[derive(Debug, Clone, Copy)]
struct ArcTrial {
    /// The parameters `a` and `b` of arc drawing.
    params: (f64, f64),
    /// Whether the hairline and hull bounds are tried
    /// ([`CubicOffset::tries_arc`]).
    tries_arc: bool,
    /// Whether the piece's chord is shorter than the tolerance, so that
    /// the small piece bound is tried.
    is_small: bool,
}

/// Counts a piece emitted at the maximum depth without being accepted, for
/// the tests, which hold such pieces to none or nearly none.
fn count_unaccepted(accepted: bool) {
    #[cfg(test)]
    if !accepted {
        tests::OUT_OF_DEPTH.with(|count| count.set(count.get() + 1));
    }
    #[cfg(not(test))]
    let _ = accepted;
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::estimate::Samples;
    use super::fits::{
        draw_arc, hairline_bound, hull_bound, one_point, overshoot, small_piece_bound,
    };
    use super::{CubicOffset, MAX_DEPTH, NO_TIPS, OffsetRec, ROUND_ULPS, Side, offset_cubic_pair};
    use crate::param_curve::ParamCurveExtrema;
    use crate::{
        BezPath, CubicBez, ParamCurve, ParamCurveDeriv, PathEl, PathSeg, Point, Rect, Vec2,
    };

    thread_local! {
        /// The pieces emitted at the maximum depth without being accepted.
        pub(super) static OUT_OF_DEPTH: Cell<usize> = const { Cell::new(0) };
    }

    /// A small random number generator of its own, so that each test's
    /// curves are the same on every run (kurbo's).
    pub(super) struct Rng(pub(super) u64);

    impl Rng {
        /// A value in `[0, 1)`.
        pub(super) fn next(&mut self) -> f64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            #[expect(
                clippy::cast_precision_loss,
                reason = "53 bits, which an f64 holds exactly"
            )]
            let value = (self.0 >> 11) as f64 / (1_u64 << 53) as f64;
            value
        }

        /// A cubic of four points in a square of 100.
        pub(super) fn cubic(&mut self) -> CubicBez {
            let mut point = || Point::new(self.next() * 100.0, self.next() * 100.0);
            CubicBez::new(point(), point(), point(), point())
        }
    }

    /// `i / n` as a parameter.
    pub(super) fn fraction(i: u32, n: u32) -> f64 {
        f64::from(i) / f64::from(n)
    }

    /// The offset of `c` by `d` on its own, as kurbo's `offset_cubic` makes
    /// it: a move to its start and its curves.
    pub(super) fn offset_cubic(c: CubicBez, d: f64, tolerance: f64) -> BezPath {
        offset_within(c, d, tolerance, usize::MAX)
    }

    /// [`offset_cubic`] with the room a bound leaves.
    pub(super) fn offset_within(c: CubicBez, d: f64, tolerance: f64, room: usize) -> BezPath {
        let (tan0, _) = PathSeg::Cubic(c).tangents();
        let normal = tan0.normalise().turn_90();
        let mut positive = Side::default();
        positive.begin(c.p0 + d * normal);
        let mut negative = Side::default();
        negative.begin(c.p0 - d * normal);
        offset_cubic_pair(c, d, tolerance, &mut positive, &mut negative, room);
        let mut result = BezPath::new();
        positive.write(&mut result);
        result
    }

    /// The state of one piece, as `offset_rec` would get it; side 0 is the
    /// offset by `d`.
    fn setup(c: CubicBez, d: f64) -> (CubicOffset, OffsetRec) {
        let mut co = CubicOffset::new(c, d, 0.0, NO_TIPS);
        let rec = co.root(&c);
        (co, rec)
    }

    /// The least and greatest cusp value over a curve, by sampling.
    fn cusp_range(co: &CubicOffset) -> (f64, f64) {
        let mut least = f64::INFINITY;
        let mut most = f64::NEG_INFINITY;
        for i in 0..=64 {
            let cusp = co.curvature_times_d(fraction(i, 64)) + 1.0;
            least = least.min(cusp);
            most = most.max(cusp);
        }
        (least, most)
    }

    /// The distance between an approximation and the offset of `c` at
    /// equal parameter.
    fn equal_parameter_distance(c: &CubicBez, approx: &CubicBez, d: f64) -> f64 {
        let c1 = c.deriv();
        let mut worst = 0.0_f64;
        for i in 0..=400 {
            let t = fraction(i, 400);
            let n = c1.eval(t).to_vec2().normalise().turn_90();
            worst = worst.max(approx.eval(t).distance(c.eval(t) + d * n));
        }
        worst
    }

    /// An allowance for rounding in the bounds and in the measure.
    fn slack(d: f64) -> f64 {
        1e-9 * d.abs() + 1e-11
    }

    /// Visits pieces of random cubics at several offset distances.
    fn for_each_piece(mut f: impl FnMut(CubicBez, f64)) {
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        for _ in 0..40 {
            let c = rng.cubic();
            for n in [2, 4, 8, 16] {
                for i in 0..n {
                    let piece = c.subsegment(fraction(i, n)..fraction(i + 1, n));
                    for d in [0.3, -0.3, 3.0, -3.0, 30.0, -30.0] {
                        f(piece, d);
                    }
                }
            }
        }
    }

    /// The largest distance from a point of `result` to the true offset of
    /// `c` by `d`: the offset sampled densely, and the sample nearest each
    /// point refined between its neighbours.
    fn result_error(c: &CubicBez, d: f64, result: &BezPath) -> f64 {
        const N: u32 = 2000;
        // Just inside the endpoints, where the derivative may vanish and
        // the normal is a limit alone.
        const END_EPSILON: f64 = 1e-9;
        let c1 = c.deriv();
        let offset_at = |s: f64| {
            let s = s.clamp(END_EPSILON, 1.0 - END_EPSILON);
            c.eval(s) + d * c1.eval(s).to_vec2().normalise().turn_90()
        };
        let samples: Vec<Point> = (0..=N).map(|j| offset_at(fraction(j, N))).collect();
        let mut worst = 0.0_f64;
        for seg in result.segments() {
            for i in 0..=20 {
                let p = seg.eval(fraction(i, 20));
                let distances: Vec<f64> = samples.iter().map(|s| p.distance(*s)).collect();
                worst = worst.max(refined_minimum(&distances, |s| p.distance(offset_at(s))));
            }
        }
        worst
    }

    /// The least of `distance` over `[0, 1]`, given its values at equal
    /// steps: each local minimum of the samples refined by a ternary search
    /// between its neighbours, as the nearest sample may lie on the wrong
    /// strand where a curve comes back close to itself.
    fn refined_minimum(samples: &[f64], distance: impl Fn(f64) -> f64) -> f64 {
        let last = samples.len() - 1;
        let n = u32::try_from(last).expect("a few thousand samples");
        let mut nearest = f64::INFINITY;
        for (j, &value) in samples.iter().enumerate() {
            let left = j == 0 || value <= samples[j - 1];
            let right = j == last || value <= samples[j + 1];
            if !(left && right) {
                continue;
            }
            let j = u32::try_from(j).expect("a few thousand samples");
            let mut lo = fraction(j.saturating_sub(1), n);
            let mut hi = fraction((j + 1).min(n), n);
            for _ in 0..60 {
                let s1 = lo + (hi - lo) / 3.0;
                let s2 = hi - (hi - lo) / 3.0;
                if distance(s1) < distance(s2) {
                    hi = s2;
                } else {
                    lo = s1;
                }
            }
            nearest = nearest.min(distance(f64::midpoint(lo, hi)));
        }
        nearest
    }

    /// The distance from `p` to the nearest point of `c`.
    fn nearest_distance(c: &impl ParamCurve, p: Point) -> f64 {
        let samples: Vec<f64> = (0..=64)
            .map(|i| c.eval(fraction(i, 64)).distance(p))
            .collect();
        refined_minimum(&samples, |t| c.eval(t).distance(p))
    }

    /// The point of the offset of `c` by `d` at parameter `s`; where the
    /// derivative vanishes, along the tangent of the nearer end.
    fn offset_point(c: CubicBez, d: f64, s: f64) -> Point {
        let v = c.deriv().eval(s).to_vec2();
        let (limit0, limit1) = PathSeg::Cubic(c).tangents();
        let v = if v.hypot2() > 1e-300 {
            v
        } else if s < 0.5 {
            limit0
        } else {
            limit1
        };
        c.eval(s) + d * v.normalise().turn_90()
    }

    /// The largest distance from the offset of `c` by `d`, sampled at
    /// `n_off` points, to `result`, and the parameter where it is: a lower
    /// bound on the Frechet distance that needs no matching of pieces to
    /// the source, which is ambiguous near a cusp.
    fn offset_to_result(c: CubicBez, d: f64, result: &BezPath, n_off: u32) -> (f64, f64) {
        let segments: Vec<PathSeg> = result.segments().collect();
        // A segment lies in its bounding box.
        let boxes: Vec<Rect> = segments
            .iter()
            .map(ParamCurveExtrema::bounding_box)
            .collect();
        let mut worst = (0.0_f64, 0.0);
        let mut previous = 0;
        for i in 0..=n_off {
            let s = fraction(i, n_off);
            let p = offset_point(c, d, s);
            // From the segment nearest the previous point, then only those
            // whose boxes are nearer than the best so far.
            let mut best = segments
                .get(previous)
                .map_or(f64::INFINITY, |seg| nearest_distance(seg, p));
            for (k, (seg, b)) in segments.iter().zip(&boxes).enumerate() {
                let dx = (b.x0 - p.x).max(p.x - b.x1).max(0.0);
                let dy = (b.y0 - p.y).max(p.y - b.y1).max(0.0);
                if k == previous || dx * dx + dy * dy >= best * best {
                    continue;
                }
                let distance = nearest_distance(seg, p);
                if distance < best {
                    best = distance;
                    previous = k;
                }
            }
            if best > worst.0 {
                worst = (best, s);
            }
        }
        worst
    }

    /// The largest distance from a point of `result` to the offset of `c`
    /// by `d`, to within half of `spacing`: the offset held as points no
    /// further apart than `spacing`, so that the arc it traces about a sharp
    /// turn is resolved. With [`offset_to_result`], which measures the
    /// other way, it finds an approximation that strays from the offset as
    /// well as one that cuts it short.
    fn result_to_offset(c: CubicBez, d: f64, result: &BezPath, spacing: f64) -> f64 {
        let offset_at = |s: f64| offset_point(c, d, s);
        // The parameter's intervals bisected in order until the ends of each
        // and its middle's bulge are within the spacing: near a sharp turn
        // the inner offset can loop with its ends close together.
        let mut pending: Vec<(f64, f64)> = (0..64)
            .rev()
            .map(|i| (fraction(i, 64), fraction(i + 1, 64)))
            .collect();
        let mut points = vec![offset_at(0.0)];
        while let Some((s0, s1)) = pending.pop() {
            let (p0, p1) = (offset_at(s0), offset_at(s1));
            let mid = f64::midpoint(s0, s1);
            let bulge = offset_at(mid).distance(p0.midpoint(p1));
            if (p0.distance(p1) > spacing || bulge > spacing) && s1 - s0 > 1e-13 {
                pending.push((mid, s1));
                pending.push((s0, mid));
            } else {
                points.push(p1);
            }
        }
        let mut worst = 0.0_f64;
        for seg in result.segments() {
            for i in 0..=32 {
                let p = seg.eval(fraction(i, 32));
                let nearest = points
                    .iter()
                    .map(|point| (*point - p).hypot2())
                    .fold(f64::INFINITY, f64::min);
                worst = worst.max(nearest.sqrt());
            }
        }
        worst
    }

    /// A cubic with a near-cusp at a random parameter, from the hodograph
    /// `(t - t_cusp)(a + b t)` with `3 gap` added in a random direction, so
    /// that its least speed is about `3 gap`; a cusp at `t = 1/2` would
    /// favour splits at the midpoint unduly.
    fn near_cusp(rng: &mut Rng, gap: f64) -> CubicBez {
        let t_cusp = 0.15 + 0.7 * rng.next();
        let mut random_vector =
            || Vec2::new(rng.next() * 300.0 - 150.0, rng.next() * 300.0 - 150.0);
        let a = random_vector();
        let b = random_vector();
        let dir = Vec2::new(rng.next() - 0.5, rng.next() - 0.5).normalise();
        // The hodograph in the power basis, then its control points, then
        // the curve's.
        let (pow2, pow1, pow0) = (b, a - b * t_cusp, 3.0 * gap * dir - a * t_cusp);
        let q0 = pow0;
        let q1 = pow0 + 0.5 * pow1;
        let q2 = pow0 + pow1 + pow2;
        let p0 = Point::new(rng.next() * 100.0, rng.next() * 100.0);
        let p1 = p0 + q0 / 3.0;
        let p2 = p1 + q1 / 3.0;
        CubicBez::new(p0, p1, p2, p2 + q2 / 3.0)
    }

    /// Whether every point of `path` is finite.
    fn all_finite(path: &BezPath) -> bool {
        path.elements().iter().all(crate::stroke::element_finite)
    }

    /// The unit vector at angle `th` from the x axis.
    fn unit_at(th: f64) -> Vec2 {
        Vec2::new(th.cos(), th.sin())
    }

    /// Verifies: REQ-GEOMETRY-5. Technique: property. Oracle: invariant (the hull and hairline bounds are at least the distance at equal parameter, measured at 401 points, for any fit).
    #[test]
    fn hull_and_hairline_bounds_are_strict() {
        let mut n_hull = 0;
        for_each_piece(|piece, d| {
            let (co, rec) = setup(piece, d);
            let fits: Vec<_> = [
                Some(draw_arc(rec.utan0, rec.utan1)),
                one_point(&piece, &rec),
            ]
            .into_iter()
            .flatten()
            .map(|(a, b)| co.apply(0, &piece, &rec, a, b))
            .collect();
            for fit in &fits {
                let distance = equal_parameter_distance(&piece, &fit.approx, d);
                if let Some(bound) = hull_bound(&piece, &rec, &fit.delta, d) {
                    assert!(
                        bound >= distance - slack(d),
                        "hull bound {bound:e} below distance {distance:e} for {piece:?}, d = {d}"
                    );
                    n_hull += 1;
                }
                let bound = hairline_bound(&fit.delta, d);
                assert!(
                    bound >= distance - slack(d),
                    "hairline bound {bound:e} below distance {distance:e} for {piece:?}, d = {d}"
                );
            }
        });
        assert!(n_hull > 1000, "{n_hull}");
    }

    /// Verifies: REQ-GEOMETRY-5. Technique: property (pieces about the least speed of hairpins). Oracle: invariant (the small piece bound is at least the one-sided distance from the fit to the offset, kurbo's measure without its Frechet oracle).
    #[test]
    fn small_piece_bound_is_strict() {
        let mut rng = Rng(4242);
        let mut n_checked = 0;
        for _ in 0..200 {
            // A hairpin: the inner control points lie beyond the endpoints.
            let p0 = Point::new(rng.next() * 10.0, rng.next() * 10.0);
            let p3 = p0 + Vec2::new(rng.next() * 2.0 - 1.0, rng.next() * 2.0 - 1.0);
            let far = Vec2::new(40.0 + rng.next() * 40.0, rng.next() * 20.0);
            let spread = Vec2::new(rng.next() - 0.5, rng.next() - 0.5) * 0.2;
            let c = CubicBez::new(p0, p3 + far + spread, p0 + far - spread, p3);
            let q = c.deriv();
            let mut t_slow = 0.5;
            for i in 0..=1000 {
                let t = fraction(i, 1000);
                if q.eval(t).to_vec2().hypot2() < q.eval(t_slow).to_vec2().hypot2() {
                    t_slow = t;
                }
            }
            for width in [1e-2, 3e-3, 1e-3] {
                let t0 = (t_slow - width * rng.next()).max(0.0);
                let t1 = (t0 + width).min(1.0);
                let piece = c.subsegment(t0..t1);
                for d in [1.0, -1.0, 5.0, -5.0] {
                    let (co, rec) = setup(piece, d);
                    let (a, b) = draw_arc(rec.utan0, rec.utan1);
                    let fit = co.apply(0, &piece, &rec, a, b);
                    let middle = co.hodograph_middle(&rec);
                    let Some(bound) = small_piece_bound(&piece, &rec, middle, &fit, d) else {
                        continue;
                    };
                    let mut result = BezPath::new();
                    result.move_to(fit.approx.p0);
                    result.curve_to(fit.approx.p1, fit.approx.p2, fit.approx.p3);
                    let deviation = result_error(&piece, d, &result);
                    assert!(
                        bound >= deviation - slack(d),
                        "bound {bound:e} below deviation {deviation:e} for {piece:?}, d = {d}"
                    );
                    n_checked += 1;
                }
            }
        }
        assert!(n_checked > 200, "{n_checked}");
    }

    /// Verifies: REQ-GEOMETRY-5. Technique: property (random tangents). Oracle: specification (the handle of the standard arc approximation, 4/3 tan(theta / 4), in its trigonometric form).
    #[test]
    fn draw_arc_matches_its_trigonometric_form() {
        let mut rng = Rng(12345);
        for _ in 0..100 {
            let utan0 = unit_at(rng.next() * 6.0);
            let utan1 = unit_at(rng.next() * 6.0);
            let th = utan1.cross(utan0).atan2(utan1.dot(utan0));
            let expected = (2. / 3.) / (1.0 + (0.5 * th).cos()) * 2.0 * (0.5 * th).sin();
            let (a, b) = draw_arc(utan0, utan1);
            assert!((a - expected).abs() < 1e-12, "{a} {expected}");
            assert!((b + a).abs() <= 0.0, "{b} is not -{a}");
        }
    }

    /// Verifies: REQ-GEOMETRY-5. Technique: boundary (a piece whose cusp value is near 1 at both endpoints but dips below nought between). Oracle: specification (the result within 1.25 times the tolerance of the regularised curve's offset, by the one-sided distance, kurbo's measure without its Frechet oracle).
    #[test]
    fn a_hidden_pair_of_cusps_is_within_the_tolerance() {
        let c = CubicBez::new(
            (79.057_384_592_444_27, 48.466_008_655_533_074),
            (12.503_273_981_653_885, 44.382_261_036_215_43),
            (52.908_321_475_974_894, 47.634_604_733_008_06),
            (28.539_084_055_419_305, 44.786_787_416_066_95),
        );
        let (co, _) = setup(c, -10.0);
        let (cusp_min, _) = cusp_range(&co);
        assert!(cusp_min < 0.0, "{cusp_min}");
        let tolerance = 0.25;
        let result = offset_cubic(c, -10.0, tolerance);
        let deviation = result_error(&c.regularise_cusp(tolerance * 0.25), -10.0, &result);
        assert!(
            deviation <= 1.25 * tolerance,
            "deviation {deviation} over tolerance {tolerance}"
        );
    }

    /// Verifies: REQ-GEOMETRY-5. Technique: boundary (two sharp turns with the inner offset's cusps beside them, and a stub smoothed over at a vanishing end derivative). Oracle: specification (within 1.1 times the tolerance in both directions).
    #[test]
    #[expect(
        clippy::unreadable_literal,
        reason = "the figures as kurbo's test gives them"
    )]
    fn results_near_cusps_of_the_offset_are_within_the_tolerance() {
        let cases = [
            (
                CubicBez::new(
                    (50.70379356982498, 97.31579361970653),
                    (54.408713681427315, 99.62040910077242),
                    (46.59558023356715, 104.59659647574499),
                    (63.10848861740551, 72.84200738122556),
                ),
                1.0,
            ),
            (
                CubicBez::new(
                    (68.19282651769628, 64.02157963849669),
                    (65.63887693529813, 102.62679821651291),
                    (76.9955138820981, 109.10380160425157),
                    (71.3351350259059, 103.23868143174104),
                ),
                -5.0,
            ),
            (
                CubicBez::new(
                    (48.091559827693544, 96.6665041125934),
                    (8.427831923733642, 28.106428183666686),
                    (30.525434722905253, 68.48298765242757),
                    (30.525434722905253, 68.48298765242757),
                ),
                -30.0,
            ),
        ];
        let tolerance = 0.01;
        for (c, d) in cases {
            let regularised = c.regularise_cusp(0.25 * tolerance);
            let result = offset_cubic(c, d, tolerance);
            let (forward, s) = offset_to_result(regularised, d, &result, 4000);
            assert!(
                forward <= 1.1 * tolerance,
                "offset to result {forward} at s = {s}: d = {d}, {c:?}"
            );
            let spacing = tolerance / 8.0;
            let backward = result_to_offset(regularised, d, &result, spacing);
            assert!(
                backward <= 1.1 * tolerance + 0.5 * spacing,
                "result to offset {backward}: d = {d}, {c:?}"
            );
        }
    }

    /// Verifies: REQ-GEOMETRY-5. Technique: property (near-cusps of three gaps, three distances, three tolerances). Oracle: specification (no piece at the maximum depth unaccepted, and within 1.1 times the tolerance).
    #[test]
    fn results_with_tips_are_within_the_tolerance() {
        let mut rng = Rng(2026);
        for gap in [1e-2, 1e-5, 0.0] {
            for _ in 0..6 {
                let c = near_cusp(&mut rng, gap);
                for d in [1.0, -1.0, 5.0] {
                    for tolerance in [0.25, 1e-2, 1e-4] {
                        let regularised = c.regularise_cusp(0.25 * tolerance);
                        OUT_OF_DEPTH.with(|count| count.set(0));
                        let result = offset_cubic(c, d, tolerance);
                        assert_eq!(
                            OUT_OF_DEPTH.with(Cell::get),
                            0,
                            "out of depth: d = {d}, tolerance {tolerance}, {c:?}"
                        );
                        let (deviation, s) = offset_to_result(regularised, d, &result, 4000);
                        assert!(
                            deviation <= 1.1 * tolerance,
                            "deviation {deviation} at s = {s}: d = {d}, tolerance {tolerance}, {c:?}"
                        );
                    }
                }
            }
        }
    }

    /// Verifies: REQ-GEOMETRY-5. Technique: boundary (turns too broad to be tips, at a tolerance of half the offset distance). Oracle: specification (within 1.1 times the tolerance).
    #[test]
    #[expect(
        clippy::unreadable_literal,
        reason = "the figures as kurbo's test gives them"
    )]
    fn results_with_sharp_turns_are_within_the_tolerance() {
        let cases = [
            (
                [
                    (70.48094071239159, 69.67513157564085),
                    (60.395361225140846, 21.14518938682526),
                    (82.70372826510773, 73.15404192150442),
                    (80.36747186021297, 63.619310802492066),
                ],
                -0.5,
            ),
            (
                [
                    (14.940246361937215, 24.323404923761505),
                    (16.969975647298806, 57.145266278455665),
                    (53.36354627583025, 30.428145078542368),
                    (51.880625747832134, 33.42931795389501),
                ],
                0.5,
            ),
            (
                [
                    (0.9055224166763853, 85.56012487359405),
                    (64.81963576741242, 27.466766809783483),
                    (62.88663400875335, 2.0243310497624845),
                    (18.286893883228384, 65.35842253157391),
                ],
                -0.5,
            ),
        ];
        for (points, d) in cases {
            let c = CubicBez::new(points[0], points[1], points[2], points[3]);
            let tolerance = 0.25;
            let result = offset_cubic(c, d, tolerance);
            let (deviation, s) = offset_to_result(c, d, &result, 4000);
            assert!(
                deviation <= 1.1 * tolerance,
                "deviation {deviation} at s = {s}: d = {d}, {c:?}"
            );
        }
    }

    /// Verifies: REQ-GEOMETRY-5, REQ-GEOMETRY-8. Technique: property (near-cusps of gaps 1e-6 and nought). Oracle: invariant (no more than 5 pieces at the maximum depth unaccepted, and fewer than 3500 segments in all).
    #[test]
    fn tips_do_not_exhaust_the_depth() {
        let mut rng = Rng(7);
        for gap in [1e-6, 0.0] {
            let mut n_out_of_depth = 0;
            let mut n_segments = 0;
            for _ in 0..40 {
                let c = near_cusp(&mut rng, gap);
                for d in [1.0, -1.0, 5.0, -5.0] {
                    OUT_OF_DEPTH.with(|count| count.set(0));
                    let result = offset_cubic(c, d, 1e-4);
                    n_out_of_depth += OUT_OF_DEPTH.with(Cell::get);
                    n_segments += result.segments().count();
                }
            }
            assert!(
                n_out_of_depth <= 5,
                "gap {gap}: {n_out_of_depth} out of depth"
            );
            assert!(n_segments < 3500, "gap {gap}: {n_segments} segments");
        }
    }

    /// Verifies: REQ-GEOMETRY-5. Technique: boundary (a derivative vanishing at the end and at the start). Oracle: specification (within 1.25 times the tolerance).
    #[test]
    fn a_vanishing_end_derivative_is_within_the_tolerance() {
        let cases = [
            (
                CubicBez::new(
                    (71.988_963_612_376_5, 58.039_513_772_261_74),
                    (28.277_259_840_239_01, 75.409_677_717_394_56),
                    (76.641_865_945_822_9, 47.690_545_505_945_88),
                    (76.641_865_945_822_9, 47.690_545_505_945_88),
                ),
                0.3,
                0.25,
            ),
            (
                CubicBez::new(
                    (20.284_875_574_871_297, 73.667_977_655_445_3),
                    (20.284_875_574_871_297, 73.667_977_655_445_3),
                    (60.096_863_426_480_81, 22.650_499_256_665_98),
                    (45.303_963_035_391_234, 80.413_901_500_895_16),
                ),
                30.0,
                0.01,
            ),
        ];
        for (c, d, tolerance) in cases {
            let result = offset_cubic(c, d, tolerance);
            let (deviation, s) = offset_to_result(c, d, &result, 20_000);
            assert!(
                deviation <= 1.25 * tolerance,
                "deviation {deviation} at s = {s}, tolerance {tolerance}, for {c:?}, d = {d}"
            );
        }
    }

    /// Verifies: REQ-GEOMETRY-5. Technique: boundary (quarter circles of radius far below the half width). Oracle: specification (one curve each: such a curve is not taken for a cusp).
    #[test]
    fn small_curves_are_not_regularised() {
        for r in [0.01, 0.02, 0.04, 0.06] {
            let k = 0.552_284_749_8 * r;
            let c = CubicBez::new((r, 0.0), (r, k), (k, r), (0.0, r));
            for d in [0.5, -0.5] {
                let result = offset_cubic(c, d, 0.25);
                assert_eq!(result.segments().count(), 1, "r = {r}, d = {d}");
            }
        }
    }

    /// Verifies: REQ-GEOMETRY-5, REQ-GEOMETRY-8. Technique: boundary (kurbo's issues 617, 344 and 615: a vanishing end derivative, and an exact cusp at the midpoint). Oracle: specification (finite, and within the tolerance).
    #[test]
    fn offsets_from_kurbo_s_open_issues_are_within_the_tolerance() {
        let cases = [
            (
                CubicBez::new((0.5, -3.0), (-0.25, -0.5), (0.0, 0.0), (0.0, 0.0)),
                [-0.6, 0.6],
                [5e-5, 0.02],
            ),
            (
                CubicBez::new(
                    (51.0, 0.0),
                    (-0.085_937_5, 161.640_625),
                    (0.0, 164.0),
                    (0.0, 164.0),
                ),
                [-8.0, 8.0],
                [0.01, 1e-4],
            ),
            (
                CubicBez::new(
                    (1.600_000_000_000_000_8, 310.787_665_198_237_9),
                    (5.406_167_400_881_057, 306.981_497_797_356_84),
                    (5.406_167_400_881_058, 310.787_665_198_237_9),
                    (1.6, 306.981_497_797_356_84),
                ),
                [-0.6, 0.6],
                [0.02, 1e-4],
            ),
        ];
        for (c, ds, tolerances) in cases {
            for d in ds {
                for tolerance in tolerances {
                    let result = offset_cubic(c, d, tolerance);
                    assert!(all_finite(&result), "non-finite point for {c:?}, d = {d}");
                    let (deviation, s) = offset_to_result(c, d, &result, 20_000);
                    assert!(
                        deviation <= tolerance,
                        "deviation {deviation} at s = {s}, tolerance {tolerance}, for {c:?}, d = {d}"
                    );
                }
            }
        }
    }

    /// Verifies: REQ-GEOMETRY-5. Technique: property (pieces of random cubics moved 1e6 and 1e9 off the origin). Oracle: invariant (the hull bound with its allowance of ulps is at least the one-sided distance of the fit, measured back at the origin, where the subtraction is exact).
    #[test]
    fn the_rounding_allowance_covers_large_coordinates() {
        let mut rng = Rng(31337);
        let mut n_checked = 0;
        for _ in 0..20 {
            let c = rng.cubic();
            for i in 0..32 {
                let piece = c.subsegment(fraction(i, 32)..fraction(i + 1, 32));
                for shift in [1e6, 1e9] {
                    let shift = Vec2::new(shift, shift);
                    let moved = |c: CubicBez, by: Vec2| {
                        CubicBez::new(c.p0 + by, c.p1 + by, c.p2 + by, c.p3 + by)
                    };
                    let far = moved(piece, shift);
                    for d in [1.0, -1.0] {
                        let (co, rec) = setup(far, d);
                        let (a, b) = draw_arc(rec.utan0, rec.utan1);
                        let fit = co.apply(0, &far, &rec, a, b);
                        let Some(bound) = hull_bound(&far, &rec, &fit.delta, d) else {
                            continue;
                        };
                        let back = moved(fit.approx, -shift);
                        let mut result = BezPath::new();
                        result.move_to(back.p0);
                        result.curve_to(back.p1, back.p2, back.p3);
                        let deviation = result_error(&moved(far, -shift), d, &result);
                        let mut largest = 0.0_f64;
                        for p in [
                            far.p0,
                            far.p1,
                            far.p2,
                            far.p3,
                            fit.approx.p0,
                            fit.approx.p1,
                            fit.approx.p2,
                            fit.approx.p3,
                        ] {
                            largest = largest.max(p.x.abs()).max(p.y.abs());
                        }
                        let allowance = ROUND_ULPS * f64::EPSILON * largest;
                        assert!(
                            bound + allowance >= deviation,
                            "bound {bound:e} plus allowance {allowance:e} below deviation {deviation:e}"
                        );
                        n_checked += 1;
                    }
                }
            }
        }
        assert!(n_checked > 500, "{n_checked}");
    }

    /// Verifies: REQ-GEOMETRY-5. Technique: boundary (a straight cubic). Oracle: specification (one curve, every point at the offset distance).
    #[test]
    fn a_straight_line_is_offset_whole() {
        let cubic = CubicBez::new((0., 0.), (10., 0.), (20., 0.), (30., 0.));
        let result = offset_cubic(cubic, 5., 1e-6);
        assert!(matches!(
            result.elements(),
            [PathEl::MoveTo(_), PathEl::CurveTo(..)]
        ));
        for seg in result.segments() {
            for i in 0..=8 {
                let p = seg.eval(fraction(i, 8));
                assert!((p.y - 5.0).abs() < 1e-12, "{p:?}");
            }
        }
    }

    /// Verifies: REQ-GEOMETRY-8. Technique: partition (repeated, collinear and coincident control points, tiny curves, distances far beyond the curve). Oracle: invariant (finite, and at most `4 << MAX_DEPTH` elements).
    #[test]
    fn degenerate_input_is_survived() {
        let mut rng = Rng(99);
        for i in 0..2000 {
            let mut c = rng.cubic();
            match i % 8 {
                0 => c.p1 = c.p0,
                1 => c.p2 = c.p3,
                2 => {
                    c.p1 = c.p0;
                    c.p2 = c.p3;
                }
                3 => {
                    c.p1 = c.p0.lerp(c.p3, rng.next() * 2.0 - 0.5);
                    c.p2 = c.p0.lerp(c.p3, rng.next() * 2.0 - 0.5);
                }
                4 => c.p2 = c.p1,
                5 => c.p3 = c.p0,
                6 => {
                    let scale = 1e-6;
                    c = CubicBez::new(
                        (c.p0.x * scale, c.p0.y * scale),
                        (c.p1.x * scale, c.p1.y * scale),
                        (c.p2.x * scale, c.p2.y * scale),
                        (c.p3.x * scale, c.p3.y * scale),
                    );
                }
                _ => {}
            }
            for d in [1e-3, -0.5, 7.0, -300.0, 1e5] {
                for tolerance in [1.0, 1e-2, 1e-6] {
                    let result = offset_cubic(c, d, tolerance);
                    // The pieces of the root subdivision, seven at most, start
                    // at depth 1.
                    assert!(result.elements().len() <= 4 << MAX_DEPTH);
                    assert!(
                        all_finite(&result),
                        "not finite for {c:?}, d = {d}, tolerance = {tolerance}"
                    );
                }
            }
        }
    }

    /// Verifies: REQ-GEOMETRY-8. Technique: boundary (an offset distance thousands of times the curve). Oracle: invariant (a result that starts with its move).
    #[test]
    #[expect(
        clippy::unreadable_literal,
        reason = "the figures as kurbo's test gives them"
    )]
    fn a_pathological_curve_is_offset() {
        let curve = CubicBez::new(
            (-1236.3746269978635, 152.17981429574826),
            (-1175.18662093517, 108.04721798590596),
            (-1152.142883879584, 105.76260301083356),
            (-1151.842639804639, 105.73040758939104),
        );
        let result = offset_cubic(curve, 3603.7267536453924, 0.1);
        assert!(matches!(result.elements().first(), Some(PathEl::MoveTo(_))));
        assert!(all_finite(&result));
    }

    /// Verifies: REQ-GEOMETRY-8. Technique: boundary (a flat cubic that turns back on itself, which once recursed without end). Oracle: invariant (it ends, finite).
    #[test]
    #[expect(
        clippy::unreadable_literal,
        clippy::excessive_precision,
        reason = "the figures as kurbo's test gives them"
    )]
    fn a_flat_cubic_turning_back_ends() {
        let c = CubicBez::new(
            (1096.2962962962963, 593.90243902439033),
            (1043.6213991769548, 593.90243902439033),
            (1030.4526748971193, 593.90243902439033),
            (1056.7901234567901, 593.90243902439033),
        );
        let result = offset_cubic(c, -0.5, 0.1);
        assert!(all_finite(&result));
    }

    /// Verifies: REQ-GEOMETRY-7, REQ-GEOMETRY-8. Technique: boundary (room for none, one and all of a curve's pieces). Oracle: specification (the recursion stops one piece past its room, and with room to spare it makes the same pieces).
    #[test]
    fn the_recursion_stops_one_piece_past_its_room() {
        let c = CubicBez::new((0.0, 0.0), (100.0, 0.0), (0.0, 100.0), (100.0, 100.0));
        let whole = offset_cubic(c, 10.0, 1e-4);
        let mut positive = Side::default();
        positive.begin(Point::ORIGIN);
        let mut negative = Side::default();
        negative.begin(Point::ORIGIN);
        offset_cubic_pair(c, 10.0, 1e-4, &mut positive, &mut negative, usize::MAX);
        let pieces = positive.segments.len() + negative.segments.len();
        assert!(pieces > 8, "{pieces}");
        for room in [0, 1, pieces / 2] {
            let mut positive = Side::default();
            let mut negative = Side::default();
            offset_cubic_pair(c, 10.0, 1e-4, &mut positive, &mut negative, room);
            assert_eq!(
                positive.segments.len() + negative.segments.len(),
                room + 1,
                "room {room}"
            );
        }
        assert_eq!(offset_within(c, 10.0, 1e-4, pieces), whole);
    }

    /// Verifies: REQ-GEOMETRY-5. Technique: boundary (an offset distance of nought). Oracle: specification (the source curve itself on both sides).
    #[test]
    fn an_offset_of_nought_is_the_curve() {
        let c = CubicBez::new((0.0, 0.0), (1.0, 2.0), (3.0, 2.0), (4.0, 0.0));
        let mut positive = Side::default();
        let mut negative = Side::default();
        offset_cubic_pair(c, 0.0, 0.1, &mut positive, &mut negative, 0);
        for side in [positive, negative] {
            assert_eq!(
                side.segments,
                [super::super::Segment::Curve(c.p1, c.p2, c.p3)]
            );
        }
    }

    /// Verifies: REQ-GEOMETRY-5. Technique: worked example (the decision of the estimate on samples of a known delta). Oracle: specification (the unit normal itself as `D` is exact: accepted, and within any limit at equal parameter).
    #[test]
    fn an_exact_delta_is_accepted_by_the_estimate() {
        let seg = CubicBez::new((0.0, 0.0), (10.0, 0.0), (20.0, 0.0), (30.0, 0.0));
        let normal = Point::new(0.0, 1.0);
        let delta = CubicBez::new(normal, normal, normal, normal);
        let samples = Samples::new(&seg, &delta, 2.0);
        assert!(samples.equal_parameter_within(1e-12));
        assert_eq!(
            samples.osculating(1.0, 1e-12, 0.5, 1.0),
            super::Osculating::Decided(true)
        );
    }

    /// Verifies: REQ-GEOMETRY-5. Technique: worked example (a cubic turning back past its end, and one whose last two points coincide). Oracle: specification (the greatest of `30 u^2 (1 - u)`, 40/9 at `u = 2/3`, by hand; nought where there is no direction to measure along).
    #[test]
    fn the_overshoot_is_the_reach_past_the_end() {
        let back = CubicBez::new((0.0, 0.0), (0.0, 0.0), (10.0, 0.0), (0.0, 0.0));
        let reach = overshoot(&back);
        assert!((reach - 40.0 / 9.0).abs() < 1e-12, "{reach}");
        let stub = CubicBez::new((0.0, 0.0), (1.0, 0.0), (2.0, 0.0), (2.0, 0.0));
        assert_eq!(overshoot(&stub).to_bits(), 0.0_f64.to_bits());
    }
}
