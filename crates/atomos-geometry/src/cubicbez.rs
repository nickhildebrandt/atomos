// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/cubicbez.rs` and the quadrature tables of its
// `src/common.rs` by the Kurbo Authors, under the Apache-2.0 or MIT licence
// (ATTRIBUTION.md); trimmed to what the crate calls. The floor of the
// accuracy of an arc length, its bound on subdivision and the answer for a
// curve of a non-finite point are atomos's own.

//! A cubic Bezier segment: its points, pieces, derivative, arc length,
//! signed area and extrema, and the slow points and cusps of its speed
//! that the offset curves of a stroke look for.

use std::ops::Range;

use crate::param_curve::{
    MAX_EXTREMA, ParamCurve, ParamCurveArclen, ParamCurveArea, ParamCurveDeriv, ParamCurveExtrema,
};
use crate::roots::{Roots, solve_cubic, solve_quadratic};
use crate::{Point, QuadBez, Vec2};

/// The largest width `|C'| / |C''|`, in parameter units, of a minimum of the
/// speed that [`CubicBez::regularise_cusp_at`] treats as a cusp.
///
/// A near-cusp turns through nearly a half turn within a few widths, so its
/// width is small whatever the size of the curve; a curve small against the
/// dimension is curved everywhere, but not narrowly, and regularising it
/// would only distort it.
pub(crate) const CUSP_MAX_WIDTH: f64 = 0.03;

/// An accuracy of an arc length finer than this share of the control
/// polygon's length is below what the rounding of the sum resolves, and is
/// taken as this share (64 units in the last place).
const ARCLEN_RELATIVE_FLOOR: f64 = 64.0 * f64::EPSILON;

/// The deepest an arc length subdivides: at most 2^16 pieces, each measured
/// by 24-point quadrature, where kurbo allowed 2^20. A curve that has not
/// met its accuracy by then is one of a cusp at a quadrature node or of
/// rounding, which no deeper subdivision mends.
const ARCLEN_MAX_DEPTH: usize = 16;

/// Legendre-Gauss quadrature, weights and nodes over (-1, 1), from
/// <https://pomax.github.io/bezierinfo/legendre-gauss.html> as kurbo
/// adapted it; a `_HALF` table holds the positive nodes alone, the curve's
/// symmetric terms summed in pairs.
const GAUSS_LEGENDRE_COEFFS_8: &[(f64, f64)] = &[
    (0.362_683_783_378_362, -0.183_434_642_495_649_8),
    (0.362_683_783_378_362, 0.183_434_642_495_649_8),
    (0.313_706_645_877_887_3, -0.525_532_409_916_329),
    (0.313_706_645_877_887_3, 0.525_532_409_916_329),
    (0.222_381_034_453_374_5, -0.796_666_477_413_626_7),
    (0.222_381_034_453_374_5, 0.796_666_477_413_626_7),
    (0.101_228_536_290_376_3, -0.960_289_856_497_536_3),
    (0.101_228_536_290_376_3, 0.960_289_856_497_536_3),
];

/// The positive half of the 8-point table.
const GAUSS_LEGENDRE_COEFFS_8_HALF: &[(f64, f64)] = &[
    (0.362_683_783_378_362, 0.183_434_642_495_649_8),
    (0.313_706_645_877_887_3, 0.525_532_409_916_329),
    (0.222_381_034_453_374_5, 0.796_666_477_413_626_7),
    (0.101_228_536_290_376_3, 0.960_289_856_497_536_3),
];

/// The positive half of the 16-point table.
const GAUSS_LEGENDRE_COEFFS_16_HALF: &[(f64, f64)] = &[
    (0.189_450_610_455_068_5, 0.095_012_509_837_637_4),
    (0.182_603_415_044_923_6, 0.281_603_550_779_258_9),
    (0.169_156_519_395_002_5, 0.458_016_777_657_227_4),
    (0.149_595_988_816_576_7, 0.617_876_244_402_643_8),
    (0.124_628_971_255_533_9, 0.755_404_408_355_003),
    (0.095_158_511_682_492_8, 0.865_631_202_387_831_8),
    (0.062_253_523_938_647_9, 0.944_575_023_073_232_6),
    (0.027_152_459_411_754_1, 0.989_400_934_991_649_9),
];

/// The positive half of the 24-point table.
const GAUSS_LEGENDRE_COEFFS_24_HALF: &[(f64, f64)] = &[
    (0.127_938_195_346_752_2, 0.064_056_892_862_605_6),
    (0.125_837_456_346_828_3, 0.191_118_867_473_616_3),
    (0.121_670_472_927_803_4, 0.315_042_679_696_163_4),
    (0.115_505_668_053_725_6, 0.433_793_507_626_045_1),
    (0.107_444_270_115_965_6, 0.545_421_471_388_839_6),
    (0.097_618_652_104_113_9, 0.648_093_651_936_975_5),
    (0.086_190_161_531_953_3, 0.740_124_191_578_554_4),
    (0.073_346_481_411_080_3, 0.820_001_985_973_903),
    (0.059_298_584_915_436_8, 0.886_415_527_004_401_1),
    (0.044_277_438_817_419_8, 0.938_274_552_002_732_8),
    (0.028_531_388_628_933_7, 0.974_728_555_971_309_5),
    (0.012_341_229_799_987_2, 0.995_187_219_997_021_3),
];

/// A cubic Bezier segment from `p0` to `p3`, its control points `p1` and
/// `p2`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct CubicBez {
    /// The start point.
    pub(crate) p0: Point,
    /// The first control point.
    pub(crate) p1: Point,
    /// The second control point.
    pub(crate) p2: Point,
    /// The end point.
    pub(crate) p3: Point,
}

/// What a cusp of a cubic is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CuspType {
    /// A loop shrunk to a point.
    Loop,
    /// Two inflections close together.
    DoubleInflection,
}

impl CubicBez {
    /// The segment from `p0` to `p3` with the control points `p1` and `p2`.
    pub(crate) fn new(
        p0: impl Into<Point>,
        p1: impl Into<Point>,
        p2: impl Into<Point>,
        p3: impl Into<Point>,
    ) -> CubicBez {
        CubicBez {
            p0: p0.into(),
            p1: p1.into(),
            p2: p2.into(),
            p3: p3.into(),
        }
    }

    /// The two halves, by de Casteljau.
    fn subdivide(&self) -> (CubicBez, CubicBez) {
        let pm = self.eval(0.5);
        (
            CubicBez::new(
                self.p0,
                self.p0.midpoint(self.p1),
                ((self.p0.to_vec2() + self.p1.to_vec2() * 2.0 + self.p2.to_vec2()) * 0.25)
                    .to_point(),
                pm,
            ),
            CubicBez::new(
                pm,
                ((self.p1.to_vec2() + self.p2.to_vec2() * 2.0 + self.p3.to_vec2()) * 0.25)
                    .to_point(),
                self.p2.midpoint(self.p3),
                self.p3,
            ),
        )
    }

    /// An upper bound on `|C'|^2` at a minimum of the speed at which
    /// [`CubicBez::regularise_cusp_at`] might find a cusp.
    ///
    /// At a minimum of the speed the derivative is perpendicular to the
    /// second, so the curvature is `|C''| / |C'|^2`; it exceeds
    /// `1 / dimension` where `|C'|^2 <= |C''| dimension`, and `|C''|` is
    /// largest at an end.
    pub(crate) fn cusp_speed_squared(&self, dimension: f64) -> f64 {
        let d01 = self.p1 - self.p0;
        let d12 = self.p2 - self.p1;
        let d23 = self.p3 - self.p2;
        6.0 * (d12 - d01).hypot2().max((d23 - d12).hypot2()).sqrt() * dimension
    }

    /// The segment with a cusp at one of the `minima` of its speed (found
    /// by [`CubicBez::slow_points`] with a limit of at least
    /// [`CubicBez::cusp_speed_squared`]) made regular, its control points
    /// moved by `dimension` along its end tangents so that its curvature
    /// is finite; `None` where no control point moved.
    #[cold]
    pub(crate) fn regularise_cusp_at(&self, dimension: f64, minima: &[f64]) -> Option<CubicBez> {
        let cusp_type = self.detect_cusp(dimension, minima)?;
        let mut c = *self;
        let d01 = c.p1 - c.p0;
        let d01h = d01.hypot();
        let d23 = c.p3 - c.p2;
        let d23h = d23.hypot();
        match cusp_type {
            CuspType::Loop => {
                c.p1 += (dimension / d01h) * d01;
                c.p2 -= (dimension / d23h) * d23;
                Some(c)
            }
            CuspType::DoubleInflection => {
                // No control distance is made shorter than the dimension.
                let nudge0 = d01h > 2.0 * dimension;
                let nudge1 = d23h > 2.0 * dimension;
                if nudge0 {
                    c.p1 -= (dimension / d01h) * d01;
                }
                if nudge1 {
                    c.p2 += (dimension / d23h) * d23;
                }
                (nudge0 || nudge1).then_some(c)
            }
        }
    }

    /// The kind of the cusp at one of `minima`, the parameters of minima
    /// of the speed, whose curvature exceeds `1 / dimension`; `None` where
    /// there is none, or where a handle has no length (a vanishing
    /// derivative at an end, which is not regularised: the displacements
    /// divide by the handles' lengths).
    #[expect(
        clippy::many_single_char_names,
        reason = "the quadratic's coefficients a, b and c of its discriminant b^2 - 4ac, as kurbo names them"
    )]
    fn detect_cusp(&self, dimension: f64, minima: &[f64]) -> Option<CuspType> {
        let d01 = self.p1 - self.p0;
        let d23 = self.p3 - self.p2;
        if d01.hypot2() == 0.0 || d23.hypot2() == 0.0 {
            return None;
        }
        let q = self.deriv();
        for &t in minima {
            // The curvature is `|C''| / |C'|^2` here; unlike the cross
            // product, this form holds at an exact cusp, where the
            // derivative is rounding that may lie along the second.
            let d = q.eval(t).to_vec2();
            let d2 = q.deriv().eval(t).to_vec2();
            if d.hypot2() <= d2.hypot() * dimension
                && d.hypot2() < (CUSP_MAX_WIDTH * CUSP_MAX_WIDTH) * d2.hypot2()
            {
                let d02 = self.p2 - self.p0;
                let d03 = self.p3 - self.p0;
                let det_012 = d01.cross(d02);
                let det_013 = d01.cross(d03);
                let det_023 = d02.cross(d03);
                let a = 3. * det_012 + det_023 - 2. * det_013;
                let b = -3. * det_012 + det_013;
                let c = det_012;
                let discriminant = b * b - 4. * a * c;
                return Some(if discriminant > 0.0 {
                    CuspType::DoubleInflection
                } else {
                    CuspType::Loop
                });
            }
        }
        None
    }

    /// Whether the speed `|C'|` may have an interior minimum at which it is
    /// small: `|C'| < max_width |C''|`, a sharp turn, or both
    /// `|C'|^2 <= |C''| dimension` and `|C'| < CUSP_MAX_WIDTH |C''|`, a
    /// cusp, with `|C''|` the larger of its values at the ends.
    ///
    /// A cheap conservative test, which nearly every curve fails, before
    /// [`CubicBez::slow_points`]: it compares the limits with a lower bound
    /// on `|C'|^2`, the least of its Bernstein coefficients. With a handle
    /// of no length that coefficient is nought and another bound holds:
    /// then `C' / 3 = t (a + t m)` and the minimum lies at the larger root
    /// of a quadratic, no less than the quadratic's own minimiser, where
    /// `|a + t m|^2` is no less than its minimum on `[0, 1]`.
    pub(crate) fn may_have_slow_point(&self, max_width: f64, dimension: f64) -> bool {
        // The control points of the hodograph over 3.
        let q0 = self.p1 - self.p0;
        let q1 = self.p2 - self.p1;
        let q2 = self.p3 - self.p2;
        // With `c2` the square of `|C''| / 6`, the limit on `|C'|^2 / 9` is
        // `sharp c2` for a sharp turn, and for a cusp both `narrow c2` and
        // the value whose square is `cusp c2`.
        let sharp = 4.0 * max_width * max_width;
        let narrow = 4.0 * CUSP_MAX_WIDTH * CUSP_MAX_WIDTH;
        let cusp = (4.0 / 9.0) * dimension * dimension;
        if q0 == Vec2::ZERO || q2 == Vec2::ZERO {
            let (a, m) = Self::zero_handle_factor(q0, q1, q2);
            let (a_a, a_m, m_m) = (a.hypot2(), a.dot(m), m.hypot2());
            // The larger root of `|a|^2 + 3 a.m t + 2 |m|^2 t^2` lies in
            // (0, 1): the roots are real and positive, the larger below 1.
            // Written so that a NaN yields `false`.
            if !(a_m < 0.0
                && 9.0 * a_m * a_m > 8.0 * a_a * m_m
                && -3.0 * a_m < 4.0 * m_m
                && a_a + 3.0 * a_m + 2.0 * m_m > 0.0)
            {
                return false;
            }
            // The quadratic is least at `-3 a.m / (4 |m|^2)`, and
            // `|a + t m|^2` at `-a.m / |m|^2` where that is below 1, where it
            // is `(|a|^2 |m|^2 - (a.m)^2) / |m|^2`, and else at 1.
            let (smallest, denominator) = if -a_m < m_m {
                (a_a * m_m - a_m * a_m, m_m)
            } else {
                (a_a + 2.0 * a_m + m_m, 1.0)
            };
            // A lower bound on `|C'|^2 / 9` at the minimum, as a numerator
            // and a denominator.
            let bound = 9.0 * a_m * a_m * smallest;
            let denominator = 16.0 * m_m * m_m * denominator;
            // `C'' / 6` is `a / 2` at the end of the handle of no length and
            // `a / 2 + m` at the other.
            let c2 = (0.25 * a_a).max(0.25 * a_a + a_m + m_m);
            return !(bound > sharp * c2 * denominator
                && (bound > narrow * c2 * denominator
                    || bound * bound > cusp * c2 * denominator * denominator));
        }
        let (q0_q0, q1_q1, q2_q2) = (q0.hypot2(), q1.hypot2(), q2.hypot2());
        let (q0_q1, q1_q2, q0_q2) = (q0.dot(q1), q1.dot(q2), q0.dot(q2));
        // The Bernstein coefficients of `|C'|^2 / 9`.
        let smallest = q0_q0
            .min(q0_q1)
            .min((2.0 * q1_q1 + q0_q2) * (1.0 / 3.0))
            .min(q1_q2)
            .min(q2_q2);
        let c2 = (q0_q0 - 2.0 * q0_q1 + q1_q1).max(q1_q1 - 2.0 * q1_q2 + q2_q2);
        !(smallest > sharp * c2 && (smallest > narrow * c2 || smallest * smallest > cusp * c2))
    }

    /// With a handle of no length, the hodograph over 3 is `t (a + t m)`,
    /// `t` measured from the end of that handle: `a` and `m`, of the
    /// hodograph's control points over 3.
    fn zero_handle_factor(q0: Vec2, q1: Vec2, q2: Vec2) -> (Vec2, Vec2) {
        let a = 2.0 * q1;
        (a, if q0 == Vec2::ZERO { q2 - a } else { q0 - a })
    }

    /// The interior parameters, in increasing order, at which the speed
    /// `|C'|` has a minimum whose square may be as small as
    /// `speed_squared`: every such minimum, and perhaps others or points
    /// near them, which the caller tests. A cubic's speed has at most two
    /// minima. Costly: call it only where
    /// [`CubicBez::may_have_slow_point`] passes.
    ///
    /// A minimum is a root of the cubic `C'.C''` at which it turns from
    /// negative to positive. With a handle of no length `C'(t) / 3` is
    /// `t (a + t m)`, `C'.C''` is `t` times the quadratic
    /// `|a|^2 + 3 a.m t + 2 |m|^2 t^2`, and the minimum lies at its larger
    /// root, if any.
    #[cold]
    pub(crate) fn slow_points(&self, speed_squared: f64) -> Roots<2> {
        // A root this close to an end, of a handle of nearly no length, the
        // solver may return just inside the curve.
        const INSIDE: f64 = 1e-12;
        let mut minima = Roots::new();
        // The control points of the hodograph over 3.
        let q0 = self.p1 - self.p0;
        let q1 = self.p2 - self.p1;
        let q2 = self.p3 - self.p2;
        let limit = speed_squared * (1.0 / 9.0);
        if q0 == Vec2::ZERO || q2 == Vec2::ZERO {
            let (a, m) = Self::zero_handle_factor(q0, q1, q2);
            let (a_a, a_m, m_m) = (a.hypot2(), a.dot(m), m.hypot2());
            let discriminant = 9.0 * a_m * a_m - 8.0 * a_a * m_m;
            // Both roots are positive only where `a.m` is negative. Written
            // so that a NaN yields no minimum. With both handles of no
            // length the larger root is 1 up to rounding, and a parameter
            // just below 1 may be returned, which the caller discards.
            if a_m < 0.0 && discriminant > 0.0 {
                let t = (-3.0 * a_m + discriminant.sqrt()) / (4.0 * m_m);
                if t < 1.0 && t * t * (a + t * m).hypot2() <= limit {
                    minima.push(if q0 == Vec2::ZERO { t } else { 1.0 - t });
                }
            }
            return minima;
        }
        let (q0_q1, q1_q2, q0_q2) = (q0.dot(q1), q1.dot(q2), q0.dot(q2));
        let (q0_q0, q1_q1, q2_q2) = (q0.hypot2(), q1.hypot2(), q2.hypot2());
        // The Bernstein coefficients of `C'.C''`, times a positive
        // constant: with `e0 = q1 - q0` and `e1 = q2 - q1`, `3 q0.e0`,
        // `q0.e1 + 2 q1.e0`, `2 q1.e1 + q2.e0` and `3 q2.e1`. By the
        // variation diminishing property, a rising root needs a negative
        // coefficient followed by a positive one.
        let b = [
            3.0 * (q0_q1 - q0_q0),
            q0_q2 - 3.0 * q0_q1 + 2.0 * q1_q1,
            3.0 * q1_q2 - 2.0 * q1_q1 - q0_q2,
            3.0 * (q2_q2 - q1_q2),
        ];
        let mut negative = false;
        let mut rising = false;
        for x in b {
            negative |= x < 0.0;
            rising |= negative && x > 0.0;
        }
        if !rising {
            return minima;
        }
        // The cubic `C'.C''`, times a positive constant, in the power basis.
        let [b0, b1, b2, b3] = b;
        let c0 = b0;
        let c1 = 3.0 * (b1 - b0);
        let c2 = 3.0 * (b0 - 2.0 * b1 + b2);
        let c3 = b3 - 3.0 * b2 + 3.0 * b1 - b0;
        for t in solve_cubic(c0, c1, c2, c3) {
            let slope = c1 + t * (2.0 * c2 + t * 3.0 * c3);
            if t > INSIDE && t < 1.0 - INSIDE && slope > 0.0 {
                minima.push(t);
            }
        }
        minima.sort();
        minima
    }
}

impl ParamCurve for CubicBez {
    fn eval(&self, t: f64) -> Point {
        let mt = 1.0 - t;
        let v = self.p0.to_vec2() * (mt * mt * mt)
            + (self.p1.to_vec2() * (mt * mt * 3.0)
                + (self.p2.to_vec2() * (mt * 3.0) + self.p3.to_vec2() * t) * t)
                * t;
        v.to_point()
    }

    fn subsegment(&self, range: Range<f64>) -> CubicBez {
        let (t0, t1) = (range.start, range.end);
        let p0 = self.eval(t0);
        let p3 = self.eval(t1);
        let d = self.deriv();
        let scale = (t1 - t0) * (1.0 / 3.0);
        let p1 = p0 + scale * d.eval(t0).to_vec2();
        let p2 = p3 - scale * d.eval(t1).to_vec2();
        CubicBez { p0, p1, p2, p3 }
    }

    fn start(&self) -> Point {
        self.p0
    }

    fn end(&self) -> Point {
        self.p3
    }
}

impl ParamCurveDeriv for CubicBez {
    type DerivResult = QuadBez;

    fn deriv(&self) -> QuadBez {
        QuadBez::new(
            (3.0 * (self.p1 - self.p0)).to_point(),
            (3.0 * (self.p2 - self.p1)).to_point(),
            (3.0 * (self.p3 - self.p2)).to_point(),
        )
    }
}

/// The arc length by the half table `coefficients`, of a curve whose first
/// derivative at its midpoint is `dm`, second `dm1` and half its third
/// `dm2`.
fn arclen_quadrature_core(coefficients: &[(f64, f64)], dm: Vec2, dm1: Vec2, dm2: Vec2) -> f64 {
    coefficients
        .iter()
        .map(|&(wi, xi)| {
            let d = dm + dm2 * (xi * xi);
            let dpx = (d + dm1 * xi).hypot();
            let dmx = (d - dm1 * xi).hypot();
            (2.25f64.sqrt() * wi) * (dpx + dmx)
        })
        .sum::<f64>()
}

/// The arc length of `c` within `accuracy`, subdivided `depth` times so
/// far: the quadrature of 8, 16 or 24 points whose error estimate meets
/// the accuracy, else the two halves', at most [`ARCLEN_MAX_DEPTH`] deep.
fn arclen_rec(c: &CubicBez, accuracy: f64, depth: usize) -> f64 {
    let d03 = c.p3 - c.p0;
    let d01 = c.p1 - c.p0;
    let d12 = c.p2 - c.p1;
    let d23 = c.p3 - c.p2;
    let lp_lc = d01.hypot() + d12.hypot() + d23.hypot() - d03.hypot();
    let dd1 = d12 - d01;
    let dd2 = d23 - d12;
    // Without the factor of 3 of the first derivative: at the midpoint the
    // first derivative, the second, and half the third.
    let dm = 0.25 * (d01 + d23) + 0.5 * d12;
    let dm1 = 0.5 * (dd2 + dd1);
    let dm2 = 0.25 * (dd2 - dd1);
    let estimate = GAUSS_LEGENDRE_COEFFS_8
        .iter()
        .map(|&(wi, xi)| {
            let first_squared = (dm + dm1 * xi + dm2 * (xi * xi)).hypot2();
            let second_squared = (dm1 + dm2 * (2.0 * xi)).hypot2();
            wi * (second_squared / first_squared)
        })
        .sum::<f64>();
    let gauss8_error = (estimate.powi(3) * 2.5e-6).min(3e-2) * lp_lc;
    if gauss8_error < accuracy {
        return arclen_quadrature_core(GAUSS_LEGENDRE_COEFFS_8_HALF, dm, dm1, dm2);
    }
    let gauss16_error = (estimate.powi(6) * 1.5e-11).min(9e-3) * lp_lc;
    if gauss16_error < accuracy {
        return arclen_quadrature_core(GAUSS_LEGENDRE_COEFFS_16_HALF, dm, dm1, dm2);
    }
    let gauss24_error = (estimate.powi(9) * 3.5e-16).min(3.5e-3) * lp_lc;
    if gauss24_error < accuracy || depth >= ARCLEN_MAX_DEPTH {
        return arclen_quadrature_core(GAUSS_LEGENDRE_COEFFS_24_HALF, dm, dm1, dm2);
    }
    let (c0, c1) = c.subdivide();
    arclen_rec(&c0, accuracy * 0.5, depth + 1) + arclen_rec(&c1, accuracy * 0.5, depth + 1)
}

impl ParamCurveArclen for CubicBez {
    /// Adaptive subdivision, Legendre-Gauss quadrature in each piece, an
    /// error estimate deciding whether to subdivide. A segment of no
    /// length has none; of a non-finite point, the control polygon's length
    /// (infinite or NaN). An accuracy finer than
    /// [`ARCLEN_RELATIVE_FLOOR`] of the polygon's length, or none (NaN), is
    /// taken as that floor.
    fn arclen(&self, accuracy: f64) -> f64 {
        let polygon =
            (self.p1 - self.p0).hypot() + (self.p2 - self.p1).hypot() + (self.p3 - self.p2).hypot();
        if !polygon.is_finite() || polygon == 0.0 {
            return polygon;
        }
        arclen_rec(self, accuracy.max(polygon * ARCLEN_RELATIVE_FLOOR), 0)
    }
}

impl ParamCurveArea for CubicBez {
    fn signed_area(&self) -> f64 {
        (self.p0.x * (6.0 * self.p1.y + 3.0 * self.p2.y + self.p3.y)
            + 3.0
                * (self.p1.x * (-2.0 * self.p0.y + self.p2.y + self.p3.y)
                    - self.p2.x * (self.p0.y + self.p1.y - 2.0 * self.p3.y))
            - self.p3.x * (self.p0.y + 3.0 * self.p1.y + 6.0 * self.p2.y))
            * (1.0 / 20.0)
    }
}

impl ParamCurveExtrema for CubicBez {
    fn extrema(&self) -> Roots<MAX_EXTREMA> {
        let mut result = Roots::new();
        let d0 = self.p1 - self.p0;
        let d1 = self.p2 - self.p1;
        let d2 = self.p3 - self.p2;
        for (first, second, third) in [(d0.x, d1.x, d2.x), (d0.y, d1.y, d2.y)] {
            let a = first - 2.0 * second + third;
            let b = 2.0 * (second - first);
            for t in solve_quadratic(first, b, a) {
                if t > 0.0 && t < 1.0 {
                    result.push(t);
                }
            }
        }
        result.sort();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::{CUSP_MAX_WIDTH, CubicBez, CuspType};
    use crate::param_curve::{
        ParamCurve, ParamCurveArclen, ParamCurveArea, ParamCurveDeriv, ParamCurveExtrema,
    };
    use crate::{Affine, Point, Rect, Vec2};

    impl CubicBez {
        /// The segment with a cusp made regular, as [`CubicBez::slow_points`]
        /// and [`CubicBez::regularise_cusp_at`] make it: the reference the
        /// offset curves' tests measure their errors against.
        pub(crate) fn regularise_cusp(&self, dimension: f64) -> CubicBez {
            if !self.may_have_slow_point(0.0, dimension) {
                return *self;
            }
            let minima = self.slow_points(self.cusp_speed_squared(dimension));
            self.regularise_cusp_at(dimension, &minima).unwrap_or(*self)
        }
    }

    /// `c` with each of its points transformed by `a`.
    fn transformed(a: Affine, c: CubicBez) -> CubicBez {
        CubicBez::new(a * c.p0, a * c.p1, a * c.p2, a * c.p3)
    }

    /// y = x^2 from 0 to `scale`.
    fn parabola(scale: f64) -> CubicBez {
        CubicBez::new(
            (0.0, 0.0),
            (scale / 3.0, 0.0),
            (2.0 * scale / 3.0, scale / 3.0),
            (scale, scale),
        )
    }

    /// The arc length of y = x^2 from 0 to 1.
    fn parabola_length() -> f64 {
        0.5 * 5.0f64.sqrt() + 0.25 * (2.0 + 5.0f64.sqrt()).ln()
    }

    mod curve {
        use super::{
            Affine, CubicBez, ParamCurve, ParamCurveArea, ParamCurveDeriv, ParamCurveExtrema,
            Point, Rect, parabola, transformed,
        };

        /// Ported from kurbo's `cubicbez::tests::cubicbez_deriv`.
        ///
        /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: relation (the difference quotient).
        #[test]
        fn the_derivative_is_the_limit_of_the_difference_quotient() {
            let c = parabola(1.0);
            let deriv = c.deriv();
            let delta = 1e-6;
            for i in 0..=10 {
                let t = f64::from(i) / 10.0;
                let approximated = (c.eval(t + delta) - c.eval(t)) * delta.recip();
                assert!((deriv.eval(t).to_vec2() - approximated).hypot() < delta * 2.0);
            }
        }

        /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: relation.
        #[test]
        fn a_piece_and_the_halves_run_through_the_points_of_their_ranges() {
            let c = CubicBez::new((3.1, 4.1), (5.9, 2.6), (5.3, 5.8), (1.0, 0.5));
            let piece = c.subsegment(0.2..0.7);
            let (left, right) = c.subdivide();
            for i in 0..=10 {
                let t = f64::from(i) / 10.0;
                assert!((piece.eval(t) - c.eval(0.2 + 0.5 * t)).hypot() < 1e-12);
                assert!((left.eval(t) - c.eval(0.5 * t)).hypot() < 1e-12);
                assert!((right.eval(t) - c.eval(0.5 + 0.5 * t)).hypot() < 1e-12);
            }
            assert_eq!((c.start(), c.end()), (c.p0, c.p3));
        }

        /// Ported from kurbo's `cubicbez::tests::cubicbez_signed_area_linear`
        /// and `cubicbez_signed_area`.
        ///
        /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: specification.
        #[test]
        fn the_signed_area_is_that_under_the_curve_and_moves_with_it() {
            // y = 1 - x
            let line = CubicBez::new(
                (1.0, 0.0),
                (2.0 / 3.0, 1.0 / 3.0),
                (1.0 / 3.0, 2.0 / 3.0),
                (0.0, 1.0),
            );
            let area = |a: Affine, c| transformed(a, c).signed_area();
            assert!((area(Affine::rotate(0.5), line) - 0.5).abs() < 1e-12);
            assert!((area(Affine::translate((0.0, 1.0)), line) - 1.0).abs() < 1e-12);
            assert!((area(Affine::translate((1.0, 0.0)), line) - 1.0).abs() < 1e-12);
            // y = 1 - x^3
            let cubic = CubicBez::new((1.0, 0.0), (2.0 / 3.0, 1.0), (1.0 / 3.0, 1.0), (0.0, 1.0));
            assert!((cubic.signed_area() - 0.75).abs() < 1e-12);
            assert!((area(Affine::rotate(0.5), cubic) - 0.75).abs() < 1e-12);
            assert!((area(Affine::translate((0.0, 1.0)), cubic) - 1.25).abs() < 1e-12);
            assert!((area(Affine::translate((1.0, 0.0)), cubic) - 1.25).abs() < 1e-12);
        }

        /// Ported from kurbo's `cubicbez::tests::cubicbez_extrema`.
        ///
        /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: specification.
        #[test]
        fn the_extrema_are_where_a_coordinate_turns_in_order() {
            let arch = CubicBez::new((0.0, 0.0), (0.0, 1.0), (1.0, 1.0), (1.0, 0.0));
            let extrema = arch.extrema();
            assert_eq!(extrema.len(), 1);
            assert!((extrema[0] - 0.5).abs() < 1e-6);
            assert_eq!(arch.bounding_box(), Rect::new(0.0, 0.0, 1.0, 0.75));
            let twisted = CubicBez::new((0.4, 0.5), (0.0, 1.0), (1.0, 0.0), (0.5, 0.4));
            let extrema = twisted.extrema();
            assert_eq!(extrema.len(), 4);
            assert!(extrema.windows(2).all(|pair| pair[0] <= pair[1]));
            // A NaN coordinate has no extremum; the other keeps its own.
            let nan = CubicBez::new(
                Point::new(f64::NAN, 0.0),
                (0.0, 1.0),
                (1.0, 1.0),
                (1.0, 0.0),
            );
            assert_eq!(nan.extrema().len(), 1);
        }
    }

    mod length {
        use super::{CubicBez, ParamCurve, ParamCurveArclen, Point, parabola, parabola_length};

        /// Ported from kurbo's `cubicbez::tests::cubicbez_arclen`.
        ///
        /// Verifies: REQ-GEOMETRY-2. Technique: boundary. Oracle: specification.
        #[test]
        fn the_arc_length_meets_each_accuracy_asked() {
            let c = parabola(1.0);
            for i in 0..12 {
                let accuracy = 0.1f64.powi(i);
                assert!((c.arclen(accuracy) - parabola_length()).abs() < accuracy);
            }
        }

        /// Ported from kurbo's `cubicbez::tests::cubicbez_inv_arclen`.
        ///
        /// Verifies: REQ-GEOMETRY-2. Technique: boundary. Oracle: relation.
        #[test]
        fn the_parameter_of_a_length_measures_that_length() {
            let c = parabola(100.0);
            let length = 100.0 * parabola_length();
            for i in 0..12 {
                let accuracy = 0.1f64.powi(i);
                for j in 0..=10 {
                    let arc = f64::from(j) / 10.0 * length;
                    let t = c.inv_arclen(arc, accuracy * 0.5);
                    let measured = c.subsegment(0.0..t).arclen(accuracy * 0.5);
                    assert!(
                        (arc - measured).abs() < accuracy,
                        "{accuracy:e}: {arc} {measured}"
                    );
                }
            }
            // An accuracy larger than the whole length.
            let accuracy = length * 1.1;
            let t = c.inv_arclen(length * 0.5, accuracy);
            assert!((length * 0.5 - c.subsegment(0.0..t).arclen(accuracy)).abs() < 2.0 * accuracy);
        }

        /// Ported from kurbo's `cubicbez::tests::cubicbez_inv_arclen_accuracy`.
        ///
        /// Verifies: REQ-GEOMETRY-2. Technique: boundary. Oracle: relation.
        #[test]
        fn a_coarser_accuracy_finds_the_parameter_within_it() {
            let c = CubicBez::new((0.2, 0.73), (0.35, 1.08), (0.85, 1.08), (1.0, 0.73));
            let exact = c.inv_arclen(0.5, 1e-12);
            for i in 1..12 {
                let accuracy = 0.1f64.powi(i);
                assert!((c.inv_arclen(0.5, accuracy) - exact).abs() <= accuracy);
            }
        }

        /// Ported from kurbo's `cubicbez::tests::cubicbez_inv_arclen_large_curve`
        /// (its regression of kurbo issue 602) and
        /// `common::tests::test_inv_arclen`.
        ///
        /// Verifies: REQ-GEOMETRY-8. Technique: boundary. Oracle: relation.
        #[test]
        fn a_large_curve_finds_its_parameters_within_its_relative_accuracy() {
            let c = CubicBez::new((0., 0.), (5e9, 0.), (5e9, 1e9), (1e10, 1e9));
            let total = c.arclen(1e-9);
            for share in [0.01, 0.171, 0.3137, 0.5, 0.79, 0.99] {
                let t = c.inv_arclen(total * share, 1e-9);
                assert!(t > 0. && t < 1.);
                let miss = c.subsegment(0.0..t).arclen(1e-9) - total * share;
                assert!(miss.abs() < 1e-9 * total, "{miss:e}");
            }
        }

        /// Verifies: REQ-GEOMETRY-8. Technique: partition, boundary. Oracle: specification.
        #[test]
        fn a_hostile_curve_or_accuracy_has_a_defined_length() {
            let point = CubicBez::new((1.0, 1.0), (1.0, 1.0), (1.0, 1.0), (1.0, 1.0));
            assert_eq!(point.arclen(1e-9), 0.0);
            assert_eq!(point.inv_arclen(0.5, 1e-9), 1.0);
            let far = CubicBez::new((0.0, 0.0), (f64::INFINITY, 0.0), (1.0, 0.0), (2.0, 0.0));
            assert_eq!(far.arclen(1e-9), f64::INFINITY);
            let nan = CubicBez::new(
                Point::new(f64::NAN, 0.0),
                (1.0, 0.0),
                (1.0, 0.0),
                (2.0, 0.0),
            );
            assert!(nan.arclen(1e-9).is_nan());
            // An accuracy of NaN, nought or below is the floor's.
            let c = parabola(1.0);
            for accuracy in [f64::NAN, 0.0, -1.0, 1e-300] {
                assert!(
                    (c.arclen(accuracy) - parabola_length()).abs() < 1e-12,
                    "{accuracy}"
                );
            }
            // An exact cusp at the middle: the subdivision ends at its bound
            // with a length within the bound's quadrature.
            let cusp = CubicBez::new((0.0, 0.0), (1.0, 1.0), (0.0, 1.0), (1.0, 0.0));
            let chords: f64 = (0..100_000)
                .map(|i| {
                    let t = f64::from(i) / 100_000.0;
                    (cusp.eval(t + 1e-5) - cusp.eval(t)).hypot()
                })
                .sum();
            assert!((cusp.arclen(0.0) - chords).abs() < 1e-6);
            // A length to find of NaN, against a NaN length.
            assert!(c.inv_arclen(f64::NAN, 1e-9).is_finite());
            assert!((0.0..=1.0).contains(&nan.inv_arclen(0.5, 1e-9)));
        }
    }

    mod cusps {
        use super::{CUSP_MAX_WIDTH, CubicBez, CuspType, ParamCurve, ParamCurveDeriv, Point, Vec2};

        /// The next of a xorshift sequence from `state`, as a float in
        /// [0, 1).
        fn next(state: &mut u64) -> f64 {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            #[expect(clippy::cast_precision_loss, reason = "53 bits, exact in a double")]
            let share = (*state >> 11) as f64 / (1_u64 << 53) as f64;
            share
        }

        /// Ported from kurbo's `cubicbez::tests::slow_points_finds_every_slow_minimum`.
        ///
        /// Verifies: REQ-GEOMETRY-2. Technique: property, partition. Oracle: reference (the minima of the speed found by sampling it at 20,001 parameters).
        #[test]
        fn every_slow_minimum_of_the_speed_is_found() {
            const N: u32 = 20_000;
            let mut state = 0x9e37_79b9_7f4a_7c15_u64;
            let mut slow = 0;
            for i in 0..1000 {
                let mut point = || Point::new(next(&mut state) * 100.0, next(&mut state) * 100.0);
                let mut c = CubicBez::new(point(), point(), point(), point());
                match i % 4 {
                    // A near cusp at a random parameter, from the hodograph
                    // `(t - t_cusp)(a + b t)` plus a small constant.
                    1 => {
                        let t_cusp = 0.05 + 0.9 * next(&mut state);
                        let a = c.p1.to_vec2() * 3.0 - Vec2::new(150.0, 150.0);
                        let b = c.p2.to_vec2() * 3.0 - Vec2::new(150.0, 150.0);
                        let constant = Vec2::new(next(&mut state) - 0.5, next(&mut state) - 0.5)
                            * 10.0_f64.powf(-6.0 * next(&mut state));
                        let (pow2, pow1, pow0) = (b, a - b * t_cusp, constant - a * t_cusp);
                        let p1 = c.p0 + pow0 / 3.0;
                        let p2 = p1 + (pow0 + 0.5 * pow1) / 3.0;
                        c = CubicBez::new(c.p0, p1, p2, p2 + (pow0 + pow1 + pow2) / 3.0);
                    }
                    // A handle of no length at one end.
                    2 => c.p1 = c.p0,
                    3 => c.p2 = c.p3,
                    _ => {}
                }
                let q = c.deriv();
                let scale = q.p0.to_vec2().hypot2().max(q.p2.to_vec2().hypot2());
                let speed_squared: Vec<f64> = (0..=N)
                    .map(|j| q.eval(f64::from(j) / f64::from(N)).to_vec2().hypot2())
                    .collect();
                let minima: Vec<(f64, f64)> = speed_squared
                    .windows(3)
                    .enumerate()
                    .filter(|(_, w)| w[1] <= w[0] && w[1] < w[2])
                    .map(|(j, w)| {
                        let j = u32::try_from(j).unwrap_or(u32::MAX);
                        (f64::from(j + 1) / f64::from(N), w[1])
                    })
                    .collect();
                for limit in [1e-6 * scale, 1e-3 * scale, 0.1 * scale] {
                    let found = c.slow_points(limit);
                    for &(t, here) in &minima {
                        if here <= limit {
                            slow += 1;
                            assert!(
                                found.iter().any(|&u| (u - t).abs() < 2.0 / f64::from(N)),
                                "minimum near {t} under {limit} not in {found:?} for {c:?}"
                            );
                        }
                    }
                }
                // The cheap test passes every curve with a slow minimum.
                let c2 = q
                    .deriv()
                    .p0
                    .to_vec2()
                    .hypot()
                    .max(q.deriv().p1.to_vec2().hypot());
                for (max_width, dimension) in [(0.01, 0.0), (0.0, 0.01), (0.1, 1e-4)] {
                    if c.may_have_slow_point(max_width, dimension) {
                        continue;
                    }
                    for &(t, here) in &minima {
                        let is_slow = here.sqrt() < max_width * c2
                            || (here <= c2 * dimension && here.sqrt() < CUSP_MAX_WIDTH * c2);
                        assert!(!is_slow, "slow minimum near {t} missed for {c:?}");
                    }
                }
            }
            assert!(slow > 1000, "{slow}");
        }

        /// Ported from kurbo's `cubicbez::tests::regularize_exact_cusp` (its
        /// regression of kurbo issue 615).
        ///
        /// Verifies: REQ-GEOMETRY-2. Technique: boundary. Oracle: specification.
        #[test]
        fn an_exact_cusp_is_regularised_by_at_most_the_dimension() {
            let c = CubicBez::new(
                (1.600_000_000_000_000_8, 310.787_665_198_237_9),
                (5.406_167_400_881_057, 306.981_497_797_356_84),
                (5.406_167_400_881_058, 310.787_665_198_237_9),
                (1.6, 306.981_497_797_356_84),
            );
            for dimension in [5e-3, 2.5e-5] {
                let r = c.regularise_cusp(dimension);
                assert_ne!(r, c, "dimension {dimension}");
                let moved = (r.p1 - c.p1).hypot().max((r.p2 - c.p2).hypot());
                assert!(moved <= 1.000_001 * dimension, "moved {moved}");
            }
            // A curve with no slow point is its own.
            let gentle = CubicBez::new((0.0, 0.0), (1.0, 1.0), (2.0, 1.0), (3.0, 0.0));
            assert_eq!(gentle.regularise_cusp(5e-3), gentle);
        }

        /// Verifies: REQ-GEOMETRY-2. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_cusp_is_a_loop_or_a_double_inflection_and_moves_its_handles_so() {
            // A symmetric exact cusp at the middle, a loop shrunk to a
            // point: each handle lengthened by the dimension.
            let looped = CubicBez::new((0.0, 0.0), (1.0, 1.0), (0.0, 1.0), (1.0, 0.0));
            assert_eq!(looped.detect_cusp(0.01, &[0.5]), Some(CuspType::Loop));
            let regular = looped.regularise_cusp_at(0.01, &[0.5]).unwrap_or(looped);
            let step = 0.01 / 2.0f64.sqrt();
            assert!((regular.p1 - Point::new(1.0 + step, 1.0 + step)).hypot() < 1e-12);
            assert!((regular.p2 - Point::new(-step, 1.0 + step)).hypot() < 1e-12);
            // A minimum that is no cusp, or a handle of no length: none.
            assert_eq!(looped.detect_cusp(0.01, &[0.1]), None);
            assert_eq!(looped.regularise_cusp_at(0.01, &[0.1]), None);
            let handleless = CubicBez::new((0.0, 0.0), (0.0, 0.0), (0.0, 1.0), (1.0, 0.0));
            assert_eq!(handleless.detect_cusp(0.01, &[0.5]), None);
        }

        /// Verifies: REQ-GEOMETRY-2. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_double_inflection_shortens_only_the_handles_longer_than_twice_the_dimension() {
            // The loop's hodograph moved off the origin to the other side,
            // by 0.01 across: its speed is nearly nought at the middle, and
            // the curve turns there through two close inflections.
            let c = CubicBez::new((0.0, 0.0), (1.01, 1.0), (0.01, 1.0), (1.01, 0.0));
            assert_eq!(
                c.detect_cusp(0.01, &[0.5]),
                Some(CuspType::DoubleInflection)
            );
            let both = c.regularise_cusp_at(0.01, &[0.5]).unwrap_or(c);
            assert!(both.p1.x < c.p1.x && both.p2.x > c.p2.x);
            // Handles no longer than twice the dimension stay.
            assert_eq!(c.regularise_cusp_at(1.0, &[0.5]), None);
        }

        /// Verifies: REQ-GEOMETRY-8. Technique: partition. Oracle: specification.
        #[test]
        fn a_curve_of_nan_points_has_no_slow_point() {
            let nan = CubicBez::new(
                Point::new(f64::NAN, 0.0),
                (1.0, 0.0),
                (2.0, 1.0),
                (3.0, 0.0),
            );
            assert!(nan.slow_points(1.0).is_empty());
            let handleless = CubicBez::new(
                (0.0, 0.0),
                (0.0, 0.0),
                Point::new(f64::NAN, 1.0),
                (3.0, 0.0),
            );
            assert!(handleless.slow_points(1.0).is_empty());
            assert!(!handleless.may_have_slow_point(0.1, 0.1));
            assert!(nan.may_have_slow_point(0.1, 0.1));
        }
    }
}
