// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/offset.rs` by the Kurbo Authors, under the
// Apache-2.0 or MIT licence (ATTRIBUTION.md): its error estimate, as it
// is; only its place in a file of its own is atomos's.

//! The error estimate of an offset's approximation: the osculating
//! parabola of the offset at eight samples, and the distance at equal
//! parameter there.

/// The sample parameters of the error estimate, at the midpoints of 8 equal
/// intervals.
///
/// The decision of [`Samples::osculating`] is made by the first sample, in
/// this order, whose cusp value has the wrong sign or whose error exceeds
/// the limit. With fewer samples, upstream's tests missed markedly more
/// errors.
pub(super) const SAMPLES: [f64; 8] = [
    0.3125, 0.6875, 0.1875, 0.8125, 0.4375, 0.5625, 0.0625, 0.9375,
];

/// The factor of safety applied to the error estimate before it is
/// compared with the tolerance; upstream found it against the Frechet
/// error of fitted pieces of a corpus of random curves.
pub(super) const ESTIMATE_SAFETY: f64 = 1.2;

/// The largest slip, the tangential part of `D`, for which the osculating
/// parabola estimate is trusted.
///
/// The two-point fit does not constrain the slip, and where it is large the
/// estimate can fall well short of the error. The estimate's first use
/// holds only the two-point fit to this limit; its second holds every fit.
pub(super) const OSCULATING_MAX_SLIP: f64 = 0.5;

/// The largest ratio between the cusp values at the endpoints of a piece
/// for which the osculating parabola estimate is trusted.
///
/// At the interior samples only the cusp value's sign is checked: the ratio
/// applied there too sent most pieces ending where the derivative vanishes,
/// whose cusp value at that endpoint is not its limit, to the fallback.
/// Where the curvature changes fast, as at the tip of a sharp turn, the
/// error gathers near one endpoint, between the samples. Upstream found the
/// value, with some margin, against the Frechet error of fitted pieces of a
/// corpus of random curves.
pub(super) const OSCULATING_MAX_CUSP_RATIO: f64 = 3.0;

/// The largest ratio between the cusp values at the endpoints of a piece
/// for which the fallback estimate is trusted.
///
/// Above it the curvature gathers at one endpoint. The value comes from the
/// sampled estimate the osculating one replaced in this part, where it was
/// found on pieces beside regularised near-cusps; the estimate's first use
/// takes the far tighter [`OSCULATING_MAX_CUSP_RATIO`].
pub(super) const FALLBACK_MAX_CUSP_RATIO: f64 = 64.0;

/// The quantities of the error estimate at each sample, for a piece `C`
/// and a delta `D`; none depends on the side but by a sign.
///
/// With `A = perp(C') . D`, `B = C' . D`, `K = C'' x C'` and `s = |C'|`,
/// they are `A s`, `s^2`, `s^3`, `K d`, `K d B^2 / 2` and `B^2`, where `d`
/// is the offset distance of side 0; on side 1 the terms with a factor of
/// `d` change sign.
///
/// The estimate compares the approximation with the osculating parabola of
/// the offset, whose vertex is at the offset's point at that parameter: the
/// error is the radial error of `D`, and the offset's departure from its
/// tangent over the slip. With `E = s^3 + K d` (`s^3` times the cusp value),
/// the error in units of `d` is `A / s - 1 + K d B^2 / (2 s^2 E)`, within
/// `limit` where `|A s E - s^2 E + K d B^2 / 2|` is `limit |s^2 E|` at most.
/// The slip is within `max_slip` where `B^2 <= max_slip^2 s^2`, and the cusp
/// value has the sign of `E`. This form takes one square root a sample and
/// no division. Past a cusp of the offset the sign of `E` is negative and
/// nothing else changes: the offset runs backward, along a curve as smooth.
#[derive(Debug, Clone, Copy)]
pub(super) struct Samples {
    /// `A s` at each sample.
    a_s: [f64; 8],
    /// `s^2`.
    s2: [f64; 8],
    /// `s^3`.
    s3: [f64; 8],
    /// `K d`.
    k_d: [f64; 8],
    /// `K d B^2 / 2`.
    half_k_bb: [f64; 8],
    /// `B^2`.
    bb: [f64; 8],
}

impl Samples {
    /// The quantities for the piece `seg`, the delta `delta` and the offset
    /// distance `d` of side 0.
    #[expect(
        clippy::many_single_char_names,
        reason = "the offset d, the parameter t, the hodograph q, its speed s and the products a and b, as kurbo names them"
    )]
    pub(super) fn new(seg: &crate::CubicBez, delta: &crate::CubicBez, d: f64) -> Self {
        let c1 = [
            3.0 * (seg.p1 - seg.p0),
            3.0 * (seg.p2 - seg.p1),
            3.0 * (seg.p3 - seg.p2),
        ];
        let c2 = [2.0 * (c1[1] - c1[0]), 2.0 * (c1[2] - c1[1])];
        let delta = [
            delta.p0.to_vec2(),
            delta.p1.to_vec2(),
            delta.p2.to_vec2(),
            delta.p3.to_vec2(),
        ];
        let mut a_s = [0.0; 8];
        let mut s2s = [0.0; 8];
        let mut s3 = [0.0; 8];
        let mut k_d = [0.0; 8];
        let mut half_k_bb = [0.0; 8];
        let mut bb = [0.0; 8];
        // Every sample is evaluated before any is looked at, so that this
        // loop has no branch and vectorises.
        for (i, &t) in SAMPLES.iter().enumerate() {
            let mt = 1.0 - t;
            let d_t = delta[0] * (mt * mt * mt)
                + delta[1] * (3.0 * mt * mt * t)
                + delta[2] * (3.0 * mt * t * t)
                + delta[3] * (t * t * t);
            let q = c1[0] * (mt * mt) + c1[1] * (2.0 * mt * t) + c1[2] * (t * t);
            let qq = c2[0] * mt + c2[1] * t;
            let s2 = q.hypot2();
            let b = q.dot(d_t);
            let s = s2.sqrt();
            let a = q.turn_90().dot(d_t);
            let k = qq.cross(q);
            a_s[i] = a * s;
            s2s[i] = s2;
            s3[i] = s2 * s;
            k_d[i] = k * d;
            half_k_bb[i] = 0.5 * k_d[i] * b * b;
            bb[i] = b * b;
        }
        Self {
            a_s,
            s2: s2s,
            s3,
            k_d,
            half_k_bb,
            bb,
        }
    }

    /// Whether the distance at equal parameter, `|D - n|` in units of the
    /// offset distance, is within `limit` at every sample.
    ///
    /// Its square is `((A - s)^2 + B^2) / s^2`, compared with both sides
    /// times `s^4`, so that it needs no division.
    pub(super) fn equal_parameter_within(&self, limit: f64) -> bool {
        let limit_squared = limit * limit;
        let mut within = true;
        for i in 0..8 {
            let radial = self.a_s[i] - self.s2[i];
            // Written so that a NaN is a rejection.
            within &= radial * radial + self.bb[i] * self.s2[i]
                <= limit_squared * self.s2[i] * self.s2[i];
        }
        within
    }

    /// The decision of the osculating parabola estimate for the side whose
    /// sign is `side_sign`.
    ///
    /// It is made by the first sample whose cusp value has not the sign
    /// `cusp_sign`, or whose error exceeds `limit`. The caller has checked
    /// that the cusp value has that sign at both endpoints, so in the former
    /// case the piece holds two cusps at least, which the endpoints' signs do
    /// not show. Too great a slip at a sample matters only where no sample
    /// rejects: the estimate is then not trusted to accept, whereas a sample
    /// over the limit still rejects.
    #[expect(
        clippy::neg_cmp_op_on_partial_ord,
        reason = "written so that a NaN error is a rejection"
    )]
    pub(super) fn osculating(
        &self,
        side_sign: f64,
        limit: f64,
        max_slip: f64,
        cusp_sign: f64,
    ) -> Osculating {
        let mut speed = [0.0; 8];
        let mut numerator = [0.0; 8];
        let mut denominator = [0.0; 8];
        for i in 0..8 {
            speed[i] = self.s3[i] + side_sign * self.k_d[i];
            denominator[i] = self.s2[i] * speed[i];
            numerator[i] = self.a_s[i] * speed[i] - denominator[i] + side_sign * self.half_k_bb[i];
        }
        let slip_scale = max_slip * max_slip;
        let mut trusted = true;
        for i in 0..8 {
            // The cusp value here is `speed / s3`, and `s3` is not negative.
            if speed[i] * cusp_sign <= 0.0 {
                return Osculating::Cusp(SAMPLES[i]);
            }
            // Written so that a NaN is a rejection.
            if !(numerator[i].abs() <= limit * denominator[i].abs()) {
                return Osculating::Decided(false);
            }
            trusted &= self.bb[i] <= slip_scale * self.s2[i];
        }
        if trusted {
            Osculating::Decided(true)
        } else {
            Osculating::Untrusted
        }
    }
}

/// The outcome of [`Samples::osculating`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Osculating {
    /// `true` where every sample is within the limit and the slip within
    /// its own, `false` where a sample exceeds the limit.
    Decided(bool),
    /// Every sample is within the limit, but the slip exceeds its limit at a
    /// sample or more, so the estimate is not trusted.
    Untrusted,
    /// The cusp value at a sample has not the sign of the endpoints', so the
    /// piece holds two cusps at least: the parameter of that sample, the
    /// piece's own.
    Cusp(f64),
}
