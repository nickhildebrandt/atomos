// SPDX-License-Identifier: Apache-2.0
//
// From kurbo 0.13.2's `src/common.rs` by the Kurbo Authors, under the
// Apache-2.0 or MIT licence (ATTRIBUTION.md): the solvers of quadratic and
// cubic equations and the ITP method; the bounded list of roots that
// replaces `arrayvec`, and the bound on the ITP method's steps, are
// atomos's own.

//! The real roots of polynomials and of monotonic functions that the
//! curves share: the extrema of a Bezier segment, the parameter of a given
//! arc length, the slow points of a cubic.
//!
//! Every solver here is total: an equation whose coefficients are NaN or
//! infinite has no root or a NaN one, never a panic, and the ITP method
//! takes a bounded number of steps whatever its function answers.

use std::cmp::Ordering;
use std::iter::Take;
use std::ops::Deref;

/// The most steps the ITP method takes. Its own bound is
/// `n0 + ceil(log2((b - a) / epsilon))`, at most 1 + 53 for the bracket
/// and the floor of `epsilon` below; the cap stands where rounding or a
/// function that is not monotonic would keep the bracket from shrinking.
const ITP_STEPS: usize = 128;

/// Up to `N` real numbers: the roots of an equation, or the parameters of a
/// curve's extrema, kept without an allocation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Roots<const N: usize> {
    /// The roots, the first `count` of them held.
    values: [f64; N],
    /// How many are held.
    count: usize,
}

impl<const N: usize> Roots<N> {
    /// No root.
    pub(crate) const fn new() -> Self {
        Self {
            values: [0.0; N],
            count: 0,
        }
    }

    /// `value` added after the others; a root beyond the `N`th is dropped.
    pub(crate) fn push(&mut self, value: f64) {
        if let Some(slot) = self.values.get_mut(self.count) {
            *slot = value;
            self.count += 1;
        }
    }

    /// The roots held, in increasing order (NaN last).
    pub(crate) fn sort(&mut self) {
        let count = self.count;
        let held = self.values.get_mut(..count).unwrap_or_default();
        held.sort_unstable_by(f64::total_cmp);
    }
}

impl<const N: usize> Deref for Roots<N> {
    type Target = [f64];

    fn deref(&self) -> &[f64] {
        self.values.get(..self.count).unwrap_or_default()
    }
}

impl<const N: usize> IntoIterator for Roots<N> {
    type Item = f64;
    type IntoIter = Take<std::array::IntoIter<f64, N>>;

    fn into_iter(self) -> Self::IntoIter {
        self.values.into_iter().take(self.count)
    }
}

/// The real roots of the cubic `c0 + c1 x + c2 x^2 + c3 x^3`, after Jim
/// Blinn's "How to Solve a Cubic Equation" as
/// <https://momentsingraphics.de/CubicRoots.html> writes it; where `c3` is
/// zero or nearly so, those of the quadratic. A root may be NaN where the
/// coefficients overflow.
pub(crate) fn solve_cubic(c0: f64, c1: f64, c2: f64, c3: f64) -> Roots<3> {
    const ONE_THIRD: f64 = 1. / 3.;
    let mut result = Roots::new();
    let c3_reciprocal = c3.recip();
    let scaled_c2 = c2 * (ONE_THIRD * c3_reciprocal);
    let scaled_c1 = c1 * (ONE_THIRD * c3_reciprocal);
    let scaled_c0 = c0 * c3_reciprocal;
    if !(scaled_c0.is_finite() && scaled_c1.is_finite() && scaled_c2.is_finite()) {
        // The cubic coefficient is zero or nearly so.
        for root in solve_quadratic(c0, c1, c2) {
            result.push(root);
        }
        return result;
    }
    let (c0, c1, c2) = (scaled_c0, scaled_c1, scaled_c2);
    // (d0, d1, d2) is the article's "Delta".
    let d0 = (-c2).mul_add(c2, c1);
    let d1 = (-c1).mul_add(c2, c0);
    let d2 = c2 * c0 - c1 * c1;
    // The discriminant.
    let d = 4.0 * d0 * d2 - d1 * d1;
    // The article's "Depressed.x"; its "Depressed.y" is d0.
    let depressed = (-2.0 * c2).mul_add(d0, d1);
    if d < 0.0 {
        let sq = (-0.25 * d).sqrt();
        let r = -0.5 * depressed;
        let t1 = (r + sq).cbrt() + (r - sq).cbrt();
        result.push(t1 - c2);
    } else if d == 0.0 {
        let t1 = (-d0).sqrt().copysign(depressed);
        result.push(t1 - c2);
        result.push(-2.0 * t1 - c2);
    } else {
        let th = d.sqrt().atan2(-depressed) * ONE_THIRD;
        // (th_cos, th_sin) is the article's "CubicRoot".
        let (th_sin, th_cos) = th.sin_cos();
        // (r0, r1, r2) is its "Root".
        let r0 = th_cos;
        let ss3 = th_sin * 3.0f64.sqrt();
        let r1 = f64::midpoint(-th_cos, ss3);
        let r2 = 0.5 * (-th_cos - ss3);
        let t = 2.0 * (-d0).sqrt();
        result.push(t.mul_add(r0, -c2));
        result.push(t.mul_add(r1, -c2));
        result.push(t.mul_add(r2, -c2));
    }
    result
}

/// The real roots of the quadratic `c0 + c1 x + c2 x^2`, in increasing
/// order.
///
/// Where the equation is nearly linear, the one root of its linear part
/// (the other may lie beyond what an `f64` holds); where every coefficient
/// is zero, so that every `x` solves it, `0.0` alone; where a coefficient is
/// NaN, none.
pub(crate) fn solve_quadratic(c0: f64, c1: f64, c2: f64) -> Roots<2> {
    let mut result = Roots::new();
    let sc0 = c0 * c2.recip();
    let sc1 = c1 * c2.recip();
    if !sc0.is_finite() || !sc1.is_finite() {
        // c2 is zero or very small: a linear equation.
        let root = -c0 / c1;
        if root.is_finite() {
            result.push(root);
        } else if c0 == 0.0 && c1 == 0.0 {
            // Every x solves it.
            result.push(0.0);
        }
        return result;
    }
    let arg = sc1 * sc1 - 4. * sc0;
    let root1 = if arg.is_finite() {
        if arg < 0.0 {
            return result;
        } else if arg == 0.0 {
            result.push(-0.5 * sc1);
            return result;
        }
        // See https://math.stackexchange.com/questions/866331
        -0.5 * (sc1 + arg.sqrt().copysign(sc1))
    } else {
        // sc1 * sc1 overflowed: one root of sc1 x + x^2 = 0, the other
        // sc0 / root1.
        -sc1
    };
    // root1 is at least half of |sc1| and, where sc0 is positive, at
    // least the square root of sc0, so the quotient is finite.
    let root2 = sc0 / root1;
    if root2 > root1 {
        result.push(root1);
        result.push(root2);
    } else {
        result.push(root2);
        result.push(root1);
    }
    result
}

/// The zero of `f` between `a` and `b` by the ITP method (Oliveira and
/// Takahashi, "An Enhancement of the Bisection Method Average Performance
/// Preserving Minmax Optimality", ACM TOMS 47(1), 2020), with its tuning
/// as kurbo's arc length takes it: `n0` one, `k1` 0.2 and `k2` two.
///
/// `ya` and `yb` are `f(a)`, below nought, and `f(b)`, above it. Where `f`
/// is monotonic the answer lies within `epsilon` of the zero, or within
/// `f64::EPSILON` times the larger bound where `epsilon` is smaller than
/// that; where it is not, or answers NaN, the answer is a point of the
/// bracket the steps reached. The method takes at most [`ITP_STEPS`]
/// steps.
pub(crate) fn solve_itp(
    mut f: impl FnMut(f64) -> f64,
    mut a: f64,
    mut b: f64,
    epsilon: f64,
    mut ya: f64,
    mut yb: f64,
) -> f64 {
    const N0: f64 = 1.0;
    const K1: f64 = 0.2;
    // An epsilon no f64 can resolve, or none at all (NaN), is raised to
    // what one can.
    let magnitude = a.abs().max(b.abs());
    let epsilon = epsilon.max(f64::EPSILON * magnitude).max(f64::from_bits(1));
    let n1_2 = (((b - a) / epsilon).log2().ceil() - 1.0).max(0.0);
    let mut scaled_epsilon = epsilon * (N0 + n1_2).exp2();
    for _ in 0..ITP_STEPS {
        // Until the bracket is within twice epsilon, or NaN.
        if (b - a).partial_cmp(&(2.0 * epsilon)) != Some(Ordering::Greater) {
            break;
        }
        let x1_2 = f64::midpoint(a, b);
        // Rounding could make r negative, which the paper does not cover.
        let r = (scaled_epsilon - 0.5 * (b - a)).max(0.0);
        let xf = (yb * a - ya * b) / (yb - ya);
        let sigma = x1_2 - xf;
        // k2 = 2.
        let delta = K1 * (b - a).powi(2);
        let xt = if delta <= (x1_2 - xf).abs() {
            xf + delta.copysign(sigma)
        } else {
            x1_2
        };
        let xitp = if (xt - x1_2).abs() <= r {
            xt
        } else {
            x1_2 - r.copysign(sigma)
        };
        let yitp = f(xitp);
        if yitp > 0.0 {
            b = xitp;
            yb = yitp;
        } else if yitp < 0.0 {
            a = xitp;
            ya = yitp;
        } else {
            return xitp;
        }
        scaled_epsilon *= 0.5;
    }
    f64::midpoint(a, b)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::{ITP_STEPS, Roots, solve_cubic, solve_itp, solve_quadratic};

    /// Asserts that `roots`, sorted, are `expected` within 1e-12.
    fn verify(roots: &[f64], expected: &[f64]) {
        let mut roots = roots.to_vec();
        roots.sort_by(f64::total_cmp);
        assert_eq!(roots.len(), expected.len(), "{roots:?} for {expected:?}");
        for (root, expected) in roots.iter().zip(expected) {
            assert!((root - expected).abs() < 1e-12, "{root} for {expected}");
        }
    }

    mod bounded_roots {
        use super::Roots;

        /// Verifies: REQ-GEOMETRY-8. Technique: boundary. Oracle: specification.
        #[test]
        fn a_root_beyond_the_bound_is_dropped_and_the_rest_sorted() {
            let mut roots = Roots::<2>::new();
            assert!(roots.is_empty());
            roots.push(3.0);
            roots.push(f64::NAN);
            roots.push(1.0);
            assert_eq!(roots.len(), 2);
            roots.sort();
            assert_eq!(roots[0], 3.0);
            assert!(roots[1].is_nan());
            let taken: Vec<f64> = roots.into_iter().collect();
            assert_eq!(taken.len(), 2);
        }
    }

    mod cubic {
        use super::{solve_cubic, verify};

        /// Ported from kurbo's `common::tests::test_solve_cubic`.
        ///
        /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: specification.
        #[test]
        fn a_cubic_has_its_one_two_or_three_real_roots() {
            verify(&solve_cubic(-5.0, 0.0, 0.0, 1.0), &[5.0f64.cbrt()]);
            verify(&solve_cubic(-5.0, -1.0, 0.0, 1.0), &[1.904_160_859_135]);
            verify(&solve_cubic(0.0, -1.0, 0.0, 1.0), &[-1.0, 0.0, 1.0]);
            verify(&solve_cubic(-2.0, -3.0, 0.0, 1.0), &[-1.0, 2.0]);
            verify(&solve_cubic(2.0, -3.0, 0.0, 1.0), &[-2.0, 1.0]);
            verify(
                &solve_cubic(2.0 - 1e-12, 5.0, 4.0, 1.0),
                &[-1.999_999_999_999, -1.000_001_000_085, -0.999_998_999_916],
            );
            verify(&solve_cubic(2.0 + 1e-12, 5.0, 4.0, 1.0), &[-2.0]);
        }

        /// Verifies: REQ-GEOMETRY-8. Technique: partition. Oracle: invariant.
        #[test]
        fn a_cubic_of_no_cubic_term_or_of_non_finite_terms_is_solved_without_panic() {
            verify(&solve_cubic(-4.0, 0.0, 1.0, 0.0), &[-2.0, 2.0]);
            assert!(solve_cubic(f64::NAN, 1.0, 1.0, 1.0).is_empty());
            // An infinite linear term leaves the root nought.
            verify(&solve_cubic(1.0, f64::INFINITY, 1.0, 1e-300), &[0.0]);
            // Coefficients whose products overflow give NaN roots, which
            // no caller's range of parameters admits.
            let huge = solve_cubic(1e300, 1e300, 1e300, 1.0);
            assert_eq!(huge.len(), 3);
            assert!(huge.iter().all(|root| root.is_nan()));
        }
    }

    mod quadratic {
        use super::{solve_quadratic, verify};

        /// Ported from kurbo's `common::tests::test_solve_quadratic`.
        ///
        /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: specification.
        #[test]
        fn a_quadratic_has_two_one_or_no_real_roots() {
            verify(
                &solve_quadratic(-5.0, 0.0, 1.0),
                &[-(5.0f64.sqrt()), 5.0f64.sqrt()],
            );
            verify(&solve_quadratic(5.0, 0.0, 1.0), &[]);
            verify(&solve_quadratic(5.0, 1.0, 0.0), &[-5.0]);
            verify(&solve_quadratic(1.0, 2.0, 1.0), &[-1.0]);
        }

        /// Verifies: REQ-GEOMETRY-8. Technique: boundary. Oracle: specification.
        #[test]
        fn a_degenerate_overflowing_or_nan_quadratic_has_a_defined_answer() {
            // Every x solves 0 = 0; none solves 1 = 0.
            verify(&solve_quadratic(0.0, 0.0, 0.0), &[0.0]);
            verify(&solve_quadratic(1.0, 0.0, 0.0), &[]);
            assert!(solve_quadratic(f64::NAN, 1.0, 1.0).is_empty());
            // sc1 * sc1 overflows: the large root is -sc1, the small one
            // sc0 / root1.
            verify(&solve_quadratic(1.0, 1e300, 1.0), &[-1e300, -1e-300]);
            // A quadratic term too small to divide the others by leaves
            // the linear equation, whose root underflows to nought.
            verify(&solve_quadratic(1e-300, 1e300, 1e-300), &[0.0]);
            // Roots found larger first come out in order.
            verify(&solve_quadratic(-6.0, 1.0, 1.0), &[-3.0, 2.0]);
        }
    }

    mod itp {
        use super::{Cell, ITP_STEPS, solve_itp};

        /// Ported from kurbo's `common::tests::test_solve_itp`.
        ///
        /// Verifies: REQ-GEOMETRY-2. Technique: partition. Oracle: specification.
        #[test]
        fn the_itp_method_finds_the_zero_of_a_monotonic_function() {
            let f = |x: f64| x.powi(3) - x - 2.0;
            let x = solve_itp(f, 1., 2., 1e-12, f(1.), f(2.));
            assert!(f(x).abs() < 6e-12);
        }

        /// Ported from kurbo's `common::tests::test_solve_itp_tiny_epsilon`
        /// (its regression of kurbo issue 602).
        ///
        /// Verifies: REQ-GEOMETRY-8. Technique: boundary. Oracle: specification.
        #[test]
        fn an_epsilon_too_small_zero_negative_or_nan_still_converges() {
            let calls = Cell::new(0);
            let f = |x: f64| x.powi(3) - x - 2.0;
            let counted = |x: f64| {
                calls.set(calls.get() + 1);
                f(x)
            };
            for epsilon in [1e-24, 0.0, -1.0, f64::NAN] {
                calls.set(0);
                let x = solve_itp(counted, 1., 2., epsilon, f(1.), f(2.));
                assert!(f(x).abs() < 1e-14);
                assert!(calls.get() < 200);
            }
        }

        /// Ported from kurbo's `common::tests::test_solve_itp_subnormal`.
        ///
        /// Verifies: REQ-GEOMETRY-8. Technique: boundary. Oracle: specification.
        #[test]
        fn the_epsilon_floor_stays_within_what_subnormals_attain() {
            let b = 1e-308;
            let epsilon = 1e-320;
            let f = |x: f64| x / b - 0.25;
            let x = solve_itp(f, 0.0, b, epsilon, f(0.0), f(b));
            assert!((x - 0.25 * b).abs() <= epsilon);
        }

        /// Verifies: REQ-GEOMETRY-8. Technique: partition. Oracle: invariant.
        #[test]
        fn a_function_that_answers_nan_or_is_not_monotonic_ends_within_the_bound() {
            // NaN stops at once at the point asked.
            let calls = Cell::new(0);
            let nan = |_: f64| {
                calls.set(calls.get() + 1);
                f64::NAN
            };
            let x = solve_itp(nan, 0.0, 1.0, 1e-9, -1.0, 1.0);
            assert_eq!(calls.get(), 1);
            assert!((0.0..=1.0).contains(&x));
            // A zero is answered as soon as it is met.
            assert_eq!(solve_itp(|x| x - 0.5, 0.0, 1.0, 1e-9, -0.5, 0.5), 0.5);
            // A function that never changes sign is asked at most the
            // bound's times.
            calls.set(0);
            let positive = |_: f64| {
                calls.set(calls.get() + 1);
                1.0
            };
            let x = solve_itp(positive, 0.0, 1.0, 0.0, -1.0, 1.0);
            assert!(calls.get() <= ITP_STEPS);
            assert!((0.0..=1.0).contains(&x));
            // A bracket of NaN takes no step.
            calls.set(0);
            let x = solve_itp(positive, f64::NAN, 1.0, 1e-9, -1.0, 1.0);
            assert_eq!(calls.get(), 0);
            assert!(x.is_nan());
        }
    }
}
