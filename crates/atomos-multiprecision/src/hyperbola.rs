// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The unit hyperbola `x^2 - y^2 = 1`, where MPC's inverse sine never ends,
//! and the closed forms that take its points instead.
//!
//! `mpc_asin` computes `-i ln(iz + sqrt(1 - z^2))` in a loop of Ziv's that
//! raises its working precision by half each round; where the real part of
//! `1 - z^2` comes out exactly zero it goes to the next round at once, as
//! its relative error is then unknown (`src/asin.c` of MPC 1.3.1 and 1.4.1,
//! "if Re(z1) = 0, we can't determine the relative error"). For a point
//! exactly on the hyperbola it is zero at every precision, and the loop
//! takes memory until there is none: `asin(1.25 + 0.75i)` at 248 bits 4 GiB
//! in four seconds, the property test 214 GiB of a build VM. `mpc_acos`
//! calls `mpc_asin` on its operand, `mpc_acosh` calls `mpc_acos`, and
//! `mpc_asinh(w)` calls `mpc_asin(iw)`, so all four meet it.
//!
//! The points are few and known. A float is a dyadic rational, and
//! `(|x| - |y|)(|x| + |y|) = 1` holds for two dyadic rationals only where
//! both factors are powers of two: `|x| + |y| = 2^k` and `|x| - |y| = 2^-k`
//! for an integer `k >= 1` -- `|x| = 2^(k-1) + 2^(-k-1)` and
//! `|y| = 2^(k-1) - 2^(-k-1)`, `5/4` and `3/4` the first. There the inverse
//! sine has a closed form of one call of MPFR a part, from the formulas of
//! Abramowitz and Stegun 4.4.37 (`Re asin z = asin b`, `Im asin z =
//! sgn(y) acosh a`, `a` and `b` half the sum and the difference of
//! `|z + 1|` and `|z - 1|`) and the double angle: here `1 - 2b^2 =
//! -4^-k` and `2a^2 - 1 = 4^k`, so
//!
//! - `Re asin z = sgn(x) acos(-4^-k) / 2`,
//! - `Im asin z = sgn(y) acosh(4^k) / 2`,
//!
//! each correctly rounded, as MPFR rounds its functions and a halving is
//! exact. The inverse cosine is `pi/2 - asin z`: its imaginary part is
//! the inverse sine's negated, and its real part `acos(4^-k) / 2` where
//! `x` is positive, else `pi - acos(4^-k) / 2`, two values of MPFR's and
//! so rounded by a loop of Ziv's of its own, which ends, as that value is
//! never a dyadic rational (Lindemann-Weierstrass: `cos 2r` of a rational
//! `r` other than zero is transcendental, `4^-k` is not). The hyperbolic
//! functions are their circular ones turned by `i`.

use crate::Float;
use crate::raw::{self, PowerOfTwoFunction};

/// A point `x + yi` of the unit hyperbola, by `k` and the parts' signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnitHyperbola {
    /// `k`: `|x| + |y| = 2^k`, `|x| - |y| = 2^-k`, at least one.
    power: i64,
    /// Whether `x` is negative.
    real_negative: bool,
    /// Whether `y` is negative.
    imaginary_negative: bool,
}

/// The bits a loop of Ziv's works with beyond the precision asked, at its
/// first round.
const GUARD_BITS: u32 = 32;

impl UnitHyperbola {
    /// The point `x + yi`, where `x^2 - y^2 = 1` exactly: none where it is
    /// not, or where a part is zero, an infinity or NaN.
    ///
    /// `|x|` lies in `[2^(k-1), 2^k)`, so its exponent is `k`, and `|y|`
    /// in `[2^(k-2), 2^(k-1))`, below `2^(k-1)` by `2^(-k-1)`; each
    /// difference from `2^(k-1)` is a multiple of its float's last place
    /// below the float itself, and so exact at the float's own precision.
    pub(crate) fn of(x: &Float, y: &Float) -> Option<Self> {
        Self::at(x, false, y)
    }

    /// The point `iw` of `w = a + bi`, `-b + ai`, as [`Self::of`] tells
    /// it: the inverse hyperbolic sine's, read from `w`'s parts without a
    /// copy of either.
    pub(crate) fn of_turned(a: &Float, b: &Float) -> Option<Self> {
        Self::at(b, true, a)
    }

    /// The point `x + yi`, `x` negated where `negated`.
    fn at(x: &Float, negated: bool, y: &Float) -> Option<Self> {
        let power = x.exponent()?;
        if power < 1 || y.exponent()? != power - 1 {
            return None;
        }
        let (real, imaginary) = (x.absolute(x.precision()), y.absolute(y.precision()));
        let half = Float::power_of_two(1, power - 1);
        let gap = Float::power_of_two(1, -power - 1);
        let on = real.difference(&half, real.precision()) == gap
            && half.difference(&imaginary, imaginary.precision()) == gap;
        on.then(|| Self {
            power,
            real_negative: x.is_sign_negative() != negated,
            imaginary_negative: y.is_sign_negative(),
        })
    }

    /// `acos(-4^-k) / 2`, or of `+4^-k` where `positive`: in `(pi/4, pi/2)`
    /// and `[acos(1/4) / 2, pi/4)`.
    fn half_inverse_cosine(self, positive: bool, precision: u32) -> Float {
        let mut value = Float::not_a_number(precision);
        raw::float_of_power_of_two(
            &mut value,
            PowerOfTwoFunction::InverseCosine,
            !positive,
            self.power.saturating_mul(-2),
        );
        value.scaled_by_power_of_two(-1, precision)
    }

    /// `acosh(4^k) / 2`.
    fn half_inverse_hyperbolic_cosine(self, precision: u32) -> Float {
        let mut value = Float::not_a_number(precision);
        raw::float_of_power_of_two(
            &mut value,
            PowerOfTwoFunction::InverseHyperbolicCosine,
            false,
            self.power.saturating_mul(2),
        );
        value.scaled_by_power_of_two(-1, precision)
    }

    /// `pi - acos(4^-k) / 2`, in `(3pi/4, 2.48)` and so of exponent 2,
    /// rounded once by Ziv's loop: at `w` bits `pi` is within `2^(1-w)`,
    /// the half within `2^(-w-1)` and their difference's rounding within
    /// `2^(1-w)`, so the difference is within `2^(2-(w-1))` of the value.
    fn supplement(self, precision: u32) -> Float {
        self.supplement_from(precision, GUARD_BITS)
    }

    /// [`Self::supplement`], its loop begun `guard` bits above the
    /// precision and widened by half until the rounding is decided.
    fn supplement_from(self, precision: u32, guard: u32) -> Float {
        let mut working = precision.saturating_add(guard);
        loop {
            let half = self.half_inverse_cosine(true, working);
            let approximation = Float::pi(working).difference(&half, working);
            if approximation.decides_rounding(i64::from(working) - 1, precision) {
                return approximation.rounded(precision);
            }
            working = working.saturating_add(working / 2);
        }
    }

    /// The real part of the inverse cosine: `acos(4^-k) / 2` where `x` is
    /// positive, its supplement to `pi` where negative.
    fn inverse_cosine_real(self, precision: u32) -> Float {
        if self.real_negative {
            self.supplement(precision)
        } else {
            self.half_inverse_cosine(true, precision)
        }
    }

    /// `sgn(y) acosh(4^k) / 2`, the imaginary part of the inverse sine.
    fn inverse_sine_imaginary(self, precision: u32) -> Float {
        signed(
            self.half_inverse_hyperbolic_cosine(precision),
            self.imaginary_negative,
        )
    }

    /// `asin z`: `sgn(x) acos(-4^-k) / 2 + i sgn(y) acosh(4^k) / 2`.
    pub(crate) fn inverse_sine(self, precision: u32) -> (Float, Float) {
        (
            signed(
                self.half_inverse_cosine(false, precision),
                self.real_negative,
            ),
            self.inverse_sine_imaginary(precision),
        )
    }

    /// `acos z = pi/2 - asin z`.
    pub(crate) fn inverse_cosine(self, precision: u32) -> (Float, Float) {
        (
            self.inverse_cosine_real(precision),
            -self.inverse_sine_imaginary(precision),
        )
    }

    /// `acosh z`, `i acos z` where `y` is positive and `-i acos z` where
    /// negative: `acosh(4^k) / 2 + i sgn(y) Re acos z`.
    pub(crate) fn inverse_hyperbolic_cosine(self, precision: u32) -> (Float, Float) {
        (
            self.half_inverse_hyperbolic_cosine(precision),
            signed(self.inverse_cosine_real(precision), self.imaginary_negative),
        )
    }

    /// `asinh w = -i asin(iw)`, of the point `iw` this is -- its `x` the
    /// imaginary part of `w` negated, its `y` the real part of `w`: the
    /// inverse sine's imaginary part as the real part, and its real part
    /// negated as the imaginary part.
    pub(crate) fn inverse_hyperbolic_sine(self, precision: u32) -> (Float, Float) {
        let (real, imaginary) = self.inverse_sine(precision);
        (imaginary, -real)
    }
}

/// `value`, negated where `negative`: exact.
fn signed(value: Float, negative: bool) -> Float {
    if negative { -value } else { value }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::UnitHyperbola;
    use crate::Float;

    /// `2^(k-1) + 2^(-k-1)` and `2^(k-1) - 2^(-k-1)` at `precision` bits,
    /// signed: exact where the precision is at least `2k + 1`.
    fn point(
        power: i64,
        precision: u32,
        real_negative: bool,
        imaginary_negative: bool,
    ) -> (Float, Float) {
        let half = Float::power_of_two(precision, power - 1);
        let gap = Float::power_of_two(precision, -power - 1);
        let real = half.sum(&gap, precision);
        let imaginary = half.difference(&gap, precision);
        (
            if real_negative { -real } else { real },
            if imaginary_negative {
                -imaginary
            } else {
                imaginary
            },
        )
    }

    /// `x` one unit of its last place further from zero.
    fn beside(x: &Float) -> Float {
        let unit = Float::power_of_two(
            1,
            x.exponent().unwrap_or_default() - i64::from(x.precision()),
        );
        let unit = if x.is_sign_negative() { -unit } else { unit };
        x.sum(&unit, x.precision())
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-NUM-13. Technique: property, boundary. Oracle: specification.
        ///
        /// Every point of the unit hyperbola, of any `k` and any signs, at
        /// its least precision `2k + 1` and above, is taken with its `k`
        /// and its signs; the floats one unit beside it in either part are
        /// no points; and `iw` of `w = y - xi` is the point, of `w = y + xi`
        /// the point with `x` negated.
        #[test]
        fn every_point_of_the_unit_hyperbola_is_taken_and_none_beside_it(
            power in 1i64..2_000,
            extra in 0u32..80,
            real_negative in any::<bool>(),
            imaginary_negative in any::<bool>(),
        ) {
            let precision = u32::try_from(2 * power + 1).unwrap_or(u32::MAX) + extra;
            let (x, y) = point(power, precision, real_negative, imaginary_negative);
            prop_assert_eq!(
                UnitHyperbola::of(&x, &y),
                Some(UnitHyperbola { power, real_negative, imaginary_negative })
            );
            prop_assert_eq!(UnitHyperbola::of(&beside(&x), &y), None);
            prop_assert_eq!(UnitHyperbola::of(&x, &beside(&y)), None);
            prop_assert_eq!(UnitHyperbola::of(&y, &x), None);
            prop_assert_eq!(
                UnitHyperbola::of_turned(&y, &-x.clone()),
                Some(UnitHyperbola { power, real_negative, imaginary_negative })
            );
            prop_assert_eq!(UnitHyperbola::of_turned(&y, &x), Some(UnitHyperbola {
                power,
                real_negative: !real_negative,
                imaginary_negative,
            }));
        }
    }

    /// Verifies: REQ-NUM-1. Technique: boundary. Oracle: specification.
    ///
    /// Ziv's loop begun one bit above the precision -- too few for any
    /// rounding to be decided -- widens and ends at the same supplement as
    /// begun with its guard bits.
    #[test]
    fn the_supplement_widened_from_one_guard_bit_is_the_one_rounded_at_once() {
        for (power, precision) in [(1, 2), (2, 53), (10, 200), (40, 64)] {
            let point = UnitHyperbola {
                power,
                real_negative: true,
                imaginary_negative: false,
            };
            assert_eq!(
                point.supplement_from(precision, 1).to_hexadecimal(),
                point.supplement(precision).to_hexadecimal(),
                "k = {power} at {precision} bits"
            );
        }
    }

    /// Verifies: REQ-NUM-13. Technique: partition. Oracle: specification.
    ///
    /// A point whose part is zero, an infinity or NaN is none; nor one whose
    /// `|x|` is below one, or whose `|y|` is of another binade than
    /// `2^(k-2)` to `2^(k-1)`; and `5/4 + 3/4 i` at a precision too short
    /// to hold `5/4` is `1 + 3/4 i`, which is none.
    #[test]
    fn a_part_of_no_value_or_of_another_binade_is_no_point() {
        let (x, y) = point(1, 3, false, false);
        let zero = Float::new(53);
        let infinite = Float::power_of_two(53, 1 << 40);
        let not_a_number = zero.quotient(&zero, 53);
        for (real, imaginary) in [
            (&zero, &y),
            (&x, &zero),
            (&infinite, &y),
            (&x, &not_a_number),
            (&not_a_number, &y),
        ] {
            assert_eq!(
                UnitHyperbola::of(real, imaginary),
                None,
                "{real:?} {imaginary:?}"
            );
        }
        let below_one = Float::from(0.75);
        assert_eq!(UnitHyperbola::of(&below_one, &y), None);
        assert_eq!(UnitHyperbola::of(&x, &Float::from(0.375)), None);
        let (short, _) = point(1, 2, false, false);
        assert_eq!(UnitHyperbola::of(&short, &y), None);
    }
}
