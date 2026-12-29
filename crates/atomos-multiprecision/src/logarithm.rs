// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The real part of the complex logarithm, `ln |z|`, correctly rounded by
//! a loop of Ziv's of the crate's own, where MPC misrounds it.
//!
//! `mpc_log` of `x + yi` with both parts finite and other than zero takes
//! `ln |z|` first as `ln` of the modulus rounded, and where that does not
//! decide the rounding as `ln |x| + ln(1 + (y/x)^2) / 2`, `|x| >= |y|`, and
//! that second way misrounds twice (`src/log.c` of MPC 1.3.1 and 1.4.1,
//! measured against MPC built with each step put right, decision 0131's
//! amendment of 2026-12-29). It rounds `|x|` to the working precision and
//! counts the step exact -- `mpfr_abs (w, x, MPFR_RNDN); /* exact */` --
//! which it is only where the part has no more bits than that precision:
//! `ln |1/32 + 2035/2048 i|` at 2 bits, the parts exact at 11, is `-0x2p-8`
//! there, where `-0.0058736...` rounds to `-0x1.8p-8`, as at the first round
//! of 7 bits `2035/2048` becomes `127/128`. And it counts the error of
//! `ln(1 + (y/x)^2) / 2`, 21.25 units of its own last place, as `5 +
//! EXP(v)` lost bits of the sum, which cancels near the unit circle, where
//! those are units of the sum's only after `- EXP(w)`. Over two million
//! operands near the unit circle of more bits than the result, MPC 1.3.1
//! misrounds 5,659, some in sign; with both steps put right, none.
//!
//! Here `ln |z|` is half the logarithm of the norm `N = x^2 + y^2`, the
//! norm rounded once with both squares exact (`mpfr_fmma`), in MPFR's
//! greatest exponent range, where no square overflows or underflows
//! (`raw::float_in_widened_range`, MP-10):
//!
//! - Where the larger part's magnitude `m` lies in `[1/2, 2)` the norm may
//!   lie near one, and `ln N` would cancel: there the value is
//!   `ln(1 + D) / 2` of `D = (m - 1)(m + 1) + s^2`, `s` the smaller part,
//!   each factor exact, so that `D` is rounded once whatever its
//!   magnitude, and `ln(1 + D)` is MPFR's `log1p`. `N` lies in `(1/4, 8)`,
//!   where `|D| / (N |ln N|)` is at most `2.17`, so `D`'s rounding to `w`
//!   bits moves `ln N` by at most `2.2 * 2^-w |ln N|`.
//! - Elsewhere `N` is below `1/2` or above `4`, `|ln N|` is above `0.69`,
//!   and the norm's rounding moves `ln N` by at most `1.5 * 2^-w |ln N|`.
//!
//! With the logarithm's own rounding the approximation `L` at `w` bits is
//! within `2^(2 - w) |L|`, below `2^(EXP(L) + 2 - w)`, of the value, and
//! halving is exact. Where the norm, or `D`, is exact at `w` bits, MPFR's
//! one call rounds the value at once with its direction; elsewhere Ziv's
//! test decides the rounding and its direction (`mpfr_can_round`, `MPFR_RNDZ`
//! at one bit more), and the loop widens by half until it does. It ends:
//! the value is `ln` of a rational other than one, transcendental
//! (Lindemann-Weierstrass), so no float of any precision is it, nor a
//! midpoint of two. Nor is `N` one: of `x = a 2^-k` and `y = b 2^-k`, `a`
//! or `b` odd and neither zero, `a^2 + b^2` is odd, or two modulo four, or
//! for `k = 0` above one, never `4^k` -- were it, its value `+0` would be
//! exact all the same.

use std::cmp::Ordering;

use crate::raw::{self, FloatFunction, FloatValue};
use crate::{Float, GUARD_BITS};

/// A norm of two parts, rounded once to its target's precision, with the
/// direction of the rounding: `x^2 + y^2` or `x^2 + y^2 - 1`.
type Norm = fn(&mut Float, &Float, &Float) -> Ordering;

/// `ln |x + yi|` of two finite parts other than zero, to the nearest of
/// `precision` bits, in the default exponent range.
/// Accuracy: correctly rounded (nearest, ties to even): by Ziv's loop of
/// the module's own, in the widened exponent range, brought into the default
/// one as MPFR brings its own results.
pub(crate) fn logarithm_of_modulus(x: &Float, y: &Float, precision: u32) -> Float {
    raw::float_in_widened_range(widened, x, y, precision)
}

/// [`logarithm_of_modulus`] in the widened range, with the direction of its
/// rounding: to be called there alone (MP-10).
/// Accuracy: correctly rounded (nearest, ties to even), as
/// [`widened_from`].
pub(crate) fn widened(x: &Float, y: &Float, precision: u32) -> (Float, Ordering) {
    widened_from(x, y, precision, GUARD_BITS)
}

/// [`widened`], its loop begun `guard` bits above the precision and widened
/// by half until the rounding is decided.
/// Accuracy: correctly rounded (nearest, ties to even): the value rounded
/// once by MPFR where the norm is exact, else Ziv's test on an
/// approximation within `2^(EXP + 2 - w)`.
fn widened_from(x: &Float, y: &Float, precision: u32, guard: u32) -> (Float, Ordering) {
    let (larger, smaller) = if x.absolute(x.precision()) >= y.absolute(y.precision()) {
        (x, y)
    } else {
        (y, x)
    };
    let near = matches!(larger.exponent(), Some(0 | 1));
    let (norm_of, function): (Norm, FloatFunction) = if near {
        (
            raw::float_sum_of_squares_less_one,
            FloatFunction::LogarithmOfOnePlus,
        )
    } else {
        (raw::float_sum_of_squares, FloatFunction::NaturalLogarithm)
    };
    let mut working = precision.saturating_add(guard);
    loop {
        let mut norm = Float::not_a_number(working);
        if norm_of(&mut norm, larger, smaller) == Ordering::Equal {
            return halved(&norm, function, precision);
        }
        let (approximation, _) = halved(&norm, function, working);
        if raw::float_can_round_with_direction(&approximation, i64::from(working) - 2, precision) {
            let mut value = Float::not_a_number(precision);
            let direction = raw::float_set(&mut value, FloatValue::Float(&approximation));
            return (value, direction);
        }
        working = working.saturating_add(working / 2);
    }
}

/// Half of `function(norm)` to the nearest of `precision` bits, with the
/// direction of its rounding: halving is exact in the widened range.
/// Accuracy: correctly rounded (nearest, ties to even): one call of MPFR,
/// then an exact halving.
fn halved(norm: &Float, function: FloatFunction, precision: u32) -> (Float, Ordering) {
    let mut value = Float::not_a_number(precision);
    let direction = raw::float_apply(&mut value, function, norm);
    (value.scaled_by_power_of_two(-1, precision), direction)
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use super::widened_from;
    use crate::raw;
    use crate::{Float, GUARD_BITS, Integer, Rational};

    /// `numerator / denominator` at `precision` bits.
    fn fraction(numerator: i64, denominator: u64, precision: u32) -> Float {
        Float::with_rational(precision, &Rational::fraction(numerator, denominator))
    }

    /// Verifies: REQ-NUM-1. Technique: boundary. Oracle: relation.
    ///
    /// Ziv's loop begun one bit above the precision -- too few for any
    /// rounding to be decided -- widens and ends with the value and the
    /// direction it ends with begun with its guard bits: near one and far
    /// from it, with the norm exact at once (`3 + 4i`, `3/4 + i/2`) and only
    /// at a later round or never (parts of 300 bits), MPC's misrounded
    /// `1/32 + 2035/2048 i` among them.
    #[test]
    fn the_modulus_s_logarithm_widened_from_one_guard_bit_is_the_one_begun_with_its_guard() {
        let long = |numerator, denominator| fraction(numerator, denominator, 300);
        let cases = [
            (fraction(1, 32, 11), fraction(2035, 2048, 11), 2),
            (fraction(3, 1, 2), fraction(4, 1, 1), 53),
            (fraction(3, 4, 2), fraction(-1, 2, 1), 7),
            (long(355, 113), long(-271, 100), 64),
            (long(-7, 9), long(5, 8), 1),
            (long(1, 3), long(1, 7), 200),
        ];
        for (x, y, precision) in cases {
            let (wider, wider_direction) = widened_from(&x, &y, precision, GUARD_BITS);
            let (narrow, narrow_direction) = widened_from(&x, &y, precision, 1);
            assert_eq!(
                (narrow.to_hexadecimal(), narrow_direction),
                (wider.to_hexadecimal(), wider_direction),
                "ln |{x:?} + {y:?} i| at {precision} bits"
            );
            assert_ne!(wider_direction, Ordering::Equal, "no such value is a float");
        }
    }

    /// Verifies: REQ-NUM-1. Technique: boundary. Oracle: specification.
    ///
    /// `x^2 + y^2 - 1` of an `|x|` in `[1/2, 2)` is rounded once, its
    /// factors exact at `x`'s own precision and one bit more: at `x = 1 +
    /// 2^-299`, `y = 2^-200` and at its negation `2^-298 + 2^-400 +
    /// 2^-598`, exact at 301 bits, rounded to 64 below it and the direction
    /// said; at
    /// `x = 2^-1 + 2^-300` (exponent zero) and `x = 2 - 2^-299` it is the
    /// exact value rounded, as Python's fractions give it; and `x^2 + y^2`
    /// likewise.
    #[test]
    fn a_norm_less_one_is_rounded_once_of_exact_factors() {
        let exact = |numerator: Integer, exponent: i64, precision: u32| {
            Float::with_integer(precision, &numerator).scaled_by_power_of_two(exponent, precision)
        };
        let one = || Integer::power_of_two(300);
        let x = exact(one() + Integer::from(2), -300, 300);
        let y = Float::power_of_two(1, -200);
        let mut wide = Float::not_a_number(301);
        assert_eq!(
            raw::float_sum_of_squares_less_one(&mut wide, &x, &y),
            Ordering::Equal
        );
        let expected = Float::power_of_two(1, -298)
            .sum(&Float::power_of_two(1, -400), 301)
            .sum(&Float::power_of_two(1, -598), 301);
        assert_eq!(wide, expected);
        let mut narrow = Float::not_a_number(64);
        let direction = raw::float_sum_of_squares_less_one(&mut narrow, &-x.clone(), &y);
        assert_eq!(narrow, Float::power_of_two(1, -298));
        assert_eq!(direction, Ordering::Less);
        // (2^299 + 1)^2 / 2^600 + 2^-400 - 1 = 2^-300 + 2^-600 + 2^-400 - 3/4:
        // at 53 bits -3/4 + 2^-300 rounds to -3/4.
        let half = exact(one() / Integer::from(2) + Integer::from(1), -300, 300);
        let mut target = Float::not_a_number(53);
        raw::float_sum_of_squares_less_one(&mut target, &half, &y);
        assert_eq!(target, Float::from(-0.75));
        let below_two = exact(Integer::power_of_two(301) - Integer::from(2), -300, 300);
        let mut target = Float::not_a_number(600);
        raw::float_sum_of_squares_less_one(&mut target, &below_two, &Float::new(1));
        // (2 - 2^-299)^2 - 1 = 3 - 2^-297 + 2^-598, exact at 600 bits.
        let expected = Float::from(3u32)
            .difference(&Float::power_of_two(1, -297), 600)
            .sum(&Float::power_of_two(1, -598), 600);
        assert_eq!(target, expected);
        let mut norm = Float::not_a_number(53);
        assert_eq!(
            raw::float_sum_of_squares(&mut norm, &Float::from(3u32), &Float::from(-4)),
            Ordering::Equal
        );
        assert_eq!(norm, Float::from(25u32));
    }

    /// Ziv's test with the direction, which the loops of `logarithm` and
    /// `power` ask at one bit as `mpfr_can_round` with `MPFR_RNDN` and
    /// `MPFR_RNDZ` at two bits, answers by its definition there, where the
    /// test of both directions to the nearest does not (`raw`'s pin
    /// `mpfr_s_ziv_test_answers_against_its_definition_at_one_bit`): yes where
    /// both ends of the interval lie strictly between a float of one bit and
    /// a midpoint -- `1.25`, `1.375`, `1.625` and `1.75` within `2^-9`, which
    /// round to `1` downward or to `2` upward --, no where they lie on two
    /// sides of a midpoint or of a float of one bit -- `1.25` within a half,
    /// which spans `0.75` to `1.75`; `1.5` within `2^-9`; `1.3125` within a
    /// half; `1` and `2` within `2^(EXP - 4)` and `2^(EXP - 7)`, floats
    /// themselves, whose direction no approximation says. A failure here
    /// means the MPFR linked answers
    /// otherwise, and the loops are to be looked at again at one bit
    /// (decision 0131, its amendment of 2026-12-29).
    ///
    /// Verifies: REQ-NUM-1, REQ-NUM-13. Technique: boundary. Oracle: reference.
    #[test]
    fn ziv_s_test_with_the_direction_answers_by_its_definition_at_one_bit() {
        let yes_between_a_float_and_a_midpoint = [(1.25, 10), (1.75, 10), (1.375, 10), (1.625, 10)];
        for (value, accuracy) in yes_between_a_float_and_a_midpoint {
            assert!(
                raw::float_can_round_with_direction(&Float::from(value), accuracy, 1),
                "{value} within 2^(EXP - {accuracy}) at one bit"
            );
        }
        let no_across_a_midpoint_or_a_float = [
            (1.25, 2),
            (1.5, 10),
            (1.3125, 2),
            (1.0, 4),
            (2.0, 4),
            (1.0, 7),
            (2.0, 7),
        ];
        for (value, accuracy) in no_across_a_midpoint_or_a_float {
            assert!(
                !raw::float_can_round_with_direction(&Float::from(value), accuracy, 1),
                "{value} within 2^(EXP - {accuracy}) at one bit"
            );
        }
    }
}
