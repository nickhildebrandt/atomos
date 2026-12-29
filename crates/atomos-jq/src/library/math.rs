// SPDX-License-Identifier: Apache-2.0
//
// From jaq-std 3.0.4's `src/math.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-std`: `src/math.rs`; the math functions by the standard library
//! and exact arithmetic, no `libm`.
//!
//! The mathematical functions of the library: the shapes of a native
//! filter around a function of floats, and the functions of C's `math.h`
//! that the standard library of Rust does not name but exact arithmetic on
//! a float's bits gives: `frexp`, `ilogb`, `scalbn` (as `ldexp` and
//! `scalbln`), `modf`, `fdim`, `fmod`, `nextafter` and `remainder`.
//!
//! Each of those is exact, as C's is: the result is the one float the
//! function's definition names. A function the standard library cannot
//! compute so (`erf`, the gamma and Bessel functions, `exp10`) is not here.

use std::cmp::Ordering;

use super::{ValT, ValTx};
use crate::language::native::UNBOUND;
use crate::language::{Cv, DataT, Error, ValR};

/// The bias of a float's exponent: the stored exponent of 1.0.
const BIAS: i32 = 1023;

/// 2 to the power 1023, the largest power of two a float holds.
const TWO_TO_1023: f64 = f64::from_bits(0x7fe0_0000_0000_0000);

/// 2 to the power 53, one more than a float's significand's bits.
const TWO_TO_53: f64 = 9_007_199_254_740_992.0;

/// 2 to the power -969: the smallest normal float times 2 to the power 53.
const TWO_TO_MINUS_969: f64 = f64::MIN_POSITIVE * TWO_TO_53;

/// 2 to the power 64, which takes any subnormal float to a normal one.
const TWO_TO_64: f64 = 18_446_744_073_709_551_616.0;

/// A 0-ary filter from a function from float to float.
pub(crate) fn f_f<V: ValT>(x: &V, f: fn(f64) -> f64) -> ValR<V> {
    Ok(V::from(f(x.try_as_f64()?)))
}

/// A 0-ary filter from a function from float to integer.
pub(crate) fn f_i<V: ValT>(x: &V, f: fn(f64) -> i32) -> ValR<V> {
    let integer = isize::try_from(f(x.try_as_f64()?)).map_err(Error::str)?;
    Ok(V::from(integer))
}

/// A 0-ary filter from a function from float to a float and an integer,
/// which it returns as an array of the two.
pub(crate) fn f_fi<V: ValT>(x: &V, f: fn(f64) -> (f64, i32)) -> ValR<V> {
    let (float, integer) = f(x.try_as_f64()?);
    let integer = isize::try_from(integer).map_err(Error::str)?;
    Ok([V::from(float), V::from(integer)].into_iter().collect())
}

/// A 0-ary filter from a function from float to two floats, which it
/// returns as an array of the two.
pub(crate) fn f_ff<V: ValT>(x: &V, f: fn(f64) -> (f64, f64)) -> ValR<V> {
    let (first, second) = f(x.try_as_f64()?);
    Ok([V::from(first), V::from(second)].into_iter().collect())
}

/// A 2-ary filter that ignores its input from a function from two floats
/// to a float.
pub(crate) fn ff_f<'a, D: DataT>(mut cv: Cv<'a, D>, f: fn(f64, f64) -> f64) -> ValR<D::V<'a>>
where
    D::V<'a>: ValT,
{
    let (y, x) = (cv.0.pop_var(), cv.0.pop_var());
    // bound as the signature says in every compiled program
    let (y, x) = y.zip(x).ok_or_else(|| Error::internal(UNBOUND))?;
    Ok(D::V::from(f(x.try_as_f64()?, y.try_as_f64()?)))
}

/// A 2-ary filter that ignores its input from a function from a float and
/// an integer to a float.
pub(crate) fn fi_f<'a, D: DataT>(mut cv: Cv<'a, D>, f: fn(f64, i32) -> f64) -> ValR<D::V<'a>>
where
    D::V<'a>: ValT,
{
    let (y, x) = (cv.0.pop_var(), cv.0.pop_var());
    // bound as the signature says in every compiled program
    let (y, x) = y.zip(x).ok_or_else(|| Error::internal(UNBOUND))?;
    Ok(D::V::from(f(x.try_as_f64()?, y.try_as_i32()?)))
}

/// A 3-ary filter that ignores its input from a function from three floats
/// to a float.
pub(crate) fn fff_f<'a, D: DataT>(mut cv: Cv<'a, D>, f: fn(f64, f64, f64) -> f64) -> ValR<D::V<'a>>
where
    D::V<'a>: ValT,
{
    let (z, y, x) = (cv.0.pop_var(), cv.0.pop_var(), cv.0.pop_var());
    // bound as the signature says in every compiled program
    let ((z, y), x) = z.zip(y).zip(x).ok_or_else(|| Error::internal(UNBOUND))?;
    Ok(D::V::from(f(
        x.try_as_f64()?,
        y.try_as_f64()?,
        z.try_as_f64()?,
    )))
}

/// The stored exponent of `x`: the eleven bits after its sign.
fn biased_exponent(x: f64) -> i32 {
    let [high, next, ..] = x.to_be_bytes();
    i32::from((u16::from(high & 0x7f) << 4) | u16::from(next >> 4))
}

/// `frexp` of a normal float: its significand with the exponent of 0.5,
/// and the exponent that takes it back.
fn frexp_normal(x: f64) -> (f64, i32) {
    let exponent = biased_exponent(x) - (BIAS - 1);
    let bits = (x.to_bits() & 0x800f_ffff_ffff_ffff) | 0x3fe0_0000_0000_0000;
    (f64::from_bits(bits), exponent)
}

/// C's `frexp`: `x` as a significand of magnitude in [0.5, 1) and an
/// exponent of two, so that `x` is the significand times 2 to the
/// exponent; a zero, an infinity or NaN as it is, with exponent 0.
pub(crate) fn frexp(x: f64) -> (f64, i32) {
    let exponent = biased_exponent(x);
    if x == 0.0 || exponent == 0x7ff {
        return (x, 0);
    }
    if exponent == 0 {
        // a subnormal float, scaled to a normal one first
        let (significand, exponent) = frexp_normal(x * TWO_TO_64);
        return (significand, exponent - 64);
    }
    frexp_normal(x)
}

/// C's `ilogb`: the exponent of two of `x`'s highest bit; of zero and NaN
/// `i32::MIN` (`FP_ILOGB0` and `FP_ILOGBNAN` of the GNU C Library), of an
/// infinity `i32::MAX`.
pub(crate) fn ilogb(x: f64) -> i32 {
    if x.is_nan() || x == 0.0 {
        i32::MIN
    } else if x.is_infinite() {
        i32::MAX
    } else {
        frexp(x).1 - 1
    }
}

/// 2 to the power `n`, for `n` from -1022 to 1023: a normal float.
fn power_of_two(n: i32) -> f64 {
    // the stored exponent, from 1 to 2046, is its own magnitude
    f64::from_bits(u64::from((BIAS + n).unsigned_abs()) << 52)
}

/// C's `scalbn`: `x` times 2 to the power `n`, rounded once, as musl
/// computes it.
pub(crate) fn scalbn(x: f64, mut n: i32) -> f64 {
    let mut y = x;
    if n > BIAS {
        y *= TWO_TO_1023;
        n -= BIAS;
        if n > BIAS {
            y *= TWO_TO_1023;
            n = (n - BIAS).min(BIAS);
        }
    } else if n < 1 - BIAS {
        // the final n below -53, so that the subnormal range rounds once
        y *= TWO_TO_MINUS_969;
        n += BIAS - 1 - 53;
        if n < 1 - BIAS {
            y *= TWO_TO_MINUS_969;
            n = (n + BIAS - 1 - 53).max(1 - BIAS);
        }
    }
    y * power_of_two(n)
}

/// C's `modf`: the fractional and the integral part of `x`, each with
/// `x`'s sign; of an infinity zero and itself, of NaN NaN twice.
pub(crate) fn modf(x: f64) -> (f64, f64) {
    let integral = x.trunc();
    let fraction = if x.is_infinite() { 0.0 } else { x - integral };
    (fraction.copysign(x), integral)
}

/// C's `fdim`: `x - y` where `x` is greater, else zero; NaN where either
/// is.
pub(crate) fn fdim(x: f64, y: f64) -> f64 {
    if x.is_nan() {
        x
    } else if y.is_nan() {
        y
    } else if x > y {
        x - y
    } else {
        0.0
    }
}

/// C's `fmod`: `x` less the multiple of `y` that truncates `x / y`, with
/// `x`'s sign, exactly; Rust's `%` of floats is it.
pub(crate) fn fmod(x: f64, y: f64) -> f64 {
    x % y
}

/// C's `nextafter`: the float after `x` towards `y`; `y` where they are
/// equal, NaN where either is.
pub(crate) fn nextafter(x: f64, y: f64) -> f64 {
    match x.partial_cmp(&y) {
        None => x + y,
        Some(Ordering::Equal) => y,
        Some(Ordering::Less) => x.next_up(),
        Some(Ordering::Greater) => x.next_down(),
    }
}

/// IEEE 754's remainder: `x - n * y` with `n` the integer nearest
/// `x / y`, an even one at a tie, exactly; NaN of an infinite `x`, a zero
/// `y` or NaN. As fdlibm computes it: `x` is first reduced below `2 * y`
/// by `fmod`, which is exact, and then `y` is taken away at most twice,
/// each subtraction exact by Sterbenz's lemma.
pub(crate) fn remainder(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() || x.is_infinite() || y == 0.0 {
        return f64::NAN;
    }
    let divisor = y.abs();
    let mut rest = if divisor <= f64::MAX / 2.0 {
        fmod(x, divisor + divisor).abs()
    } else {
        x.abs()
    };
    if divisor < 2.0 * f64::MIN_POSITIVE {
        if rest + rest > divisor {
            rest -= divisor;
            if rest + rest >= divisor {
                rest -= divisor;
            }
        }
    } else {
        let half = 0.5 * divisor;
        if rest > half {
            rest -= divisor;
            if rest >= half {
                rest -= divisor;
            }
        }
    }
    if x.is_sign_negative() { -rest } else { rest }
}

#[cfg(test)]
mod tests {
    /// Whether two floats are the same float: the same bits, or both NaN.
    fn same(actual: f64, expected: f64) -> bool {
        actual.to_bits() == expected.to_bits() || (actual.is_nan() && expected.is_nan())
    }

    mod exponents {
        use super::same;
        use crate::library::math::{TWO_TO_1023, frexp, ilogb, scalbn};

        /// Verifies: REQ-JQ-1. Technique: partition, each class of float,
        /// and boundary, the smallest subnormal. Oracle: specification, C17
        /// 7.12.6.4.
        #[test]
        fn frexp_splits_a_float_into_a_half_to_one_significand_and_an_exponent() {
            let tiny = f64::from_bits(1);
            for (x, significand, exponent) in [
                (8.0, 0.5, 4),
                (-3.0, -0.75, 2),
                (1.0, 0.5, 1),
                (tiny, 0.5, -1073),
                (f64::MIN_POSITIVE, 0.5, -1021),
                (0.0, 0.0, 0),
                (-0.0, -0.0, 0),
                (f64::INFINITY, f64::INFINITY, 0),
                (f64::NAN, f64::NAN, 0),
            ] {
                let (got, power) = frexp(x);
                assert!(same(got, significand), "{x}: {got}");
                assert_eq!(power, exponent, "{x}");
            }
        }

        /// Verifies: REQ-JQ-1. Technique: partition, each class of float.
        /// Oracle: specification, C17 7.12.6.5 with the GNU C Library's
        /// constants.
        #[test]
        fn ilogb_is_the_exponent_of_the_highest_bit() {
            assert_eq!(ilogb(1.0), 0);
            assert_eq!(ilogb(0.75), -1);
            assert_eq!(ilogb(-1024.5), 10);
            assert_eq!(ilogb(f64::from_bits(1)), -1074);
            assert_eq!(ilogb(f64::MAX), 1023);
            assert_eq!(ilogb(0.0), i32::MIN);
            assert_eq!(ilogb(f64::NAN), i32::MIN);
            assert_eq!(ilogb(f64::NEG_INFINITY), i32::MAX);
        }

        /// Verifies: REQ-JQ-1. Technique: boundary, the ends of the normal
        /// and subnormal ranges. Oracle: specification, C17 7.12.6.13.
        #[test]
        fn scalbn_multiplies_by_a_power_of_two_rounding_once() {
            let tiny = f64::from_bits(1);
            for (x, n, expected) in [
                (1.0, 0, 1.0),
                (1.0, -1074, tiny),
                (1.0, -1075, 0.0),
                (1.5, -1074, f64::from_bits(2)),
                (1.0, 1023, TWO_TO_1023),
                (1.0, 1024, f64::INFINITY),
                (tiny, 2000, f64::from_bits(0x79d0_0000_0000_0000)),
                (TWO_TO_1023, -2000, f64::from_bits(0x02e0_0000_0000_0000)),
                (-3.0, i32::MAX, f64::NEG_INFINITY),
                (3.0, i32::MIN, 0.0),
                (f64::NAN, 3, f64::NAN),
            ] {
                assert!(same(scalbn(x, n), expected), "{x} {n}");
            }
        }
    }

    mod parts {
        use super::same;
        use crate::library::math::{fdim, fmod, modf, nextafter, remainder};

        /// Verifies: REQ-JQ-1. Technique: partition, each sign and class of
        /// float. Oracle: specification, C17 7.12.6.12.
        #[test]
        fn modf_splits_a_float_into_parts_of_its_sign() {
            for (x, fraction, integral) in [
                (2.5, 0.5, 2.0),
                (-2.5, -0.5, -2.0),
                (-3.0, -0.0, -3.0),
                (-0.25, -0.25, -0.0),
                (f64::NEG_INFINITY, -0.0, f64::NEG_INFINITY),
                (f64::NAN, f64::NAN, f64::NAN),
            ] {
                let (got_fraction, got_integral) = modf(x);
                assert!(same(got_fraction, fraction), "{x}");
                assert!(same(got_integral, integral), "{x}");
            }
        }

        /// Verifies: REQ-JQ-1. Technique: decision-table, the quotient's
        /// ties and the special operands. Oracle: specification, IEEE
        /// 754-2019 5.3.1.
        #[test]
        fn remainder_rounds_the_quotient_to_even_at_a_tie() {
            let tiny = f64::from_bits(1);
            for (x, y, expected) in [
                (5.0, 2.0, 1.0),
                (7.0, 2.0, -1.0),
                (-7.0, 2.0, 1.0),
                (3.0, -2.0, -1.0),
                (1.0, 2.0, 1.0),
                (4.0, 2.0, 0.0),
                (-4.0, 2.0, -0.0),
                (10.0, 3.0, 1.0),
                (11.0, 3.0, -1.0),
                (3.0 * tiny, 2.0 * tiny, -tiny),
                (f64::MAX, 3.0, -1.0),
                (1.0, f64::INFINITY, 1.0),
                (f64::INFINITY, 1.0, f64::NAN),
                (1.0, 0.0, f64::NAN),
                (f64::NAN, 1.0, f64::NAN),
            ] {
                assert!(same(remainder(x, y), expected), "{x} {y}");
            }
        }

        /// Verifies: REQ-JQ-1. Technique: partition, each order of the
        /// operands. Oracle: specification, C17 7.12.11.3.
        #[test]
        fn nextafter_steps_one_float_towards_the_target() {
            let tiny = f64::from_bits(1);
            assert!(same(nextafter(0.0, -1.0), -tiny));
            assert!(same(nextafter(-0.0, 1.0), tiny));
            assert!(same(nextafter(1.0, 1.0), 1.0));
            assert!(same(nextafter(0.0, -0.0), -0.0));
            assert!(same(nextafter(f64::MAX, f64::INFINITY), f64::INFINITY));
            assert!(same(nextafter(1.0, 2.0), 1.0 + f64::EPSILON));
            assert!(same(nextafter(f64::NAN, 1.0), f64::NAN));
        }

        /// Verifies: REQ-JQ-1. Technique: partition, each order of the
        /// operands and NaN. Oracle: specification, C17 7.12.10.1 and
        /// 7.12.12.1.
        #[test]
        fn fdim_is_the_positive_difference_and_fmod_keeps_the_dividend_s_sign() {
            assert!(same(fdim(3.0, 1.0), 2.0));
            assert!(same(fdim(1.0, 3.0), 0.0));
            assert!(same(fdim(f64::NAN, 3.0), f64::NAN));
            assert!(same(fmod(-7.0, 2.0), -1.0));
            assert!(same(fmod(7.0, -2.0), 1.0));
        }
    }
}
