// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Powers `z^w` whose modulus lies far beyond MPFR's exponent range or far
//! below it, where MPC's loop below it never ends: each part an infinity or
//! a zero, by a loop of Ziv's of the crate's own; and powers by a large
//! integer within the range, where MPC misrounds: each part `e^A (cos B + i
//! sin B)` correctly rounded by the same loop.
//!
//! `mpc_pow` takes `z^w` as `exp(w ln z)`, and `mpc_pow_si` and
//! `mpc_pow_fr` fall back on it for a large exponent. Where `Re(w ln z) /
//! ln 2` lies at the bottom of MPFR's greatest exponent range, about
//! `-2^62`, `mpc_exp`'s loop never ends -- it calls `mpfr_exp` at 202, 316,
//! 488, ... bits and never decides: `(1 + i)^n` for `n <= -(2^63 - 2)`,
//! and `(-1 - i)^w` for `w = -2^63` or `-2^63 - 1.24 * 2^-146 i`, on MPC 1.3.1
//! and 1.4.1 (decision 0131's amendment of 2026-12-29). At the top
//! `mpfr_exp` overflows and MPC answers at once, and from `-0.9 * 2^62` up
//! it answers. The crate takes both ends alike, from `|Re(w ln z)|` of
//! `2^59`, where MPC still answers but for the sign of an exact zero part
//! (below).
//!
//! With `L = ln |z|`, `t = arg z` and `w = a + bi`, `w ln z = A + Bi` with
//! `A = aL - bt` and `B = at + bL`, and `z^w = e^A (cos B + i sin B)`. Of
//! `|A|` at least `2^59` the factor `e^A` lies beyond `e^(2^59)` or below
//! its inverse, so a part whose factor `cos B` or `sin B` is decided at `p`
//! bits below `2^32` -- at least `2^-(p + 2)` in magnitude -- overflows to
//! an infinity of that factor's sign or underflows to a zero of it, as
//! MPFR rounds to the nearest beyond the default range's ends. The loop
//! takes `L`, `t`, `A` and `B` at `p` bits in MPFR's greatest exponent range
//! (`raw::parts_in_widened_range`, MP-10), each within a bound of its own,
//! and widens until it decides whether `|A|` is at least `2^59` -- or below
//! `2^60 + 2^58`, where MPC answers but of a large integer -- and each
//! factor's sign. Its time and memory grow with `|B|`, whose turns it
//! counts at as many bits as `B`'s binades, as MPC's own reduction of `B`
//! does: a float of `2^29` bits, 64 MiB, for an exponent near `2^(2^29)`.
//!
//! Within the range MPC's powers by a large integer `n` misround, as an error
//! of the logarithm's real part -- which the crate's `logarithm` takes for its
//! own -- that `n` multiplies would: of bases within about `2^-20` of the unit
//! circle, `mpc_pow_si` of 1.3.1 misrounds none of 15 million operands by
//! exponents of up to 24 bits at results of 1 to 200 bits, nor of 2 million at
//! 1 to 4,095 bits, and from 25 bits on more the larger `|n|` -- 2 to 5 of
//! 160,000 at 25 bits, about 330 at 26, 1,400 at 40 -- by one or two units of
//! the last place, all three powers alike, and none of bases farther from the
//! circle (measured on build VMs 2026-12-29, MPFR's exponent range the default,
//! as the crate calls MPC in). `mpc_pow_fr` of `n + 1/2`, which never squares
//! and multiplies, misrounds from `|n|` of `2^18` on, none of 1.4 million below.
//! The crate takes the power by every integer of `|n|` at least `2^12` within
//! the range too: six binades below the least exponent of either kind found
//! misrounded, where the misroundings begin at once in every family of bases
//! and precisions swept and grow with `|n|` -- an error 64 times smaller than
//! the smallest that misrounded. The loop is the same: of `A` and `B` within
//! `2^D` at `w` bits, `e^A`'s approximation (MPFR's `exp`) is within `2^(D +
//! 2)` of it relatively, `cos B`'s and `sin B`'s within `2^(D + 1)`, and their
//! products within `2^(EXP(e^A) + D + 4)` of each part, which Ziv's test with
//! the direction decides, the loop widening until it does. Where the power is
//! exact -- a float or a midpoint of two, which no approximation decides -- the
//! parts are taken exactly: of a base on a diagonal, where a factor is zero or
//! `|x|` a power of two, at once (`|z|^n` of an even `n` MPFR's power of
//! `2x^2`, rounded once), and of `n` above zero, whose power is a Gaussian
//! integer scaled, by squaring and multiplying exactly once the loop's bits
//! hold it. Of `n` below zero and a base off the diagonals no part is dyadic --
//! `|z|^2` has an odd factor above one that no part's numerator shares -- so
//! Ziv's test ends. Powers of such a base by an exponent that is no integer
//! with a part of `2^18` and more, which MPC misrounds by up to 85 million
//! units of the last place (decision 0131's amendment of 2027-01-01), the
//! crate leaves unanswered ([`misrounded_by_mpc`]) until a loop of its own
//! takes them (roadmap M12.128).
//!
//! A base with a part zero stays MPC's, which takes a base on an axis its
//! own ways: of thirteen such powers far beyond the range and below it --
//! `(-2)^(-2^63 - 1/2)`, `2^(-2^63 + i)`, `(2i)^(-2^63 + i)`, `(-1)^(2^62
//! i)` and their kin -- each answered at once (measured on 1.3.1).
//!
//! A factor is zero only where `B` is a multiple of `pi/2`. Of `x + yi`
//! with both parts dyadic and other than zero `|z|` is not one, and `t` is
//! a rational multiple of `pi` only on the diagonals `|x| = |y|`, where
//! `z / conj z` is a root of unity; so by Baker's theorem on linear forms
//! in logarithms `B` is such a multiple only where `|x| = |y|`, `b` is zero
//! and `a` is an even integer: `t = q pi/4` with `q` odd, and `B = (aq/2)
//! pi/2`. There the factors are `i^(aq/2)`, the zero one a positive zero,
//! as IEEE 754 gives an exact zero sum to the nearest; MPC's sign of such a
//! part follows its way (`+0` of `(1 - i)^(3 * 2^61)` by `mpc_pow_si`, `-0`
//! of `(4 - 4i)^-(2^59)` by `mpc_pow_fr`).

use std::cmp::Ordering;

use crate::logarithm;
use crate::raw::{self, FloatFunction, FloatValue};
use crate::{Complex, Float, GUARD_BITS};

/// The binary exponent of the approximation of `|A|`, `|A|` in
/// `[2^(e - 1), 2^e)`, from which the module answers: `|A|` is at least
/// `2^59` there, the approximation within a quarter of it.
const LEAST_EXPONENT: i64 = 61;

/// The binary exponent of an integer exponent `n`, `|n|` in `[2^(e - 1),
/// 2^e)`, from which the module answers the power within the range too:
/// `|n|` at least `2^12`, twelve binades below the least integer MPC was
/// found to misround, `2^24`, and six below the least other exponent,
/// `2^18` (the module's doc comment).
const LEAST_INTEGER_EXPONENT: i64 = 13;

/// The binary exponent of a part of an exponent that is no integer, the
/// part in `[2^(e - 1), 2^e)`, from which MPC's power by it is left
/// unanswered ([`misrounded_by_mpc`]): `2^18`, the least such exponent MPC
/// was found to misround (decision 0131's amendments of 2026-12-29 and
/// 2027-01-01).
const MISROUNDED_EXPONENT: i64 = 19;

/// The bits of the loop's first round.
const FIRST_BITS: u32 = 64;

/// The sign of a part's factor, `cos B` or `sin B`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Factor {
    /// Above zero.
    Positive,
    /// Below zero.
    Negative,
    /// Exactly zero.
    Zero,
}

/// Where the power lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// `|A|` is below `2^(least - 1) + 2^(least - 3)`.
    Within,
    /// `|A|` is at least `2^(least - 2)`: of `A` above zero, overflow, else
    /// underflow, each part of its factor's sign.
    Beyond {
        /// Whether `A` is above zero.
        overflow: bool,
        /// The real part's factor, `cos B`.
        real: Factor,
        /// The imaginary part's factor, `sin B`.
        imaginary: Factor,
    },
}

/// What the loop computes of: the base's parts, the exponent's, the
/// precision, the least binary exponent of `|A|`'s approximation it answers
/// from, and whether the exponent is an integer it answers within the range
/// too.
#[derive(Debug, Clone, Copy)]
struct Operands<'a> {
    /// The base's real part.
    x: &'a Float,
    /// The base's imaginary part.
    y: &'a Float,
    /// The exponent's real part.
    a: &'a Float,
    /// The exponent's imaginary part.
    b: &'a Float,
    /// The precision of the power's parts.
    precision: u32,
    /// [`LEAST_EXPONENT`], or another in the tests.
    least: i64,
    /// Whether `b` is zero and `a` an integer of the binary exponent
    /// [`LEAST_INTEGER_EXPONENT`] or above (another in the tests).
    integer: bool,
}

/// `A` and `B` of a round, each with its scale `M`: the greatest of the
/// exponents of its products and its own.
struct Turned {
    /// `A = aL - bt`.
    real: Float,
    /// `A`'s scale.
    real_scale: i64,
    /// `B = at + bL`.
    imaginary: Float,
    /// `B`'s scale.
    imaginary_scale: i64,
}

/// `z^w` to the nearest of `precision` bits where the module answers it, of
/// a base with both parts finite and other than zero and an exponent with
/// both parts finite: where `|Re(w ln z)|` is at least `2^59` -- a modulus
/// beyond `e^(2^59)` or below its inverse -- and, of an integer exponent of
/// `|n|` at least `2^12`, everywhere; none
/// elsewhere, and none or the power where `|Re(w ln z)|` lies below `2^60 +
/// 2^58`.
/// Accuracy: correctly rounded (nearest, ties to even), each part: an
/// infinity or a zero beyond the range, as MPFR rounds a value beyond the
/// default range's ends, of the sign the module's loop decides; within it
/// by Ziv's loop of `e^A (cos B + i sin B)`, or exactly where the power is
/// exact.
pub(crate) fn power_of_the_module(
    base: &Complex,
    real: &Float,
    imaginary: &Float,
    precision: u32,
) -> Option<Complex> {
    power_from(
        base,
        [real, imaginary],
        precision,
        (LEAST_EXPONENT, LEAST_INTEGER_EXPONENT),
    )
}

/// Whether MPC may misround `z^w`, which the crate then leaves unanswered
/// until a loop of its own takes it (roadmap M12.128): of a base with both
/// parts finite and other than zero, which `mpc_pow` takes by its general
/// way, `exp(w ln z)`, and an exponent with both parts finite that is no
/// integer, with a part of at least `2^18` in magnitude. Of such powers, of
/// bases within `2^-20` of the unit circle, MPC misrounded one of about 3,500
/// at exponents of 20 bits and up to 32 of about 3,600 from 24 to 53 bits,
/// by up to 85 million units of the last place, and none of 100,000 below
/// `2^18` (decision 0131's amendment of 2027-01-01). A base on an axis MPC
/// takes by MPFR's `pow` -- a positive real one by a real exponent, and `1`
/// -- or by the same general way, which misrounded none of 114,617 powers
/// of such bases by exponents of 19 to 63 bits: an imaginary base, a
/// positive real one by a complex exponent and a negative real one by a
/// real exponent (the same amendment); a power by an integer MPC's own or
/// the module's ([`power_of_the_module`]), and one of a special value MPC's
/// rule for it.
pub(crate) fn misrounded_by_mpc(base: &Complex, real: &Float, imaginary: &Float) -> bool {
    let off_the_axes = base.real().exponent().is_some() && base.imaginary().exponent().is_some();
    let integer = imaginary.is_zero() && real.is_integer();
    let large = |part: &Float| {
        part.exponent()
            .is_some_and(|exponent| exponent >= MISROUNDED_EXPONENT)
    };
    off_the_axes
        && real.is_finite()
        && imaginary.is_finite()
        && !integer
        && (large(real) || large(imaginary))
}

/// [`power_of_the_module`], answering from the binary exponent `least` of
/// `|A|`'s approximation, and within the range of an integer exponent from
/// the binary exponent `least_integer`.
/// Accuracy: correctly rounded (nearest, ties to even), each part, as
/// [`power_of_the_module`], wherever `2^(least - 2)` lies beyond the
/// default range's ends by more than the loop's bits.
fn power_from(
    base: &Complex,
    [real, imaginary]: [&Float; 2],
    precision: u32,
    (least, least_integer): (i64, i64),
) -> Option<Complex> {
    let (x, y) = (base.real(), base.imaginary());
    if x.exponent().is_none()
        || y.exponent().is_none()
        || !real.is_finite()
        || !imaginary.is_finite()
    {
        return None;
    }
    let integer = imaginary.is_zero()
        && real.is_integer()
        && real
            .exponent()
            .is_some_and(|exponent| exponent >= least_integer);
    let operands = Operands {
        x,
        y,
        a: real,
        b: imaginary,
        precision,
        least,
        integer,
    };
    if !integer && surely_within(operands) {
        return None;
    }
    let [real, imaginary] = raw::parts_in_widened_range(power, operands)?;
    Some(Complex::from_parts(real, imaginary))
}

/// Whether `|A|` is below `2^(least - 2)` by the exponents alone, without a
/// logarithm: `|L| <= (|e| + 1) ln 2 < |e| + 1` of the larger part's
/// exponent `e`, as `|z|` lies in `[2^(e - 1), 2^(e + 1))`, and `|t| < 4`,
/// so `|A| < |a| (|e| + 1) + 4 |b|`.
fn surely_within(operands: Operands<'_>) -> bool {
    let Operands {
        x, y, a, b, least, ..
    } = operands;
    let larger = x.exponent().max(y.exponent()).unwrap_or(0);
    let logarithm_bits = i64::from((larger.unsigned_abs() + 1).bit_width());
    let terms = [
        a.exponent().map(|exponent| exponent + logarithm_bits),
        b.exponent().map(|exponent| exponent + 2),
    ];
    terms
        .into_iter()
        .flatten()
        .all(|exponent| exponent < least - 3)
}

/// The part of a power beyond the range: an infinity of overflow or a zero
/// of underflow, of the factor's sign, and of a zero factor a positive zero.
/// Accuracy: exact: a special value made, none rounded.
fn part(overflow: bool, factor: Factor, precision: u32) -> (Float, Ordering) {
    let value = match factor {
        Factor::Zero => Float::new(precision),
        Factor::Positive | Factor::Negative => {
            let negative = factor == Factor::Negative;
            if overflow {
                Float::infinite(precision, negative)
            } else if negative {
                -Float::new(precision)
            } else {
                Float::new(precision)
            }
        }
    };
    (value, Ordering::Equal)
}

/// The loop, in the widened range: each round takes `A` and `B`
/// ([`turned`]), decides where the power lies ([`reach`]), and within the
/// range, of an integer exponent, its parts ([`within`]); none where the
/// power lies within the range of any other exponent. It widens by half,
/// and at least to `64` bits beyond the scales `M` -- and beyond the
/// precision too where it rounds parts within the range.
fn power(operands: Operands<'_>) -> Option<[(Float, Ordering); 2]> {
    let precision = operands.precision;
    let mut working = if operands.integer {
        FIRST_BITS.max(precision.saturating_add(GUARD_BITS))
    } else {
        FIRST_BITS
    };
    loop {
        let turned = turned(operands, working);
        match reach(operands, &turned, working) {
            Some(Reach::Beyond {
                overflow,
                real,
                imaginary,
            }) => {
                return Some([
                    part(overflow, real, precision),
                    part(overflow, imaginary, precision),
                ]);
            }
            Some(Reach::Within) if !operands.integer => return None,
            Some(Reach::Within) => {
                if let Some(parts) = within(operands, &turned, working) {
                    return Some(parts);
                }
            }
            None => {}
        }
        let beyond_precision = if operands.integer { precision } else { 0 };
        let wanted = turned
            .real_scale
            .max(turned.imaginary_scale)
            .saturating_add(i64::from(FIRST_BITS) + i64::from(beyond_precision));
        let wanted = u32::try_from(wanted.clamp(0, i64::from(u32::MAX))).unwrap_or(u32::MAX);
        working = working.saturating_add(working / 2).max(wanted);
    }
}

/// `A` and `B` at `working` bits: `L` correctly rounded to `p` bits is
/// within half a unit of its last place, `2^(EXP(L) - p - 1)`, and `t`
/// likewise; each sum of two products, rounded once, is so within
/// `2^(M + 1 - p)` of its value, `M` its scale.
fn turned(operands: Operands<'_>, working: u32) -> Turned {
    let Operands { x, y, a, b, .. } = operands;
    let (logarithm, _) = logarithm::widened(x, y, working);
    let angle = Complex::from_parts(x.clone(), y.clone()).argument(working);
    let negated_angle = -angle.clone();
    let (real, real_scale) = sum_of_products([(a, &logarithm), (b, &negated_angle)], working);
    let (imaginary, imaginary_scale) = sum_of_products([(a, &angle), (b, &logarithm)], working);
    Turned {
        real,
        real_scale,
        imaginary,
        imaginary_scale,
    }
}

/// Where a round's `A` and `B` say the power lies, where they decide it: a
/// cosine or sine of `B`'s approximation, rounded, is within `B`'s bound
/// and `2^-p` more of the factor.
fn reach(operands: Operands<'_>, turned: &Turned, working: u32) -> Option<Reach> {
    let least = operands.least;
    let real_error = turned.real_scale + 1 - i64::from(working);
    let exponent = turned.real.exponent();
    match exponent {
        Some(exponent) if exponent >= least && real_error <= exponent - 2 => {
            let overflow = !turned.real.is_sign_negative();
            if let Some((real, imaginary)) = exact_factors(operands) {
                return Some(Reach::Beyond {
                    overflow,
                    real,
                    imaginary,
                });
            }
            let error =
                (turned.imaginary_scale + 1 - i64::from(working)).max(-i64::from(working)) + 1;
            let cosine = turned.imaginary.applied(FloatFunction::Cosine, working);
            let sine = turned.imaginary.applied(FloatFunction::Sine, working);
            let (real, imaginary) = (sign(&cosine, error)?, sign(&sine, error)?);
            Some(Reach::Beyond {
                overflow,
                real,
                imaginary,
            })
        }
        _ if exponent.is_none_or(|exponent| exponent < least) && real_error <= least - 3 => {
            Some(Reach::Within)
        }
        _ => None,
    }
}

/// The parts of a power within the range by an integer `n`, where this
/// round decides them: exact of a base on a diagonal, where they are exact
/// or a factor is zero ([`diagonal`]), and of `n` above zero once the
/// round's bits hold the power exactly ([`exact_power`]); else
/// `e^A (cos B + i sin B)` by Ziv's test ([`rounded_parts`]).
fn within(operands: Operands<'_>, turned: &Turned, working: u32) -> Option<[(Float, Ordering); 2]> {
    if let Some(parts) = diagonal(operands) {
        return Some(parts);
    }
    if let Some(bits) = exact_bits(operands).filter(|&bits| bits <= working) {
        return exact_power(operands, bits);
    }
    rounded_parts(operands.precision, turned, working)
}

/// `e^A (cos B + i sin B)` of a round's `A` and `B`, each part rounded where
/// the round decides it with its direction. With `D` the greatest of the
/// scales, nought, and `1 - w` beyond them -- `A` and `B` within `2^D`,
/// asked at most `2^-3` -- `e^A`'s approximation `E` is within `2^(D + 2)`
/// of it relatively (`|e^d - 1| <= 2 |d|` of `|d| <= 1/2`, and its rounding),
/// a cosine or sine of `B`'s within `2^(D + 1)`, and their product within
/// `2^(EXP(E) + D + 4)` of the part, and half a unit of its own last place.
fn rounded_parts(precision: u32, turned: &Turned, working: u32) -> Option<[(Float, Ordering); 2]> {
    let spread = turned.real_scale.max(turned.imaginary_scale).max(0) + 1 - i64::from(working);
    if spread > -3 {
        return None;
    }
    let modulus = turned.real.applied(FloatFunction::Exponential, working);
    let bound = modulus.exponent()? + spread + 4;
    let cosine = turned.imaginary.applied(FloatFunction::Cosine, working);
    let sine = turned.imaginary.applied(FloatFunction::Sine, working);
    let rounded = |factor: &Float| {
        let product = modulus.product(factor, working);
        let exponent = product.exponent()?;
        let error = exponent - bound.max(exponent - i64::from(working) - 1) - 1;
        raw::float_can_round_with_direction(&product, error, precision)
            .then(|| rounded_to(&product, precision))
    };
    Some([rounded(&cosine)?, rounded(&sine)?])
}

/// A float to the nearest of `precision` bits, with the direction of the
/// rounding.
/// Accuracy: correctly rounded (nearest, ties to even): one call of MPFR.
fn rounded_to(value: &Float, precision: u32) -> (Float, Ordering) {
    let mut rounded = Float::not_a_number(precision);
    let direction = raw::float_set(&mut rounded, FloatValue::Float(value));
    (rounded, direction)
}

/// The parts of `z^n` of a base on a diagonal, `|x| = |y|`, where they are
/// exact or a factor is zero: of an even `n` the factors `i^(nq/4)`, one
/// zero and a positive zero its part, the other `+-1` and its part `+-|z|^n
/// = +-(2x^2)^(n/2)`, MPFR's power rounded once; of an odd `n` and `|x| =
/// 2^j` each part `+-2^(nj + (n - 1)/2)`, exact, the factors `cos` and `sin`
/// of `nq pi/4`. None of an odd `n` and any other `|x|`, whose parts are no
/// powers of two: Ziv's loop takes them, and of `n` above zero
/// [`exact_power`] where they are exact.
fn diagonal(operands: Operands<'_>) -> Option<[(Float, Ordering); 2]> {
    let Operands {
        x, y, a, precision, ..
    } = operands;
    let eighths = diagonal_eighths(x, y)?;
    if let Some((real, imaginary)) = exact_factors(operands) {
        let width = x.precision().saturating_mul(2);
        let square = x.product(x, width).scaled_by_power_of_two(1, width);
        let half = a.scaled_by_power_of_two(-1, a.precision());
        let mut magnitude = Float::not_a_number(precision);
        let direction =
            raw::float_combine(&mut magnitude, &square, raw::FloatOperation::Power, &half);
        let signed = |factor: Factor| match factor {
            Factor::Zero => (Float::new(precision), Ordering::Equal),
            Factor::Positive => (magnitude.clone(), direction),
            Factor::Negative => (-magnitude.clone(), direction.reverse()),
        };
        return Some([signed(real), signed(imaginary)]);
    }
    let magnitude = x.absolute(x.precision());
    let exponent = magnitude.exponent()? - 1;
    if magnitude.partial_cmp(&Float::power_of_two(1, exponent)) != Some(Ordering::Equal) {
        return None;
    }
    let n = a.to_integer()?.to_i64()?;
    let binary = n
        .checked_mul(exponent)?
        .checked_add((n - 1).div_euclid(2))?;
    let turn = (n.rem_euclid(8) * eighths).rem_euclid(8);
    let power = Float::power_of_two(precision, binary);
    let signed = |negative: bool| {
        let value = if negative {
            -power.clone()
        } else {
            power.clone()
        };
        (value, Ordering::Equal)
    };
    Some([signed(matches!(turn, 3 | 5)), signed(matches!(turn, 5 | 7))])
}

/// The bits that hold `z^n` and every power on the way to it exactly, of an
/// integer `n` above zero: with `z = 2^l (u + vi)`, `2^l` the least place
/// of either part, `|u + vi|` is below `2^(h - l + 1/2)` of the greater
/// exponent `h`, so each part of `(u + vi)^k`, `k <= n < 2^EXP(n)`, below
/// `2^(EXP(n) (h - l + 1))`; none of `n` below zero, and none beyond `u32`.
fn exact_bits(operands: Operands<'_>) -> Option<u32> {
    let Operands { x, y, a, .. } = operands;
    if a.is_sign_negative() {
        return None;
    }
    let (real, imaginary) = (x.exponent()?, y.exponent()?);
    let lowest = (real - i64::from(x.precision())).min(imaginary - i64::from(y.precision()));
    let width = u64::try_from(real.max(imaginary) - lowest).ok()? + 1;
    let bits = width.checked_mul(1u64.checked_shl(u32::try_from(a.exponent()?).ok()?)?)?;
    u32::try_from(bits).ok()
}

/// `z^n` of `n` above zero, exact at `bits` bits ([`exact_bits`]) by
/// squaring and multiplying, each part of each step one `mpfr_fmma` that
/// holds it exactly, then each part rounded with its direction.
/// Accuracy: correctly rounded (nearest, ties to even): the exact power
/// rounded once.
fn exact_power(operands: Operands<'_>, bits: u32) -> Option<[(Float, Ordering); 2]> {
    let Operands {
        x, y, a, precision, ..
    } = operands;
    let n = a.floor_to_u32()?;
    let mut real = Float::from(1u32).rounded(bits);
    let mut imaginary = Float::new(bits);
    for place in (0..n.bit_width()).rev() {
        let negated = -imaginary.clone();
        let (squared_real, _) = sum_of_products([(&real, &real), (&imaginary, &negated)], bits);
        let (squared_imaginary, _) =
            sum_of_products([(&real, &imaginary), (&imaginary, &real)], bits);
        (real, imaginary) = (squared_real, squared_imaginary);
        if (n >> place) & 1 == 1 {
            let negated = -imaginary.clone();
            let (next_real, _) = sum_of_products([(&real, x), (&negated, y)], bits);
            let (next_imaginary, _) = sum_of_products([(&real, y), (&imaginary, x)], bits);
            (real, imaginary) = (next_real, next_imaginary);
        }
    }
    Some([
        rounded_to(&real, precision),
        rounded_to(&imaginary, precision),
    ])
}

/// `a b + c d` to the nearest of `precision` bits, and the greatest of the
/// exponents of its products and its own, its scale `M`.
/// Accuracy: correctly rounded (nearest, ties to even): one call of MPFR.
fn sum_of_products(products: [(&Float, &Float); 2], precision: u32) -> (Float, i64) {
    let mut value = Float::not_a_number(precision);
    raw::float_sum_of_products(&mut value, products);
    let scales = products
        .iter()
        .filter_map(|(left, right)| Some(left.exponent()? + right.exponent()?))
        .chain(value.exponent());
    (value, scales.max().unwrap_or(i64::MIN / 2))
}

/// The sign of a factor whose approximation is within `2^error` of it,
/// where that decides it: the approximation at least `2^(error + 1)` in
/// magnitude.
fn sign(approximation: &Float, error: i64) -> Option<Factor> {
    let exponent = approximation.exponent()?;
    (exponent - 1 > error).then(|| {
        if approximation.is_sign_negative() {
            Factor::Negative
        } else {
            Factor::Positive
        }
    })
}

/// Of a base on a diagonal, `|x| = |y|`, its argument in eighths of a turn's
/// half, `q` of `t = q pi/4`: 1, 3, -3 or -1; none off the diagonals.
fn diagonal_eighths(x: &Float, y: &Float) -> Option<i64> {
    let magnitude = |part: &Float| part.absolute(part.precision());
    if magnitude(x).partial_cmp(&magnitude(y)) != Some(Ordering::Equal) {
        return None;
    }
    Some(match (x.is_sign_negative(), y.is_sign_negative()) {
        (false, false) => 1,
        (true, false) => 3,
        (true, true) => -3,
        (false, true) => -1,
    })
}

/// The factors where one is zero, as the module says: `|x| = |y|`, `b`
/// zero, and `aq/2` an integer `k` of `t = q pi/4`, the factors `i^k`;
/// none elsewhere. Every step is exact: `aq` at two bits more than `a`,
/// the halving and quartering, the floor, and `k` modulo four below four.
fn exact_factors(operands: Operands<'_>) -> Option<(Factor, Factor)> {
    let Operands { x, y, a, b, .. } = operands;
    if !b.is_zero() {
        return None;
    }
    let eighths = diagonal_eighths(x, y)?;
    let width = a.precision().saturating_add(2);
    let turns = a
        .product(&Float::from(eighths), width)
        .scaled_by_power_of_two(-1, width);
    if !turns.is_integer() {
        return None;
    }
    let whole = turns.scaled_by_power_of_two(-2, width).floor(width);
    let quarter = turns.difference(&whole.scaled_by_power_of_two(2, width), 3);
    Some(match quarter.floor_to_u32() {
        Some(0) => (Factor::Positive, Factor::Zero),
        Some(1) => (Factor::Zero, Factor::Positive),
        Some(2) => (Factor::Negative, Factor::Zero),
        _ => (Factor::Zero, Factor::Negative),
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{LEAST_EXPONENT, LEAST_INTEGER_EXPONENT, power_from};
    use crate::{Complex, Float, Integer, Rational, raw};

    /// The least binary exponent of `|A|`'s approximation the tests answer
    /// from: `|A|` at least `2^34`, so `|z^w|` beyond `2^(2^34)`, far beyond
    /// the default range and far within the greatest, where MPC answers.
    const LEAST: i64 = 36;

    /// `m 2^e` at `bits` bits, of a sign.
    fn drawn(significand: u64, exponent: i64, negative: bool, bits: u32) -> Float {
        let value = Float::from(significand)
            .scaled_by_power_of_two(exponent, 64)
            .rounded(bits);
        if negative { -value } else { value }
    }

    /// Of a float, whether it is finite, whether zero, and its sign: the
    /// parts of a power beyond the range are infinities or zeros.
    fn shape(part: &Float) -> (bool, bool, bool) {
        (part.is_finite(), part.is_zero(), part.is_sign_negative())
    }

    /// Whether one factor of the power is exactly zero, as the module says:
    /// a base on a diagonal, and an even integer the exponent.
    fn exact(base: &Complex, real: &Float, imaginary: &Float) -> bool {
        let (x, y) = (base.real(), base.imaginary());
        let half = real.scaled_by_power_of_two(-1, real.precision());
        x.absolute(64) == y.absolute(64) && imaginary.is_zero() && half.is_integer()
    }

    /// MPC's power of each kind of exponent, as the crate called it before.
    fn mpc(base: &Complex, exponent: &Exponent, precision: u32) -> Complex {
        let mut result = Complex::not_a_number(precision);
        match exponent {
            Exponent::Integer(n) => raw::complex_power_of_integer(&mut result, base, *n),
            Exponent::Real(a) => raw::complex_power_of_real(&mut result, base, a),
            Exponent::Complex(w) => {
                raw::complex_combine(&mut result, base, raw::ComplexOperation::Power, w);
            }
        }
        result
    }

    /// An exponent of each of the three powers.
    #[derive(Debug)]
    enum Exponent {
        Integer(i64),
        Real(Float),
        Complex(Complex),
    }

    impl Exponent {
        fn parts(&self) -> (Float, Float) {
            match self {
                Self::Integer(n) => (Float::from(*n), Float::new(1)),
                Self::Real(a) => (a.clone(), Float::new(1)),
                Self::Complex(w) => (w.real().clone(), w.imaginary().clone()),
            }
        }
    }

    /// The base, at 1 to 10 bits, on a diagonal or off it.
    fn base() -> impl Strategy<Value = (Complex, u32)> {
        (
            1u32..=10,
            (1u64..1024, -30i64..30, any::<bool>()),
            (1u64..1024, -30i64..30, any::<bool>()),
            any::<bool>(),
        )
            .prop_map(|(bits, real, imaginary, diagonal)| {
                let (significand, exponent, negative) = real;
                let x = drawn(significand, exponent, negative, bits);
                let y = if diagonal {
                    drawn(significand, exponent, imaginary.2, bits)
                } else {
                    drawn(imaginary.0, imaginary.1, imaginary.2, bits)
                };
                (Complex::from_parts(x, y), bits)
            })
    }

    /// An exponent of 1 to 10 bits and of 20 to 50 binades, or an integer
    /// of up to 54 bits, even or not: `|A|` below `2^59`, where MPC answers.
    fn exponent() -> impl Strategy<Value = Exponent> {
        let float = (1u64..1024, 30i64..60, any::<bool>(), 1u32..=10).prop_map(
            |(significand, exponent, negative, bits)| {
                drawn(significand, exponent - 10, negative, bits)
            },
        );
        prop_oneof![
            (any::<i64>(), 30u32..55)
                .prop_map(|(integer, bits)| Exponent::Integer(integer >> (63 - bits))),
            float.clone().prop_map(Exponent::Real),
            (float.clone(), float).prop_map(|(a, b)| Exponent::Complex(Complex::from_parts(a, b))),
        ]
    }

    /// Verifies: REQ-NUM-1, REQ-NUM-13. Technique: boundary. Oracle: specification.
    ///
    /// An exponent whose two products cancel in `A = aL - bt` -- `a =
    /// 2^122` and `b` the 64-bit float nearest `aL/t` of `z = 2 + 2i` --
    /// leaves `|A|` within `2^58` of nought, well below `2^59`, which the
    /// first round of 64 bits cannot tell, its products near `2^122`: the
    /// loop widens and leaves the power to MPC.
    #[test]
    fn an_exponent_whose_products_cancel_is_left_to_mpc_after_a_wider_round() {
        let two = Float::from(2u32);
        let base = Complex::from_parts(two.clone(), two);
        let logarithm = base.natural_logarithm(300);
        let real = Float::power_of_two(1, 122);
        let imaginary = real
            .product(logarithm.real(), 300)
            .quotient(logarithm.imaginary(), 300)
            .rounded(64);
        let bounds = (LEAST_EXPONENT, LEAST_INTEGER_EXPONENT);
        assert!(power_from(&base, [&real, &imaginary], 53, bounds).is_none());
    }

    /// The binary exponent of the least integer the tests of an exact power
    /// found by the loop answer from: `|n|` at least `2^7`, where the loop's
    /// rounds stay of a few thousand bits.
    const LEAST_INTEGER: i64 = 8;

    /// The least integer the module answers within the range from the
    /// binary exponent `least`, `2^(least - 1)`.
    fn least_integer(least: i64) -> i64 {
        1i64 << (least - 1)
    }

    /// `z^n` by the module, of a base of two parts and an integer, answering
    /// within the range from the binary exponent `least` of `|n|`.
    fn module_s(x: &Float, y: &Float, n: i64, precision: u32, least: i64) -> Option<Complex> {
        let base = Complex::from_parts(x.clone(), y.clone());
        let bounds = (LEAST_EXPONENT, least);
        power_from(&base, [&Float::from(n), &Float::new(64)], precision, bounds)
    }

    /// The texts of the parts of [`module_s`]'s power, where it answers.
    fn answered(
        x: &Float,
        y: &Float,
        n: i64,
        precision: u32,
        least: i64,
    ) -> Option<(String, String)> {
        module_s(x, y, n, precision, least).map(|power| texts(&power))
    }

    /// The text of a power's two parts.
    fn texts(power: &Complex) -> (String, String) {
        (
            power.real().to_hexadecimal(),
            power.imaginary().to_hexadecimal(),
        )
    }

    /// Verifies: REQ-NUM-1. Technique: boundary. Oracle: specification.
    ///
    /// Of a base on a diagonal the power within the range is exact where
    /// it can be: `(3 + 3i)^n = 18^(n/2)` of `n = 2^(LEAST_INTEGER_EXPONENT -
    /// 1)`, `i^(n/2) = 1`, its imaginary part a positive zero, `-18^(n/2 + 2)`
    /// of `n + 4` and `18^-(n/2)` of `-n`, each rounded once; `(1 + i)^(n + 1) = 2^(n/2) (1 + i)`,
    /// `(-1 + i)^(n + 1) = 2^(n/2) (-1 + i)` and `(2 - 2i)^-(n + 1) =
    /// 2^(-3n/2 - 2) (1 + i)`, `|x|` a power of two, exact -- at one bit and
    /// at 53, where no loop of Ziv's could decide a float's or a midpoint's
    /// rounding with its direction.
    #[test]
    fn a_power_by_a_large_integer_of_a_base_on_a_diagonal_is_exact_where_it_can_be() {
        let least = LEAST_INTEGER_EXPONENT;
        let n = least_integer(least);
        let half = u32::try_from(n / 2).unwrap_or(u32::MAX);
        let eighteen = Integer::natural_power(18, half).unwrap_or_default();
        let further = Integer::natural_power(18, half + 2).unwrap_or_default();
        let three = Float::from(3u32);
        let (one, two) = (Float::from(1u32), Float::from(2u32));
        let (minus_one, minus_two) = (-one.clone(), -two.clone());
        for precision in [1, 53] {
            let power = answered(&three, &three, n, precision, least);
            let expected = Float::with_integer(precision, &eighteen);
            assert_eq!(power, Some((expected.to_hexadecimal(), "0".to_owned())));
            let turned = answered(&three, &three, n + 4, precision, least);
            let expected = -Float::with_integer(precision, &further);
            assert_eq!(turned, Some((expected.to_hexadecimal(), "0".to_owned())));
            let inverse = answered(&three, &three, -n, precision, least);
            let expected = Float::with_rational(precision, &Rational::from(&eighteen).reciprocal());
            assert_eq!(inverse, Some((expected.to_hexadecimal(), "0".to_owned())));
            let odd = answered(&one, &one, n + 1, precision, least);
            let expected = Float::power_of_two(precision, n / 2).to_hexadecimal();
            assert_eq!(odd, Some((expected.clone(), expected.clone())));
            let turned = answered(&minus_one, &one, n + 1, precision, least);
            let negated = (-Float::power_of_two(precision, n / 2)).to_hexadecimal();
            assert_eq!(turned, Some((negated, expected)));
            let odd = answered(&two, &minus_two, -(n + 1), precision, least);
            let expected = Float::power_of_two(precision, -3 * n / 2 - 2).to_hexadecimal();
            assert_eq!(odd, Some((expected.clone(), expected)));
        }
    }

    /// Verifies: REQ-NUM-1. Technique: boundary. Oracle: reference.
    ///
    /// Where the power is a float, which Ziv's test with the direction never
    /// decides, the loop widens until its bits hold the power exactly and
    /// takes it so -- here answering from `|n|` of `2^7`, so that the
    /// rounds stay short: `(1 + 2i)^(n + 1)` and `(3 + 3i)^(n + 1)` of
    /// `n = 2^7` at twice `n + 1` bits, which hold both exactly, equal MPC's
    /// product of `n + 1` factors at as many bits again; and
    /// `(3 + 3i)^-(n + 1)`, whose parts are no dyadic numbers, is
    /// `(1 - i) / (3^(n + 1) 2^(n/2 + 1))` rounded once.
    #[test]
    fn a_power_by_a_large_integer_that_is_a_float_is_taken_exactly() {
        let n = least_integer(LEAST_INTEGER) + 1;
        let turns = u32::try_from(n).unwrap_or(u32::MAX);
        let precision = 2 * turns;
        let two_bits = |value: u32| Float::from(value).rounded(2);
        let (one, two, three) = (two_bits(1), two_bits(2), two_bits(3));
        for (x, y) in [(&one, &two), (&three, &three)] {
            let base = Complex::from_parts(x.clone(), y.clone());
            let wide = 2 * precision;
            let mut expected =
                Complex::from_parts(Float::from(1u32).rounded(wide), Float::new(wide));
            for _ in 0..n {
                expected = expected.product(&base, wide);
            }
            let power = answered(x, y, n, precision, LEAST_INTEGER);
            let real = expected.real().rounded(precision).to_hexadecimal();
            let imaginary = expected.imaginary().rounded(precision).to_hexadecimal();
            assert_eq!(power, Some((real, imaginary)), "{x:?} + {y:?} i");
        }
        let inverse = answered(&three, &three, -n, 53, LEAST_INTEGER);
        let three_to_the_n = Integer::natural_power(3, turns).unwrap_or_default();
        let magnitude = Float::with_rational(53, &Rational::from(&three_to_the_n).reciprocal())
            .scaled_by_power_of_two(-(n / 2 + 1), 53);
        let negated = -magnitude.clone();
        let expected = (magnitude.to_hexadecimal(), negated.to_hexadecimal());
        assert_eq!(inverse, Some(expected));
    }

    /// Verifies: REQ-NUM-1. Technique: boundary. Oracle: specification.
    ///
    /// The bound: of `n` just below `2^(LEAST_INTEGER_EXPONENT - 1)`, a
    /// power within the range, the module leaves `(1 + 2^-40) + 2^-30 i` to
    /// MPC; from the bound on it answers -- as of a real exponent nowhere
    /// within the range, nor of a complex one whose imaginary part is not
    /// zero.
    #[test]
    fn the_module_answers_within_the_range_from_the_bound_on_of_integers_alone() {
        let x = Float::from(1u32).sum(&Float::power_of_two(1, -40), 64);
        let y = Float::power_of_two(1, -30);
        let least = LEAST_INTEGER_EXPONENT;
        let n = least_integer(least);
        assert!(module_s(&x, &y, n - 1, 53, least).is_none());
        assert!(module_s(&x, &y, n, 53, least).is_some());
        assert!(module_s(&x, &y, -n, 53, least).is_some());
        let base = Complex::from_parts(x, y);
        let bounds = (LEAST_EXPONENT, LEAST_INTEGER_EXPONENT);
        let half = Float::from(n).sum(&Float::power_of_two(1, -1), 80);
        assert!(power_from(&base, [&half, &Float::new(64)], 53, bounds).is_none());
        let turned = Float::power_of_two(1, -20);
        assert!(power_from(&base, [&Float::from(n), &turned], 53, bounds).is_none());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NUM-1, REQ-NUM-13. Technique: property. Oracle: reference.
        ///
        /// Answering from `|A|` of `2^34`, where MPC's loop still ends, the
        /// module's parts are MPC's, infinity or zero and sign, of every kind
        /// of exponent, bases on the diagonals and integers even among them,
        /// at 1 to 10 bits -- but the part of a factor exactly zero, which is
        /// a positive zero, where MPC's sign follows its way (`mpc_pow_fr`
        /// of `(4 - 4i)^-(2^59)` gives `-0`, `mpc_pow_si` of `(1 - i)^(3 *
        /// 2^61)` `+0`); and it answers where `|A|`, in doubles, is beyond
        /// `2^34` and leaves the power to MPC where it is below `2^35.5`.
        #[test]
        fn beyond_the_range_the_parts_are_mpc_s_where_mpc_answers(
            (base, precision) in base(),
            exponent in exponent(),
        ) {
            let (real, imaginary) = exponent.parts();
            let (x, y) = (base.real().to_f64(), base.imaginary().to_f64());
            let exponent_of_modulus =
                (real.to_f64() * x.hypot(y).ln() - imaginary.to_f64() * y.atan2(x)).abs().log2();
            let expected = mpc(&base, &exponent, precision);
            let exact = exact(&base, &real, &imaginary);
            match power_from(&base, [&real, &imaginary], precision, (LEAST, i64::MAX)) {
                Some(power) => {
                    prop_assert!(exponent_of_modulus > 33.9, "{exponent_of_modulus}");
                    for (part, expected) in [
                        (power.real(), expected.real()),
                        (power.imaginary(), expected.imaginary()),
                    ] {
                        if exact && shape(part) != shape(expected) {
                            prop_assert!(expected.is_zero() && part.is_zero());
                            prop_assert!(!part.is_sign_negative());
                        } else {
                            prop_assert_eq!(shape(part), shape(expected));
                        }
                    }
                }
                None => prop_assert!(exponent_of_modulus < 35.5, "{exponent_of_modulus}"),
            }
        }
    }
}
