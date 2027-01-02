// SPDX-License-Identifier: GPL-3.0-or-later

//! The Calculator's numbers: a port of lib/number.vala, GNOME Calculator's
//! `Number`, on GMP, MPFR and MPC through `atomos-multiprecision`.
//!
//! A number is a complex value of MPC whose parts are MPFR floats of one
//! precision, and beside it, while every operation that made it was exact,
//! the exact rational value it stands for (upstream's `exact_rational`, new
//! in 51): `0.1 + 0.2` is `3/10`, and `1 \u{f7} 3 \u{d7} 3` is one. Upstream
//! kept the precision and the last error in static fields every thread
//! shared; here the precision travels with the number -- every number an
//! operation makes has the precision of the one it was asked of -- and an
//! operation that is undefined answers an [`Error`] rather than zero and a
//! note in a static.
//!
//! The operations keep upstream's names where those are words and its
//! semantics everywhere, with the corrections the porting specification
//! lists in section 13: an exact rational is kept through integer powers
//! too -- and, so that an exact result is shown as one (Q-601), through the
//! absolute value, the integer and fractional components, floor, ceiling,
//! rounding, a root that is rational and the factorial of an integer --
//! a square root of a negative real is exactly imaginary, and an exact
//! rational that grows beyond [`EXACT_BITS`] falls back to the float rather
//! than taking the memory.
//!
//! MPFR's exception flags are never read -- `atomos-multiprecision` does
//! not expose them, as they are MPFR's state of a thread -- and an overflow or an underflow is told from the value an operation made
//! ([`Number::checked`], and a zero where the operands could not make one).
//! A precision asked of a constructor is brought within
//! [`MINIMUM_PRECISION`] and [`MAXIMUM_PRECISION`], which MPFR could not
//! take otherwise.

pub(crate) mod bits;
pub(crate) mod factor;
pub mod fraction;
pub mod literal;
pub mod logarithm;
pub(crate) mod stats;
pub(crate) mod trig;

use std::cmp::Ordering;

use atomos_gettext::Message;
use atomos_multiprecision::{Complex, Float, Integer, Rational};
use atomos_syscall_process::random::Seeded;

use crate::budget::{ARGUMENT_SPREAD, Budget, QUOTIENT_SPREAD, TURN_BITS, exhausted};
use crate::error::Error;
use crate::text;

/// The bits beyond which an exact rational is given up for the float it
/// rounds to: about 1.26 million decimal digits, numerator and denominator
/// together, which GMP still multiplies in milliseconds.
pub const EXACT_BITS: u32 = 1 << 22;

/// The precision the program evaluates at, in bits (GSettings `precision`,
/// whose default the program sets at start).
pub const DEFAULT_PRECISION: u32 = 2000;

/// The least precision a number is made at: MPFR's least.
pub const MINIMUM_PRECISION: u32 = 1;

/// The most precision a number is made at: the most the settings allow.
pub const MAXIMUM_PRECISION: u32 = 1 << 16;

/// A precision brought within [`MINIMUM_PRECISION`] and
/// [`MAXIMUM_PRECISION`].
#[must_use]
pub(crate) fn bounded_precision(precision: u32) -> u32 {
    precision.clamp(MINIMUM_PRECISION, MAXIMUM_PRECISION)
}

/// The bits of the integer part of a real: its binary exponent, zero for
/// what is below one or not finite.
fn integer_bits(real: &Float) -> u64 {
    real.exponent()
        .map_or(0, |exponent| exponent.max(0).unsigned_abs())
}

/// Whether a part MPFR takes the sine, the cosine or the exponential of is
/// within the precision: at 2^precision and beyond, no bit of the
/// precision says where in its turn the angle is, and MPFR would reduce it
/// with \u{3c0} to as many bits as it has -- minutes for an exponent of
/// millions. The real functions answer such an angle as a multiple of the
/// half circle; for a part of a complex number it is refused.
///
/// # Errors
///
/// "Operand is too large", a resource limit.
pub(crate) fn check_angle(part: &Float) -> Result<(), Error> {
    if integer_bits(part) > u64::from(part.precision()) {
        return Err(exhausted(text::OPERAND_TOO_LARGE));
    }
    Ok(())
}

/// Whether MPC may be asked the power `z^w` within the budget's moment: the
/// turn of `w ln z = A + Bi`, the integer bits of `B`, times the precision
/// within [`TURN_BITS`] wherever the modulus `e^A` lies within the range MPC
/// computes it in. MPC takes `z^w` as `exp(w ln z)` and its time grows with `B`
/// and the precision, whatever the spread of the exponent's parts: of `e^(1 +
/// 2^s i)`, `B = 2^s`, at `p` bits one call first took a second where that
/// product is twice `2^25` and more (measurement 0233, its amendment of
/// 2027-01-01, runs 4 and 5). `A = a ln |z| - b arg z` of `w = a + bi`: of a
/// positive real base it is `a ln z`, but of any other the real part `a` may
/// cancel `b arg z` -- `(2i)^(2^2000 pi / (2 ln 2) + 2^2000 i)` keeps a modulus
/// near one and turns by `2^2002` (the review of mpcspread's second fixes,
/// finding 1) -- and such a power of `2i`, `-2`, `(1 + 2^-40) i` or `-1 -
/// 2^-40` first took a second where the product is `0.67 2^25` (run 6). MPC's
/// power widens MPFR's exponent range to its greatest, about `2^(+-2^62)`
/// (mpc-1.3.1 `src/pow.c`, `mpc_pow`), so a modulus beyond the default range
/// but within that one is as slow -- of `A = 2^32`, up to 7.5 s (run 6); where
/// `|A|` is `2^62` and more, beyond the widened range, the power is an infinity
/// or a zero at once: `(-2)^(2^46336 i)` and `(1 + 2i)^(1 + 2^513 i)` took
/// milliseconds. `A` and `B` are taken only where a bound of `B` by the
/// exponents alone -- `|arg z| < 4` and `|ln |z|| < |e| + 1` of the larger
/// part's binary exponent `e` -- passes [`TURN_BITS`], to 64 bits beyond the
/// binades of the larger term, so that the cancellation in `A` leaves it within
/// `2^-60`: after [`check_angle`], which holds each part of the exponent of any
/// power but a positive real base's by a real exponent within the precision, so
/// those binades are too.
///
/// # Errors
///
/// "Operand is too large", a resource limit.
pub(crate) fn check_turn(base: &Complex, exponent: &Complex, precision: u32) -> Result<(), Error> {
    let (x, y) = (base.real(), base.imaginary());
    let (a, b) = (exponent.real(), exponent.imaginary());
    let finite = [x, y, a, b].iter().all(|part| part.is_finite());
    // A positive real base by a real exponent turns by nothing: MPFR's
    // power, whose exponent no angle bound holds.
    let unturned = y.is_zero() && !x.is_sign_negative() && b.is_zero();
    if !finite || unturned || (x.is_zero() && y.is_zero()) {
        return Ok(());
    }
    let larger = [x, y]
        .iter()
        .filter_map(|part| part.exponent())
        .map(i64::unsigned_abs)
        .max()
        .unwrap_or(0);
    let logarithm_bits = u64::from(larger.saturating_add(1).bit_width());
    let most = integer_bits(a)
        .saturating_add(2)
        .max(integer_bits(b).saturating_add(logarithm_bits))
        .saturating_add(1);
    let precision_bits = u64::from(precision);
    if most.saturating_mul(precision_bits) <= TURN_BITS {
        return Ok(());
    }
    let working = u32::try_from(most.saturating_add(64)).unwrap_or(u32::MAX);
    let logarithm = base.absolute(working).natural_logarithm(working);
    let angle = base.argument(working);
    let scale = a
        .product(&logarithm, working)
        .difference(&b.product(&angle, working), working);
    let turn = a
        .product(&angle, working)
        .sum(&b.product(&logarithm, working), working);
    let within_the_range = scale
        .exponent()
        .is_none_or(|exponent| exponent < BEYOND_THE_RANGE);
    if within_the_range && integer_bits(&turn).saturating_mul(precision_bits) > TURN_BITS {
        return Err(exhausted(text::OPERAND_TOO_LARGE));
    }
    Ok(())
}

/// A power atomos-multiprecision answered, as a number, or, where it left
/// the power unanswered -- of a base with both parts other than zero by an
/// exponent that is no integer with a part of `2^18` or more, which MPC
/// misrounds (roadmap M12.128) -- its refusal as an exponent too large: the
/// one refusal of [`Number::power`] and [`Number::root`] for it.
fn answered(power: Option<Complex>) -> Result<Number, Error> {
    power
        .map(Number::of_complex)
        .ok_or_else(|| exhausted(text::EXPONENT_TOO_LARGE))
}

/// The binary exponent of `|Re(w ln z)|` from which [`check_turn`] takes
/// the modulus `e^A` to lie beyond the exponent range MPC's power works in,
/// MPFR's greatest, whose ends are about `2^(+-2^62)`: `|A|` of `2^62` and
/// more, `e^A` beyond `2^(1.44 2^62)` or below its inverse. The crate's own
/// loop takes such a power of a base off the axes from `2^59` on.
const BEYOND_THE_RANGE: i64 = 63;

/// The spread of a complex quotient's operands' parts that MPC's division
/// works through, in binades: those between the dividend's two parts and
/// twice those between the divisor's, a part of zero spreading nothing;
/// none where MPC divides part by part or answers at once -- a divisor
/// with a part of zero, a dividend of zero, or a part of either operand
/// an infinity or NaN (mpc-1.3.1 `src/div.c`). It bounds how close the
/// exact quotient's parts may lie to a float, and so the bits MPC's loop
/// works with ([`QUOTIENT_SPREAD`]).
#[must_use]
pub fn quotient_spread(dividend: &Complex, divisor: &Complex) -> Option<u64> {
    let (Some(divisor_real), Some(divisor_imaginary)) =
        (divisor.real().exponent(), divisor.imaginary().exponent())
    else {
        return None;
    };
    if !dividend.real().is_finite() || !dividend.imaginary().is_finite() {
        return None;
    }
    if dividend.real().is_zero() && dividend.imaginary().is_zero() {
        return None;
    }
    let dividend_spread = match (dividend.real().exponent(), dividend.imaginary().exponent()) {
        (Some(real), Some(imaginary)) => real.abs_diff(imaginary),
        _ => 0,
    };
    let divisor_spread = divisor_real.abs_diff(divisor_imaginary);
    Some(dividend_spread.saturating_add(divisor_spread.saturating_mul(2)))
}

/// Whether MPC may be asked a complex quotient within the budget's moment:
/// its operands' spread within [`QUOTIENT_SPREAD`].
///
/// # Errors
///
/// "Operand is too large", a resource limit.
pub(crate) fn check_quotient(dividend: &Complex, divisor: &Complex) -> Result<(), Error> {
    if quotient_spread(dividend, divisor).is_some_and(|spread| spread > QUOTIENT_SPREAD) {
        return Err(exhausted(text::OPERAND_TOO_LARGE));
    }
    Ok(())
}

/// The spread of a complex argument's parts that MPC's functions of one
/// argument work through, in binades: the distance of the two parts'
/// binary exponents; none where a part is zero, an infinity or NaN, where
/// MPC takes a function of a real or an imaginary number, or answers at
/// once. Where both parts are numbers other than zero, MPC takes each
/// function in a loop that widens its working precision until it can
/// round each part: the power in mpc-1.3.1 `src/pow.c`, which the powers
/// by a float of `src/pow_fr.c` call, the power by an integer in
/// `src/pow_ui.c`, which `src/pow_si.c` calls, the exponential in
/// `src/exp.c`, sine and cosine in `src/sin_cos.c`, which `src/sin.c` and
/// `src/cos.c` call, the tangent in `src/tan.c`, and the inverse sine,
/// cosine and tangent in `src/asin.c`, `src/acos.c` and `src/atan.c`;
/// the hyperbolic functions and their inverses in `src/sinh.c`,
/// `src/cosh.c`, `src/tanh.c`, `src/asinh.c`, `src/acosh.c` and
/// `src/atanh.c` turn the argument a quarter and call those. Of parts that
/// lie `s` binades apart a part of the exact value lies about `s` or `2s`
/// binades from a float -- the real part of `sqrt(1 + 2^-s i)` is
/// `1 + 2^(-2s-3)` to first order -- and the loop then works with about as
/// many bits, in one call no cancel flag reaches. It bounds the bits those
/// loops work with ([`ARGUMENT_SPREAD`]).
#[must_use]
pub fn argument_spread(argument: &Complex) -> Option<u64> {
    let (Some(real), Some(imaginary)) =
        (argument.real().exponent(), argument.imaginary().exponent())
    else {
        return None;
    };
    Some(real.abs_diff(imaginary))
}

/// Whether MPC may be asked a function of a complex argument within the
/// budget's moment: the spread of its parts within [`ARGUMENT_SPREAD`].
///
/// # Errors
///
/// "Operand is too large", a resource limit.
pub(crate) fn check_spread(argument: &Complex) -> Result<(), Error> {
    if argument_spread(argument).is_some_and(|spread| spread > ARGUMENT_SPREAD) {
        return Err(exhausted(text::OPERAND_TOO_LARGE));
    }
    Ok(())
}

/// Whether MPC may be asked the inverse tangent of an imaginary number
/// `yi` within the budget's moment: `y` at most [`ARGUMENT_SPREAD`]
/// binades above one. Its loop (mpc-1.3.1 `src/atan.c`) takes as long of
/// `2^s i` as others take of parts `s` binades apart -- 1.03 s at `s =
/// 46,336`, 7.5 s at 131,072 (measurement 0233, its amendment of
/// 2027-01-01) -- though [`argument_spread`] counts none for a part of
/// zero.
///
/// # Errors
///
/// "Operand is too large", a resource limit.
pub(crate) fn check_imaginary_spread(argument: &Complex) -> Result<(), Error> {
    // One's exponent is one, as the spread counts exponents.
    let above_one = argument
        .imaginary()
        .exponent()
        .and_then(|exponent| u64::try_from(exponent.saturating_sub(1)).ok());
    if argument.real().is_zero() && above_one.is_some_and(|binades| binades > ARGUMENT_SPREAD) {
        return Err(exhausted(text::OPERAND_TOO_LARGE));
    }
    Ok(())
}

/// Whether MPC may be asked a complex number's reciprocal, a quotient of
/// one by it: as [`check_quotient`].
///
/// # Errors
///
/// "Operand is too large", a resource limit.
fn check_reciprocal(divisor: &Complex) -> Result<(), Error> {
    check_quotient(&Complex::from_real(Float::from(1u32)), divisor)
}

/// The unit angles are written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum AngleUnit {
    /// The circle is 2\u{3c0}.
    Radians,
    /// The circle is 360; the program's default.
    #[default]
    Degrees,
    /// The circle is 400.
    Gradians,
}

impl AngleUnit {
    /// The unit as GSettings' enumeration writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Radians => "radians",
            Self::Degrees => "degrees",
            Self::Gradians => "gradians",
        }
    }

    /// The half circle in this unit, but for radians, whose half circle is
    /// \u{3c0} and no integer.
    const fn half_circle(self) -> Option<i64> {
        match self {
            Self::Radians => None,
            Self::Degrees => Some(180),
            Self::Gradians => Some(200),
        }
    }
}

/// A number of the Calculator.
#[derive(Debug, Clone)]
pub struct Number {
    value: Complex,
    exact: Option<Rational>,
    force_float: bool,
    finite: bool,
}

impl Number {
    /// A number of an MPC value, without an exact rational. A zero
    /// imaginary part is taken as the positive zero: MPC keeps a zero's
    /// sign, as IEEE 754 does, and a real of a negative one would lie on
    /// the far side of each branch cut: where \u{3c0} rounds down, as at a
    /// double's 53 bits, `cos \u{3c0}` is `-1 - 0i`, and
    /// `\u{221c}(cos \u{3c0} - 1)` were the conjugate of `\u{221c}(-2)` and
    /// `ln(cos \u{3c0})` were `-\u{3c0}i`. A negated or conjugated real
    /// has a negative zero imaginary part too.
    /// Accuracy: exact: the value taken as it is, a negative zero imaginary part as the
    /// positive zero, which equals it.
    #[must_use]
    pub fn of_complex(value: Complex) -> Self {
        let value = if value.imaginary().is_zero() && value.imaginary().is_sign_negative() {
            let (real, imaginary) = value.into_parts();
            Complex::from_parts(real, Float::new(imaginary.precision()))
        } else {
            value
        };
        Self {
            value,
            exact: None,
            force_float: false,
            finite: true,
        }
    }

    /// A real number of an MPFR value, at that value's precision.
    /// Accuracy: exact: the value moved in whole.
    #[must_use]
    pub fn of_real(real: Float) -> Self {
        Self::of_complex(Complex::from_real(real))
    }

    /// The real number an exact rational stands for, rounded to the
    /// precision; the rational kept beside it while it is small enough.
    /// Accuracy: correctly rounded (nearest, ties to even), the rational rounded once by MPFR;
    /// the rational itself kept while within [`EXACT_BITS`].
    #[must_use]
    pub fn of_rational(precision: u32, rational: Rational) -> Self {
        let precision = bounded_precision(precision);
        let real = Float::with_rational(precision, &rational);
        let mut number = Self::of_complex(Complex::from_real(real));
        let size = rational
            .numerator()
            .significant_bits()
            .saturating_add(rational.denominator().significant_bits());
        if size <= u64::from(EXACT_BITS) {
            number.exact = Some(rational);
        }
        number
    }

    /// An integer.
    /// Accuracy: correctly rounded (nearest, ties to even), as [`Number::of_rational`]; exact
    /// where the precision holds the integer, as from 64 bits it holds every one.
    #[must_use]
    pub fn integer(precision: u32, value: i64) -> Self {
        Self::of_rational(precision, Rational::from(value))
    }

    /// A Gaussian integer, `real + imaginary i`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part rounded once; exact from
    /// 64 bits of precision.
    #[must_use]
    pub fn gaussian(precision: u32, real: i64, imaginary: i64) -> Self {
        let precision = bounded_precision(precision);
        if imaginary == 0 {
            return Self::integer(precision, real);
        }
        Self::of_complex(Complex::with_rounded_parts(
            precision,
            &Float::from(real),
            &Float::from(imaginary),
        ))
    }

    /// A natural number of 64 bits.
    /// Accuracy: correctly rounded (nearest, ties to even), as [`Number::of_rational`]; exact
    /// where the precision holds the number, as from 64 bits it holds every one.
    #[must_use]
    pub fn unsigned(precision: u32, value: u64) -> Self {
        Self::of_rational(precision, Rational::from(value))
    }

    /// The fraction `numerator / denominator`, exact; a denominator of zero
    /// is the float the division makes, without an exact rational.
    /// Accuracy: correctly rounded (nearest, ties to even), the fraction rounded once and kept
    /// beside it; a denominator of zero gives an infinity of the numerator's sign, or NaN.
    #[must_use]
    pub fn fraction(precision: u32, numerator: i64, denominator: i64) -> Self {
        let precision = bounded_precision(precision);
        if denominator == 0 {
            let dividend = Complex::from_real(Float::from(numerator).rounded(precision));
            return Self::of_complex(dividend.quotient_by_natural(0, precision));
        }
        Self::of_rational(precision, Rational::fraction(numerator, denominator))
    }

    /// The complex number `real + imaginary i` of the real parts of two
    /// numbers; exact where the imaginary part is zero and the real part is.
    /// Accuracy: correctly rounded (nearest, ties to even), each part rounded once to the real
    /// part's precision; exact where the imaginary part's precision is not above it.
    #[must_use]
    pub fn complex(real: &Self, imaginary: &Self) -> Self {
        let precision = real.precision();
        let mut number = Self::of_complex(Complex::with_rounded_parts(
            precision,
            real.value.real(),
            imaginary.value.real(),
        ));
        if imaginary.is_zero() {
            number.exact.clone_from(&real.exact);
        }
        number
    }

    /// Euler's number.
    /// Accuracy: correctly rounded (nearest, ties to even): MPFR's `exp(1)`, rounded once.
    #[must_use]
    pub fn euler(precision: u32) -> Self {
        let precision = bounded_precision(precision);
        Self::of_real(Float::from(1).exponential(precision))
    }

    /// \u{3c0}.
    /// Accuracy: correctly rounded (nearest, ties to even): MPFR's constant, rounded once.
    #[must_use]
    pub fn pi(precision: u32) -> Self {
        Self::of_real(Float::pi(bounded_precision(precision)))
    }

    /// \u{3c4}, twice \u{3c0}.
    /// Accuracy: correctly rounded (nearest, ties to even): pi rounded once, then doubled,
    /// which is exact and commutes with the rounding.
    #[must_use]
    pub fn tau(precision: u32) -> Self {
        let precision = bounded_precision(precision);
        Self::of_real(Float::pi(precision).product(&Float::from(2), precision))
    }

    /// The imaginary unit.
    /// Accuracy: exact.
    #[must_use]
    pub fn imaginary_unit(precision: u32) -> Self {
        let precision = bounded_precision(precision);
        Self::of_complex(Complex::from_parts(
            Float::new(precision),
            Float::from(1u32).rounded(precision),
        ))
    }

    /// A double; a non-finite one is held as its bits, as upstream's bit
    /// panel reads it, and marked not finite.
    /// Accuracy: correctly rounded (nearest, ties to even), the double rounded once, exact from
    /// 53 bits of precision; a non-finite one's bits as [`Number::unsigned`] rounds them.
    #[must_use]
    pub fn double(precision: u32, value: f64) -> Self {
        if value.is_finite() {
            return Self::of_real(Float::from(value).rounded(bounded_precision(precision)));
        }
        let mut number = Self::unsigned(precision, value.to_bits());
        number.finite = false;
        number
    }

    /// A single-precision float; a non-finite one is held as its bits.
    /// Accuracy: correctly rounded (nearest, ties to even), the float rounded once, exact from
    /// 24 bits of precision; a non-finite one's bits as [`Number::unsigned`] rounds them.
    #[must_use]
    pub fn single(precision: u32, value: f32) -> Self {
        if value.is_finite() {
            return Self::of_real(Float::from(value).rounded(bounded_precision(precision)));
        }
        let mut number = Self::unsigned(precision, u64::from(value.to_bits()));
        number.finite = false;
        number
    }

    /// A uniformly distributed number of `[0, 1)`.
    /// Accuracy: correctly rounded (nearest, ties to even): a double of 53 random bits rounded
    /// once, exact from 53 bits of precision.
    #[must_use]
    pub(crate) fn random(precision: u32, stream: &mut RandomStream) -> Self {
        Self::double(precision, stream.next_unit())
    }

    /// The same number, marked as written with a radix point, which the
    /// integer-only operations of the programming mode read.
    /// Accuracy: exact: the value unchanged.
    #[must_use]
    pub(crate) fn with_force_float(mut self, force_float: bool) -> Self {
        self.force_float = force_float;
        self
    }

    /// The precision, in bits.
    #[must_use]
    pub fn precision(&self) -> u32 {
        self.value.precision()
    }

    /// The real part.
    #[must_use]
    pub fn real(&self) -> &Float {
        self.value.real()
    }

    /// The imaginary part.
    #[must_use]
    pub fn imaginary(&self) -> &Float {
        self.value.imaginary()
    }

    /// The exact rational the number stands for, while it is known.
    #[must_use]
    pub fn exact(&self) -> Option<&Rational> {
        self.exact.as_ref()
    }

    /// The MPC value.
    #[must_use]
    pub(crate) fn value(&self) -> &Complex {
        &self.value
    }

    /// Whether it is zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.value.real().is_zero() && self.value.imaginary().is_zero()
    }

    /// Whether its real part is below zero.
    #[must_use]
    pub fn is_negative(&self) -> bool {
        self.value.real().sign() == Some(Ordering::Less)
    }

    /// Whether it is a real integer.
    #[must_use]
    pub fn is_integer(&self) -> bool {
        !self.is_complex() && self.value.real().is_integer()
    }

    /// Whether it is a natural number, zero included.
    #[must_use]
    pub fn is_natural(&self) -> bool {
        self.is_integer() && !self.is_negative()
    }

    /// Whether it has an imaginary part.
    #[must_use]
    pub fn is_complex(&self) -> bool {
        !self.value.imaginary().is_zero()
    }

    /// Whether it was written with a radix point, has a fraction or is
    /// beyond 64 bits: what the bit panel shows as a float.
    #[must_use]
    pub fn is_float(&self) -> bool {
        if self.force_float || !self.fractional_component().is_zero() {
            return true;
        }
        let precision = self.precision();
        self.compare(&Self::unsigned(precision, u64::MAX)) == Ordering::Greater
            || self.compare(&Self::integer(precision, i64::MIN)) == Ordering::Less
    }

    /// Whether it is no infinity or NaN held as its bits.
    #[must_use]
    pub fn is_finite(&self) -> bool {
        self.finite
    }

    /// Whether both parts are equal (`mpc_cmp`).
    #[must_use]
    pub fn equals(&self, other: &Self) -> bool {
        self.value.real() == other.value.real() && self.value.imaginary() == other.value.imaginary()
    }

    /// The order of the real parts.
    #[must_use]
    pub fn compare(&self, other: &Self) -> Ordering {
        self.value
            .real()
            .partial_cmp(other.value.real())
            .unwrap_or(Ordering::Equal)
    }

    /// The real part as an integer, rounded to the nearest and saturated.
    #[must_use]
    pub fn to_integer(&self) -> i64 {
        let real = self.value.real();
        if real.is_nan() {
            return 0;
        }
        match real.to_integer() {
            Some(integer) => integer.to_i64().unwrap_or(if real.is_sign_negative() {
                i64::MIN
            } else {
                i64::MAX
            }),
            None if real.is_sign_negative() => i64::MIN,
            None => i64::MAX,
        }
    }

    /// The real part as a natural number of 64 bits, rounded to the nearest
    /// and saturated.
    #[must_use]
    pub fn to_unsigned(&self) -> u64 {
        let real = self.value.real();
        if real.is_nan() || real.is_sign_negative() {
            return 0;
        }
        real.to_integer()
            .map_or(u64::MAX, |integer| integer.to_u64().unwrap_or(u64::MAX))
    }

    /// The real part as an integer of any size, rounded to the nearest; zero
    /// for what is not finite.
    #[must_use]
    pub fn to_big_integer(&self) -> Integer {
        self.value.real().to_integer().unwrap_or_default()
    }

    /// The real part as a double; what is not finite, as its bits say.
    #[must_use]
    pub fn to_double(&self) -> f64 {
        if !self.finite {
            let bits = self.to_unsigned();
            return u32::try_from(bits).map_or_else(
                |_| f64::from_bits(bits),
                |small| f64::from(f32::from_bits(small)),
            );
        }
        self.value.real().to_f64()
    }

    /// The real part as a single-precision float; what is not finite, as its
    /// bits say.
    #[must_use]
    pub fn to_single(&self) -> f32 {
        if !self.finite {
            let bits = self.to_unsigned();
            #[expect(
                clippy::cast_possible_truncation,
                reason = "upstream narrows the double to a float"
            )]
            return u32::try_from(bits)
                .map_or_else(|_| f64::from_bits(bits) as f32, f32::from_bits);
        }
        self.value.real().to_f32()
    }

    /// Whether either part has left the exponent range: an infinity or a
    /// NaN, upstream's MPFR overflow flag.
    /// Accuracy: exact: the number itself, where it is no error.
    ///
    /// # Errors
    ///
    /// "Overflow error".
    pub fn checked(self) -> Result<Self, Error> {
        let real = self.value.real();
        let imaginary = self.value.imaginary();
        if self.finite && (!real.is_finite() || !imaginary.is_finite()) {
            return Err(Error::mathematical(text::OVERFLOW));
        }
        Ok(self)
    }

    /// The value with an exact rational of `value`'s, made at this
    /// number's precision.
    /// Accuracy: correctly rounded (nearest, ties to even), as [`Number::of_rational`]: the
    /// rational rounded once by MPFR; the rational itself kept while within [`EXACT_BITS`].
    fn exact_result(&self, value: Rational) -> Self {
        Self::of_rational(self.precision(), value)
    }

    /// `-x` (`invert_sign`).
    /// Accuracy: exact: the signs flipped, the exact rational negated.
    #[must_use]
    pub fn negate(&self) -> Self {
        let precision = self.precision();
        let mut number = Self::of_complex(self.value.negation(precision));
        number.exact = self.exact.as_ref().map(|exact| -exact);
        number
    }

    /// `|x|`.
    /// Accuracy: correctly rounded (nearest, ties to even), MPC's modulus; exact for a real.
    #[must_use]
    pub fn absolute(&self) -> Self {
        self.exactly(
            |exact| {
                if exact.numerator().is_negative() {
                    -exact
                } else {
                    exact.clone()
                }
            },
            || Self::of_real(self.value.absolute(self.precision())),
        )
    }

    /// The number of an operation on its exact rational, where it keeps
    /// one, else `inexact`, the operation on its float.
    /// Accuracy: correctly rounded (nearest, ties to even): the rational's result rounded once, as
    /// [`Number::of_rational`]; else `inexact`, each caller's one of MPFR's correctly rounded
    /// operations.
    fn exactly(
        &self,
        operation: impl FnOnce(&Rational) -> Rational,
        inexact: impl FnOnce() -> Self,
    ) -> Self {
        match &self.exact {
            Some(exact) => Self::of_rational(self.precision(), operation(exact)),
            None => inexact(),
        }
    }

    /// The argument of the complex number, in the angle unit; that of a
    /// negative real is +\u{3c0}, its imaginary part being the positive zero
    /// ([`Number::of_complex`]).
    /// Accuracy: correctly rounded (nearest, ties to even) in radians, by MPC; in degrees and
    /// gradians within 4.1 ulp from 6 bits of precision: times 180/pi or 200/pi, itself
    /// rounded twice, and rounded again, three relative errors below 2^-precision each.
    ///
    /// # Errors
    ///
    /// The argument of zero is not defined.
    pub fn argument(&self, unit: AngleUnit) -> Result<Self, Error> {
        if self.is_zero() {
            return Err(Error::mathematical(text::ARGUMENT_OF_ZERO));
        }
        let argument = self.value.argument(self.precision());
        Ok(trig::from_radians(&Self::of_real(argument), unit))
    }

    /// The complex conjugate.
    /// Accuracy: exact: the imaginary part's sign flipped.
    #[must_use]
    pub fn conjugate(&self) -> Self {
        Self::of_complex(self.value.conjugate(self.precision()))
    }

    /// The real part, exact where the number was.
    /// Accuracy: exact: a copy, the exact rational kept.
    #[must_use]
    pub fn real_component(&self) -> Self {
        let mut number = Self::of_real(self.value.real().clone());
        number.exact.clone_from(&self.exact);
        number
    }

    /// The imaginary part, as a real number.
    /// Accuracy: exact: a copy.
    #[must_use]
    pub fn imaginary_component(&self) -> Self {
        Self::of_real(self.value.imaginary().clone())
    }

    /// The real part truncated towards zero (`int`).
    /// Accuracy: exact: MPFR's truncation at the part's own precision, which holds it.
    #[must_use]
    pub fn integer_component(&self) -> Self {
        self.exactly(
            |exact| Rational::from(truncated(exact)),
            || Self::of_real(self.value.real().truncation(self.precision())),
        )
    }

    /// The real part less its integer part, of the real part's sign
    /// (`frac`).
    /// Accuracy: exact: MPFR's fractional part at the part's own precision, which holds it.
    #[must_use]
    pub fn fractional_component(&self) -> Self {
        self.exactly(
            |exact| exact - Rational::from(truncated(exact)),
            || Self::of_real(self.value.real().fractional_part(self.precision())),
        )
    }

    /// `x - \u{230a}x\u{230b}` (`{x}`).
    /// Accuracy: correctly rounded (nearest, ties to even): the exact floor subtracted, one
    /// rounding, exact but for a real in (-1, 0), whose `1 + x` may need more bits.
    ///
    /// # Errors
    ///
    /// The floor of a complex number is not defined.
    pub fn fractional_part(&self) -> Result<Self, Error> {
        Ok(self.subtract(&self.floor()?))
    }

    /// `\u{230a}x\u{230b}`.
    /// Accuracy: exact, of the real part as the float holds it: the precision that holds it
    /// holds its floor.
    ///
    /// # Errors
    ///
    /// The floor of a complex number is not defined.
    pub fn floor(&self) -> Result<Self, Error> {
        if self.is_complex() {
            return Err(Error::mathematical(text::FLOOR_REAL));
        }
        Ok(self.floor_real())
    }

    /// `\u{2308}x\u{2309}`.
    /// Accuracy: exact, of the real part as the float holds it: the precision that holds it
    /// holds its ceiling.
    ///
    /// # Errors
    ///
    /// The ceiling of a complex number is not defined.
    pub fn ceiling(&self) -> Result<Self, Error> {
        if self.is_complex() {
            return Err(Error::mathematical(text::CEILING_REAL));
        }
        Ok(self.exactly(
            |exact| Rational::from(ceiled(exact)),
            || Self::of_real(self.value.real().ceiling(self.precision())),
        ))
    }

    /// `[x]`: the nearest integer, a half away from zero.
    /// Accuracy: exact, of the real part as the float holds it: the precision that holds it
    /// holds its nearest integer.
    ///
    /// # Errors
    ///
    /// Rounding a complex number is not defined.
    pub fn round(&self) -> Result<Self, Error> {
        if self.is_complex() {
            return Err(Error::mathematical(text::ROUND_REAL));
        }
        Ok(self.exactly(
            |exact| Rational::from(nearest(exact)),
            || Self::of_real(self.value.real().nearest_integer(self.precision())),
        ))
    }

    /// `1 \u{f7} x`, through MPC (`mpc_fr_div`); no check for zero.
    /// Accuracy: correctly rounded (nearest, ties to even), each part by MPC's quotient; no
    /// exact rational is kept.
    ///
    /// # Errors
    ///
    /// The spread of a complex number's parts is beyond the budget's
    /// moment ([`QUOTIENT_SPREAD`]); a real one is never refused.
    pub fn reciprocal(&self) -> Result<Self, Error> {
        check_reciprocal(&self.value)?;
        Ok(Self::of_complex(self.value.reciprocal(self.precision())))
    }

    /// `1 \u{f7} x` of the real part of a number known to be real: MPFR's
    /// reciprocal, which no spread bounds and which cannot fail; no check
    /// for zero, and no exact rational is kept.
    /// Accuracy: correctly rounded (nearest, ties to even).
    pub(crate) fn real_reciprocal(&self) -> Self {
        Self::of_real(self.value.real().reciprocal(self.precision()))
    }

    /// `x^y`.
    /// Accuracy: no bound: correctly rounded (nearest, ties to even), each part as
    /// `Complex::power` rounds it, or the exact rational rounded once and kept where both are
    /// exact and `y` an integer; a real `y` whose reciprocal rounds to an integer `n` is taken as
    /// `1/n`, as [`Number::root`] rounds it. A power `Complex::power` leaves unanswered, where
    /// MPC misrounds, is refused (roadmap M12.128).
    ///
    /// # Errors
    ///
    /// Zero to a negative power or to zero; an integer exponent beyond the
    /// budget; a result too small for the exponent range; the budget spent;
    /// a base or an exponent whose parts spread beyond [`ARGUMENT_SPREAD`];
    /// a turn of `w ln z` beyond [`TURN_BITS`] at the precision where the
    /// modulus lies within the range MPC computes it in; a
    /// power `Complex::power` leaves unanswered -- of a base with both parts
    /// other than zero, by an exponent that is no integer with a part of
    /// `2^18` or more, which MPC misrounds -- as an exponent too large.
    pub fn power(&self, exponent: &Self, budget: &mut Budget) -> Result<Self, Error> {
        // A real integer exponent that fits 64 bits, exact, is a power by
        // an integer, as a superscript writes it: one value however it is
        // typed, and MPC's power by an integer squares at once where its
        // general power by the float two works through the parts' spread
        // (measurement 0233, its amendment of 2027-01-01).
        // Only an exact integer that its float holds too: at a low precision
        // the float may be another integer (`20` is `16` at two bits), and
        // the power is then of the rounded exponent, as before.
        let integer = exponent
            .exact
            .as_ref()
            .filter(|exact| *exact.denominator() == 1)
            .and_then(|exact| exact.numerator().to_i64())
            .filter(|&integer| {
                exponent
                    .real()
                    .to_integer()
                    .and_then(|float| float.to_i64())
                    == Some(integer)
            });
        if !exponent.is_complex()
            && let Some(integer) = integer
        {
            return self.power_integer(integer, budget);
        }
        budget.charge(1)?;
        let limit = budget.limits().power_exponent;
        if limit > 0
            && exponent.is_integer()
            && exponent
                .absolute()
                .compare(&Self::unsigned(self.precision(), limit))
                == Ordering::Greater
        {
            return Err(exhausted(text::EXPONENT_TOO_LARGE));
        }
        if self.is_zero() && exponent.is_negative() {
            return Err(Error::mathematical(text::ZERO_NEGATIVE_POWER));
        }
        if self.is_zero() && exponent.is_zero() {
            return Err(Error::mathematical(text::ZERO_POWER_ZERO));
        }
        if !self.is_complex() && !exponent.is_complex() && !exponent.is_integer() {
            let reciprocal = exponent.real_reciprocal();
            // A root only of a degree that fits and is within the budget's
            // bound; a power of any other reciprocal is MPFR's.
            if reciprocal.is_integer()
                && let Some(degree) = reciprocal
                    .real()
                    .to_integer()
                    .and_then(|degree| degree.to_i64())
                && (limit == 0 || degree.unsigned_abs() <= limit)
            {
                return self.root(degree, budget);
            }
        }
        if let (Some(base), Some(power)) = (&self.exact, &exponent.exact)
            && *power.denominator() == 1
            && let Some(exact) = exact_power(base, power.numerator())
        {
            return Ok(self.exact_result(exact));
        }
        // A complex power is exp(y ln x): the parts of y set the angle the
        // exponential turns by, ln x being below 2^31 in size.
        if self.is_complex() || exponent.is_complex() || self.is_negative() {
            check_angle(exponent.real())?;
            check_angle(exponent.imaginary())?;
        }
        check_spread(&self.value)?;
        check_spread(&exponent.value)?;
        check_turn(&self.value, &exponent.value, self.precision())?;
        let result = answered(self.value.power(&exponent.value, self.precision()))?;
        underflow_unless(result, self.is_zero())
    }

    /// `x^n` for an integer `n` of any size: a superscript's or the
    /// rounded value of a power node. One that fits 64 bits is
    /// [`Number::power_integer`]'s, any other [`Number::power`]'s.
    /// Accuracy: correctly rounded (nearest, ties to even), as those; an exponent beyond 64
    /// bits enters [`Number::power`] rounded once to the precision, its exact rational kept.
    ///
    /// # Errors
    ///
    /// As those.
    pub fn power_integral(&self, exponent: &Integer, budget: &mut Budget) -> Result<Self, Error> {
        match exponent.to_i64() {
            Some(small) => self.power_integer(small, budget),
            None => self.power(
                &Self::of_rational(self.precision(), Rational::from(exponent)),
                budget,
            ),
        }
    }

    /// Whether its real part may be made an integer within the budget's
    /// bits.
    ///
    /// # Errors
    ///
    /// "Operand is too large", a resource limit.
    pub(crate) fn check_integer_bits(&self, budget: &Budget) -> Result<(), Error> {
        let limit = budget.limits().integer_bits;
        if limit > 0 && integer_bits(self.real()) > limit {
            return Err(exhausted(text::OPERAND_TOO_LARGE));
        }
        Ok(())
    }

    /// `x^n` for an integer `n`, as superscripts write it and `^` of an
    /// exponent that is a real integer of 64 bits.
    /// Accuracy: correctly rounded (nearest, ties to even), each part as
    /// `Complex::power_by_integer` rounds it; the exact rational rounded once
    /// and kept where `x` is exact and the power within [`EXACT_BITS`].
    ///
    /// # Errors
    ///
    /// Zero to a negative power or to zero; an exponent beyond the budget; a
    /// result too small for the exponent range; the budget spent; a power
    /// but by -1, 0, 1 and 2 of a complex number whose parts spread beyond
    /// [`ARGUMENT_SPREAD`], or, of a negative power, which MPC takes as the
    /// reciprocal of the positive power (mpc-1.3.1 `src/pow_si.c`), beyond
    /// [`QUOTIENT_SPREAD`].
    pub fn power_integer(&self, exponent: i64, budget: &mut Budget) -> Result<Self, Error> {
        budget.charge(1)?;
        let limit = budget.limits().power_exponent;
        if limit > 0 && exponent.unsigned_abs() > limit {
            return Err(exhausted(text::EXPONENT_TOO_LARGE));
        }
        if self.is_zero() && exponent < 0 {
            return Err(Error::mathematical(text::ZERO_NEGATIVE_POWER));
        }
        if self.is_zero() && exponent == 0 {
            return Err(Error::mathematical(text::ZERO_POWER_ZERO));
        }
        if let Some(base) = &self.exact
            && let Some(exact) = exact_power(base, &Integer::from(exponent))
        {
            return Ok(self.exact_result(exact));
        }
        // MPC's power by an integer takes one, the argument, its reciprocal
        // and its square at once -- by `mpc_set`, `mpc_ui_div` and `mpc_sqr`
        // (mpc-1.3.1 `src/pow_ui.c`), the square quick at every spread
        // (measurement 0233, its amendment of 2027-01-01), the reciprocal a
        // quotient bounded as one below -- and every other by its loop, which
        // the spread slows; its general power by the float two does too.
        if !matches!(exponent, -1..=2) {
            check_spread(&self.value)?;
        }
        if exponent < 0 {
            check_reciprocal(&self.value)?;
        }
        let result = Self::of_complex(self.value.power_by_integer(exponent, self.precision()));
        underflow_unless(result, self.is_zero())
    }

    /// The `n`-th root; a negative `n` the root of the reciprocal. A real
    /// that is not negative, or of an odd degree, has a real root; a square
    /// root of a negative real is exactly imaginary; any other is the
    /// principal complex root.
    /// Accuracy: no bound: correctly rounded (nearest, ties to even) for a positive degree below
    /// 2^32 of a real and for every square root; else of the reciprocal, or of the exponent `1/n`,
    /// first rounded once: two roundings, of which no ulp bound is stated.
    ///
    /// # Errors
    ///
    /// The zeroth root is undefined; a degree beyond the budget; the budget
    /// spent; a complex number whose parts spread beyond
    /// [`ARGUMENT_SPREAD`], and for a negative degree its reciprocal's
    /// beyond [`QUOTIENT_SPREAD`].
    pub fn root(&self, degree: i64, budget: &mut Budget) -> Result<Self, Error> {
        budget.charge(1)?;
        let limit = budget.limits().power_exponent;
        if limit > 0 && degree.unsigned_abs() > limit {
            return Err(exhausted(text::ROOT_TOO_LARGE));
        }
        if degree == 0 {
            return Err(Error::mathematical(text::ZEROTH_ROOT));
        }
        let precision = self.precision();
        let order = degree.unsigned_abs();
        let rational_root = self
            .exact
            .as_ref()
            .and_then(|exact| exact_root(exact, order))
            .filter(|root| degree > 0 || !root.is_zero());
        if let Some(root) = rational_root {
            let root = if degree < 0 { root.reciprocal() } else { root };
            return Ok(Self::of_rational(precision, root));
        }
        check_spread(&self.value)?;
        let radicand = if degree < 0 {
            check_reciprocal(&self.value)?;
            self.value.reciprocal(precision)
        } else {
            self.value.clone()
        };
        let odd = order % 2 == 1;
        if !self.is_complex() && (!self.is_negative() || odd) {
            return Ok(Self::of_real(real_root(radicand.real(), order)));
        }
        if order == 2 && !self.is_complex() {
            let magnitude = -radicand.real().rounded(precision);
            return Ok(Self::of_complex(Complex::from_parts(
                Float::new(precision),
                magnitude.square_root(precision),
            )));
        }
        let reciprocal = Float::from(order).rounded(precision).reciprocal(precision);
        // The reciprocal of a degree is at most one in magnitude, far below
        // the exponents of 2^18 and more the crate leaves unanswered; one
        // left unanswered would be refused as any power is.
        answered(radicand.power_by_real(&reciprocal, precision))
    }

    /// `\u{221a}x`.
    /// Accuracy: correctly rounded (nearest, ties to even), each part: MPFR's root of a real or
    /// of a negative one's magnitude, else `Complex::power_by_real` of the exact one half.
    ///
    /// # Errors
    ///
    /// As [`Number::root`].
    pub fn square_root(&self, budget: &mut Budget) -> Result<Self, Error> {
        self.root(2, budget)
    }

    /// `ln x`, the principal branch; that of a negative real has the
    /// imaginary part +\u{3c0}, its imaginary part being the positive zero
    /// ([`Number::of_complex`]).
    /// Accuracy: correctly rounded (nearest, ties to even), each part, as
    /// `Complex::natural_logarithm` rounds it.
    ///
    /// # Errors
    ///
    /// The logarithm of zero is undefined.
    pub fn natural_logarithm(&self) -> Result<Self, Error> {
        if self.is_zero() {
            return Err(Error::mathematical(text::LOGARITHM_OF_ZERO));
        }
        Ok(Self::of_complex(
            self.value.natural_logarithm(self.precision()),
        ))
    }

    /// `x!`, which is \u{393}(x + 1) for any real but a negative integer.
    /// Accuracy: no bound: correctly rounded (nearest, ties to even): MPFR's gamma of `x + 1`,
    /// itself rounded once -- exact for an integer the precision holds, but near a pole of gamma
    /// that rounding may cost any number of digits.
    ///
    /// # Errors
    ///
    /// The factorial of a complex number or of a negative integer; an
    /// argument beyond the budget; the budget spent.
    pub fn factorial(&self, budget: &mut Budget) -> Result<Self, Error> {
        budget.charge(1)?;
        let precision = self.precision();
        if self.is_zero() {
            return Ok(Self::integer(precision, 1));
        }
        if self.is_complex() {
            return Err(Error::mathematical(text::FACTORIAL_COMPLEX));
        }
        if self.is_negative() && self.is_integer() {
            return Err(Error::mathematical(text::FACTORIAL_NEGATIVE));
        }
        self.check_magnitude(budget, budget.limits().factorial, text::FACTORIAL_TOO_LARGE)?;
        let natural = self
            .exact
            .as_ref()
            .filter(|exact| *exact.denominator() == 1)
            .and_then(|exact| exact.numerator().to_u32())
            .filter(|natural| {
                u64::from(*natural).saturating_mul(u64::from(natural.bit_width()))
                    <= u64::from(EXACT_BITS)
            })
            .and_then(Integer::factorial);
        if let Some(factorial) = natural {
            return Ok(Self::of_rational(precision, Rational::from(factorial)));
        }
        let argument = self.value.real().sum(&Float::from(1), precision);
        let result = Self::of_real(argument.gamma(precision));
        underflow_unless(result, false)
    }

    /// Whether `|x|` is within `limit`, if there is one (upstream's
    /// `check_abs_limit`).
    fn check_magnitude(
        &self,
        budget: &mut Budget,
        limit: u64,
        message: Message,
    ) -> Result<(), Error> {
        budget.charge(1)?;
        if limit > 0
            && !self.is_complex()
            && self
                .absolute()
                .compare(&Self::unsigned(self.precision(), limit))
                == Ordering::Greater
        {
            return Err(exhausted(message));
        }
        Ok(())
    }

    /// `x + y`, exact where both are.
    /// Accuracy: correctly rounded (nearest, ties to even), each part by MPC; where both are
    /// exact, the exact rational is kept and rounded once.
    #[must_use]
    pub fn add(&self, other: &Self) -> Self {
        if let (Some(left), Some(right)) = (&self.exact, &other.exact) {
            return self.exact_result(left + right);
        }
        Self::of_complex(self.value.sum(&other.value, self.precision()))
    }

    /// `x - y`, exact where both are.
    /// Accuracy: correctly rounded (nearest, ties to even), each part by MPC; where both are
    /// exact, the exact rational is kept and rounded once.
    #[must_use]
    pub fn subtract(&self, other: &Self) -> Self {
        if let (Some(left), Some(right)) = (&self.exact, &other.exact) {
            return self.exact_result(left - right);
        }
        Self::of_complex(self.value.difference(&other.value, self.precision()))
    }

    /// `x \u{d7} y`, exact where both are.
    /// Accuracy: correctly rounded (nearest, ties to even), each part by MPC; where both are
    /// exact, the exact rational is kept and rounded once.
    #[must_use]
    pub fn multiply(&self, other: &Self) -> Self {
        if let (Some(left), Some(right)) = (&self.exact, &other.exact) {
            return self.exact_result(left * right);
        }
        Self::of_complex(self.value.product(&other.value, self.precision()))
    }

    /// `x \u{d7} n` for an integer `n`, exact where `x` is.
    /// Accuracy: correctly rounded (nearest, ties to even), each part by MPC; where `x` is
    /// exact, the exact rational is kept and rounded once.
    #[must_use]
    pub fn multiply_integer(&self, factor: i64) -> Self {
        if let Some(exact) = &self.exact {
            return self.exact_result(exact * Rational::from(factor));
        }
        Self::of_complex(self.value.product_by_integer(factor, self.precision()))
    }

    /// `x \u{f7} y`, exact where both are.
    /// Accuracy: correctly rounded (nearest, ties to even), each part by MPC; where both are
    /// exact, the exact rational is kept and rounded once.
    ///
    /// # Errors
    ///
    /// A division by zero is undefined; the operands' parts spread beyond
    /// the budget's moment ([`QUOTIENT_SPREAD`]); the result is too small
    /// for the exponent range.
    pub fn divide(&self, other: &Self) -> Result<Self, Error> {
        if other.is_zero() {
            return Err(Error::mathematical(text::DIVISION_BY_ZERO));
        }
        underflow_unless(self.quotient(other)?, self.is_zero())
    }

    /// `x \u{f7} y` for a `y` known not to be zero.
    /// Accuracy: correctly rounded (nearest, ties to even), each part by MPC; where both are
    /// exact, the exact rational is kept and rounded once.
    ///
    /// # Errors
    ///
    /// The operands' parts spread beyond [`QUOTIENT_SPREAD`].
    pub(crate) fn quotient(&self, other: &Self) -> Result<Self, Error> {
        if let (Some(left), Some(right)) = (&self.exact, &other.exact) {
            return Ok(self.exact_result(left / right));
        }
        check_quotient(&self.value, &other.value)?;
        Ok(Self::of_complex(
            self.value.quotient(&other.value, self.precision()),
        ))
    }

    /// `x \u{f7} y` for the real part `y` of a number known not to be zero:
    /// its imaginary part is not read, so MPC divides part by part, at
    /// once, and no spread bounds it.
    /// Accuracy: correctly rounded (nearest, ties to even), each part by MPC; where both are
    /// exact, the exact rational is kept and rounded once.
    pub(crate) fn quotient_by_real(&self, divisor: &Self) -> Self {
        if let (Some(left), Some(right)) = (&self.exact, &divisor.exact) {
            return self.exact_result(left / right);
        }
        let real = Complex::from_real(divisor.real().clone());
        Self::of_complex(self.value.quotient(&real, self.precision()))
    }

    /// `x \u{f7} n` for an `n` known not to be zero.
    /// Accuracy: within 4 ulp: as [`Number::quotient`], correctly rounded, but where `x` is not
    /// exact and the precision does not hold `n`, of `n` first rounded once -- two roundings,
    /// each by a relative error below 2^-precision, which is 4 ulp at one bit of precision and
    /// below 2.7 from two bits on.
    pub(crate) fn quotient_integer(&self, divisor: i64) -> Self {
        self.quotient_by_real(&Self::integer(self.precision(), divisor))
    }

    /// The floor of the real part, which every real has.
    /// Accuracy: exact, of the real part as the float holds it: the precision that holds it
    /// holds its floor.
    pub(crate) fn floor_real(&self) -> Self {
        self.exactly(
            |exact| Rational::from(floored(exact)),
            || Self::of_real(self.value.real().floor(self.precision())),
        )
    }

    /// `x \u{f7} n` for an integer `n`.
    /// Accuracy: within 4 ulp: as [`Number::divide`], correctly rounded, but where `x` is not exact
    /// and the precision does not hold `n`, of `n` first rounded once -- two roundings, each by a
    /// relative error below 2^-precision, which is 4 ulp at one bit of precision and below 2.7 from
    /// two bits on.
    ///
    /// # Errors
    ///
    /// A division by zero is undefined.
    pub fn divide_integer(&self, divisor: i64) -> Result<Self, Error> {
        self.divide(&Self::integer(self.precision(), divisor))
    }

    /// `x mod y`, the floored modulo: the result has the sign of `y`.
    /// Accuracy: no bound: correctly rounded (nearest, ties to even) in each step -- `q y`, `x - q
    /// y` and the sign's correction, `q` the floor of the rounded quotient -- exact for integers
    /// below 2^(precision - 1); beyond, `q` may be off and the remainder wrong in every digit.
    ///
    /// # Errors
    ///
    /// The modulo of a complex number, and by zero, are undefined.
    pub fn modulus(&self, other: &Self) -> Result<Self, Error> {
        if self.is_complex() || other.is_complex() {
            return Err(Error::mathematical(text::MODULUS_REAL));
        }
        if other.is_zero() {
            return Err(Error::mathematical(text::DIVISION_BY_ZERO));
        }
        let quotient = self.quotient_by_real(other).floor_real();
        let mut remainder = self.subtract(&quotient.multiply(other));
        let zero = Self::integer(self.precision(), 0);
        let other_sign = other.compare(&zero);
        let remainder_sign = remainder.compare(&zero);
        if (other_sign == Ordering::Less && remainder_sign == Ordering::Greater)
            || (other_sign == Ordering::Greater && remainder_sign == Ordering::Less)
        {
            remainder = remainder.add(other);
        }
        Ok(remainder)
    }
}

/// A rational's integer part, towards zero.
fn truncated(value: &Rational) -> Integer {
    value.numerator() / value.denominator()
}

/// The greatest integer not above a rational.
fn floored(value: &Rational) -> Integer {
    let integer = truncated(value);
    if value.numerator().is_negative() && *value.denominator() != 1 {
        integer - &Integer::from(1)
    } else {
        integer
    }
}

/// The least integer not below a rational.
fn ceiled(value: &Rational) -> Integer {
    let integer = truncated(value);
    if !value.numerator().is_negative() && *value.denominator() != 1 {
        integer + &Integer::from(1)
    } else {
        integer
    }
}

/// The integer nearest a rational, a half away from zero as MPFR's
/// `mpfr_round`: `\u{230a}(2|p| + q) \u{f7} 2q\u{230b}`, signed.
fn nearest(value: &Rational) -> Integer {
    let two = Integer::from(2);
    let doubled = value.numerator().clone().absolute() * &two + value.denominator();
    let magnitude = &doubled / &(value.denominator() * &two);
    if value.numerator().is_negative() {
        -magnitude
    } else {
        magnitude
    }
}

/// The real `order`-th root of a rational where it is a rational too: the
/// roots of its numerator and denominator, each raised back to be sure; a
/// negative rational's for an odd order only.
fn exact_root(value: &Rational, order: u64) -> Option<Rational> {
    let order = u32::try_from(order).ok()?;
    let negative = value.numerator().is_negative();
    if negative && order % 2 == 0 {
        return None;
    }
    let numerator = integer_root(&value.numerator().clone().absolute(), order)?;
    let denominator = integer_root(value.denominator(), order)?;
    let root = Rational::fraction(numerator, denominator);
    Some(if negative { -root } else { root })
}

/// The `order`-th root of a natural number where it is an integer: the
/// nearest integer to a float that holds every bit of the root, raised
/// back. A number of fewer bits than the order has the root 0 or 1 alone,
/// which is found without a power of that order.
fn integer_root(value: &Integer, order: u32) -> Option<Integer> {
    if value.significant_bits() < u64::from(order) {
        return (*value <= 1).then(|| value.clone());
    }
    let precision = u32::try_from(value.significant_bits() / u64::from(order) + 64).ok()?;
    let candidate = Float::with_integer(precision, value)
        .root(order, precision)
        .to_integer()?;
    (candidate.power(order).as_ref() == Some(value)).then_some(candidate)
}

/// `base^exponent` exactly, if the result stays within [`EXACT_BITS`]. Zero
/// never comes with an exponent that is not positive: both callers refuse
/// zero to such a power before they ask.
fn exact_power(base: &Rational, exponent: &Integer) -> Option<Rational> {
    let order = exponent.clone().absolute().to_u32()?;
    let size = base
        .numerator()
        .significant_bits()
        .saturating_add(base.denominator().significant_bits());
    if size.saturating_mul(u64::from(order)) > u64::from(EXACT_BITS) {
        return None;
    }
    let power = base.power(order)?;
    if exponent.is_negative() {
        Some(power.reciprocal())
    } else {
        Some(power)
    }
}

/// The real `order`-th root of a real, of the radicand's sign.
fn real_root(radicand: &Float, order: u64) -> Float {
    let precision = radicand.precision();
    if let Ok(small) = u32::try_from(order) {
        return radicand.root(small, precision);
    }
    let reciprocal = Float::from(order).rounded(precision).reciprocal(precision);
    let magnitude = radicand.absolute(precision).power(&reciprocal, precision);
    if radicand.is_sign_negative() {
        -magnitude
    } else {
        magnitude
    }
}

/// The result, unless it is zero where the operands said it could not be:
/// upstream's MPFR underflow flag. `zero_allowed` says the operands can
/// make zero.
fn underflow_unless(result: Number, zero_allowed: bool) -> Result<Number, Error> {
    if !zero_allowed && result.is_zero() {
        return Err(Error::mathematical(text::UNDERFLOW));
    }
    result.checked()
}

/// A stream of uniform random numbers for `rand`: the workspace's one
/// seeded generator, `atomos_syscall_process::random::Seeded` (§5d rule
/// 28), seeded from the kernel's randomness, never from the clock
/// (upstream seeded GLib's generator with the microsecond, 13 #19).
#[derive(Debug, Clone)]
pub struct RandomStream {
    stream: Seeded,
}

impl RandomStream {
    /// A stream seeded from the kernel's randomness
    /// (`atomos_syscall_process::random`): 64 bits, the generator's whole
    /// state. A stream for `rand` guards nothing, so no cryptographic
    /// generator is asked (decision 0074).
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    pub fn from_system() -> Result<Self, atomos_syscall_process::Errno> {
        let mut seed = [0_u8; 8];
        atomos_syscall_process::random::fill(&mut seed)?;
        Ok(Self::seeded(u64::from_ne_bytes(seed)))
    }

    /// A stream of a fixed seed, which repeats: for tests.
    #[must_use]
    pub const fn seeded(seed: u64) -> Self {
        Self {
            stream: Seeded::new(seed),
        }
    }

    /// The next number of `[0, 1)`, of 53 random bits.
    pub fn next_unit(&mut self) -> f64 {
        self.stream.unit()
    }
}
