// SPDX-License-Identifier: GPL-3.0-or-later
//
// From rug 1.28.1 (src/float/big.rs),
// by Trevor Spiteri, under the LGPL-3.0-or-later, conveyed under the
// GPL-3.0-or-later as section 7 of the GPL lets; the notice is in this
// crate's ATTRIBUTION.md; changed for atomos as decision 0131 records.

//! Binary floating-point numbers of any precision, MPFR's `mpfr_t`.
//!
//! A float has a precision of its own, in bits, and every operation says
//! the precision of its result: the result is the exact one rounded once,
//! to the nearest and ties to even (`MPFR_RNDN`), as MPFR rounds. A
//! primitive number is made a float exactly by `From`, at the least
//! precision that holds every value of its type, and rounded to a
//! precision by [`Float::rounded`]: since MPFR rounds every function
//! correctly, an operation with such an exact operand is the one MPFR's
//! functions of an integer operand (`mpfr_add_ui` and its kin) give, bit
//! for bit, which the tests hold -- with one exception, the sign of a zero
//! result made with a zero integer. MPFR takes a zero integer as having no
//! sign, and `From` makes it +0: `mpfr_add_ui(-0, 0)` is -0 where
//! `-0 + +0` is +0, and `mpfr_ui_sub(0, +0)` is -0 where `+0 - +0` is +0,
//! both rounding to the nearest. Every other result, zero or not, is the
//! same.

use std::cmp::Ordering;
use std::ffi::CString;
use std::fmt;
use std::ops::Neg;

use crate::error::Error;
use crate::raw::{self, FloatFunction, FloatOperation, FloatProperty, FloatValue};
use crate::{Float, Integer, Rational};

impl Float {
    /// Positive zero of `precision` bits; a precision below one is one,
    /// MPFR's least.
    #[must_use]
    pub fn new(precision: u32) -> Self {
        Self::made(precision, FloatValue::Unsigned(0))
    }

    /// The float of `precision` bits nearest to a value.
    fn made(precision: u32, value: FloatValue<'_>) -> Self {
        let mut float = Self::not_a_number(precision);
        raw::float_set(&mut float, value);
        float
    }

    /// The integer, to the nearest of `precision` bits.
    #[must_use]
    pub fn with_integer(precision: u32, value: &Integer) -> Self {
        Self::made(precision, FloatValue::Integer(value))
    }

    /// The fraction, to the nearest of `precision` bits.
    #[must_use]
    pub fn with_rational(precision: u32, value: &Rational) -> Self {
        Self::made(precision, FloatValue::Rational(value))
    }

    /// \u{3c0}, to the nearest of `precision` bits.
    #[must_use]
    pub fn pi(precision: u32) -> Self {
        Self::made(precision, FloatValue::Pi)
    }

    /// `2^exponent`, exact at any precision but beyond MPFR's exponent
    /// range, where it is an infinity or zero.
    #[must_use]
    pub fn power_of_two(precision: u32, exponent: i64) -> Self {
        Self::made(precision, FloatValue::PowerOfTwo(exponent))
    }

    /// Positive infinity.
    #[must_use]
    pub fn infinity(precision: u32) -> Self {
        let mut float = Self::not_a_number(precision);
        raw::float_set_infinity(&mut float, false);
        float
    }

    /// NaN, "not a number".
    #[must_use]
    pub fn nan(precision: u32) -> Self {
        let mut float = Self::not_a_number(precision);
        raw::float_set_not_a_number(&mut float);
        float
    }

    /// The float a hexadecimal text writes, to the nearest of `precision`
    /// bits: what [`Float::to_hexadecimal`] writes, which reads back
    /// exactly at the precision it was written at. The text is an optional
    /// sign, then `@inf@` or `@nan@` of either case, or hexadecimal digits
    /// with an optional point among them and an optional exponent of
    /// sixteen, `@` and a decimal integer.
    ///
    /// # Errors
    ///
    /// The text is no such number.
    pub fn read(text: &str, precision: u32) -> Result<Self, Error> {
        if !is_in_the_hexadecimal_alphabet(text) {
            return Err(Error::Float);
        }
        let written = CString::new(text).map_err(|_| Error::Float)?;
        let mut float = Self::not_a_number(precision);
        if raw::float_read_hexadecimal(&mut float, &written) {
            Ok(float)
        } else {
            Err(Error::Float)
        }
    }

    /// The text [`Float::read`] reads back to exactly this float at its
    /// precision: `0` or `-0`, `@Inf@` or `-@Inf@`, `@NaN@`, or the
    /// hexadecimal digits MPFR writes with the point after the first and
    /// the exponent of sixteen after `@`: `-1.8@1` is -24.
    #[must_use]
    pub fn to_hexadecimal(&self) -> String {
        let negative = self.is_sign_negative();
        if self.is_nan() {
            return "@NaN@".to_owned();
        }
        let sign = if negative { "-" } else { "" };
        if self.is_zero() {
            return format!("{sign}0");
        }
        if !self.is_finite() {
            return format!("{sign}@Inf@");
        }
        let (digits, exponent) = raw::float_hexadecimal_digits(self);
        let magnitude = digits.trim_start_matches('-');
        let (first, rest) = magnitude.split_at(1);
        let point = if rest.is_empty() { "" } else { "." };
        format!("{sign}{first}{point}{rest}@{}", exponent - 1)
    }

    /// The same value rounded to the nearest of `precision` bits.
    #[must_use]
    pub fn rounded(&self, precision: u32) -> Self {
        Self::made(precision, FloatValue::Float(self))
    }

    /// Whether it is zero, of either sign.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        raw::float_is(self, FloatProperty::Zero)
    }

    /// Whether it is neither an infinity nor NaN.
    #[must_use]
    pub fn is_finite(&self) -> bool {
        raw::float_is(self, FloatProperty::Finite)
    }

    /// Whether it is NaN.
    #[must_use]
    pub fn is_nan(&self) -> bool {
        raw::float_is(self, FloatProperty::NotANumber)
    }

    /// Whether it is an integer: finite, with no fraction.
    #[must_use]
    pub fn is_integer(&self) -> bool {
        raw::float_is(self, FloatProperty::Integer)
    }

    /// Whether its sign bit is set: below zero, negative zero or a negative
    /// infinity, and a NaN of that bit.
    #[must_use]
    pub fn is_sign_negative(&self) -> bool {
        raw::float_is(self, FloatProperty::SignBit)
    }

    /// Its order to zero; none for NaN. Both zeros are equal to zero.
    #[must_use]
    pub fn sign(&self) -> Option<Ordering> {
        if self.is_nan() {
            None
        } else if self.is_zero() {
            Some(Ordering::Equal)
        } else if self.is_sign_negative() {
            Some(Ordering::Less)
        } else {
            Some(Ordering::Greater)
        }
    }

    /// The exponent `e` of `m * 2^e` with `m` in `[1/2, 1)`, of a float that
    /// is neither zero, nor an infinity, nor NaN.
    #[must_use]
    pub fn exponent(&self) -> Option<i64> {
        raw::float_exponent(self)
    }

    /// The nearest double; beyond its range an infinity or zero.
    #[must_use]
    pub fn to_f64(&self) -> f64 {
        raw::float_to_double(self)
    }

    /// The nearest single-precision float; beyond its range an infinity or
    /// zero.
    #[must_use]
    pub fn to_f32(&self) -> f32 {
        raw::float_to_single(self)
    }

    /// The nearest integer, a half to the even one; none for an infinity or
    /// NaN.
    #[must_use]
    pub fn to_integer(&self) -> Option<Integer> {
        if !self.is_finite() {
            return None;
        }
        let mut integer = Integer::new();
        raw::float_to_integer(&mut integer, self);
        Some(integer)
    }

    /// The greatest `u32` not above it, saturated: zero below zero and
    /// `u32::MAX` above it; none for NaN.
    #[must_use]
    pub fn floor_to_u32(&self) -> Option<u32> {
        if self.is_nan() {
            return None;
        }
        Some(u32::try_from(raw::float_floor_to_unsigned(self)).unwrap_or(u32::MAX))
    }

    /// A function of it, to the nearest of `precision` bits.
    fn applied(&self, function: FloatFunction, precision: u32) -> Self {
        let mut result = Self::not_a_number(precision);
        raw::float_apply(&mut result, function, self);
        result
    }

    /// `|x|`.
    #[must_use]
    pub fn absolute(&self, precision: u32) -> Self {
        self.applied(FloatFunction::Absolute, precision)
    }

    /// `\u{221a}x`; NaN below zero.
    #[must_use]
    pub fn square_root(&self, precision: u32) -> Self {
        self.applied(FloatFunction::SquareRoot, precision)
    }

    /// The real `degree`-th root, of the radicand's sign for an odd degree;
    /// NaN of a negative radicand for an even one, and for degree zero.
    #[must_use]
    pub fn root(&self, degree: u32, precision: u32) -> Self {
        let mut result = Self::not_a_number(precision);
        raw::float_root(&mut result, self, degree);
        result
    }

    /// `e^x`.
    #[must_use]
    pub fn exponential(&self, precision: u32) -> Self {
        self.applied(FloatFunction::Exponential, precision)
    }

    /// `ln x`; NaN below zero, negative infinity at zero.
    #[must_use]
    pub fn natural_logarithm(&self, precision: u32) -> Self {
        self.applied(FloatFunction::NaturalLogarithm, precision)
    }

    /// `log\u{2082} x`.
    #[must_use]
    pub fn binary_logarithm(&self, precision: u32) -> Self {
        self.applied(FloatFunction::BinaryLogarithm, precision)
    }

    /// `\u{393}(x)`; NaN at a negative integer.
    #[must_use]
    pub fn gamma(&self, precision: u32) -> Self {
        self.applied(FloatFunction::Gamma, precision)
    }

    /// `ln |\u{393}(x)|`; positive infinity at a pole.
    #[must_use]
    pub fn logarithm_of_absolute_gamma(&self, precision: u32) -> Self {
        let mut result = Self::not_a_number(precision);
        raw::float_logarithm_of_absolute_gamma(&mut result, self);
        result
    }

    /// The greatest integer not above it.
    #[must_use]
    pub fn floor(&self, precision: u32) -> Self {
        self.applied(FloatFunction::Floor, precision)
    }

    /// The least integer not below it.
    #[must_use]
    pub fn ceiling(&self, precision: u32) -> Self {
        self.applied(FloatFunction::Ceiling, precision)
    }

    /// The nearest integer, a half away from zero.
    #[must_use]
    pub fn nearest_integer(&self, precision: u32) -> Self {
        self.applied(FloatFunction::NearestInteger, precision)
    }

    /// The integer part, toward zero.
    #[must_use]
    pub fn truncation(&self, precision: u32) -> Self {
        self.applied(FloatFunction::Truncation, precision)
    }

    /// What is left of it after its integer part, of its sign.
    #[must_use]
    pub fn fractional_part(&self, precision: u32) -> Self {
        self.applied(FloatFunction::FractionalPart, precision)
    }

    /// An operation with another float, to the nearest of `precision` bits.
    fn combined(&self, operation: FloatOperation, other: &Self, precision: u32) -> Self {
        let mut result = Self::not_a_number(precision);
        raw::float_combine(&mut result, self, operation, other);
        result
    }

    /// `x + y`.
    #[must_use]
    pub fn sum(&self, other: &Self, precision: u32) -> Self {
        self.combined(FloatOperation::Sum, other, precision)
    }

    /// `x - y`.
    #[must_use]
    pub fn difference(&self, other: &Self, precision: u32) -> Self {
        self.combined(FloatOperation::Difference, other, precision)
    }

    /// `x \u{d7} y`.
    #[must_use]
    pub fn product(&self, other: &Self, precision: u32) -> Self {
        self.combined(FloatOperation::Product, other, precision)
    }

    /// `x \u{f7} y`; an infinity or NaN for a zero `y`.
    #[must_use]
    pub fn quotient(&self, other: &Self, precision: u32) -> Self {
        self.combined(FloatOperation::Quotient, other, precision)
    }

    /// `1 \u{f7} x`.
    #[must_use]
    pub fn reciprocal(&self, precision: u32) -> Self {
        Self::from(1u32).quotient(self, precision)
    }

    /// `x^y`, as ISO C's `pow` treats the special values.
    #[must_use]
    pub fn power(&self, exponent: &Self, precision: u32) -> Self {
        self.combined(FloatOperation::Power, exponent, precision)
    }

    /// `x^n` for an integer `n`.
    #[must_use]
    pub fn power_by_integer(&self, exponent: i64, precision: u32) -> Self {
        let mut result = Self::not_a_number(precision);
        raw::float_power_of_integer(&mut result, self, exponent);
        result
    }

    /// `x \u{d7} 2^exponent`: exact at the float's own precision, but
    /// beyond MPFR's exponent range.
    #[must_use]
    pub fn scaled_by_power_of_two(&self, exponent: i64, precision: u32) -> Self {
        let mut result = Self::not_a_number(precision);
        raw::float_scale(&mut result, self, exponent);
        result
    }
}

/// Whether a text is of the alphabet [`Float::read`] reads, before MPFR
/// reads its form: hexadecimal digits, the point, `@` and the signs, or a
/// special value of either case, so that no other form of
/// `mpfr_strtofr`'s -- a `0x` prefix, a binary exponent after `p`, white
/// space, `inf` or `nan` without the `@`, the locale's decimal comma -- is
/// taken.
fn is_in_the_hexadecimal_alphabet(text: &str) -> bool {
    let unsigned = text.strip_prefix(['+', '-']).unwrap_or(text);
    unsigned.eq_ignore_ascii_case("@inf@")
        || unsigned.eq_ignore_ascii_case("@nan@")
        || text
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || matches!(byte, b'.' | b'@' | b'+' | b'-'))
}

impl fmt::Debug for Float {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hexadecimal())
    }
}

impl PartialEq for Float {
    fn eq(&self, other: &Self) -> bool {
        self.partial_cmp(other) == Some(Ordering::Equal)
    }
}

impl PartialOrd for Float {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        raw::float_compare(self, other)
    }
}

impl Neg for Float {
    type Output = Self;

    /// `-x`, exact at its own precision.
    fn neg(mut self) -> Self {
        raw::float_negate(&mut self);
        self
    }
}

impl From<i64> for Float {
    /// Exactly, at 64 bits.
    fn from(value: i64) -> Self {
        Self::made(64, FloatValue::Signed(value))
    }
}

impl From<i32> for Float {
    /// Exactly, at 32 bits.
    fn from(value: i32) -> Self {
        Self::made(32, FloatValue::Signed(i64::from(value)))
    }
}

impl From<u64> for Float {
    /// Exactly, at 64 bits.
    fn from(value: u64) -> Self {
        Self::made(64, FloatValue::Unsigned(value))
    }
}

impl From<u32> for Float {
    /// Exactly, at 32 bits.
    fn from(value: u32) -> Self {
        Self::made(32, FloatValue::Unsigned(u64::from(value)))
    }
}

impl From<f64> for Float {
    /// Exactly, at 53 bits, an infinity or NaN as it is.
    fn from(value: f64) -> Self {
        Self::made(53, FloatValue::Double(value))
    }
}

impl From<f32> for Float {
    /// Exactly, at 24 bits, an infinity or NaN as it is.
    fn from(value: f32) -> Self {
        Self::made(24, FloatValue::Single(value))
    }
}
