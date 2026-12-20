// SPDX-License-Identifier: GPL-3.0-or-later
//
// From rug 1.28.1 (src/integer/big.rs, src/integer/arith.rs),
// by Trevor Spiteri, under the LGPL-3.0-or-later, conveyed under the
// GPL-3.0-or-later as section 7 of the GPL lets; the notice is in this
// crate's ATTRIBUTION.md; changed for atomos as decision 0131 records.

//! Integers of any size, GMP's `mpz_t`: exact, so their arithmetic is the
//! operators the primitive integers have, with the same meaning -- a
//! quotient rounded toward zero, a remainder of the dividend's sign, and a
//! division by zero a panic.

use std::cmp::Ordering;
use std::ffi::CString;
use std::fmt;
use std::ops::{Add, BitAnd, BitOr, BitXor, Div, Mul, Neg, Rem, Shl, Sub};

use crate::error::Error;
use crate::raw::{self, Integer, IntegerOperation};

/// The radices a text of an integer is read and written in: those whose
/// digits are `0`-`9` and `a`-`z`, as the primitive integers'
/// `from_str_radix` takes them.
const RADICES: std::ops::RangeInclusive<u32> = 2..=36;

/// The radix as GMP takes it.
///
/// # Panics
///
/// The radix is outside 2 to 36, as `u32::from_str_radix` panics.
fn radix_of(radix: u32) -> u8 {
    assert!(
        RADICES.contains(&radix),
        "a radix is within 2 to 36, not {radix}"
    );
    u8::try_from(radix).unwrap_or(10)
}

impl Integer {
    /// Zero.
    #[must_use]
    pub fn new() -> Self {
        Self::zero()
    }

    /// The integer a text writes in `radix`: an optional `+` or `-` and at
    /// least one digit of the radix, of either case, and nothing else.
    ///
    /// # Errors
    ///
    /// The text is no integer of the radix.
    ///
    /// # Panics
    ///
    /// The radix is outside 2 to 36.
    pub fn read(text: &str, radix: u32) -> Result<Self, Error> {
        let malformed = Error::Integer { radix };
        let gmp_radix = radix_of(radix);
        // GMP reads a `-` but no `+`, and skips white space: one `+` is
        // taken off and nothing but letters and digits is let through.
        let digits = text.strip_prefix('+').unwrap_or(text);
        let magnitude = if digits.len() < text.len() {
            digits
        } else {
            digits.strip_prefix('-').unwrap_or(digits)
        };
        if !magnitude.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            return Err(malformed);
        }
        let written = CString::new(digits).map_err(|_| malformed)?;
        let mut integer = Self::zero();
        if raw::integer_read(&mut integer, &written, gmp_radix) {
            Ok(integer)
        } else {
            Err(malformed)
        }
    }

    /// The digits in `radix`, lowercase, after a `-` where it is negative.
    ///
    /// # Panics
    ///
    /// The radix is outside 2 to 36.
    #[must_use]
    pub fn to_string_radix(&self, radix: u32) -> String {
        raw::integer_text(self, radix_of(radix))
    }

    /// The bits the magnitude takes; none for zero.
    #[must_use]
    pub fn significant_bits(&self) -> u64 {
        if self.is_zero() {
            return 0;
        }
        u64::try_from(raw::integer_digits(self, 2)).unwrap_or(u64::MAX)
    }

    /// Whether it is zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.signed_size() == 0
    }

    /// Whether it is below zero.
    #[must_use]
    pub fn is_negative(&self) -> bool {
        self.signed_size() < 0
    }

    /// Its order to zero (`mpz_sgn`).
    #[must_use]
    pub fn sign(&self) -> Ordering {
        self.signed_size().cmp(&0)
    }

    /// The value, if it fits an `i64`.
    #[must_use]
    pub fn to_i64(&self) -> Option<i64> {
        raw::integer_to_signed(self)
    }

    /// The value, if it fits a `u64`.
    #[must_use]
    pub fn to_u64(&self) -> Option<u64> {
        raw::integer_to_unsigned(self)
    }

    /// The value, if it fits a `u32`.
    #[must_use]
    pub fn to_u32(&self) -> Option<u32> {
        self.to_u64().and_then(|value| u32::try_from(value).ok())
    }

    /// The magnitude.
    #[must_use]
    pub fn absolute(mut self) -> Self {
        raw::integer_absolute(&mut self);
        self
    }

    /// `self^exponent`.
    #[must_use]
    pub fn power(&self, exponent: u32) -> Self {
        let mut power = Self::zero();
        raw::integer_power(&mut power, self, exponent);
        power
    }

    /// `base^exponent` of two naturals.
    #[must_use]
    pub fn natural_power(base: u32, exponent: u32) -> Self {
        let mut power = Self::zero();
        raw::integer_natural_power(&mut power, base, exponent);
        power
    }

    /// The binomial coefficient of `self` over `chosen`, for a negative
    /// `self` as GMP extends it.
    #[must_use]
    pub fn binomial(&self, chosen: u32) -> Self {
        let mut coefficient = Self::zero();
        raw::integer_binomial(&mut coefficient, self, chosen);
        coefficient
    }

    /// `value!`.
    #[must_use]
    pub fn factorial(value: u32) -> Self {
        let mut factorial = Self::zero();
        raw::integer_factorial(&mut factorial, value);
        factorial
    }

    /// The greatest common divisor, never negative; that of zero and zero
    /// is zero.
    #[must_use]
    pub fn greatest_common_divisor(&self, other: &Self) -> Self {
        let mut divisor = Self::zero();
        raw::integer_combine(
            &mut divisor,
            self,
            IntegerOperation::GreatestCommonDivisor,
            other,
        );
        divisor
    }

    /// The least common multiple, never negative; zero where either is.
    #[must_use]
    pub fn least_common_multiple(&self, other: &Self) -> Self {
        let mut multiple = Self::zero();
        raw::integer_combine(
            &mut multiple,
            self,
            IntegerOperation::LeastCommonMultiple,
            other,
        );
        multiple
    }

    /// `self^exponent mod modulus`, in `[0, |modulus|)`; a negative exponent
    /// is a power of the inverse modulo `modulus`.
    ///
    /// None where the modulus is zero, or the exponent is negative and
    /// `self` has no inverse modulo `modulus`.
    #[must_use]
    pub fn power_modulo(&self, exponent: &Self, modulus: &Self) -> Option<Self> {
        if modulus.is_zero() {
            return None;
        }
        let mut result = Self::zero();
        if exponent.is_negative() {
            let mut inverse = Self::zero();
            if !raw::integer_inverse(&mut inverse, self, modulus) {
                return None;
            }
            let positive = -exponent;
            raw::integer_power_modulo(&mut result, &inverse, &positive, modulus);
        } else {
            raw::integer_power_modulo(&mut result, self, exponent, modulus);
        }
        Some(result)
    }

    /// Whether GMP's test of `rounds` Miller-Rabin rounds after its trial
    /// divisions and a Baillie-PSW test finds it prime or probably prime: a
    /// composite passes with a chance below `4^-rounds`.
    #[must_use]
    pub fn is_probably_prime(&self, rounds: u32) -> bool {
        raw::integer_primality(self, rounds) != 0
    }

    /// Divides every factor `factor` out, and says how many there were.
    ///
    /// # Panics
    ///
    /// The factor is zero, which divides nothing out.
    pub fn remove_factor(&mut self, factor: &Self) -> u64 {
        assert!(!factor.is_zero(), "no factor zero can be divided out");
        raw::integer_remove(self, factor)
    }
}

impl Default for Integer {
    fn default() -> Self {
        Self::zero()
    }
}

impl fmt::Display for Integer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_string_radix(10))
    }
}

impl fmt::Debug for Integer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl PartialEq for Integer {
    fn eq(&self, other: &Self) -> bool {
        raw::integer_compare(self, other) == Ordering::Equal
    }
}

impl Eq for Integer {}

impl PartialOrd for Integer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Integer {
    fn cmp(&self, other: &Self) -> Ordering {
        raw::integer_compare(self, other)
    }
}

impl PartialEq<i64> for Integer {
    fn eq(&self, other: &i64) -> bool {
        raw::integer_compare_signed(self, *other) == Ordering::Equal
    }
}

impl PartialOrd<i64> for Integer {
    fn partial_cmp(&self, other: &i64) -> Option<Ordering> {
        Some(raw::integer_compare_signed(self, *other))
    }
}

impl From<i64> for Integer {
    fn from(value: i64) -> Self {
        let mut integer = Self::zero();
        raw::integer_set_signed(&mut integer, value);
        integer
    }
}

impl From<i32> for Integer {
    fn from(value: i32) -> Self {
        Self::from(i64::from(value))
    }
}

impl From<u64> for Integer {
    fn from(value: u64) -> Self {
        let mut integer = Self::zero();
        raw::integer_set_unsigned(&mut integer, value);
        integer
    }
}

impl From<u32> for Integer {
    fn from(value: u32) -> Self {
        Self::from(u64::from(value))
    }
}

impl From<u128> for Integer {
    fn from(value: u128) -> Self {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the low and the high 64 bits, each taken whole"
        )]
        let words = [value as u64, (value >> 64) as u64];
        let mut integer = Self::zero();
        raw::integer_set_limbs(&mut integer, &words);
        integer
    }
}

impl Neg for Integer {
    type Output = Self;

    fn neg(mut self) -> Self {
        raw::integer_negate(&mut self);
        self
    }
}

impl Neg for &Integer {
    type Output = Integer;

    fn neg(self) -> Integer {
        -self.clone()
    }
}

impl Shl<u32> for Integer {
    type Output = Self;

    fn shl(self, bits: u32) -> Self {
        &self << bits
    }
}

impl Shl<u32> for &Integer {
    type Output = Integer;

    fn shl(self, bits: u32) -> Integer {
        let mut shifted = Integer::zero();
        raw::integer_shift_left(&mut shifted, self, bits);
        shifted
    }
}

/// The four forms of a binary operator of integers: of two values, of a
/// value and a reference, of a reference and a value and of two references,
/// each the one operation of GMP's. An owned left operand is written in
/// place.
macro_rules! integer_operator {
    ($trait:ident, $method:ident, $operation:expr) => {
        impl $trait<&Integer> for &Integer {
            type Output = Integer;

            fn $method(self, right: &Integer) -> Integer {
                let mut result = Integer::zero();
                raw::integer_combine(&mut result, self, $operation, right);
                result
            }
        }

        impl $trait<&Integer> for Integer {
            type Output = Integer;

            fn $method(mut self, right: &Integer) -> Integer {
                raw::integer_combine_in_place(&mut self, $operation, right);
                self
            }
        }

        impl $trait<Integer> for Integer {
            type Output = Integer;

            fn $method(self, right: Integer) -> Integer {
                self.$method(&right)
            }
        }

        impl $trait<Integer> for &Integer {
            type Output = Integer;

            fn $method(self, right: Integer) -> Integer {
                self.$method(&right)
            }
        }
    };
}

integer_operator!(Add, add, IntegerOperation::Sum);
integer_operator!(Sub, sub, IntegerOperation::Difference);
integer_operator!(Mul, mul, IntegerOperation::Product);
integer_operator!(BitAnd, bitand, IntegerOperation::And);
integer_operator!(BitOr, bitor, IntegerOperation::Or);
integer_operator!(BitXor, bitxor, IntegerOperation::ExclusiveOr);

/// A divisor that is not zero (MP-5).
///
/// # Panics
///
/// It is zero, as a primitive integer's division panics.
fn nonzero(divisor: &Integer) -> &Integer {
    assert!(!divisor.is_zero(), "attempt to divide by zero");
    divisor
}

impl Div<&Integer> for &Integer {
    type Output = Integer;

    fn div(self, right: &Integer) -> Integer {
        let mut quotient = Integer::zero();
        raw::integer_quotient(&mut quotient, self, nonzero(right));
        quotient
    }
}

impl Div<Integer> for Integer {
    type Output = Integer;

    fn div(self, right: Integer) -> Integer {
        &self / &right
    }
}

impl Rem<&Integer> for &Integer {
    type Output = Integer;

    fn rem(self, right: &Integer) -> Integer {
        let mut remainder = Integer::zero();
        raw::integer_remainder(&mut remainder, self, nonzero(right));
        remainder
    }
}

impl Rem<&Integer> for Integer {
    type Output = Integer;

    fn rem(self, right: &Integer) -> Integer {
        &self % right
    }
}
