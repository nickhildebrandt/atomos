// SPDX-License-Identifier: GPL-3.0-or-later
//
// From rug 1.28.1 (src/rational/big.rs, src/rational/arith.rs),
// by Trevor Spiteri, under the LGPL-3.0-or-later, conveyed under the
// GPL-3.0-or-later as section 7 of the GPL lets; the notice is in this
// crate's ATTRIBUTION.md; changed for atomos as decision 0131 records.

//! Exact fractions, GMP's `mpq_t`, always in their lowest terms with a
//! positive denominator: their arithmetic is the four operators, and a
//! division by zero, a zero denominator or the reciprocal of zero a panic,
//! as the primitive integers' division by zero is.

use std::cmp::Ordering;
use std::fmt;
use std::ops::{Add, AddAssign, Div, Mul, Neg, Sub};

use crate::error::Error;
use crate::raw::{self, Integer, Rational, RationalOperation};

impl Rational {
    /// Zero.
    #[must_use]
    pub fn new() -> Self {
        Self::zero()
    }

    /// `numerator / denominator`, in its lowest terms.
    ///
    /// # Panics
    ///
    /// The denominator is zero.
    #[must_use]
    pub fn fraction(numerator: impl Into<Integer>, denominator: impl Into<Integer>) -> Self {
        let denominator = denominator.into();
        assert!(
            !denominator.is_zero(),
            "a fraction's denominator is not zero"
        );
        let mut fraction = Self::zero();
        raw::rational_set_fraction(&mut fraction, &numerator.into(), &denominator);
        fraction
    }

    /// The fraction a text writes as [`Rational`]'s `Display` does: a
    /// decimal integer with an optional sign, then optionally `/` and a
    /// decimal integer other than zero; taken to its lowest terms.
    ///
    /// # Errors
    ///
    /// The text is no such fraction.
    pub fn read(text: &str) -> Result<Self, Error> {
        let (numerator, denominator) = text.split_once('/').unwrap_or((text, "1"));
        let numerator = Integer::read(numerator, 10).map_err(|_| Error::Rational)?;
        let denominator = match denominator.as_bytes().first() {
            Some(b'0'..=b'9') => Integer::read(denominator, 10).map_err(|_| Error::Rational)?,
            _ => return Err(Error::Rational),
        };
        if denominator.is_zero() {
            return Err(Error::Rational);
        }
        Ok(Self::fraction(numerator, denominator))
    }

    /// Whether it is zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.numerator().is_zero()
    }

    /// `self^exponent`; none where its numerator or its denominator could
    /// take more than [`Integer::MOST_BITS`].
    #[must_use]
    pub fn power(&self, exponent: u32) -> Option<Self> {
        raw::rational_power(self, exponent)
    }

    /// `1 / self`.
    ///
    /// # Panics
    ///
    /// It is zero.
    #[must_use]
    pub fn reciprocal(mut self) -> Self {
        assert!(!self.is_zero(), "zero has no reciprocal");
        raw::rational_invert(&mut self);
        self
    }
}

impl Default for Rational {
    fn default() -> Self {
        Self::zero()
    }
}

impl fmt::Display for Rational {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.numerator(), formatter)?;
        if *self.denominator() != 1 {
            formatter.write_str("/")?;
            fmt::Display::fmt(self.denominator(), formatter)?;
        }
        Ok(())
    }
}

impl fmt::Debug for Rational {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl PartialEq for Rational {
    fn eq(&self, other: &Self) -> bool {
        raw::rational_compare(self, other) == Ordering::Equal
    }
}

impl Eq for Rational {}

impl PartialOrd for Rational {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Rational {
    fn cmp(&self, other: &Self) -> Ordering {
        raw::rational_compare(self, other)
    }
}

impl From<&Integer> for Rational {
    fn from(value: &Integer) -> Self {
        let mut rational = Self::zero();
        raw::rational_set_integer(&mut rational, value);
        rational
    }
}

impl From<Integer> for Rational {
    fn from(value: Integer) -> Self {
        Self::from(&value)
    }
}

impl From<i64> for Rational {
    fn from(value: i64) -> Self {
        Self::from(Integer::from(value))
    }
}

impl From<i32> for Rational {
    fn from(value: i32) -> Self {
        Self::from(Integer::from(value))
    }
}

impl From<u64> for Rational {
    fn from(value: u64) -> Self {
        Self::from(Integer::from(value))
    }
}

impl Neg for Rational {
    type Output = Self;

    fn neg(mut self) -> Self {
        raw::rational_negate(&mut self);
        self
    }
}

impl Neg for &Rational {
    type Output = Rational;

    fn neg(self) -> Rational {
        -self.clone()
    }
}

/// A divisor that is not zero (MP-5).
///
/// # Panics
///
/// It is zero, as a primitive integer's division panics.
fn nonzero(divisor: &Rational) -> &Rational {
    assert!(!divisor.is_zero(), "attempt to divide by zero");
    divisor
}

/// The four forms of a binary operator of rationals, each the one
/// operation of GMP's; an owned left operand is written in place. A
/// quotient's divisor is checked first.
macro_rules! rational_operator {
    ($trait:ident, $method:ident, $operation:expr, $checked:expr) => {
        impl $trait<&Rational> for &Rational {
            type Output = Rational;

            fn $method(self, right: &Rational) -> Rational {
                let mut result = Rational::zero();
                raw::rational_combine(&mut result, self, $operation, $checked(right));
                result
            }
        }

        impl $trait<&Rational> for Rational {
            type Output = Rational;

            fn $method(mut self, right: &Rational) -> Rational {
                raw::rational_combine_in_place(&mut self, $operation, $checked(right));
                self
            }
        }

        impl $trait<Rational> for Rational {
            type Output = Rational;

            fn $method(self, right: Rational) -> Rational {
                self.$method(&right)
            }
        }

        impl $trait<Rational> for &Rational {
            type Output = Rational;

            fn $method(self, right: Rational) -> Rational {
                self.$method(&right)
            }
        }
    };
}

/// An operand any operation but a quotient takes as it is.
fn operand(operand: &Rational) -> &Rational {
    operand
}

rational_operator!(Add, add, RationalOperation::Sum, operand);
rational_operator!(Sub, sub, RationalOperation::Difference, operand);
rational_operator!(Mul, mul, RationalOperation::Product, operand);
rational_operator!(Div, div, RationalOperation::Quotient, nonzero);

impl AddAssign<&Self> for Rational {
    fn add_assign(&mut self, right: &Self) {
        raw::rational_combine_in_place(self, RationalOperation::Sum, right);
    }
}

impl AddAssign for Rational {
    fn add_assign(&mut self, right: Self) {
        *self += &right;
    }
}
