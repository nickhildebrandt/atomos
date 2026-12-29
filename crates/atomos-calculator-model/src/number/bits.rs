// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/number.vala`; ported to Rust, on GMP's integers rather than
//! hexadecimal digits.
//!
//! The programming mode's operations on the bits of natural numbers and of
//! integers in a word: lib/number.vala's bitwise operators, shifts, two's
//! complement and byte swap.
//!
//! Upstream wrote both operands in hexadecimal and combined them digit by
//! digit, right to left, into as many digits as the word has -- or, for a
//! word of fewer than eight bits or none, as many as the longer operand. The
//! result is that of the integers' own operation kept to those digits, which
//! is how it is computed here, on GMP's integers.

use std::cmp::Ordering;

use atomos_gettext::Message;
use atomos_multiprecision::Integer;

use crate::budget::Budget;
use crate::error::Error;
use crate::number::Number;
use crate::text;

/// A bitwise operation of two digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operation {
    And,
    Or,
    Xor,
    Not,
}

impl Number {
    /// Whether it does not fit a word of `word_size` bits: above its largest
    /// natural number or, where it may be negative, below its smallest
    /// integer (`is_overflow`).
    #[must_use]
    pub fn is_overflow(&self, word_size: u32, may_be_negative: bool) -> bool {
        let size = word_size.clamp(1, 64);
        let precision = self.precision();
        let maximum = Self::unsigned(precision, u64::MAX >> (64 - size));
        if self.compare(&maximum) == Ordering::Greater {
            return true;
        }
        if !may_be_negative {
            return false;
        }
        let minimum = Self::integer(precision, i64::MIN >> (64 - size));
        self.compare(&minimum) == Ordering::Less
    }

    /// The hexadecimal digits of a natural number, as many as it is written
    /// with, the output bound of the budget checked.
    fn hexadecimal_digits(&self, budget: &Budget) -> Result<(Integer, usize), Error> {
        let integer = self.to_big_integer();
        let digits = if integer.is_zero() {
            1
        } else {
            usize::try_from(integer.significant_bits().div_ceil(4)).unwrap_or(usize::MAX)
        };
        budget.check_output_digits(digits)?;
        Ok((integer, digits))
    }

    /// Two naturals combined digit by digit into the word's digits
    /// (`bitwise`).
    /// Accuracy: correctly rounded (nearest, ties to even), the exact integer rounded once and
    /// kept, as [`Number::or`]; exact where the precision holds its bits.
    fn bitwise(
        &self,
        other: &Self,
        operation: Operation,
        word_size: u32,
        budget: &mut Budget,
    ) -> Result<Self, Error> {
        budget.charge(1)?;
        if word_size > 0
            && (self.is_overflow(word_size, false) || other.is_overflow(word_size, false))
        {
            return Err(Error::mathematical(text::WORD_OVERFLOW));
        }
        self.check_integer_bits(budget)?;
        other.check_integer_bits(budget)?;
        let (left, left_digits) = self.hexadecimal_digits(budget)?;
        let (right, right_digits) = other.hexadecimal_digits(budget)?;
        let word_digits = usize::try_from(word_size / 4).unwrap_or(0);
        let digits = if word_digits <= 1 {
            left_digits.max(right_digits)
        } else {
            word_digits
        };
        budget.charge(u64::try_from(digits).unwrap_or(u64::MAX))?;
        let mask =
            Integer::power_of_two(u32::try_from(digits).unwrap_or(u32::MAX).saturating_mul(4))
                - Integer::from(1);
        let combined = match operation {
            Operation::And => left & right,
            Operation::Or => left | right,
            Operation::Xor => left ^ right,
            Operation::Not => left ^ &mask,
        };
        Ok(Self::of_rational(
            self.precision(),
            (combined & mask).into(),
        ))
    }

    /// Whether both are natural numbers, else the operation's error.
    fn naturals(&self, other: &Self, message: Message, budget: &mut Budget) -> Result<(), Error> {
        budget.charge(1)?;
        if !self.is_natural() || !other.is_natural() {
            return Err(Error::mathematical(message));
        }
        Ok(())
    }

    /// The bitwise AND.
    /// Accuracy: exact: its bits are among the first operand's, which the precision holds.
    ///
    /// # Errors
    ///
    /// An operand is no natural number; the budget is spent.
    pub fn and(&self, other: &Self, budget: &mut Budget) -> Result<Self, Error> {
        self.naturals(other, text::BITWISE_AND_NATURAL, budget)?;
        self.bitwise(other, Operation::And, 0, budget)
    }

    /// The bitwise OR.
    /// Accuracy: correctly rounded (nearest, ties to even), the exact integer rounded once and
    /// kept; exact where the precision holds its bits.
    ///
    /// # Errors
    ///
    /// An operand is no natural number; the budget is spent.
    pub fn or(&self, other: &Self, budget: &mut Budget) -> Result<Self, Error> {
        self.naturals(other, text::BITWISE_OR_NATURAL, budget)?;
        self.bitwise(other, Operation::Or, 0, budget)
    }

    /// The bitwise exclusive OR.
    /// Accuracy: correctly rounded (nearest, ties to even), the exact integer rounded once and
    /// kept; exact where the precision holds its bits.
    ///
    /// # Errors
    ///
    /// An operand is no natural number; the budget is spent.
    pub fn xor(&self, other: &Self, budget: &mut Budget) -> Result<Self, Error> {
        self.naturals(other, text::BITWISE_XOR_NATURAL, budget)?;
        self.bitwise(other, Operation::Xor, 0, budget)
    }

    /// The bitwise NAND in a word.
    /// Accuracy: correctly rounded (nearest, ties to even), the inverted word rounded once and
    /// kept, the inner AND being exact; exact where the precision holds the word's bits, as
    /// from 64 bits it holds any.
    ///
    /// # Errors
    ///
    /// An operand is no natural number or does not fit the word; the budget
    /// is spent.
    pub fn nand(&self, other: &Self, word_size: u32, budget: &mut Budget) -> Result<Self, Error> {
        self.naturals(other, text::BITWISE_NAND_NATURAL, budget)?;
        self.bitwise(other, Operation::And, word_size, budget)?
            .not(word_size, budget)
    }

    /// The bitwise NOR in a word.
    /// Accuracy: no bound: correctly rounded (nearest, ties to even) in its last step, the inverted
    /// word rounded once and kept; exact where the precision holds the word's bits, as from 64 bits
    /// it holds any; below, the inner OR may round too before it is inverted.
    ///
    /// # Errors
    ///
    /// An operand is no natural number or does not fit the word; the budget
    /// is spent.
    pub(crate) fn nor(
        &self,
        other: &Self,
        word_size: u32,
        budget: &mut Budget,
    ) -> Result<Self, Error> {
        self.naturals(other, text::BITWISE_NOR_NATURAL, budget)?;
        self.bitwise(other, Operation::Or, word_size, budget)?
            .not(word_size, budget)
    }

    /// The bitwise exclusive NOR in a word.
    /// Accuracy: no bound: correctly rounded (nearest, ties to even) in its last step, the inverted
    /// word rounded once and kept; exact where the precision holds the word's bits, as from 64 bits
    /// it holds any; below, the inner exclusive OR may round too before it is inverted.
    ///
    /// # Errors
    ///
    /// An operand is no natural number or does not fit the word; the budget
    /// is spent.
    pub(crate) fn xnor(
        &self,
        other: &Self,
        word_size: u32,
        budget: &mut Budget,
    ) -> Result<Self, Error> {
        self.naturals(other, text::BITWISE_XNOR_NATURAL, budget)?;
        self.bitwise(other, Operation::Xor, word_size, budget)?
            .not(word_size, budget)
    }

    /// Every bit of the word inverted.
    /// Accuracy: correctly rounded (nearest, ties to even), the inverted word rounded once and
    /// kept; exact where the precision holds the word's bits, as from 64 bits it holds any.
    ///
    /// # Errors
    ///
    /// It is no natural number or does not fit the word; the budget is spent.
    pub fn not(&self, word_size: u32, budget: &mut Budget) -> Result<Self, Error> {
        let zero = Self::integer(self.precision(), 0);
        self.naturals(&zero, text::BITWISE_NOT_NATURAL, budget)?;
        self.bitwise(&zero, Operation::Not, word_size, budget)
    }

    /// The two's complement in a word: the inverse plus one.
    /// Accuracy: correctly rounded (nearest, ties to even), the exact integer rounded once and
    /// kept; exact where the precision holds the word's bits, as from 64 bits it holds any.
    ///
    /// # Errors
    ///
    /// It is no natural number or does not fit the word; the budget is spent.
    pub fn twos_complement(&self, word_size: u32, budget: &mut Budget) -> Result<Self, Error> {
        if !self.is_natural() {
            return Err(Error::mathematical(text::TWOS_COMPLEMENT_NATURAL));
        }
        Ok(self
            .not(word_size, budget)?
            .add(&Self::integer(self.precision(), 1)))
    }

    /// The bits of an integer of the word, as the shifts read them: the
    /// two's complement of a negative one.
    fn word_bits(&self) -> u64 {
        if self.is_negative() {
            u64::from_ne_bytes(self.to_integer().to_ne_bytes())
        } else {
            self.to_unsigned()
        }
    }

    /// The shift distance: `count mod word_size`, with the checks of
    /// `can_shift`.
    fn shift_distance(&self, count: &Self, word_size: u32) -> Result<u32, Error> {
        if !self.is_integer() || !count.is_integer() {
            return Err(Error::mathematical(text::SHIFT_INTEGER));
        }
        if word_size == 0 || self.is_overflow(word_size, true) {
            return Err(Error::mathematical(text::WORD_OVERFLOW));
        }
        let distance = count.modulus(&Self::integer(self.precision(), i64::from(word_size)))?;
        Ok(u32::try_from(distance.to_integer()).unwrap_or(0))
    }

    /// The integer shifted left within the word, a negative one kept
    /// negative where its top bit is set.
    /// Accuracy: correctly rounded (nearest, ties to even), the word's integer rounded once and
    /// kept; exact from 64 bits of precision.
    ///
    /// # Errors
    ///
    /// An operand is no integer, or it does not fit the word.
    pub fn shift_left(&self, count: &Self, word_size: u32) -> Result<Self, Error> {
        let distance = self.shift_distance(count, word_size)?;
        let mut bits = self.word_bits().checked_shl(distance).unwrap_or(0);
        if word_size < 64 {
            if self.is_negative() && bits & (1u64 << (word_size - 1)) != 0 {
                bits |= u64::MAX << word_size;
            } else {
                bits &= u64::MAX >> (64 - word_size);
            }
        }
        Ok(self.of_word_bits(bits))
    }

    /// The integer shifted right, arithmetically for a negative one.
    /// Accuracy: correctly rounded (nearest, ties to even), the word's integer rounded once and
    /// kept; exact from 64 bits of precision.
    ///
    /// # Errors
    ///
    /// An operand is no integer, or it does not fit the word.
    pub fn shift_right(&self, count: &Self, word_size: u32) -> Result<Self, Error> {
        let distance = self.shift_distance(count, word_size)?;
        if self.is_negative() {
            return Ok(Self::integer(
                self.precision(),
                self.to_integer().checked_shr(distance).unwrap_or(-1),
            ));
        }
        Ok(Self::unsigned(
            self.precision(),
            self.to_unsigned().checked_shr(distance).unwrap_or(0),
        ))
    }

    /// The integer's bits in the word shifted right, zeros shifted in.
    /// Accuracy: correctly rounded (nearest, ties to even), the word's integer rounded once and
    /// kept; exact from 64 bits of precision.
    ///
    /// # Errors
    ///
    /// An operand is no integer, or it does not fit the word.
    pub fn shift_right_unsigned(&self, count: &Self, word_size: u32) -> Result<Self, Error> {
        let distance = self.shift_distance(count, word_size)?;
        let mut bits = self.word_bits();
        if word_size < 64 && self.is_negative() {
            bits &= u64::MAX >> (64 - word_size);
        }
        Ok(Self::unsigned(
            self.precision(),
            bits.checked_shr(distance).unwrap_or(0),
        ))
    }

    /// The integer of word bits: negative where this one is.
    /// Accuracy: correctly rounded (nearest, ties to even), the word's integer rounded once;
    /// exact where the precision holds the word's bits, as from 64 bits it holds any.
    fn of_word_bits(&self, bits: u64) -> Self {
        if self.is_negative() {
            Self::integer(self.precision(), i64::from_ne_bytes(bits.to_ne_bytes()))
        } else {
            Self::unsigned(self.precision(), bits)
        }
    }

    /// The bytes of the word in the reverse order (`bswap`).
    /// Accuracy: correctly rounded (nearest, ties to even), the word's integer rounded once and
    /// kept; exact from 64 bits of precision.
    ///
    /// # Errors
    ///
    /// It is no integer, or it does not fit the word.
    pub fn swap_endianness(&self, word_size: u32) -> Result<Self, Error> {
        if !self.is_integer() {
            return Err(Error::mathematical(text::SWAP_ENDIANNESS_INTEGER));
        }
        if word_size == 0 || self.is_overflow(word_size, true) {
            return Err(Error::mathematical(text::WORD_OVERFLOW));
        }
        let mut bits = self.word_bits();
        let mut swapped = 0u64;
        for _ in 0..word_size / 8 {
            swapped = (swapped << 8) | (bits & 0xFF);
            bits >>= 8;
        }
        if !self.is_negative() {
            return Ok(Self::unsigned(self.precision(), swapped));
        }
        if word_size < 64 && swapped & (1u64 << (word_size - 1)) != 0 {
            swapped |= u64::MAX << word_size;
        }
        Ok(Self::integer(
            self.precision(),
            i64::from_ne_bytes(swapped.to_ne_bytes()),
        ))
    }
}
