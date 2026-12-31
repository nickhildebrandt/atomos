// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-30 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `crates/printf/src/fmt_fp/decimal.rs`; its items
//! documented and visible to the floating conversions alone, its names by
//! atomos's rules, its widths `u8` that `From` widens and its shifts
//! counted in `u32`, so that no cast is left but those whose range the code
//! proves.
//!
//! A floating point value held as base 10^9 digits, with its radix point,
//! exactly as the binary value it was made from: what `%e`, `%f` and `%g`
//! round and write.

use std::collections::VecDeque;

use super::{frexp, log10u};

/// How many decimal digits one digit of a [`Decimal`] holds: it counts in
/// base 10^9.
pub(super) const DIGIT_WIDTH: u8 = 9;

/// The base a [`Decimal`] counts in, 10^[`DIGIT_WIDTH`].
const DIGIT_BASE: u32 = 1_000_000_000;

/// The binary digits a [`Decimal`]'s digit takes at a time: log2(1e9) =
/// 29.9, so 29 of them fit one digit of base 10^9.
const BITS_PER_DIGIT: u8 = 29;

/// `n / d` and `n % d`, the quotient rounded towards negative infinity, so
/// that the remainder is never negative.
#[inline]
pub(super) fn divmod_floor(n: i32, d: i32) -> (i32, i32) {
    (n.div_euclid(d), n.rem_euclid(d))
}

/// How many digits a [`Decimal`] computes at most: no more (in its base)
/// than the precision asks for.
#[derive(Debug, Clone, Copy)]
pub(super) enum DigitLimit {
    /// At most this many digits in all.
    Total(usize),
    /// At most this many digits after the radix point.
    Fractional(usize),
}

/// An array of digits in base 10^9, with the offset from the first digit to
/// the least significant digit before the radix point, and the sign.
#[derive(Debug)]
pub(super) struct Decimal {
    /// The list of digits, in our base.
    pub(super) digits: VecDeque<u32>,

    /// The offset from first digit to least significant digit before the decimal.
    /// Possibly negative!
    pub(super) radix: i32,

    /// Whether our initial value was negative.
    pub(super) negative: bool,
}

impl Decimal {
    /// The exact digits of `y`, which must be finite, computed no further
    /// than `limit`.
    pub(super) fn new(y: f64, limit: DigitLimit) -> Self {
        debug_assert!(y.is_finite());
        let negative = y.is_sign_negative();

        // Break the number into exponent and and mantissa.
        // Normalise mantissa to a single leading digit, if nonzero.
        let (mut y, mut e2) = frexp(y.abs());
        if y != 0.0 {
            y *= f64::from(1_u32 << BITS_PER_DIGIT);
            e2 -= i32::from(BITS_PER_DIGIT);
        }

        // Express the mantissa as a decimal string in our base.
        let mut digits = Vec::new();
        while y != 0.0 {
            debug_assert!(y >= 0.0 && y < f64::from(DIGIT_BASE));
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "y lies in [0, 10^9), as asserted the line before: its whole part is one digit"
            )]
            let digit = y as u32;
            digits.push(digit);
            y = f64::from(DIGIT_BASE) * (y - f64::from(digit));
        }

        // Construct ourselves and apply our exponent.
        let mut decimal = Decimal {
            digits: digits.into(),
            radix: 0,
            negative,
        };
        if e2 >= 0 {
            decimal.shift_left(e2.unsigned_abs());
        } else {
            decimal.shift_right(e2.unsigned_abs(), limit);
        }
        decimal
    }

    /// Pushes a digit to the beginning, preserving the radix point.
    pub(super) fn push_front(&mut self, digit: u32) {
        self.digits.push_front(digit);
        self.radix += 1;
    }

    /// Pushes a digit to the end, preserving the radix point.
    pub(super) fn push_back(&mut self, digit: u32) {
        self.digits.push_back(digit);
    }

    /// The least significant digit.
    pub(super) fn last(&self) -> Option<u32> {
        self.digits.back().copied()
    }

    /// The most significant digit.
    pub(super) fn first(&self) -> Option<u32> {
        self.digits.front().copied()
    }

    /// Shifts left by `amount` binary digits: multiplies by 2^`amount`.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a digit below 10^9 shifted by 29 bits at most, plus a carry, leaves a remainder below \
                  10^9 and a quotient below 2^30: each fits a u32"
    )]
    pub(super) fn shift_left(&mut self, mut amount: u32) {
        while amount > 0 {
            let sh = amount.min(u32::from(BITS_PER_DIGIT));
            let mut carry: u32 = 0;
            for digit in self.digits.iter_mut().rev() {
                let nd = (u64::from(*digit) << sh) + u64::from(carry);
                *digit = (nd % u64::from(DIGIT_BASE)) as u32;
                carry = (nd / u64::from(DIGIT_BASE)) as u32;
            }
            if carry != 0 {
                self.push_front(carry);
            }
            self.trim_trailing_zeros();
            amount -= sh;
        }
    }

    /// Shifts right by `amount` binary digits -- divides by 2^`amount` --
    /// computing no more digits than `limit`.
    pub(super) fn shift_right(&mut self, mut amount: u32, limit: DigitLimit) {
        // Divide by 2^sh, moving left to right.
        // Do no more than DIGIT_WIDTH at a time because that is the largest
        // power of 2 that divides DIGIT_BASE; therefore DIGIT_BASE >> sh
        // is always exact.
        while amount > 0 {
            let sh = amount.min(u32::from(DIGIT_WIDTH));
            let mut carry: u32 = 0;
            // It is significantly faster to iterate over the two slices of the deque
            // than the deque itself.
            let (s1, s2) = self.digits.as_mut_slices();
            for digit in s1.iter_mut() {
                let remainder = *digit & ((1 << sh) - 1); // digit % 2^sh
                *digit = (*digit >> sh) + carry;
                carry = (DIGIT_BASE >> sh) * remainder;
            }
            for digit in s2.iter_mut() {
                let remainder = *digit & ((1 << sh) - 1); // digit % 2^sh
                *digit = (*digit >> sh) + carry;
                carry = (DIGIT_BASE >> sh) * remainder;
            }
            self.trim_leading_zeros();
            if carry != 0 {
                self.push_back(carry);
            }
            amount -= sh;
            // Truncate if we have computed more than we need.
            match limit {
                DigitLimit::Total(n) => {
                    self.digits.truncate(n);
                }
                DigitLimit::Fractional(n) => {
                    // The fractional digits, none where the radix lies
                    // beyond the last digit.
                    let current = usize::try_from(self.len_i32() - self.radix - 1).unwrap_or(0);
                    let to_trunc = current.saturating_sub(n);
                    self.digits
                        .truncate(self.digits.len().saturating_sub(to_trunc));
                }
            }
        }
    }

    /// The count of digits, as the `i32` the radix is reckoned in.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        reason = "a double's digits in base 10^9, with the zeros a format pads them with, number a few hundred at most"
    )]
    pub(super) fn len_i32(&self) -> i32 {
        self.digits.len() as i32
    }

    /// The exponent, base 10.
    pub(super) fn exponent(&self) -> i32 {
        let Some(first_digit) = self.first() else {
            return 0;
        };
        self.radix * i32::from(DIGIT_WIDTH) + log10u(first_digit)
    }

    /// The number of fractional digits, base 10 -- possibly negative.
    pub(super) fn fractional_digit_count(&self) -> i32 {
        i32::from(DIGIT_WIDTH) * (self.len_i32() - self.radix - 1)
    }

    // Trim leading zeros.
    fn trim_leading_zeros(&mut self) {
        while self.digits.front() == Some(&0) {
            self.digits.pop_front();
            self.radix -= 1;
        }
    }

    // Trim trailing zeros.
    fn trim_trailing_zeros(&mut self) {
        while self.digits.iter().last() == Some(&0) {
            self.digits.pop_back();
        }
    }

    /// Rounds to `desired_frac_digits` fractional digits, base 10
    /// (possibly negative), as the floating point rounding mode rounds.
    pub(super) fn round_to_fractional_digits(&mut self, desired_frac_digits: i32) {
        let frac_digit_count = self.fractional_digit_count();
        if desired_frac_digits >= frac_digit_count {
            return;
        }
        let (quot, rem) = divmod_floor(desired_frac_digits, i32::from(DIGIT_WIDTH));
        // Find the index of the last digit to keep.
        let mut last_digit_index = self.radix + 1 + quot;

        // If desired_frac_digits is small, and we are very small, then last_digit_index may be negative.
        while last_digit_index < 0 {
            self.push_front(0);
            last_digit_index += 1;
        }

        // Now we have the index of the digit - figure out how much of the digit to keep.
        // If 'rem' is 0 then we keep all of it; if 'rem' is 8 then we keep only the most
        // significant power of 10 (mod by 10**8).
        debug_assert!(i32::from(DIGIT_WIDTH) > rem);
        // The remainder lies in [0, DIGIT_WIDTH): the power is positive.
        let mod_base = 10u32.pow((i32::from(DIGIT_WIDTH) - rem).unsigned_abs());
        debug_assert!(mod_base <= DIGIT_BASE);

        let remainder_to_round = self[last_digit_index] % mod_base;
        self[last_digit_index] -= remainder_to_round;

        // Round up if necessary.
        if self.should_round_up(last_digit_index, remainder_to_round, mod_base) {
            self[last_digit_index] += mod_base;
            // Propagate carry.
            while self[last_digit_index] >= DIGIT_BASE {
                self[last_digit_index] = 0;
                last_digit_index -= 1;
                if last_digit_index < 0 {
                    self.push_front(0);
                    last_digit_index = 0;
                }
                self[last_digit_index] += 1;
            }
        }
        // The index is not negative: the loops above lifted it to 0 at least.
        self.digits
            .truncate(last_digit_index.unsigned_abs() as usize + 1);
        self.trim_trailing_zeros();
    }

    // We are about to round ourself such that digit_index is the last digit,
    // with mod_base being a power of 10 such that we round off self[digit_index] % mod_base,
    // which is given by remainder (that is, remainder = self[digit_index] % mod_base).
    // Return true if we should round up (in magnitude), as determined by the floating point
    // rounding mode.
    #[inline]
    #[expect(
        clippy::float_cmp,
        reason = "whether round + small rounds back to round itself, exactly, is the rounding mode's answer"
    )]
    fn should_round_up(&self, digit_index: i32, remainder: u32, mod_base: u32) -> bool {
        if remainder == 0 && digit_index + 1 == self.len_i32() {
            // No remaining digits.
            return false;
        }

        // 'round' is the first float such that 'round + 1.0' is not representable.
        // We will add a value to it and see whether it rounds up or down, thus
        // matching the fp rounding mode.
        let mut round = 2.0_f64.powi(f64::MANTISSA_DIGITS.cast_signed());

        // In the likely event that the fp rounding mode is FE_TONEAREST, then ties are rounded to
        // the nearest value with a least significant digit of 0. Ensure 'round's least significant
        // bit agrees with whether our rounding digit is odd.
        let rounding_digit = if mod_base < DIGIT_BASE {
            self[digit_index] / mod_base
        } else if digit_index > 0 {
            self[digit_index - 1]
        } else {
            0
        };
        if rounding_digit & 1 != 0 {
            round += 2.0;
            // round now has an odd lsb (though round itself is even).
            debug_assert_ne!(round.to_bits() & 1, 0);
        }

        // Set 'small' to a value which is less than halfway, exactly halfway, or more than halfway
        // between round and the next representable float (which is round + 2.0).
        let mut small = if remainder < mod_base / 2 {
            0.5
        } else if remainder == mod_base / 2 && digit_index + 1 == self.len_i32() {
            1.0
        } else {
            1.5
        };

        // If the initial value was negative, then negate round and small, thus respecting FE_UPWARD / FE_DOWNWARD.
        if self.negative {
            round = -round;
            small = -small;
        }

        // Round up if round + small increases (in magnitude).
        round + small != round
    }
}

// Index, with i32.
impl std::ops::Index<i32> for Decimal {
    type Output = u32;

    fn index(&self, index: i32) -> &Self::Output {
        assert!(index >= 0);
        &self.digits[index.unsigned_abs() as usize]
    }
}

// IndexMut, with i32.
impl std::ops::IndexMut<i32> for Decimal {
    fn index_mut(&mut self, index: i32) -> &mut Self::Output {
        assert!(index >= 0);
        &mut self.digits[index.unsigned_abs() as usize]
    }
}
