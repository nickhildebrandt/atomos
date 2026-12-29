// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/number.vala`; ported to Rust, GMP's prime test and Pollard's
//! rho, every round charged to the budget.
//!
//! The prime factors of an integer: lib/number.vala's `factorize`, its
//! primality test and its trial division.
//!
//! Upstream divided by every odd number up to the square root, above 2^64
//! with 2000-bit floats, and tested primality with Miller-Rabin over bases
//! that began with the trivial 0 and 1; a 40-digit semiprime kept its thread
//! busy without end (the porting specification, 13 #15). Here small primes
//! are divided out, each with its multiplicity at once, what remains is
//! tested with GMP's probable-prime test and split by Pollard's rho; every
//! round is charged to the budget, so a program cancels a factorisation as
//! it cancels any evaluation. The integer is bounded by the budget's
//! integer bits, which bounds the one uncancellable call, the prime test,
//! and the factors are bounded by the digits the budget lets be written:
//! upstream writes each factor as often as it divides, `2\u{d7}2\u{d7}2`, without
//! a power.

use atomos_multiprecision::{Integer, Rational};

use crate::budget::Budget;
use crate::error::Error;
use crate::number::Number;

/// The bound below which a factor is found by trial division.
const TRIAL_BOUND: u32 = 1 << 12;

/// The rounds of GMP's probable-prime test: a composite passes with a
/// probability below 4^-30.
const PRIME_ROUNDS: u32 = 30;

impl Number {
    /// The prime factors of an integer, ascending, each as often as it
    /// divides; a negative integer's first factor negative; zero and one
    /// themselves.
    /// Accuracy: exact: each factor divides the integer, which the precision holds, so it holds
    /// the factor too; a real that is no integer is factorised as its nearest integer.
    ///
    /// # Errors
    ///
    /// The integer has more bits than the budget allows; its factors
    /// written, each followed by a sign, would have more digits than the
    /// budget allows; the budget is spent: the deadline passed or the
    /// program cancelled.
    pub fn factorise(&self, budget: &mut Budget) -> Result<Vec<Self>, Error> {
        budget.charge(1)?;
        self.check_integer_bits(budget)?;
        let precision = self.precision();
        let magnitude = self.to_big_integer().absolute();
        if magnitude.is_zero() {
            return Ok(vec![Self::integer(precision, 0)]);
        }
        if magnitude == 1 {
            return Ok(vec![self.clone()]);
        }
        let mut primes = Vec::new();
        let remainder = divide_small_primes(magnitude, &mut primes, budget)?;
        if remainder != 1 {
            split(remainder, &mut primes, budget)?;
        }
        primes.sort_unstable();
        let mut powers: Vec<(Integer, u64)> = Vec::new();
        for (prime, count) in primes {
            match powers.last_mut() {
                Some((last, total)) if *last == prime => *total += count,
                _ => powers.push((prime, count)),
            }
        }
        let digits = powers.iter().fold(0usize, |digits, (prime, count)| {
            let written = prime.to_string().len() + 1;
            digits.saturating_add(
                written.saturating_mul(usize::try_from(*count).unwrap_or(usize::MAX)),
            )
        });
        budget.check_output_digits(digits)?;
        let mut factors: Vec<Self> = powers
            .into_iter()
            .flat_map(|(prime, count)| {
                let factor = Self::of_rational(precision, Rational::from(prime));
                std::iter::repeat_n(factor, usize::try_from(count).unwrap_or(usize::MAX))
            })
            .collect();
        if self.is_negative() {
            factors[0] = factors[0].negate();
        }
        Ok(factors)
    }
}

/// Divides out every factor below [`TRIAL_BOUND`], each with its
/// multiplicity at once (`mpz_remove`), the factors pushed with theirs;
/// what remains has none.
fn divide_small_primes(
    mut value: Integer,
    primes: &mut Vec<(Integer, u64)>,
    budget: &mut Budget,
) -> Result<Integer, Error> {
    let mut divisor = 2u32;
    while divisor < TRIAL_BOUND && value != 1 {
        budget.charge(1)?;
        let factor = Integer::from(divisor);
        let count = value.remove_factor(&factor);
        if count > 0 {
            primes.push((factor, count));
        }
        divisor += if divisor == 2 { 1 } else { 2 };
    }
    Ok(value)
}

/// Pushes the prime factors of a value with no factor below
/// [`TRIAL_BOUND`].
fn split(
    value: Integer,
    primes: &mut Vec<(Integer, u64)>,
    budget: &mut Budget,
) -> Result<(), Error> {
    let mut pending = vec![value];
    while let Some(composite) = pending.pop() {
        budget.charge(1)?;
        if composite.is_probably_prime(PRIME_ROUNDS) {
            primes.push((composite, 1));
            continue;
        }
        let divisor = rho(&composite, budget)?;
        let cofactor = &composite / &divisor;
        pending.push(divisor);
        pending.push(cofactor);
    }
    Ok(())
}

/// A non-trivial divisor of a composite with no small factor: Pollard's rho
/// with Floyd's cycle search, `x^2 + c` for `c` = 1, 2, ... until one
/// splits it.
fn rho(composite: &Integer, budget: &mut Budget) -> Result<Integer, Error> {
    let mut constant = Integer::from(1);
    loop {
        let step = |value: &Integer| -> Integer { (value * value + &constant) % composite };
        let mut tortoise = Integer::from(2);
        let mut hare = Integer::from(2);
        let mut divisor = Integer::from(1);
        while divisor == 1 {
            budget.charge(1)?;
            tortoise = step(&tortoise);
            hare = step(&step(&hare));
            divisor = (&tortoise - &hare)
                .absolute()
                .greatest_common_divisor(composite);
        }
        if &divisor != composite {
            return Ok(divisor);
        }
        constant = constant + Integer::from(1);
    }
}
