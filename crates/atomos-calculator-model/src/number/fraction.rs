// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! A rational's fractions beyond its numerator and denominator: its regular
//! continued fraction, the best fraction within a bound on the
//! denominator, and the shape of its decimal expansion -- roadmap M12.83,
//! the survey's "continued fractions, best fraction and recurring
//! decimals" (Q-601). GNOME Calculator had none of them.
//!
//! The continued fraction `[a\u{2080}; a\u{2081}, a\u{2082}, \u{2026}]` of a
//! rational is Euclid's algorithm on its numerator and denominator: each
//! term the integer below what is left, `a\u{2080}` the floor of the value and
//! every later term positive (the regular form). Its convergents
//! `p\u{2096}/q\u{2096}` follow by the recurrence `p\u{2096} = a\u{2096}p\u{2096}\u{208b}\u{2081} +
//! p\u{2096}\u{208b}\u{2082}`, the same for `q`, from `p\u{208b}\u{2082}/q\u{208b}\u{2082} = 0/1` and
//! `p\u{208b}\u{2081}/q\u{208b}\u{2081} = 1/0`.
//!
//! The best fraction of a value with a denominator at most `n` is the one
//! nearest it among all fractions of such denominators. It is one of the
//! two neighbours of the value in the Farey sequence of order `n`: the last
//! convergent whose denominator is within the bound, or the semiconvergent
//! `(p\u{2096}\u{208b}\u{2081} + m\u{b7}p\u{2096}) / (q\u{2096}\u{208b}\u{2081} + m\u{b7}q\u{2096})` with the largest `m`
//! that keeps its denominator within it (Khinchin, *Continued Fractions*,
//! theorems 15 and 16; the method of Python's `Fraction.limit_denominator`).
//! Of two at the same distance the one with the smaller denominator is
//! taken, then the one nearer zero, so that the best fraction of `-x` is
//! the best fraction of `x` negated.
//!
//! A rational `p/q` in lowest terms ends in decimal where `q` has no prime
//! factor but 2 and 5; otherwise, with `q = 2\u{1d43}5\u{1d47}q'`, its digits
//! recur after `max(a, b)` digits with a period the multiplicative order of
//! 10 modulo `q'` (Hardy and Wright, *An Introduction to the Theory of
//! Numbers*, theorem 135). The order is found by stepping `10\u{2071} mod q'`
//! up to a bound, one digit of the period a step, so that no factorisation
//! of `q'` is needed and the work is bounded however long `q'` is.

use std::cmp::Ordering;

use atomos_multiprecision::{Float, Integer, Rational};

use crate::budget::{Budget, exhausted};
use crate::error::{Error, Kind};
use crate::number::{EXACT_BITS, Number};
use crate::text::{self, Text};

/// The terms of the regular continued fraction of an exact rational, the
/// first the floor of the value, by Euclid's algorithm.
#[derive(Debug, Clone)]
pub struct Terms {
    /// What is left: its numerator.
    numerator: Integer,
    /// What is left: its denominator, zero once the terms have ended.
    denominator: Integer,
}

impl Terms {
    /// The terms of a rational.
    #[must_use]
    pub fn of(value: &Rational) -> Self {
        Self {
            numerator: value.numerator().clone(),
            denominator: value.denominator().clone(),
        }
    }
}

impl Iterator for Terms {
    type Item = Integer;

    fn next(&mut self) -> Option<Integer> {
        if self.denominator.is_zero() {
            return None;
        }
        let (term, remainder) = floor_division(&self.numerator, &self.denominator);
        self.numerator = std::mem::replace(&mut self.denominator, remainder);
        Some(term)
    }
}

/// The floor of `numerator / denominator` and the remainder below the
/// denominator, of a positive denominator.
fn floor_division(numerator: &Integer, denominator: &Integer) -> (Integer, Integer) {
    let quotient = numerator / denominator;
    let remainder = numerator % denominator;
    if remainder.is_negative() {
        (quotient - Integer::from(1), remainder + denominator.clone())
    } else {
        (quotient, remainder)
    }
}

/// The convergents of a continued fraction, folded forward one term at a
/// time from `0/1` and `1/0`.
#[derive(Debug, Clone)]
pub struct Convergents {
    /// The convergent before the last: numerator and denominator.
    previous: (Integer, Integer),
    /// The last convergent: numerator and denominator.
    last: (Integer, Integer),
}

impl Default for Convergents {
    fn default() -> Self {
        Self {
            previous: (Integer::from(0), Integer::from(1)),
            last: (Integer::from(1), Integer::from(0)),
        }
    }
}

impl Convergents {
    /// The convergent the next term makes, without taking it: its
    /// numerator and denominator, `term \u{b7} last + previous` of each.
    #[must_use]
    pub fn after(&self, term: &Integer) -> (Integer, Integer) {
        (
            term.clone() * self.last.0.clone() + self.previous.0.clone(),
            term.clone() * self.last.1.clone() + self.previous.1.clone(),
        )
    }

    /// Takes the next term.
    pub fn push(&mut self, term: &Integer) {
        let next = self.after(term);
        self.previous = std::mem::replace(&mut self.last, next);
    }

    /// The last convergent's numerator and denominator, in lowest terms
    /// as every convergent is (`p\u{2096}q\u{2096}\u{208b}\u{2081} -
    /// p\u{2096}\u{208b}\u{2081}q\u{2096} = \u{b1}1`): `1/0` before the first
    /// term.
    #[must_use]
    pub const fn parts(&self) -> (&Integer, &Integer) {
        (&self.last.0, &self.last.1)
    }

    /// The last convergent; none before the first term, whose `1/0` is no
    /// rational.
    #[must_use]
    pub fn last(&self) -> Option<Rational> {
        (!self.last.1.is_zero())
            .then(|| Rational::fraction(self.last.0.clone(), self.last.1.clone()))
    }
}

/// The best fraction of a value with a denominator at most `bound`: the
/// nearest, of two as near the smaller denominator and then the one nearer
/// zero.
///
/// # Errors
///
/// The bound is below one: "Best fraction needs a real number and a
/// positive integer bound"; the budget is spent, a step a term.
pub fn best_within(
    value: &Rational,
    bound: &Integer,
    budget: &mut Budget,
) -> Result<Rational, Error> {
    if *bound < 1 {
        return Err(Error::mathematical(text::BEST_FRACTION_ARGUMENTS));
    }
    let mut convergents = Convergents::default();
    for term in Terms::of(value) {
        budget.charge(1)?;
        let (_, denominator) = convergents.after(&term);
        if denominator > *bound {
            // The first term's denominator is one, within the bound, so
            // that the last convergent is a rational here.
            let (previous, last) = (&convergents.previous, &convergents.last);
            let steps = (bound.clone() - previous.1.clone()) / last.1.clone();
            let semiconvergent = Rational::fraction(
                previous.0.clone() + steps.clone() * last.0.clone(),
                previous.1.clone() + steps * last.1.clone(),
            );
            let convergent = Rational::fraction(last.0.clone(), last.1.clone());
            return Ok(nearer(value, convergent, semiconvergent));
        }
        convergents.push(&term);
    }
    Ok(value.clone())
}

/// Of two fractions, the one nearer the value; of two as near, the one of
/// the smaller denominator, then the one nearer zero.
fn nearer(value: &Rational, one: Rational, other: Rational) -> Rational {
    let distance = |fraction: &Rational| magnitude(&(fraction - value));
    let key = |fraction: &Rational| {
        (
            distance(fraction),
            fraction.denominator().clone(),
            fraction.numerator().clone().absolute(),
        )
    };
    match key(&one).cmp(&key(&other)) {
        Ordering::Greater => other,
        Ordering::Less | Ordering::Equal => one,
    }
}

/// The largest denominator whose best fraction a float of `precision`
/// bits determines, of the binary value `value` it holds: none for zero.
///
/// The float stands for every real it is the rounding of, within half a
/// unit in its last place: at most `|x| \u{b7} 2^-precision` away. Two
/// fractions of denominators at most `N` lie at least `1/N\u{b2}` apart
/// (`|a/b - c/d| = |ad - bc| / bd`, the numerator a positive integer). So
/// the rounding is within the gap between the fractions the best one is
/// chosen among while `|x| \u{b7} 2^-precision <= 1/N\u{b2}`, that is
/// `N\u{b2} <= 2^precision / |x|`; past that bound the float's best
/// fraction may be another than the value's, and is not offered as exact.
#[must_use]
pub fn determined_bound(value: &Rational, precision: u32) -> Option<Integer> {
    if value.is_zero() {
        return None;
    }
    let value = magnitude(value);
    // N\u{b2} \u{b7} a <= 2^precision \u{b7} b, of |x| = a/b.
    let limit = Integer::power_of_two(precision) * value.denominator().clone();
    let numerator = value.numerator().clone();
    let bits = u32::try_from(limit.significant_bits() / 2)
        .unwrap_or(u32::MAX)
        .saturating_add(64);
    // The nearest integer to the root, at least 64 bits past its own: the
    // floor is it or the one below.
    let nearest = Float::with_rational(bits, &Rational::fraction(limit.clone(), numerator.clone()))
        .square_root(bits)
        .to_integer()
        .unwrap_or_default();
    let beyond = nearest.clone() * nearest.clone() * numerator > limit;
    Some(nearest - Integer::from(i64::from(beyond)))
}

/// The magnitude of a rational.
#[must_use]
pub fn magnitude(value: &Rational) -> Rational {
    if value.numerator().is_negative() {
        -value
    } else {
        value.clone()
    }
}

/// How the decimal digits of a rational go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expansion {
    /// They end: the denominator has no prime factor but 2 and 5.
    Terminating,
    /// They recur: after `pre_period` digits, `period` digits again and
    /// again.
    Recurring {
        /// The digits after the radix before the first period.
        pre_period: u64,
        /// The digits of the period.
        period: u32,
    },
    /// They recur with a period longer than the bound asked about.
    BeyondBound,
}

/// How the decimal digits of a rational go on, a period searched for up to
/// `bound` digits: of a bound of zero, every recurring expansion is beyond
/// it.
#[must_use]
pub fn decimal_expansion(value: &Rational, bound: u32) -> Expansion {
    let mut rest = value.denominator().clone();
    let twos = rest.remove_factor(&Integer::from(2));
    let fives = rest.remove_factor(&Integer::from(5));
    if rest == 1 {
        return Expansion::Terminating;
    }
    if bound == 0 {
        return Expansion::BeyondBound;
    }
    let ten = Integer::from(10);
    let mut power = &ten % &rest;
    let mut period = 1;
    while power != 1 {
        if period == bound {
            return Expansion::BeyondBound;
        }
        power = power * ten.clone() % &rest;
        period += 1;
    }
    Expansion::Recurring {
        pre_period: twos.max(fives),
        period,
    }
}

impl Number {
    /// The value itself, which a calculation that is the call of `cfrac`
    /// shows as its continued fraction ([`crate::form::Form`]).
    /// Accuracy: exact: the value is the argument's, unchanged.
    ///
    /// # Errors
    ///
    /// The value is complex: "Continued fraction is only defined for real
    /// numbers".
    pub fn continued_fraction(&self) -> Result<Self, Error> {
        if self.is_complex() {
            return Err(Error::mathematical(text::CONTINUED_FRACTION_REAL));
        }
        Ok(self.clone())
    }

    /// The value of a continued fraction's terms, `[a\u{2080}; a\u{2081}, \u{2026}]`:
    /// the first any integer, every later one a positive integer.
    /// Accuracy: exact: the convergent of integer terms is a rational, made
    /// at the first term's precision.
    ///
    /// # Errors
    ///
    /// No term, a term complex or no integer, or a later one not
    /// positive: "A continued fraction's terms are integers, positive
    /// after the first"; a term whose float's binary fraction is longer
    /// than [`EXACT_BITS`], "Operand is too large"; a convergent longer
    /// than it, "Result is too large"; the budget spent.
    pub fn of_continued_fraction(terms: &[Self], budget: &mut Budget) -> Result<Self, Error> {
        let refused = || Error::mathematical(text::CONTINUED_FRACTION_TERMS);
        let precision = terms.first().ok_or_else(refused)?.precision();
        let mut convergents = Convergents::default();
        for (place, term) in terms.iter().enumerate() {
            budget.charge(1)?;
            let term = Some(term.real_integer(refused)?)
                .filter(|term| place == 0 || *term >= 1)
                .ok_or_else(refused)?;
            convergents.push(&term);
            let (numerator, denominator) = convergents.parts();
            let bits = numerator
                .significant_bits()
                .saturating_add(denominator.significant_bits());
            if bits > u64::from(EXACT_BITS) {
                return Err(exhausted(text::RESULT_TOO_LARGE));
            }
        }
        let value = convergents.last().ok_or_else(refused)?;
        Ok(Self::of_rational(precision, value))
    }

    /// The best fraction of the value with a denominator at most `bound`:
    /// of its exact rational, or of the binary fraction its float holds, up
    /// to the bound that float determines ([`determined_bound`]).
    /// Accuracy: exact: the fraction is found by integer arithmetic on the
    /// value's exact rational, or on its float's binary value, which within
    /// that bound has the best fraction of every real it rounds.
    ///
    /// # Errors
    ///
    /// The value is complex or not finite, or the bound is no positive
    /// integer: "Best fraction needs a real number and a positive integer
    /// bound"; a float's binary fraction longer than an exact rational may
    /// be: "Operand is too large"; a bound past what the float determines:
    /// "This number determines its best fraction only up to a denominator
    /// of N"; the budget spent.
    pub fn best_fraction(&self, bound: &Self, budget: &mut Budget) -> Result<Self, Error> {
        budget.charge(1)?;
        let refused = || Error::mathematical(text::BEST_FRACTION_ARGUMENTS);
        let value = self.real_rational(refused)?;
        let bound = Some(bound.real_integer(refused)?)
            .filter(|bound| *bound >= 1)
            .ok_or_else(refused)?;
        let determined = self
            .exact()
            .is_none()
            .then(|| determined_bound(&value, self.precision()))
            .flatten();
        if let Some(most) = determined.filter(|most| bound > *most) {
            let most = most.to_string_radix(10);
            return Err(Error::new(
                Kind::Mathematical,
                Text::with(text::BEST_FRACTION_PRECISION, &[&most]),
            ));
        }
        Ok(Self::of_rational(
            self.precision(),
            best_within(&value, &bound, budget)?,
        ))
    }

    /// The value as a rational, exactly: of its exact rational, or of the
    /// binary fraction its float holds.
    ///
    /// # Errors
    ///
    /// A complex value, an infinity or NaN: `refused`'s; a float whose
    /// binary fraction is longer than [`EXACT_BITS`]: "Operand is too
    /// large".
    fn real_rational(&self, refused: impl Fn() -> Error) -> Result<Rational, Error> {
        if self.is_complex() || !self.is_finite() {
            return Err(refused());
        }
        self.rational_value()
            .ok_or_else(|| exhausted(text::OPERAND_TOO_LARGE))
    }

    /// The value as an integer, exactly, as [`Number::real_rational`] reads
    /// it.
    ///
    /// # Errors
    ///
    /// As [`Number::real_rational`]'s, and a value that is no integer:
    /// `refused`'s.
    fn real_integer(&self, refused: impl Fn() -> Error) -> Result<Integer, Error> {
        let value = self.real_rational(&refused)?;
        if *value.denominator() != 1 {
            return Err(refused());
        }
        Ok(value.numerator().clone())
    }

    /// The value as a rational, where it is real: the exact rational where
    /// the number keeps one, else the binary fraction its float holds; none
    /// for a complex value, an infinity, NaN, or a float whose binary
    /// fraction is longer than [`EXACT_BITS`].
    pub(crate) fn rational_value(&self) -> Option<Rational> {
        if self.is_complex() || !self.is_finite() {
            return None;
        }
        if let Some(exact) = self.exact() {
            return Some(exact.clone());
        }
        let real = self.real();
        if real.is_zero() {
            return Some(Rational::new());
        }
        let exponent = real.exponent()?;
        let precision = real.precision();
        let shift = exponent - i64::from(precision);
        if shift.unsigned_abs() > u64::from(EXACT_BITS) {
            return None;
        }
        let significand = real
            .scaled_by_power_of_two(-shift, precision)
            .to_integer()?;
        let places = u32::try_from(shift.unsigned_abs()).ok()?;
        Some(if shift >= 0 {
            Rational::from(significand.shifted_left(places)?)
        } else {
            Rational::fraction(significand, Integer::power_of_two(places))
        })
    }
}
