// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/number.vala`; ported to Rust, combinations, permutations
//! and modular exponentiation exact on GMP's integers.
//!
//! The functions of several numbers and the integer functions of
//! lib/number.vala: sums and statistics, the greatest common divisor and
//! least common multiple, combinations, permutations, modular
//! exponentiation, the signum and the Kronecker delta.
//!
//! Combinations, permutations and modular exponentiation of integers are
//! computed exactly with GMP's integers (the porting specification, 13 #13
//! and #14): upstream multiplied 64-bit integers that wrapped above 2^63,
//! and its modular exponentiation took a negative exponent through a
//! fractional reciprocal. A combination or permutation too large to be held
//! exactly is taken through the logarithms of factorials, at the
//! precision: of the exact factorial up to [`EXACT_LOG_FACTORIAL`], of the
//! gamma function beyond.

use std::cmp::Ordering;

use atomos_gettext::Message;
use atomos_multiprecision::{Float, Integer, Rational};

use crate::budget::{Budget, EXACT_LOG_FACTORIAL, exhausted};
use crate::error::Error;
use crate::number::{EXACT_BITS, Number};
use crate::text;

impl Number {
    /// `sgn x`: -1, 0 or 1 for a real, `x / |x|` for a complex number.
    /// Accuracy: within 2 ulp in each part: the modulus rounded once, by a relative error below
    /// 2^-precision, then the quotient once; exact for a real.
    #[must_use]
    pub fn signum(&self) -> Self {
        if self.is_complex() {
            return self.quotient_by_real(&self.absolute());
        }
        let sign = match self.real().sign() {
            Some(Ordering::Less) => -1,
            Some(Ordering::Greater) => 1,
            _ => 0,
        };
        Self::integer(self.precision(), sign)
    }

    /// One where both are equal, else zero (`cmp`).
    /// Accuracy: exact.
    #[must_use]
    pub(crate) fn kronecker_delta(&self, other: &Self) -> Self {
        Self::integer(self.precision(), i64::from(self.equals(other)))
    }

    /// The checks of `ncr` and `npr`: both natural, `n` not less than `r`.
    fn combinatorial_operands(
        &self,
        chosen: &Self,
        natural: Message,
        order: Message,
        budget: &mut Budget,
    ) -> Result<(), Error> {
        budget.charge(1)?;
        if !self.is_natural() || !chosen.is_natural() {
            return Err(Error::mathematical(natural));
        }
        self.check_integer_bits(budget)?;
        if self.compare(chosen) == Ordering::Less {
            return Err(Error::mathematical(order));
        }
        // Upstream bounds both operands; `r` is not above `n` here, so the
        // bound of `n` bounds both.
        let limit = budget.limits().permutation;
        if limit > 0 && self.compare(&Self::unsigned(self.precision(), limit)) == Ordering::Greater
        {
            return Err(exhausted(text::PERMUTATION_TOO_LARGE));
        }
        Ok(())
    }

    /// The operands as integers, and whether a result of `chosen` factors
    /// of `total`'s size stays within [`EXACT_BITS`].
    fn combinatorial_integers(&self, chosen: &Self) -> (Integer, Integer, bool) {
        let total = self.to_big_integer();
        let taken = chosen.to_big_integer();
        let size = total
            .significant_bits()
            .saturating_mul(taken.to_u64().unwrap_or(u64::MAX));
        (total, taken, size <= u64::from(EXACT_BITS))
    }

    /// `ln \u{393}(x + 1)` of an integer, at the precision: up to
    /// [`EXACT_LOG_FACTORIAL`] the logarithm of the exact factorial, held
    /// with 64 guard bits, which is quicker than MPFR's log-gamma there.
    ///
    /// Each is a step of the budget, so that a cancel request acts between
    /// the calls a combination makes, none of which it reaches inside.
    fn log_factorial(
        precision: u32,
        integer: &Integer,
        budget: &mut Budget,
    ) -> Result<Float, Error> {
        budget.charge(1)?;
        if let Some(small) = integer.to_u32()
            && small <= EXACT_LOG_FACTORIAL
            && let Some(factorial) = Integer::factorial(small)
        {
            return Ok(
                Float::with_integer(precision.saturating_add(64), &factorial)
                    .natural_logarithm(precision),
            );
        }
        Ok(Float::with_integer(precision, integer)
            .sum(&Float::from(1), precision)
            .logarithm_of_absolute_gamma(precision))
    }

    /// `nCr`, the number of ways to choose `r` of `n`.
    /// Accuracy: no bound: correctly rounded (nearest, ties to even), the exact coefficient rounded
    /// once and kept, while `n`'s bits times `r` are within [`EXACT_BITS`]; beyond, the nearest
    /// integer to the exponential of three rounded log-factorials' difference, of no ulp bound:
    /// their absolute errors, which grow with their size, become its relative one.
    ///
    /// # Errors
    ///
    /// An operand is no natural number or `n` is less than `r`; an operand
    /// beyond the budget; a result beyond the exponent range.
    pub fn combination(&self, chosen: &Self, budget: &mut Budget) -> Result<Self, Error> {
        self.combinatorial_operands(
            chosen,
            text::COMBINATION_NATURAL,
            text::COMBINATION_ORDER,
            budget,
        )?;
        let precision = self.precision();
        let (total, taken, exact) = self.combinatorial_integers(chosen);
        let smaller = taken.clone().min(&total - &taken);
        if exact
            && let Some(small) = smaller.to_u32()
            && let Some(coefficient) = total.binomial(small)
        {
            return Ok(Self::of_rational(precision, Rational::from(coefficient)));
        }
        let logarithm = Self::log_factorial(precision, &total, budget)?
            .difference(&Self::log_factorial(precision, &taken, budget)?, precision)
            .difference(
                &Self::log_factorial(precision, &(&total - &taken), budget)?,
                precision,
            );
        Self::of_real(logarithm.exponential(precision).nearest_integer(precision)).checked()
    }

    /// `nPr`, the number of ordered choices of `r` of `n`.
    /// Accuracy: no bound: correctly rounded (nearest, ties to even), the exact count rounded once
    /// and kept, while `n`'s bits times `r` are within [`EXACT_BITS`]; beyond, the nearest integer
    /// to the exponential of two rounded log-factorials' difference, of no ulp bound, as
    /// [`Number::combination`] says.
    ///
    /// # Errors
    ///
    /// An operand is no natural number or `n` is less than `r`; an operand
    /// beyond the budget; a result beyond the exponent range.
    pub fn permutation(&self, chosen: &Self, budget: &mut Budget) -> Result<Self, Error> {
        self.combinatorial_operands(
            chosen,
            text::PERMUTATION_NATURAL,
            text::PERMUTATION_ORDER,
            budget,
        )?;
        let precision = self.precision();
        let (total, taken, exact) = self.combinatorial_integers(chosen);
        if exact
            && let Some(small) = taken.to_u32()
            && let (Some(coefficient), Some(orders)) =
                (total.binomial(small), Integer::factorial(small))
        {
            return Ok(Self::of_rational(
                precision,
                Rational::from(coefficient * orders),
            ));
        }
        let logarithm = Self::log_factorial(precision, &total, budget)?.difference(
            &Self::log_factorial(precision, &(&total - &taken), budget)?,
            precision,
        );
        Self::of_real(logarithm.exponential(precision).nearest_integer(precision)).checked()
    }

    /// `x^e mod m`: for integers exact, a negative exponent through the
    /// base's inverse modulo `m`; for others upstream's square-and-multiply
    /// of floored modulos. The result has the sign of `m`.
    /// Accuracy: no bound: correctly rounded (nearest, ties to even) for integers, the exact
    /// residue rounded once and kept; for other operands each step of the square-and-multiply
    /// rounds, as [`Number::modulus`] says, and no bound is stated.
    ///
    /// # Errors
    ///
    /// The modulus is zero; a negative exponent of a base without inverse;
    /// an exponent beyond the budget; the budget spent.
    pub fn modular_exponentiation(
        &self,
        exponent: &Self,
        modulus: &Self,
        budget: &mut Budget,
    ) -> Result<Self, Error> {
        budget.charge(1)?;
        let precision = self.precision();
        let limit = budget.limits().modular_exponent;
        if limit > 0
            && exponent.is_integer()
            && exponent
                .absolute()
                .compare(&Self::unsigned(precision, limit))
                == Ordering::Greater
        {
            return Err(exhausted(text::MODULAR_EXPONENT_TOO_LARGE));
        }
        if modulus.is_zero() {
            return Err(Error::mathematical(text::DIVISION_BY_ZERO));
        }
        for operand in [self, exponent, modulus] {
            operand.check_integer_bits(budget)?;
        }
        if self.is_integer() && exponent.is_integer() && modulus.is_integer() {
            let divisor = modulus.to_big_integer();
            let residue = self
                .to_big_integer()
                .power_modulo(&exponent.to_big_integer(), &divisor)
                .ok_or_else(|| Error::mathematical(text::MODULAR_INVERSE))?;
            let floored = if divisor.is_negative() && residue.sign() == Ordering::Greater {
                residue + divisor
            } else {
                residue
            };
            return Ok(Self::of_rational(precision, Rational::from(floored)));
        }
        let mut base = if exponent.is_negative() {
            self.reciprocal()?
        } else {
            self.clone()
        };
        let mut remaining = exponent.absolute();
        let mut result = Self::integer(precision, 1);
        let two = Self::integer(precision, 2);
        while !remaining.is_zero() {
            budget.charge(1)?;
            if !remaining.modulus(&two)?.is_zero() {
                result = result.multiply(&base).modulus(modulus)?;
            }
            base = base.multiply(&base).modulus(modulus)?;
            remaining = remaining.quotient_integer(2).floor_real();
        }
        result.modulus(modulus)
    }

    /// The operands' integers, each an integer, else the error.
    fn integers(
        arguments: &[Self],
        message: Message,
        budget: &mut Budget,
    ) -> Result<Vec<Integer>, Error> {
        budget.charge(1)?;
        if arguments.iter().any(|argument| !argument.is_integer()) {
            return Err(Error::mathematical(message));
        }
        for argument in arguments {
            argument.check_integer_bits(budget)?;
        }
        Ok(arguments.iter().map(Self::to_big_integer).collect())
    }

    /// The greatest common divisor of the arguments, which are at least
    /// one; each argument folded in is a step of the budget, so that a
    /// cancel request ends the fold within one argument.
    /// Accuracy: correctly rounded (nearest, ties to even), the exact divisor rounded once and
    /// kept; exact where the first argument is not zero, as a divisor of an integer its
    /// precision holds is held too.
    ///
    /// # Errors
    ///
    /// An argument is no integer; the budget spent or cancelled.
    pub fn greatest_common_divisor(arguments: &[Self], budget: &mut Budget) -> Result<Self, Error> {
        let integers = Self::integers(arguments, text::GCD_INTEGER, budget)?;
        let divisor = integers
            .into_iter()
            .try_fold(Integer::new(), |divisor, integer| {
                budget.charge(1)?;
                Ok::<_, Error>(divisor.greatest_common_divisor(&integer))
            })?;
        Ok(Self::of_rational(
            first_precision(arguments),
            Rational::from(divisor),
        ))
    }

    /// The least common multiple of the arguments, which are at least one;
    /// zero where one is zero. Each argument folded in is a step of the
    /// budget, so that a cancel request ends the fold within one argument.
    /// Accuracy: correctly rounded (nearest, ties to even), the exact multiple rounded once to
    /// the first argument's precision and kept.
    ///
    /// # Errors
    ///
    /// An argument is no integer; the budget spent or cancelled.
    pub fn least_common_multiple(arguments: &[Self], budget: &mut Budget) -> Result<Self, Error> {
        let integers = Self::integers(arguments, text::LCM_INTEGER, budget)?;
        let multiple = integers
            .into_iter()
            .try_fold(Integer::from(1), |multiple, integer| {
                budget.charge(1)?;
                Ok::<_, Error>(multiple.least_common_multiple(&integer))
            })?;
        Ok(Self::of_rational(
            first_precision(arguments),
            Rational::from(multiple),
        ))
    }

    /// The sum of the arguments.
    /// Accuracy: no bound: correctly rounded (nearest, ties to even) where every argument is exact,
    /// the exact sum rounded once and kept; else each partial sum is rounded once, and cancellation
    /// may cost any number of digits.
    #[must_use]
    pub(crate) fn sum(arguments: &[Self]) -> Self {
        let zero = Self::integer(first_precision(arguments), 0);
        arguments
            .iter()
            .fold(zero, |sum, argument| sum.add(argument))
    }

    /// The sum of the arguments' squares.
    /// Accuracy: no bound: correctly rounded (nearest, ties to even) where every argument is exact
    /// and its square within [`EXACT_BITS`], the exact sum rounded once and kept; else each square
    /// and partial sum is rounded once, and cancellation may cost any number of digits.
    ///
    /// # Errors
    ///
    /// The budget is spent.
    pub(crate) fn sum_of_squares(arguments: &[Self], budget: &mut Budget) -> Result<Self, Error> {
        let mut sum = Self::integer(first_precision(arguments), 0);
        for argument in arguments {
            sum = sum.add(&argument.square(budget)?);
        }
        Ok(sum)
    }

    /// `x^2`, which no number can fail but the budget.
    /// Accuracy: correctly rounded (nearest, ties to even), as [`Number::power_integer`]: each
    /// part as `Complex::power_by_integer` rounds it; the exact rational rounded once and kept
    /// where `x` is exact and the square within [`EXACT_BITS`].
    fn square(&self, budget: &mut Budget) -> Result<Self, Error> {
        self.power_integer(2, budget)
    }

    /// The arithmetic mean of the arguments, which are at least one.
    /// Accuracy: no bound: correctly rounded (nearest, ties to even) where every argument is exact,
    /// the exact mean rounded once and kept; else [`Number::sum`]'s, divided by the count with one
    /// rounding more.
    #[must_use]
    pub(crate) fn average(arguments: &[Self]) -> Self {
        Self::sum(arguments).quotient_integer(count(arguments))
    }

    /// Whether every argument is real, else the error.
    fn reals(arguments: &[Self], message: Message) -> Result<(), Error> {
        if arguments.iter().any(Self::is_complex) {
            return Err(Error::mathematical(message));
        }
        Ok(())
    }

    /// The median of the arguments, which are at least one: the middle
    /// one, or the mean of the middle two.
    /// Accuracy: correctly rounded (nearest, ties to even): the middle one itself, exact, or
    /// the middle two's sum rounded once and halved, which is exact and commutes with it.
    ///
    /// # Errors
    ///
    /// An argument is complex.
    pub(crate) fn median(arguments: &[Self]) -> Result<Self, Error> {
        Self::reals(arguments, text::MEDIAN_REAL)?;
        let mut sorted = arguments.to_vec();
        sorted.sort_by(Self::compare);
        let middle = sorted.len() / 2;
        if sorted.len() % 2 == 1 {
            return Ok(sorted.swap_remove(middle));
        }
        Ok(sorted[middle].add(&sorted[middle - 1]).quotient_integer(2))
    }

    /// The least of the arguments, which are at least one.
    /// Accuracy: exact: one of the arguments itself.
    ///
    /// # Errors
    ///
    /// An argument is complex.
    pub(crate) fn minimum(arguments: &[Self]) -> Result<Self, Error> {
        Self::reals(arguments, text::MINIMUM_REAL)?;
        Ok(extreme(arguments, Ordering::Less))
    }

    /// The greatest of the arguments, which are at least one.
    /// Accuracy: exact: one of the arguments itself.
    ///
    /// # Errors
    ///
    /// An argument is complex.
    pub(crate) fn maximum(arguments: &[Self]) -> Result<Self, Error> {
        Self::reals(arguments, text::MAXIMUM_REAL)?;
        Ok(extreme(arguments, Ordering::Greater))
    }

    /// The variance of the arguments: of a sample, divided by one less than
    /// their count, else by their count.
    /// Accuracy: no bound: correctly rounded (nearest, ties to even) in its last step only, the
    /// division; each deviation from the mean, its square and each partial sum round once, and a
    /// mean that is not exact may cost the deviations any number of digits to cancellation.
    ///
    /// # Errors
    ///
    /// The variance of a sample of one divides by zero; the budget is spent.
    pub(crate) fn variance(
        arguments: &[Self],
        sample: bool,
        budget: &mut Budget,
    ) -> Result<Self, Error> {
        let mean = Self::average(arguments);
        let mut sum = Self::integer(first_precision(arguments), 0);
        for argument in arguments {
            sum = sum.add(&argument.subtract(&mean).absolute().square(budget)?);
        }
        let divisor = if sample {
            count(arguments) - 1
        } else {
            count(arguments)
        };
        sum.divide_integer(divisor)
    }
}

/// The argument that compares as `wanted` against every other, the first
/// of equals.
fn extreme(arguments: &[Number], wanted: Ordering) -> Number {
    let mut chosen = &arguments[0];
    for argument in arguments {
        if argument.compare(chosen) == wanted {
            chosen = argument;
        }
    }
    chosen.clone()
}

/// The arguments' count, as the divisor of a mean.
fn count(arguments: &[Number]) -> i64 {
    i64::try_from(arguments.len()).unwrap_or(i64::MAX)
}

/// The precision of the first argument, or the program's default where
/// there is none.
fn first_precision(arguments: &[Number]) -> u32 {
    arguments
        .first()
        .map_or(crate::number::DEFAULT_PRECISION, Number::precision)
}
