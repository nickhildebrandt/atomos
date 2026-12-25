// SPDX-License-Identifier: GPL-3.0-or-later

//! What the model's tests share: an exact rational number, made one way.

use atomos_calculator_model::number::Number;
use atomos_multiprecision::Rational;

/// The exact rational number `numerator / denominator` at `precision`.
pub(crate) fn exact(precision: u32, numerator: i64, denominator: i64) -> Number {
    Number::of_rational(precision, Rational::fraction(numerator, denominator))
}
