// SPDX-License-Identifier: GPL-3.0-or-later

//! What the model's tests share: an exact rational number, made one way,
//! and the budget the display evaluates and shows under.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::number::Number;
use atomos_multiprecision::Rational;

/// A budget as the display has.
pub(crate) fn display_budget() -> Budget {
    Budget::new(Limits::interactive())
}

/// The exact rational number `numerator / denominator` at `precision`.
pub(crate) fn exact(precision: u32, numerator: i64, denominator: i64) -> Number {
    Number::of_rational(precision, Rational::fraction(numerator, denominator))
}
