// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/financial.vala`; ported to Rust, an undefined operation an
//! error rather than 0.
//!
//! The financial calculations of the financial mode's dialogs: a port of
//! lib/financial.vala.
//!
//! Each formula is upstream's, step for step and in its order of
//! operations, so that a result rounds as upstream's does. Upstream wrote
//! each result into the display whatever the arithmetic said, and showed 0
//! where an operation was undefined; here a division by zero, the
//! logarithm of zero or a power out of range is the result, as an
//! [`Error`] (the porting specification, 13 #24). The double-declining
//! depreciation said "the number of periods must be positive" for every
//! period that was and never for one that was not (financial.vala:110);
//! here it says so for a period that rounds to zero or below, and only
//! there.

use atomos_gettext::Message;

use crate::budget::Budget;
use crate::error::{Error, Kind};
use crate::number::Number;
use crate::text::{self, Text};

/// The double-declining depreciation of a period that rounds to zero or
/// below.
pub const PERIODS_NOT_POSITIVE: Message =
    Message::new("Error: the number of periods must be positive");

/// One of the ten calculations, in upstream's order (`FinancialDialog`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Calculation {
    /// The periods of compounding that take a present value to a future
    /// one ([`compounding_term`]).
    CompoundingTerm,
    /// The depreciation of a period by the double-declining balance
    /// ([`double_declining_depreciation`]).
    DoubleDecliningDepreciation,
    /// The future value of equal payments ([`future_value`]).
    FutureValue,
    /// The resale price of a cost at a gross profit margin
    /// ([`gross_profit_margin`]).
    GrossProfitMargin,
    /// The payment of each period of a loan ([`periodic_payment`]).
    PeriodicPayment,
    /// The present value of equal payments ([`present_value`]).
    PresentValue,
    /// The interest of each period that takes a present value to a future
    /// one ([`periodic_interest_rate`]).
    PeriodicInterestRate,
    /// The depreciation of a period, the same in each
    /// ([`straight_line_depreciation`]).
    StraightLineDepreciation,
    /// The depreciation of a period by the sum of the years' digits
    /// ([`sum_of_years_digits_depreciation`]).
    SumOfYearsDigitsDepreciation,
    /// The payments of an annuity that reach a future value
    /// ([`payment_period`]).
    PaymentPeriod,
}

impl Calculation {
    /// Every calculation, in upstream's order.
    pub const ALL: [Self; 10] = [
        Self::CompoundingTerm,
        Self::DoubleDecliningDepreciation,
        Self::FutureValue,
        Self::GrossProfitMargin,
        Self::PeriodicPayment,
        Self::PresentValue,
        Self::PeriodicInterestRate,
        Self::StraightLineDepreciation,
        Self::SumOfYearsDigitsDepreciation,
        Self::PaymentPeriod,
    ];

    /// The calculation as upstream's dialogs name it (`ctrm` for
    /// `ctrm_dialog`), the word the program's actions write.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::CompoundingTerm => "ctrm",
            Self::DoubleDecliningDepreciation => "ddb",
            Self::FutureValue => "fv",
            Self::GrossProfitMargin => "gpm",
            Self::PeriodicPayment => "pmt",
            Self::PresentValue => "pv",
            Self::PeriodicInterestRate => "rate",
            Self::StraightLineDepreciation => "sln",
            Self::SumOfYearsDigitsDepreciation => "syd",
            Self::PaymentPeriod => "term",
        }
    }

    /// How many arguments the calculation takes: its dialog's fields.
    #[must_use]
    pub const fn arguments(self) -> usize {
        match self {
            Self::GrossProfitMargin => 2,
            Self::SumOfYearsDigitsDepreciation => 4,
            Self::CompoundingTerm
            | Self::DoubleDecliningDepreciation
            | Self::FutureValue
            | Self::PeriodicPayment
            | Self::PresentValue
            | Self::PeriodicInterestRate
            | Self::StraightLineDepreciation
            | Self::PaymentPeriod => 3,
        }
    }

    /// The calculation of its dialog's fields, in the dialog's order
    /// (upstream's `do_finc_expression`).
    ///
    /// # Errors
    ///
    /// Another number of arguments than [`Calculation::arguments`], which
    /// is invalid; and what the calculation's function answers.
    pub fn evaluate(self, arguments: &[Number], budget: &mut Budget) -> Result<Number, Error> {
        match (self, arguments) {
            (Self::CompoundingTerm, [interest_rate, future, present]) => {
                compounding_term(interest_rate, future, present, budget)
            }
            (Self::DoubleDecliningDepreciation, [cost, life, period]) => {
                double_declining_depreciation(cost, life, period, budget)
            }
            (Self::FutureValue, [payment, interest_rate, periods]) => {
                future_value(payment, interest_rate, periods, budget)
            }
            (Self::GrossProfitMargin, [cost, margin]) => gross_profit_margin(cost, margin),
            (Self::PeriodicPayment, [principal, interest_rate, term]) => {
                periodic_payment(principal, interest_rate, term, budget)
            }
            (Self::PresentValue, [payment, interest_rate, periods]) => {
                present_value(payment, interest_rate, periods, budget)
            }
            (Self::PeriodicInterestRate, [future, present, term]) => {
                periodic_interest_rate(future, present, term, budget)
            }
            (Self::StraightLineDepreciation, [cost, salvage, life]) => {
                straight_line_depreciation(cost, salvage, life)
            }
            (Self::SumOfYearsDigitsDepreciation, [cost, salvage, life, period]) => {
                sum_of_years_digits_depreciation(cost, salvage, life, period)
            }
            (Self::PaymentPeriod, [payment, future, interest_rate]) => {
                payment_period(payment, future, interest_rate, budget)
            }
            _ => {
                let expected = self.arguments();
                let text = Text {
                    message: text::FUNCTION_ARGUMENT_COUNT,
                    count: u64::try_from(expected).ok(),
                    arguments: vec![self.word().to_owned(), expected.to_string()],
                };
                Err(Error::new(Kind::Invalid, text))
            }
        }
    }
}

/// The number of compounding periods that take `present` to `future` at
/// `interest_rate` a period (`calc_ctrm`): `ln(future / present) / ln(1 +
/// interest_rate)`.
///
/// The quotient is [`Number::logarithm`]'s, the growth's logarithm to the
/// base `1 + interest_rate`, so that an exact power is an exact term;
/// upstream's errors are kept, a growth factor of one being the division
/// by zero its quotient of two logarithms made.
///
/// # Errors
///
/// A present value or an interest rate that makes a division by zero; a
/// future value of zero, or an interest rate of -1, whose logarithm is
/// undefined; the budget spent or cancelled.
pub fn compounding_term(
    interest_rate: &Number,
    future: &Number,
    present: &Number,
    budget: &mut Budget,
) -> Result<Number, Error> {
    let ratio = future.divide(present)?;
    let factor = interest_rate.add(&one(interest_rate));
    logarithm_of_growth(&ratio, &factor, budget)
}

/// `log_factor growth` with upstream's errors: the logarithm of a zero
/// growth or a zero factor is undefined, in that order, and a factor of
/// one divides by its logarithm, zero.
fn logarithm_of_growth(
    growth: &Number,
    factor: &Number,
    budget: &mut Budget,
) -> Result<Number, Error> {
    if growth.is_zero() || factor.is_zero() {
        return Err(Error::mathematical(text::LOGARITHM_OF_ZERO));
    }
    if factor.equals(&one(factor)) {
        return Err(Error::mathematical(text::DIVISION_BY_ZERO));
    }
    growth.logarithm(factor, budget)
}

/// The depreciation of an asset in the period `period` by the
/// double-declining balance (`calc_ddb`): each period depreciates twice the
/// book value left over the life, `2 (cost - depreciated) / life`, and the
/// result is the last period's. The period is rounded to the nearest
/// integer, as upstream rounds it; each period is a step of the budget.
///
/// # Errors
///
/// A period that rounds to zero or below ([`PERIODS_NOT_POSITIVE`]); a life
/// of zero; the budget spent.
pub fn double_declining_depreciation(
    cost: &Number,
    life: &Number,
    period: &Number,
    budget: &mut Budget,
) -> Result<Number, Error> {
    let periods = period.to_integer();
    if periods <= 0 {
        return Err(Error::mathematical(PERIODS_NOT_POSITIVE));
    }
    let mut depreciated = zero(cost);
    let mut depreciation = zero(cost);
    for _ in 0..periods {
        budget.charge(1)?;
        depreciation = cost
            .subtract(&depreciated)
            .multiply_integer(2)
            .divide(life)?;
        depreciated = depreciated.add(&depreciation);
    }
    Ok(depreciation)
}

/// The future value of `periods` payments of `payment` at `interest_rate`
/// a period (`calc_fv`): `payment ((1 + interest_rate)^periods - 1) /
/// interest_rate`.
///
/// # Errors
///
/// An interest rate of zero; a power that is undefined or out of the
/// budget.
pub fn future_value(
    payment: &Number,
    interest_rate: &Number,
    periods: &Number,
    budget: &mut Budget,
) -> Result<Number, Error> {
    let factor = interest_rate.add(&one(interest_rate));
    let growth = factor.power(periods, budget)?;
    let gain = growth.add(&one(interest_rate).negate());
    let total = payment.multiply(&gain);
    total.divide(interest_rate)
}

/// The resale price of a product of the cost `cost` at the gross profit
/// margin `margin` (`calc_gpm`): `cost / (1 - margin)`.
///
/// # Errors
///
/// A margin of one.
pub fn gross_profit_margin(cost: &Number, margin: &Number) -> Result<Number, Error> {
    let remainder = one(cost).subtract(margin);
    cost.divide(&remainder)
}

/// The payment of each period of a loan of `principal` over `term` periods
/// at `interest_rate` a period, paid at each period's end (`calc_pmt`):
/// `principal interest_rate / (1 - (1 + interest_rate)^-term)`.
///
/// # Errors
///
/// An interest rate or a term of zero; a power that is undefined or out of
/// the budget.
pub fn periodic_payment(
    principal: &Number,
    interest_rate: &Number,
    term: &Number,
    budget: &mut Budget,
) -> Result<Number, Error> {
    let factor = interest_rate.add(&one(interest_rate));
    let exponent = term.multiply_integer(-1);
    let discount = factor.power(&exponent, budget)?;
    let remainder = discount.multiply_integer(-1).add(&one(interest_rate));
    let rate = interest_rate.divide(&remainder)?;
    Ok(principal.multiply(&rate))
}

/// The present value of `periods` payments of `payment` discounted at
/// `interest_rate` a period (`calc_pv`): `payment (1 - (1 +
/// interest_rate)^-periods) / interest_rate`.
///
/// # Errors
///
/// An interest rate of zero; a power that is undefined or out of the
/// budget.
pub fn present_value(
    payment: &Number,
    interest_rate: &Number,
    periods: &Number,
    budget: &mut Budget,
) -> Result<Number, Error> {
    let factor = interest_rate.add(&one(interest_rate));
    let exponent = periods.multiply_integer(-1);
    let discount = factor.power(&exponent, budget)?;
    let remainder = discount.multiply_integer(-1).add(&one(interest_rate));
    let annuity = remainder.divide(interest_rate)?;
    Ok(payment.multiply(&annuity))
}

/// The interest of each period that takes `present` to `future` in `term`
/// periods (`calc_rate`): `(future / present)^(1 / term) - 1`.
///
/// # Errors
///
/// A present value or a term of zero; a power that is undefined or out of
/// the budget.
pub fn periodic_interest_rate(
    future: &Number,
    present: &Number,
    term: &Number,
    budget: &mut Budget,
) -> Result<Number, Error> {
    let ratio = future.divide(present)?;
    let exponent = one(term).divide(term)?;
    let growth = ratio.power(&exponent, budget)?;
    Ok(growth.add(&one(term).negate()))
}

/// The depreciation of an asset in each period of its life, the same in
/// each (`calc_sln`): `(cost - salvage) / life`.
///
/// # Errors
///
/// A life of zero.
pub fn straight_line_depreciation(
    cost: &Number,
    salvage: &Number,
    life: &Number,
) -> Result<Number, Error> {
    let depreciable = cost.subtract(salvage);
    depreciable.divide(life)
}

/// The depreciation of an asset in the period `period` by the sum of the
/// years' digits (`calc_syd`): `(cost - salvage) (life - period + 1) /
/// (life (life + 1) / 2)`.
///
/// # Errors
///
/// A life of zero or of minus one, whose sum of digits is zero.
pub fn sum_of_years_digits_depreciation(
    cost: &Number,
    salvage: &Number,
    life: &Number,
    period: &Number,
) -> Result<Number, Error> {
    let remaining = life.subtract(period).add(&one(life));
    let next = life.add(&one(life));
    let product = life.multiply(&next);
    let digits = product.divide_integer(2)?;
    let share = remaining.divide(&digits)?;
    let depreciable = cost.subtract(salvage);
    Ok(depreciable.multiply(&share))
}

/// The number of payments of `payment` at `interest_rate` a period that
/// reach the future value `future`, in an ordinary annuity (`calc_term`):
/// `ln(1 + future interest_rate / payment) / ln(1 + interest_rate)`, as
/// [`Number::logarithm`] takes it, with upstream's errors.
///
/// # Errors
///
/// A payment or an interest rate of zero, which divide by zero; a
/// logarithm of zero; the budget spent or cancelled.
pub fn payment_period(
    payment: &Number,
    future: &Number,
    interest_rate: &Number,
    budget: &mut Budget,
) -> Result<Number, Error> {
    let factor = interest_rate.add(&one(interest_rate));
    if factor.is_zero() {
        return Err(Error::mathematical(text::LOGARITHM_OF_ZERO));
    }
    let interest = future.multiply(interest_rate);
    let share = interest.divide(payment)?;
    let growth = share.add(&one(interest_rate));
    logarithm_of_growth(&growth, &factor, budget)
}

/// One, at the precision of `like`.
fn one(like: &Number) -> Number {
    Number::integer(like.precision(), 1)
}

/// Zero, at the precision of `like`.
fn zero(like: &Number) -> Number {
    Number::integer(like.precision(), 0)
}

/// Every message of the financial calculations.
#[must_use]
pub fn messages() -> Vec<Message> {
    vec![PERIODS_NOT_POSITIVE]
}
