// SPDX-License-Identifier: GPL-3.0-or-later

//! The financial calculations of lib/financial.vala: each formula on values
//! worked by hand, each undefined operation an error rather than upstream's
//! silent zero, and the double-declining depreciation's period check the
//! right way round.

use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::error::{Error, Kind};
use atomos_calculator_model::financial::{self, Calculation, PERIODS_NOT_POSITIVE};
use atomos_calculator_model::number::{DEFAULT_PRECISION, Number};
use atomos_calculator_model::text::{self, Text};
use atomos_gettext::Message;
use atomos_multiprecision::Rational;
use proptest::prelude::*;

/// `numerator / denominator` at the program's precision.
fn fraction(numerator: i64, denominator: i64) -> Number {
    Number::fraction(DEFAULT_PRECISION, numerator, denominator)
}

/// An integer at the program's precision.
fn whole(value: i64) -> Number {
    Number::integer(DEFAULT_PRECISION, value)
}

/// The budget of the interactive program.
fn budget() -> Budget {
    Budget::new(Limits::interactive())
}

/// A calculation that must succeed.
fn computed(result: Result<Number, Error>) -> Number {
    result.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Whether a result is the expected value to fourteen digits.
fn approximately(result: &Number, expected: f64) -> bool {
    !result.is_complex() && (result.to_double() - expected).abs() <= expected.abs() * 1e-14
}

/// The message of a calculation that must fail.
fn failure(result: Result<Number, Error>) -> (Kind, Message) {
    match result {
        Ok(value) => panic!("a failure, not {}", value.to_double()),
        Err(error) => (error.kind, error.text.message),
    }
}

/// A division by zero.
const DIVISION_BY_ZERO: (Kind, Message) = (Kind::Mathematical, text::DIVISION_BY_ZERO);

/// The logarithm of zero.
const LOGARITHM_OF_ZERO: (Kind, Message) = (Kind::Mathematical, text::LOGARITHM_OF_ZERO);

/// Zero to a negative power.
const ZERO_NEGATIVE_POWER: (Kind, Message) = (Kind::Mathematical, text::ZERO_NEGATIVE_POWER);

#[test]
fn the_ten_calculations_keep_upstreams_words_and_fields() {
    let words: Vec<&str> = Calculation::ALL
        .iter()
        .map(|calculation| calculation.word())
        .collect();
    assert_eq!(
        words,
        [
            "ctrm", "ddb", "fv", "gpm", "pmt", "pv", "rate", "sln", "syd", "term"
        ]
    );
    let fields: Vec<usize> = Calculation::ALL
        .iter()
        .map(|calculation| calculation.arguments())
        .collect();
    assert_eq!(fields, [3, 3, 3, 2, 3, 3, 3, 3, 4, 3]);
}

#[test]
fn the_compounding_term_is_the_logarithm_of_growth_over_that_of_the_rate() {
    let doubling = computed(financial::compounding_term(
        &fraction(1, 10),
        &whole(200),
        &whole(100),
        &mut budget(),
    ));
    assert!(
        approximately(&doubling, 7.272_540_897_341_713),
        "{}",
        doubling.to_double()
    );
    let errors = [
        (fraction(1, 10), whole(200), whole(0)),
        (fraction(1, 10), whole(0), whole(100)),
        (whole(-1), whole(200), whole(100)),
        (whole(0), whole(200), whole(100)),
    ];
    let expected = [
        DIVISION_BY_ZERO,
        LOGARITHM_OF_ZERO,
        LOGARITHM_OF_ZERO,
        DIVISION_BY_ZERO,
    ];
    for ((rate, future, present), expected) in errors.iter().zip(expected) {
        assert_eq!(
            failure(financial::compounding_term(
                rate,
                future,
                present,
                &mut budget()
            )),
            expected
        );
    }
}

#[test]
fn the_double_declining_depreciation_halves_the_book_value_over_a_life_of_two() {
    let cost = whole(1000);
    let life = whole(5);
    let periods = [(1, 400), (2, 240), (3, 144)];
    for (period, expected) in periods.map(|(period, expected)| (whole(period), whole(expected))) {
        let found = computed(financial::double_declining_depreciation(
            &cost,
            &life,
            &period,
            &mut budget(),
        ));
        assert_eq!(
            found.exact(),
            expected.exact(),
            "period {}",
            period.to_double()
        );
    }
    let fourth = computed(financial::double_declining_depreciation(
        &cost,
        &life,
        &whole(4),
        &mut budget(),
    ));
    assert_eq!(fourth.exact(), Some(&Rational::fraction(432, 5)));
    // Upstream rounds the period to the nearest integer.
    let rounded = computed(financial::double_declining_depreciation(
        &cost,
        &life,
        &fraction(26, 10),
        &mut budget(),
    ));
    assert_eq!(rounded.exact(), Some(&Rational::from(144)));
}

#[test]
fn the_double_declining_depreciation_refuses_a_period_that_is_not_positive() {
    let positive = (Kind::Mathematical, PERIODS_NOT_POSITIVE);
    for period in [whole(0), whole(-2), fraction(4, 10)] {
        let result = financial::double_declining_depreciation(
            &whole(1000),
            &whole(5),
            &period,
            &mut budget(),
        );
        assert_eq!(failure(result), positive, "period {}", period.to_double());
    }
    let result =
        financial::double_declining_depreciation(&whole(1000), &whole(0), &whole(1), &mut budget());
    assert_eq!(failure(result), DIVISION_BY_ZERO);
    assert_eq!(
        Text::of(PERIODS_NOT_POSITIVE).to_string(),
        "Error: the number of periods must be positive"
    );
}

#[test]
fn the_double_declining_depreciation_takes_a_step_of_the_budget_per_period() {
    let limits = Limits {
        steps: 3,
        ..Limits::interactive()
    };
    let mut within = Budget::new(limits);
    let third =
        financial::double_declining_depreciation(&whole(1000), &whole(5), &whole(3), &mut within);
    assert_eq!(computed(third).exact(), Some(&Rational::from(144)));
    let mut beyond = Budget::new(limits);
    let fourth =
        financial::double_declining_depreciation(&whole(1000), &whole(5), &whole(4), &mut beyond);
    assert_eq!(
        failure(fourth),
        (Kind::ResourceLimit, text::EVALUATION_TOO_MANY_STEPS)
    );
}

#[test]
fn the_future_value_compounds_each_payment() {
    let value = computed(financial::future_value(
        &whole(100),
        &fraction(1, 10),
        &whole(2),
        &mut budget(),
    ));
    assert_eq!(value.exact(), Some(&Rational::from(210)));
    let free = financial::future_value(&whole(100), &whole(0), &whole(2), &mut budget());
    assert_eq!(failure(free), DIVISION_BY_ZERO);
    let lost = financial::future_value(&whole(100), &whole(-1), &whole(-1), &mut budget());
    assert_eq!(failure(lost), ZERO_NEGATIVE_POWER);
}

#[test]
fn the_gross_profit_margin_divides_the_cost_by_what_the_margin_leaves() {
    let price = computed(financial::gross_profit_margin(&whole(100), &fraction(1, 5)));
    assert_eq!(price.exact(), Some(&Rational::from(125)));
    assert_eq!(
        failure(financial::gross_profit_margin(&whole(100), &whole(1))),
        DIVISION_BY_ZERO
    );
}

#[test]
fn the_periodic_payment_repays_the_principal_with_interest() {
    let payment = computed(financial::periodic_payment(
        &whole(1000),
        &fraction(1, 10),
        &whole(2),
        &mut budget(),
    ));
    assert_eq!(payment.exact(), Some(&Rational::fraction(12_100, 21)));
    let free = financial::periodic_payment(&whole(1000), &whole(0), &whole(2), &mut budget());
    assert_eq!(failure(free), DIVISION_BY_ZERO);
    let lost = financial::periodic_payment(&whole(1000), &whole(-1), &whole(1), &mut budget());
    assert_eq!(failure(lost), ZERO_NEGATIVE_POWER);
}

#[test]
fn the_present_value_discounts_each_payment() {
    let value = computed(financial::present_value(
        &whole(100),
        &fraction(1, 10),
        &whole(2),
        &mut budget(),
    ));
    assert_eq!(value.exact(), Some(&Rational::fraction(21_000, 121)));
    let free = financial::present_value(&whole(100), &whole(0), &whole(2), &mut budget());
    assert_eq!(failure(free), DIVISION_BY_ZERO);
    let lost = financial::present_value(&whole(100), &whole(-1), &whole(1), &mut budget());
    assert_eq!(failure(lost), ZERO_NEGATIVE_POWER);
}

#[test]
fn the_periodic_interest_rate_is_the_root_of_the_growth_less_one() {
    let rate = computed(financial::periodic_interest_rate(
        &whole(121),
        &whole(100),
        &whole(2),
        &mut budget(),
    ));
    assert!(approximately(&rate, 0.1), "{}", rate.to_double());
    let errors = [
        (whole(121), whole(0), whole(2)),
        (whole(121), whole(100), whole(0)),
    ];
    for (future, present, term) in &errors {
        let result = financial::periodic_interest_rate(future, present, term, &mut budget());
        assert_eq!(failure(result), DIVISION_BY_ZERO);
    }
    let lost = financial::periodic_interest_rate(&whole(0), &whole(100), &whole(-1), &mut budget());
    assert_eq!(failure(lost), ZERO_NEGATIVE_POWER);
}

#[test]
fn the_straight_line_depreciation_divides_the_depreciable_cost_evenly() {
    let each = computed(financial::straight_line_depreciation(
        &whole(1000),
        &whole(100),
        &whole(9),
    ));
    assert_eq!(each.exact(), Some(&Rational::from(100)));
    let result = financial::straight_line_depreciation(&whole(1000), &whole(100), &whole(0));
    assert_eq!(failure(result), DIVISION_BY_ZERO);
}

#[test]
fn the_sum_of_the_years_digits_depreciates_most_in_the_first_period() {
    let first = computed(financial::sum_of_years_digits_depreciation(
        &whole(1000),
        &whole(100),
        &whole(9),
        &whole(1),
    ));
    assert_eq!(first.exact(), Some(&Rational::from(180)));
    let last = computed(financial::sum_of_years_digits_depreciation(
        &whole(1000),
        &whole(100),
        &whole(9),
        &whole(9),
    ));
    assert_eq!(last.exact(), Some(&Rational::from(20)));
    for life in [whole(0), whole(-1)] {
        let result = financial::sum_of_years_digits_depreciation(
            &whole(1000),
            &whole(100),
            &life,
            &whole(1),
        );
        assert_eq!(
            failure(result),
            DIVISION_BY_ZERO,
            "life {}",
            life.to_double()
        );
    }
}

#[test]
fn the_payment_period_counts_the_payments_to_the_future_value() {
    let periods = computed(financial::payment_period(
        &whole(100),
        &whole(210),
        &fraction(1, 10),
        &mut budget(),
    ));
    assert!(approximately(&periods, 2.0), "{}", periods.to_double());
    let errors = [
        (whole(0), whole(210), fraction(1, 10)),
        (whole(100), whole(210), whole(0)),
        (whole(100), whole(210), whole(-1)),
        (whole(100), whole(-1000), fraction(1, 10)),
    ];
    let expected = [
        DIVISION_BY_ZERO,
        DIVISION_BY_ZERO,
        LOGARITHM_OF_ZERO,
        LOGARITHM_OF_ZERO,
    ];
    for ((payment, future, rate), expected) in errors.iter().zip(expected) {
        assert_eq!(
            failure(financial::payment_period(
                payment,
                future,
                rate,
                &mut budget()
            )),
            expected
        );
    }
}

#[test]
fn each_calculation_evaluates_its_dialogs_fields_in_order() {
    let cases = [
        (
            Calculation::CompoundingTerm,
            vec![fraction(1, 10), whole(121), whole(100)],
            2.0,
        ),
        (
            Calculation::DoubleDecliningDepreciation,
            vec![whole(1000), whole(5), whole(2)],
            240.0,
        ),
        (
            Calculation::FutureValue,
            vec![whole(100), fraction(1, 10), whole(2)],
            210.0,
        ),
        (
            Calculation::GrossProfitMargin,
            vec![whole(100), fraction(1, 5)],
            125.0,
        ),
        (
            Calculation::PeriodicPayment,
            vec![whole(1000), fraction(1, 10), whole(2)],
            12_100.0 / 21.0,
        ),
        (
            Calculation::PresentValue,
            vec![whole(100), fraction(1, 10), whole(2)],
            21_000.0 / 121.0,
        ),
        (
            Calculation::PeriodicInterestRate,
            vec![whole(121), whole(100), whole(2)],
            0.1,
        ),
        (
            Calculation::StraightLineDepreciation,
            vec![whole(1000), whole(100), whole(9)],
            100.0,
        ),
        (
            Calculation::SumOfYearsDigitsDepreciation,
            vec![whole(1000), whole(100), whole(9), whole(1)],
            180.0,
        ),
        (
            Calculation::PaymentPeriod,
            vec![whole(100), whole(210), fraction(1, 10)],
            2.0,
        ),
    ];
    for (calculation, arguments, expected) in cases {
        assert_eq!(arguments.len(), calculation.arguments());
        let result = computed(calculation.evaluate(&arguments, &mut budget()));
        assert!(
            approximately(&result, expected),
            "{}: {}",
            calculation.word(),
            result.to_double()
        );
    }
}

#[test]
fn a_calculation_given_another_number_of_fields_says_how_many_it_takes() {
    let error = Calculation::DoubleDecliningDepreciation
        .evaluate(&[whole(1), whole(2)], &mut budget())
        .expect_err("ddb takes three");
    assert_eq!(error.kind, Kind::Invalid);
    assert_eq!(error.text.message, text::FUNCTION_ARGUMENT_COUNT);
    assert_eq!(
        error.text.to_string(),
        "Function \u{201c}ddb\u{201d} takes 3 arguments"
    );
    let error = Calculation::GrossProfitMargin
        .evaluate(&[], &mut budget())
        .expect_err("gpm takes two");
    assert_eq!(
        error.text.to_string(),
        "Function \u{201c}gpm\u{201d} takes 2 arguments"
    );
}

#[test]
fn the_one_message_of_the_calculations_is_upstreams() {
    assert_eq!(
        financial::messages(),
        [Message::new(
            "Error: the number of periods must be positive"
        )]
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// The sum-of-the-years'-digits shares of every period of a life add
    /// up to the depreciable cost, exactly.
    #[test]
    fn sum_of_years_digits_shares_add_up_to_the_depreciable_cost(
        cost in -1_000_000i64..1_000_000,
        salvage in -1_000_000i64..1_000_000,
        life in 1..40i64,
    ) {
        let mut total = whole(0);
        for period in 1..=life {
            let share = financial::sum_of_years_digits_depreciation(&whole(cost), &whole(salvage), &whole(life), &whole(period));
            prop_assert!(share.is_ok());
            if let Ok(share) = share {
                total = total.add(&share);
            }
        }
        prop_assert_eq!(total.exact(), Some(&Rational::from(cost - salvage)));
    }

    /// The double-declining balance never depreciates more than the cost
    /// left: the depreciation of every period of a life of two or more is
    /// within the cost and falls from period to period.
    #[test]
    fn double_declining_periods_fall_and_stay_within_the_cost(
        cost in 1i64..1_000_000,
        life in 2i64..30,
        period in 1i64..30,
    ) {
        let this = financial::double_declining_depreciation(&whole(cost), &whole(life), &whole(period), &mut budget());
        let next = financial::double_declining_depreciation(&whole(cost), &whole(life), &whole(period + 1), &mut budget());
        prop_assert!(this.is_ok() && next.is_ok());
        if let (Ok(this), Ok(next)) = (this, next) {
            prop_assert!(this.compare(&whole(cost)).is_le());
            prop_assert!(next.compare(&this).is_le());
            prop_assert!(!next.is_negative());
        }
    }
}
