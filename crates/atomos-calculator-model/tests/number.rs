// SPDX-License-Identifier: GPL-3.0-or-later

//! GNOME Calculator 51.1's tests/test-number.vala, function by function:
//! every grid of upstream's test functions but `test_polar`, at upstream's precision of
//! 1000 bits, compared as upstream compares (`double_matches`: the doubles
//! written with six decimals, a negative zero written as zero). Upstream
//! stopped at the first mismatch of a function and counted functions; here
//! every point is checked and counted, and a function's mismatches are
//! reported together, each with the upstream line of its check.
//!
//! The defects of the upstream file (the porting specification, 11.3) are
//! mended rather than copied: the four functions that never passed are
//! asserted like the others, `test_i` asks both components, the unsigned
//! right shift is tested, `is_integer` is fed non-integers, zero to a
//! negative or zero power is the error it is, the modulus takes negative
//! operands, and the sine and cosine grids are exact and closed. Upstream's
//! zero answers with an error set become the port's errors (13 #2), and
//! each such point says so. `test_polar` tested `Number.polar`, which
//! nothing of upstream's but that test calls; the port has no such
//! function, and the sine and cosine it composed are tested below.

use std::f64::consts::{E, PI};

use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::error::{Error, Kind};
use atomos_calculator_model::number::{AngleUnit, Number, RandomStream, literal};
use atomos_calculator_model::text::{self, Text};
use atomos_gettext::Message;
use atomos_multiprecision::Rational;
use proptest::prelude::*;

/// The precision upstream's tests compute at: `Number.precision`'s default.
const NUMBER_PRECISION: u32 = 1000;

/// The points of one upstream function checked so far, and those that
/// differ from upstream's expectation.
struct GridTally {
    function: &'static str,
    points: usize,
    mismatches: Vec<String>,
}

impl GridTally {
    /// A tally of the upstream function named, with its line.
    fn new(function: &'static str) -> Self {
        Self {
            function,
            points: 0,
            mismatches: Vec::new(),
        }
    }

    /// One point: what the call gave against what upstream expects, the
    /// call described only where they differ.
    fn compare(&mut self, line: u32, call: impl FnOnce() -> String, found: &str, expected: &str) {
        self.points += 1;
        if found != expected {
            self.mismatches.push(format!(
                "test-number.vala:{line}: {} -> {found}, expected {expected}",
                call()
            ));
        }
    }

    /// Every point agrees, and the grid had as many as upstream's.
    fn conclude(self, points: usize) {
        assert!(
            self.mismatches.is_empty(),
            "{} of {} points of {} differ from upstream's expectation:\n{}",
            self.mismatches.len(),
            self.points,
            self.function,
            self.mismatches.join("\n")
        );
        assert_eq!(
            self.points, points,
            "{} checks as many points as its grid has",
            self.function
        );
    }
}

/// A budget without bounds, as the interactive program evaluates.
fn number_budget() -> Budget {
    Budget::new(Limits::interactive())
}

/// An integer at the tests' precision (`Number.integer`).
fn integer_number(value: i32) -> Number {
    Number::integer(NUMBER_PRECISION, i64::from(value))
}

/// A double at the tests' precision (`Number.double`).
fn double_number(value: f64) -> Number {
    Number::double(NUMBER_PRECISION, value)
}

/// `real + imaginary i` made as upstream makes it, of two integers
/// (`Number.complex`).
fn gaussian_number(real: i32, imaginary: i32) -> Number {
    Number::complex(&integer_number(real), &integer_number(imaginary))
}

/// A double with six decimals, a negative zero as zero (`double_string`).
fn double_text(value: f64) -> String {
    let written = format!("{value:.6}");
    if written == "-0.000000" {
        "0.000000".to_owned()
    } else {
        written
    }
}

/// A number's double as `double_matches` compares it.
fn number_text(number: &Number) -> String {
    double_text(number.to_double())
}

/// An operation's double, or the error it answered.
fn outcome_text(result: &Result<Number, Error>) -> String {
    match result {
        Ok(number) => number_text(number),
        Err(error) => format!(
            "refused ({}): {}",
            error.kind.word(),
            atomos_error::said(error)
        ),
    }
}

/// An operation's integer, or the error it answered.
fn integer_outcome(result: &Result<Number, Error>) -> String {
    match result {
        Ok(number) => number.to_integer().to_string(),
        Err(error) => format!(
            "refused ({}): {}",
            error.kind.word(),
            atomos_error::said(error)
        ),
    }
}

/// What [`outcome_text`] says of an operation refused with the message.
fn refusal_text(message: Message) -> String {
    format!(
        "refused ({}): {}",
        Kind::Mathematical.word(),
        Text::of(message)
    )
}

/// The integers -10 to 10, upstream's usual axis.
fn integer_axis() -> impl Iterator<Item = i32> + Clone {
    -10..=10
}

/// Every pair of the usual axis, `a` outer and `b` inner as upstream loops.
fn pair_grid() -> impl Iterator<Item = (i32, i32)> {
    integer_axis().flat_map(|first| integer_axis().map(move |second| (first, second)))
}

/// -10.0 to 10.0 in steps of a tenth, each `ai / 10.0` as upstream makes it.
fn tenth_grid() -> impl Iterator<Item = f64> {
    (-100..=100).map(|tenths| f64::from(tenths) / 10.0)
}

/// `a^b` as upstream's reference computes it: repeated multiplication or
/// division of a double.
fn repeated_power(base: i32, exponent: i32) -> f64 {
    let mut expected = 1.0;
    let base = f64::from(base);
    if exponent < 0 {
        for _ in exponent..0 {
            expected /= base;
        }
    } else {
        for _ in 0..exponent {
            expected *= base;
        }
    }
    expected
}

/// What upstream's `xpowy` grids expect of `a^b`, written as compared: a
/// zero base to a negative or zero power is an error (upstream expected
/// 0.0 and left the error it set unread), to a positive power zero.
fn power_expectation(base: i32, exponent: i32) -> String {
    match (base, exponent) {
        (0, ..0) => refusal_text(text::ZERO_NEGATIVE_POWER),
        (0, 0) => refusal_text(text::ZERO_POWER_ZERO),
        _ => double_text(repeated_power(base, exponent)),
    }
}

/// The floored remainder upstream's `mod` gives, of the divisor's sign
/// (test-equation.vala:549-558: `-1 mod 7` = 6, `21 mod -9` = -6).
fn floored_remainder(dividend: i64, divisor: i64) -> i64 {
    let remainder = dividend % divisor;
    if remainder != 0 && (remainder < 0) != (divisor < 0) {
        remainder + divisor
    } else {
        remainder
    }
}

/// The prime factors by trial division, as upstream's reference
/// `factorize` (:1057) finds them: below two, the number itself.
fn reference_factors(number: i32) -> Vec<i32> {
    if number < 2 {
        return vec![number];
    }
    let mut factors = Vec::new();
    let mut rest = number;
    let mut factor = 2;
    while rest > 1 {
        if rest % factor == 0 {
            factors.push(factor);
            rest /= factor;
        } else {
            factor += 1;
        }
    }
    factors
}

/// A list of integers as upstream's failure message writes it.
fn listed<T: ToString>(values: impl IntoIterator<Item = T>) -> String {
    values
        .into_iter()
        .map(|value| value.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// `test_integer` (:26): an integer comes back from `to_integer`.
#[test]
fn integers_round_trip_through_to_integer() {
    let mut tally = GridTally::new("test_integer (:26)");
    for value in integer_axis() {
        let found = integer_number(value).to_integer();
        tally.compare(
            31,
            || format!("Number.integer ({value}).to_integer ()"),
            &found.to_string(),
            &value.to_string(),
        );
    }
    tally.conclude(21);
}

/// `test_unsigned_integer` (:41): a natural number comes back from
/// `to_unsigned_integer`.
#[test]
fn naturals_round_trip_through_to_unsigned() {
    let mut tally = GridTally::new("test_unsigned_integer (:41)");
    for value in 0..=10u64 {
        let found = Number::unsigned(NUMBER_PRECISION, value).to_unsigned();
        tally.compare(
            46,
            || format!("Number.unsigned_integer ({value}).to_unsigned_integer ()"),
            &found.to_string(),
            &value.to_string(),
        );
    }
    tally.conclude(11);
}

/// `test_fraction` (:56): a fraction is the quotient of its terms.
#[test]
fn fractions_come_out_as_their_quotients() {
    let mut tally = GridTally::new("test_fraction (:56)");
    for numerator in 0..=10 {
        for denominator in 1..=10 {
            let found = Number::fraction(
                NUMBER_PRECISION,
                i64::from(numerator),
                i64::from(denominator),
            );
            let expected = f64::from(numerator) / f64::from(denominator);
            tally.compare(
                64,
                || format!("Number.fraction ({numerator}, {denominator})"),
                &number_text(&found),
                &double_text(expected),
            );
        }
    }
    tally.conclude(110);
}

/// `test_double` (:75): a double comes back from `to_double` exactly.
#[test]
fn doubles_round_trip_exactly_through_to_double() {
    let mut tally = GridTally::new("test_double (:75)");
    for halves in -20..=20 {
        let value = f64::from(halves) / 2.0;
        let found = double_number(value).to_double();
        tally.compare(
            80,
            || format!("Number.double ({value:.6}).to_double ()"),
            &found.to_bits().to_string(),
            &value.to_bits().to_string(),
        );
    }
    tally.conclude(41);
}

/// `test_complex` (:90), which upstream never counted as passed: a complex
/// number keeps both integer components.
#[test]
fn complex_numbers_keep_both_integer_components() {
    let mut tally = GridTally::new("test_complex (:90)");
    for (real, imaginary) in pair_grid() {
        let number = gaussian_number(real, imaginary);
        let found = format!(
            "{}{:+}i",
            number.real_component().to_integer(),
            number.imaginary_component().to_integer()
        );
        tally.compare(
            99,
            || format!("Number.complex ({real}{imaginary:+}i)"),
            &found,
            &format!("{real}{imaginary:+}i"),
        );
    }
    tally.conclude(441);
}

/// `test_i` (:128), which asked whether both components were wrong (`&&`):
/// the imaginary unit is 0 + 1i, both components asked.
#[test]
fn the_imaginary_unit_is_zero_plus_one_i() {
    let mut tally = GridTally::new("test_i (:128)");
    let number = Number::imaginary_unit(NUMBER_PRECISION);
    let found = format!(
        "{}{:+}i",
        number.real_component().to_integer(),
        number.imaginary_component().to_integer()
    );
    tally.compare(131, || "Number.i ()".to_owned(), &found, "0+1i");
    tally.conclude(1);
}

/// `test_pi` (:140): pi is the double's pi.
#[test]
fn pi_matches_the_doubles_pi() {
    let mut tally = GridTally::new("test_pi (:140)");
    tally.compare(
        144,
        || "Number.pi ()".to_owned(),
        &number_text(&Number::pi(NUMBER_PRECISION)),
        &double_text(PI),
    );
    tally.conclude(1);
}

/// `test_tau` (:153): tau is twice the double's pi.
#[test]
fn tau_is_twice_the_doubles_pi() {
    let mut tally = GridTally::new("test_tau (:153)");
    let found = number_text(&Number::tau(NUMBER_PRECISION));
    tally.compare(
        157,
        || "Number.tau ()".to_owned(),
        &found,
        &double_text(PI * 2.0),
    );
    tally.conclude(1);
}

/// `test_eulers` (:166): Euler's number is the double's e.
#[test]
fn eulers_number_matches_the_doubles_e() {
    let mut tally = GridTally::new("test_eulers (:166)");
    let found = number_text(&Number::euler(NUMBER_PRECISION));
    tally.compare(
        170,
        || "Number.eulers ()".to_owned(),
        &found,
        &double_text(E),
    );
    tally.conclude(1);
}

/// `test_string` (:179): a decimal literal reads as its integer
/// (`mp_set_from_string`).
#[test]
fn decimal_literals_read_as_their_integers() {
    let mut tally = GridTally::new("test_string (:179)");
    for value in integer_axis() {
        let written = value.to_string();
        let found = literal::read(&written, 10, NUMBER_PRECISION).map_or_else(
            |error| format!("refused: {}", atomos_error::said(&error)),
            |number| number.to_integer().to_string(),
        );
        tally.compare(
            191,
            || format!("mp_set_from_string (\"{written}\")"),
            &found,
            &written,
        );
    }
    tally.conclude(21);
}

/// `test_sgn` (:201): the signum of an integer is -1, 0 or 1.
#[test]
fn signum_is_minus_one_zero_or_one() {
    let mut tally = GridTally::new("test_sgn (:201)");
    for value in integer_axis() {
        let found = integer_number(value).signum().to_integer();
        tally.compare(
            211,
            || format!("({value}).sgn ()"),
            &found.to_string(),
            &value.signum().to_string(),
        );
    }
    tally.conclude(21);
}

/// `test_invert_sign` (:221): negation inverts the sign.
#[test]
fn negation_inverts_the_sign() {
    let mut tally = GridTally::new("test_invert_sign (:221)");
    for value in integer_axis() {
        let found = integer_number(value).negate().to_integer();
        tally.compare(
            227,
            || format!("({value}).invert_sign ()"),
            &found.to_string(),
            &(-value).to_string(),
        );
    }
    tally.conclude(21);
}

/// `test_abs` (:237): the absolute value drops the sign.
#[test]
fn absolute_value_drops_the_sign() {
    let mut tally = GridTally::new("test_abs (:237)");
    for value in integer_axis() {
        let found = integer_number(value).absolute().to_integer();
        tally.compare(
            243,
            || format!("({value}).abs ()"),
            &found.to_string(),
            &value.abs().to_string(),
        );
    }
    tally.conclude(21);
}

/// `test_arg` (:253), which upstream never counted as passed: the argument
/// is `atan2 (b, a)`, a real one. Upstream's argument of zero was zero
/// with an error set; the port answers the error (13 #2), and so this
/// point expects it.
#[test]
fn argument_matches_atan2_and_refuses_zero() {
    let mut tally = GridTally::new("test_arg (:253)");
    for (real, imaginary) in pair_grid() {
        let result = gaussian_number(real, imaginary).argument(AngleUnit::Radians);
        let found = match &result {
            Ok(argument) if !argument.imaginary_component().is_zero() => {
                format!(
                    "{}{}i",
                    number_text(argument),
                    number_text(&argument.imaginary_component())
                )
            }
            _ => outcome_text(&result),
        };
        let expected = if real == 0 && imaginary == 0 {
            refusal_text(text::ARGUMENT_OF_ZERO)
        } else {
            double_text(f64::from(imaginary).atan2(f64::from(real)))
        };
        tally.compare(
            262,
            || format!("({real}{imaginary:+}i).arg ()"),
            &found,
            &expected,
        );
    }
    tally.conclude(441);
}

/// `test_conjugate` (:271), which upstream never counted as passed: the
/// conjugate negates the imaginary part.
#[test]
fn conjugate_negates_the_imaginary_part() {
    let mut tally = GridTally::new("test_conjugate (:271)");
    for (real, imaginary) in pair_grid() {
        let number = gaussian_number(real, imaginary).conjugate();
        let found = format!(
            "{}{:+}i",
            number.real_component().to_integer(),
            number.imaginary_component().to_integer()
        );
        tally.compare(
            281,
            || format!("({real}{imaginary:+}i).conjugate ()"),
            &found,
            &format!("{real}{:+}i", -imaginary),
        );
    }
    tally.conclude(441);
}

/// `test_real_component` (:290): the real component is the real part.
#[test]
fn real_component_is_the_real_part() {
    let mut tally = GridTally::new("test_real_component (:290)");
    for (real, imaginary) in pair_grid() {
        let found = gaussian_number(real, imaginary)
            .real_component()
            .to_integer();
        tally.compare(
            298,
            || format!("({real}{imaginary:+}i).real_component ()"),
            &found.to_string(),
            &real.to_string(),
        );
    }
    tally.conclude(441);
}

/// `test_imaginary_component` (:309): the imaginary component is the
/// imaginary part.
#[test]
fn imaginary_component_is_the_imaginary_part() {
    let mut tally = GridTally::new("test_imaginary_component (:309)");
    for (real, imaginary) in pair_grid() {
        let found = gaussian_number(real, imaginary)
            .imaginary_component()
            .to_integer();
        tally.compare(
            317,
            || format!("({real}{imaginary:+}i).imaginary_component ()"),
            &found.to_string(),
            &imaginary.to_string(),
        );
    }
    tally.conclude(441);
}

/// `test_integer_component` (:342): the integer component truncates
/// towards zero.
#[test]
fn integer_component_truncates_towards_zero() {
    let mut tally = GridTally::new("test_integer_component (:342)");
    for value in tenth_grid() {
        let found = double_number(value).integer_component();
        tally.compare(
            349,
            || format!("({value:.6}).integer_component ()"),
            &number_text(&found),
            &double_text(value.trunc()),
        );
    }
    tally.conclude(201);
}

/// `test_fractional_component` (:359): the fractional component keeps the
/// sign of the number.
#[test]
fn fractional_component_keeps_the_numbers_sign() {
    let mut tally = GridTally::new("test_fractional_component (:359)");
    for value in tenth_grid() {
        let found = double_number(value).fractional_component();
        tally.compare(
            366,
            || format!("({value:.6}).fractional_component ()"),
            &number_text(&found),
            &double_text(value - value.trunc()),
        );
    }
    tally.conclude(201);
}

/// `test_fractional_part` (:376): the fractional part is the distance
/// above the floor.
#[test]
fn fractional_part_is_the_distance_above_the_floor() {
    let mut tally = GridTally::new("test_fractional_part (:376)");
    for value in tenth_grid() {
        let found = double_number(value).fractional_part();
        tally.compare(
            383,
            || format!("({value:.6}).fractional_part ()"),
            &outcome_text(&found),
            &double_text(value - value.floor()),
        );
    }
    tally.conclude(201);
}

/// `test_floor` (:393): the floor rounds towards negative infinity.
#[test]
fn floor_rounds_towards_negative_infinity() {
    let mut tally = GridTally::new("test_floor (:393)");
    for value in tenth_grid() {
        let found = double_number(value).floor();
        tally.compare(
            400,
            || format!("({value:.6}).floor ()"),
            &outcome_text(&found),
            &double_text(value.floor()),
        );
    }
    tally.conclude(201);
}

/// `test_ceiling` (:410): the ceiling rounds towards positive infinity.
#[test]
fn ceiling_rounds_towards_positive_infinity() {
    let mut tally = GridTally::new("test_ceiling (:410)");
    for value in tenth_grid() {
        let found = double_number(value).ceiling();
        tally.compare(
            417,
            || format!("({value:.6}).ceiling ()"),
            &outcome_text(&found),
            &double_text(value.ceil()),
        );
    }
    tally.conclude(201);
}

/// `test_round` (:427): rounding takes a half away from zero, as C's
/// `round` does.
#[test]
fn rounding_takes_halves_away_from_zero() {
    let mut tally = GridTally::new("test_round (:427)");
    for value in tenth_grid() {
        let found = double_number(value).round();
        tally.compare(
            434,
            || format!("({value:.6}).round ()"),
            &outcome_text(&found),
            &double_text(value.round()),
        );
    }
    tally.conclude(201);
}

/// `test_reciprocal` (:444): the reciprocal of an integer and back.
#[test]
fn reciprocals_invert_both_ways() {
    let mut tally = GridTally::new("test_reciprocal (:444)");
    for value in integer_axis().filter(|value| *value != 0) {
        let value = f64::from(value);
        let expected = 1.0 / value;
        let found = double_number(value)
            .reciprocal()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        tally.compare(
            453,
            || format!("({value:.6}).reciprocal ()"),
            &number_text(&found),
            &double_text(expected),
        );
        let back = double_number(expected)
            .reciprocal()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        tally.compare(
            460,
            || format!("({expected:.6}).reciprocal ()"),
            &number_text(&back),
            &double_text(value),
        );
    }
    tally.conclude(40);
}

/// `test_epowy` (:470): `e^x` matches the double's `exp`. Upstream's
/// `epowy` is called by nothing but this test; `e^x` is evaluated as a
/// power of Euler's number, and that is what is tested.
#[test]
fn exponential_matches_the_doubles_exp() {
    let mut tally = GridTally::new("test_epowy (:470)");
    for value in tenth_grid() {
        let found =
            Number::euler(NUMBER_PRECISION).power(&double_number(value), &mut number_budget());
        tally.compare(
            477,
            || format!("({value:.6}).epowy ()"),
            &outcome_text(&found),
            &double_text(value.exp()),
        );
    }
    tally.conclude(201);
}

/// `test_xpowy` (:487): an integer to an integer power is the repeated
/// product; zero to a negative or zero power is an error, which upstream
/// expected as 0.0 without reading the error it set.
#[test]
fn integer_powers_match_repeated_multiplication() {
    let mut tally = GridTally::new("test_xpowy (:487)");
    for (base, exponent) in pair_grid() {
        let found = integer_number(base).power(&integer_number(exponent), &mut number_budget());
        tally.compare(
            510,
            || format!("({base}).xpowy ({exponent})"),
            &outcome_text(&found),
            &power_expectation(base, exponent),
        );
    }
    tally.conclude(441);
}

/// `test_xpowy_integer` (:521): as `test_xpowy`, with the exponent an
/// integer of the machine.
#[test]
fn machine_integer_powers_match_repeated_multiplication() {
    let mut tally = GridTally::new("test_xpowy_integer (:521)");
    for (base, exponent) in pair_grid() {
        let found = integer_number(base).power_integer(i64::from(exponent), &mut number_budget());
        tally.compare(
            544,
            || format!("({base}).xpowy_integer ({exponent})"),
            &outcome_text(&found),
            &power_expectation(base, exponent),
        );
    }
    tally.conclude(441);
}

/// Zero to a zero power is the error it is however the zero exponent is
/// reached: an exact integer, which `Number::power` takes as a power by an
/// integer, as the grid of `test_xpowy` asks it, and `pi - pi`, a zero no
/// fraction holds, which it takes itself.
#[test]
fn zero_to_a_zero_power_is_undefined_whether_the_zero_is_exact_or_not() {
    let pi = Number::pi(NUMBER_PRECISION);
    let inexact = pi.subtract(&pi);
    assert!(inexact.is_zero() && inexact.exact().is_none());
    for exponent in [integer_number(0), inexact] {
        assert_eq!(
            outcome_text(&integer_number(0).power(&exponent, &mut number_budget())),
            refusal_text(text::ZERO_POWER_ZERO),
            "0^{exponent:?}"
        );
    }
}

/// `test_root3` (:555): the cube root matches `cbrt`, negative radicands
/// included.
#[test]
fn cube_roots_match_the_doubles_cbrt() {
    let mut tally = GridTally::new("test_root3 (:555)");
    for value in integer_axis() {
        let value = f64::from(value);
        let found = double_number(value).root(3, &mut number_budget());
        tally.compare(
            561,
            || format!("({value:.6}).root (3)"),
            &outcome_text(&found),
            &double_text(value.cbrt()),
        );
    }
    tally.conclude(21);
}

/// `test_sqrt` (:571): the square root matches `sqrt`.
#[test]
fn square_roots_match_the_doubles_sqrt() {
    let mut tally = GridTally::new("test_sqrt (:571)");
    for value in 0..=10 {
        let value = f64::from(value);
        let found = double_number(value).square_root(&mut number_budget());
        tally.compare(
            577,
            || format!("({value:.6}).sqrt ()"),
            &outcome_text(&found),
            &double_text(value.sqrt()),
        );
    }
    tally.conclude(11);
}

/// `test_ln` (:587): the natural logarithm matches `log`.
#[test]
fn natural_logarithms_match_the_doubles_ln() {
    let mut tally = GridTally::new("test_ln (:587)");
    for value in 1..=10 {
        let value = f64::from(value);
        let found = double_number(value).natural_logarithm();
        tally.compare(
            593,
            || format!("({value:.6}).ln ()"),
            &outcome_text(&found),
            &double_text(value.ln()),
        );
    }
    tally.conclude(10);
}

/// `test_logarithm2` (:603): the logarithm to base two matches `log2`.
#[test]
fn logarithms_to_base_two_match_the_doubles_log2() {
    let mut tally = GridTally::new("test_logarithm2 (:603)");
    for value in 1..=10 {
        let value = f64::from(value);
        let found = double_number(value)
            .logarithm(&integer_number(2), &mut Budget::new(Limits::interactive()));
        tally.compare(
            609,
            || format!("({value:.6}).logarithm (2)"),
            &outcome_text(&found),
            &double_text(value.log2()),
        );
    }
    tally.conclude(10);
}

/// `test_logarithm10` (:619): the logarithm to base ten matches `log10`.
#[test]
fn logarithms_to_base_ten_match_the_doubles_log10() {
    let mut tally = GridTally::new("test_logarithm10 (:619)");
    for value in 1..=10 {
        let value = f64::from(value);
        let found = double_number(value)
            .logarithm(&integer_number(10), &mut Budget::new(Limits::interactive()));
        tally.compare(
            625,
            || format!("({value:.6}).logarithm (10)"),
            &outcome_text(&found),
            &double_text(value.log10()),
        );
    }
    tally.conclude(10);
}

/// `test_is_zero` (:635): only zero is zero.
#[test]
fn only_zero_is_zero() {
    let mut tally = GridTally::new("test_is_zero (:635)");
    for value in integer_axis() {
        let found = integer_number(value).is_zero();
        tally.compare(
            641,
            || format!("({value}).is_zero ()"),
            &found.to_string(),
            &(value == 0).to_string(),
        );
    }
    tally.conclude(21);
}

/// `test_is_negative` (:651): only what is below zero is negative.
#[test]
fn only_values_below_zero_are_negative() {
    let mut tally = GridTally::new("test_is_negative (:651)");
    for value in integer_axis() {
        let found = integer_number(value).is_negative();
        tally.compare(
            657,
            || format!("({value}).is_negative ()"),
            &found.to_string(),
            &(value < 0).to_string(),
        );
    }
    tally.conclude(21);
}

/// `test_is_integer` (:667), which fed only integers: integers are
/// integers, and so is no half, no tenth between them and no number with
/// an imaginary part.
#[test]
fn only_real_whole_numbers_are_integers() {
    let mut tally = GridTally::new("test_is_integer (:667)");
    for value in integer_axis() {
        let found = integer_number(value).is_integer();
        tally.compare(
            673,
            || format!("({value}).is_integer ()"),
            &found.to_string(),
            "true",
        );
    }
    for odd in (-19..=19).step_by(2) {
        let found = Number::fraction(NUMBER_PRECISION, odd, 2).is_integer();
        tally.compare(
            673,
            || format!("({odd}/2).is_integer ()"),
            &found.to_string(),
            "false",
        );
    }
    for tenths in -100..=100 {
        let found = double_number(f64::from(tenths) / 10.0).is_integer();
        let expected = (tenths % 10 == 0).to_string();
        tally.compare(
            673,
            || format!("({tenths}/10).is_integer ()"),
            &found.to_string(),
            &expected,
        );
    }
    for (real, imaginary) in pair_grid().filter(|(_, imaginary)| *imaginary != 0) {
        let found = gaussian_number(real, imaginary).is_integer();
        tally.compare(
            673,
            || format!("({real}{imaginary:+}i).is_integer ()"),
            &found.to_string(),
            "false",
        );
    }
    tally.conclude(21 + 20 + 201 + 420);
}

/// `test_is_natural` (:683): the naturals are the integers from zero.
#[test]
fn naturals_are_the_integers_from_zero() {
    let mut tally = GridTally::new("test_is_natural (:683)");
    for value in integer_axis() {
        let found = integer_number(value).is_natural();
        tally.compare(
            689,
            || format!("({value}).is_natural ()"),
            &found.to_string(),
            &(value >= 0).to_string(),
        );
    }
    tally.conclude(21);
}

/// `test_is_complex` (:699): only an imaginary part other than zero makes
/// a number complex.
#[test]
fn only_an_imaginary_part_makes_a_number_complex() {
    let mut tally = GridTally::new("test_is_complex (:699)");
    for (real, imaginary) in pair_grid() {
        let found = gaussian_number(real, imaginary).is_complex();
        tally.compare(
            707,
            || format!("({real}{imaginary:+}i).is_complex ()"),
            &found.to_string(),
            &(imaginary != 0).to_string(),
        );
    }
    tally.conclude(441);
}

/// `test_factorial` (:718): the factorial is the product of one to n.
#[test]
fn factorials_are_products_of_one_to_n() {
    let mut tally = GridTally::new("test_factorial (:718)");
    for value in 0..=10 {
        let found = integer_number(value).factorial(&mut number_budget());
        let expected: i64 = (2..=i64::from(value)).product();
        tally.compare(
            726,
            || format!("({value}).factorial ()"),
            &integer_outcome(&found),
            &expected.to_string(),
        );
    }
    tally.conclude(11);
}

/// `test_add` (:736): integers add as the machine's.
#[test]
fn integers_add_as_the_machines() {
    let mut tally = GridTally::new("test_add (:736)");
    for (first, second) in pair_grid() {
        let found = integer_number(first)
            .add(&integer_number(second))
            .to_integer();
        tally.compare(
            744,
            || format!("({first}).add ({second})"),
            &found.to_string(),
            &(first + second).to_string(),
        );
    }
    tally.conclude(441);
}

/// `test_subtract` (:755): integers subtract as the machine's.
#[test]
fn integers_subtract_as_the_machines() {
    let mut tally = GridTally::new("test_subtract (:755)");
    for (first, second) in pair_grid() {
        let found = integer_number(first)
            .subtract(&integer_number(second))
            .to_integer();
        tally.compare(
            763,
            || format!("({first}).subtract ({second})"),
            &found.to_string(),
            &(first - second).to_string(),
        );
    }
    tally.conclude(441);
}

/// `test_multiply` (:774): integers multiply as the machine's.
#[test]
fn integers_multiply_as_the_machines() {
    let mut tally = GridTally::new("test_multiply (:774)");
    for (first, second) in pair_grid() {
        let found = integer_number(first)
            .multiply(&integer_number(second))
            .to_integer();
        tally.compare(
            782,
            || format!("({first}).multiply ({second})"),
            &found.to_string(),
            &(first * second).to_string(),
        );
    }
    tally.conclude(441);
}

/// `test_multiply_integer` (:793): a number times a machine integer.
#[test]
fn numbers_multiply_by_machine_integers() {
    let mut tally = GridTally::new("test_multiply_integer (:793)");
    for (first, second) in pair_grid() {
        let found = integer_number(first)
            .multiply_integer(i64::from(second))
            .to_integer();
        tally.compare(
            801,
            || format!("({first}).multiply_integer ({second})"),
            &found.to_string(),
            &(first * second).to_string(),
        );
    }
    tally.conclude(441);
}

/// `test_divide` (:812): a product divided by a factor is the other.
#[test]
fn products_divide_back_into_their_factors() {
    let mut tally = GridTally::new("test_divide (:812)");
    for (quotient, divisor) in pair_grid().filter(|(_, divisor)| *divisor != 0) {
        let dividend = quotient * divisor;
        let found = integer_number(dividend).divide(&integer_number(divisor));
        tally.compare(
            823,
            || format!("({dividend}).divide ({divisor})"),
            &integer_outcome(&found),
            &quotient.to_string(),
        );
    }
    tally.conclude(420);
}

/// `test_divide_integer` (:834): as `test_divide`, by a machine integer.
#[test]
fn products_divide_back_by_machine_integers() {
    let mut tally = GridTally::new("test_divide_integer (:834)");
    for (quotient, divisor) in pair_grid().filter(|(_, divisor)| *divisor != 0) {
        let dividend = quotient * divisor;
        let found = integer_number(dividend).divide_integer(i64::from(divisor));
        tally.compare(
            845,
            || format!("({dividend}).divide_integer ({divisor})"),
            &integer_outcome(&found),
            &quotient.to_string(),
        );
    }
    tally.conclude(420);
}

/// `test_modulus_divide` (:856), which took only a dividend from zero and
/// a divisor from one: the modulus of every pair of the usual axis but a
/// divisor of zero is the floored remainder, of the divisor's sign, as
/// test-equation.vala:549-558 shows for negative operands.
#[test]
fn modulus_is_the_floored_remainder_of_the_divisors_sign() {
    let mut tally = GridTally::new("test_modulus_divide (:856)");
    for (dividend, divisor) in pair_grid().filter(|(_, divisor)| *divisor != 0) {
        let found = integer_number(dividend).modulus(&integer_number(divisor));
        let expected = floored_remainder(i64::from(dividend), i64::from(divisor));
        tally.compare(
            864,
            || format!("({dividend}).modulus_divide ({divisor})"),
            &integer_outcome(&found),
            &expected.to_string(),
        );
    }
    tally.conclude(420);
}

/// The angles of a closed circle from -pi to pi in sixteenths of a half
/// circle, written in each unit, beside the angle in radians as a double.
/// Upstream summed pi / 16 in doubles and stopped short of pi, in radians
/// only.
fn circle_grid() -> impl Iterator<Item = (AngleUnit, f64, f64)> {
    [
        (AngleUnit::Radians, PI),
        (AngleUnit::Degrees, 180.0),
        (AngleUnit::Gradians, 200.0),
    ]
    .into_iter()
    .flat_map(|(unit, half_circle)| {
        (-16..=16).map(move |sixteenths| {
            let share = f64::from(sixteenths) / 16.0;
            (unit, half_circle * share, PI * share)
        })
    })
}

/// `test_sin` (:875): the sine matches the double's over a closed circle,
/// in every angle unit.
#[test]
fn sines_match_the_doubles_over_a_closed_circle() {
    let mut tally = GridTally::new("test_sin (:875)");
    for (unit, angle, radians) in circle_grid() {
        let found = double_number(angle).sine(unit);
        tally.compare(
            881,
            || format!("({angle:.6} {}).sin ()", unit.word()),
            &outcome_text(&found),
            &double_text(radians.sin()),
        );
    }
    tally.conclude(3 * 33);
}

/// `test_cos` (:891): the cosine matches the double's over a closed
/// circle, in every angle unit.
#[test]
fn cosines_match_the_doubles_over_a_closed_circle() {
    let mut tally = GridTally::new("test_cos (:891)");
    for (unit, angle, radians) in circle_grid() {
        let found = double_number(angle).cosine(unit);
        tally.compare(
            897,
            || format!("({angle:.6} {}).cos ()", unit.word()),
            &outcome_text(&found),
            &double_text(radians.cos()),
        );
    }
    tally.conclude(3 * 33);
}

/// The pairs of the bitwise grids, 0 to 9 each.
fn digit_pairs() -> impl Iterator<Item = (i32, i32)> {
    (0..10).flat_map(|first| (0..10).map(move |second| (first, second)))
}

/// `test_and` (:907): the bitwise AND of naturals.
#[test]
fn bitwise_and_matches_the_machines() {
    let mut tally = GridTally::new("test_and (:907)");
    for (first, second) in digit_pairs() {
        let found = integer_number(first).and(&integer_number(second), &mut number_budget());
        tally.compare(
            915,
            || format!("({first}).and ({second})"),
            &integer_outcome(&found),
            &(first & second).to_string(),
        );
    }
    tally.conclude(100);
}

/// `test_or` (:926): the bitwise OR of naturals.
#[test]
fn bitwise_or_matches_the_machines() {
    let mut tally = GridTally::new("test_or (:926)");
    for (first, second) in digit_pairs() {
        let found = integer_number(first).or(&integer_number(second), &mut number_budget());
        tally.compare(
            934,
            || format!("({first}).or ({second})"),
            &integer_outcome(&found),
            &(first | second).to_string(),
        );
    }
    tally.conclude(100);
}

/// `test_xor` (:945): the bitwise exclusive OR of naturals.
#[test]
fn bitwise_exclusive_or_matches_the_machines() {
    let mut tally = GridTally::new("test_xor (:945)");
    for (first, second) in digit_pairs() {
        let found = integer_number(first).xor(&integer_number(second), &mut number_budget());
        tally.compare(
            953,
            || format!("({first}).xor ({second})"),
            &integer_outcome(&found),
            &(first ^ second).to_string(),
        );
    }
    tally.conclude(100);
}

/// `test_not` (:964): the inverse within an eight-bit word.
#[test]
fn bitwise_not_inverts_an_eight_bit_word() {
    let mut tally = GridTally::new("test_not (:964)");
    for value in 0..10 {
        let found = integer_number(value).not(8, &mut number_budget());
        tally.compare(
            970,
            || format!("({value}).not (8)"),
            &integer_outcome(&found),
            &(!value & 0xFF).to_string(),
        );
    }
    tally.conclude(10);
}

/// `test_shift` (:980), whose unsigned right shift sat behind
/// `sizeof (void*) > 32` -- bytes, never true -- and so was never run: the
/// left, right and unsigned right shifts within a 32-bit word match the
/// machine's on `int` and `uint`.
#[test]
fn shifts_within_a_word_of_thirty_two_bits_match_the_machines() {
    let mut tally = GridTally::new("test_shift (:980)");
    for value in -10..10 {
        for count in 0..10 {
            let number = integer_number(value);
            let distance = integer_number(count);
            let left = number.shift_left(&distance, 32);
            tally.compare(
                988,
                || format!("({value}).left_shift ({count})"),
                &integer_outcome(&left),
                &(value << count).to_string(),
            );
            let right = number.shift_right(&distance, 32);
            tally.compare(
                996,
                || format!("({value}).right_shift ({count})"),
                &integer_outcome(&right),
                &(value >> count).to_string(),
            );
            let unsigned = number.shift_right_unsigned(&distance, 32);
            let expected = u32::from_ne_bytes(value.to_ne_bytes()) >> count;
            tally.compare(
                1005,
                || format!("({value}).unsigned_right_shift ({count})"),
                &integer_outcome(&unsigned),
                &expected.to_string(),
            );
        }
    }
    tally.conclude(600);
}

/// `test_factorize` (:1017): the prime factors of 0 to 99 are those trial
/// division finds, ascending; zero and one are their own.
#[test]
fn factorisation_matches_trial_division() {
    let mut tally = GridTally::new("test_factorize (:1017)");
    for value in 0..100 {
        let found = integer_number(value)
            .factorise(&mut number_budget())
            .map_or_else(
                |error| format!("refused: {}", atomos_error::said(&error)),
                |factors| listed(factors.iter().map(Number::to_integer)),
            );
        let expected = listed(reference_factors(value));
        tally.compare(
            1029,
            || format!("({value}).factorize ()"),
            &format!("({found})"),
            &format!("({expected})"),
        );
    }
    tally.conclude(100);
}

/// An exact fraction of terms within a million, its denominator not zero.
fn small_fraction() -> impl Strategy<Value = (i64, i64)> {
    (-1_000_000i64..=1_000_000, 1i64..=1_000_000)
}

/// The result of an operation the property expects to succeed, its error
/// failing the case.
fn succeeded<T>(result: Result<T, Error>) -> Result<T, TestCaseError> {
    result.map_err(|error| TestCaseError::fail(atomos_error::said(&error)))
}

/// Verifies: REQ-CRYPTO-222 (the Calculator's `rand` drawn from the one
/// seeded generator). Technique: known-answer test. Oracle: `Seeded`'s
/// published sequence for seed 0 -- `SplitMix64`'s first draws, each a
/// double of its 53 high bits -- and a second stream of the same seed.
#[test]
fn a_seeded_rand_stream_draws_seeded_s_published_sequence() {
    let mut stream = RandomStream::seeded(0);
    assert_eq!(
        [
            stream.next_unit(),
            stream.next_unit(),
            stream.next_unit(),
            stream.next_unit()
        ],
        [
            0.883_310_808_213_642_6,
            0.431_527_997_048_509_97,
            0.026_433_771_592_597_743,
            0.970_881_978_153_828_5
        ]
    );
    let (mut one, mut two) = (RandomStream::seeded(42), RandomStream::seeded(42));
    assert!(
        (0..64).all(|_| one.next_unit().to_bits() == two.next_unit().to_bits()),
        "equal seeds give equal streams"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-CRYPTO-222 (`rand` uniform over the unit interval).
    /// Technique: property test over every seed. Oracle: the uniform
    /// distribution -- 10,000 draws in ten equal bins, each bin's count
    /// binomial (10,000, 1/10), within six standard deviations of 1,000
    /// (sqrt(10,000 * 1/10 * 9/10) = 30), and every draw in `[0, 1)`.
    #[test]
    fn rand_stays_uniform_over_the_unit_interval_from_every_seed(seed in any::<u64>()) {
        let mut stream = RandomStream::seeded(seed);
        let mut bins = [0_u32; 10];
        for _ in 0..10_000 {
            let draw = stream.next_unit();
            prop_assert!((0.0..1.0).contains(&draw), "{}", draw);
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "a draw of [0, 1) times ten is a bin of 0..10"
            )]
            let bin = (draw * 10.0) as usize;
            bins[bin] += 1;
        }
        prop_assert!(bins.iter().all(|count| count.abs_diff(1_000) <= 6 * 30), "{:?}", bins);
    }

    /// Adding a fraction and subtracting it again gives back the exact
    /// rational: addition and subtraction of exact numbers are inverse.
    #[test]
    fn subtracting_what_was_added_restores_the_exact_rational(
        (numerator, denominator) in small_fraction(),
        (other_numerator, other_denominator) in small_fraction(),
    ) {
        let first = Number::fraction(NUMBER_PRECISION, numerator, denominator);
        let second = Number::fraction(NUMBER_PRECISION, other_numerator, other_denominator);
        let back = first.add(&second).subtract(&second);
        prop_assert_eq!(back.exact(), Some(&Rational::fraction(numerator, denominator)));
    }

    /// The prime factors of an integer multiply back to it, each above one
    /// in magnitude a probable prime, ascending in magnitude.
    #[test]
    fn prime_factors_multiply_back_to_the_integer(value in -1_000_000_000_000i64..=1_000_000_000_000) {
        let factors = succeeded(Number::integer(NUMBER_PRECISION, value).factorise(&mut number_budget()))?;
        let product = factors.iter().fold(Number::integer(NUMBER_PRECISION, 1), |product, factor| product.multiply(factor));
        prop_assert_eq!(product.exact(), Some(&Rational::from(value)));
        let magnitudes: Vec<_> = factors.iter().map(|factor| factor.to_big_integer().absolute()).collect();
        prop_assert!(magnitudes.windows(2).all(|pair| pair[0] <= pair[1]));
        if value.unsigned_abs() > 1 {
            prop_assert!(magnitudes.iter().all(|magnitude| magnitude.is_probably_prime(30)));
        }
    }

    /// The modulus of any two integers of the machine, the divisor not zero,
    /// is the floored remainder: of the divisor's sign and below it in
    /// magnitude.
    #[test]
    fn every_modulus_of_machine_integers_is_floored(
        dividend in any::<i32>(),
        divisor in any::<i32>().prop_filter("a divisor", |divisor| *divisor != 0),
    ) {
        let found = succeeded(integer_number(dividend).modulus(&integer_number(divisor)))?;
        prop_assert_eq!(found.to_integer(), floored_remainder(i64::from(dividend), i64::from(divisor)));
    }

    /// The unsigned right shift of any integer of a 32-bit word shifts in
    /// zeros, as the machine's on `uint`.
    #[test]
    fn unsigned_right_shifts_bring_in_zeros_within_the_word(value in any::<i32>(), count in 0u32..32) {
        let found = succeeded(integer_number(value).shift_right_unsigned(&Number::unsigned(NUMBER_PRECISION, u64::from(count)), 32))?;
        prop_assert_eq!(found.to_integer(), i64::from(u32::from_ne_bytes(value.to_ne_bytes()) >> count));
    }

    /// Powers of an exact fraction other than zero add their exponents:
    /// `x^m x^n = x^(m+n)`, exactly.
    #[test]
    fn exact_powers_add_their_exponents(
        (numerator, denominator) in small_fraction().prop_filter("a base other than zero", |(numerator, _)| *numerator != 0),
        first in -12i64..=12,
        second in -12i64..=12,
    ) {
        let base = Number::fraction(NUMBER_PRECISION, numerator, denominator);
        let product = succeeded(base.power_integer(first, &mut number_budget()))?
            .multiply(&succeeded(base.power_integer(second, &mut number_budget()))?);
        let combined = succeeded(base.power_integer(first + second, &mut number_budget()))?;
        prop_assert!(product.exact().is_some());
        prop_assert_eq!(product.exact(), combined.exact());
    }
}
