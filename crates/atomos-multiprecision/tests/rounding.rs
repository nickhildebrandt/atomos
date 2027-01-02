// SPDX-License-Identifier: GPL-3.0-or-later

//! Correct rounding and exactness: every function of `Float` and `Complex`
//! returns the exact value of its operands rounded once to the precision
//! asked, to the nearest, ties to even -- each part of a complex number on
//! its own, as MPC rounds (REQ-NUM-1); every function of `Integer` and
//! `Rational` returns the exact value (REQ-NUM-2), reads a text as its
//! documentation says and refuses every other (REQ-NUM-3), and a sized
//! operation answers `None` beyond its bound (REQ-NUM-5).
//!
//! Two oracles hold it, and neither is GMP's, MPFR's or MPC's own value. The
//! table `fixtures/rounding/values.tsv` is written by `make-fixtures.py`
//! beside it from sources independent of the libraries the crate links:
//! exact arithmetic with Python's fractions where a value is rational,
//! mpmath by Ziv's rule elsewhere, and the special values and the exponent
//! range's ends by hand from IEEE 754-2019, ISO C99's Annexes F and G and
//! MPFR's manual; and for integers and fractions Python's own `int` and
//! `Fraction`, each block of their rows citing the test program of GMP's
//! whose function it checks. [`every_row_of_the_independent_oracle_holds`]
//! holds the crate to every rounded row to the bit,
//! [`every_exact_row_of_the_independent_oracle_holds`] to every exact row
//! to the digit, and [`the_independent_oracle_still_answers_as_recorded`]
//! holds the table to what mpmath and Python answer today. The relation of
//! MPFR's own generic test, `tests/tgeneric.c`, reaches the inputs no table
//! holds: a value correctly rounded to twenty more bits, where it decides
//! the rounding, rounds to the value at the precision asked
//! ([`every_function_rounds_as_its_value_at_twenty_more_bits_rounds`]).
//!
//! The rounded tests read one table of the functions, [`FUNCTIONS`], and
//! the exact test another, [`EXACT_FUNCTIONS`]: a function the crate gains
//! is added to its table, and its tests take it.

use std::cell::RefCell;
use std::fmt;
use std::path::Path;

use atomos_multiprecision::{Complex, Error, Float, Integer, Rational};
use atomos_testkit::address_space;
use atomos_testkit::timeout::Timeout;
use proptest::array::uniform4;
use proptest::prelude::{any, prop_assert_eq};
use proptest::test_runner::{Config, TestCaseError, TestRunner};

/// The table of correctly rounded values, mpmath's and the standards', and
/// of exact values, Python's.
const VALUES: &str = include_str!("fixtures/rounding/values.tsv");

/// The program that writes [`VALUES`].
const GENERATOR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/rounding/make-fixtures.py"
);

/// The bits the generic property computes a value to beyond the precision
/// asked, as MPFR's `tgeneric.c` does.
const MORE_BITS: u32 = 20;

/// The greatest precision the generic property draws, of a result and of an
/// operand.
const MOST_BITS: u32 = 300;

/// Where the generic property draws a float operand from: the exponent of
/// its magnitude, `x` in `[2^(e - 1), 2^e)`, and whether it may be negative.
#[derive(Debug, Clone, Copy)]
enum Domain {
    /// Either sign, magnitudes from `2^-9` to `2^8`.
    Any,
    /// Above zero, magnitudes from `2^-9` to `2^8`: a square root's, a
    /// logarithm's, a root's radicand and a power's base.
    Positive,
    /// Either sign, magnitudes from 1 to `2^20`: an integer function's, whose
    /// value is then no zero.
    Large,
}

impl Domain {
    /// The least and the greatest exponent, and whether the sign is drawn.
    const fn range(self) -> (i64, i64, bool) {
        match self {
            Self::Any => (-8, 8, true),
            Self::Positive => (-8, 8, false),
            Self::Large => (1, 20, true),
        }
    }
}

/// A function of the crate, by what it takes besides the precision of its
/// result: how a row of the table gives its operands, and how the generic
/// property draws them.
#[derive(Clone, Copy)]
enum Function {
    /// Of nothing.
    Constant(fn(u32) -> Float),
    /// Of an exponent, the precision first.
    Exponent(fn(u32, i64) -> Float),
    /// Of a fraction, the precision first.
    Fraction(fn(u32, &Rational) -> Float),
    /// Of an integer, the precision first; the table writes it as a
    /// fraction over one.
    Whole(fn(u32, &Integer) -> Float),
    /// Of two floats, the parts of a complex number, the precision first.
    Parts(fn(u32, &Float, &Float) -> Complex),
    /// Of a float.
    Real(fn(&Float, u32) -> Float, Domain),
    /// Of a float and a degree.
    Root(fn(&Float, u32, u32) -> Float),
    /// Of a float and an integer.
    RealInteger(fn(&Float, i64, u32) -> Float),
    /// Of two floats, the first of the domain.
    Reals(fn(&Float, &Float, u32) -> Float, Domain),
    /// Of a complex number, to a complex number.
    Complex(fn(&Complex, u32) -> Complex),
    /// Of a complex number, to a float.
    Measure(fn(&Complex, u32) -> Float),
    /// Of two complex numbers; none where it leaves the value unanswered,
    /// as the power does where MPC misrounds.
    Complexes(fn(&Complex, &Complex, u32) -> Option<Complex>),
    /// Of a complex number and an integer: a factor or an exponent.
    ComplexInteger(fn(&Complex, i64, u32) -> Complex),
    /// Of a complex number and a natural divisor.
    ComplexNatural(fn(&Complex, u32, u32) -> Complex),
    /// Of a complex number and a float; none where it leaves the value
    /// unanswered, as the power does where MPC misrounds.
    ComplexReal(fn(&Complex, &Float, u32) -> Option<Complex>),
}

/// Every rounded function of the crate, by the name the table gives it.
const FUNCTIONS: &[(&str, Function)] = &[
    (
        "Float::with_rational",
        Function::Fraction(Float::with_rational),
    ),
    ("Float::with_integer", Function::Whole(Float::with_integer)),
    (
        "Complex::with_rounded_parts",
        Function::Parts(Complex::with_rounded_parts),
    ),
    ("Float::pi", Function::Constant(Float::pi)),
    (
        "Float::power_of_two",
        Function::Exponent(Float::power_of_two),
    ),
    (
        "Float::rounded",
        Function::Real(Float::rounded, Domain::Any),
    ),
    (
        "Float::absolute",
        Function::Real(Float::absolute, Domain::Any),
    ),
    (
        "Float::square_root",
        Function::Real(Float::square_root, Domain::Positive),
    ),
    ("Float::root", Function::Root(Float::root)),
    (
        "Float::exponential",
        Function::Real(Float::exponential, Domain::Any),
    ),
    (
        "Float::natural_logarithm",
        Function::Real(Float::natural_logarithm, Domain::Positive),
    ),
    (
        "Float::binary_logarithm",
        Function::Real(Float::binary_logarithm, Domain::Positive),
    ),
    (
        "Float::decimal_logarithm",
        Function::Real(Float::decimal_logarithm, Domain::Positive),
    ),
    (
        "Float::logarithm_of_one_plus",
        Function::Real(Float::logarithm_of_one_plus, Domain::Positive),
    ),
    ("Float::gamma", Function::Real(Float::gamma, Domain::Any)),
    (
        "Float::logarithm_of_absolute_gamma",
        Function::Real(Float::logarithm_of_absolute_gamma, Domain::Any),
    ),
    ("Float::floor", Function::Real(Float::floor, Domain::Large)),
    (
        "Float::ceiling",
        Function::Real(Float::ceiling, Domain::Large),
    ),
    (
        "Float::nearest_integer",
        Function::Real(Float::nearest_integer, Domain::Large),
    ),
    (
        "Float::truncation",
        Function::Real(Float::truncation, Domain::Large),
    ),
    (
        "Float::fractional_part",
        Function::Real(Float::fractional_part, Domain::Any),
    ),
    (
        "Float::reciprocal",
        Function::Real(Float::reciprocal, Domain::Any),
    ),
    ("Float::sum", Function::Reals(Float::sum, Domain::Any)),
    (
        "Float::difference",
        Function::Reals(Float::difference, Domain::Any),
    ),
    (
        "Float::product",
        Function::Reals(Float::product, Domain::Any),
    ),
    (
        "Float::quotient",
        Function::Reals(Float::quotient, Domain::Any),
    ),
    (
        "Float::power",
        Function::Reals(Float::power, Domain::Positive),
    ),
    (
        "Float::power_by_integer",
        Function::RealInteger(Float::power_by_integer),
    ),
    (
        "Float::scaled_by_power_of_two",
        Function::RealInteger(Float::scaled_by_power_of_two),
    ),
    ("Complex::negation", Function::Complex(Complex::negation)),
    ("Complex::conjugate", Function::Complex(Complex::conjugate)),
    (
        "Complex::natural_logarithm",
        Function::Complex(Complex::natural_logarithm),
    ),
    (
        "Complex::exponential",
        Function::Complex(Complex::exponential),
    ),
    ("Complex::sine", Function::Complex(Complex::sine)),
    ("Complex::cosine", Function::Complex(Complex::cosine)),
    ("Complex::tangent", Function::Complex(Complex::tangent)),
    (
        "Complex::inverse_sine",
        Function::Complex(Complex::inverse_sine),
    ),
    (
        "Complex::inverse_cosine",
        Function::Complex(Complex::inverse_cosine),
    ),
    (
        "Complex::inverse_tangent",
        Function::Complex(Complex::inverse_tangent),
    ),
    (
        "Complex::hyperbolic_sine",
        Function::Complex(Complex::hyperbolic_sine),
    ),
    (
        "Complex::hyperbolic_cosine",
        Function::Complex(Complex::hyperbolic_cosine),
    ),
    (
        "Complex::hyperbolic_tangent",
        Function::Complex(Complex::hyperbolic_tangent),
    ),
    (
        "Complex::inverse_hyperbolic_sine",
        Function::Complex(Complex::inverse_hyperbolic_sine),
    ),
    (
        "Complex::inverse_hyperbolic_cosine",
        Function::Complex(Complex::inverse_hyperbolic_cosine),
    ),
    (
        "Complex::inverse_hyperbolic_tangent",
        Function::Complex(Complex::inverse_hyperbolic_tangent),
    ),
    ("Complex::absolute", Function::Measure(Complex::absolute)),
    ("Complex::argument", Function::Measure(Complex::argument)),
    (
        "Complex::reciprocal",
        Function::Complex(Complex::reciprocal),
    ),
    (
        "Complex::sum",
        Function::Complexes(|z, w, precision| Some(z.sum(w, precision))),
    ),
    (
        "Complex::difference",
        Function::Complexes(|z, w, precision| Some(z.difference(w, precision))),
    ),
    (
        "Complex::product",
        Function::Complexes(|z, w, precision| Some(z.product(w, precision))),
    ),
    (
        "Complex::quotient",
        Function::Complexes(|z, w, precision| Some(z.quotient(w, precision))),
    ),
    ("Complex::power", Function::Complexes(Complex::power)),
    (
        "Complex::product_by_integer",
        Function::ComplexInteger(Complex::product_by_integer),
    ),
    (
        "Complex::product_by_real",
        Function::ComplexReal(|z, x, precision| Some(z.product_by_real(x, precision))),
    ),
    (
        "Complex::quotient_by_natural",
        Function::ComplexNatural(Complex::quotient_by_natural),
    ),
    (
        "Complex::power_by_integer",
        Function::ComplexInteger(Complex::power_by_integer),
    ),
    (
        "Complex::power_by_real",
        Function::ComplexReal(Complex::power_by_real),
    ),
];

/// The kind of an operand a row gives.
#[derive(Debug, Clone, Copy)]
enum Kind {
    /// A float: one column of hexadecimal text.
    Real,
    /// A complex number: two columns, the real and the imaginary part.
    Complex,
    /// An integer: one column, decimal.
    Integer,
    /// A fraction: one column, `n/d` in decimal.
    Fraction,
}

/// An operand, read.
enum Operand {
    Real(Float),
    Complex(Complex),
    Integer(i64),
    Fraction(Rational),
}

impl Function {
    /// The kinds of its operands, in the method's order.
    const fn kinds(self) -> &'static [Kind] {
        match self {
            Self::Constant(_) => &[],
            Self::Exponent(_) => &[Kind::Integer],
            Self::Fraction(_) | Self::Whole(_) => &[Kind::Fraction],
            Self::Real(..) => &[Kind::Real],
            Self::Root(_) | Self::RealInteger(_) => &[Kind::Real, Kind::Integer],
            Self::Reals(..) | Self::Parts(_) => &[Kind::Real, Kind::Real],
            Self::Complex(_) | Self::Measure(_) => &[Kind::Complex],
            Self::Complexes(_) => &[Kind::Complex, Kind::Complex],
            Self::ComplexInteger(_) | Self::ComplexNatural(_) => &[Kind::Complex, Kind::Integer],
            Self::ComplexReal(_) => &[Kind::Complex, Kind::Real],
        }
    }

    /// The parts of its result: two of a complex number, one of a float.
    const fn parts(self) -> usize {
        match self {
            Self::Complex(_)
            | Self::Parts(_)
            | Self::Complexes(_)
            | Self::ComplexInteger(_)
            | Self::ComplexNatural(_)
            | Self::ComplexReal(_) => 2,
            _ => 1,
        }
    }

    /// Its value of the operands at `precision`, part by part -- no part
    /// where the function leaves it unanswered; none where the operands are
    /// not of its kinds, or an integer is beyond its type.
    fn value(self, operands: &[Operand], precision: u32) -> Option<Vec<Float>> {
        let complex = |value: Complex| {
            let (real, imaginary) = value.into_parts();
            vec![real, imaginary]
        };
        Some(match (self, operands) {
            (Self::Constant(function), []) => vec![function(precision)],
            (Self::Exponent(function), [Operand::Integer(exponent)]) => {
                vec![function(precision, *exponent)]
            }
            (Self::Fraction(function), [Operand::Fraction(fraction)]) => {
                vec![function(precision, fraction)]
            }
            (Self::Whole(function), [Operand::Fraction(fraction)])
                if *fraction.denominator() == Integer::from(1) =>
            {
                vec![function(precision, fraction.numerator())]
            }
            (Self::Parts(function), [Operand::Real(x), Operand::Real(y)]) => {
                complex(function(precision, x, y))
            }
            (Self::Real(function, _), [Operand::Real(x)]) => vec![function(x, precision)],
            (Self::Root(function), [Operand::Real(x), Operand::Integer(degree)]) => {
                vec![function(x, u32::try_from(*degree).ok()?, precision)]
            }
            (Self::RealInteger(function), [Operand::Real(x), Operand::Integer(n)]) => {
                vec![function(x, *n, precision)]
            }
            (Self::Reals(function, _), [Operand::Real(x), Operand::Real(y)]) => {
                vec![function(x, y, precision)]
            }
            (Self::Complex(function), [Operand::Complex(z)]) => complex(function(z, precision)),
            (Self::Measure(function), [Operand::Complex(z)]) => vec![function(z, precision)],
            (Self::Complexes(function), [Operand::Complex(z), Operand::Complex(w)]) => {
                function(z, w, precision).map_or_else(Vec::new, complex)
            }
            (Self::ComplexInteger(function), [Operand::Complex(z), Operand::Integer(n)]) => {
                complex(function(z, *n, precision))
            }
            (Self::ComplexNatural(function), [Operand::Complex(z), Operand::Integer(n)]) => {
                complex(function(z, u32::try_from(*n).ok()?, precision))
            }
            (Self::ComplexReal(function), [Operand::Complex(z), Operand::Real(x)]) => {
                function(z, x, precision).map_or_else(Vec::new, complex)
            }
            _ => return None,
        })
    }
}

/// A text of a report, cut where it is longer than a line: a value of
/// 65,536 bits is a text of 16,385 digits.
fn shortened(text: &str) -> String {
    if text.len() <= 120 {
        return text.to_owned();
    }
    let head = text.get(..60).unwrap_or_default();
    let tail = text.get(text.len() - 40..).unwrap_or_default();
    format!("{head}...({} characters)...{tail}", text.len())
}

/// Reads one float operand at the row's operand precision.
fn real(text: &str, precision: Option<u32>) -> Result<Float, String> {
    let precision = precision.ok_or("a float operand without an operand precision")?;
    Float::read(text, precision).map_err(|error| {
        format!(
            "operand {}: {}",
            shortened(text),
            atomos_error::said(&error)
        )
    })
}

/// Reads a row's operands of the kinds asked, from its columns.
fn operands<'a>(
    kinds: &[Kind],
    columns: &mut impl Iterator<Item = &'a str>,
    precision: Option<u32>,
) -> Result<Vec<Operand>, String> {
    let mut next = || columns.next().ok_or_else(|| "too few columns".to_owned());
    let mut read = Vec::new();
    for kind in kinds {
        read.push(match kind {
            Kind::Real => Operand::Real(real(next()?, precision)?),
            Kind::Complex => {
                let (re, im) = (next()?, next()?);
                Operand::Complex(Complex::from_parts(
                    real(re, precision)?,
                    real(im, precision)?,
                ))
            }
            Kind::Integer => {
                let text = next()?;
                Operand::Integer(text.parse().map_err(|_| format!("no integer: {text}"))?)
            }
            Kind::Fraction => {
                let text = next()?;
                Operand::Fraction(
                    Rational::read(text)
                        .map_err(|error| format!("{text}: {}", atomos_error::said(&error)))?,
                )
            }
        });
    }
    Ok(read)
}

/// What one row asks and what the crate answers otherwise; nothing where
/// they agree, each part's text and precision to the bit.
fn disagreement(line: &str) -> Option<String> {
    let mut columns = line.split('\t');
    let name = columns.next().unwrap_or_default();
    let Some(&(_, function)) = FUNCTIONS.iter().find(|(known, _)| *known == name) else {
        return Some(format!("no function {name} in FUNCTIONS"));
    };
    let mut read = || -> Result<(u32, Vec<Operand>), String> {
        let precision = columns.next().ok_or("no precision")?;
        let precision: u32 = precision
            .parse()
            .map_err(|_| format!("no precision: {precision}"))?;
        let operand_precision = match columns.next().ok_or("no operand precision")? {
            "-" => None,
            text => Some(text.parse().map_err(|_| format!("no precision: {text}"))?),
        };
        let operands = operands(function.kinds(), &mut columns, operand_precision)?;
        Ok((precision, operands))
    };
    let (precision, operands) = match read() {
        Ok(read) => read,
        Err(error) => return Some(error),
    };
    let expected: Vec<&str> = columns.collect();
    if expected.len() != function.parts() {
        return Some(format!(
            "{} result columns where {name} has {} parts",
            expected.len(),
            function.parts()
        ));
    }
    let Some(found) = function.value(&operands, precision) else {
        return Some(format!("operands not of {name}'s kinds"));
    };
    // A value left unanswered reads as none in each column.
    let found_texts: Vec<String> = if found.is_empty() {
        vec![NONE.to_owned(); function.parts()]
    } else {
        found.iter().map(Float::to_hexadecimal).collect()
    };
    let precisions_agree = found.iter().all(|part| part.precision() == precision);
    (found_texts != expected || !precisions_agree).then(|| {
        let shown = |texts: &[&str]| -> String {
            texts
                .iter()
                .map(|text| shortened(text))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let found_refs: Vec<&str> = found_texts.iter().map(String::as_str).collect();
        let found_precisions: Vec<u32> = found.iter().map(Float::precision).collect();
        format!(
            "expected {} at {precision} bits, found {} at {found_precisions:?} bits",
            shown(&expected),
            shown(&found_refs),
        )
    })
}

/// The result of an exact row where the crate answers `None`.
const NONE: &str = "none";

/// The result of an exact row whose text the crate refuses with its kind's
/// error.
const REFUSED: &str = "refused";

/// An exact function of the crate, by what it takes and answers: how a row
/// gives its operands, and how the answer is written to compare with the
/// row's result columns.
#[derive(Clone, Copy)]
enum Exact {
    /// Of two integers, to an integer.
    Integers(fn(&Integer, &Integer) -> Integer),
    /// Of an integer and a natural, to an integer or none.
    IntegerNatural(fn(&Integer, u32) -> Option<Integer>),
    /// Of a natural, to an integer or none.
    Natural(fn(u32) -> Option<Integer>),
    /// Of a natural, to an integer.
    Bits(fn(u32) -> Integer),
    /// Of two naturals, to an integer or none.
    Naturals(fn(u32, u32) -> Option<Integer>),
    /// Of three integers, to an integer or none.
    Residue(fn(&Integer, &Integer, &Integer) -> Option<Integer>),
    /// Of an integer a factor is divided out of in place, and the factor:
    /// to the quotient and the count, two columns.
    Removal(fn(&mut Integer, &Integer) -> u64),
    /// Of an integer and a radix, to a text.
    Writing(fn(&Integer, u32) -> String),
    /// Of a text and a radix, to an integer or a refusal.
    IntegerReading(fn(&str, u32) -> Result<Integer, Error>),
    /// Of two fractions, to a fraction.
    Fractions(fn(&Rational, &Rational) -> Rational),
    /// Of a fraction and a natural, to a fraction or none.
    FractionNatural(fn(&Rational, u32) -> Option<Rational>),
    /// Of a fraction, to a fraction.
    Fraction(fn(Rational) -> Rational),
    /// Of a text, to a fraction or a refusal.
    FractionReading(fn(&str) -> Result<Rational, Error>),
}

/// Every exact function of the crate, by the name the table gives it.
const EXACT_FUNCTIONS: &[(&str, Exact)] = &[
    ("Integer::sum", Exact::Integers(|left, right| left + right)),
    (
        "Integer::difference",
        Exact::Integers(|left, right| left - right),
    ),
    (
        "Integer::product",
        Exact::Integers(|left, right| left * right),
    ),
    (
        "Integer::quotient",
        Exact::Integers(|left, right| left / right),
    ),
    (
        "Integer::remainder",
        Exact::Integers(|left, right| left % right),
    ),
    (
        "Integer::greatest_common_divisor",
        Exact::Integers(Integer::greatest_common_divisor),
    ),
    (
        "Integer::least_common_multiple",
        Exact::Integers(Integer::least_common_multiple),
    ),
    ("Integer::power", Exact::IntegerNatural(Integer::power)),
    (
        "Integer::natural_power",
        Exact::Naturals(Integer::natural_power),
    ),
    (
        "Integer::binomial",
        Exact::IntegerNatural(Integer::binomial),
    ),
    ("Integer::factorial", Exact::Natural(Integer::factorial)),
    ("Integer::power_of_two", Exact::Bits(Integer::power_of_two)),
    (
        "Integer::power_modulo",
        Exact::Residue(Integer::power_modulo),
    ),
    (
        "Integer::remove_factor",
        Exact::Removal(Integer::remove_factor),
    ),
    (
        "Integer::to_string_radix",
        Exact::Writing(Integer::to_string_radix),
    ),
    ("Integer::read", Exact::IntegerReading(Integer::read)),
    (
        "Rational::sum",
        Exact::Fractions(|left, right| left + right),
    ),
    (
        "Rational::difference",
        Exact::Fractions(|left, right| left - right),
    ),
    (
        "Rational::product",
        Exact::Fractions(|left, right| left * right),
    ),
    (
        "Rational::quotient",
        Exact::Fractions(|left, right| left / right),
    ),
    ("Rational::power", Exact::FractionNatural(Rational::power)),
    (
        "Rational::reciprocal",
        Exact::Fraction(Rational::reciprocal),
    ),
    ("Rational::read", Exact::FractionReading(Rational::read)),
];

/// The kind of an operand an exact row gives, each one column.
#[derive(Debug, Clone, Copy)]
enum ExactKind {
    /// An integer of any size, in decimal.
    Integer,
    /// A `u32`, in decimal: an exponent, a count chosen, bits, a radix.
    Natural,
    /// A fraction, `n/d` in decimal.
    Fraction,
    /// A text, as it is.
    Text,
}

/// An operand of an exact row, read.
enum ExactOperand<'a> {
    Integer(Integer),
    Natural(u32),
    Fraction(Rational),
    Text(&'a str),
}

/// A value as an exact row writes it: `none` for no value.
fn tabulated(value: Option<impl fmt::Display>) -> String {
    value.map_or_else(|| NONE.to_owned(), |value| value.to_string())
}

/// A text read as an exact row writes it: `refused` for the refusal the
/// kind's documentation names, the error itself for any other.
fn read_as(value: Result<impl fmt::Display, Error>, refusal: Error) -> String {
    match value {
        Ok(value) => value.to_string(),
        Err(error) if error == refusal => REFUSED.to_owned(),
        Err(error) => format!("{error:?}"),
    }
}

impl Exact {
    /// The kinds of its operands, in the method's order.
    const fn kinds(self) -> &'static [ExactKind] {
        match self {
            Self::Integers(_) | Self::Removal(_) => &[ExactKind::Integer, ExactKind::Integer],
            Self::IntegerNatural(_) | Self::Writing(_) => &[ExactKind::Integer, ExactKind::Natural],
            Self::Natural(_) | Self::Bits(_) => &[ExactKind::Natural],
            Self::Naturals(_) => &[ExactKind::Natural, ExactKind::Natural],
            Self::Residue(_) => &[ExactKind::Integer, ExactKind::Integer, ExactKind::Integer],
            Self::IntegerReading(_) => &[ExactKind::Text, ExactKind::Natural],
            Self::Fractions(_) => &[ExactKind::Fraction, ExactKind::Fraction],
            Self::FractionNatural(_) => &[ExactKind::Fraction, ExactKind::Natural],
            Self::Fraction(_) => &[ExactKind::Fraction],
            Self::FractionReading(_) => &[ExactKind::Text],
        }
    }

    /// The columns of its result: the quotient and the count of a factor
    /// divided out, one of every other.
    const fn columns(self) -> usize {
        match self {
            Self::Removal(_) => 2,
            _ => 1,
        }
    }

    /// Its answer to the operands, column by column, as the table writes
    /// it; none where the operands are not of its kinds.
    fn answer(self, operands: &[ExactOperand<'_>]) -> Option<Vec<String>> {
        Some(match (self, operands) {
            (Self::Integers(function), [ExactOperand::Integer(x), ExactOperand::Integer(y)]) => {
                vec![function(x, y).to_string()]
            }
            (
                Self::IntegerNatural(function),
                [ExactOperand::Integer(x), ExactOperand::Natural(n)],
            ) => vec![tabulated(function(x, *n))],
            (Self::Natural(function), [ExactOperand::Natural(n)]) => vec![tabulated(function(*n))],
            (Self::Bits(function), [ExactOperand::Natural(n)]) => vec![function(*n).to_string()],
            (Self::Naturals(function), [ExactOperand::Natural(m), ExactOperand::Natural(n)]) => {
                vec![tabulated(function(*m, *n))]
            }
            (
                Self::Residue(function),
                [
                    ExactOperand::Integer(x),
                    ExactOperand::Integer(exponent),
                    ExactOperand::Integer(modulus),
                ],
            ) => vec![tabulated(function(x, exponent, modulus))],
            (
                Self::Removal(function),
                [ExactOperand::Integer(x), ExactOperand::Integer(factor)],
            ) => {
                let mut quotient = x.clone();
                let count = function(&mut quotient, factor);
                vec![quotient.to_string(), count.to_string()]
            }
            (Self::Writing(function), [ExactOperand::Integer(x), ExactOperand::Natural(radix)]) => {
                vec![function(x, *radix)]
            }
            (
                Self::IntegerReading(function),
                [ExactOperand::Text(text), ExactOperand::Natural(radix)],
            ) => vec![read_as(
                function(text, *radix),
                Error::Integer { radix: *radix },
            )],
            (Self::Fractions(function), [ExactOperand::Fraction(x), ExactOperand::Fraction(y)]) => {
                vec![function(x, y).to_string()]
            }
            (
                Self::FractionNatural(function),
                [ExactOperand::Fraction(x), ExactOperand::Natural(n)],
            ) => vec![tabulated(function(x, *n))],
            (Self::Fraction(function), [ExactOperand::Fraction(x)]) => {
                vec![function(x.clone()).to_string()]
            }
            (Self::FractionReading(function), [ExactOperand::Text(text)]) => {
                vec![read_as(function(text), Error::Rational)]
            }
            _ => return None,
        })
    }
}

/// Whether a row's function is one of [`EXACT_FUNCTIONS`].
fn is_exact(name: &str) -> bool {
    EXACT_FUNCTIONS.iter().any(|(known, _)| *known == name)
}

/// Reads an exact row's operands of the kinds asked, from its columns.
fn exact_operands<'a>(
    kinds: &[ExactKind],
    columns: &mut impl Iterator<Item = &'a str>,
) -> Result<Vec<ExactOperand<'a>>, String> {
    let mut read = Vec::new();
    for kind in kinds {
        let text = columns.next().ok_or("too few columns")?;
        let said = |error: Error| format!("{}: {}", shortened(text), atomos_error::said(&error));
        read.push(match kind {
            ExactKind::Integer => ExactOperand::Integer(Integer::read(text, 10).map_err(said)?),
            ExactKind::Natural => ExactOperand::Natural(
                text.parse()
                    .map_err(|_| format!("no natural: {}", shortened(text)))?,
            ),
            ExactKind::Fraction => ExactOperand::Fraction(Rational::read(text).map_err(said)?),
            ExactKind::Text => ExactOperand::Text(text),
        });
    }
    Ok(read)
}

/// What one exact row asks and what the crate answers otherwise; nothing
/// where they agree, column by column, to the digit.
fn exact_disagreement(line: &str) -> Option<String> {
    let mut columns = line.split('\t');
    let name = columns.next().unwrap_or_default();
    let Some(&(_, function)) = EXACT_FUNCTIONS.iter().find(|(known, _)| *known == name) else {
        return Some(format!("no function {name} in EXACT_FUNCTIONS"));
    };
    let precisions = (columns.next(), columns.next());
    if precisions != (Some("-"), Some("-")) {
        return Some(format!(
            "precisions {precisions:?} where an exact row has none"
        ));
    }
    let operands = match exact_operands(function.kinds(), &mut columns) {
        Ok(operands) => operands,
        Err(error) => return Some(error),
    };
    let expected: Vec<&str> = columns.collect();
    if expected.len() != function.columns() {
        return Some(format!(
            "{} result columns where {name} has {}",
            expected.len(),
            function.columns()
        ));
    }
    let Some(found) = function.answer(&operands) else {
        return Some(format!("operands not of {name}'s kinds"));
    };
    (found != expected).then(|| {
        let listed = |texts: Vec<&str>| -> String {
            texts
                .into_iter()
                .map(shortened)
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!(
            "expected {}, found {}",
            listed(expected),
            listed(found.iter().map(String::as_str).collect()),
        )
    })
}

/// The rows of the table, each with its line's number: every line but the
/// comments and the empty ones.
fn rows() -> impl Iterator<Item = (usize, &'static str)> {
    VALUES
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.starts_with('#') && !line.is_empty())
        .map(|(index, line)| (index + 1, line))
}

/// Holds the crate to every row of the table whose function `taken` takes,
/// by `disagreement`: every one of `names` has a row, and no row
/// disagrees; every disagreement is reported, with its row. Each row is
/// written to `cases`, where it is given, before it runs ([`begin`]).
fn hold_rows(
    names: &[&str],
    taken: fn(&str) -> bool,
    disagreement: fn(&str) -> Option<String>,
    cases: Option<&Path>,
) {
    let mut failures = Vec::new();
    let mut held = vec![0usize; names.len()];
    for (number, line) in rows() {
        let name = line.split('\t').next().unwrap_or_default();
        if !taken(name) {
            continue;
        }
        if let Some(position) = names.iter().position(|known| *known == name)
            && let Some(count) = held.get_mut(position)
        {
            *count += 1;
        }
        if let Some(cases) = cases {
            begin(cases, &format!("row {number} of the table: {line}"));
        }
        if let Some(disagreement) = disagreement(line) {
            let shown: Vec<String> = line.split('\t').map(shortened).collect();
            failures.push(format!(
                "row {number} ({}): {disagreement}",
                shown.join(" ")
            ));
        }
    }
    let untested: Vec<&str> = names
        .iter()
        .zip(&held)
        .filter(|(_, count)| **count == 0)
        .map(|(name, _)| *name)
        .collect();
    assert!(
        untested.is_empty(),
        "no row of the table holds {untested:?}"
    );
    assert!(
        failures.is_empty(),
        "{} rows of the table disagree:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Verifies: REQ-NUM-1. Technique: differential, boundary. Oracle: reference.
///
/// Every rounded row of the table, every row but those of
/// [`EXACT_FUNCTIONS`]: each part of the crate's value is the row's text to
/// the last digit, its sign of zero included, at the precision asked. The
/// table's rows are the oracle's; every disagreement is reported, with its
/// row, and a row of a function of neither table is one.
///
/// The rows run in a bounded process of their own, as the property does
/// ([`in_a_bounded_process`]): among them are the inputs on which MPC's
/// loop never ends, and were the crate to hand one to MPC again, the row
/// would end that process at its bound and be said, not take the machine.
#[test]
fn every_row_of_the_independent_oracle_holds() {
    in_a_bounded_process(TABLE, table);
}

/// The table's rounded rows held, each written to `cases` before it runs.
fn table(cases: &Path) {
    let names: Vec<&str> = FUNCTIONS.iter().map(|(name, _)| *name).collect();
    hold_rows(&names, |name| !is_exact(name), disagreement, Some(cases));
}

/// Verifies: REQ-NUM-2, REQ-NUM-3, REQ-NUM-5. Technique: differential, boundary, syntax. Oracle: reference.
///
/// Every exact row of the table, those of [`EXACT_FUNCTIONS`]: the crate's
/// answer is the row's to the digit -- an integer's and a fraction's
/// decimal text, the fraction in its lowest terms; a text written in a
/// radix; `None` beyond a sized operation's bound, which the table decides
/// by the bound alone; and a text read, or refused with its kind's error.
/// The rows are Python's `int` and `Fraction`'s, each block citing the test
/// program of GMP 6.3.0 whose function it checks; every disagreement is
/// reported, with its row.
#[test]
fn every_exact_row_of_the_independent_oracle_holds() {
    let names: Vec<&str> = EXACT_FUNCTIONS.iter().map(|(name, _)| *name).collect();
    hold_rows(&names, is_exact, exact_disagreement, None);
}

/// Verifies: REQ-NUM-1, REQ-NUM-2, REQ-NUM-3, REQ-NUM-5. Technique: differential. Oracle: reference.
///
/// The table is still what its generator writes from mpmath, exact
/// arithmetic, the standards and Python's `int` and `Fraction`: run again,
/// it writes the table byte for byte. A row edited by hand, or written from
/// MPFR's or GMP's answers, fails here.
#[test]
#[ignore = "an oracle: needs python3 with mpmath, and the mechanism stage runs it"]
fn the_independent_oracle_still_answers_as_recorded() {
    let output = atomos_testkit::run::command("python3")
        .args(["-I", GENERATOR])
        .output()
        .unwrap_or_else(|error| panic!("python3: {}", atomos_error::said(&error)));
    assert!(
        output.status.success(),
        "the generator failed -- is python3-mpmath installed?\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let written = String::from_utf8_lossy(&output.stdout);
    let first = written
        .lines()
        .zip(VALUES.lines())
        .position(|(again, recorded)| again != recorded);
    assert!(
        written == VALUES,
        "the generator writes another table: {} lines where {} are recorded, the first difference at line {}",
        written.lines().count(),
        VALUES.lines().count(),
        first.map_or_else(
            || "past the shorter's end".to_owned(),
            |line| (line + 1).to_string()
        ),
    );
}

/// What one case of the generic property draws its operands from: a fraction
/// of two integers, a sign and an exponent.
type Seed = (u64, u64, bool, u8);

/// One case: the precision of the results, that of the float operands, four
/// operands' seeds, and the seeds of an integer and of a natural operand.
type Case = (u32, u32, [Seed; 4], i8, u16);

/// A float of `precision` bits from a seed, in a domain: the fraction's
/// nearest, scaled to an exponent the seed picks.
fn drawn(seed: Seed, domain: Domain, precision: u32) -> Float {
    let (numerator, denominator, negative, scale) = seed;
    let fraction = Float::with_rational(precision, &Rational::fraction(numerator, denominator));
    let (least, greatest, signed) = domain.range();
    let exponent = least + i64::from(scale) % (greatest - least + 1);
    let shift = exponent - fraction.exponent().unwrap_or_default();
    let magnitude = fraction.scaled_by_power_of_two(shift, precision);
    if negative && signed {
        -magnitude
    } else {
        magnitude
    }
}

/// The operands a case gives a function, of its kinds: floats and complex
/// numbers from the seeds, an integer of the function's own range.
fn drawn_operands(function: Function, case: &Case) -> Vec<Operand> {
    let (_, operand_precision, seeds, integer, natural) = *case;
    let [first, second, third, fourth] = seeds;
    let domain = match function {
        Function::Real(_, domain) | Function::Reals(_, domain) => domain,
        Function::Root(_) => Domain::Positive,
        _ => Domain::Any,
    };
    let real = |seed, domain| drawn(seed, domain, operand_precision);
    let complex = |real_part, imaginary_part| {
        Complex::from_parts(
            real(real_part, Domain::Any),
            real(imaginary_part, Domain::Any),
        )
    };
    let small = i64::from(integer);
    match function {
        Function::Constant(_) => vec![],
        Function::Exponent(_) => vec![Operand::Integer(i64::from(natural) - 32_768)],
        Function::Fraction(_) => {
            let (numerator, denominator, negative, _) = first;
            let fraction = Rational::fraction(numerator, denominator);
            vec![Operand::Fraction(if negative {
                -fraction
            } else {
                fraction
            })]
        }
        Function::Whole(_) => {
            let (numerator, _, negative, _) = first;
            let whole = Rational::from(Integer::from(numerator));
            vec![Operand::Fraction(if negative { -whole } else { whole })]
        }
        Function::Parts(_) => vec![
            Operand::Real(real(first, Domain::Any)),
            Operand::Real(real(second, Domain::Any)),
        ],
        Function::Real(..) => vec![Operand::Real(real(first, domain))],
        // A degree from 1 to 9: zero is NaN, which decides nothing.
        Function::Root(_) => vec![
            Operand::Real(real(first, domain)),
            Operand::Integer(1 + small.rem_euclid(9)),
        ],
        Function::RealInteger(_) => {
            vec![
                Operand::Real(real(first, domain)),
                Operand::Integer(small % 41),
            ]
        }
        Function::Reals(..) => vec![
            Operand::Real(real(first, domain)),
            Operand::Real(real(second, Domain::Any)),
        ],
        Function::Complex(_) | Function::Measure(_) => {
            vec![Operand::Complex(complex(first, second))]
        }
        Function::Complexes(_) => vec![
            Operand::Complex(complex(first, second)),
            Operand::Complex(complex(third, fourth)),
        ],
        // A factor or an exponent other than zero, whose value has a part
        // of zero, which decides nothing.
        Function::ComplexInteger(_) => vec![
            Operand::Complex(complex(first, second)),
            Operand::Integer(if small % 13 == 0 { 1 } else { small % 13 }),
        ],
        Function::ComplexNatural(_) => vec![
            Operand::Complex(complex(first, second)),
            Operand::Integer(1 + i64::from(natural) % 1_000),
        ],
        Function::ComplexReal(_) => vec![
            Operand::Complex(complex(first, second)),
            Operand::Real(real(third, Domain::Any)),
        ],
    }
}

/// The variable that makes this test's binary a test's own bounded process
/// ([`in_a_bounded_process`]): its value the file the test writes each
/// case to before the case runs.
const CASES: &str = "ATOMOS_MULTIPRECISION_ROUNDING_CASES";

/// The property's name, which its own process runs alone.
const PROPERTY: &str = "every_function_rounds_as_its_value_at_twenty_more_bits_rounds";

/// The table's test's name, which its own process runs alone.
const TABLE: &str = "every_row_of_the_independent_oracle_holds";

/// The address space a test's own process may take beyond what it has
/// mapped when the test begins. Its numbers are of at most 320 bits, a
/// few kilobytes in all; a function that raises its working precision
/// without end -- MPC's inverse sine on the unit hyperbola took 214 GiB of
/// a build VM, and 4 GiB in four seconds -- meets this bound within a
/// second, and GMP ends the process, which then says its last case.
const ROOM: u64 = 1 << 29;

/// Verifies: REQ-NUM-1, REQ-NUM-13. Technique: property. Oracle: relation.
///
/// Every function of [`FUNCTIONS`], as MPFR's `tests/tgeneric.c` holds every
/// function of MPFR: of operands drawn at a precision of their own, its
/// value `y` at `p + 20` bits and `z` at `p` bits. A correctly rounded `y`
/// lies within half a unit of its last place of the exact value; it is taken
/// as within two, four times that, so that nothing rests on more than the
/// promise. Where `y` so decides the rounding to `p` bits
/// ([`Float::decides_rounding`], MPFR's `mpfr_can_round`), `y` rounded to
/// `p` bits is `z`, to the bit -- each part of a complex value on its own.
/// At least two thirds of each function's cases decide, as `tgeneric.c`
/// warns where fewer do: a property that decides nothing holds nothing.
///
/// The property runs in a process of its own ([`in_a_bounded_process`]), this binary started again for
/// it alone, whose address space is bounded by [`ROOM`] beyond what it has
/// mapped: a case that takes memory without end ends that process, not the
/// machine, and the case it ran last -- written to a file before it ran --
/// is said with the process's end, whatever ended it.
#[test]
fn every_function_rounds_as_its_value_at_twenty_more_bits_rounds() {
    in_a_bounded_process(PROPERTY, property);
}

/// The test `test` of this binary, whose body is `work`, run in a process of
/// its own, this binary started again for it alone, whose address space is
/// bounded by [`ROOM`] beyond what it has mapped: a case that takes memory
/// without end ends that process, not the machine, and the case it began
/// last -- `work` writes each to the file it is handed before the case runs
/// ([`begin`]) -- is said with the process's end, whatever ended it.
fn in_a_bounded_process(test: &str, work: fn(&Path)) {
    if let Some(cases) = std::env::var_os(CASES) {
        address_space::bound(ROOM).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        work(Path::new(&cases));
        return;
    }
    let cases =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{test}-{}", std::process::id()));
    // The property's 256 cases took at most 10 s on a build VM (build10,
    // 2026-12-27), the table's rows less, nearly all in MPFR and MPC, which a
    // build measured for coverage does not instrument: the start's minute
    // bounds them.
    let ran = address_space::alone(test, CASES, &cases, Timeout::Start);
    // A process that began no case wrote no file -- one whose name ran no
    // test, which `alone` says.
    let last = match std::fs::read_to_string(&cases) {
        Ok(last) => {
            std::fs::remove_file(&cases).unwrap_or_else(|error| {
                panic!(
                    "the cases file {} stays: {}",
                    cases.display(),
                    atomos_error::said(&error)
                )
            });
            last
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => "none".to_owned(),
        Err(error) => format!("unread ({})", atomos_error::said(&error)),
    };
    match ran {
        Ok(output) => assert!(
            output.status.success(),
            "{test} ended {}; the case it began last: {last}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout)
        ),
        Err(error) => panic!(
            "{test} did not end: {}; the case it began last: {last}",
            atomos_error::said(&error)
        ),
    }
}

/// `case` written to `cases` before it runs, in place of the one before.
fn begin(cases: &Path, case: &str) {
    std::fs::write(cases, case)
        .unwrap_or_else(|error| panic!("{}: {}", cases.display(), atomos_error::said(&error)));
}

/// The cases the property drew once and a function did not round as the
/// property holds, run before the drawn ones on every run:
/// - `Complex::natural_logarithm` at 6 bits of about `0.98320 + 0.16759 i`,
///   whose modulus lies so near 1 that `ln|z|` is about `-0.0026235`:
///   `-0xb.00p-12` where `-0xa.c0p-12` is the nearest (MPC's
///   logarithm, stepclock's stage 2, 2026-12-29).
const FOUND: [Case; 1] = [(
    6,
    20,
    [
        (9_113_985, 4_634_861, false, 42),
        (38_429, 114_652, false, 6),
        (1, 1, false, 0),
        (1, 1, false, 0),
    ],
    0,
    0,
)];

/// The property itself, each function's case written to `cases` before it
/// runs.
fn property(cases: &Path) {
    let seed = (1..=u64::MAX, 1..=u64::MAX, any::<bool>(), any::<u8>());
    let cases_drawn = (
        1..=MOST_BITS,
        1..=MOST_BITS,
        uniform4(seed),
        any::<i8>(),
        any::<u16>(),
    );
    // Decided and drawn, per function.
    let counts = RefCell::new(vec![(0usize, 0usize); FUNCTIONS.len()]);
    // The case count is the tier's (PROPTEST_CASES); a run with no source
    // file of proptest's macro has no place for its regressions, which
    // [`FOUND`] holds.
    let mut runner = TestRunner::new(Config {
        failure_persistence: None,
        ..Config::default()
    });
    let held = |case: Case| {
        let precision = case.0;
        for (index, &(name, function)) in FUNCTIONS.iter().enumerate() {
            let operands = drawn_operands(function, &case);
            begin(cases, &format!("{name} at {precision} bits of {case:?}"));
            let (Some(wider), Some(found)) = (
                function.value(&operands, precision + MORE_BITS),
                function.value(&operands, precision),
            ) else {
                return Err(TestCaseError::fail(format!(
                    "{name}: the operands drawn are not of its kinds"
                )));
            };
            // A value left unanswered is so at every precision, and decides
            // nothing.
            prop_assert_eq!(
                wider.len(),
                found.len(),
                "{} answered at one precision alone",
                name
            );
            let error = i64::from(precision + MORE_BITS) - 1;
            let mut decided = !found.is_empty();
            for (part, (y, z)) in wider.iter().zip(&found).enumerate() {
                prop_assert_eq!(z.precision(), precision, "{} part {}", name, part);
                if y.decides_rounding(error, precision) {
                    prop_assert_eq!(
                        y.rounded(precision).to_hexadecimal(),
                        z.to_hexadecimal(),
                        "{} part {} at {} bits",
                        name,
                        part,
                        precision
                    );
                } else {
                    decided = false;
                }
            }
            if let Some((decisions, drawn)) = counts.borrow_mut().get_mut(index) {
                *decisions += usize::from(decided);
                *drawn += 1;
            }
        }
        Ok(())
    };
    for case in FOUND {
        // The case's reason, a text proptest made of what failed.
        if let Err(why) = held(case) {
            panic!("{why}; the case: {case:?}");
        }
    }
    let result = runner.run(&cases_drawn, held);
    if let Err(failure) = result {
        panic!("{}", atomos_error::said(&failure));
    }
    let undecided: Vec<String> = FUNCTIONS
        .iter()
        .zip(counts.borrow().iter())
        .filter(|(_, (decisions, drawn))| decisions * 3 < drawn * 2)
        .map(|((name, _), (decisions, drawn))| format!("{name}: {decisions} of {drawn}"))
        .collect();
    assert!(
        undecided.is_empty(),
        "fewer than two thirds of the cases decide the rounding: {undecided:?}"
    );
}
