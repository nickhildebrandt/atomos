// SPDX-License-Identifier: GPL-3.0-or-later

//! The algebra's tree written in both languages, held to what each
//! language reads it as: any expression written for the Calculator is
//! evaluated by the Calculator's own evaluator to the tree's value, read
//! back by the algebra's lowering to the same value, and written for Giac
//! is read back by the answer reader to the same value.

use atomos_calculator_model::algebra::answer;
use atomos_calculator_model::algebra::command::{self, Command};
use atomos_calculator_model::algebra::expression::{Constant, Expression, Function};
use atomos_calculator_model::algebra::printing::{Dialect, written};
use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::equation::{self, ENGLISH_KEYWORDS, Environment, Settings};
use atomos_calculator_model::functions::Functions;
use atomos_calculator_model::number::{AngleUnit, Number};
use atomos_calculator_model::units::Units;
use atomos_calculator_model::variables::Variables;
use atomos_multiprecision::{Integer, Rational};
use proptest::prelude::{Just, prop_assert, prop_oneof, proptest};
use proptest::strategy::Strategy;

/// The precision the values are compared at.
const PRECISION: u32 = 256;

/// The names of the symbols, by index.
const NAMES: [&str; 3] = ["x", "y", "w"];

/// The values of the symbols, by index.
fn values() -> Vec<Number> {
    [(7, 23), (-29, 13), (61, 37)]
        .iter()
        .map(|(numerator, denominator)| Number::fraction(PRECISION, *numerator, *denominator))
        .collect()
}

/// The names as the writer takes them.
fn calculator_names() -> Vec<String> {
    NAMES.iter().map(|name| (*name).to_owned()).collect()
}

/// An expression of the tree's every kind but those without a number.
fn expression() -> impl Strategy<Value = Expression> {
    let leaf = prop_oneof![
        (0..3_usize).prop_map(Expression::Symbol),
        (-6..10_i64).prop_map(Expression::integer),
        (-9..10_i64, 2..7_i64).prop_map(|(numerator, denominator)| Expression::Number(
            Rational::fraction(numerator, denominator)
        )),
        Just(Expression::Constant(Constant::Pi)),
        Just(Expression::Constant(Constant::Euler)),
    ];
    leaf.prop_recursive(4, 24, 3, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 2..4).prop_map(Expression::Sum),
            proptest::collection::vec(inner.clone(), 2..4).prop_map(Expression::Product),
            inner
                .clone()
                .prop_map(|operand| Expression::Negation(Box::new(operand))),
            (inner.clone(), inner.clone()).prop_map(|(dividend, divisor)| Expression::Quotient(
                Box::new(dividend),
                Box::new(divisor)
            )),
            (inner.clone(), 0..4_i64).prop_map(|(base, exponent)| Expression::Power(
                Box::new(base),
                Box::new(Expression::integer(exponent))
            )),
            (inner.clone(), -2..3_i64, 2..4_i64).prop_map(|(base, numerator, denominator)| {
                Expression::Power(
                    Box::new(base),
                    Box::new(Expression::Number(Rational::fraction(
                        numerator,
                        denominator,
                    ))),
                )
            }),
            (
                prop_oneof![
                    Just(Function::Sine),
                    Just(Function::Cosine),
                    Just(Function::Exponential),
                    Just(Function::NaturalLogarithm),
                    Just(Function::SquareRoot),
                    Just(Function::Absolute),
                    Just(Function::InverseTangent),
                    Just(Function::HyperbolicCosine),
                ],
                inner.clone()
            )
                .prop_map(|(function, argument)| Expression::Call(function, vec![argument])),
            (inner, 3..6_i64).prop_map(|(radicand, degree)| Expression::Call(
                Function::RealRoot,
                vec![radicand, Expression::integer(degree)]
            )),
        ]
    })
}

/// The tree's value at the symbols' values, in radians, if it has one.
fn value_at_symbols(expression: &Expression, symbols: &[Number]) -> Option<Number> {
    let mut budget = Budget::new(Limits::interactive());
    expression
        .value(symbols, PRECISION, AngleUnit::Radians, &mut budget)
        .ok()
}

/// Whether two values agree within 2^-100 of the larger and one.
fn agree(left: &Number, right: &Number) -> bool {
    let mut scale = Number::integer(PRECISION, 1);
    for magnitude in [left.absolute(), right.absolute()] {
        if magnitude.compare(&scale) == std::cmp::Ordering::Greater {
            scale = magnitude;
        }
    }
    let bound = scale.multiply(&Number::of_rational(
        PRECISION,
        Rational::fraction(
            1,
            atomos_multiprecision::Integer::from(2)
                .power(100)
                .unwrap_or_default(),
        ),
    ));
    left.subtract(right).absolute().compare(&bound) != std::cmp::Ordering::Greater
}

/// The Calculator's environment with the symbols as its variables, in
/// radians.
fn with_symbols<T>(run: impl FnOnce(&Environment<'_>) -> T) -> T {
    let units = Units::english();
    let mut variables = Variables::new();
    for (name, value) in NAMES.iter().zip(values()) {
        variables.set(name, value);
    }
    let functions = Functions::new();
    let environment = Environment {
        settings: Settings {
            angle: AngleUnit::Radians,
            precision: PRECISION,
            ..Settings::default()
        },
        variables: &variables,
        functions: &functions,
        units: &units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    run(&environment)
}

/// Each expression written in both languages, held to its two texts.
fn assert_written(cases: Vec<(Expression, &str, &str)>) {
    for (expression, giac, calculator) in cases {
        assert_eq!(written(&expression, Dialect::Giac), giac, "{expression:?}");
        assert_eq!(
            written(&expression, Dialect::Calculator(&calculator_names())),
            calculator,
            "{expression:?}"
        );
    }
}

#[test]
fn an_expression_is_written_with_the_brackets_its_grouping_needs() {
    let x = || Expression::Symbol(0);
    let y = || Expression::Symbol(1);
    let boxed = Box::new;
    assert_written(vec![
        (
            Expression::Negation(boxed(Expression::Power(
                boxed(x()),
                boxed(Expression::integer(2)),
            ))),
            "-v0^2",
            "-x^2",
        ),
        (
            Expression::Power(
                boxed(Expression::Negation(boxed(x()))),
                boxed(Expression::integer(2)),
            ),
            "(-v0)^2",
            "(-x)^2",
        ),
        (
            Expression::Quotient(boxed(x()), boxed(Expression::Product(vec![y(), x()]))),
            "v0/(v1*v0)",
            "x/(y*x)",
        ),
        (
            Expression::Product(vec![Expression::Sum(vec![x(), y()]), x()]),
            "(v0+v1)*v0",
            "(x+y)*x",
        ),
        (
            Expression::Sum(vec![
                x(),
                Expression::Product(vec![Expression::integer(-2), y()]),
            ]),
            "v0-2*v1",
            "x-2*y",
        ),
        (
            Expression::Sum(vec![x(), Expression::Number(Rational::fraction(-1, 2))]),
            "v0-1/2",
            "x-1/2",
        ),
        (
            Expression::Product(vec![Expression::Number(Rational::fraction(1, 2)), x()]),
            "1/2*v0",
            "1/2*x",
        ),
        (
            Expression::Power(
                boxed(x()),
                boxed(Expression::Number(Rational::fraction(1, 2))),
            ),
            "v0^(1/2)",
            "x^(1/2)",
        ),
        (
            Expression::Factorial(boxed(Expression::Sum(vec![x(), Expression::integer(1)]))),
            "(v0+1)!",
            "(x+1)!",
        ),
        (
            Expression::Call(Function::Exponential, vec![x()]),
            "exp(v0)",
            "e^x",
        ),
        (
            Expression::Call(Function::Combination, vec![x(), y()]),
            "comb(v0,v1)",
            "ncr(x; y)",
        ),
        // A minus before a quotient is read as its dividend's sign, the
        // same value, a zero's too; a later factor that is a quotient is
        // bracketed, not read as dividing the whole product.
        (
            Expression::Negation(boxed(Expression::Quotient(
                boxed(Expression::integer(0)),
                boxed(x()),
            ))),
            "-0/v0",
            "-0/x",
        ),
        (
            Expression::Product(vec![
                y(),
                Expression::Quotient(boxed(x()), boxed(Expression::integer(3))),
            ]),
            "v1*(v0/3)",
            "y*(x/3)",
        ),
    ]);
}

#[test]
fn a_decimal_is_written_as_the_decimal_it_is_up_to_its_longest() {
    let approximate = |numerator: i64, denominator: i64| {
        Expression::Approximate(Rational::fraction(numerator, denominator))
    };
    assert_written(vec![
        (approximate(-7, 8), "-0.875", "-0.875"),
        (approximate(1, 40), "0.025", "0.025"),
        (approximate(25, 2), "12.5", "12.5"),
        // Giac reads `3` as exact: an approximate integer keeps its point
        // there; a person reads it without.
        (approximate(3, 1), "3.0", "3"),
        (approximate(-3, 1), "-3.0", "-3"),
        (approximate(1, 3), "1/3", "1/3"),
    ]);
    let tiny = Rational::from(1) / Rational::from(Integer::from(2).power(4097).unwrap_or_default());
    let written_giac = written(&Expression::Approximate(tiny.clone()), Dialect::Giac);
    assert_eq!(
        written_giac,
        tiny.to_string(),
        "past 4096 places, a fraction"
    );
    let longest = Expression::Approximate(
        Rational::from(1) / Rational::from(Integer::from(2).power(4096).unwrap_or_default()),
    );
    let decimal = written(&longest, Dialect::Calculator(&[]));
    assert_eq!(decimal.len(), "0.".len() + 4096);
    assert!(decimal.ends_with("0625"), "{decimal}");
    // In Giac's language a decimal longer than Giac writes its own is
    // written with a power of ten where that is shorter: what is read as
    // `1e4096` is not written as its 4097 digits.
    let scientific = written(&longest, Dialect::Giac);
    assert!(scientific.ends_with("0625e-4096"), "{scientific}");
    assert!(scientific.len() < decimal.len(), "{scientific}");
    let ten = |exponent: u32| Rational::from(Integer::from(10).power(exponent).unwrap_or_default());
    let beyond_the_exponent = format!("1{}", "0".repeat(4101));
    assert_written(vec![
        (
            Expression::Approximate(ten(30)),
            "1e30",
            "1000000000000000000000000000000",
        ),
        (
            Expression::Approximate(Rational::from(1) / ten(30)),
            "1e-30",
            "0.000000000000000000000000000001",
        ),
        (
            Expression::Approximate(ten(4101)),
            "100000e4096",
            &beyond_the_exponent,
        ),
        (
            Expression::Approximate(
                Rational::from(Integer::from(123_456_789_012_345_678_i64)) / ten(3),
            ),
            "123456789012345.678",
            "123456789012345.678",
        ),
    ]);
}

#[test]
fn constants_functions_and_roots_are_written_in_each_language_s_words() {
    let x = || Expression::Symbol(0);
    let boxed = Box::new;
    let exponential = || Expression::Call(Function::Exponential, vec![x()]);
    let cube_root = || Expression::Call(Function::RealRoot, vec![x(), Expression::integer(3)]);
    assert_written(vec![
        (Expression::Constant(Constant::Euler), "exp(1)", "e"),
        (Expression::Constant(Constant::Pi), "pi", "\u{3c0}"),
        (
            Expression::Constant(Constant::Undefined),
            "undef",
            "undefined",
        ),
        (
            Expression::Constant(Constant::Infinity),
            "infinity",
            "\u{221e}",
        ),
        (Expression::Constant(Constant::ImaginaryUnit), "i", "i"),
        (
            Expression::Call(Function::Order, vec![x()]),
            "order_size(v0)",
            "O(1)",
        ),
        (Expression::Symbol(7), "v7", "?"),
        (
            Expression::Call(Function::RealRoot, vec![x(), Expression::integer(-2)]),
            "surd(v0,-2)",
            "surd(x; -2)",
        ),
        (
            Expression::Call(
                Function::RealRoot,
                vec![x(), Expression::Number(Rational::fraction(1, 2))],
            ),
            "surd(v0,1/2)",
            "surd(x; 1/2)",
        ),
        (
            Expression::Product(vec![Expression::integer(-1)]),
            "-1",
            "-1",
        ),
        (
            Expression::Power(boxed(exponential()), boxed(Expression::integer(2))),
            "exp(v0)^2",
            "(e^x)^2",
        ),
        (
            Expression::Power(boxed(cube_root()), boxed(Expression::integer(2))),
            "surd(v0,3)^2",
            "(\u{221b}(x))^2",
        ),
        (
            Expression::Sum(vec![x(), Expression::Constant(Constant::PositiveInfinity)]),
            "v0+(+infinity)",
            "x+(+\u{221e})",
        ),
    ]);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn what_is_written_for_the_calculator_it_evaluates_to_the_same_value(expression in expression()) {
        let symbols = values();
        if let Some(expected) = value_at_symbols(&expression, &symbols) {
            let text = written(&expression, Dialect::Calculator(&calculator_names()));
            let evaluated = with_symbols(|environment| {
                equation::evaluate(&text, environment, None, &mut Budget::new(Limits::interactive()))
            });
            if let Ok(evaluation) = evaluated {
                prop_assert!(agree(&evaluation.value, &expected), "{text}");
            }
        }
    }

    #[test]
    fn what_is_written_for_the_calculator_is_lowered_to_the_same_value(expression in expression()) {
        let symbols = values();
        if let Some(expected) = value_at_symbols(&expression, &symbols) {
            let text = written(&expression, Dialect::Calculator(&calculator_names()));
            let printed = with_symbols(|environment| {
                let functions = Functions::new();
                let variables = Variables::new();
                let symbolic = Environment { variables: &variables, functions: &functions, ..*environment };
                command::print(
                    &Command::Simplify { expression: text.clone() },
                    &symbolic,
                    &mut Budget::new(Limits::interactive()),
                )
            });
            let printed = printed.map_err(|error| proptest::test_runner::TestCaseError::fail(format!("{text}: {}", atomos_error::said(&error))))?;
            let Command::Simplify { expression: lowered } = &printed.lowered else {
                return Err(proptest::test_runner::TestCaseError::fail("not a simplification"));
            };
            let by_name: Vec<Number> = printed
                .symbols
                .iter()
                .map(|name| symbols[NAMES.iter().position(|known| known == name).unwrap_or(0)].clone())
                .collect();
            if let Some(lowered_value) = value_at_symbols(lowered, &by_name) {
                prop_assert!(agree(&lowered_value, &expected), "{text}");
            }
        }
    }

    #[test]
    fn what_is_written_for_giac_is_read_back_to_the_same_value(expression in expression()) {
        let symbols = values();
        let text = written(&expression, Dialect::Giac);
        let read = answer::read(&text, NAMES.len());
        prop_assert!(read.is_ok(), "{text}: {read:?}");
        if let (Some(expected), Ok(read)) = (value_at_symbols(&expression, &symbols), read)
            && let Some(again) = value_at_symbols(&read, &symbols)
        {
            prop_assert!(agree(&again, &expected), "{text}");
        }
    }
}
