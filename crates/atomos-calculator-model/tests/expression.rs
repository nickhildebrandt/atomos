// SPDX-License-Identifier: GPL-3.0-or-later

//! The algebra's tree (decision 0204): the allow-list of functions named in
//! both languages, and the value of every node computed as the Calculator
//! computes the same expression, or refused with what has no number.

use atomos_calculator_model::algebra::expression::{
    Constant, Expression, FUNCTIONS, Function, LARGEST_MAGNITUDE_BITS, Unevaluable,
};
use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::equation::{self, ENGLISH_KEYWORDS, Environment, Settings};
use atomos_calculator_model::functions::Functions;
use atomos_calculator_model::number::{AngleUnit, DEFAULT_PRECISION, Number};
use atomos_calculator_model::units::Units;
use atomos_calculator_model::variables::Variables;
use atomos_multiprecision::{Integer, Rational};

/// A fraction.
fn exact_fraction(numerator: i64, denominator: i64) -> Expression {
    Expression::Number(Rational::fraction(numerator, denominator))
}

/// An expression's value with `v0` at 2/3, in an angle unit.
fn tree_value(expression: &Expression, angle: AngleUnit) -> Result<Number, Unevaluable> {
    let symbols = [Number::fraction(DEFAULT_PRECISION, 2, 3)];
    let mut budget = Budget::new(Limits::interactive());
    expression.value(&symbols, DEFAULT_PRECISION, angle, &mut budget)
}

/// The Calculator's value of a text, in an angle unit.
fn calculator_value(text: &str, angle: AngleUnit) -> Number {
    let (variables, functions, units) = (Variables::new(), Functions::new(), Units::english());
    let environment = Environment {
        settings: Settings {
            angle,
            ..Settings::default()
        },
        variables: &variables,
        functions: &functions,
        units: &units,
        answer: None,
        keywords: ENGLISH_KEYWORDS,
    };
    equation::evaluate(
        text,
        &environment,
        None,
        &mut Budget::new(Limits::interactive()),
    )
    .unwrap_or_else(|error| panic!("{text}: {}", error.text))
    .value
}

#[test]
fn every_function_is_named_in_giac_s_language_and_read_back() {
    for function in FUNCTIONS {
        assert_eq!(Function::of_word(function.word()), Some(function));
    }
    for word in ["system", "purge", "Sin", "exp1", ""] {
        assert_eq!(Function::of_word(word), None, "{word}");
    }
    let binary: Vec<Function> = FUNCTIONS
        .into_iter()
        .filter(|function| function.arity() == 2)
        .collect();
    assert_eq!(
        binary,
        [
            Function::RealRoot,
            Function::Combination,
            Function::Permutation
        ]
    );
}

#[test]
fn every_function_the_calculator_has_is_named_as_it_names_it() {
    let calculator = Functions::new();
    let mut named = 0;
    for function in FUNCTIONS {
        if let Some(word) = function.calculator_word() {
            assert!(calculator.is_defined(word), "{word}");
            named += 1;
        }
    }
    assert_eq!(named, 25);
    for function in [
        Function::Exponential,
        Function::RealRoot,
        Function::Gamma,
        Function::ErrorFunction,
        Function::SineIntegral,
        Function::CosineIntegral,
        Function::ExponentialIntegral,
        Function::Order,
    ] {
        assert_eq!(function.calculator_word(), None, "{function:?}");
    }
}

#[test]
fn a_real_root_of_a_degree_that_is_no_whole_number_is_not_computed() {
    for degree in [
        exact_fraction(5, 2),
        Expression::Number(Rational::from(
            Integer::from(2).power(64).unwrap_or_default(),
        )),
    ] {
        let root = Expression::Call(Function::RealRoot, vec![Expression::integer(8), degree]);
        let refused = tree_value(&root, AngleUnit::Radians);
        assert!(
            matches!(&refused, Err(Unevaluable::NoNumber { what }) if what.contains("whole number")),
            "{refused:?}"
        );
    }
}

#[test]
fn every_function_s_value_is_the_calculator_s() {
    for angle in [AngleUnit::Radians, AngleUnit::Degrees] {
        for function in FUNCTIONS {
            let Some(word) = function.calculator_word() else {
                continue;
            };
            let (arguments, text) = match function {
                Function::InverseHyperbolicCosine => {
                    (vec![exact_fraction(7, 3)], format!("{word}(7/3)"))
                }
                Function::Combination | Function::Permutation => (
                    vec![Expression::integer(7), Expression::integer(3)],
                    format!("{word}(7; 3)"),
                ),
                _ => (vec![Expression::Symbol(0)], format!("{word}(2/3)")),
            };
            let call = Expression::Call(function, arguments);
            let computed = tree_value(&call, angle)
                .unwrap_or_else(|error| panic!("{word}: {}", atomos_error::said(&error)));
            assert!(
                computed.equals(&calculator_value(&text, angle)),
                "{text} in {angle:?}"
            );
        }
    }
    let exponential = Expression::Call(Function::Exponential, vec![Expression::Symbol(0)]);
    let root = Expression::Call(
        Function::RealRoot,
        vec![exact_fraction(-8, 27), Expression::integer(3)],
    );
    for (expression, text) in [(exponential, "e^(2/3)"), (root, "\u{221b}(-8/27)")] {
        let computed = tree_value(&expression, AngleUnit::Radians)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(
            computed.equals(&calculator_value(text, AngleUnit::Radians)),
            "{text}"
        );
    }
}

#[test]
fn every_node_s_value_is_the_calculator_s() {
    let x = || Expression::Symbol(0);
    let tree = Expression::Sum(vec![
        Expression::Product(vec![exact_fraction(3, 2), x()]),
        Expression::Negation(Box::new(Expression::Quotient(
            Box::new(Expression::Constant(Constant::Pi)),
            Box::new(Expression::Factorial(Box::new(Expression::integer(4)))),
        ))),
        Expression::Power(
            Box::new(Expression::Constant(Constant::Euler)),
            Box::new(x()),
        ),
        Expression::Approximate(Rational::fraction(1, 8)),
        Expression::Product(vec![
            Expression::Constant(Constant::ImaginaryUnit),
            Expression::Constant(Constant::ImaginaryUnit),
        ]),
    ]);
    let computed = tree_value(&tree, AngleUnit::Radians)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let text = "3/2*(2/3)-\u{3c0}/4!+e^(2/3)+0.125+i*i";
    assert!(
        computed.equals(&calculator_value(text, AngleUnit::Radians)),
        "{text}"
    );
}

#[test]
fn what_has_no_number_is_refused_with_what_it_is() {
    let no_number = |what| Err(Unevaluable::NoNumber { what });
    for (expression, refusal) in [
        (Expression::Symbol(1), no_number("a symbol")),
        (
            Expression::Constant(Constant::Infinity),
            no_number("an infinity"),
        ),
        (
            Expression::Constant(Constant::PositiveInfinity),
            no_number("an infinity"),
        ),
        (
            Expression::Constant(Constant::Undefined),
            no_number("the undefined"),
        ),
        (
            Expression::List(vec![Expression::integer(1)]),
            no_number("a list"),
        ),
        (
            Expression::Call(Function::Sine, Vec::new()),
            no_number("a call with a count of arguments other than its function's"),
        ),
        (
            Expression::Call(Function::Combination, vec![Expression::integer(3)]),
            no_number("a call with a count of arguments other than its function's"),
        ),
        (
            Expression::Call(
                Function::Sine,
                vec![Expression::integer(1), Expression::integer(2)],
            ),
            no_number("a call with a count of arguments other than its function's"),
        ),
    ] {
        assert_eq!(
            tree_value(&expression, AngleUnit::Radians).map(|_| ()),
            refusal,
            "{expression:?}"
        );
    }
    for function in [
        Function::Gamma,
        Function::ErrorFunction,
        Function::SineIntegral,
        Function::CosineIntegral,
        Function::ExponentialIntegral,
        Function::Order,
    ] {
        let call = Expression::Call(function, vec![Expression::Symbol(0)]);
        assert_eq!(
            tree_value(&call, AngleUnit::Radians).map(|_| ()),
            no_number("a function the Calculator does not compute"),
            "{function:?}"
        );
    }
    assert_eq!(
        Unevaluable::NoNumber { what: "a list" }.to_string(),
        "the expression holds a list, which has no number"
    );
}

#[test]
fn an_operation_that_fails_says_why() {
    let by_zero = Expression::Quotient(
        Box::new(Expression::integer(1)),
        Box::new(Expression::integer(0)),
    );
    let Err(Unevaluable::Failed(reason)) = tree_value(&by_zero, AngleUnit::Radians) else {
        panic!("a division by zero has a value");
    };
    assert_eq!(reason, "Division by zero is undefined");
    assert_eq!(
        Unevaluable::Failed(reason.clone()).to_string(),
        format!("the expression could not be computed: {reason}")
    );
    let logarithm = Expression::Call(Function::NaturalLogarithm, vec![Expression::integer(0)]);
    assert!(matches!(
        tree_value(&logarithm, AngleUnit::Radians),
        Err(Unevaluable::Failed(_))
    ));
    let huge = Expression::Number(Rational::from(10).power(30).unwrap_or_default());
    let overflowing = Expression::Call(Function::HyperbolicCosine, vec![huge]);
    assert_eq!(
        tree_value(&overflowing, AngleUnit::Radians).map(|_| ()),
        Err(Unevaluable::Failed("Overflow error".to_owned()))
    );
    let spent = Expression::Sum(vec![Expression::integer(1); 4]);
    let mut budget = Budget::new(Limits {
        steps: 2,
        ..Limits::interactive()
    });
    assert!(matches!(
        spent.value(&[], DEFAULT_PRECISION, AngleUnit::Radians, &mut budget),
        Err(Unevaluable::Failed(_))
    ));
}

#[test]
fn a_tree_deeper_than_the_budget_s_depth_is_not_computed() {
    // As the Calculator's own evaluation: each level takes a frame of the
    // stack (QA's fuzzing: a chain of 2045 factorials overflowed it).
    let depth = Limits::interactive().depth;
    let negations = |levels: usize| {
        (0..levels).fold(Expression::Symbol(0), |inner, _| {
            Expression::Negation(Box::new(inner))
        })
    };
    let values = std::thread::Builder::new()
        .stack_size(atomos_calculator_model::budget::STACK_BYTES)
        .spawn(move || {
            [depth - 1, depth].map(|levels| tree_value(&negations(levels), AngleUnit::Radians))
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .join()
        .unwrap_or_else(|_| panic!("the evaluation panicked"));
    assert!(values[0].is_ok());
    assert!(matches!(values[1], Err(Unevaluable::Failed(_))));
}

#[test]
fn a_value_beyond_the_largest_magnitude_is_not_computed() {
    let two_to = |exponent: i32| {
        let power = Rational::from(
            Integer::from(2)
                .power(exponent.unsigned_abs())
                .unwrap_or_default(),
        );
        Expression::Number(if exponent < 0 {
            Rational::from(1) / power
        } else {
            power
        })
    };
    // A part m * 2^e, m in [1/2, 1), is within for e in (-4096, 4096]:
    // 2^4095 and 2^-4096 are, 2^4096 and 2^-4097 are not.
    let bits = i32::try_from(LARGEST_MAGNITUDE_BITS).unwrap_or(i32::MAX);
    for within in [bits - 1, -bits] {
        assert!(
            tree_value(&two_to(within), AngleUnit::Radians).is_ok(),
            "{within}"
        );
    }
    for beyond in [bits, -bits - 1] {
        assert_eq!(
            tree_value(&two_to(beyond), AngleUnit::Radians).map(|_| ()),
            Err(Unevaluable::Magnitude),
            "{beyond}"
        );
    }
    // An imaginary part as small, beside a real part of one, is beyond
    // too: what MPC's correct rounding takes millions of bits for.
    let tilted = Expression::Sum(vec![
        Expression::integer(1),
        Expression::Product(vec![
            Expression::Constant(Constant::ImaginaryUnit),
            two_to(-bits - 1),
        ]),
    ]);
    assert_eq!(
        tree_value(&tilted, AngleUnit::Radians).map(|_| ()),
        Err(Unevaluable::Magnitude)
    );
    assert_eq!(
        Unevaluable::Magnitude.to_string(),
        "the expression reaches a value of 2^4096 or more, or less than 2^-4096"
    );
}

#[test]
fn products_sums_and_powers_are_built_in_their_shortest_form() {
    let x = || Expression::Symbol(0);
    assert_eq!(Expression::product(Vec::new()), Expression::integer(1));
    assert_eq!(Expression::product(vec![x()]), x());
    assert_eq!(
        Expression::product(vec![x(), x()]),
        Expression::Product(vec![x(), x()])
    );
    assert_eq!(Expression::sum(vec![x()]), x());
    assert_eq!(
        Expression::sum(vec![x(), x()]),
        Expression::Sum(vec![x(), x()])
    );
    assert_eq!(
        Expression::power(Expression::Constant(Constant::Euler), x()),
        Expression::Call(Function::Exponential, vec![x()])
    );
    assert_eq!(
        Expression::power(x(), Expression::integer(2)),
        Expression::Power(Box::new(x()), Box::new(Expression::integer(2)))
    );
}
