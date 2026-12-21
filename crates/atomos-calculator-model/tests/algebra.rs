// SPDX-License-Identifier: GPL-3.0-or-later

//! The algebra's whole way against Debian's Giac (decision 0204): each
//! request printed, its text handed to Giac after its angle setting, the
//! answer read back, checked at sample points and written in the
//! Calculator's language -- the tasks of the school's and the first
//! university years the research measured (`calculator-mathematics.md`,
//! section 4.2), each with the answer the person reads.

use std::sync::{Mutex, MutexGuard, PoisonError};

use atomos_calculator_model::algebra::answer;
use atomos_calculator_model::algebra::command::{self, Command, Point, Request, Side};
use atomos_calculator_model::algebra::expression::{Constant, Expression, FUNCTIONS};
use atomos_calculator_model::algebra::printing::{Dialect, written};
use atomos_calculator_model::algebra::verification::{self, Verdict};
use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::equation::{ENGLISH_KEYWORDS, Environment, Settings};
use atomos_calculator_model::functions::Functions;
use atomos_calculator_model::number::AngleUnit;
use atomos_calculator_model::units::Units;
use atomos_calculator_model::variables::Variables;
use atomos_giac::{Giac, Input};

/// The tests' one session of Giac at a time.
static SESSION: Mutex<()> = Mutex::new(());

/// What a request came to.
#[derive(Debug)]
struct Outcome {
    /// The text Giac was handed.
    command: String,
    /// Giac's answer.
    said: String,
    /// The answer in the Calculator's language.
    written: String,
    /// What the check found.
    verdict: Verdict,
}

/// A request asked of Giac in an angle unit, all the way.
fn asked(giac: &mut Giac, request: &Request, angle: AngleUnit) -> Outcome {
    let units = Units::english();
    let variables = Variables::new();
    let functions = Functions::new();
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
    let mut budget = Budget::new(Limits::interactive());
    let printed = command::print(request, &environment, &mut budget)
        .unwrap_or_else(|error| panic!("{request:?}: {}", atomos_error::said(&error)));
    let input = |text: &str| {
        Input::new(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    giac.evaluate(&input(printed.angle_setting))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = giac
        .evaluate(&input(&printed.command))
        .unwrap_or_else(|error| panic!("{}: {}", printed.command, atomos_error::said(&error)));
    let read = answer::read(&said, printed.symbols.len())
        .unwrap_or_else(|error| panic!("{said}: {}", atomos_error::said(&error)));
    let verdict = verification::verify(&printed.lowered, &read, printed.symbols.len(), angle);
    Outcome {
        command: printed.command,
        written: written(&read, Dialect::Calculator(&printed.symbols)),
        said,
        verdict,
    }
}

/// The session's turn and the session.
fn session() -> (MutexGuard<'static, ()>, Giac) {
    let turn = SESSION.lock().unwrap_or_else(PoisonError::into_inner);
    let giac = Giac::open().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (turn, giac)
}

/// A text the tests write, owned.
fn owned(written: &str) -> String {
    written.to_owned()
}

/// The derivative of an expression by `x`.
fn derivative_request(expression: &str) -> Request {
    Command::Differentiate {
        expression: owned(expression),
        variable: owned("x"),
        order: 1,
    }
}

/// An antiderivative by `x`.
fn antiderivative(expression: &str) -> Request {
    Command::Integrate {
        expression: owned(expression),
        variable: owned("x"),
        bounds: None,
    }
}

/// An equation solved for `x`.
fn solutions(left: &str, right: &str) -> Request {
    Command::Solve {
        left: owned(left),
        right: owned(right),
        variable: owned("x"),
    }
}

/// Whether the check verified it at two points at least.
fn verified(outcome: &Outcome) -> bool {
    matches!(outcome.verdict, Verdict::Verified { points } if points >= 2)
}

#[test]
fn the_analysis_of_a_function_is_computed_and_verified() {
    let (_turn, mut giac) = session();
    let cases: [(Request, &str, &str); 8] = [
        (
            derivative_request("x^3*e^(-x)"),
            "diff(v0^3*exp(-v0),v0)",
            "3*x^2*e^(-x)-x^3*e^(-x)",
        ),
        (
            solutions("3*x^2*e^(-x)-x^3*e^(-x)", "0"),
            "solve(3*v0^2*exp(-v0)-v0^3*exp(-v0)=0,v0)",
            "[0; 3]",
        ),
        (
            antiderivative("x*e^x"),
            "integrate(v0*exp(v0),v0)",
            "(x-1)*e^x",
        ),
        (
            antiderivative("1/(x^2-1)"),
            "integrate(1/(v0^2-1),v0)",
            "1/2*ln(abs(x-1))-1/2*ln(abs(x+1))",
        ),
        (
            Command::Factor {
                expression: owned("x^4-1"),
            },
            "factor(v0^4-1)",
            "(x-1)*(x+1)*(x^2+1)",
        ),
        (
            Command::PartialFractions {
                expression: owned("(x+1)/(x^3-x)"),
                variable: owned("x"),
            },
            "partfrac((v0+1)/(v0^3-v0),v0)",
            "-1/x+1/(x-1)",
        ),
        (
            Command::Simplify {
                expression: owned("(x^2-1)/(x-1)"),
            },
            "simplify((v0^2-1)/(v0-1))",
            "x+1",
        ),
        (
            solutions("x^3-6*x^2+11*x", "6"),
            "solve(v0^3-6*v0^2+11*v0=6,v0)",
            "[1; 2; 3]",
        ),
    ];
    for (request, command, expected) in cases {
        let outcome = asked(&mut giac, &request, AngleUnit::Radians);
        assert_eq!(outcome.command, command, "{outcome:?}");
        assert_eq!(outcome.written, expected, "{outcome:?}");
        assert!(verified(&outcome), "{outcome:?}");
    }
}

#[test]
fn what_is_not_checked_yet_says_so_and_is_written() {
    let (_turn, mut giac) = session();
    let cases: [(Request, &str); 5] = [
        (
            Command::Limit {
                expression: owned("(1+1/n)^n"),
                variable: owned("n"),
                point: Point::PositiveInfinity,
                side: Side::Both,
            },
            "e",
        ),
        (
            Command::Integrate {
                expression: owned("e^(-x^2)"),
                variable: owned("x"),
                bounds: Some((Point::NegativeInfinity, Point::PositiveInfinity)),
            },
            "sqrt(\u{3c0})",
        ),
        (
            Command::Series {
                expression: owned("e^x"),
                variable: owned("x"),
                point: owned("0"),
                order: 3,
            },
            "1+x+1/2*x^2+1/6*x^3+x^4*O(1)",
        ),
        (
            Command::Sum {
                expression: owned("1/k^2"),
                index: owned("k"),
                from: owned("1"),
                to: Point::PositiveInfinity,
            },
            "1/6*\u{3c0}^2",
        ),
        (
            Command::Laplace {
                expression: owned("t^2*e^(-3*t)"),
                variable: owned("t"),
                transform: owned("s"),
                inverse: false,
            },
            "2/(s^3+9*s^2+27*s+27)",
        ),
    ];
    for (request, expected) in cases {
        let outcome = asked(&mut giac, &request, AngleUnit::Radians);
        assert_eq!(outcome.written, expected, "{outcome:?}");
        assert!(
            matches!(outcome.verdict, Verdict::Unchecked { .. }),
            "{outcome:?}"
        );
    }
}

#[test]
fn angles_in_degrees_are_giac_s_degrees_and_checked_in_them() {
    let (_turn, mut giac) = session();
    let outcome = asked(&mut giac, &derivative_request("sin(x)"), AngleUnit::Degrees);
    assert_eq!(outcome.said, "pi/180*cos(v0)");
    assert_eq!(outcome.written, "\u{3c0}/180*cos(x)");
    assert!(verified(&outcome), "{outcome:?}");
    let outcome = asked(&mut giac, &antiderivative("cos(x)"), AngleUnit::Degrees);
    assert!(verified(&outcome), "{outcome:?}");
    let radians = asked(&mut giac, &derivative_request("sin(x)"), AngleUnit::Radians);
    assert_eq!(radians.written, "cos(x)");
    assert!(verified(&radians), "{radians:?}");
}

#[test]
fn a_polynomial_without_rational_roots_is_solved_approximately_and_checked_loosely() {
    let (_turn, mut giac) = session();
    let outcome = asked(&mut giac, &solutions("x^5-x+1", "0"), AngleUnit::Radians);
    assert!(outcome.written.starts_with("[-1.1673039782"), "{outcome:?}");
    assert!(verified(&outcome), "{outcome:?}");
}

#[test]
fn a_person_s_names_never_reach_giac() {
    let (_turn, mut giac) = session();
    // `rm`, `read` and `insmod` are commands of Giac's language; here they
    // are the person's variables, the products of their letters.
    let outcome = asked(
        &mut giac,
        &derivative_request("rm*x^2+read*x"),
        AngleUnit::Radians,
    );
    assert!(!outcome.command.contains("rm"), "{outcome:?}");
    assert!(!outcome.command.contains("read"), "{outcome:?}");
    assert!(verified(&outcome), "{outcome:?}");
}

#[test]
fn every_word_the_printer_writes_for_giac_is_an_input_giac_takes() {
    let mut texts: Vec<String> = FUNCTIONS
        .into_iter()
        .map(|function| {
            let arguments = (0..function.arity()).map(Expression::Symbol).collect();
            written(&Expression::Call(function, arguments), Dialect::Giac)
        })
        .collect();
    for constant in [
        Constant::Pi,
        Constant::Euler,
        Constant::ImaginaryUnit,
        Constant::Infinity,
        Constant::PositiveInfinity,
        Constant::Undefined,
    ] {
        texts.push(written(&Expression::Constant(constant), Dialect::Giac));
    }
    for text in &texts {
        if let Err(error) = Input::new(text) {
            panic!("{text}: {}", atomos_error::said(&error));
        }
    }
}
