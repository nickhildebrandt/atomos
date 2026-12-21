// SPDX-License-Identifier: GPL-3.0-or-later

//! The commands of the allow-list printed for Giac (decision 0204): every
//! command and every node of the Calculator's language that has an
//! algebraic meaning printed as Giac reads it, every symbol renamed, and
//! every expression without one refused with its reason.

use atomos_calculator_model::algebra::LoweringError;
use atomos_calculator_model::algebra::command::{
    self, Command, Error, HIGHEST_ORDER, Point, Printed, Request, Side,
};
use atomos_calculator_model::budget::{Budget, Limits};
use atomos_calculator_model::equation::{self, ENGLISH_KEYWORDS, Effect, Environment, Settings};
use atomos_calculator_model::functions::Functions;
use atomos_calculator_model::number::{AngleUnit, Number};
use atomos_calculator_model::units::Units;
use atomos_calculator_model::variables::Variables;

/// A text the tests write, owned.
fn request_text(written: &str) -> String {
    written.to_owned()
}

/// The person's names the tests define, applied as the program applies
/// what an expression asks to change.
struct Scope {
    variables: Variables,
    functions: Functions,
    units: Units,
    answer: Option<Number>,
}

impl Scope {
    /// A scope with nothing defined.
    fn new() -> Self {
        Self {
            variables: Variables::new(),
            functions: Functions::new(),
            units: Units::english(),
            answer: None,
        }
    }

    /// The scope after the definitions and assignments of `texts`.
    fn with(texts: &[&str]) -> Self {
        let mut scope = Self::new();
        for written in texts {
            let effect = scope.evaluated(written, AngleUnit::Radians);
            match effect {
                Some(Effect::Assignment { name, value }) => {
                    let _ = scope.variables.set(&name, value);
                }
                Some(Effect::Definition(function)) => {
                    let _ = scope.functions.define(function);
                }
                None => panic!("{written} defines nothing"),
            }
        }
        scope
    }

    /// What evaluating a text asks to change.
    fn evaluated(&self, written: &str, angle: AngleUnit) -> Option<Effect> {
        let evaluation = equation::evaluate(
            written,
            &self.environment(angle),
            None,
            &mut Budget::new(Limits::interactive()),
        )
        .unwrap_or_else(|error| panic!("{written}: {}", error.text));
        evaluation.effect
    }

    /// The environment of the scope in an angle unit.
    fn environment(&self, angle: AngleUnit) -> Environment<'_> {
        Environment {
            settings: Settings {
                angle,
                ..Settings::default()
            },
            variables: &self.variables,
            functions: &self.functions,
            units: &self.units,
            answer: self.answer.as_ref(),
            keywords: ENGLISH_KEYWORDS,
        }
    }

    /// A request printed in radians.
    fn print(&self, request: &Request) -> Result<Printed, Error> {
        self.print_in(request, AngleUnit::Radians, Limits::interactive())
    }

    /// A request printed in an angle unit, within limits.
    fn print_in(
        &self,
        request: &Request,
        angle: AngleUnit,
        limits: Limits,
    ) -> Result<Printed, Error> {
        command::print(request, &self.environment(angle), &mut Budget::new(limits))
    }
}

/// A simplification of a text.
fn simplified(expression: &str) -> Request {
    Command::Simplify {
        expression: request_text(expression),
    }
}

/// The Giac text a simplification of an expression is printed as.
fn printed(scope: &Scope, expression: &str) -> String {
    scope
        .print(&simplified(expression))
        .unwrap_or_else(|error| panic!("{expression}: {}", atomos_error::said(&error)))
        .command
}

/// Each request printed in radians as its Giac text.
fn assert_printed(cases: Vec<(Request, &str)>) {
    let scope = Scope::new();
    for (request, giac) in cases {
        let printed = scope
            .print(&request)
            .unwrap_or_else(|error| panic!("{request:?}: {}", atomos_error::said(&error)));
        assert_eq!(printed.command, giac, "{request:?}");
        assert_eq!(printed.angle_setting, "angle_radian(1)");
    }
}

#[test]
fn the_commands_of_analysis_are_printed_with_their_symbols_renamed() {
    let x = || request_text("x");
    assert_printed(vec![
        (
            Command::Differentiate {
                expression: request_text("x^2*y"),
                variable: x(),
                order: 1,
            },
            "diff(v0^2*v1,v0)",
        ),
        (
            Command::Differentiate {
                expression: request_text("x^4"),
                variable: x(),
                order: 3,
            },
            "diff(v0^4,v0,v0,v0)",
        ),
        (
            Command::Integrate {
                expression: request_text("x"),
                variable: x(),
                bounds: None,
            },
            "integrate(v0,v0)",
        ),
        (
            Command::Integrate {
                expression: request_text("1/x^2"),
                variable: x(),
                bounds: Some((Point::Finite(request_text("1")), Point::PositiveInfinity)),
            },
            "integrate(1/v0^2,v0,1,+infinity)",
        ),
        (
            Command::Integrate {
                expression: request_text("e^x"),
                variable: x(),
                bounds: Some((Point::NegativeInfinity, Point::Finite(request_text("0")))),
            },
            "integrate(exp(v0),v0,-infinity,0)",
        ),
        (
            Command::Limit {
                expression: request_text("1/x"),
                variable: x(),
                point: Point::Finite(request_text("0")),
                side: Side::Above,
            },
            "limit(1/v0,v0,0,1)",
        ),
        (
            Command::Limit {
                expression: request_text("1/x"),
                variable: x(),
                point: Point::Finite(request_text("0")),
                side: Side::Below,
            },
            "limit(1/v0,v0,0,-1)",
        ),
        (
            Command::Limit {
                expression: request_text("sin(x)/x"),
                variable: x(),
                point: Point::Finite(request_text("0")),
                side: Side::Both,
            },
            "limit(sin(v0)/v0,v0,0)",
        ),
        (
            Command::Series {
                expression: request_text("cos(x)"),
                variable: x(),
                point: request_text("0"),
                order: 4,
            },
            "series(cos(v0),v0=0,4)",
        ),
    ]);
}

#[test]
fn the_commands_of_algebra_are_printed_with_their_symbols_renamed() {
    let x = || request_text("x");
    assert_printed(vec![
        (
            Command::Solve {
                left: request_text("x^2"),
                right: request_text("2"),
                variable: x(),
            },
            "solve(v0^2=2,v0)",
        ),
        (
            Command::Factor {
                expression: request_text("x^2-1"),
            },
            "factor(v0^2-1)",
        ),
        (
            Command::PartialFractions {
                expression: request_text("1/(x^2-1)"),
                variable: x(),
            },
            "partfrac(1/(v0^2-1),v0)",
        ),
        (
            Command::Normal {
                expression: request_text("x/2+x/3"),
            },
            "normal(v0/2+v0/3)",
        ),
        (
            Command::Sum {
                expression: request_text("k"),
                index: request_text("k"),
                from: request_text("1"),
                to: Point::Finite(request_text("n")),
            },
            "sum(v0,v0,1,v1)",
        ),
        (
            Command::Laplace {
                expression: request_text("t"),
                variable: request_text("t"),
                transform: request_text("s"),
                inverse: false,
            },
            "laplace(v0,v0,v1)",
        ),
        (
            Command::Laplace {
                expression: request_text("1/s"),
                variable: request_text("s"),
                transform: request_text("t"),
                inverse: true,
            },
            "ilaplace(1/v0,v0,v1)",
        ),
    ]);
}

#[test]
fn the_symbols_are_the_declared_ones_then_the_free_names_in_order() {
    let scope = Scope::new();
    let printed = scope
        .print(&Command::Differentiate {
            expression: request_text("b*x+a*x^2+b"),
            variable: request_text("x"),
            order: 1,
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(printed.symbols, ["x", "b", "a"]);
    assert_eq!(printed.command, "diff(v1*v0+v2*v0^2+v1,v0)");
}

#[test]
fn every_node_of_the_language_with_an_algebraic_meaning_is_printed() {
    let scope = Scope::new();
    for (expression, giac) in [
        ("1.5", "3/2"),
        ("0x1F", "31"),
        ("-x", "-v0"),
        ("|x|", "abs(v0)"),
        ("\u{230a}x\u{230b}", "floor(v0)"),
        ("\u{2308}x\u{2309}", "ceil(v0)"),
        ("{x}", "frac(v0)"),
        ("[x]", "round(v0)"),
        ("50%", "50/100"),
        ("x!", "v0!"),
        ("\u{221a}x", "sqrt(v0)"),
        ("\u{221b}x", "surd(v0,3)"),
        ("\u{221c}x", "surd(v0,4)"),
        ("\u{2075}\u{221a}x", "surd(v0,5)"),
        ("x+5%", "v0*(1+5/100)"),
        ("x-5%", "v0*(1-5/100)"),
        ("x/y", "v0/v1"),
        ("x^y", "v0^v1"),
        ("x\u{b2}", "v0^2"),
        ("2\u{b3}", "2^3"),
        ("xy", "v0*v1"),
        ("xy\u{b2}", "v0*v1^2"),
        ("x\u{b2}\u{b3}", "v0^23"),
        ("e^x", "exp(v0)"),
        ("\u{3c0}", "pi"),
        ("pi", "pi"),
        ("\u{3c4}", "2*pi"),
        ("\u{3c6}", "(1+sqrt(5))/2"),
        ("i", "i"),
        ("c\u{2080}", "299792458"),
        ("G", "66743/1000000000000000"),
        ("sin(x)", "sin(v0)"),
        ("sin\u{207b}\u{b9}(x)", "asin(v0)"),
        ("sin\u{b2}(x)", "sin(v0)^2"),
        ("cos(x)", "cos(v0)"),
        ("tan(x)", "tan(v0)"),
        ("acos(x)", "acos(v0)"),
        ("atan(x)", "atan(v0)"),
        ("sinh(x)", "sinh(v0)"),
        ("cosh(x)", "cosh(v0)"),
        ("tanh(x)", "tanh(v0)"),
        ("asinh(x)", "asinh(v0)"),
        ("acosh(x)", "acosh(v0)"),
        ("atanh(x)", "atanh(v0)"),
        ("conj(x)", "conj(v0)"),
        ("re(x)", "re(v0)"),
        ("im(x)", "im(v0)"),
        ("round(x)", "round(v0)"),
        ("floor(x)", "floor(v0)"),
        ("ceil(x)", "ceil(v0)"),
        ("frac(x)", "frac(v0)"),
        ("ln(x)", "ln(v0)"),
        ("log(x)", "ln(v0)/ln(10)"),
        ("log(x; 2)", "ln(v0)/ln(2)"),
        ("log 2 (x)", "ln(v0)/ln(2)"),
        ("log\u{2082}(x)", "ln(v0)/ln(2)"),
        ("sqrt(x)", "sqrt(v0)"),
        ("abs(x)", "abs(v0)"),
        ("sgn(x)", "sign(v0)"),
        ("ncr(x; 2)", "comb(v0,2)"),
        ("npr(x; 2)", "perm(v0,2)"),
        ("sin x", "sin(v0)"),
        ("SIN(x)", "sin(v0)"),
        ("LOG\u{2082}(x)", "ln(v0)/ln(2)"),
        ("log 2.5 (x)", "ln(v0)/ln(5/2)"),
        ("sin\u{207b}\u{b2}(x)", "asin(v0)^2"),
        ("ln\u{207b}\u{b9}(x)", "ln(v0)^(-1)"),
        ("2\u{b2} \u{b2}", "2^2^2"),
        ("x\u{b2} \u{b3}", "(v0^2)^3"),
        ("\u{2083}\u{221a}x", "surd(v0,3)"),
        ("1\u{b0}30'", "3/2"),
        ("x m", "v0*v1"),
        ("-2\u{b2} \u{b3}", "-2^2^3"),
        ("x!\u{b2}", "(v0!)^2"),
        ("5%\u{b2}", "5^2/100"),
    ] {
        assert_eq!(
            printed(&scope, expression),
            format!("simplify({giac})"),
            "{expression}"
        );
    }
}

#[test]
fn the_person_s_variables_functions_and_answer_are_put_in() {
    let mut scope = Scope::with(&["a=3/4", "f(t)=t^2+a", "g(u; v)=f(u)*v"]);
    scope.answer = Some(Number::fraction(256, 2, 3));
    assert_eq!(printed(&scope, "a*x"), "simplify(3/4*v0)");
    assert_eq!(printed(&scope, "f(x+1)"), "simplify((v0+1)^2+3/4)");
    assert_eq!(printed(&scope, "g(x; 2)"), "simplify((v0^2+3/4)*2)");
    assert_eq!(printed(&scope, "_+x"), "simplify(2/3+v0)");
    let declared = scope
        .print(&Command::Differentiate {
            expression: request_text("a*h"),
            variable: request_text("h"),
            order: 1,
        })
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        declared.command, "diff(3/4*v0,v0)",
        "a declared variable shadows the constant h"
    );
}

#[test]
fn angles_in_degrees_are_printed_as_giac_s_degrees() {
    let scope = Scope::new();
    let printed = scope
        .print_in(
            &simplified("sin(x)"),
            AngleUnit::Degrees,
            Limits::interactive(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(printed.angle_setting, "angle_radian(0)");
    assert_eq!(
        scope.print_in(
            &simplified("sin(x)"),
            AngleUnit::Gradians,
            Limits::interactive()
        ),
        Err(Error::Lowering(LoweringError::Gradians))
    );
}

#[test]
fn what_has_no_algebraic_meaning_is_refused_with_its_name() {
    let scope = Scope::with(&["r=sqrt(2)"]);
    for (expression, refusal) in [
        ("x mod 3", "the modulus has no meaning in the algebra"),
        ("x \u{ab} 2", "a shift has no meaning in the algebra"),
        (
            "x \u{2227} 1",
            "a bitwise operation has no meaning in the algebra",
        ),
        ("not x", "a bitwise operation has no meaning in the algebra"),
        ("x in hex", "a conversion has no meaning in the algebra"),
        ("3 m in cm", "a conversion has no meaning in the algebra"),
        ("y=3", "an assignment has no meaning in the algebra"),
        ("h(x)=x", "an assignment has no meaning in the algebra"),
        ("rand", "rand has no meaning in the algebra"),
        ("sum(x; 2)", "sum has no meaning in the algebra"),
        ("int(x)", "int has no meaning in the algebra"),
        ("arg(x)", "arg has no meaning in the algebra"),
        (
            "r*x",
            "r holds a rounded value, which the algebra does not take",
        ),
        ("sin(x; 2)", "sin takes 1 argument(s), not 2"),
        ("sin()", "sin takes 1 argument(s), not 0"),
        ("log()", "log takes 1 argument(s), not 0"),
        ("ncr(x)", "ncr takes 2 argument(s), not 1"),
        ("log(x; 2; 3)", "log takes 1 argument(s), not 3"),
        (
            "\u{2070}\u{221a}x",
            "a root of degree 0 has no meaning in the algebra",
        ),
    ] {
        let refused = scope
            .print(&simplified(expression))
            .map(|printed| printed.command)
            .map_err(|error| atomos_error::said(&error));
        assert_eq!(refused, Err(refusal.to_owned()), "{expression}");
    }
    for malformed in [
        "x+",
        "(",
        "1..2",
        "sin(x+)",
        "",
        "x$",
        "sin(2$)",
        "sin(;)",
        "ncr(x; )",
        ".A",
        "x(y",
        "1*",
        "\u{2082}5",
        "1.5e3",
        "\u{b0}5",
        "1\u{b0}30'20.5",
        "12\u{2081}\u{2087}",
        "log 12\u{2081}\u{2087} (x)",
        "log 2 8",
        "5 \u{b0}C",
        "1 in 2",
    ] {
        assert!(
            matches!(
                scope.print(&simplified(malformed)),
                Err(Error::Lowering(LoweringError::Language(_)))
            ),
            "{malformed}"
        );
    }
}

#[test]
fn a_variable_that_is_no_name_and_an_order_out_of_range_are_refused() {
    let scope = Scope::new();
    for name in ["", "x1", "x y", "2"] {
        assert_eq!(
            scope.print(&Command::Differentiate {
                expression: request_text("x"),
                variable: request_text(name),
                order: 1
            }),
            Err(Error::Variable {
                name: request_text(name)
            }),
            "{name:?}"
        );
    }
    assert_eq!(
        scope.print(&Command::Laplace {
            expression: request_text("t"),
            variable: request_text("t"),
            transform: request_text("t"),
            inverse: false,
        }),
        Err(Error::Repeated {
            name: request_text("t")
        })
    );
    assert_eq!(
        Error::Repeated {
            name: request_text("t")
        }
        .to_string(),
        "t is declared twice: the variables of a command differ"
    );
    for order in [0, HIGHEST_ORDER + 1] {
        assert_eq!(
            scope.print(&Command::Series {
                expression: request_text("x"),
                variable: request_text("x"),
                point: request_text("0"),
                order
            }),
            Err(Error::Order { order })
        );
    }
    assert_eq!(
        Error::Order { order: 0 }.to_string(),
        "the order 0 is not between 1 and 64"
    );
    assert_eq!(
        Error::Variable {
            name: request_text("2")
        }
        .to_string(),
        "\"2\" is no variable: a variable is a name of letters"
    );
}

#[test]
fn functions_inlined_deeper_than_the_budget_allows_are_refused() {
    let scope = Scope::with(&["f(t)=t+1", "g(t)=f(t)*2"]);
    let shallow = Limits {
        call_depth: 1,
        ..Limits::interactive()
    };
    assert_eq!(
        scope.print_in(&simplified("g(x)"), AngleUnit::Radians, shallow),
        Err(Error::Lowering(LoweringError::Depth {
            function: request_text("f")
        }))
    );
    assert_eq!(
        LoweringError::Depth {
            function: request_text("f")
        }
        .to_string(),
        "f calls functions deeper than the budget allows"
    );
    assert_eq!(
        LoweringError::Gradians.to_string(),
        "the algebra computes with angles in radians or degrees, not gradians"
    );
}

#[test]
fn a_number_too_long_to_be_exact_is_refused_by_its_length() {
    let scope = Scope::new();
    let long = "1".repeat(1_300_000);
    let unbounded = Limits {
        input_characters: 0,
        tokens: 0,
        steps: 0,
        ..Limits::interactive()
    };
    for written in [long.clone(), format!("log {long} (x)")] {
        assert_eq!(
            scope.print_in(&simplified(&written), AngleUnit::Radians, unbounded),
            Err(Error::Lowering(LoweringError::Inexact {
                name: request_text("the number of 1300000 characters")
            }))
        );
    }
}
