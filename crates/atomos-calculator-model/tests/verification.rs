// SPDX-License-Identifier: GPL-3.0-or-later

//! The numeric cross-check of Giac's answers (decision 0204): a right answer
//! verified at the sample points, a wrong one caught at the first point it
//! differs, an answer with decimals held to their twelve digits, and every
//! answer that is not checked said so with its reason.

use std::time::Instant;

use atomos_calculator_model::algebra::answer::read;
use atomos_calculator_model::algebra::command::{Command, Lowered, Point, Side};
use atomos_calculator_model::algebra::expression::Expression;
use atomos_calculator_model::algebra::verification::{
    APPROXIMATE_TOLERANCE_BITS, FEWEST_POINTS, LONGEST_CHECK, POINTS, PRECISION, SAMPLES,
    TOLERANCE_BITS, Verdict, verify, verify_by,
};
use atomos_calculator_model::number::AngleUnit;
use atomos_multiprecision::Rational;

/// An expression in Giac's language over the symbols `v0` and `v1`.
fn giac(text: &str) -> Expression {
    read(text, 2).unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
}

/// A verdict on an answer over two symbols, in radians.
fn verdict(command: &Lowered, answer: &str) -> Verdict {
    verify(command, &giac(answer), 2, AngleUnit::Radians)
}

/// Every point verified.
const ALL: Verdict = Verdict::Verified { points: POINTS };

/// The derivative of an expression by `v0`.
fn lowered_derivative(expression: &str) -> Lowered {
    Command::Differentiate {
        expression: giac(expression),
        variable: 0,
        order: 1,
    }
}

/// The values of the symbols at the first point.
fn first_point() -> Vec<Rational> {
    vec![
        Rational::fraction(SAMPLES[0].0, SAMPLES[0].1),
        Rational::fraction(SAMPLES[1].0, SAMPLES[1].1),
    ]
}

#[test]
fn the_constants_are_those_the_check_is_argued_with() {
    assert_eq!(PRECISION, 256);
    assert_eq!(TOLERANCE_BITS, 64);
    assert_eq!(APPROXIMATE_TOLERANCE_BITS, 30);
    assert_eq!((POINTS, FEWEST_POINTS), (4, 2));
}

#[test]
fn an_answer_that_holds_for_positive_values_alone_is_caught_on_a_branch_cut() {
    // The negative samples lie on the logarithm's cut: `2*ln(v0)` agrees
    // with `ln(v0^2)` at the positive ones and not there.
    assert!(SAMPLES.iter().any(|&(numerator, _)| numerator < 0));
    let simplified = Command::Simplify {
        expression: giac("ln(v0^2)"),
    };
    assert!(
        matches!(verdict(&simplified, "2*ln(v0)"), Verdict::Disagrees { point } if point[0] < Rational::from(0)),
        "{:?}",
        verdict(&simplified, "2*ln(v0)")
    );
    // On the principal branches a right answer agrees there too.
    assert_eq!(verdict(&simplified, "2*ln(abs(v0))"), ALL);
    assert_eq!(verdict(&lowered_derivative("ln(v0)"), "1/v0"), ALL);
}

#[test]
fn right_answers_are_verified_at_every_point() {
    assert_eq!(verdict(&lowered_derivative("v0^3*v1"), "3*v0^2*v1"), ALL);
    assert_eq!(
        verdict(
            &lowered_derivative("sin(v0)*exp(v0)"),
            "(sin(v0)+cos(v0))*exp(v0)"
        ),
        ALL
    );
    let antiderivative = Command::Integrate {
        expression: giac("v0*exp(v0)"),
        variable: 0,
        bounds: None,
    };
    assert_eq!(verdict(&antiderivative, "(v0-1)*exp(v0)"), ALL);
    for (expression, answer) in [
        ("v0^2-v1^2", "(v0-v1)*(v0+v1)"),
        ("(v0^2-1)/(v0-1)", "v0+1"),
        ("v0/2+v0/3", "5*v0/6"),
    ] {
        for command in [
            Command::Factor {
                expression: giac(expression),
            },
            Command::Simplify {
                expression: giac(expression),
            },
            Command::Normal {
                expression: giac(expression),
            },
            Command::PartialFractions {
                expression: giac(expression),
                variable: 0,
            },
        ] {
            assert_eq!(verdict(&command, answer), ALL, "{expression} = {answer}");
        }
    }
}

#[test]
fn each_solution_is_put_into_the_equation() {
    let quadratic = Command::Solve {
        left: giac("v0^2+v1"),
        right: giac("5*v0*v1"),
        variable: 0,
    };
    let roots = "[(5*v1-sqrt(25*v1^2-4*v1))/2,(5*v1+sqrt(25*v1^2-4*v1))/2]";
    assert_eq!(verdict(&quadratic, roots), ALL);
    let linear = Command::Solve {
        left: giac("2*v0"),
        right: giac("v1"),
        variable: 0,
    };
    assert_eq!(
        verdict(&linear, "v1/2"),
        ALL,
        "a single solution, not a list"
    );
    assert_eq!(
        verdict(&linear, "v1/3"),
        Verdict::Disagrees {
            point: first_point()
        }
    );
    assert_eq!(
        verdict(&quadratic, "[(5*v1-sqrt(25*v1^2-4*v1))/2,v1]"),
        Verdict::Disagrees {
            point: first_point()
        },
        "one wrong solution of two"
    );
    assert_eq!(
        verdict(&linear, "[]"),
        Verdict::Unchecked {
            reason: "there is no solution to put into the equation"
        }
    );
}

#[test]
fn wrong_answers_disagree_at_the_first_point() {
    assert_eq!(
        verdict(&lowered_derivative("v0^3"), "3*v0^2+1/1000000000000"),
        Verdict::Disagrees {
            point: first_point()
        }
    );
    let antiderivative = Command::Integrate {
        expression: giac("v0*exp(v0)"),
        variable: 0,
        bounds: None,
    };
    assert_eq!(
        verdict(&antiderivative, "v0*exp(v0)"),
        Verdict::Disagrees {
            point: first_point()
        }
    );
    let simplification = Command::Simplify {
        expression: giac("v0^2-1"),
    };
    assert_eq!(
        verdict(&simplification, "v0^2+1"),
        Verdict::Disagrees {
            point: first_point()
        }
    );
}

#[test]
fn an_answer_with_decimals_is_held_to_its_twelve_digits() {
    let quintic = Command::Solve {
        left: giac("v0^5-v0+1"),
        right: giac("0"),
        variable: 0,
    };
    assert_eq!(verdict(&quintic, "[-1.16730397826]"), ALL);
    assert_eq!(
        verdict(&quintic, "[-1.1673]"),
        Verdict::Disagrees {
            point: first_point()
        }
    );
    let exact = Command::Simplify {
        expression: giac("v0/3"),
    };
    assert_eq!(verdict(&exact, "0.333333333333*v0"), ALL);
    assert_eq!(
        verdict(&exact, "v0/3+1/10000000000000"),
        Verdict::Disagrees {
            point: first_point()
        },
        "an exact answer is held to 64 bits"
    );
}

#[test]
fn decimals_anywhere_in_the_answer_loosen_the_tolerance() {
    let third = Command::Simplify {
        expression: giac("v0/3+v1"),
    };
    for answer in [
        "-(-0.333333333333*v0)+v1",
        "0.333333333333*v0+v1^1.0",
        "v0/(3.0)+v1",
        "v0/3+exp(0.0)*v1",
        "v0/3+v1+(0.0)!-1",
    ] {
        assert_eq!(verdict(&third, answer), ALL, "{answer}");
    }
}

#[test]
fn an_answer_computed_at_too_few_points_is_unchecked() {
    let undefined = Command::Simplify {
        expression: giac("1/(v0-v0)"),
    };
    assert_eq!(
        verdict(&undefined, "1/(v0-v0)"),
        Verdict::Unchecked {
            reason: "too few points of the domain could be computed"
        }
    );
    let solved = Command::Solve {
        left: giac("v0"),
        right: giac("1"),
        variable: 0,
    };
    assert_eq!(
        verdict(&solved, "1/(v1-v1)"),
        Verdict::Unchecked {
            reason: "too few points of the domain could be computed"
        },
        "a solution that cannot be computed"
    );
    let unknown = Command::Solve {
        left: giac("v0"),
        right: giac("1"),
        variable: 5,
    };
    assert_eq!(
        verdict(&unknown, "1"),
        Verdict::Unchecked {
            reason: "too few points of the domain could be computed"
        },
        "a variable without a value"
    );
    let differentiated = Command::Differentiate {
        expression: giac("v0"),
        variable: 5,
        order: 1,
    };
    assert_eq!(
        verdict(&differentiated, "1"),
        Verdict::Unchecked {
            reason: "too few points of the domain could be computed"
        }
    );
    let sides = Command::Solve {
        left: giac("1/(v1-v1)"),
        right: giac("v0"),
        variable: 0,
    };
    assert_eq!(
        verdict(&sides, "1"),
        Verdict::Unchecked {
            reason: "too few points of the domain could be computed"
        },
        "an equation that cannot be computed"
    );
}

#[test]
fn an_answer_beyond_the_largest_magnitude_is_unchecked_at_once() {
    // QA's fuzzing: 83130^(-1310^(...)) is near 10^-531000, and MPC's
    // correctly rounded power of i to i to it took a minute in one call.
    let hostile = "i^(i^(83130^(-1310^(10^(i^i)))))";
    let itself = Command::Simplify {
        expression: giac(hostile),
    };
    assert_eq!(
        verdict(&itself, hostile),
        Verdict::Unchecked {
            reason: "too few points of the domain could be computed"
        }
    );
}

#[test]
fn a_check_ends_at_its_deadline() {
    // A check has [`LONGEST_CHECK`] from its start: a point not computed
    // by then is left out, so that thousands of operations each within
    // bounds do not hold the answer up for minutes.
    let simplified = Command::Simplify {
        expression: giac("v0+v1"),
    };
    let answer = giac("v1+v0");
    assert_eq!(
        verify_by(&simplified, &answer, 2, AngleUnit::Radians, Instant::now()),
        Verdict::Unchecked {
            reason: "the check took longer than an answer may wait"
        }
    );
    assert_eq!(
        verify_by(
            &simplified,
            &answer,
            2,
            AngleUnit::Radians,
            Instant::now() + LONGEST_CHECK
        ),
        ALL
    );
}

#[test]
fn what_is_not_checked_says_so() {
    let unchecked = |reason| Verdict::Unchecked { reason };
    let commands = [
        (
            Command::Differentiate {
                expression: giac("v0^3"),
                variable: 0,
                order: 2,
            },
            "a derivative of an order above one is not checked yet",
        ),
        (
            Command::Integrate {
                expression: giac("v0"),
                variable: 0,
                bounds: Some((Point::Finite(giac("0")), Point::PositiveInfinity)),
            },
            "a definite integral is not checked yet",
        ),
        (
            Command::Limit {
                expression: giac("v0"),
                variable: 0,
                point: Point::NegativeInfinity,
                side: Side::Both,
            },
            "the command's answer is not checked yet",
        ),
        (
            Command::Series {
                expression: giac("v0"),
                variable: 0,
                point: giac("0"),
                order: 3,
            },
            "the command's answer is not checked yet",
        ),
        (
            Command::Sum {
                expression: giac("v0"),
                index: 0,
                from: giac("1"),
                to: Point::Finite(giac("v1")),
            },
            "the command's answer is not checked yet",
        ),
        (
            Command::Laplace {
                expression: giac("v0"),
                variable: 0,
                transform: 1,
                inverse: false,
            },
            "the command's answer is not checked yet",
        ),
    ];
    for (command, reason) in commands {
        assert_eq!(verdict(&command, "v0"), unchecked(reason), "{command:?}");
    }
}

#[test]
fn angles_in_degrees_are_checked_in_degrees() {
    let sine = lowered_derivative("sin(v0)");
    let degrees = giac("pi/180*cos(v0)");
    assert_eq!(verify(&sine, &degrees, 2, AngleUnit::Degrees), ALL);
    assert_eq!(
        verify(&sine, &degrees, 2, AngleUnit::Radians),
        Verdict::Disagrees {
            point: first_point()
        }
    );
}
