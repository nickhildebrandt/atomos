// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The numeric cross-check of Giac's answers: every answer the Calculator
//! shows as exact is held to the question at sample points in MPFR first.
//!
//! No public comparison checks Giac's answers -- the integration suites it
//! is ranked by count an answer, not a right one (research
//! `calculator-mathematics.md`, section 4) -- so the check is part of the
//! algebra, not an extra. What is held to what:
//!
//! - a derivative to the central difference of the expression;
//! - an antiderivative's central difference to the integrand;
//! - each solution put into both sides of its equation;
//! - a factorisation, a partial fraction decomposition, a simplification
//!   and a normal form to the expression they were made of.
//!
//! The rest -- a definite integral, a limit, a series, a sum, a transform,
//! a derivative of a higher order -- is not checked yet, and says so.
//!
//! Each symbol is given a value of [`SAMPLES`] at each of [`POINTS`] points,
//! irregular fractions that no textbook expression has a pole at. Two of
//! them are negative, and so lie on the branch cuts of the logarithm and
//! the roots, on purpose: there both sides take the principal value of
//! the cut's upper edge (the logarithm of a negative real has the
//! imaginary part +pi), so that an answer that holds for positive values
//! alone -- `2*ln(x)` for `ln(x^2)` -- is caught, while one that agrees on
//! the principal branches is not. A point where either side cannot be
//! computed, or not within the bounds of an answer that must come at once
//! ([`crate::budget::Limits::search`]) and the magnitudes of
//! [`crate::algebra::expression::LARGEST_MAGNITUDE_BITS`], or not within
//! [`LONGEST_CHECK`], is left out; fewer than two points computed is no
//! check. The comparison is relative,
//! within [`TOLERANCE_BITS`] of [`PRECISION`]'s 256, and looser for an
//! answer Giac wrote with decimals, which hold twelve digits.

use std::time::{Duration, Instant};

use atomos_multiprecision::{Float, Integer, Rational};

use crate::algebra::command::{Command, Lowered};
use crate::algebra::expression::Expression;
use crate::budget::{Budget, Limits};
use crate::number::{AngleUnit, Number};

/// The precision of the check, in bits.
pub const PRECISION: u32 = 256;

/// The relative difference within which two exact values agree: 2^-64.
pub const TOLERANCE_BITS: u32 = 64;

/// The relative difference within which an answer with decimals agrees:
/// 2^-30, about 10^-9, as Giac's decimals hold twelve digits.
pub const APPROXIMATE_TOLERANCE_BITS: u32 = 30;

/// The step of a central difference: 2^-80, so that its error, about the
/// step squared, and the rounding it divides, 2^-256 over the step, both
/// stay far below the tolerance.
const STEP_BITS: u32 = 80;

/// The longest a check takes, beyond the one operation it is in when the
/// time is up, which cannot be cancelled and is bounded by
/// [`crate::algebra::expression::LARGEST_MAGNITUDE_BITS`]: an answer of
/// thousands of nodes, each in bounds, would otherwise be computed at
/// every point for as long as they take, with nobody to cancel the check.
/// A point not computed by then is left out.
pub const LONGEST_CHECK: Duration = Duration::from_secs(1);

/// The points a check is made at.
pub const POINTS: usize = 4;

/// The fewest points computed that make a check.
pub const FEWEST_POINTS: usize = 2;

/// The values the symbols take, as numerator and denominator: symbol `k`
/// takes the `(k + j)`-th, cyclically, at point `j`.
pub const SAMPLES: [(i64, i64); 6] = [(7, 23), (29, 13), (-5, 7), (61, 37), (-17, 11), (3, 41)];

/// What the check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The answer agreed with the question at every point computed.
    Verified {
        /// How many points were computed.
        points: usize,
    },
    /// The answer disagreed at a point: it could not be verified.
    Disagrees {
        /// The values of the symbols at the point, as fractions.
        point: Vec<Rational>,
    },
    /// The answer was not checked.
    Unchecked {
        /// Why.
        reason: &'static str,
    },
}

/// Checks Giac's answer to a lowered command whose symbols are `symbols`
/// many, in an angle unit, within [`LONGEST_CHECK`] from now.
#[must_use]
pub fn verify(command: &Lowered, answer: &Expression, symbols: usize, angle: AngleUnit) -> Verdict {
    verify_by(
        command,
        answer,
        symbols,
        angle,
        Instant::now() + LONGEST_CHECK,
    )
}

/// [`verify`], ending at `deadline`: a point not computed by then is left
/// out.
#[must_use]
pub fn verify_by(
    command: &Lowered,
    answer: &Expression,
    symbols: usize,
    angle: AngleUnit,
    deadline: Instant,
) -> Verdict {
    let tolerance = if approximate(answer) {
        APPROXIMATE_TOLERANCE_BITS
    } else {
        TOLERANCE_BITS
    };
    let check = Check {
        symbols,
        angle,
        tolerance,
        deadline,
    };
    match command {
        Command::Differentiate {
            expression,
            variable,
            order: 1,
        } => check.at_points(|this, values| {
            let derivative = this.central_difference(expression, values, *variable)?;
            Some((derivative, this.value(answer, values)?))
        }),
        Command::Integrate {
            expression,
            variable,
            bounds: None,
        } => check.at_points(|this, values| {
            let derivative = this.central_difference(answer, values, *variable)?;
            Some((derivative, this.value(expression, values)?))
        }),
        Command::Solve {
            left,
            right,
            variable,
        } => check.solutions(left, right, *variable, answer),
        Command::Factor { expression }
        | Command::Simplify { expression }
        | Command::Normal { expression }
        | Command::PartialFractions { expression, .. } => check.at_points(|this, values| {
            Some((this.value(expression, values)?, this.value(answer, values)?))
        }),
        Command::Differentiate { .. } => Verdict::Unchecked {
            reason: "a derivative of an order above one is not checked yet",
        },
        Command::Integrate { .. } => Verdict::Unchecked {
            reason: "a definite integral is not checked yet",
        },
        Command::Limit { .. }
        | Command::Series { .. }
        | Command::Sum { .. }
        | Command::Laplace { .. } => Verdict::Unchecked {
            reason: "the command's answer is not checked yet",
        },
    }
}

/// Whether an expression holds a decimal Giac wrote.
fn approximate(expression: &Expression) -> bool {
    match expression {
        Expression::Approximate(_) => true,
        Expression::Number(_) | Expression::Symbol(_) | Expression::Constant(_) => false,
        Expression::Negation(operand) | Expression::Factorial(operand) => approximate(operand),
        Expression::Quotient(left, right) | Expression::Power(left, right) => {
            approximate(left) || approximate(right)
        }
        Expression::Sum(elements)
        | Expression::Product(elements)
        | Expression::List(elements)
        | Expression::Call(_, elements) => elements.iter().any(approximate),
    }
}

/// One check's symbols, angle unit and tolerance.
struct Check {
    symbols: usize,
    angle: AngleUnit,
    tolerance: u32,
    deadline: Instant,
}

impl Check {
    /// The symbols' sample values at a point, as fractions.
    fn sample(&self, point: usize) -> Vec<Rational> {
        (0..self.symbols)
            .map(|symbol| {
                let (numerator, denominator) = SAMPLES[(symbol + point) % SAMPLES.len()];
                Rational::fraction(numerator, denominator)
            })
            .collect()
    }

    /// An expression's value at the symbols' values, if it can be computed
    /// in a moment: within the bounds of an answer that must come at once
    /// ([`Limits::search`]), its steps counted, never the interactive ones,
    /// whose only end is the person cancelling -- an answer is Giac's, from
    /// what a person typed, and is checked with nobody to cancel it. A
    /// point beyond them is left out, as any other that cannot be computed.
    fn value(&self, expression: &Expression, values: &[Number]) -> Option<Number> {
        let mut budget = Budget::new(Limits::search()).until(self.deadline);
        expression
            .value(values, PRECISION, self.angle, &mut budget)
            .ok()
    }

    /// The central difference of an expression by a symbol at the
    /// symbols' values.
    fn central_difference(
        &self,
        expression: &Expression,
        values: &[Number],
        variable: usize,
    ) -> Option<Number> {
        let step = Number::of_rational(
            PRECISION,
            Rational::fraction(1, Integer::from(1u128 << STEP_BITS)),
        );
        let mut shifted = values.to_vec();
        let at = values.get(variable)?;
        shifted[variable] = at.add(&step);
        let above = self.value(expression, &shifted)?;
        shifted[variable] = at.subtract(&step);
        let below = self.value(expression, &shifted)?;
        above
            .subtract(&below)
            .divide(&step.multiply_integer(2))
            .ok()
    }

    /// Whether two values agree within the tolerance, relative to the
    /// larger of them and one.
    fn agree(&self, left: &Number, right: &Number) -> bool {
        let one = Number::integer(PRECISION, 1);
        let mut scale = one;
        for value in [left.absolute(), right.absolute()] {
            if value.compare(&scale) == std::cmp::Ordering::Greater {
                scale = value;
            }
        }
        let bound = scale.multiply(&Number::of_real(Float::power_of_two(
            PRECISION,
            -i64::from(self.tolerance),
        )));
        left.subtract(right).absolute().compare(&bound) != std::cmp::Ordering::Greater
    }

    /// Two sides compared at every point where both are computed.
    fn at_points(&self, sides: impl Fn(&Self, &[Number]) -> Option<(Number, Number)>) -> Verdict {
        let mut computed = 0;
        let mut late = false;
        for point in 0..POINTS {
            if Instant::now() >= self.deadline {
                late = true;
                break;
            }
            let sample = self.sample(point);
            let values: Vec<Number> = sample
                .iter()
                .map(|value| Number::of_rational(PRECISION, value.clone()))
                .collect();
            let Some((left, right)) = sides(self, &values) else {
                continue;
            };
            if !self.agree(&left, &right) {
                return Verdict::Disagrees { point: sample };
            }
            computed += 1;
        }
        if computed < FEWEST_POINTS {
            return Verdict::Unchecked {
                reason: if late {
                    "the check took longer than an answer may wait"
                } else {
                    "too few points of the domain could be computed"
                },
            };
        }
        Verdict::Verified { points: computed }
    }

    /// Each solution put into both sides of the equation, the other
    /// symbols at their sample values.
    fn solutions(
        &self,
        left: &Expression,
        right: &Expression,
        variable: usize,
        answer: &Expression,
    ) -> Verdict {
        let solutions = match answer {
            Expression::List(solutions) => solutions.as_slice(),
            single => std::slice::from_ref(single),
        };
        if solutions.is_empty() {
            return Verdict::Unchecked {
                reason: "there is no solution to put into the equation",
            };
        }
        self.at_points(|this, values| {
            let mut worst: Option<(Number, Number)> = None;
            for solution in solutions {
                let mut put = values.to_vec();
                *put.get_mut(variable)? = this.value(solution, values)?;
                let sides = (this.value(left, &put)?, this.value(right, &put)?);
                if !this.agree(&sides.0, &sides.1) {
                    return Some(sides);
                }
                worst.get_or_insert(sides);
            }
            worst
        })
    }
}
