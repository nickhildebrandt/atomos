// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/equation.vala`, `lib/math-equation.vala`; ported to Rust, an
//! evaluation that changes nothing and returns its effects.
//!
//! Evaluating an expression: lib/equation.vala's `Equation` and the
//! evaluation half of lib/math-equation.vala's `MEquation`.
//!
//! An evaluation reads the expression in an [`Environment`] -- the
//! [`Settings`], the person's variables and functions, the units, the last
//! answer -- and changes none of it: what the expression asks to change, an
//! assignment or a function definition, comes back as its [`Effect`], which
//! the program applies, so that an evaluation can run on a thread of its own
//! against a snapshot (the porting specification, 13 #2). `_` is the last
//! answer and `rand` a fresh random number, either written in any case,
//! where the environment and the caller provide them.

use crate::budget::Budget;
use crate::error::Error;
use crate::evaluation::{self, Scope};
use crate::form::Form;
use crate::functions::Functions;
use crate::functions::user::{Definition, UserFunction};
use crate::lexer::{self, Lexed};
use crate::number::{AngleUnit, DEFAULT_PRECISION, Number, RandomStream};
use crate::units::Units;
use crate::variables::Variables;

/// The conversion keywords of the English original (`_("in")`, `_("to")`).
pub const ENGLISH_KEYWORDS: &[&str] = &["in", "to"];

/// How an expression is read and computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Settings {
    /// The base numbers without a base of their own are written in.
    pub base: u32,
    /// The word size of the bitwise operations, in bits.
    pub word_size: u32,
    /// The unit of angles.
    pub angle: AngleUnit,
    /// The precision numbers are computed at, in bits; brought within
    /// [`crate::number::MINIMUM_PRECISION`] and
    /// [`crate::number::MAXIMUM_PRECISION`].
    pub precision: u32,
}

impl Default for Settings {
    /// Decimal, 64-bit words, degrees and [`DEFAULT_PRECISION`]: upstream's
    /// defaults.
    fn default() -> Self {
        Self {
            base: 10,
            word_size: 64,
            angle: AngleUnit::Degrees,
            precision: DEFAULT_PRECISION,
        }
    }
}

/// What an expression is evaluated in.
#[derive(Debug, Clone, Copy)]
pub struct Environment<'a> {
    /// How it is read and computed.
    pub settings: Settings,
    /// The person's variables.
    pub variables: &'a Variables,
    /// The person's functions beside the built-in ones.
    pub functions: &'a Functions,
    /// The units, with their symbols in the person's language.
    pub units: &'a Units,
    /// The last answer, which `_` names; without one, `_` is no name.
    pub answer: Option<&'a Number>,
    /// The conversion keywords, in lower case: [`ENGLISH_KEYWORDS`], or
    /// their translations.
    pub keywords: &'a [&'a str],
}

/// What an expression asks to change.
#[derive(Debug, Clone)]
pub enum Effect {
    /// `name = expression`: the variable is to hold the value.
    Assignment {
        /// The variable's name.
        name: String,
        /// Its new value.
        value: Number,
    },
    /// `name(a; b) = expression @ description`: the function is to be
    /// defined, or redefined.
    Definition(UserFunction),
}

/// The last operation of an expression, which pressing `=` again repeats
/// on the answer (`get_last_operation`).
#[derive(Debug, Clone)]
pub struct LastOperation {
    /// The operator, as written.
    pub operator: String,
    /// Its right operand's value.
    pub operand: Number,
}

/// What an expression came to.
#[derive(Debug, Clone)]
pub struct Evaluation {
    /// The value.
    pub value: Number,
    /// The base the value is to be shown in: the settings' base, unless
    /// the expression converts to another (`x in hex`).
    pub representation_base: u32,
    /// The form the value is first shown in: the decimal, unless the
    /// expression is one call of a function about another form
    /// (`cfrac(\u{3c0})`, `bestfrac(\u{3c0}; 1000)`).
    pub form: Form,
    /// What the expression asks to change.
    pub effect: Option<Effect>,
    /// The operation `=` repeats, where the expression ends in one that may
    /// be repeated: an addition, a subtraction, a written multiplication, a
    /// division or a shift.
    pub last_operation: Option<LastOperation>,
}

/// Evaluates an expression (`Equation.parse_with_budget`).
///
/// `random` is where `rand` draws from; without it, `rand` is no name.
///
/// # Errors
///
/// The expression is malformed, names what is not defined, asks what is
/// undefined, or needs more than the budget allows; the error says which,
/// in upstream's words, and over which characters.
pub fn evaluate(
    input: &str,
    environment: &Environment<'_>,
    random: Option<&mut RandomStream>,
    budget: &mut Budget,
) -> Result<Evaluation, Error> {
    let scope = Scope {
        environment,
        parameters: &[],
        random: random.is_some(),
    };
    let tree = evaluation::read(input, environment.settings.base, &scope, budget)?;
    let outcome = evaluation::evaluate(&tree, environment, random, budget)?;
    Ok(Evaluation {
        value: outcome.value,
        representation_base: outcome
            .representation_base
            .unwrap_or(environment.settings.base),
        form: outcome.form,
        effect: outcome.effect,
        last_operation: outcome.last_operation,
    })
}

/// The tokens of an expression, as the editor colours and completes them.
///
/// # Errors
///
/// The expression is longer than the budget allows, or the budget ran out.
pub fn tokens(
    input: &str,
    environment: &Environment<'_>,
    budget: &mut Budget,
) -> Result<Lexed, Error> {
    budget.check_input(input)?;
    let scope = Scope {
        environment,
        parameters: &[],
        random: true,
    };
    lexer::lex(input, environment.settings.base, &scope, budget)
}

/// Makes a user function of a definition: a stored one, or one the
/// function popover writes (`add_function_with_properties`).
///
/// # Errors
///
/// The name or a parameter is not letters alone, the name is a built-in
/// function's, or the expression does not parse with the parameters in
/// scope: "Malformed expression", as upstream reports each; or the budget
/// ran out.
pub fn define(
    definition: Definition,
    environment: &Environment<'_>,
    budget: &mut Budget,
) -> Result<UserFunction, Error> {
    evaluation::define(definition, environment, budget)
}
