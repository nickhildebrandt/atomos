// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/tinyexpr.rs`; the message catalogue's look-up
//! cut, English only; its names by atomos's rules, an unreadable number
//! refused, its nesting bounded, and its tests added.
//!
//! The evaluator of `math`'s expressions: a recursive descent parser that
//! computes as it reads, with the functions and constants fish's `math`
//! documents (`doc_src/cmds/math.rst`), and the place and kind of the first
//! fault it meets. A module of its own, since it is `TinyExpr`'s code, under
//! `TinyExpr`'s notice below, and knows nothing of the builtin's options or
//! its output.

/*
 * TINYEXPR - Tiny recursive descent parser and evaluation engine in C
 *
 * Copyright (c) 2015, 2016 Lewis Van Winkle
 *
 * http://CodePlea.com
 *
 * This software is provided 'as-is', without any express or implied
 * warranty. In no event will the authors be held liable for any damages
 * arising from the use of this software.
 *
 * Permission is granted to anyone to use this software for any purpose,
 * including commercial applications, and to alter it and redistribute it
 * freely, subject to the following restrictions:
 *
 * 1. The origin of this software must not be misrepresented; you must not
 * claim that you wrote the original software. If you use this software
 * in a product, an acknowledgement in the product documentation would be
 * appreciated but is not required.
 * 2. Altered source versions must be plainly marked as such, and must not be
 * misrepresented as being the original software.
 * 3. This notice may not be removed or altered from any source distribution.
 */

// This version has been altered and ported to C++, then to Rust, for inclusion in fish.

use std::f64::consts::{E, PI, TAU};
use std::num::FpCategory;
use std::ops::{BitAnd, BitOr, BitXor};

use atomos_aosh_common::assert_sorted_by_name;

use crate::prelude::*;
use crate::wutil::{self, wcstod::wcstod_underscores};

/// 2^64, the first whole number above every `u64`: a value above it has
/// no factorial, no binomial coefficient and no bits that fit.
const ABOVE_EVERY_WHOLE_NUMBER: f64 = 18_446_744_073_709_551_616.0;

/// The deepest an expression may nest (C-DEPTH-1): a parenthesis, a
/// function's arguments and the right operand of `^` each go one level
/// down. Each level is one descent of the reader's five steps
/// (`expression`, `term`, `factor`, `power`, `base`), every step a frame of
/// the thread's stack, so the bound is what keeps an expression from
/// exhausting it: 64 levels are far beyond any expression a person writes,
/// and the reading at the bound fits the 512 KiB stack the fuzz harness
/// runs an input on (`the_reading_at_the_depth_bound_fits_the_fuzz_stack`).
/// Past it, the expression is refused with [`ErrorKind::NestedTooDeeply`].
pub const DEPTH: usize = 64;

/// `value` as the whole number its integer part is, as fish's `math`
/// reads an operand of a bitwise function or a factorial: what lies below
/// nought is nought, what lies above `u64::MAX` is `u64::MAX`, and NaN is
/// nought (Rust's saturating conversion).
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the conversion saturates by Rust's definition, which is the reading fish's math gives \
              a fractional, negative or huge operand of a whole-number function"
)]
pub(crate) fn whole_number(value: f64) -> u64 {
    value as u64
}

/// `value` as the language's number, the nearest `f64` to it: every whole
/// number up to 2^53 exactly, a larger one rounded, as fish's `math` says
/// it.
#[expect(
    clippy::cast_precision_loss,
    reason = "math's numbers are f64; a whole number above 2^53 is said as its nearest f64, which is \
              what fish's math prints"
)]
fn number(value: u64) -> f64 {
    value as f64
}

/// A function an expression may call, by how many arguments it takes.
#[derive(Clone, Copy)]
enum Function {
    /// A function of one argument, `sin`.
    Unary(fn(f64) -> f64),
    /// A function of two arguments, `pow`.
    Binary(fn(f64, f64) -> f64),
    /// A function of one argument or more, `max`.
    Variadic(fn(&[f64]) -> f64),
}

/// What a name in an expression stands for.
#[derive(Clone, Copy)]
enum Named {
    /// A constant, `pi`: written alone, or with an empty pair of
    /// parentheses.
    Constant(f64),
    /// A function.
    Function(Function),
}

impl Function {
    /// How many arguments the function takes; `None` for one or more.
    fn arity(self) -> Option<usize> {
        match self {
            Function::Unary(_) => Some(1),
            Function::Binary(_) => Some(2),
            Function::Variadic(_) => None,
        }
    }

    /// The function's value for `arguments`, or `None` where it does not
    /// take that many: the one place the count is held to the function.
    fn call(self, arguments: &[f64]) -> Option<f64> {
        match (self, arguments) {
            (Function::Unary(function), [first]) => Some(function(*first)),
            (Function::Binary(function), [first, second]) => Some(function(*first, *second)),
            (Function::Variadic(function), [_, ..]) => Some(function(arguments)),
            _ => None,
        }
    }
}

/// What is wrong with an expression, as `math` says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// A name that is no function or constant.
    UnknownFunction,
    /// An opening parenthesis without its closing one.
    MissingClosingParenthesis,
    /// A function given fewer arguments than it takes, or an expression
    /// that ends where an operand is due.
    TooFewArguments,
    /// A function given more arguments than it takes, or something left
    /// after a whole expression.
    TooManyArguments,
    /// Two operands without an operator between them.
    MissingOperator,
    /// A token where none of its kind may stand.
    UnexpectedToken,
    /// A comparison or logical operator, which `math` does not have.
    LogicalOperator,
    /// A division or remainder by nought.
    DivisionByZero,
    /// A number too large for an `f64`.
    NumberTooLarge,
    /// A number that cannot be read.
    Unknown,
    /// Parentheses, function calls or powers nested deeper than [`DEPTH`].
    NestedTooDeeply,
}

impl ErrorKind {
    /// The fault's description, as `math` prints it after `Error: `.
    #[must_use]
    pub fn description(self) -> &'static wstr {
        match self {
            ErrorKind::UnknownFunction => L!("Unknown function"),
            ErrorKind::MissingClosingParenthesis => L!("Missing closing parenthesis"),
            ErrorKind::TooFewArguments => L!("Too few arguments"),
            ErrorKind::TooManyArguments => L!("Too many arguments"),
            ErrorKind::MissingOperator => L!("Missing operator"),
            ErrorKind::UnexpectedToken => L!("Unexpected token"),
            ErrorKind::LogicalOperator => {
                L!("Logical operations are not supported, use `test` instead")
            }
            ErrorKind::DivisionByZero => L!("Division by zero"),
            ErrorKind::NumberTooLarge => L!("Number is too large"),
            ErrorKind::Unknown => L!("Expression is bogus"),
            ErrorKind::NestedTooDeeply => L!("Expression is nested too deeply"),
        }
    }
}

/// The first fault of an expression and its place, which `math` marks
/// under the expression it echoes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    /// What is wrong.
    pub kind: ErrorKind,
    /// The character the fault starts at, counted from nought.
    pub position: usize,
    /// How many characters the fault spans; nought for a point between
    /// two.
    pub length: usize,
}

/// An operator between two operands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operator {
    /// `+`.
    Add,
    /// `-`.
    Subtract,
    /// `*` or `x`.
    Multiply,
    /// `/`.
    Divide,
    /// `^`.
    Power,
    /// `%`, the remainder with the sign of the dividend.
    Remainder,
}

impl Operator {
    /// `first` and `second` joined by the operator.
    fn apply(self, first: f64, second: f64) -> f64 {
        match self {
            Operator::Add => first + second,
            Operator::Subtract => first - second,
            Operator::Multiply => first * second,
            Operator::Divide => first / second,
            Operator::Power => first.powf(second),
            Operator::Remainder => first % second,
        }
    }
}

/// A token of an expression.
#[derive(Clone, Copy)]
enum Token {
    /// Where reading stopped at a fault.
    Error,
    /// The end of the expression.
    End,
    /// `,`, between a function's arguments.
    Separator,
    /// `(`.
    Open,
    /// `)`.
    Close,
    /// A number.
    Number(f64),
    /// A constant's name.
    Constant(f64),
    /// A function's name.
    Function(Function),
    /// An operator.
    Infix(Operator),
}

/// The reading of one expression: where it stands, the token there, and
/// the first fault met.
struct State<'source> {
    /// The expression.
    start: &'source wstr,
    /// The character after the current token.
    position: usize,
    /// The current token.
    current: Token,
    /// The first fault met, where one was.
    error: Option<Error>,
    /// How many levels below the whole expression the reading stands, at
    /// most [`DEPTH`].
    depth: usize,
}

/// `first` and `second` as whole numbers (`whole_number`), joined by
/// `operation`, as `bitand`, `bitor` and `bitxor` compute.
fn bitwise(first: f64, second: f64, operation: fn(u64, u64) -> u64) -> f64 {
    number(operation(whole_number(first), whole_number(second)))
}

/// The factorial of `value`'s integer part: NaN below nought, infinite
/// where it overflows a `u64`.
fn factorial(value: f64) -> f64 {
    if value < 0.0 {
        return f64::NAN;
    }
    if value > ABOVE_EVERY_WHOLE_NUMBER {
        return f64::INFINITY;
    }
    (1..=whole_number(value))
        .try_fold(1_u64, u64::checked_mul)
        .map_or(f64::INFINITY, number)
}

/// The largest of `values`, NaN where one is NaN, +0 above -0.
fn maximum(values: &[f64]) -> f64 {
    values.iter().fold(f64::NEG_INFINITY, |largest, &value| {
        if largest.is_nan() {
            largest
        } else if value.is_nan() || largest.total_cmp(&value).is_lt() {
            value
        } else {
            largest
        }
    })
}

/// The smallest of `values`, NaN where one is NaN, -0 below +0.
fn minimum(values: &[f64]) -> f64 {
    values.iter().fold(f64::INFINITY, |smallest, &value| {
        if smallest.is_nan() {
            smallest
        } else if value.is_nan() || smallest.total_cmp(&value).is_gt() {
            value
        } else {
            smallest
        }
    })
}

/// The number of ways to choose `chosen` of `whole` things, the integer
/// parts of both: NaN where either is negative or `chosen` exceeds
/// `whole`, infinite where it overflows a `u64` or `whole` is NaN.
fn combinations(whole: f64, chosen: f64) -> f64 {
    // Doing this for NaN takes ages: the answer is given right away.
    if whole.is_nan() {
        return f64::INFINITY;
    }
    if whole < 0.0 || chosen < 0.0 || whole < chosen {
        return f64::NAN;
    }
    if whole > ABOVE_EVERY_WHOLE_NUMBER || chosen > ABOVE_EVERY_WHOLE_NUMBER {
        return f64::INFINITY;
    }
    let whole = whole_number(whole);
    let chosen = whole_number(chosen).min(whole - whole_number(chosen));
    let mut result = 1_u64;
    for step in 1..=chosen {
        let Some(next) = result.checked_mul(whole - chosen + step) else {
            return f64::INFINITY;
        };
        result = next / step;
    }
    number(result)
}

/// The number of ordered arrangements of `chosen` of `whole` things.
fn permutations(whole: f64, chosen: f64) -> f64 {
    combinations(whole, chosen) * factorial(chosen)
}

/// The functions and constants an expression may name, in the order of
/// their names, which the search by name needs.
const FUNCTIONS: &[(&wstr, Named)] = &[
    (L!("abs"), Named::Function(Function::Unary(f64::abs))),
    (L!("acos"), Named::Function(Function::Unary(f64::acos))),
    (L!("asin"), Named::Function(Function::Unary(f64::asin))),
    (L!("atan"), Named::Function(Function::Unary(f64::atan))),
    (L!("atan2"), Named::Function(Function::Binary(f64::atan2))),
    (
        L!("bitand"),
        Named::Function(Function::Binary(|first, second| {
            bitwise(first, second, BitAnd::bitand)
        })),
    ),
    (
        L!("bitor"),
        Named::Function(Function::Binary(|first, second| {
            bitwise(first, second, BitOr::bitor)
        })),
    ),
    (
        L!("bitxor"),
        Named::Function(Function::Binary(|first, second| {
            bitwise(first, second, BitXor::bitxor)
        })),
    ),
    (L!("ceil"), Named::Function(Function::Unary(f64::ceil))),
    (L!("cos"), Named::Function(Function::Unary(f64::cos))),
    (L!("cosh"), Named::Function(Function::Unary(f64::cosh))),
    (L!("e"), Named::Constant(E)),
    (L!("exp"), Named::Function(Function::Unary(f64::exp))),
    (L!("fac"), Named::Function(Function::Unary(factorial))),
    (L!("floor"), Named::Function(Function::Unary(f64::floor))),
    (L!("ln"), Named::Function(Function::Unary(f64::ln))),
    (L!("log"), Named::Function(Function::Unary(f64::log10))),
    (L!("log10"), Named::Function(Function::Unary(f64::log10))),
    (L!("log2"), Named::Function(Function::Unary(f64::log2))),
    (L!("max"), Named::Function(Function::Variadic(maximum))),
    (L!("min"), Named::Function(Function::Variadic(minimum))),
    (L!("ncr"), Named::Function(Function::Binary(combinations))),
    (L!("npr"), Named::Function(Function::Binary(permutations))),
    (L!("pi"), Named::Constant(PI)),
    (L!("pow"), Named::Function(Function::Binary(f64::powf))),
    (L!("round"), Named::Function(Function::Unary(f64::round))),
    (L!("sin"), Named::Function(Function::Unary(f64::sin))),
    (L!("sinh"), Named::Function(Function::Unary(f64::sinh))),
    (L!("sqrt"), Named::Function(Function::Unary(f64::sqrt))),
    (L!("tan"), Named::Function(Function::Unary(f64::tan))),
    (L!("tanh"), Named::Function(Function::Unary(f64::tanh))),
    (L!("tau"), Named::Constant(TAU)),
];

assert_sorted_by_name!(FUNCTIONS, 0);

/// The function or constant called `name`.
fn function_named(name: &wstr) -> Option<Named> {
    FUNCTIONS
        .binary_search_by_key(&name, |(name, _)| name)
        .ok()
        .map(|index| FUNCTIONS[index].1)
}

/// The characters a function's name is made of, past its first, which is
/// alphabetic.
fn continues_a_name(character: char) -> bool {
    character.is_alphabetic() || character.is_ascii_digit() || character == '_'
}

impl<'source> State<'source> {
    /// The reading of `input`, at its first token.
    fn new(input: &'source wstr) -> Self {
        let mut state = Self {
            start: input,
            position: 0,
            current: Token::End,
            error: None,
            depth: 0,
        };
        state.next_token();
        state
    }

    /// The fault of the reading once the expression is read: the first
    /// one met, or too many arguments where a token is left over.
    fn outcome(&self) -> Result<(), Error> {
        if let Token::End = self.current {
            Ok(())
        } else if let Some(error) = self.error {
            Err(error)
        } else {
            // Not at the end and no fault met: a superfluous token nothing
            // knows what to do with.
            Err(Error {
                kind: ErrorKind::TooManyArguments,
                position: self.position,
                length: 0,
            })
        }
    }

    /// Records the fault `kind` at `place` -- a start and a length -- or
    /// at the current position where none is given, and stops reading.
    fn set_error(&mut self, kind: ErrorKind, place: Option<(usize, usize)>) {
        self.current = Token::Error;
        let (position, length) = place.unwrap_or((self.position, 0));
        self.error = Some(Error {
            kind,
            position,
            length,
        });
    }

    /// Whether no fault more specific than an unreadable number has been
    /// met, so that a later one may take its place.
    fn no_specific_error(&self) -> bool {
        !matches!(self.current, Token::Error)
            || matches!(
                self.error,
                Some(Error {
                    kind: ErrorKind::Unknown,
                    ..
                })
            )
    }

    /// The next token from the current position: `None` at the end, or
    /// the characters it spans with the token, `None` for white space.
    fn read_token(&mut self) -> Option<(usize, Option<Token>)> {
        let next = self.start.as_char_slice().get(self.position..)?;
        let first = *next.first()?;
        if matches!(first, '0'..='9' | '.') {
            return Some(self.read_number(next));
        }
        // A function's name, but not an `x` before white space: that is
        // the other spelling of multiplication. Any alphabetic character
        // is taken, though every name is ASCII, for a better message.
        if first.is_alphabetic()
            && !(first == 'x' && next.get(1).is_some_and(|c| c.is_whitespace()))
        {
            let length = next
                .iter()
                .position(|&character| !continues_a_name(character))
                .unwrap_or(next.len());
            let token = match function_named(wstr::from_char_slice(&next[..length])) {
                Some(Named::Constant(value)) => Token::Constant(value),
                Some(Named::Function(function)) => Token::Function(function),
                None => {
                    // No fault can stand yet: reading stops at the first.
                    self.set_error(ErrorKind::UnknownFunction, Some((self.position, length)));
                    Token::Error
                }
            };
            return Some((length, Some(token)));
        }
        let token = match first {
            '+' => Token::Infix(Operator::Add),
            '-' => Token::Infix(Operator::Subtract),
            'x' | '*' => Token::Infix(Operator::Multiply),
            '/' => Token::Infix(Operator::Divide),
            '^' => Token::Infix(Operator::Power),
            '%' => Token::Infix(Operator::Remainder),
            '(' => Token::Open,
            ')' => Token::Close,
            ',' => Token::Separator,
            ' ' | '\t' | '\n' | '\r' => return Some((1, None)),
            '=' | '>' | '<' | '&' | '|' | '!' => {
                self.set_error(ErrorKind::LogicalOperator, None);
                Token::Error
            }
            _ => {
                self.set_error(ErrorKind::MissingOperator, None);
                Token::Error
            }
        };
        Some((1, Some(token)))
    }

    /// The number `next` starts with, and the characters it spans.
    fn read_number(&mut self, next: &[char]) -> (usize, Option<Token>) {
        let mut consumed = 0;
        match wcstod_underscores(next, &mut consumed) {
            Ok(value) => (consumed, Some(Token::Number(value))),
            Err(wutil::Error::Overflow) => {
                self.set_error(ErrorKind::NumberTooLarge, Some((self.position, consumed)));
                (consumed, Some(Token::Error))
            }
            // A digit or a point that starts no number (fish took nothing
            // read for impossible here and stopped; it is a number that
            // cannot be read, as an invalid character is).
            Err(wutil::Error::InvalidChar | wutil::Error::Empty) => {
                self.set_error(ErrorKind::Unknown, Some((self.position + consumed, 1)));
                (consumed, Some(Token::Error))
            }
        }
    }

    /// What `descend` reads one level further down, or the fault of
    /// nesting past [`DEPTH`] at the current position, read no further.
    fn nested(&mut self, descend: fn(&mut Self) -> f64) -> f64 {
        if self.depth == DEPTH {
            // The first fault met is the one said: a name or token the
            // reader refused on its way down stands.
            if self.no_specific_error() {
                self.set_error(ErrorKind::NestedTooDeeply, None);
            }
            return f64::NAN;
        }
        self.depth += 1;
        let value = descend(self);
        self.depth -= 1;
        value
    }

    /// Moves to the next token that is no white space.
    fn next_token(&mut self) {
        self.current = loop {
            let Some((consumed, token)) = self.read_token() else {
                break Token::End;
            };
            self.position += consumed;
            if let Some(token) = token {
                break token;
            }
        };
    }

    /// ```text
    /// <base>   = <constant> |
    ///            <function-0> {"(" ")"} |
    ///            <function-1> <power> |
    ///            <function-X> "(" <expr> {"," <expr>} ")" |
    ///            "(" <list> ")"
    /// ```
    fn base(&mut self) -> f64 {
        match self.current {
            Token::Number(value) => self.number(value),
            Token::Constant(value) => self.constant(value),
            Token::Function(function) => self.call(function),
            Token::Open => {
                self.next_token();
                let value = self.nested(Self::expression);
                if let Token::Close = self.current {
                    self.next_token();
                    return value;
                }
                if !matches!(self.current, Token::Error | Token::End) && self.error.is_none() {
                    self.set_error(ErrorKind::TooManyArguments, None);
                } else if self.no_specific_error() {
                    self.set_error(ErrorKind::MissingClosingParenthesis, None);
                }
                f64::NAN
            }
            Token::End => {
                // The expression ended where an operand was due, `2 - `:
                // too few things.
                self.set_error(ErrorKind::TooFewArguments, None);
                f64::NAN
            }
            Token::Error | Token::Separator | Token::Close | Token::Infix(_) => {
                if self.no_specific_error() {
                    self.set_error(ErrorKind::UnexpectedToken, None);
                }
                f64::NAN
            }
        }
    }

    /// A number, `value`, and the fault of a second operand right after
    /// it (`math '5 2'`, `math '3 pi'`), placed between the two.
    fn number(&mut self, value: f64) -> f64 {
        let after_first = self.position;
        self.next_token();
        if let Token::Number(_) | Token::Constant(_) | Token::Function(_) = self.current {
            let blanks = self.start[after_first..]
                .chars()
                .take_while(|&character| " \t\n\r".contains(character))
                .count();
            self.set_error(ErrorKind::MissingOperator, Some((after_first, blanks)));
        }
        value
    }

    /// After a name, whether a parenthesis opens: it is passed over.
    fn opens(&mut self) -> bool {
        self.next_token();
        let parenthesised = matches!(self.current, Token::Open);
        if parenthesised {
            self.next_token();
        }
        parenthesised
    }

    /// A constant, `value`, alone or with an empty pair of parentheses,
    /// and the fault of a parenthesis left open.
    fn constant(&mut self, value: f64) -> f64 {
        if self.opens() {
            if let Token::Close = self.current {
                self.next_token();
            } else if self.no_specific_error() {
                self.set_error(ErrorKind::MissingClosingParenthesis, None);
            }
        }
        value
    }

    /// A call of `function`, with or without parentheses, and the fault of
    /// a wrong count of arguments or a parenthesis left open.
    fn call(&mut self, function: Function) -> f64 {
        let parenthesised = self.opens();
        let mut arguments = vec![];
        let mut first_surplus = None;
        loop {
            if function.arity() == Some(arguments.len()) {
                first_surplus = Some(self.position - 1);
            }
            arguments.push(self.nested(Self::expression));
            if !matches!(self.current, Token::Separator) {
                break;
            }
            self.next_token();
        }
        if let Some(value) = function.call(&arguments) {
            if !parenthesised {
                return value;
            }
            if let Token::Close = self.current {
                self.next_token();
                return value;
            }
            if !matches!(self.current, Token::Error) {
                // The right count of arguments: the closing parenthesis is
                // missing.
                self.set_error(ErrorKind::MissingClosingParenthesis, None);
            }
        }
        if !matches!(self.current, Token::Error)
            || matches!(
                self.error,
                Some(Error {
                    kind: ErrorKind::UnexpectedToken,
                    ..
                })
            )
        {
            // The count of arguments is complained of first: a missing
            // parenthesis is the more obvious. A variadic function needs
            // one argument at the least.
            self.count_error(function, arguments.len(), first_surplus);
        }
        f64::NAN
    }

    /// The fault of `given` arguments to `function`, marked from the first
    /// surplus one where there is one.
    fn count_error(&mut self, function: Function, given: usize, first_surplus: Option<usize>) {
        let kind = if function.arity().map_or(given == 1, |arity| given <= arity) {
            ErrorKind::TooFewArguments
        } else {
            ErrorKind::TooManyArguments
        };
        let place = first_surplus.map(|start| {
            let mut length = self.position - start;
            if !matches!(self.current, Token::Close) {
                // On a closing parenthesis where there is one, before the
                // number where there is none.
                length += 1;
            }
            if let Token::End = self.current {
                // No caret past the end of the expression.
                length -= 1;
            }
            (start, length)
        });
        self.set_error(kind, place);
    }

    /// \<power\>  = {("-" | "+")} \<base\>
    fn power(&mut self) -> f64 {
        let mut sign = 1.0;
        while let Token::Infix(operator @ (Operator::Add | Operator::Subtract)) = self.current {
            if operator == Operator::Subtract {
                sign = -sign;
            }
            self.next_token();
        }
        sign * self.base()
    }

    /// \<factor\> = \<power\> {"^" \<power\>}
    fn factor(&mut self) -> f64 {
        let base = self.power();
        if let Token::Infix(Operator::Power) = self.current {
            self.next_token();
            return Operator::Power.apply(base, self.nested(Self::factor));
        }
        base
    }

    /// \<term\>   = \<factor\> {("*" | "/" | "%") \<factor\>}
    fn term(&mut self) -> f64 {
        let mut value = self.factor();
        while let Token::Infix(
            operator @ (Operator::Multiply | Operator::Divide | Operator::Remainder),
        ) = self.current
        {
            let place = self.position - 1;
            self.next_token();
            let operand = self.factor();
            if operand.classify() == FpCategory::Zero
                && matches!(operator, Operator::Divide | Operator::Remainder)
            {
                // The fault is placed on the `/` or `%`.
                self.set_error(ErrorKind::DivisionByZero, Some((place, 1)));
            }
            value = operator.apply(value, operand);
        }
        value
    }

    /// \<expr\>   = \<term\> {("+" | "-") \<term\>}
    fn expression(&mut self) -> f64 {
        let mut value = self.term();
        while let Token::Infix(operator @ (Operator::Add | Operator::Subtract)) = self.current {
            self.next_token();
            value = operator.apply(value, self.term());
        }
        value
    }
}

/// The value of `expression`, as `math` computes it.
///
/// # Errors
///
/// The first fault of the expression, with its place: a name that is no
/// function, a wrong count of arguments, a missing operator or
/// parenthesis, a division by nought, a number too large or unreadable.
pub fn evaluate(expression: &wstr) -> Result<f64, Error> {
    let mut state = State::new(expression);
    let value = state.expression();
    state.outcome().map(|()| value)
}

#[cfg(test)]
mod tests {
    use super::{DEPTH, Error, ErrorKind, evaluate};
    use crate::prelude::*;

    /// `expression`'s value, or its fault's kind, place and length.
    fn evaluated(expression: &str) -> Result<f64, (ErrorKind, usize, usize)> {
        evaluate(&WString::from_str(expression)).map_err(
            |Error {
                 kind,
                 position,
                 length,
             }| (kind, position, length),
        )
    }

    /// The three ways an expression nests, each `levels` deep around `1`:
    /// parentheses, the argument of a function, and the right operand of
    /// `^`.
    fn nested_forms(levels: usize) -> [String; 3] {
        [
            format!("{}1{}", "(".repeat(levels), ")".repeat(levels)),
            format!("{}1{}", "abs(".repeat(levels), ")".repeat(levels)),
            format!("1{}", "^1".repeat(levels)),
        ]
    }

    /// Verifies: REQ-SHELL-473. Technique: boundary. Oracle: invariant.
    /// An expression nested exactly [`DEPTH`] levels by each of the three
    /// ways is evaluated, and one level more is refused with its own
    /// fault, never read further.
    #[test]
    fn nesting_is_evaluated_to_the_depth_bound_and_refused_past_it() {
        for expression in nested_forms(DEPTH) {
            assert_eq!(evaluated(&expression), Ok(1.0), "{expression}");
        }
        for expression in nested_forms(DEPTH + 1) {
            assert_eq!(
                evaluated(&expression).map_err(|(kind, _, _)| kind),
                Err(ErrorKind::NestedTooDeeply),
                "{expression}"
            );
        }
        // The first fault met is said: a name refused on the way down
        // stands over the depth.
        let unknown = format!("{}foo{}", "(".repeat(DEPTH + 1), ")".repeat(DEPTH + 1));
        assert_eq!(
            evaluated(&unknown).map_err(|(kind, _, _)| kind),
            Err(ErrorKind::UnknownFunction)
        );
    }

    /// Verifies: REQ-SHELL-473. Technique: boundary. Oracle: invariant.
    /// The reading at the bound, and the refusal one past it, fit the 512
    /// KiB stack the fuzz harness runs an input on (CONTRIBUTING's fixed
    /// stack, C-DEPTH-1): a thread of that size evaluates each form at
    /// both depths and ends.
    #[test]
    fn the_reading_at_the_depth_bound_fits_the_fuzz_stack() {
        const FUZZ_STACK_BYTES: usize = 512 * 1024;
        let outcomes = std::thread::Builder::new()
            .stack_size(FUZZ_STACK_BYTES)
            .spawn(|| {
                [DEPTH, DEPTH + 1].map(|levels| {
                    nested_forms(levels).map(|expression| evaluated(&expression).is_ok())
                })
            })
            .expect("a thread of the fuzz stack's size")
            // A reading that overflowed the stack would end the whole test
            // process, not this thread: the test failing is that abort.
            .join()
            .expect("the reading ends within the stack");
        assert_eq!(outcomes, [[true; 3], [false; 3]]);
    }

    /// Verifies: REQ-SHELL-182. Technique: syntax. Oracle: specification.
    /// The precedences and associativity of `doc_src/cmds/math.rst`'s
    /// operators: `^` right to left above `*`, `/`, `%`, above `+`, `-`;
    /// `x` before white space a multiplication; signs before a base.
    #[test]
    fn operators_bind_by_the_documented_precedence() {
        assert_eq!(evaluated("1 + 2 * 3"), Ok(7.0));
        assert_eq!(evaluated("(1 + 2) * 3"), Ok(9.0));
        assert_eq!(evaluated("2 ^ 3 ^ 2"), Ok(512.0));
        assert_eq!(evaluated("10 - 4 - 3"), Ok(3.0));
        assert_eq!(evaluated("7 % 4 / 2"), Ok(1.5));
        assert_eq!(evaluated("-7 % 4"), Ok(-3.0));
        assert_eq!(evaluated("3 x 4"), Ok(12.0));
        assert_eq!(evaluated("--+-2"), Ok(-2.0));
        assert_eq!(evaluated("-2 ^ 2"), Ok(4.0));
        assert_eq!(evaluated(" \t1\n+\r1 "), Ok(2.0));
        assert_eq!(evaluated("1_000 + 0.5e1"), Ok(1005.0));
        assert_eq!(evaluated("0x10 + .5"), Ok(16.5));
    }

    /// Verifies: REQ-SHELL-184. Technique: partition. Oracle: specification.
    /// Every function and constant `doc_src/cmds/math.rst` lists, each with
    /// a value the page's definition gives.
    #[test]
    fn every_documented_function_gives_its_defined_value() {
        let cases: &[(&str, f64)] = &[
            ("abs(-3)", 3.0),
            ("acos(1)", 0.0),
            ("asin(0)", 0.0),
            ("atan(0)", 0.0),
            ("atan2(0, 1)", 0.0),
            ("bitand(12, 10)", 8.0),
            ("bitor(12, 10)", 14.0),
            ("bitxor(12, 10)", 6.0),
            ("ceil(1.2)", 2.0),
            ("cos(0)", 1.0),
            ("cosh(0)", 1.0),
            ("e", std::f64::consts::E),
            ("exp(0)", 1.0),
            ("fac(5)", 120.0),
            ("floor(-1.2)", -2.0),
            ("ln(1)", 0.0),
            ("log(1000)", 3.0),
            ("log10(100)", 2.0),
            ("log2(8)", 3.0),
            ("max(1, 5, 3)", 5.0),
            ("min(4, 2, 9)", 2.0),
            ("ncr(5, 2)", 10.0),
            ("npr(5, 2)", 20.0),
            ("pi", std::f64::consts::PI),
            ("pow(2, 10)", 1024.0),
            ("round(2.5)", 3.0),
            ("sin(0)", 0.0),
            ("sinh(0)", 0.0),
            ("sqrt(16)", 4.0),
            ("tan(0)", 0.0),
            ("tanh(0)", 0.0),
            ("tau", std::f64::consts::TAU),
        ];
        for (expression, expected) in cases {
            assert_eq!(evaluated(expression), Ok(*expected), "{expression}");
        }
        assert_eq!(evaluated("pi()"), Ok(std::f64::consts::PI));
        assert_eq!(evaluated("sin pi"), Ok(std::f64::consts::PI.sin()));
        assert_eq!(evaluated("max(3)"), Ok(3.0));
    }

    /// Verifies: REQ-SHELL-184. Technique: boundary. Oracle: specification.
    /// The edges of the whole-number functions: negative and huge
    /// operands, overflow, and the signed noughts and NaN of max and min.
    #[test]
    fn whole_number_functions_hold_their_edges() {
        assert!(evaluated("fac(-1)").is_ok_and(f64::is_nan));
        assert_eq!(evaluated("fac(0)"), Ok(1.0));
        assert_eq!(evaluated("fac(20)"), Ok(2_432_902_008_176_640_000.0));
        assert_eq!(evaluated("fac(21)"), Ok(f64::INFINITY));
        assert_eq!(evaluated("fac(1e30)"), Ok(f64::INFINITY));
        assert!(evaluated("ncr(-1, 1)").is_ok_and(f64::is_nan));
        assert!(evaluated("ncr(2, 3)").is_ok_and(f64::is_nan));
        assert_eq!(evaluated("ncr(1e30, 1)"), Ok(f64::INFINITY));
        assert_eq!(evaluated("ncr(100, 50)"), Ok(f64::INFINITY));
        assert_eq!(evaluated("ncr(10, 8)"), Ok(45.0));
        assert_eq!(evaluated("ncr(sqrt(-1), 1)"), Ok(f64::INFINITY));
        assert_eq!(evaluated("bitand(-1, 3)"), Ok(0.0));
        assert_eq!(evaluated("bitor(2.9, 1)"), Ok(3.0));
        assert_eq!(evaluated("max(0, -0)").map(f64::is_sign_positive), Ok(true));
        assert_eq!(evaluated("max(-0, 0)").map(f64::is_sign_positive), Ok(true));
        assert_eq!(evaluated("min(0, -0)").map(f64::is_sign_negative), Ok(true));
        assert_eq!(evaluated("min(-0, 0)").map(f64::is_sign_negative), Ok(true));
        assert!(evaluated("max(sqrt(-1), 1)").is_ok_and(f64::is_nan));
        assert!(evaluated("max(1, sqrt(-1), 2)").is_ok_and(f64::is_nan));
        assert!(evaluated("min(sqrt(-1), 1)").is_ok_and(f64::is_nan));
        assert!(evaluated("min(1, sqrt(-1), 0)").is_ok_and(f64::is_nan));
    }

    /// Verifies: REQ-SHELL-186. Technique: partition. Oracle: specification.
    /// The fault of each faulty expression of fish's tests/checks/math.fish
    /// (whose places `math`'s own tests hold, as it prints them), one of
    /// each kind `doc_src/cmds/math.rst` names.
    #[test]
    fn each_faulty_expression_is_refused_with_its_kind() {
        let cases: &[(&str, ErrorKind)] = &[
            ("2 - ", ErrorKind::TooFewArguments),
            ("ncr(1)", ErrorKind::TooFewArguments),
            ("min()", ErrorKind::TooFewArguments),
            ("sin()", ErrorKind::TooFewArguments),
            ("min", ErrorKind::TooFewArguments),
            ("blah()", ErrorKind::UnknownFunction),
            ("n + 4", ErrorKind::UnknownFunction),
            ("2 x4", ErrorKind::UnknownFunction),
            ("0x0_2.0P-0x3", ErrorKind::UnknownFunction),
            ("2 + 2 4", ErrorKind::MissingOperator),
            ("(1 2)", ErrorKind::MissingOperator),
            ("(1 pi)", ErrorKind::MissingOperator),
            ("(1 pow 1,2)", ErrorKind::MissingOperator),
            ("1 @ 2", ErrorKind::MissingOperator),
            ("1 / 0", ErrorKind::DivisionByZero),
            ("1 % 0 - 5", ErrorKind::DivisionByZero),
            ("min 1 / 0, 5", ErrorKind::DivisionByZero),
            ("ncr(0/0, 1)", ErrorKind::DivisionByZero),
            ("42 >= 1337", ErrorKind::LogicalOperator),
            ("log(16", ErrorKind::MissingClosingParenthesis),
            ("(2", ErrorKind::MissingClosingParenthesis),
            ("pi(", ErrorKind::MissingClosingParenthesis),
            ("pi(foo", ErrorKind::UnknownFunction),
            ("pow sin 3, 5", ErrorKind::TooManyArguments),
            ("min 5, 4, 3, ncr 2, 1, 5", ErrorKind::TooManyArguments),
            ("(1, 2)", ErrorKind::TooManyArguments),
            ("pow(1, 2, 3)", ErrorKind::TooManyArguments),
            ("1)", ErrorKind::TooManyArguments),
            ("pow(1, )", ErrorKind::TooFewArguments),
            ("0x0_2.0P-f", ErrorKind::UnexpectedToken),
            ("1 + )", ErrorKind::UnexpectedToken),
            ("1e999", ErrorKind::NumberTooLarge),
        ];
        for (expression, kind) in cases {
            assert_eq!(
                evaluated(expression).map_err(|(found, _, _)| found),
                Err(*kind),
                "{expression}"
            );
        }
    }

    /// Verifies: REQ-SHELL-186. Technique: partition. Oracle: specification.
    /// A number that cannot be read stands where an operand is due, and is
    /// refused as an unexpected token there, as fish's
    /// tests/checks/math.fish refuses `0x0_2.0P-f`: a lone point, a point
    /// before an underscore.
    #[test]
    fn an_unreadable_number_is_an_unexpected_token() {
        assert_eq!(evaluated("."), Err((ErrorKind::UnexpectedToken, 0, 0)));
        assert_eq!(
            evaluated("1 + ._").map_err(|(kind, _, _)| kind),
            Err(ErrorKind::UnexpectedToken)
        );
    }

    /// Verifies: REQ-SHELL-186. Technique: partition. Oracle: specification.
    /// The description of every fault, as math.rst's examples print it.
    #[test]
    fn every_fault_has_its_documented_description() {
        let cases = [
            (ErrorKind::UnknownFunction, "Unknown function"),
            (
                ErrorKind::MissingClosingParenthesis,
                "Missing closing parenthesis",
            ),
            (ErrorKind::TooFewArguments, "Too few arguments"),
            (ErrorKind::TooManyArguments, "Too many arguments"),
            (ErrorKind::MissingOperator, "Missing operator"),
            (ErrorKind::UnexpectedToken, "Unexpected token"),
            (
                ErrorKind::LogicalOperator,
                "Logical operations are not supported, use `test` instead",
            ),
            (ErrorKind::DivisionByZero, "Division by zero"),
            (ErrorKind::NumberTooLarge, "Number is too large"),
            (ErrorKind::Unknown, "Expression is bogus"),
            (
                ErrorKind::NestedTooDeeply,
                "Expression is nested too deeply",
            ),
        ];
        for (kind, description) in cases {
            assert_eq!(kind.description().to_string(), description);
        }
    }
}
