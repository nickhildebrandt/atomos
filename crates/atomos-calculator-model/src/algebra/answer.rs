// SPDX-License-Identifier: GPL-3.0-or-later

//! Giac's answer read back into the algebra's [`Expression`]: a parser of
//! the small part of Giac's printed language its answers to the allow-list
//! use, which refuses everything else.
//!
//! The answer comes from a process that runs Giac on what a person typed,
//! and is read as hostile: [`read`] is bounded in the bytes it reads
//! ([`LONGEST_ANSWER`]), how deep it nests and how high its tree is
//! ([`DEEPEST`]), how many nodes the tree has ([`MOST_NODES`]) and how many
//! digits a number's exponent may add ([`LARGEST_EXPONENT`]); what it reads
//! is written back for Giac within the same bounds, and it never panics
//! (`fuzz/targets/read_giac_answer.rs`).
//! A name is a symbol of the request (`v0` .. `vn`, below the count it is
//! given), one of Giac's constants, or a function of the allow-list
//! followed by its arguments; any other name is refused, so that no answer
//! smuggles a command or a name back.
//!
//! The grammar, as Giac prints (Giac 1.9.0.93, `gen::print`):
//!
//! ```text
//! sum      = term { ("+" | "-") term }
//! term     = unary { ("*" | "/") unary }          left to right
//! unary    = ("-" | "+") unary | power            -x^2 is -(x^2)
//! power    = postfix [ "^" unary ]                right to left
//! postfix  = primary { "!" }
//! primary  = number | name | name "(" list ")" | "(" sum ")"
//!          | "[" [list] "]" | "list[" [list] "]"
//! list     = sum { "," sum }
//! number   = digits [ "." [ digits ] ] [ ("e" | "E") [ "+" | "-" ] digits ]
//! ```
//!
//! Read numbers are normalised as Giac leaves them unnormalised: the
//! numbers of a product are multiplied into one leading factor (`3*2*x`
//! is `6*x`, `2/4*x` is `1/2*x`, `3*x*(8*y)` is `24*x*y`), a quotient of
//! two exact numbers is the number it is wherever it stands, and `exp(1)`
//! is Euler's number. A minus, before a term or between two, is a factor
//! of minus one (`-(8*x)` is `-8*x`, `--x` is `x`, `a-2*b` is
//! `a+(-2*b)`), so that no tree the reader makes holds a negation. Every
//! product the reader makes is normalised the same way, so that reading
//! an answer written again
//! ([`crate::algebra::printing`]) gives the same expression: the property
//! `fuzz/targets/read_giac_answer.rs` holds. The normalising is exact
//! arithmetic, never a simplification that changes a value; an
//! approximate number is never folded into an exact one.

use atomos_multiprecision::{Integer, Rational};

use crate::algebra::expression::{Constant, Expression, Function};
use crate::algebra::printing::{Dialect, written};

/// The longest answer read, in bytes.
pub const LONGEST_ANSWER: usize = 1 << 16;

/// The deepest an answer nests, in the reader's levels -- a call takes
/// three, its sum, its sign and its arguments, and a bracket two, its sum
/// and its sign: the answer of as many calls as the Calculator's own
/// parser lets a question nest, 600 (`Limits::nesting`), is read with room
/// to spare -- and the highest its tree is. Read on a thread of
/// [`crate::budget::STACK_BYTES`], as every evaluation is.
pub const DEEPEST: usize = 2048;

/// The most nodes the tree of an answer has. The work of a reading is
/// bounded by the bytes it reads.
pub const MOST_NODES: usize = 16_384;

/// The largest power of ten a decimal's exponent may write.
pub const LARGEST_EXPONENT: u32 = 4096;

atomos_error::error! {
    /// Why an answer is refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It is longer than [`LONGEST_ANSWER`].
        #[error("Giac's answer is {length} bytes long, more than the {LONGEST_ANSWER} read")]
        TooLong {
            /// Its length.
            length: usize,
        },
        /// It nests deeper than [`DEEPEST`], makes a tree of more than
        /// [`MOST_NODES`] nodes or one higher than [`DEEPEST`], or is written
        /// back for Giac longer than [`LONGEST_ANSWER`].
        #[error("Giac's answer is larger than an answer is read")]
        TooLarge,
        /// A decimal's exponent is beyond [`LARGEST_EXPONENT`].
        #[error("Giac's answer writes a number with an exponent beyond {LARGEST_EXPONENT}")]
        Exponent,
        /// A name is neither a symbol of the request, a constant, nor a
        /// function of the allow-list.
        #[error("Giac's answer names {name:?}, which the Calculator does not take")]
        Name {
            /// The name.
            name: String,
        },
        /// A function is called with a number of arguments other than its own.
        #[error("Giac's answer calls {function} with {given} argument(s)")]
        Arguments {
            /// The function's name.
            function: &'static str,
            /// How many it was given.
            given: usize,
        },
        /// It is not of the grammar: what stands at a byte is not what may
        /// stand there.
        #[error("Giac's answer is not of the grammar read, at byte {position}")]
        Grammar {
            /// Where.
            position: usize,
        },
    }
}

/// An answer of Giac's, its symbols below `symbols`, as an expression.
///
/// # Errors
///
/// The answer is too long or too large, names what is not taken, or is not
/// of the grammar.
pub fn read(answer: &str, symbols: usize) -> Result<Expression, Error> {
    if answer.len() > LONGEST_ANSWER {
        return Err(Error::TooLong {
            length: answer.len(),
        });
    }
    let mut reader = Reader {
        bytes: answer.as_bytes(),
        position: 0,
        depth: 0,
        links: 0,
        symbols,
    };
    let expression = reader.sum()?;
    reader.skip_spaces();
    if reader.position != reader.bytes.len() {
        return Err(reader.grammar());
    }
    // The tree is measured as well as the reading: a chain the reader
    // builds in a loop -- `x!!!`, `x/y/z` -- deepens the tree without
    // deepening the reading, and every pass over it recurses as deep as it
    // is. And what is read is written back for Giac within the bounds it
    // is read with, so that an answer read can be asked again.
    let (height, size) = measured(&expression);
    if height > DEEPEST
        || size > MOST_NODES
        || written(&expression, Dialect::Giac).len() > LONGEST_ANSWER
    {
        dismantle(expression);
        return Err(Error::TooLarge);
    }
    Ok(expression)
}

/// Drops a tree node by node, without recursion, so that a tree of any
/// height is dropped.
fn dismantle(expression: Expression) {
    let mut pending = vec![expression];
    while let Some(node) = pending.pop() {
        match node {
            Expression::Number(_)
            | Expression::Approximate(_)
            | Expression::Symbol(_)
            | Expression::Constant(_) => {}
            Expression::Negation(operand) | Expression::Factorial(operand) => {
                pending.push(*operand);
            }
            Expression::Quotient(left, right) | Expression::Power(left, right) => {
                pending.push(*left);
                pending.push(*right);
            }
            Expression::Sum(children)
            | Expression::Product(children)
            | Expression::Call(_, children)
            | Expression::List(children) => pending.extend(children),
        }
    }
}

/// The levels of the longest path from the root to a leaf and the number
/// of nodes, counted without recursion, so that a tree of any height is
/// measured.
fn measured(expression: &Expression) -> (usize, usize) {
    let mut highest = 0;
    let mut size = 0;
    let mut pending = vec![(expression, 1)];
    while let Some((node, level)) = pending.pop() {
        highest = highest.max(level);
        size += 1;
        let below = level + 1;
        match node {
            Expression::Number(_)
            | Expression::Approximate(_)
            | Expression::Symbol(_)
            | Expression::Constant(_) => {}
            Expression::Negation(operand) | Expression::Factorial(operand) => {
                pending.push((operand, below));
            }
            Expression::Quotient(left, right) | Expression::Power(left, right) => {
                pending.push((left, below));
                pending.push((right, below));
            }
            Expression::Sum(children)
            | Expression::Product(children)
            | Expression::Call(_, children)
            | Expression::List(children) => {
                pending.extend(children.iter().map(|child| (child, below)));
            }
        }
    }
    (highest, size)
}

/// The state of one read.
struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
    depth: usize,
    links: usize,
    symbols: usize,
}

impl Reader<'_> {
    /// The refusal at the current byte.
    const fn grammar(&self) -> Error {
        Error::Grammar {
            position: self.position,
        }
    }

    /// Skips spaces, which Giac writes in some answers.
    fn skip_spaces(&mut self) {
        while self.bytes.get(self.position) == Some(&b' ') {
            self.position += 1;
        }
    }

    /// The next byte that is not a space, without taking it.
    fn peek(&mut self) -> Option<u8> {
        self.skip_spaces();
        self.bytes.get(self.position).copied()
    }

    /// Takes the byte if it is next.
    fn take(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.position += 1;
            true
        } else {
            false
        }
    }

    /// Takes the byte, or refuses.
    fn require(&mut self, byte: u8) -> Result<(), Error> {
        if self.take(byte) {
            Ok(())
        } else {
            Err(self.grammar())
        }
    }

    /// Counts a link of a chain read in a loop, `!` or `/`, within the
    /// bound: a chain deepens the tree without deepening the reading, so
    /// the links of a reading are as many as a tree has nodes at most, and
    /// no tree is made higher than its reading and its links -- one whose
    /// reading fails is dropped by recursion. A tree written back has one
    /// link per factorial and quotient, within the bound again.
    fn link(&mut self) -> Result<(), Error> {
        self.links += 1;
        if self.links > MOST_NODES {
            return Err(Error::TooLarge);
        }
        Ok(())
    }

    /// One level deeper, within the bound, for the reading of `read`.
    fn deeper<T>(&mut self, read: impl FnOnce(&mut Self) -> Result<T, Error>) -> Result<T, Error> {
        self.depth += 1;
        if self.depth > DEEPEST {
            return Err(Error::TooLarge);
        }
        let result = read(self);
        self.depth -= 1;
        result
    }

    /// `sum = term { ("+" | "-") term }`.
    fn sum(&mut self) -> Result<Expression, Error> {
        self.deeper(|this| {
            let mut terms = vec![this.term()?];
            loop {
                if this.take(b'+') {
                    terms.push(this.term()?);
                } else if this.take(b'-') {
                    let term = this.term()?;
                    terms.push(negated(term));
                } else {
                    break;
                }
            }
            let sum = Expression::sum(terms);
            Ok(sum)
        })
    }

    /// `term = unary { ("*" | "/") unary }`, left to right.
    fn term(&mut self) -> Result<Expression, Error> {
        let mut factors = vec![self.unary()?];
        loop {
            if self.take(b'*') {
                factors.push(self.unary()?);
            } else if self.take(b'/') {
                self.link()?;
                // The dividend is normalised as every product is, and a
                // quotient of two exact numbers is the number at once, so
                // that a bracket written around either reads the same.
                let divisor = self.unary()?;
                let dividend = normalised_product(std::mem::take(&mut factors));
                let quotient = Expression::Quotient(Box::new(dividend), Box::new(divisor));
                factors.push(normalised_quotient(quotient));
            } else {
                break;
            }
        }
        let product = normalised_product(factors);
        Ok(product)
    }

    /// `unary = ("-" | "+") unary | power`.
    fn unary(&mut self) -> Result<Expression, Error> {
        self.deeper(|this| {
            if this.take(b'-') {
                let operand = this.unary()?;
                Ok(negated(operand))
            } else if this.take(b'+') {
                let operand = this.unary()?;
                Ok(match operand {
                    Expression::Constant(Constant::Infinity) => {
                        Expression::Constant(Constant::PositiveInfinity)
                    }
                    operand => operand,
                })
            } else {
                this.power()
            }
        })
    }

    /// `power = postfix [ "^" unary ]`.
    fn power(&mut self) -> Result<Expression, Error> {
        let base = self.postfix()?;
        if self.take(b'^') {
            let exponent = self.unary()?;
            return Ok(Expression::Power(Box::new(base), Box::new(exponent)));
        }
        Ok(base)
    }

    /// `postfix = primary { "!" }`.
    fn postfix(&mut self) -> Result<Expression, Error> {
        let mut expression = self.primary()?;
        while self.take(b'!') {
            self.link()?;
            expression = Expression::Factorial(Box::new(expression));
        }
        Ok(expression)
    }

    /// `primary = number | name [ "(" list ")" ] | "(" sum ")" | "[" ... "]"`.
    fn primary(&mut self) -> Result<Expression, Error> {
        match self.peek() {
            Some(b'0'..=b'9') => self.number(),
            Some(b'(') => {
                self.position += 1;
                let inner = self.sum()?;
                self.require(b')')?;
                Ok(inner)
            }
            Some(b'[') => {
                self.position += 1;
                self.list_until(b']')
            }
            Some(byte) if byte.is_ascii_alphabetic() => self.name(),
            _ => Err(self.grammar()),
        }
    }

    /// The elements of a list up to its closing byte, which is taken.
    fn list_until(&mut self, close: u8) -> Result<Expression, Error> {
        let elements = self.deeper(|this| this.elements(close))?;
        Ok(Expression::List(elements))
    }

    /// `[list] close`: the elements, none where `close` follows at once.
    fn elements(&mut self, close: u8) -> Result<Vec<Expression>, Error> {
        let mut elements = Vec::new();
        if self.take(close) {
            return Ok(elements);
        }
        loop {
            elements.push(self.sum()?);
            if self.take(close) {
                return Ok(elements);
            }
            self.require(b',')?;
        }
    }

    /// A name: a symbol, a constant, `list[`, or a call.
    fn name(&mut self) -> Result<Expression, Error> {
        let start = self.position;
        while self
            .bytes
            .get(self.position)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        {
            self.position += 1;
        }
        let name = std::str::from_utf8(&self.bytes[start..self.position]).unwrap_or_default();
        if self.bytes.get(self.position) == Some(&b'(') {
            self.position += 1;
            return self.call(name);
        }
        if name == "list" && self.take(b'[') {
            return self.list_until(b']');
        }
        let expression = match name {
            "pi" => Expression::Constant(Constant::Pi),
            "i" => Expression::Constant(Constant::ImaginaryUnit),
            "infinity" => Expression::Constant(Constant::Infinity),
            "undef" => Expression::Constant(Constant::Undefined),
            _ => Expression::Symbol(self.symbol(name)?),
        };
        Ok(expression)
    }

    /// The index of a symbol's name, `v` and the digits of an index below
    /// the request's count, without a leading zero.
    fn symbol(&self, name: &str) -> Result<usize, Error> {
        name.strip_prefix('v')
            .filter(|digits| {
                !digits.is_empty()
                    && digits.bytes().all(|byte| byte.is_ascii_digit())
                    && (digits.len() == 1 || !digits.starts_with('0'))
            })
            .and_then(|digits| digits.parse::<usize>().ok())
            .filter(|index| *index < self.symbols)
            .ok_or_else(|| Error::Name {
                name: name.to_owned(),
            })
    }

    /// A call of a function of the allow-list, its `(` taken.
    fn call(&mut self, name: &str) -> Result<Expression, Error> {
        let function = Function::of_word(name).ok_or_else(|| Error::Name {
            name: name.to_owned(),
        })?;
        let arguments = self.deeper(|this| this.elements(b')'))?;
        if arguments.len() != function.arity() {
            return Err(Error::Arguments {
                function: function.word(),
                given: arguments.len(),
            });
        }
        let expression = match (function, arguments.as_slice()) {
            (Function::Exponential, [Expression::Number(one)]) if *one == Rational::from(1) => {
                Expression::Constant(Constant::Euler)
            }
            _ => Expression::Call(function, arguments),
        };
        Ok(expression)
    }

    /// `number = digits [ "." [ digits ] ] [ ("e" | "E") [ "+" | "-" ] digits ]`.
    fn number(&mut self) -> Result<Expression, Error> {
        let whole = self.digits();
        let mut fraction = String::new();
        let mut approximate = false;
        if self.bytes.get(self.position) == Some(&b'.') {
            self.position += 1;
            approximate = true;
            fraction = self.digits();
        }
        let mut exponent: i64 = 0;
        if matches!(self.bytes.get(self.position), Some(b'e' | b'E')) {
            self.position += 1;
            approximate = true;
            let negative = match self.bytes.get(self.position) {
                Some(b'-') => {
                    self.position += 1;
                    true
                }
                Some(b'+') => {
                    self.position += 1;
                    false
                }
                _ => false,
            };
            let digits = self.digits();
            let value = digits
                .parse::<i64>()
                .ok()
                .filter(|value| *value <= i64::from(LARGEST_EXPONENT))
                .ok_or(if digits.is_empty() {
                    self.grammar()
                } else {
                    Error::Exponent
                })?;
            exponent = if negative { -value } else { value };
        }
        let digits = format!("{whole}{fraction}");
        let scale = exponent - i64::try_from(fraction.len()).unwrap_or(i64::MAX);
        let magnitude = scale.unsigned_abs();
        if magnitude > u64::from(LARGEST_EXPONENT) {
            return Err(Error::Exponent);
        }
        let significand = Integer::read(&digits, 10).map_err(|_| self.grammar())?;
        let power = Integer::from(10)
            .power(u32::try_from(magnitude).unwrap_or(LARGEST_EXPONENT))
            .ok_or(Error::Exponent)?;
        let value = if scale < 0 {
            Rational::fraction(significand, power)
        } else {
            Rational::from(significand * power)
        };
        let expression = if approximate {
            Expression::Approximate(value)
        } else {
            Expression::Number(value)
        };
        Ok(expression)
    }

    /// The decimal digits at the current byte, taken.
    fn digits(&mut self) -> String {
        let start = self.position;
        while self
            .bytes
            .get(self.position)
            .is_some_and(u8::is_ascii_digit)
        {
            self.position += 1;
        }
        String::from_utf8_lossy(&self.bytes[start..self.position]).into_owned()
    }
}

/// A product's factors, a bracketed product's taken in among them, with
/// its exact numbers multiplied into one leading factor; a factor of one
/// dropped; one factor alone.
fn normalised_product(mut factors: Vec<Expression>) -> Expression {
    // One factor alone is normalised already, a product the reader made
    // as well: it is not gathered again.
    if factors.len() == 1
        && let Some(factor) = factors.pop()
    {
        return normalised_quotient(factor);
    }
    let mut coefficient = Rational::from(1);
    let mut numbers = 0;
    let mut rest = Vec::with_capacity(factors.len());
    let flattened = factors.into_iter().flat_map(|factor| match factor {
        Expression::Product(inner) => inner,
        factor => vec![factor],
    });
    for factor in flattened {
        match normalised_quotient(factor) {
            Expression::Number(value) => {
                coefficient = coefficient * value;
                numbers += 1;
            }
            other => rest.push(other),
        }
    }
    if numbers == 0 {
        return Expression::product(rest);
    }
    if rest.is_empty() {
        return Expression::Number(coefficient);
    }
    if coefficient != Rational::from(1) {
        rest.insert(0, Expression::Number(coefficient));
    }
    Expression::product(rest)
}

/// A minus sign's operand negated, before a term or between two, as a
/// minus written before its text reads: a number takes the sign as its
/// own, a product its first factor, a quotient its dividend; anything else
/// gets a factor of minus one. So `-(8*x)` is `-8*x`, `-(2/x)` is `-2/x`,
/// `--x` is `x` and `a-2*b` is `a+(-2*b)`, wherever a bracket stands, and
/// a zero keeps no sign, as `-0` reads.
fn negated(operand: Expression) -> Expression {
    match operand {
        Expression::Number(value) => Expression::Number(-value),
        Expression::Approximate(value) => Expression::Approximate(-value),
        // In place, the product normalised already: its one exact number
        // leads, and the rest is not gathered again, so that a sign before
        // each of many brackets around one long product costs no more
        // than the product once.
        Expression::Product(mut factors) => {
            match factors.first_mut() {
                Some(Expression::Number(value)) => {
                    *value = -std::mem::replace(value, Rational::from(0));
                    if *value == Rational::from(1) {
                        factors.remove(0);
                    }
                }
                Some(Expression::Approximate(value)) => {
                    *value = -std::mem::replace(value, Rational::from(0));
                }
                Some(first @ Expression::Quotient(..)) => {
                    let quotient = std::mem::replace(first, Expression::integer(0));
                    *first = negated(quotient);
                }
                _ => factors.insert(0, Expression::integer(-1)),
            }
            Expression::product(factors)
        }
        Expression::Quotient(dividend, divisor) => {
            normalised_quotient(Expression::Quotient(Box::new(negated(*dividend)), divisor))
        }
        operand => normalised_product(vec![Expression::integer(-1), operand]),
    }
}

/// A quotient of two exact numbers as the one number it is.
fn normalised_quotient(expression: Expression) -> Expression {
    match expression {
        Expression::Quotient(dividend, divisor) => match (*dividend, *divisor) {
            (Expression::Number(dividend), Expression::Number(divisor)) if !divisor.is_zero() => {
                Expression::Number(dividend / divisor)
            }
            (dividend, divisor) => Expression::Quotient(Box::new(dividend), Box::new(divisor)),
        },
        other => other,
    }
}
