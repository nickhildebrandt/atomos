// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! An [`Expression`] written as text: in Giac's language, to be handed to
//! Giac, or in the Calculator's, to be shown and read back. One writer for
//! both, which differ only in the words of a [`Dialect`], so that the
//! grouping -- where a bracket is needed -- is decided once.
//!
//! Brackets are placed by binding: a sum binds loosest, then a negation,
//! then a product or a quotient, then a power, then a factorial, then an
//! atom -- a symbol, a natural number, a constant, a call, a list. An
//! operand that binds looser than its place asks is bracketed. A negative
//! number binds as a negation, a fraction as a quotient. Both languages
//! read `-x^2` as `-(x^2)` and `a/b*c` as `(a/b)*c`; the Calculator reads
//! `a*b/c` as `a*(b/c)`, which is the same value.

use std::fmt::Write as _;

use atomos_multiprecision::{Integer, Rational};

use crate::algebra::answer::LARGEST_EXPONENT;
use crate::algebra::expression::{Constant, Expression, Function};

/// Which language an expression is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect<'a> {
    /// Giac's: symbols `v0`, `v1`, ...; never a person's name.
    Giac,
    /// The Calculator's: each symbol by the person's name of its index.
    Calculator(&'a [String]),
}

/// How tightly an expression binds, loosest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Binding {
    Sum,
    Negation,
    Product,
    Power,
    Factorial,
    Atom,
}

/// An expression written in a dialect.
#[must_use]
pub fn written(expression: &Expression, dialect: Dialect<'_>) -> String {
    let mut text = String::new();
    write(expression, dialect, Binding::Sum, &mut text);
    text
}

/// How tightly an expression binds.
fn binding(expression: &Expression, dialect: Dialect<'_>) -> Binding {
    if begins_with_minus(expression) {
        return Binding::Negation;
    }
    match expression {
        // The Calculator writes the exponential as a power of e, and a
        // root by its sign before the radicand, which binds as a prefix.
        Expression::Call(Function::Exponential, _) if dialect != Dialect::Giac => Binding::Power,
        Expression::Call(Function::RealRoot, arguments)
            if dialect != Dialect::Giac && arguments.get(1).and_then(root_sign).is_some() =>
        {
            Binding::Product
        }
        // A fraction is written as a quotient; a decimal, which every
        // approximate number the reader makes is, is one word.
        Expression::Number(value) => {
            if *value.denominator() == 1 {
                Binding::Atom
            } else {
                Binding::Product
            }
        }
        Expression::Approximate(value) => {
            if decimal_digits(value).is_some() {
                Binding::Atom
            } else {
                Binding::Product
            }
        }
        Expression::Negation(_) | Expression::Constant(Constant::PositiveInfinity) => {
            Binding::Negation
        }
        Expression::Symbol(_)
        | Expression::Constant(_)
        | Expression::Call(..)
        | Expression::List(_) => Binding::Atom,
        Expression::Sum(_) => Binding::Sum,
        Expression::Product(_) | Expression::Quotient(..) => Binding::Product,
        Expression::Power(..) => Binding::Power,
        Expression::Factorial(_) => Binding::Factorial,
    }
}

/// Writes an expression where its place asks at least `place`'s binding,
/// bracketed where it binds looser.
fn write(expression: &Expression, dialect: Dialect<'_>, place: Binding, text: &mut String) {
    let bracketed = binding(expression, dialect) < place;
    if bracketed {
        text.push('(');
    }
    match expression {
        Expression::Number(value) => text.push_str(&value.to_string()),
        Expression::Approximate(value) => match dialect {
            Dialect::Giac => text.push_str(&giac_decimal(value)),
            Dialect::Calculator(_) => text.push_str(&decimal(value)),
        },
        Expression::Symbol(index) => match dialect {
            Dialect::Giac => {
                let _ = write!(text, "v{index}");
            }
            Dialect::Calculator(names) => {
                text.push_str(names.get(*index).map_or("?", String::as_str));
            }
        },
        Expression::Constant(constant) => text.push_str(constant_word(*constant, dialect)),
        Expression::Sum(terms) => {
            for (position, term) in terms.iter().enumerate() {
                if position == 0 {
                    write(term, dialect, Binding::Sum, text);
                } else if let Some(positive) = positive(term) {
                    text.push('-');
                    write_positive(&positive, dialect, Binding::Product, text);
                } else {
                    text.push('+');
                    write(term, dialect, Binding::Product, text);
                }
            }
        }
        Expression::Negation(operand) => {
            text.push('-');
            write(operand, dialect, Binding::Product, text);
        }
        // A factor of minus one before a factor that does not take the
        // sign as its own is written as the sign alone: `-x*y`.
        Expression::Product(factors) if let Some(rest) = after_minus_one(factors) => {
            text.push('-');
            write_factors(rest, dialect, Binding::Product, text);
        }
        // Its brackets are written already, around it.
        Expression::Product(factors) => write_factors(factors, dialect, Binding::Negation, text),
        Expression::Quotient(dividend, divisor) => {
            write(dividend, dialect, Binding::Negation, text);
            text.push('/');
            write(divisor, dialect, Binding::Power, text);
        }
        // Giac reads `^` from right to left and an exponent as a power
        // of its own (measured on 1.9.0.93: `2^3^2` is 512, `3^2!` is 9),
        // so an exponent that binds as a power needs no bracket there --
        // a tower of powers read back is no deeper than it was read; the
        // Calculator's language brackets every exponent, as a person
        // reads it.
        Expression::Power(base, exponent) => {
            write(base, dialect, Binding::Atom, text);
            text.push('^');
            let place = if dialect == Dialect::Giac {
                Binding::Power
            } else {
                Binding::Atom
            };
            write(exponent, dialect, place, text);
        }
        // Giac reads `x!!` as `(x!)!` (measured on 1.9.0.93: `3!!` is 720),
        // so a factorial of a factorial needs no bracket there; the
        // Calculator's language brackets it, as a person reads it.
        Expression::Factorial(operand) => {
            let place = if dialect == Dialect::Giac {
                Binding::Factorial
            } else {
                Binding::Atom
            };
            write(operand, dialect, place, text);
            text.push('!');
        }
        Expression::Call(function, arguments) => call(*function, arguments, dialect, text),
        Expression::List(elements) => {
            text.push('[');
            list(elements, dialect, text);
            text.push(']');
        }
    }
    if bracketed {
        text.push(')');
    }
}

/// Factors written one after another: one alone as itself where its
/// place asks at least `place`'s binding, more as a product, which binds as
/// tightly as any place they are written in asks. The first takes a
/// leading sign, which both languages read as its own; a later one is
/// bracketed where it binds looser than a power, so that `a*(b/c)` is not
/// read as `(a*b)/c`.
fn write_factors(factors: &[Expression], dialect: Dialect<'_>, place: Binding, text: &mut String) {
    if let [single] = factors {
        write(single, dialect, place, text);
        return;
    }
    for (position, factor) in factors.iter().enumerate() {
        if position == 0 {
            write(factor, dialect, Binding::Negation, text);
        } else {
            text.push('*');
            write(factor, dialect, Binding::Power, text);
        }
    }
}

/// The factors after a leading factor of minus one, where the minus alone
/// may stand for it: a minus is read as the sign of the factor after it,
/// and of the product only where that factor is neither a number nor a
/// quotient, which take it as their own (`-1*(-2.5)`, `-1*(0/x)`).
fn after_minus_one(factors: &[Expression]) -> Option<&[Expression]> {
    let (first, rest) = factors.split_first()?;
    let own_sign = matches!(
        rest.first()?,
        Expression::Number(_)
            | Expression::Approximate(_)
            | Expression::Quotient(..)
            | Expression::Product(_)
    );
    (*first == Expression::integer(-1) && !own_sign).then_some(rest)
}

/// What a later term of a sum is written as after a minus: the term it is
/// the negation of. A minus between two terms is read as the negation of
/// the term after it, its first factor's or its dividend's
/// (`crate::algebra::answer`), so each reads back as it is.
enum Positive<'a> {
    /// A negation's operand.
    Operand(&'a Expression),
    /// A negative number's magnitude.
    Magnitude(Expression),
    /// The factors after a factor of minus one [`after_minus_one`] leaves
    /// out.
    Factors(&'a [Expression]),
    /// A product whose first factor is written so, and its other factors.
    Leading(Box<Positive<'a>>, &'a [Expression]),
    /// A quotient whose dividend is written so, and its divisor.
    Dividend(Box<Positive<'a>>, &'a Expression),
}

/// The term a later term of a sum is the negation of, where it is written
/// after a minus: a negation; a negative number; a product of a factor of
/// minus one that [`after_minus_one`] leaves out, or whose first factor is
/// so written, but for an exact minus one, which would be left out of the
/// product read back; a quotient whose dividend is.
fn positive(term: &Expression) -> Option<Positive<'_>> {
    match term {
        Expression::Negation(operand) => Some(Positive::Operand(operand)),
        Expression::Number(value) | Expression::Approximate(value)
            if value.numerator().is_negative() =>
        {
            Some(Positive::Magnitude(magnitude(term, value)))
        }
        Expression::Product(factors) => {
            if let Some(rest) = after_minus_one(factors) {
                return Some(Positive::Factors(rest));
            }
            let (first, rest) = factors.split_first()?;
            if *first == Expression::integer(-1) {
                return None;
            }
            Some(Positive::Leading(Box::new(positive(first)?), rest))
        }
        Expression::Quotient(dividend, divisor) => {
            Some(Positive::Dividend(Box::new(positive(dividend)?), divisor))
        }
        _ => None,
    }
}

/// A term's [`positive`] written where its place asks at least `place`'s
/// binding; a product and a quotient bind as tightly as any place it is
/// written in asks.
fn write_positive(
    positive: &Positive<'_>,
    dialect: Dialect<'_>,
    place: Binding,
    text: &mut String,
) {
    match positive {
        Positive::Operand(operand) => write(operand, dialect, place, text),
        Positive::Magnitude(number) => write(number, dialect, place, text),
        Positive::Factors(factors) => write_factors(factors, dialect, place, text),
        Positive::Leading(first, rest) => {
            write_positive(first, dialect, Binding::Negation, text);
            for factor in *rest {
                text.push('*');
                write(factor, dialect, Binding::Power, text);
            }
        }
        Positive::Dividend(dividend, divisor) => {
            write_positive(dividend, dialect, Binding::Negation, text);
            text.push('/');
            write(divisor, dialect, Binding::Power, text);
        }
    }
}

/// A number's magnitude, exact or approximate as it is.
fn magnitude(number: &Expression, value: &Rational) -> Expression {
    match number {
        Expression::Approximate(_) => Expression::Approximate(-value.clone()),
        _ => Expression::Number(-value.clone()),
    }
}

/// Whether an expression is written beginning with a minus sign: a
/// negation, a negative number, or a product or a quotient whose first
/// factor or dividend is.
fn begins_with_minus(expression: &Expression) -> bool {
    match expression {
        Expression::Number(value) | Expression::Approximate(value) => {
            value.numerator().is_negative()
        }
        Expression::Negation(_) => true,
        Expression::Product(factors) => factors.first().is_some_and(begins_with_minus),
        Expression::Quotient(dividend, _) => begins_with_minus(dividend),
        _ => false,
    }
}

/// The elements of a list or of a call, separated as the dialect
/// separates arguments.
fn list(elements: &[Expression], dialect: Dialect<'_>, text: &mut String) {
    let separator = match dialect {
        Dialect::Giac => ",",
        Dialect::Calculator(_) => "; ",
    };
    for (position, element) in elements.iter().enumerate() {
        if position > 0 {
            text.push_str(separator);
        }
        write(element, dialect, Binding::Sum, text);
    }
}

/// A call: by the function's name in the dialect, the exponential in the
/// Calculator's as a power of `e`, a real root as the root sign of its
/// degree, and the remainder of a series as `O(1)`.
fn call(function: Function, arguments: &[Expression], dialect: Dialect<'_>, text: &mut String) {
    let calculator = matches!(dialect, Dialect::Calculator(_));
    match (function, arguments) {
        (Function::Exponential, [exponent]) if calculator => {
            text.push_str("e^");
            write(exponent, dialect, Binding::Atom, text);
        }
        (Function::RealRoot, [radicand, degree]) if calculator => {
            if let Some(sign) = root_sign(degree) {
                text.push_str(&sign);
                text.push('(');
                write(radicand, dialect, Binding::Sum, text);
            } else {
                text.push_str("surd(");
                list(arguments, dialect, text);
            }
            text.push(')');
        }
        (Function::Order, _) if calculator => text.push_str("O(1)"),
        _ => {
            let word = if calculator {
                function.calculator_word().unwrap_or(function.word())
            } else {
                function.word()
            };
            text.push_str(word);
            text.push('(');
            list(arguments, dialect, text);
            text.push(')');
        }
    }
}

/// The Calculator's root sign of a degree: the cube and fourth roots' own
/// signs, else the degree in superscript digits before the square root's.
fn root_sign(degree: &Expression) -> Option<String> {
    let Expression::Number(degree) = degree else {
        return None;
    };
    if *degree.denominator() != 1 || degree.numerator().sign() != std::cmp::Ordering::Greater {
        return None;
    }
    let digits = degree.numerator().to_string();
    Some(match digits.as_str() {
        "3" => "\u{221b}".to_owned(),
        "4" => "\u{221c}".to_owned(),
        _ => {
            let mut sign: String = digits.chars().map(superscript).collect();
            sign.push('\u{221a}');
            sign
        }
    })
}

/// The superscript digits, zero to nine.
const SUPERSCRIPTS: [char; 10] = [
    '\u{2070}', '\u{b9}', '\u{b2}', '\u{b3}', '\u{2074}', '\u{2075}', '\u{2076}', '\u{2077}',
    '\u{2078}', '\u{2079}',
];

/// The superscript form of a decimal digit of a natural number's text.
fn superscript(digit: char) -> char {
    SUPERSCRIPTS[digit as usize - '0' as usize]
}

/// A constant's word in a dialect.
fn constant_word(constant: Constant, dialect: Dialect<'_>) -> &'static str {
    match (constant, dialect) {
        (Constant::Pi, Dialect::Giac) => "pi",
        (Constant::Pi, Dialect::Calculator(_)) => "\u{3c0}",
        (Constant::Euler, Dialect::Giac) => "exp(1)",
        (Constant::Euler, Dialect::Calculator(_)) => "e",
        (Constant::ImaginaryUnit, _) => "i",
        (Constant::Infinity, Dialect::Giac) => "infinity",
        (Constant::Infinity, Dialect::Calculator(_)) => "\u{221e}",
        (Constant::PositiveInfinity, Dialect::Giac) => "+infinity",
        (Constant::PositiveInfinity, Dialect::Calculator(_)) => "+\u{221e}",
        (Constant::Undefined, Dialect::Giac) => "undef",
        (Constant::Undefined, Dialect::Calculator(_)) => "undefined",
    }
}

/// The longest an approximate number is written with a point in Giac's
/// language: more than the 12 digits Giac writes, the sign, the point and
/// a few zeros.
const LONGEST_POINTED: usize = 24;

/// The most places a decimal is written with: a longer one, which no
/// answer of Giac's holds, is written as the fraction it is.
const LONGEST_DECIMAL: u16 = 4096;

/// A fraction whose denominator divides a power of ten, written as the
/// decimal it is, to [`LONGEST_DECIMAL`] places; any other fraction as a
/// fraction.
fn decimal(value: &Rational) -> String {
    match decimal_digits(value) {
        Some((digits, places)) => {
            let (whole, fraction) = digits.split_at(digits.len() - places);
            if fraction.is_empty() {
                whole.to_owned()
            } else {
                format!("{whole}.{fraction}")
            }
        }
        None => value.to_string(),
    }
}

/// An approximate number in Giac's language, which reads a number without
/// a point or an exponent as exact, which would change what it computes:
/// as a decimal with a point (`3.0`) as Giac writes its own, or, where
/// that is longer than [`LONGEST_POINTED`] and a power of ten is shorter,
/// with one (`1e4096`, not its 4097 digits), the exponent within what
/// the reader takes ([`LARGEST_EXPONENT`]). Every approximate number the
/// reader makes is a decimal, and is written so; any other is written as
/// its fraction.
fn giac_decimal(value: &Rational) -> String {
    giac_decimal_text(value).unwrap_or_else(|| value.to_string())
}

/// [`giac_decimal`]'s text of a decimal, none for any other fraction.
fn giac_decimal_text(value: &Rational) -> Option<String> {
    let (digits, places) = decimal_digits(value)?;
    let (whole, fraction) = digits.split_at(digits.len() - places);
    let pointed = if fraction.is_empty() {
        format!("{whole}.0")
    } else {
        format!("{whole}.{fraction}")
    };
    let mut significand = value.numerator().clone()
        * Integer::from(10).power(u32::try_from(places).ok()?)?
        / value.denominator().clone();
    let mut exponent = -i64::try_from(places).unwrap_or(i64::MAX);
    if !significand.is_zero() {
        let zeros = significand.remove_factor(&Integer::from(10));
        let room = i64::from(LARGEST_EXPONENT) - exponent;
        let taken = i64::try_from(zeros).unwrap_or(i64::MAX).min(room);
        let returned = u32::try_from(i64::try_from(zeros).unwrap_or(i64::MAX) - taken).unwrap_or(0);
        significand = significand * Integer::from(10).power(returned)?;
        exponent += taken;
    }
    let scientific = format!("{significand}e{exponent}");
    Some(
        if pointed.len() > LONGEST_POINTED && scientific.len() < pointed.len() {
            scientific
        } else {
            pointed
        },
    )
}

/// A decimal's digits, with its sign, and how many of them stand after
/// the point, to [`LONGEST_DECIMAL`] places; nothing for any other
/// fraction.
fn decimal_digits(value: &Rational) -> Option<(String, usize)> {
    let mut denominator = value.denominator().clone();
    let (two, five) = (Integer::from(2), Integer::from(5));
    let twos = denominator.remove_factor(&two);
    let fives = denominator.remove_factor(&five);
    if denominator != 1 {
        return None;
    }
    let places = u16::try_from(twos.max(fives))
        .ok()
        .filter(|places| *places <= LONGEST_DECIMAL)?;
    let scaled = value.numerator().clone() * Integer::from(10).power(u32::from(places))?
        / value.denominator().clone();
    let places = usize::from(places);
    let sign = if scaled.is_negative() { "-" } else { "" };
    let digits = scaled.absolute().to_string();
    let digits = if digits.len() <= places {
        format!("{}{digits}", "0".repeat(places + 1 - digits.len()))
    } else {
        digits
    };
    Some((format!("{sign}{digits}"), places))
}
