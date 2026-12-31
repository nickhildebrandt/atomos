// SPDX-License-Identifier: Apache-2.0
//
// From jaq-json 2.0.3's `src/num.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-json`: `src/num.rs`; a 64-bit integer, a double, or a
//! number as it was written, no big integers.
//!
//! jq's numbers: an integer of the machine's width where a number is one,
//! a double where it is not, and a number read that neither holds -- an
//! integer beyond 64 bits, more digits than a double keeps, `1e400` -- as
//! it was written ([`Literal`]), as jq 1.7.1 keeps every number it reads
//! (jaq keeps such a number as its text alike).
//!
//! An integer indexes an array and a string exactly, while the rest of
//! arithmetic is a double's. The sum, the difference, the product and the
//! remainder of two integers are an integer as long as the machine's width
//! holds it, and a double beyond it, as jaq's are, where jq 1.7.1 computes
//! every sum as a double (`9007199254740992 + 1` is `9007199254740992`
//! there); any other operation of two numbers is a double, a number as
//! written taking part as the double nearest it, as in jq. Two numbers
//! compare by the values they are, exactly, as jq 1.7.1 compares the
//! numbers it reads.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::{Add, Div, Mul, Neg, Rem, Sub};
use std::rc::Rc;

/// A number of jq's: an integer, a double, or a number as written.
#[derive(Debug, Clone)]
pub(crate) enum Number {
    /// An integer of the machine's width.
    Integer(isize),
    /// A double.
    Double(f64),
    /// A number read that no integer of the machine's width and no double
    /// holds, kept as it was written.
    Literal(Literal),
}

/// A number as it was written: its value exactly, written back in jq's
/// form of a number it read, and the double nearest it, which arithmetic
/// computes with.
#[derive(Debug, Clone)]
pub(crate) struct Literal(Rc<Written>);

/// What a [`Literal`] keeps.
#[derive(Debug)]
struct Written {
    /// Whether it is below zero.
    negative: bool,
    /// Its digits from the first that is not zero, the zeros after the
    /// last kept as written: decNumber's coefficient, which jq writes.
    coefficient: Box<str>,
    /// The power of ten of the coefficient's last digit.
    exponent: i64,
    /// The double nearest it.
    double: f64,
    /// The text jq writes it as.
    text: Box<str>,
}

/// The largest exponent of decNumber's, a digit's place beyond which jq
/// holds a number as written infinite (`1e1000000000` is written
/// `1.7976931348623157e+308` by jq 1.7.1, `1e999999999` as `1E+999999999`).
const LARGEST_EXPONENT: i64 = 999_999_999;

impl Literal {
    /// The number `text` writes -- one by JSON's grammar, or a number of
    /// the language -- kept as written: a zero as the double it is, and a
    /// number beyond jq's largest exponent as the infinity of its sign.
    fn read(text: &str) -> Number {
        let (negative, digits, exponent) = decomposed(text);
        let adjusted = exponent.saturating_add(i64::try_from(digits.len()).unwrap_or(i64::MAX) - 1);
        if digits.trim_end_matches('0').is_empty() {
            return Number::Double(if negative { -0.0 } else { 0.0 });
        }
        if adjusted > LARGEST_EXPONENT {
            return Number::Double(if negative {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            });
        }
        let sign = if negative { "-" } else { "" };
        // The standard library's reading of a decimal, correctly rounded,
        // an exponent beyond any double's read as an infinity or a zero.
        let double = format!("{sign}{digits}e{exponent}")
            .parse()
            .unwrap_or(f64::NAN);
        let text = written(negative, &digits, exponent, adjusted);
        Number::Literal(Self(Rc::new(Written {
            negative,
            coefficient: digits.into_boxed_str(),
            exponent,
            double,
            text: text.into_boxed_str(),
        })))
    }

    /// Its value exactly.
    fn exact(&self) -> Exact {
        Exact::of_digits(self.0.negative, &self.0.coefficient, self.0.exponent)
    }

    /// The literal of the same digits with the other sign: what a minus
    /// written before a number as written makes it.
    fn negated(&self) -> Self {
        let negative = !self.0.negative;
        let adjusted = self
            .0
            .exponent
            .saturating_add(i64::try_from(self.0.coefficient.len()).unwrap_or(i64::MAX) - 1);
        Self(Rc::new(Written {
            negative,
            coefficient: self.0.coefficient.clone(),
            exponent: self.0.exponent,
            double: -self.0.double,
            text: written(negative, &self.0.coefficient, self.0.exponent, adjusted)
                .into_boxed_str(),
        }))
    }

    /// The text jq writes it as.
    pub(crate) fn text(&self) -> &str {
        &self.0.text
    }

    /// How it compares with `other`, by the values they are, exactly; a
    /// NaN below it.
    fn compare(&self, other: &Number) -> Ordering {
        match other {
            Number::Literal(other) => self.exact().cmp(&other.exact()),
            Number::Integer(integer) => self.exact().cmp(&Exact::of_written(&integer.to_string())),
            Number::Double(double) if double.is_nan() => Ordering::Greater,
            Number::Double(double) => {
                // Rounding keeps the order: where the double nearest it is
                // another, the two compare as that one does.
                let nearest = compare(self.0.double, *double);
                if nearest.is_ne() {
                    nearest
                } else if double.is_infinite() {
                    // A number as written is finite.
                    if *double > 0.0 {
                        Ordering::Less
                    } else {
                        Ordering::Greater
                    }
                } else {
                    // A double's value exactly takes 767 significant
                    // digits at most.
                    self.exact()
                        .cmp(&Exact::of_written(&format!("{double:.766e}")))
                }
            }
        }
    }
}

/// jq's text of a number it read (decNumber's to-scientific-string):
/// the coefficient's digits as they are where the exponent is not above
/// zero and the first digit's place not below -6, a decimal point among
/// them where the exponent is below zero; else one digit, the rest after a
/// point, and `E`, the sign and the first digit's place.
fn written(negative: bool, coefficient: &str, exponent: i64, adjusted: i64) -> String {
    let mut text = String::with_capacity(coefficient.len() + 24);
    if negative {
        text.push('-');
    }
    if exponent <= 0 && adjusted >= -6 {
        let length = i64::try_from(coefficient.len()).unwrap_or(i64::MAX);
        let before = length + exponent;
        if exponent == 0 {
            text.push_str(coefficient);
        } else if before > 0 {
            let (whole, fraction) = coefficient.split_at(usize::try_from(before).unwrap_or(0));
            text.push_str(whole);
            text.push('.');
            text.push_str(fraction);
        } else {
            text.push_str("0.");
            text.extend(std::iter::repeat_n(
                '0',
                usize::try_from(-before).unwrap_or(0),
            ));
            text.push_str(coefficient);
        }
    } else {
        let (first, rest) = coefficient.split_at(1);
        text.push_str(first);
        if !rest.is_empty() {
            text.push('.');
            text.push_str(rest);
        }
        text.push('E');
        text.push(if adjusted < 0 { '-' } else { '+' });
        text.push_str(&adjusted.unsigned_abs().to_string());
    }
    text
}

/// A number's value exactly: its sign, its digits from the first that is
/// not zero to the last that is not, and the power of ten of the last; a
/// zero as no digits and no sign. Two values are equal where their parts
/// are, as each is written but one way.
#[derive(Debug, PartialEq, Eq)]
struct Exact {
    negative: bool,
    digits: String,
    exponent: i64,
}

/// A decimal text taken apart: a sign, digits with a point among them or
/// none, and an exponent written after `e` or `E`, as JSON, jq's language
/// and Rust's `{:e}` write a number, as whether it is negative, its digits
/// but the zeros before them, and the power of ten of the last digit. An
/// exponent beyond an `i64` saturates, beyond every place a number as
/// written reaches.
fn decomposed(text: &str) -> (bool, String, i64) {
    let (negative, text) = text
        .strip_prefix('-')
        .map_or((false, text), |rest| (true, rest));
    let text = text.strip_prefix('+').unwrap_or(text);
    let (significand, written) = text.split_once(['e', 'E']).unwrap_or((text, ""));
    let (written_negative, written) = written.strip_prefix('-').map_or(
        (false, written.strip_prefix('+').unwrap_or(written)),
        |rest| (true, rest),
    );
    let magnitude = written.bytes().fold(0_i64, |sum, digit| {
        sum.saturating_mul(10)
            .saturating_add(i64::from(digit.wrapping_sub(b'0')))
    });
    let (whole, fraction) = significand.split_once('.').unwrap_or((significand, ""));
    let digits: String = whole
        .chars()
        .chain(fraction.chars())
        .skip_while(|&digit| digit == '0')
        .collect();
    let fraction = i64::try_from(fraction.len()).unwrap_or(i64::MAX);
    let exponent = (if written_negative {
        -magnitude
    } else {
        magnitude
    })
    .saturating_sub(fraction);
    (negative, digits, exponent)
}

impl Exact {
    /// The value of a decimal text, as [`decomposed`] takes it apart.
    fn of_written(text: &str) -> Self {
        let (negative, digits, exponent) = decomposed(text);
        Self::of_digits(negative, &digits, exponent)
    }

    /// The value of `coefficient`'s digits, no zero before them, times ten
    /// to `exponent`, its zeros after the last digit taken into the
    /// exponent.
    fn of_digits(negative: bool, coefficient: &str, exponent: i64) -> Self {
        let digits = coefficient.trim_end_matches('0');
        let trailing = coefficient.len() - digits.len();
        if digits.is_empty() {
            return Self {
                negative: false,
                digits: String::new(),
                exponent: 0,
            };
        }
        Self {
            negative,
            digits: digits.to_owned(),
            exponent: exponent.saturating_add(i64::try_from(trailing).unwrap_or(i64::MAX)),
        }
    }

    /// Its sign: -1, 0 or 1.
    fn signum(&self) -> i8 {
        match (self.digits.is_empty(), self.negative) {
            (true, _) => 0,
            (false, true) => -1,
            (false, false) => 1,
        }
    }
}

impl Ord for Exact {
    fn cmp(&self, other: &Self) -> Ordering {
        let (this, that) = (self, other);
        this.signum().cmp(&that.signum()).then_with(|| {
            // The place of the first digit, then the digits: the larger
            // magnitude, the larger below zero the smaller.
            let place = |exact: &Self| {
                exact
                    .exponent
                    .saturating_add(i64::try_from(exact.digits.len()).unwrap_or(i64::MAX))
            };
            let magnitude = place(this)
                .cmp(&place(that))
                .then_with(|| this.digits.cmp(&that.digits));
            if this.negative {
                magnitude.reverse()
            } else {
                magnitude
            }
        })
    }
}

impl PartialOrd for Exact {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// An index into an array or a string, counted from its start or, where
/// negative, back from its end: whether it counts from the start, and its
/// magnitude.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Index(pub(crate) bool, pub(crate) usize);

impl Index {
    /// The index counted from the start of something `length` long: itself
    /// where it counts from the start, else `length` less its magnitude,
    /// none where that would fall before the start.
    pub(crate) fn wrap(self, length: usize) -> Option<usize> {
        let Self(forward, magnitude) = self;
        if forward {
            Some(magnitude)
        } else {
            length.checked_sub(magnitude)
        }
    }
}

impl Number {
    /// The number a literal of the language writes: an integer where its
    /// text is one the machine's width holds, the double nearest it where
    /// that double holds it -- the shortest text that reads back to the
    /// double is the same number -- else the number as written, and NaN
    /// where it is no number at all.
    pub(crate) fn read(text: &str) -> Self {
        if let Ok(integer) = text.parse::<isize>() {
            return Self::Integer(integer);
        }
        let Ok(double) = text.parse::<f64>() else {
            return Self::Double(f64::NAN);
        };
        if double.is_finite()
            && Exact::of_written(&format!("{double:e}")) == Exact::of_written(text)
        {
            Self::Double(double)
        } else {
            Literal::read(text)
        }
    }

    /// The number a reader handed as written (atomos-json's numbers as
    /// written): one by JSON's grammar that no integer of 64 bits and no
    /// double holds, or an integer beyond the machine's width.
    pub(crate) fn written(text: &str) -> Self {
        Literal::read(text)
    }

    /// Whether it is an integer of the machine's width.
    pub(crate) const fn is_integer(&self) -> bool {
        matches!(self, Self::Integer(_))
    }

    /// The integer it is, if it is one of the machine's width.
    pub(crate) const fn as_integer(&self) -> Option<isize> {
        match self {
            Self::Integer(integer) => Some(*integer),
            Self::Double(_) | Self::Literal(_) => None,
        }
    }

    /// The number as an [`Index`]: an integer as it is, a double cut
    /// toward zero as jq's index of an array cuts it (`.[1.5]` is `.[1]`);
    /// `None` for a NaN or an infinity.
    pub(crate) fn as_index(&self) -> Option<Index> {
        self.rounded_index(f64::trunc)
    }

    /// The number as the end of a slice: a double rounded up, as jq
    /// rounds a slice's end (`.[:1.5]` is `.[:2]`).
    pub(crate) fn as_end_index(&self) -> Option<Index> {
        self.rounded_index(f64::ceil)
    }

    /// The number as an [`Index`], a double rounded by `round`; a number
    /// as written as the double nearest it.
    fn rounded_index(&self, round: fn(f64) -> f64) -> Option<Index> {
        match self {
            Self::Integer(integer) => Some(Index(*integer >= 0, integer.unsigned_abs())),
            Self::Double(_) | Self::Literal(_) => {
                let double = self.as_double();
                double.is_finite().then(|| {
                    let rounded = round(double);
                    Index(rounded >= 0.0, place_of(rounded.abs()))
                })
            }
        }
    }

    /// The double it is or is nearest.
    pub(crate) fn as_double(&self) -> f64 {
        match self {
            Self::Integer(integer) => as_double(*integer as i128),
            Self::Double(double) => *double,
            Self::Literal(literal) => literal.0.double,
        }
    }

    /// Its magnitude: jq's `length` of a number, a double where it is no
    /// integer, as jq computes it.
    pub(crate) fn magnitude(&self) -> Self {
        match self {
            Self::Integer(integer) => integer
                .checked_abs()
                .map_or_else(|| Self::Double(self.as_double().abs()), Self::Integer),
            Self::Double(_) | Self::Literal(_) => Self::Double(self.as_double().abs()),
        }
    }

    /// Two numbers combined: as integers by `integers` where both are
    /// integers and the result fits, else as doubles by `doubles`.
    fn combine(
        &self,
        other: &Self,
        integers: fn(isize, isize) -> Option<isize>,
        doubles: fn(f64, f64) -> f64,
    ) -> Self {
        if let (Self::Integer(left), Self::Integer(right)) = (self, other)
            && let Some(integer) = integers(*left, *right)
        {
            return Self::Integer(integer);
        }
        Self::Double(doubles(self.as_double(), other.as_double()))
    }
}

/// A whole double not below zero as a place, the largest place where it is
/// beyond them all.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the double is whole and not below zero, and the cast saturates: a place beyond memory is outside every array as the largest place is"
)]
fn place_of(double: f64) -> usize {
    double as usize
}

/// A whole double within the machine's width as the integer it is.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the double is whole and within the machine's width, so the cast is exact"
)]
fn whole_of(double: f64) -> isize {
    double as isize
}

/// An integer as the double nearest it.
#[expect(
    clippy::cast_precision_loss,
    reason = "the nearest double is what jq's arithmetic computes with; an integer beyond 2^53 rounds, as it does in jq"
)]
fn as_double(integer: i128) -> f64 {
    integer as f64
}

impl From<usize> for Number {
    fn from(integer: usize) -> Self {
        isize::try_from(integer)
            .map_or_else(|_| Self::Double(as_double(integer as i128)), Self::Integer)
    }
}

impl Add for Number {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        self.combine(&other, isize::checked_add, |left, right| left + right)
    }
}

impl Sub for Number {
    type Output = Self;

    fn sub(self, other: Self) -> Self {
        self.combine(&other, isize::checked_sub, |left, right| left - right)
    }
}

impl Mul for Number {
    type Output = Self;

    fn mul(self, other: Self) -> Self {
        self.combine(&other, isize::checked_mul, |left, right| left * right)
    }
}

impl Div for Number {
    type Output = Self;

    fn div(self, other: Self) -> Self {
        Self::Double(self.as_double() / other.as_double())
    }
}

impl Rem for Number {
    type Output = Self;

    /// The remainder; of two integers an integer, `isize::MIN % -1` being
    /// 0. The division by an integer 0 is refused before it reaches here
    /// (the value's `%`).
    fn rem(self, other: Self) -> Self {
        self.combine(
            &other,
            |left, right| Some(left.checked_rem(right).unwrap_or(0)),
            |left, right| left % right,
        )
    }
}

impl Neg for Number {
    type Output = Self;

    /// The number with the other sign; a number as written stays one,
    /// so that `-9223372036854775809` in a filter is the number written,
    /// equal to the one read (jq 1.7.1 computes a double there, and still
    /// holds `-9223372036854775809 == -9223372036854775809` true).
    fn neg(self) -> Self {
        let double = self.as_double();
        match self {
            Self::Integer(integer) => integer
                .checked_neg()
                .map_or(Self::Double(-double), Self::Integer),
            Self::Double(double) => Self::Double(-double),
            Self::Literal(literal) => Self::Literal(literal.negated()),
        }
    }
}

impl Hash for Number {
    /// An integer and a number as written hash as the double nearest them,
    /// since numbers that compare equal have the same nearest double;
    /// every number that is not finite hashes alike. The value's
    /// hash relies on a number's beginning with a byte below 2.
    fn hash<H: Hasher>(&self, state: &mut H) {
        let double = self.as_double();
        state.write_u8(0);
        if double.is_finite() {
            // 0.0 and -0.0 compare equal and hash alike.
            let double = if double == 0.0 { 0.0 } else { double };
            double.to_bits().hash(state);
        }
    }
}

impl PartialEq for Number {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Literal(literal), other) | (other, Self::Literal(literal)) => {
                literal.compare(other).is_eq()
            }
            (Self::Integer(left), Self::Integer(right)) => left == right,
            (Self::Integer(integer), Self::Double(double))
            | (Self::Double(double), Self::Integer(integer)) => {
                compare_exactly(*integer, *double).is_eq()
            }
            // A NaN equals nothing, itself neither, as in jq, though the
            // order holds two NaNs equal.
            (Self::Double(left), Self::Double(right)) => {
                !left.is_nan() && compare(*left, *right).is_eq()
            }
        }
    }
}

impl Eq for Number {}

impl PartialOrd for Number {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Number {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Literal(literal), other) => literal.compare(other),
            (other, Self::Literal(literal)) => literal.compare(other).reverse(),
            (Self::Integer(left), Self::Integer(right)) => left.cmp(right),
            (Self::Integer(integer), Self::Double(double)) => compare_exactly(*integer, *double),
            (Self::Double(double), Self::Integer(integer)) => {
                compare_exactly(*integer, *double).reverse()
            }
            (Self::Double(left), Self::Double(right)) => compare(*left, *right),
        }
    }
}

/// An integer and a double compared by the values they are, exactly, a
/// NaN below the integer.
///
/// Compared as doubles, an integer beyond 2^53 would equal the double it
/// rounds to and a neighbour of its as well -- `2^53 + 1` equal to
/// `2^53.0`, which equals `2^53`, though `2^53 + 1` is above `2^53` --
/// and an order that is not transitive lets Rust's sort panic. jq 1.7.1
/// compares the numbers it reads as exactly
/// (`[9007199254740993, 9007199254740992.0] | unique` keeps both).
fn compare_exactly(integer: isize, double: f64) -> Ordering {
    // The first double beyond every integer of the machine's width, the
    // magnitude of its smallest, which a double holds exactly.
    let beyond = -as_double(isize::MIN as i128);
    if double.is_nan() {
        Ordering::Greater
    } else if double >= beyond {
        Ordering::Less
    } else if double < -beyond {
        Ordering::Greater
    } else {
        // Within the machine's width the whole part is an integer of the
        // machine's width, and the cast is exact.
        let whole = double.trunc();
        integer
            .cmp(&whole_of(whole))
            .then_with(|| 0.0_f64.total_cmp(&(double - whole)))
    }
}

/// jq's order of doubles: the two zeros equal, a NaN below every number,
/// the rest by their value.
///
/// Two NaNs are equal in this order, where jq has each below the other
/// (`nan < nan` is `true` in jq 1.7.1): an order that is not total lets
/// Rust's sort panic, and `sort`, `unique` and `group_by` sort by it.
fn compare(left: f64, right: f64) -> Ordering {
    if (left == 0.0 && right == 0.0) || (left.is_nan() && right.is_nan()) {
        Ordering::Equal
    } else if left.is_nan() {
        // There are many NaNs, and which one a computation strikes is not
        // determined, so every NaN is below everything, as in jq.
        Ordering::Less
    } else if right.is_nan() {
        Ordering::Greater
    } else {
        left.total_cmp(&right)
    }
}

impl fmt::Display for Number {
    /// The number as jq's messages show it: an integer by its digits, a
    /// double as the shortest text that reads back to it, a number as
    /// written as jq writes it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Integer(integer) => write!(formatter, "{integer}"),
            Self::Literal(literal) => formatter.write_str(literal.text()),
            Self::Double(double) if double.is_nan() => formatter.write_str("NaN"),
            Self::Double(double) if double.is_infinite() && *double > 0.0 => {
                formatter.write_str("Infinity")
            }
            Self::Double(double) if double.is_infinite() => formatter.write_str("-Infinity"),
            Self::Double(double) => write!(formatter, "{double:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    mod index {
        use crate::value::number::Index;

        /// Verifies: REQ-JQ-1. Technique: boundary, an index at and past
        /// each end. Oracle: specification (jq's manual: "negative indices
        /// count backwards from the end").
        #[test]
        fn an_index_from_the_start_is_itself_and_one_from_the_end_is_taken_from_the_length() {
            let length = 4;
            assert_eq!(Index(true, 0).wrap(length), Some(0));
            assert_eq!(Index(true, 8).wrap(length), Some(8));
            assert_eq!(Index(false, 1).wrap(length), Some(3));
            assert_eq!(Index(false, 4).wrap(length), Some(0));
            assert_eq!(Index(false, 8).wrap(length), None);
        }
    }

    mod arithmetic {
        use crate::value::number::Number;

        /// Verifies: REQ-JQ-5. Technique: boundary, the machine's widest
        /// and narrowest integers. Oracle: arithmetic (the sum and product
        /// beyond 64 bits are no 64-bit integer, so the double nearest it).
        #[test]
        fn integers_stay_integers_until_the_machine_s_width_overflows() {
            assert!(matches!(
                Number::Integer(2) + Number::Integer(3),
                Number::Integer(5)
            ));
            assert!(matches!(
                Number::Integer(isize::MAX) + Number::Integer(1),
                Number::Double(_)
            ));
            assert!(matches!(
                Number::Integer(isize::MIN) * Number::Integer(-1),
                Number::Double(_)
            ));
            assert!(matches!(-Number::Integer(isize::MIN), Number::Double(_)));
            assert!(matches!(
                Number::Integer(isize::MIN).magnitude(),
                Number::Double(_)
            ));
        }

        /// Verifies: REQ-JQ-6, REQ-JQ-5. Technique: boundary, the one
        /// remainder of two integers that overflows. Oracle: arithmetic
        /// (any integer modulo -1 is 0), where the machine's instruction
        /// traps.
        #[test]
        fn the_remainder_of_the_smallest_integer_by_minus_one_is_zero() {
            assert!(matches!(
                Number::Integer(isize::MIN) % Number::Integer(-1),
                Number::Integer(0)
            ));
            assert!(matches!(
                Number::Integer(7) % Number::Integer(3),
                Number::Integer(1)
            ));
        }

        /// Verifies: REQ-JQ-5. Technique: partition. Oracle: specification
        /// (jq's manual: "dividing ... always returns a number", a double
        /// in jq 1.7.1, `6 / 3` written `2` there and `2.0` here as
        /// ATTRIBUTION.md lists).
        #[test]
        fn a_division_is_a_double_whatever_it_divides() {
            assert!(matches!(
                Number::Integer(6) / Number::Integer(3),
                Number::Double(double) if double.to_bits() == 2.0_f64.to_bits()
            ));
        }

        /// Verifies: REQ-JQ-5. Technique: boundary, a literal past 64
        /// bits. Oracle: IEEE 754 (the nearest double of 10^20 is 1e20),
        /// and ATTRIBUTION.md's difference (integers beyond 64 bits read
        /// as doubles).
        #[test]
        fn a_literal_too_large_for_an_integer_is_the_double_nearest_it_and_no_number_is_nan() {
            assert!(matches!(
                Number::read("100000000000000000000"),
                Number::Double(double) if double.to_bits() == 1e20_f64.to_bits()
            ));
            assert!(
                matches!(Number::read("1.5"), Number::Double(double) if double.to_bits() == 1.5_f64.to_bits())
            );
            assert!(matches!(Number::read("x"), Number::Double(double) if double.is_nan()));
            assert!(matches!(
                Number::read("18446744073709551616"),
                Number::Literal(_)
            ));
            assert!(matches!(Number::from(usize::MAX), Number::Double(_)));
        }
    }

    mod order {
        use std::cmp::Ordering;
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        use proptest::prelude::*;

        use crate::value::number::Number;

        fn hash(number: &Number) -> u64 {
            let mut hasher = DefaultHasher::new();
            number.hash(&mut hasher);
            hasher.finish()
        }

        /// Verifies: REQ-JQ-5. Technique: partition. Oracle: invariant
        /// (equal values hash alike; jq's manual: `1 == 1.0` is `true`).
        #[test]
        fn an_integer_equals_and_hashes_as_the_double_it_is() {
            assert_eq!(Number::Integer(4096), Number::Double(4096.0));
            assert_eq!(hash(&Number::Integer(4096)), hash(&Number::Double(4096.0)));
            assert_eq!(hash(&Number::Double(0.0)), hash(&Number::Double(-0.0)));
            assert_ne!(hash(&Number::Double(0.2)), hash(&Number::Double(0.4)));
            assert_ne!(Number::Integer(1), Number::Double(f64::INFINITY));
        }

        /// Verifies: REQ-JQ-5. Technique: partition, each number that is
        /// not finite. Oracle: specification, the hash's own comment.
        #[test]
        fn every_number_that_is_not_finite_hashes_alike() {
            let infinity = hash(&Number::Double(f64::INFINITY));
            assert_eq!(infinity, hash(&Number::Double(f64::NAN)));
            assert_eq!(infinity, hash(&Number::Double(f64::NEG_INFINITY)));
            assert_ne!(infinity, hash(&Number::Double(f64::MAX)));
        }

        /// Verifies: REQ-JQ-5. Technique: boundary. Oracle: jq 1.7.1 as a
        /// black box (`[nan,1,nan,-1] | sort` is `[null,null,-1,1]`, a case
        /// of `library-and-values.test`; IEEE 754: `0.0 == -0.0`).
        #[test]
        fn nan_is_below_every_number_and_the_zeros_are_equal() {
            assert!(Number::Double(f64::NAN) < Number::Integer(isize::MIN));
            assert!(Number::Integer(isize::MIN) > Number::Double(f64::NAN));
            assert_eq!(Number::Double(0.0), Number::Double(-0.0));
            assert!(Number::Integer(1) < Number::Double(1.5));
        }

        /// Verifies: REQ-JQ-6. Technique: boundary, NaNs among numbers.
        /// Oracle: invariant (a total order, so that Rust's sort neither
        /// panics nor leaves the list unsorted).
        #[test]
        fn the_order_is_total_two_nans_equal_in_it() {
            let nan = Number::Double(f64::NAN);
            assert_eq!(nan.cmp(&Number::Double(-f64::NAN)), Ordering::Equal);
            let mut numbers: Vec<_> = (0..64)
                .map(|n| match n % 3 {
                    0 => Number::Double(f64::NAN),
                    1 => Number::Integer(n),
                    _ => Number::Double(-0.5),
                })
                .collect();
            numbers.sort();
            assert!(numbers.is_sorted());
            assert!(numbers.iter().take(22).all(|n| n.as_double().is_nan()));
        }

        /// 2^53, the first integer whose neighbour above no double holds.
        const EXACT: isize = 1 << 53;

        /// Verifies: REQ-JQ-5. Technique: boundary, the integers about
        /// 2^53 and 2^63 against the doubles there. Oracle: arithmetic, the
        /// values the numbers are, and jq 1.7.1 as a black box
        /// (`9007199254740993 == 9007199254740992.0` is `false`,
        /// `4611686018427387905 > 4611686018427387904.0` is `true`).
        #[test]
        fn an_integer_and_a_double_compare_by_the_values_they_are() {
            let below_the_double = Number::Double(9_007_199_254_740_992.0);
            assert_eq!(Number::Integer(EXACT), below_the_double);
            assert!(Number::Integer(EXACT + 1) > below_the_double);
            assert!(below_the_double < Number::Integer(EXACT + 1));
            assert_ne!(Number::Integer(EXACT + 1), below_the_double);
            assert!(Number::Integer((1 << 62) + 1) > Number::Double(4_611_686_018_427_387_904.0));
            assert!(Number::Integer(-2) > Number::Double(-2.5));
            assert!(Number::Integer(-3) < Number::Double(-2.5));
            assert!(Number::Integer(2) < Number::Double(2.5));
            assert_eq!(Number::Integer(0), Number::Double(-0.0));
            let beyond = Number::Double(9_223_372_036_854_775_808.0);
            assert!(Number::Integer(isize::MAX) < beyond);
            assert!(beyond > Number::Integer(isize::MAX));
            assert_eq!(
                Number::Integer(isize::MIN),
                Number::Double(-9_223_372_036_854_775_808.0)
            );
            assert!(Number::Integer(isize::MIN) > Number::Double(-1e19));
            assert!(Number::Integer(isize::MIN) > Number::Double(f64::NEG_INFINITY));
            assert!(Number::Integer(isize::MAX) < Number::Double(f64::INFINITY));
            assert_ne!(Number::Integer(1), Number::Double(f64::NAN));
        }

        /// A number about 2^53 -- an integer, a double, a NaN -- or one
        /// about 1, where a double has a fraction.
        fn about_the_last_exact_integer() -> impl Strategy<Value = Number> {
            prop::sample::select(vec![
                Number::Integer(EXACT - 1),
                Number::Integer(EXACT),
                Number::Integer(EXACT + 1),
                Number::Integer(EXACT + 2),
                Number::Integer(EXACT + 3),
                Number::Double(9_007_199_254_740_991.0),
                Number::Double(9_007_199_254_740_992.0),
                Number::Double(9_007_199_254_740_994.0),
                Number::Double(9_007_199_254_740_996.0),
                Number::Integer(1),
                Number::Double(0.5),
                Number::Double(1.0),
                Number::Double(1.5),
                Number::Double(-0.0),
                Number::Integer(0),
                Number::Double(f64::NAN),
            ])
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Verifies: REQ-JQ-6, REQ-JQ-5. Technique: property, numbers
            /// about 2^53 where an integer and its nearest double differ.
            /// Oracle: invariant (a total order: antisymmetric, transitive,
            /// and a sort by it sorted, as Rust's sort needs not to panic;
            /// equal numbers hash alike).
            #[test]
            fn the_order_of_numbers_about_the_last_exact_integer_is_total(
                numbers in proptest::collection::vec(about_the_last_exact_integer(), 3..48),
            ) {
                for left in &numbers {
                    for right in &numbers {
                        prop_assert_eq!(left.cmp(right), right.cmp(left).reverse());
                        if left == right {
                            prop_assert_eq!(hash(left), hash(right));
                        }
                        for third in &numbers {
                            if left <= right && right <= third {
                                prop_assert!(left <= third, "{left:?} {right:?} {third:?}");
                            }
                        }
                    }
                }
                let mut sorted = numbers.clone();
                sorted.sort();
                prop_assert!(sorted.is_sorted());
            }
        }

        /// Verifies: REQ-JQ-1. Technique: partition, each kind of number.
        /// Oracle: specification (Rust's shortest text that reads back as
        /// the double, and jaq's names of the numbers that are not finite).
        #[test]
        fn a_number_shows_as_its_shortest_text() {
            assert_eq!(Number::Integer(-3).to_string(), "-3");
            assert_eq!(Number::Double(1.0).to_string(), "1.0");
            assert_eq!(Number::Double(f64::NAN).to_string(), "NaN");
            assert_eq!(Number::Double(f64::INFINITY).to_string(), "Infinity");
            assert_eq!(Number::Double(f64::NEG_INFINITY).to_string(), "-Infinity");
        }
    }

    mod written {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        use proptest::prelude::*;

        use crate::value::number::Number;

        fn hash(number: &Number) -> u64 {
            let mut hasher = DefaultHasher::new();
            number.hash(&mut hasher);
            hasher.finish()
        }

        /// Verifies: REQ-JQ-5. Technique: boundary, numbers as written
        /// beside the integer and the double nearest them. Oracle:
        /// arithmetic, the values the numbers are (2^64 is the double
        /// 18446744073709551616.0 exactly; `1e400` lies beyond the largest
        /// double, below an infinity; `1e-400` between zero and the least
        /// double), and jq 1.7.1 as a black box (`[18446744073709551616,
        /// 18446744073709551615, 1e400, -9223372036854775809,
        /// 1.000000000000000000001] | unique` keeps all five in that
        /// order of values, measured on the workstation, 2026-12-31).
        #[test]
        fn a_number_as_written_compares_by_the_value_it_is() {
            let below = Number::written("18446744073709551615");
            let power = Number::written("18446744073709551616");
            let double = Number::Double(18_446_744_073_709_551_616.0);
            assert_eq!(power, double);
            assert_eq!(hash(&power), hash(&double));
            assert!(below < double && below < power);
            assert!(below > Number::Integer(isize::MAX));
            assert_eq!(Number::written("18446744073709551616.000"), power);
            assert_eq!(Number::written("1.8446744073709551616e19"), power);
            let beyond = Number::written("1e400");
            assert!(beyond > Number::Double(f64::MAX));
            assert!(beyond < Number::Double(f64::INFINITY));
            assert!(beyond < Number::written("1.1e400"));
            assert!(Number::written("-1e400") > Number::Double(f64::NEG_INFINITY));
            let least = Number::written("1e-400");
            assert!(least > Number::Double(0.0) && least < Number::Double(5e-324));
            assert!(Number::written("-1e-400") < Number::Double(-0.0));
            let fraction = Number::written("1.000000000000000000001");
            assert!(fraction > Number::Integer(1) && fraction > Number::Double(1.0));
            assert!(fraction < Number::Double(1.000_000_000_000_000_2));
            assert!(Number::written("-9223372036854775809") < Number::Integer(isize::MIN));
            assert!(Number::Double(f64::NAN) < Number::written("-1e400"));
            assert_ne!(Number::written("1e400"), Number::Double(f64::NAN));
        }

        /// Verifies: REQ-JQ-5. Technique: partition, each operation on a
        /// number as written. Oracle: jq 1.7.1 as a black box (`. + 0` of
        /// `18446744073709551615` is `18446744073709552000`, of `1e400`
        /// `1.7976931348623157e+308`, an infinity written so; `length` and
        /// `floor` are doubles), and this crate's choice for negation,
        /// ATTRIBUTION.md's difference (a sign turned keeps the number as
        /// written, `-9223372036854775809` in a filter the number written).
        #[test]
        fn arithmetic_computes_with_the_double_nearest_a_number_as_written() {
            let below = Number::written("18446744073709551615");
            assert!(matches!(
                below.clone() + Number::Integer(0),
                Number::Double(double) if double.to_bits() == 18_446_744_073_709_551_616.0_f64.to_bits()
            ));
            assert!(matches!(
                Number::written("1e400") + Number::Integer(0),
                Number::Double(double) if double.is_infinite() && double.is_sign_positive()
            ));
            assert!(matches!(below.magnitude(), Number::Double(_)));
            assert!(below.as_index().is_some());
            assert!(Number::written("1e400").as_index().is_none());
            let negated = -Number::written("9223372036854775809");
            assert_eq!(negated.to_string(), "-9223372036854775809");
            assert_eq!(negated, Number::written("-9223372036854775809"));
            assert_eq!((-Number::written("-1.10e400")).to_string(), "1.10E+400");
        }

        /// Verifies: REQ-JQ-5. Technique: boundary, a zero and the largest
        /// exponent. Oracle: jq 1.7.1 as a black box (`1e999999999` written
        /// `1E+999999999`, `1e1000000000` the largest double, decNumber's
        /// largest exponent being 999,999,999) and arithmetic (a zero is a
        /// double).
        #[test]
        fn a_zero_is_a_double_and_a_number_past_jq_s_largest_exponent_an_infinity() {
            assert!(
                matches!(Number::written("-0e400"), Number::Double(double) if double.to_bits() == (-0.0_f64).to_bits())
            );
            assert_eq!(Number::written("1e999999999").to_string(), "1E+999999999");
            assert_eq!(
                Number::written("1e-1000000000").to_string(),
                "1E-1000000000"
            );
            assert!(matches!(
                Number::written("1e1000000000"),
                Number::Double(double) if double.is_infinite() && double.is_sign_positive()
            ));
            assert!(matches!(
                Number::written("-12.5e999999999"),
                Number::Double(double) if double.is_infinite() && double.is_sign_negative()
            ));
        }

        /// Verifies: REQ-JQ-5. Technique: partition, a literal of the
        /// language of each kind. Oracle: jq 1.7.1 as a black box (a
        /// literal of a filter is kept as written as one read:
        /// `100000000000000000000000000000000000001` written back so), and
        /// IEEE 754 (`1e2` and `0.1` are the doubles their shortest texts
        /// write).
        #[test]
        fn a_literal_of_the_language_no_double_holds_is_kept_as_written() {
            assert!(matches!(Number::read("1e2"), Number::Double(_)));
            assert!(matches!(Number::read("0.1"), Number::Double(_)));
            assert!(matches!(Number::read("12"), Number::Integer(12)));
            assert_eq!(
                Number::read("100000000000000000000000000000000000001").to_string(),
                "100000000000000000000000000000000000001"
            );
            assert_eq!(Number::read("1e400").to_string(), "1E+400");
            assert_eq!(
                Number::read("1.000000000000000000001").to_string(),
                "1.000000000000000000001"
            );
        }

        /// jq's form of a number it read, by the General Decimal
        /// Arithmetic's to-scientific-string, written from that
        /// specification apart from the crate's own: the coefficient's
        /// digits plain where the exponent is not above zero and the
        /// adjusted exponent not below -6, else in scientific form.
        fn scientific(negative: bool, coefficient: &str, exponent: i64) -> String {
            let sign = if negative { "-" } else { "" };
            let length = i64::try_from(coefficient.len()).expect("a short coefficient");
            let adjusted = exponent + length - 1;
            if exponent <= 0 && adjusted >= -6 {
                if exponent == 0 {
                    return format!("{sign}{coefficient}");
                }
                let point = length + exponent;
                if point > 0 {
                    let (whole, fraction) =
                        coefficient.split_at(usize::try_from(point).expect("within"));
                    format!("{sign}{whole}.{fraction}")
                } else {
                    let zeros = "0".repeat(usize::try_from(-point).expect("not negative"));
                    format!("{sign}0.{zeros}{coefficient}")
                }
            } else {
                let (first, rest) = coefficient.split_at(1);
                let point = if rest.is_empty() { "" } else { "." };
                let mark = if adjusted < 0 { "-" } else { "+" };
                format!("{sign}{first}{point}{rest}E{mark}{}", adjusted.abs())
            }
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Verifies: REQ-JQ-5. Technique: property, numbers by JSON's
            /// grammar no double holds, of up to 60 digits and exponents
            /// of up to five. Oracle: specification, the General Decimal
            /// Arithmetic's to-scientific-string (`.` of any number jq
            /// keeps as written gives that form; the coefficient is the
            /// digits written but the zeros before them, the exponent the
            /// written one less the fraction's digits).
            #[test]
            fn a_number_as_written_shows_in_jq_s_form(
                negative in any::<bool>(),
                whole in "[1-9][0-9]{20,40}",
                fraction in "[0-9]{0,20}",
                exponent in -99_999_i64..99_999,
            ) {
                let sign = if negative { "-" } else { "" };
                let point = if fraction.is_empty() { "" } else { "." };
                let text = format!("{sign}{whole}{point}{fraction}e{exponent}");
                let number = Number::written(&text);
                let coefficient = format!("{whole}{fraction}");
                let scale = exponent - i64::try_from(fraction.len()).expect("short");
                prop_assert_eq!(number.to_string(), scientific(negative, &coefficient, scale));
            }

            /// Verifies: REQ-JQ-6, REQ-JQ-5. Technique: property, numbers
            /// as written among integers and doubles about 2^64. Oracle:
            /// invariant (a total order: antisymmetric, transitive, a sort
            /// by it sorted, as Rust's sort needs not to panic; equal
            /// numbers hash alike).
            #[test]
            fn the_order_with_numbers_as_written_is_total(
                numbers in proptest::collection::vec(about_two_to_the_64(), 3..40),
            ) {
                for left in &numbers {
                    for right in &numbers {
                        prop_assert_eq!(left.cmp(right), right.cmp(left).reverse());
                        if left == right {
                            prop_assert_eq!(hash(left), hash(right));
                        }
                        for third in &numbers {
                            if left <= right && right <= third {
                                prop_assert!(left <= third, "{left:?} {right:?} {third:?}");
                            }
                        }
                    }
                }
                let mut sorted = numbers.clone();
                sorted.sort();
                prop_assert!(sorted.is_sorted());
            }
        }

        /// A number about 2^64, about the largest double, or about 1, of
        /// each kind.
        fn about_two_to_the_64() -> impl Strategy<Value = Number> {
            prop::sample::select(vec![
                Number::written("18446744073709551615"),
                Number::written("18446744073709551616"),
                Number::written("18446744073709551617"),
                Number::written("18446744073709551616.5"),
                Number::Double(18_446_744_073_709_551_616.0),
                Number::Double(18_446_744_073_709_555_712.0),
                Number::Integer(isize::MAX),
                Number::written("1e400"),
                Number::written("-1e400"),
                Number::Double(f64::MAX),
                Number::Double(f64::INFINITY),
                Number::Double(f64::NEG_INFINITY),
                Number::written("1.000000000000000000001"),
                Number::Double(1.0),
                Number::Integer(1),
                Number::written("1e-400"),
                Number::Double(0.0),
                Number::Double(-0.0),
                Number::written("-9223372036854775809"),
                Number::Integer(isize::MIN),
                Number::Double(f64::NAN),
            ])
        }
    }
}
