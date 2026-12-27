// SPDX-License-Identifier: Apache-2.0

//! RFC 9535's equality of two values and order of two numbers (section
//! 2.3.5.2.2): numbers by their mathematical value, whether a document
//! holds them as integers or as floating point, arrays element by element,
//! objects member by member.

use std::cmp::Ordering;

use atomos_json::Value;

use crate::work::{Exceeded, Work};

/// A number, as a document holds it or a query writes it: an integer
/// exactly, any other number as the nearest double.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Number {
    /// An integer, exactly; `i128` holds every integer of `i64` and `u64`.
    Integer(i128),
    /// Any other number: a fraction, an exponent, or an integer too large
    /// for an `i128`, as the nearest double -- an infinity for a literal
    /// beyond the doubles.
    Float(f64),
}

impl Number {
    /// The number a JSON value holds.
    pub(crate) fn of(number: &atomos_json::Number) -> Self {
        if let Some(integer) = number.as_i64() {
            Self::Integer(i128::from(integer))
        } else if let Some(integer) = number.as_u64() {
            Self::Integer(i128::from(integer))
        } else {
            Self::Float(number.as_f64().unwrap_or_default())
        }
    }

    /// How `self` and `other` are ordered by their mathematical values.
    pub(crate) fn order(self, other: Self) -> Ordering {
        match (self, other) {
            (Self::Integer(left), Self::Integer(right)) => left.cmp(&right),
            (Self::Integer(left), Self::Float(right)) => integer_against_float(left, right),
            (Self::Float(left), Self::Integer(right)) => {
                integer_against_float(right, left).reverse()
            }
            (Self::Float(left), Self::Float(right)) => float_against_float(left, right),
        }
    }
}

/// How the integer `integer` and the double `float` are ordered by their
/// mathematical values, exactly: the double's integer part is compared as
/// an integer, and its fraction decides a tie.
fn integer_against_float(integer: i128, float: f64) -> Ordering {
    // 2^127, the first double past every `i128`.
    const BEYOND: f64 = 170_141_183_460_469_231_731_687_303_715_884_105_728.0;
    if float >= BEYOND {
        return Ordering::Less;
    }
    if float < -BEYOND {
        return Ordering::Greater;
    }
    let whole = float.trunc();
    // Within (-2^127, 2^127) a double's integer part is an `i128` exactly.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the integer part of a double within the range of i128 converts exactly"
    )]
    let part = whole as i128;
    integer
        .cmp(&part)
        .then_with(|| float_against_float(whole, float))
}

/// How two doubles are ordered; `-0.0` and `0.0` are one number.
fn float_against_float(left: f64, right: f64) -> Ordering {
    if left < right {
        Ordering::Less
    } else if left > right {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

/// Whether `a` and `b` are equal as RFC 9535 compares two values (section
/// 2.3.5.2.2): numbers by their mathematical value -- `1`, `1.0` and `1e0`
/// are equal, and an integer beyond a double's precision is not equal to
/// the double nearest it --, strings, booleans and null as themselves,
/// arrays of the same length whose elements are equal in order, and
/// objects with the same names whose values are equal.
///
/// The comparison walks both values with a stack of its own, so a value
/// nested however deeply is compared without a recursion.
#[must_use]
pub fn equal(a: &Value, b: &Value) -> bool {
    equal_within(a, b, &mut Work::unbounded()).is_ok_and(|equal| equal)
}

/// Whether `a` and `b` are equal, each pair of values compared a unit of
/// `work`, and each byte of the shorter of two strings, and of a member's
/// name looked up, one more.
pub(crate) fn equal_within(a: &Value, b: &Value, work: &mut Work) -> Result<bool, Exceeded> {
    let mut pairs = vec![(a, b)];
    while let Some((left, right)) = pairs.pop() {
        work.spend(1)?;
        match (left, right) {
            (Value::Null, Value::Null) => {}
            (Value::Bool(left), Value::Bool(right)) if left == right => {}
            (Value::Number(left), Value::Number(right))
                if Number::of(left).order(Number::of(right)) == Ordering::Equal => {}
            (Value::String(left), Value::String(right)) => {
                work.spend_count(left.len().min(right.len()))?;
                if left != right {
                    return Ok(false);
                }
            }
            (Value::Array(left), Value::Array(right)) if left.len() == right.len() => {
                pairs.extend(left.iter().zip(right));
            }
            (Value::Object(left), Value::Object(right)) if left.len() == right.len() => {
                for (name, value) in left {
                    work.spend_count(name.len())?;
                    let Some(other) = right.get(name) else {
                        return Ok(false);
                    };
                    pairs.push((value, other));
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use super::Number;

    /// Boundary value of the exact comparison of an integer and a double,
    /// against the doubles' own arithmetic: 2^53 + 1 is no double, so it is
    /// larger than the double 2^53 though a conversion would make them
    /// equal; a fraction decides a tie of integer parts; and the infinities
    /// a literal beyond the doubles becomes lie beyond every integer.
    #[test]
    fn an_integer_and_a_double_are_ordered_exactly() {
        let large = Number::Integer((1 << 53) + 1);
        let double = Number::Float(9_007_199_254_740_992.0);
        assert_eq!(large.order(double), Ordering::Greater);
        assert_eq!(double.order(large), Ordering::Less);
        assert_eq!(Number::Integer(1).order(Number::Float(1.5)), Ordering::Less);
        assert_eq!(
            Number::Integer(2).order(Number::Float(1.5)),
            Ordering::Greater
        );
        assert_eq!(
            Number::Integer(-1).order(Number::Float(-1.5)),
            Ordering::Greater
        );
        assert_eq!(
            Number::Integer(0).order(Number::Float(-0.0)),
            Ordering::Equal
        );
        assert_eq!(
            Number::Integer(i128::MAX).order(Number::Float(f64::INFINITY)),
            Ordering::Less
        );
        assert_eq!(
            Number::Integer(i128::MIN).order(Number::Float(f64::NEG_INFINITY)),
            Ordering::Greater
        );
        assert_eq!(
            Number::Float(0.5).order(Number::Float(0.25)),
            Ordering::Greater
        );
    }
}
