// SPDX-License-Identifier: Apache-2.0

//! The values of the model's conditions and possible values, read against
//! a value of the file: three-valued logic (true, false, unknown) as
//! Kleene's, by which an expression is unknown only where an unknown part
//! could make it either; the comparisons of the model's grammar; and the
//! form of a date (ISO 32000-2 section 7.9.4).

use std::cmp::Ordering;

use super::table::{Comparison, Value};
use crate::object::{Name, Object, Real, String};

/// The conjunction of `values`: false where one is, true where all are,
/// else unknown.
pub(super) fn all(values: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let mut known = true;
    for value in values {
        match value {
            Some(false) => return Some(false),
            Some(true) => {}
            None => known = false,
        }
    }
    known.then_some(true)
}

/// The disjunction of `values`: true where one is, false where all are,
/// else unknown.
pub(super) fn any(values: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    all(values.map(|value| value.map(|value| !value))).map(|value| !value)
}

/// The number `object` is, where it is one.
#[expect(
    clippy::cast_precision_loss,
    reason = "an integer past 2^53 compares as its nearest double, as a reader of PDF takes it"
)]
pub(super) fn number(object: &Object) -> Option<f64> {
    match object {
        Object::Integer(integer) => Some(*integer as f64),
        Object::Real(real) => Some(real.get()),
        _ => None,
    }
}

/// How `found` compares with the model's `value`: numbers by their order,
/// names, strings, booleans and null by their equality alone; unknown
/// where the kinds differ, or an order is asked of what has none.
pub(super) fn compare(found: &Object, comparison: Comparison, value: Value) -> Option<bool> {
    let ordering = match value {
        Value::Integer(_) | Value::Real(_) => {
            number(found)?.partial_cmp(&number(&object_of(value)?)?)?
        }
        _ => {
            let equal = equal(found, value)?;
            return match comparison {
                Comparison::Equal => Some(equal),
                Comparison::Unequal => Some(!equal),
                Comparison::LessOrEqual | Comparison::GreaterOrEqual => None,
            };
        }
    };
    Some(match comparison {
        Comparison::Equal => ordering == Ordering::Equal,
        Comparison::Unequal => ordering != Ordering::Equal,
        Comparison::LessOrEqual => ordering != Ordering::Greater,
        Comparison::GreaterOrEqual => ordering != Ordering::Less,
    })
}

/// Whether `found` equals the model's `value`, which is no number; the
/// wildcard equals anything. Unknown where their kinds differ.
fn equal(found: &Object, value: Value) -> Option<bool> {
    match (found, value) {
        (_, Value::Any) => Some(true),
        (Object::Name(name), Value::Name(text)) => Some(name.as_bytes() == text.as_bytes()),
        (Object::String(string), Value::String(text)) => Some(string.as_bytes() == text.as_bytes()),
        (Object::Boolean(one), Value::Boolean(two)) => Some(*one == two),
        _ => None,
    }
}

/// Whether `found` is the model's `value`.
pub(super) fn admits(value: Value, found: &Object) -> bool {
    compare(found, Comparison::Equal, value) == Some(true)
}

/// Whether `found` is the model's `value`, or an array with an element
/// that is (`fn:Contains`).
pub(super) fn contains(found: &Object, value: Value) -> bool {
    match found {
        Object::Array(items) => items.iter().any(|item| admits(value, item)),
        _ => admits(value, found),
    }
}

/// The object the model's `value` is, where it is one: the wildcard is
/// none.
pub(super) fn object_of(value: Value) -> Option<Object> {
    match value {
        Value::Name(text) => Some(Object::Name(Name::new(text.as_bytes()))),
        Value::String(text) => Some(Object::String(String::new(text.as_bytes()))),
        Value::Integer(integer) => Some(Object::Integer(integer)),
        Value::Real(real) => Real::new(real).map(Object::Real),
        Value::Boolean(boolean) => Some(Object::Boolean(boolean)),
        Value::Any => None,
    }
}

/// Whether `bytes` are a date of section 7.9.4: `D:` and the year, then
/// the month, the day, the hour, the minute and the second, each present
/// only where those before it are, each in its range; after the minute
/// or the second, the relation to UT (`Z`, `+` or `-`) and what may follow
/// it, as the standard's own example `D:199812231952-08'00` writes it.
pub(super) fn date(bytes: &[u8]) -> bool {
    /// The ranges of the month, the day, the hour, the minute, the second.
    const FIELDS: [(u8, u8); 5] = [(1, 12), (1, 31), (0, 23), (0, 59), (0, 59)];
    let rest = bytes.strip_prefix(b"D:").unwrap_or_default();
    let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
    let (fields, after) = rest.split_at(digits);
    let in_range = fields
        .get(4..)
        .unwrap_or_default()
        .chunks(2)
        .zip(FIELDS)
        .all(|(field, (low, high))| {
            two_digits(field).is_some_and(|value| (low..=high).contains(&value))
        });
    let shaped = bytes.starts_with(b"D:") && (4..=14).contains(&digits) && digits % 2 == 0;
    shaped
        && in_range
        && match after {
            [] => true,
            [b'Z' | b'+' | b'-', offset @ ..] => digits >= 12 && relation(offset),
            _ => false,
        }
}

/// Whether `offset` is what may follow the relation to UT: nothing, or
/// its hours, then an apostrophe, its minutes and an apostrophe, each
/// optional where nothing follows it.
fn relation(offset: &[u8]) -> bool {
    let (hours, rest) = offset.split_at(offset.len().min(2));
    let minutes = match rest {
        [] | [b'\''] => true,
        [b'\'', three, four] | [b'\'', three, four, b'\''] => {
            two_digits(&[*three, *four]).is_some_and(|value| value <= 59)
        }
        _ => false,
    };
    offset.is_empty() || (two_digits(hours).is_some_and(|value| value <= 23) && minutes)
}

/// The value of two ASCII digits.
fn two_digits(field: &[u8]) -> Option<u8> {
    match field {
        [one @ b'0'..=b'9', two @ b'0'..=b'9'] => Some((one - b'0') * 10 + (two - b'0')),
        _ => None,
    }
}
