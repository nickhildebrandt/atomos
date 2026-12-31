// SPDX-License-Identifier: Apache-2.0
//
// From jaq-json 2.0.3's `src/funs.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-json`: `src/funs.rs`; no `tobytes`.
//!
//! The filters jq's values give natively: `fromjson`, `tojson`, `length`,
//! `contains`, `has`, `indices` and `bsearch`.

use std::rc::Rc;

use atomos_json::Deserializer;

use crate::language::box_iter::BoxIter;
use crate::language::native::{Filter, bome, unary, v};
use crate::language::{DataT, Exn, RunPtr};
use crate::value::{Error, Value, ValueExceptional, ValueResult};

impl Value {
    /// 0 for `null`, a number's magnitude, a string's count of characters,
    /// an array's of elements, an object's of members; an error for a
    /// boolean.
    fn length(&self) -> ValueResult {
        match self {
            Self::Null => Ok(Self::from(0_usize)),
            Self::Number(number) => Ok(Self::Number(number.magnitude())),
            Self::String(text) => Ok(Self::from(text.chars().count())),
            Self::Array(array) => Ok(Self::from(array.len())),
            Self::Object(object) => Ok(Self::from(object.len())),
            Self::Bool(_) => Err(Error::str(format_args!("{self} has no length"))),
        }
    }

    /// Where `part` stands in `self`, every match, overlapping ones too: a
    /// string's places counted in characters, an array's in elements.
    fn indices<'a>(
        &'a self,
        part: &'a Self,
    ) -> Result<Box<dyn Iterator<Item = usize> + 'a>, Error> {
        match (self, part) {
            (Self::String(_), Self::String(part)) if part.is_empty() => {
                Ok(Box::new(std::iter::empty()))
            }
            (Self::String(whole), Self::String(part)) => Ok(Box::new(
                whole
                    .char_indices()
                    .enumerate()
                    .filter(|(_, (start, _))| whole[*start..].starts_with(&**part))
                    .map(|(place, _)| place),
            )),
            (Self::Array(_), Self::Array(part)) if part.is_empty() => {
                Ok(Box::new(std::iter::empty()))
            }
            (Self::Array(whole), Self::Array(part)) => Ok(Box::new(
                whole
                    .windows(part.len())
                    .enumerate()
                    .filter(|(_, window)| *window == part.as_slice())
                    .map(|(place, _)| place),
            )),
            (Self::Array(whole), part) => Ok(Box::new(
                whole
                    .iter()
                    .enumerate()
                    .filter(move |(_, element)| *element == part)
                    .map(|(place, _)| place),
            )),
            (whole, part) => Err(Error::index(whole.clone(), part.clone())),
        }
    }

    /// Whether `self` contains `other`: a string a substring of it, every
    /// element of an array contained in some element of it, every member
    /// of an object contained in its member of that name; else equal.
    fn contains(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::String(whole), Self::String(part)) => whole.contains(&**part),
            (Self::Array(whole), Self::Array(parts)) => parts
                .iter()
                .all(|part| whole.iter().any(|element| element.contains(part))),
            (Self::Object(whole), Self::Object(parts)) => parts
                .iter()
                .all(|(name, part)| whole.get(name).is_some_and(|member| member.contains(part))),
            _ => self == other,
        }
    }

    /// The text it is, else the error that it is none.
    fn as_text(&self) -> Result<&Rc<str>, Error> {
        match self {
            Self::String(text) => Ok(text),
            _ => Err(Error::typ(self.clone(), "string")),
        }
    }
}

/// Every JSON text of `text`, one after another, as values, and the
/// error that ends them where one is not JSON.
fn read_all(text: &str) -> Vec<ValueResult> {
    Deserializer::from_slice(text.as_bytes())
        .numbers_as_written()
        .into_stream::<Value>()
        .map(|read| read.map_err(|error| unreadable(text, &error)))
        .collect()
}

/// The error of a text `fromjson` cannot read.
fn unreadable(text: &str, error: &atomos_json::Error) -> Error {
    Error::str(format_args!(
        "cannot parse {} as JSON: {error}",
        Value::from(text)
    ))
}

/// The filters the values give natively.
pub(crate) fn natives<D: for<'a> DataT<V<'a> = Value>>() -> Box<[Filter<RunPtr<D>>]> {
    Box::new([
        ("fromjson", v(0), |cv| {
            let values: BoxIter<'_, ValueExceptional<'_>> = match cv.1.as_text() {
                Ok(text) => Box::new(
                    read_all(text)
                        .into_iter()
                        .map(|value| value.map_err(Exn::from)),
                ),
                Err(error) => Box::new(std::iter::once(Err(Exn::from(error)))),
            };
            values
        }),
        ("tojson", v(0), |cv| bome(Ok(Value::from(cv.1.to_json())))),
        ("length", v(0), |cv| bome(cv.1.length())),
        ("contains", v(1), |cv| {
            unary(cv, |whole, part| Ok(Value::from(whole.contains(&part))))
        }),
        ("has", v(1), |cv| {
            unary(cv, |value, index| {
                value
                    .index_of(&index)
                    .map(|found| Value::from(found.is_some()))
            })
        }),
        ("indices", v(1), |cv| {
            unary(cv, |whole, part| {
                whole
                    .indices(&part)
                    .map(|places| places.map(Value::from).collect())
            })
        }),
        ("bsearch", v(1), |cv| {
            unary(cv, |array, target| {
                array.as_array().map(|array| {
                    Value::from(match array.binary_search(&target) {
                        Ok(place) => place.cast_signed(),
                        Err(place) => -1 - place.cast_signed(),
                    })
                })
            })
        }),
    ])
}
