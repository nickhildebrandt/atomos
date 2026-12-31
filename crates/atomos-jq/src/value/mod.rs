// SPDX-License-Identifier: Apache-2.0
//
// From jaq-json 2.0.3's `src/lib.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-json`: `src/defs.jq`, `src/lib.rs`; no byte strings and no keys
//! but strings; its definitions compiled in from `data/value.jq`.
//!
//! jq's values: JSON's six kinds, each shared by reference where it holds
//! others, so that a filter passes a value on without copying it.
//!
//! A value is read from and written to JSON by atomos-json, atomos's one
//! reader and writer of JSON ([`serde`](self::serde)): no reader of its own.
//! An object keeps its members in the order they were made -- read, or
//! built by a filter -- as jq's do. Strings are text, always valid UTF-8,
//! as jq's are; jaq's byte strings and objects with keys other than strings
//! are not taken.

mod map;
mod natives;
mod number;
pub(crate) mod serde;

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::{Add, Div, Mul, Neg, Rem, Sub};
use std::rc::Rc;

use crate::language::box_iter::{BoxIter, box_once};
use crate::language::load::parse::Def;
use crate::language::path::Opt;
use crate::language::{Exn, ops, val};

pub(crate) use map::Map;
pub(crate) use natives::natives;
pub(crate) use number::{Index, Number};

/// A value of jq's.
#[derive(Debug, Clone, Default)]
pub(crate) enum Value {
    /// `null`.
    #[default]
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number.
    Number(Number),
    /// A string: text.
    String(Rc<str>),
    /// An array.
    Array(Rc<Vec<Value>>),
    /// An object, its members in the order they were made.
    Object(Rc<Map>),
}

/// An error a filter raises over values.
pub(crate) type Error = crate::language::Error<Value>;
/// A value, or the error that came instead.
pub(crate) type ValueResult = crate::language::ValR<Value>;
/// A value, or the exception that came instead.
pub(crate) type ValueExceptional<'a> = crate::language::ValX<'a, Value>;

/// The kinds a value was asked to be, as an error names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `[] | .["a"]`, `limit("a"; 0)`, `range(0; "a")`.
    Integer,
    /// `-"a"`.
    Number,
    /// `0 | fromjson`, `0 | explode`.
    String,
    /// `0 | sort`, `[] | .[0:] = 0`.
    Array,
    /// `0 | .[]`, `0 | keys`: an array or an object.
    Iterable,
    /// `{}[0:1]`: an array or a string.
    Rangeable,
}

impl Kind {
    /// The kind as an error names it.
    const fn word(self) -> &'static str {
        match self {
            Self::Integer => "integer",
            Self::Number => "number",
            Self::String => "string",
            Self::Array => "array",
            Self::Iterable => "iterable (array or object)",
            Self::Rangeable => "rangeable (array or string)",
        }
    }
}

/// The definitions of jq's values: conversions, `transpose`, `in`,
/// `inside`, `index`, `rindex` and `@json`.
pub(crate) fn defs() -> impl Iterator<Item = Def<&'static str>> {
    crate::language::load::read(include_str!("../../data/value.jq"), |parser| parser.defs())
        .into_iter()
        .flatten()
}

/// What an `Rc` holds, taken out where nothing else holds it, else copied.
fn owned<T: Clone>(shared: Rc<T>) -> T {
    Rc::unwrap_or_clone(shared)
}

impl crate::language::ValT for Value {
    fn from_num(text: &str) -> ValueResult {
        Ok(Self::Number(Number::read(text)))
    }

    fn from_map<I: IntoIterator<Item = (Self, Self)>>(members: I) -> ValueResult {
        members
            .into_iter()
            .map(|(name, value)| match name {
                Self::String(name) => Ok((name, value)),
                name => Err(Error::typ(name, Kind::String.word())),
            })
            .collect::<Result<Map, Error>>()
            .map(Self::object)
    }

    fn key_values(self) -> BoxIter<'static, Result<(Self, Self), Error>> {
        match self {
            Self::Array(array) => Box::new(
                owned(array)
                    .into_iter()
                    .enumerate()
                    .map(|(index, value)| Ok((Self::from(index), value))),
            ),
            Self::Object(object) => Box::new(
                owned(object)
                    .into_iter()
                    .map(|(name, value)| Ok((Self::String(name), value))),
            ),
            other => box_once(Err(Error::typ(other, Kind::Iterable.word()))),
        }
    }

    fn values(self) -> Box<dyn Iterator<Item = ValueResult>> {
        match self {
            Self::Array(array) => Box::new(owned(array).into_iter().map(Ok)),
            Self::Object(object) => Box::new(owned(object).into_values().map(Ok)),
            other => box_once(Err(Error::typ(other, Kind::Iterable.word()))),
        }
    }

    fn index(self, index: &Self) -> ValueResult {
        self.index_of(index).map(Option::unwrap_or_default)
    }

    fn range(self, range: val::Range<&Self>) -> ValueResult {
        match self {
            Self::String(text) => {
                let range = Self::index_range(range)?;
                let (skip, take) = skip_take_characters(range, &text);
                Ok(Self::from(&text[skip..skip + take]))
            }
            Self::Array(array) => {
                let range = Self::index_range(range)?;
                let (skip, take) = skip_take(range, array.len());
                Ok(array.iter().skip(skip).take(take).cloned().collect())
            }
            other => Err(Error::typ(other, Kind::Rangeable.word())),
        }
    }

    fn map_values<'a, I: Iterator<Item = ValueExceptional<'a>>>(
        self,
        opt: Opt,
        update: impl Fn(Self) -> I,
    ) -> ValueExceptional<'a> {
        match self {
            Self::Array(array) => {
                let updated = owned(array).into_iter().flat_map(update);
                Ok(updated.collect::<Result<_, _>>()?)
            }
            Self::Object(object) => {
                let updated = owned(object).into_iter().filter_map(|(name, value)| {
                    update(value).next().map(|value| Ok((name, value?)))
                });
                Ok(Self::object(updated.collect::<Result<_, Exn<_>>>()?))
            }
            other => opt.fail(other, |other| {
                Exn::from(Error::typ(other, Kind::Iterable.word()))
            }),
        }
    }

    fn map_index<'a, I: Iterator<Item = ValueExceptional<'a>>>(
        mut self,
        index: &Self,
        opt: Opt,
        update: impl Fn(Self) -> I,
    ) -> ValueExceptional<'a> {
        if let (Self::String(_) | Self::Array(_), Self::Object(bounds)) = (&self, index) {
            let range = bounds.get("start")..bounds.get("end");
            return self.map_range(range, opt, update);
        }
        // As jq does, an update of `null` at a name makes an object of it,
        // and at a place an array.
        match (&self, index) {
            (Self::Null, Self::String(_)) => self = Self::Object(Rc::default()),
            (Self::Null, Self::Number(_)) => self = Self::Array(Rc::default()),
            _ => {}
        }
        match self {
            Self::Object(ref mut object) => {
                let Self::String(name) = index else {
                    return opt.fail(self, |object| {
                        Exn::from(Error::index(object, index.clone()))
                    });
                };
                let object = Rc::make_mut(object);
                let value = object.get_mut(name).map(std::mem::take);
                let present = value.is_some();
                match update(value.unwrap_or_default()).next().transpose()? {
                    Some(updated) => {
                        object.insert(Rc::clone(name), updated);
                    }
                    // jq keeps the order of the members left.
                    None if present => {
                        object.remove(name);
                    }
                    None => {}
                }
                Ok(self)
            }
            Self::Array(ref mut array) => {
                let length = array.len();
                let place = index.as_index().and_then(|place| {
                    place
                        .wrap(length)
                        .filter(|place| *place <= MOST_PLACE)
                        .ok_or_else(|| out_of_bounds(index))
                });
                let place = match place {
                    Ok(place) => place,
                    Err(error) => return opt.fail(self, |_| Exn::from(error)),
                };
                let array = Rc::make_mut(array);
                match array.get_mut(place) {
                    // The place is inside the array.
                    Some(slot) => {
                        let value = std::mem::take(slot);
                        match update(value).next().transpose()? {
                            Some(updated) => *slot = updated,
                            None => {
                                array.remove(place);
                            }
                        }
                    }
                    // As jq does, an update past the end fills the places
                    // before it with `null`.
                    None => {
                        if let Some(updated) = update(Self::Null).next().transpose()? {
                            array.resize(place, Self::Null);
                            array.push(updated);
                        }
                    }
                }
                Ok(self)
            }
            other => opt.fail(other, |other| {
                Exn::from(Error::typ(other, Kind::Iterable.word()))
            }),
        }
    }

    fn map_range<'a, I: Iterator<Item = ValueExceptional<'a>>>(
        mut self,
        range: val::Range<&Self>,
        opt: Opt,
        update: impl Fn(Self) -> I,
    ) -> ValueExceptional<'a> {
        // An update of `null`'s slice makes an array, as jq's does.
        if let Self::Null = self {
            self = Self::Array(Rc::default());
        }
        match self {
            Self::Array(ref mut array) => {
                let (skip, take) = match Self::index_range(range) {
                    Ok(range) => skip_take(range, array.len()),
                    Err(error) => return opt.fail(self, |_| Exn::from(error)),
                };
                let slice = array.iter().skip(skip).take(take).cloned().collect();
                let replacement = update(slice)
                    .map(|updated| updated?.into_array().map_err(Exn::from))
                    .next()
                    .transpose()?
                    .unwrap_or_default();
                Rc::make_mut(array).splice(skip..skip + take, owned(replacement));
                Ok(self)
            }
            Self::String(ref text) => {
                let (skip, take) = match Self::index_range(range) {
                    Ok(range) => skip_take_characters(range, text),
                    Err(error) => return opt.fail(self, |_| Exn::from(error)),
                };
                let slice = Self::from(&text[skip..skip + take]);
                let replacement = update(slice)
                    .map(|updated| updated?.into_text().map_err(Exn::from))
                    .next()
                    .transpose()?
                    .unwrap_or_default();
                let mut spliced = String::with_capacity(text.len() + replacement.len());
                spliced.push_str(&text[..skip]);
                spliced.push_str(&replacement);
                spliced.push_str(&text[skip + take..]);
                Ok(Self::from(spliced))
            }
            other => opt.fail(other, |other| {
                Exn::from(Error::typ(other, Kind::Array.word()))
            }),
        }
    }

    fn as_bool(&self) -> bool {
        !matches!(self, Self::Null | Self::Bool(false))
    }

    fn into_string(self) -> Self {
        match self {
            Self::String(_) => self,
            other => Self::from(other.to_json()),
        }
    }
}

impl crate::library::ValT for Value {
    fn into_seq<S: FromIterator<Self>>(self) -> Result<S, Self> {
        match self {
            Self::Array(array) => Ok(owned(array).into_iter().collect()),
            other => Err(other),
        }
    }

    fn is_int(&self) -> bool {
        matches!(self, Self::Number(number) if number.is_integer())
    }

    fn as_isize(&self) -> Option<isize> {
        match self {
            Self::Number(number) => number.as_integer(),
            _ => None,
        }
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(number) => Some(number.as_double()),
            _ => None,
        }
    }

    fn is_utf8_str(&self) -> bool {
        matches!(self, Self::String(_))
    }

    fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::String(text) => Some(text.as_bytes()),
            _ => None,
        }
    }

    fn as_sub_str(&self, part: &[u8]) -> Self {
        Self::from(String::from_utf8_lossy(part).into_owned())
    }

    fn from_utf8_bytes(bytes: impl AsRef<[u8]> + Send + 'static) -> Self {
        Self::from(String::from_utf8_lossy(bytes.as_ref()).into_owned())
    }
}

/// How many elements of something `length` long a range skips, and how
/// many it takes after them.
fn skip_take(range: val::Range<Index>, length: usize) -> (usize, usize) {
    let from = bound(range.start, length, 0);
    let upto = bound(range.end, length, length);
    (from, upto.saturating_sub(from))
}

/// How many bytes of `text` a range of characters skips, and how many it
/// takes after them: always at the boundaries of characters.
fn skip_take_characters(range: val::Range<Index>, text: &str) -> (usize, usize) {
    let byte = |Index(forward, magnitude): Index| {
        let mut starts = text.char_indices().map(|(start, _)| start);
        if forward {
            starts.nth(magnitude).unwrap_or(text.len())
        } else {
            // A negative index is at least 1 from the end.
            magnitude
                .checked_sub(1)
                .and_then(|back| starts.nth_back(back))
                .unwrap_or(0)
        }
    };
    let from = range.start.map_or(0, byte);
    let upto = range.end.map_or(text.len(), byte);
    (from, upto.saturating_sub(from))
}

/// A range's bound counted from the start and held between 0 and
/// `length`, or `default` where there is none.
fn bound(index: Option<Index>, length: usize, default: usize) -> usize {
    index.map_or(default, |index| index.wrap(length).unwrap_or(0).min(length))
}

/// An index counted from the start, where it falls within `length`.
fn within(index: Index, length: usize) -> Option<usize> {
    index.wrap(length).filter(|place| *place < length)
}

/// The last place an update may fill an array to: jq's bound
/// (`jv_array_set` refuses an index past 536,870,911 as too large), so
/// that `.[1e9] = 1` is refused. An update up to it still asks for as much
/// memory as jq's does, some 13 GB at the bound itself: the bound keeps
/// jq's answers, it does not keep the memory.
const MOST_PLACE: usize = 536_870_911;

/// The error of an index outside an array.
fn out_of_bounds(index: &Value) -> Error {
    Error::str(format_args!("index {index} out of bounds"))
}

impl Value {
    /// An object of `members`.
    pub(crate) fn object(members: Map) -> Self {
        Self::Object(Rc::new(members))
    }

    /// The number it is, if it is one.
    const fn as_number(&self) -> Option<&Number> {
        match self {
            Self::Number(number) => Some(number),
            _ => None,
        }
    }

    /// The integer it is, as an [`Index`], else the error that it is none.
    fn as_index(&self) -> Result<Index, Error> {
        self.as_number()
            .and_then(Number::as_index)
            .ok_or_else(|| Error::typ(self.clone(), Kind::Integer.word()))
    }

    /// The text it is, else the error that it is none.
    fn into_text(self) -> Result<Rc<str>, Error> {
        match self {
            Self::String(text) => Ok(text),
            other => Err(Error::typ(other, Kind::String.word())),
        }
    }

    /// The array it is, else the error that it is none.
    fn into_array(self) -> Result<Rc<Vec<Self>>, Error> {
        match self {
            Self::Array(array) => Ok(array),
            other => Err(Error::typ(other, Kind::Array.word())),
        }
    }

    /// The array it is, else the error that it is none.
    fn as_array(&self) -> Result<&Rc<Vec<Self>>, Error> {
        match self {
            Self::Array(array) => Ok(array),
            _ => Err(Error::typ(self.clone(), Kind::Array.word())),
        }
    }

    /// A range of values as indices; `null` is no bound.
    fn index_range(range: val::Range<&Self>) -> Result<val::Range<Index>, Error> {
        let bound = |bound: Option<&Self>, index: fn(&Number) -> Option<Index>| {
            bound
                .filter(|bound| !matches!(bound, Self::Null))
                .map(|bound| {
                    bound
                        .as_number()
                        .and_then(index)
                        .ok_or_else(|| Error::typ(bound.clone(), Kind::Integer.word()))
                })
                .transpose()
        };
        Ok(bound(range.start, Number::as_index)?..bound(range.end, Number::as_end_index)?)
    }

    /// The value as compact JSON, as atomos-json writes it.
    pub(crate) fn to_json(&self) -> String {
        serde::compact(self)
    }

    /// The value at `index`: `None` where there is nothing.
    fn index_of(self, index: &Self) -> Result<Option<Self>, Error> {
        Ok(match (self, index) {
            (Self::Null, _) => None,
            (Self::Array(array), Self::Number(_)) => index
                .as_index()
                .ok()
                .and_then(|place| within(place, array.len()))
                .and_then(|place| array.get(place).cloned()),
            (Self::Array(_), Self::Array(part)) if part.is_empty() => {
                Some(Self::Array(Rc::default()))
            }
            (Self::Array(whole), Self::Array(part)) => Some(
                whole
                    .windows(part.len())
                    .enumerate()
                    .filter(|(_, window)| *window == part.as_slice())
                    .map(|(place, _)| Self::from(place))
                    .collect(),
            ),
            (Self::Object(object), Self::String(name)) => object.get(name).cloned(),
            (value @ (Self::String(_) | Self::Array(_)), Self::Object(bounds)) => {
                let start = bounds.get("start");
                let end = bounds.get("end");
                return crate::language::ValT::range(value, start..end).map(Some);
            }
            (value, _) => return Err(Error::index(value, index.clone())),
        })
    }
}

impl From<bool> for Value {
    fn from(boolean: bool) -> Self {
        Self::Bool(boolean)
    }
}

impl From<isize> for Value {
    fn from(integer: isize) -> Self {
        Self::Number(Number::Integer(integer))
    }
}

impl From<usize> for Value {
    fn from(integer: usize) -> Self {
        Self::Number(Number::from(integer))
    }
}

impl From<f64> for Value {
    fn from(double: f64) -> Self {
        Self::Number(Number::Double(double))
    }
}

impl From<String> for Value {
    fn from(text: String) -> Self {
        Self::String(Rc::from(text))
    }
}

impl From<&str> for Value {
    fn from(text: &str) -> Self {
        Self::String(Rc::from(text))
    }
}

impl From<val::Range<Value>> for Value {
    fn from(range: val::Range<Value>) -> Self {
        // As jq does, a bound not given is `null`.
        let members = [("start", range.start), ("end", range.end)];
        Self::object(
            members
                .into_iter()
                .map(|(name, value)| (Rc::from(name), value.unwrap_or_default()))
                .collect(),
        )
    }
}

impl FromIterator<Self> for Value {
    fn from_iter<T: IntoIterator<Item = Self>>(values: T) -> Self {
        Self::Array(Rc::new(values.into_iter().collect()))
    }
}

impl Add for Value {
    type Output = ValueResult;

    fn add(self, other: Self) -> ValueResult {
        match (self, other) {
            // `null` is the neutral element of addition.
            (Self::Null, value) | (value, Self::Null) => Ok(value),
            (Self::Number(left), Self::Number(right)) => Ok(Self::Number(left + right)),
            (Self::String(left), Self::String(right)) => {
                let mut joined = String::with_capacity(left.len() + right.len());
                joined.push_str(&left);
                joined.push_str(&right);
                Ok(Self::from(joined))
            }
            (Self::Array(mut left), Self::Array(right)) => {
                Rc::make_mut(&mut left).extend(right.iter().cloned());
                Ok(Self::Array(left))
            }
            (Self::Object(mut left), Self::Object(right)) => {
                Rc::make_mut(&mut left).extend(
                    right
                        .iter()
                        .map(|(name, value)| (Rc::clone(name), value.clone())),
                );
                Ok(Self::Object(left))
            }
            (left, right) => Err(Error::math(left, ops::Math::Add, right)),
        }
    }
}

impl Sub for Value {
    type Output = ValueResult;

    fn sub(self, other: Self) -> ValueResult {
        match (self, other) {
            (Self::Number(left), Self::Number(right)) => Ok(Self::Number(left - right)),
            (Self::Array(mut left), Self::Array(right)) => {
                let right = right.iter().collect::<BTreeSet<_>>();
                Rc::make_mut(&mut left).retain(|value| !right.contains(value));
                Ok(Self::Array(left))
            }
            (left, right) => Err(Error::math(left, ops::Math::Sub, right)),
        }
    }
}

/// `right` merged into `left`, recursively where both hold an object
/// under one name: jq's `*` of objects.
fn merge(left: &mut Rc<Map>, right: Rc<Map>) {
    let left = Rc::make_mut(left);
    for (name, value) in owned(right) {
        match (left.get_mut(&name), value) {
            (Some(Value::Object(left)), Value::Object(right)) => merge(left, right),
            (Some(left), right) => *left = right,
            (None, right) => {
                left.insert(name, right);
            }
        }
    }
}

impl Mul for Value {
    type Output = ValueResult;

    fn mul(self, other: Self) -> ValueResult {
        match (self, other) {
            (Self::Number(left), Self::Number(right)) => Ok(Self::Number(left * right)),
            (Self::String(text), Self::Number(Number::Integer(times)))
            | (Self::Number(Number::Integer(times)), Self::String(text)) => repeated(&text, times),
            (Self::Object(mut left), Self::Object(right)) => {
                merge(&mut left, right);
                Ok(Self::Object(left))
            }
            (left, right) => Err(Error::math(left, ops::Math::Mul, right)),
        }
    }
}

/// The longest string a repetition makes, in bytes: jq's bound, the
/// largest `int` of C, so that `"ab" * 4611686018427387904` is refused
/// before it asks for memory rather than ending the process.
const MOST_REPEATED: usize = 2_147_483_647;

/// `text` repeated `times` times; `null` where `times` is not above 0, as
/// the jq manual says, and an error where the result would be longer than
/// [`MOST_REPEATED`] bytes.
fn repeated(text: &str, times: isize) -> ValueResult {
    let Ok(times @ 1..) = usize::try_from(times) else {
        return Ok(Value::Null);
    };
    match text.len().checked_mul(times) {
        Some(length) if length <= MOST_REPEATED => Ok(Value::from(text.repeat(times))),
        _ => Err(Error::str(format_args!(
            "a string repeated {times} times is longer than {MOST_REPEATED} bytes"
        ))),
    }
}

/// `text` split at every `separator`; an empty separator splits it into
/// its characters, and an empty text into nothing.
fn split<'a>(text: &'a str, separator: &'a str) -> Box<dyn Iterator<Item = &'a str> + 'a> {
    if text.is_empty() {
        Box::new(std::iter::empty())
    } else if separator.is_empty() {
        Box::new(
            text.char_indices()
                .map(move |(start, character)| &text[start..start + character.len_utf8()]),
        )
    } else {
        Box::new(text.split(separator))
    }
}

impl Div for Value {
    type Output = ValueResult;

    fn div(self, other: Self) -> ValueResult {
        match (self, other) {
            (Self::Number(left), Self::Number(right)) => Ok(Self::Number(left / right)),
            (Self::String(text), Self::String(separator)) => {
                Ok(split(&text, &separator).map(Self::from).collect())
            }
            (left, right) => Err(Error::math(left, ops::Math::Div, right)),
        }
    }
}

impl Rem for Value {
    type Output = ValueResult;

    fn rem(self, other: Self) -> ValueResult {
        match (self, other) {
            (Self::Number(left), Self::Number(right))
                if !(left.is_integer() && right == Number::Integer(0)) =>
            {
                Ok(Self::Number(left % right))
            }
            (left, right) => Err(Error::math(left, ops::Math::Rem, right)),
        }
    }
}

impl Neg for Value {
    type Output = ValueResult;

    fn neg(self) -> ValueResult {
        match self {
            Self::Number(number) => Ok(Self::Number(-number)),
            other => Err(Error::typ(other, Kind::Number.word())),
        }
    }
}

impl PartialOrd for Value {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The place of a value's kind in jq's order: `null`, booleans, numbers,
/// strings, arrays, objects.
const fn rank(value: &Value) -> u8 {
    match value {
        Value::Null => 0,
        Value::Bool(_) => 1,
        Value::Number(_) => 2,
        Value::String(_) => 3,
        Value::Array(_) => 4,
        Value::Object(_) => 5,
    }
}

/// An object's members sorted by their names.
fn sorted(object: &Map) -> Vec<(&Rc<str>, &Value)> {
    let mut members: Vec<_> = object.iter().collect();
    members.sort_by_key(|(name, _)| *name);
    members
}

impl Ord for Value {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Null, Self::Null) => Ordering::Equal,
            (Self::Bool(left), Self::Bool(right)) => left.cmp(right),
            (Self::Number(left), Self::Number(right)) => left.cmp(right),
            (Self::String(left), Self::String(right)) => left.cmp(right),
            (Self::Array(left), Self::Array(right)) => left.cmp(right),
            (Self::Object(left), Self::Object(right)) => {
                // jq compares the sorted names first, then the values in
                // the names' order.
                let left = sorted(left);
                let right = sorted(right);
                let names = left.iter().map(|(name, _)| name);
                names.cmp(right.iter().map(|(name, _)| name)).then_with(|| {
                    left.iter()
                        .map(|(_, value)| value)
                        .cmp(right.iter().map(|(_, value)| value))
                })
            }
            (left, right) => rank(left).cmp(&rank(right)),
        }
    }
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Bool(left), Self::Bool(right)) => left == right,
            (Self::Number(left), Self::Number(right)) => left == right,
            (Self::String(left), Self::String(right)) => left == right,
            (Self::Array(left), Self::Array(right)) => left == right,
            (Self::Object(left), Self::Object(right)) => left == right,
            _ => false,
        }
    }
}

impl Eq for Value {}

impl Hash for Value {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            // A number's hash begins with a byte below 2.
            Self::Number(number) => number.hash(state),
            Self::Null => state.write_u8(2),
            Self::Bool(true) => state.write_u8(3),
            Self::Bool(false) => state.write_u8(4),
            Self::String(text) => {
                state.write_u8(5);
                text.hash(state);
            }
            Self::Array(array) => {
                state.write_u8(6);
                array.hash(state);
            }
            Self::Object(object) => {
                state.write_u8(7);
                // Equal objects hash alike whatever the order of their
                // members, as they compare.
                sorted(object).hash(state);
            }
        }
    }
}

impl fmt::Display for Value {
    /// The value as compact JSON, as jq's messages show one.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_json())
    }
}

#[cfg(test)]
mod tests {
    mod updates {
        use crate::language::ValT as _;
        use crate::language::path::Opt;
        use crate::value::Value;

        /// Verifies: REQ-JQ-1. Technique: partition, a slice inside a
        /// string of characters of more than one byte. Oracle:
        /// specification, `ATTRIBUTION.md`'s differences (an update of a
        /// string's slice succeeds, where jq refuses it).
        #[test]
        fn a_string_s_slice_updated_to_a_string_is_spliced_in_its_place() {
            let (start, end) = (Value::from(1_usize), Value::from(3_usize));
            let updated = Value::from("a\u{f1}cdef").map_range(
                Some(&start)..Some(&end),
                Opt::Essential,
                |_| std::iter::once(Ok(Value::from("XY"))),
            );
            assert_eq!(updated.ok(), Some(Value::from("aXYdef")));
        }
    }

    mod hashing {
        use std::collections::BTreeSet;
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        use std::rc::Rc;

        use crate::value::Value;

        fn hash(value: &Value) -> u64 {
            let mut hasher = DefaultHasher::new();
            value.hash(&mut hasher);
            hasher.finish()
        }

        /// An object of `members`, in their order.
        fn object(members: &[(&str, usize)]) -> Value {
            let members = members.iter();
            Value::object(
                members
                    .map(|&(name, value)| (Rc::from(name), Value::from(value)))
                    .collect(),
            )
        }

        /// Verifies: REQ-JQ-5. Technique: partition, an object's two
        /// orders and a number's two forms. Oracle: relation (values that
        /// compare equal hash alike).
        #[test]
        fn values_that_are_equal_hash_alike_whatever_their_members_order() {
            let ordered = object(&[("a", 0), ("b", 1)]);
            let reversed = object(&[("b", 1), ("a", 0)]);
            assert_eq!(ordered, reversed);
            assert_eq!(hash(&ordered), hash(&reversed));
            assert_eq!(hash(&Value::from(4096_usize)), hash(&Value::from(4096.0)));
        }

        /// Verifies: REQ-JQ-5. Technique: partition, each kind of value.
        /// Oracle: relation (the kinds' hashes begin with distinct bytes).
        #[test]
        fn each_kind_of_value_hashes_apart() {
            let kinds = [
                Value::Null,
                Value::Bool(true),
                Value::Bool(false),
                Value::from(0_usize),
                Value::from("a"),
                std::iter::once(Value::Null).collect(),
                object(&[("a", 0)]),
            ];
            let hashes: BTreeSet<u64> = kinds.iter().map(hash).collect();
            assert_eq!(hashes.len(), kinds.len());
        }
    }
}
