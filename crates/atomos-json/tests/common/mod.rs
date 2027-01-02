// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the ported upstream tests of atomos-json share: a value written as
//! the text a table gives it, compact and indented, directly and by way of
//! a `Value`; a text read as the value a table gives it, by every reader
//! and back through a `Value`; and a text refused with the very message a
//! table gives. The three macros write the expected texts as `serde_json`
//! 1.0.158's `tests/macros/mod.rs` and `tests/test.rs` write them. And for
//! the properties over nesting: how deep a value nests, and a value put in
//! more levels of arrays and objects, up to a bound.

#![allow(
    dead_code,
    unused_imports,
    unused_macros,
    reason = "each test file uses a part of what is shared"
)]

use std::fmt::Debug;

use atomos_json::{
    Category, Deserializer, Value, from_slice, from_str, from_value, to_string, to_string_pretty,
    to_value,
};
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};

/// A `BTreeMap` of the pairs given, in the order of its keys.
macro_rules! treemap {
    () => {
        ::std::collections::BTreeMap::new()
    };
    ($($k:expr => $v:expr),+ $(,)?) => {
        {
            let mut m = ::std::collections::BTreeMap::new();
            $(
                m.insert($k, $v);
            )+
            m
        }
    };
}

/// The compact text of a JSON value written as Rust tokens.
macro_rules! json_str {
    ([]) => {
        "[]"
    };
    ([ $first:tt $(, $element:tt)* $(,)? ]) => {
        concat!("[",
            json_str!($first),
            $(",", json_str!($element),)*
        "]")
    };
    ({}) => {
        "{}"
    };
    ({ $k0:tt : $v0:tt $(, $k:tt : $v:tt)* $(,)? }) => {
        concat!("{",
            stringify!($k0), ":", json_str!($v0),
            $(",", stringify!($k), ":", json_str!($v),)*
        "}")
    };
    (($other:tt)) => {
        $other
    };
    ($other:tt) => {
        stringify!($other)
    };
}

/// The indented text of a JSON value written as Rust tokens: two spaces a
/// level, as `to_string_pretty` writes it.
macro_rules! pretty_str {
    ($json:tt) => {
        pretty_str_impl!("", $json)
    };
}

/// [`pretty_str!`] at the indentation given.
macro_rules! pretty_str_impl {
    ($indent:expr, []) => {
        "[]"
    };
    ($indent:expr, [ $first:tt $(, $element:tt)* $(,)? ]) => {
        concat!("[\n  ",
            $indent, pretty_str_impl!(concat!("  ", $indent), $first),
            $(",\n  ", $indent, pretty_str_impl!(concat!("  ", $indent), $element),)*
        "\n", $indent, "]")
    };
    ($indent:expr, {}) => {
        "{}"
    };
    ($indent:expr, { $k0:tt : $v0:tt $(, $k:tt : $v:tt)* $(,)? }) => {
        concat!("{\n  ",
            $indent, stringify!($k0), ": ", pretty_str_impl!(concat!("  ", $indent), $v0),
            $(",\n  ", $indent, stringify!($k), ": ", pretty_str_impl!(concat!("  ", $indent), $v),)*
        "\n", $indent, "}")
    };
    ($indent:expr, ($other:tt)) => {
        $other
    };
    ($indent:expr, $other:tt) => {
        stringify!($other)
    };
}

pub(crate) use {json_str, pretty_str, pretty_str_impl, treemap};

/// An enum of every kind of variant, which refuses a field it does not
/// know.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Animal {
    /// A unit variant.
    Dog,
    /// A tuple variant.
    Frog(String, Vec<isize>),
    /// A struct variant.
    Cat {
        /// A number.
        age: usize,
        /// A string.
        name: String,
    },
    /// A newtype variant.
    AntHive(Vec<String>),
}

/// Each value written compactly is its text, and so is the `Value` it
/// converts to (upstream's `test_encode_ok`).
pub(crate) fn encodes_as<T: Serialize>(cases: &[(T, &str)]) {
    for (value, text) in cases {
        assert_eq!(to_string(value).unwrap(), *text);
        let converted = to_value(value).unwrap();
        assert_eq!(to_string(&converted).unwrap(), *text);
    }
}

/// Each value written indented is its text, and so is the `Value` it
/// converts to (upstream's `test_pretty_encode_ok`).
pub(crate) fn pretty_encodes_as<T: Serialize>(cases: &[(T, &str)]) {
    for (value, text) in cases {
        assert_eq!(to_string_pretty(value).unwrap(), *text);
        let converted = to_value(value).unwrap();
        assert_eq!(to_string_pretty(&converted).unwrap(), *text);
    }
}

/// Each text reads as its value from a string and from bytes; read as a
/// `Value` it is the value converted, from which -- borrowed and owned --
/// the value reads again; a second value after it reads on once the first
/// is passed over; and, unless it is a number, each proper prefix of it is
/// refused for its end (upstream's `test_parse_ok`).
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-json's own tests hold how it classifies a fault (roadmap M3.104)"
)]
pub(crate) fn reads_as<T>(cases: Vec<(&str, T)>)
where
    T: Clone + Debug + PartialEq + Serialize + DeserializeOwned,
{
    for (text, value) in cases {
        assert_eq!(from_str::<T>(text).unwrap(), value, "{text}");
        assert_eq!(from_slice::<T>(text.as_bytes()).unwrap(), value, "{text}");

        let read: Value = from_str(text).unwrap();
        assert_eq!(read, to_value(&value).unwrap(), "{text}");
        assert_eq!(T::deserialize(&read).unwrap(), value, "{text}");
        assert_eq!(from_value::<T>(read.clone()).unwrap(), value, "{text}");
        assert_eq!(from_value::<Value>(read.clone()).unwrap(), read, "{text}");

        let two_lines = format!("{text}\n3735928559");
        let mut reader = Deserializer::from_slice(two_lines.as_bytes());
        IgnoredAny::deserialize(&mut reader).unwrap();
        assert_eq!(
            u64::deserialize(&mut reader).unwrap(),
            0xDEAD_BEEF,
            "{text}"
        );
        reader.end().unwrap();

        if !read.is_number() {
            for (end, _) in text.trim_end().char_indices() {
                let prefix = &text[..end];
                let refused = from_str::<Value>(prefix).unwrap_err();
                assert_eq!(refused.classify(), Category::Eof, "{prefix:?}");
                let refused = from_str::<IgnoredAny>(prefix).unwrap_err();
                assert_eq!(refused.classify(), Category::Eof, "{prefix:?}");
            }
        }
    }
}

/// Each text reads as its value from a string and from bytes: forms the
/// reader takes and no writer writes (upstream's `test_parse_unusual_ok`).
pub(crate) fn reads_unusually_as<T>(cases: Vec<(&str, T)>)
where
    T: Debug + PartialEq + DeserializeOwned,
{
    for (text, value) in cases {
        assert_eq!(from_str::<T>(text).unwrap(), value, "{text}");
        assert_eq!(from_slice::<T>(text.as_bytes()).unwrap(), value, "{text}");
    }
}

/// Each text is refused as a `T`, from a string and from bytes, with its
/// message (upstream's `test_parse_err`).
pub(crate) fn refuses_with<T>(cases: &[(&str, &str)])
where
    T: Debug + DeserializeOwned,
{
    for (text, message) in cases {
        let refused = from_str::<T>(text).unwrap_err();
        assert_eq!(refused.to_string(), *message, "from_str of {text:?}");
        let refused = from_slice::<T>(text.as_bytes()).unwrap_err();
        assert_eq!(refused.to_string(), *message, "from_slice of {text:?}");
    }
}

/// Each run of bytes is refused as a `T` with its message (upstream's
/// `test_parse_slice_err`).
pub(crate) fn refuses_bytes_with<T>(cases: &[(&[u8], &str)])
where
    T: Debug + DeserializeOwned,
{
    for (bytes, message) in cases {
        let refused = from_slice::<T>(bytes).unwrap_err();
        assert_eq!(refused.to_string(), *message, "from_slice of {bytes:?}");
    }
}

/// Whether a number's `text` writes a number other than zero: a digit
/// other than nought before its exponent -- one the reader refuses where
/// its nearest float is zero (REQ-FORMAT-312).
pub(crate) fn names_other_than_zero(text: &str) -> bool {
    text.split(['e', 'E'])
        .next()
        .unwrap_or_default()
        .bytes()
        .any(|byte| matches!(byte, b'1'..=b'9'))
}

/// The levels of arrays and objects `value` nests, the deepest of them.
pub(crate) fn levels(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(levels).max().unwrap_or(0),
        Value::Object(members) => 1 + members.values().map(levels).max().unwrap_or(0),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => 0,
    }
}

/// `value` put in arrays and objects, each level an array or an object as
/// `wrapping` says, as many as `wrapping` holds and `deepest` levels leave
/// room for: a value nested up to `deepest`, and to it where `wrapping`
/// is as long.
pub(crate) fn wrapped(value: Value, wrapping: Vec<bool>, deepest: usize) -> Value {
    let room = deepest - levels(&value);
    wrapping.into_iter().take(room).fold(value, |inner, array| {
        if array {
            Value::Array(vec![inner])
        } else {
            Value::Object(std::iter::once(("k".to_owned(), inner)).collect())
        }
    })
}
