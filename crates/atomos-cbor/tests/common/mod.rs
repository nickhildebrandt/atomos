// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share: what they admit, bytes from
//! the specifications' hexadecimal, values built as the specifications
//! write them, generated values and a writer of every serialisation.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

pub(crate) mod values;
pub(crate) mod variant;

use atomos_cbor::{Admission, Departure, Fault, Float, Form, Integer, Map, Value};

/// The tag numbers the tests use: RFC 8949 section 3.4's, its examples'
/// and one of no standard meaning.
pub(crate) const TAGS: &[u64] = &[0, 1, 2, 3, 23, 24, 32, 55799, 40_000];

/// What admits every item the tests write: every tag of [`TAGS`],
/// floats, and nesting and length as deep and long as they go.
pub(crate) const ADMIT_ALL: Admission<'static> = Admission {
    depth: u8::MAX,
    length: usize::MAX,
    tags: TAGS,
    floats: true,
    form: None,
};

/// The fault of a departure from `form`.
pub(crate) const fn not_in(form: Form, departure: Departure) -> Fault {
    Fault::NotInForm { form, departure }
}

/// The bytes `hexadecimal` writes, spaces between them allowed.
pub(crate) fn bytes(hexadecimal: &str) -> Vec<u8> {
    atomos_hexadecimal::decode::<Vec<u8>>(hexadecimal.replace(' ', "")).expect("hexadecimal")
}

/// The integer `value`.
pub(crate) fn integer(value: i128) -> Value {
    Value::Integer(Integer::new(value).expect("an integer CBOR holds"))
}

/// The text `text`.
pub(crate) fn text(text: &str) -> Value {
    Value::from(text)
}

/// The array of `items`.
pub(crate) fn array(items: Vec<Value>) -> Value {
    Value::Array(items)
}

/// The map of `pairs`, no key twice.
pub(crate) fn map(pairs: Vec<(Value, Value)>) -> Value {
    let mut map = Map::new();
    for (key, value) in pairs {
        assert_eq!(map.insert(key, value), None, "a key twice");
    }
    Value::Map(map)
}

/// The tag `number` over `content`.
pub(crate) fn tag(number: u64, content: Value) -> Value {
    Value::Tag(number, Box::new(content))
}

/// The floating-point value `value`.
pub(crate) fn float(value: f64) -> Value {
    Value::Float(Float::new(value))
}
