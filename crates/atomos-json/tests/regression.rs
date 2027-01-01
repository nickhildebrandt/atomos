// SPDX-License-Identifier: MIT OR Apache-2.0

//! Defects `serde_json` once had, each held not to come back: a byte beyond
//! UTF-8 refused at its own column (`serde_json` issue 1083 and
//! `serde_json` issue 1110), a boolean key refused whole
//! (`serde_json` issue 1364), a float in an adjacently tagged enum read back
//! (`serde_json` issue 520), an unknown field of a struct variant read by a
//! visitor of its own refused (`serde_json` issue 795), an integer read by
//! `deserialize_any` from a number and from a string
//! (`serde_json` issue 845), an integer followed by a lone decimal point
//! refused (`serde_json` issue 953), and a key that is no string refused
//! where an enum is read (`serde_json` issue 979).
//!
//! Ported from `serde_json` 1.0.158's `tests/regression/*.rs`, a test here
//! for each upstream test, named for what it holds; `ATTRIBUTION.md` lists
//! which. Technique: example-based regression tests, each the input of its
//! issue. Oracle: the behaviour each issue's fix established, as upstream's
//! tests assert it.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Cursor;
use std::marker::PhantomData;
use std::str::FromStr;

use atomos_json::{Deserializer, Value, from_reader, from_slice, from_str, from_value, json};
use serde::de::{EnumAccess, IgnoredAny, MapAccess, VariantAccess, Visitor};
use serde::{Deserialize, Serialize};

/// The input is refused as a `Value` for a byte beyond UTF-8 at `column` of
/// the first line, from bytes and from a reader alike.
fn refused_as_no_unicode_at(input: &[u8], column: usize) {
    let expected = format!("invalid unicode code point at line 1 column {column}");
    let refused = from_slice::<Value>(input).unwrap_err();
    assert_eq!(refused.to_string(), expected, "from_slice of {input:?}");
    assert_eq!(refused.column(), column);
    let refused = from_reader::<_, Value>(Cursor::new(input)).unwrap_err();
    assert_eq!(refused.to_string(), expected, "from_reader of {input:?}");
    assert_eq!(refused.column(), column);
}

/// A byte beyond UTF-8 after an escape is refused at that byte, not at the
/// escape (`serde_json` issue 1083).
#[test]
fn a_bad_byte_after_an_escape_is_refused_at_itself() {
    refused_as_no_unicode_at(&[b'"', b'\\', b'"', 0xCE, b',', 0xA3, b'"'], 4);
}

/// A byte beyond UTF-8 inside a string is refused at that byte
/// (`serde_json` issue 1110).
#[test]
fn a_bad_byte_inside_a_string_is_refused_at_itself() {
    refused_as_no_unicode_at(&[b'"', 128, b' ', b' ', b' ', b'"'], 2);
}

/// A byte beyond UTF-8 at a string's start is refused at that byte.
#[test]
fn a_bad_byte_at_a_string_s_start_is_refused_at_itself() {
    refused_as_no_unicode_at(&[b'"', 159, 146, 150, b'"'], 2);
}

/// A key that is no boolean, read as one, is refused at the key's end as
/// text, where `serde_json` names the whole key (`serde_json` issue 1364):
/// the key read is said by its kind alone (C-SECRET-1).
#[test]
fn a_boolean_key_refused_is_said_by_its_kind_at_its_end() {
    let text = r#"{"yes": 1}"#;
    let refused = from_str::<BTreeMap<bool, i32>>(text).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "invalid type: text, expected a boolean at line 1 column 6"
    );
    let original = serde_json::from_str::<BTreeMap<bool, i32>>(text).unwrap_err();
    assert_eq!(
        (refused.line(), refused.column()),
        (original.line(), original.column())
    );
}

/// A key of several bytes a character, refused as a boolean, is placed by
/// its characters, and its characters are not said
/// (`serde_json` issue 1364).
#[test]
fn a_boolean_key_of_wide_characters_refused_is_placed_by_its_characters() {
    let refused = from_str::<BTreeMap<bool, i32>>("{\"\u{e9}x\": 1}").unwrap_err();
    assert_eq!(
        refused.to_string(),
        "invalid type: text, expected a boolean at line 1 column 5"
    );
    assert!(!format!("{refused:?}").contains("\u{e9}x"), "{refused:?}");
}

/// A key `"true"` read as a boolean is `true` (`serde_json` issue 1364).
#[test]
fn a_true_key_reads_as_a_boolean() {
    let map: BTreeMap<bool, i32> = from_str(r#"{"true": 1, "false": 0}"#).unwrap();
    assert_eq!(map.get(&true), Some(&1));
    assert_eq!(map.get(&false), Some(&0));
}

/// An adjacently tagged enum of an `f32`.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
enum Tagged {
    /// The float.
    Float(f32),
}

/// An `f32` inside an adjacently tagged enum converts to a `Value` and
/// back as the same `f32` (`serde_json` issue 520).
#[test]
fn an_f32_in_a_tagged_enum_converts_back_exactly() {
    let value = atomos_json::to_value(Tagged::Float(159.1)).unwrap();
    assert_eq!(value, json!({ "type": "Float", "data": 159.1_f32 }));
    let read = from_value::<Tagged>(value).unwrap();
    assert_eq!(read, Tagged::Float(159.1));
}

/// An enum whose struct variant takes one field, read by a visitor of its
/// own.
#[derive(Debug)]
enum OneField {
    /// The variant.
    Variant {
        /// Its field.
        x: u8,
    },
}

/// The visitor of [`OneField`].
struct OneFieldVisitor;

impl<'de> Visitor<'de> for OneFieldVisitor {
    type Value = OneField;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("enum OneField")
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<OneField, A::Error> {
        let (IgnoredAny, variant) = data.variant()?;
        variant.struct_variant(&["x"], self)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut data: A) -> Result<OneField, A::Error> {
        let mut x = 0;
        if let Some((IgnoredAny, value)) = data.next_entry()? {
            x = value;
        }
        Ok(OneField::Variant { x })
    }
}

impl<'de> Deserialize<'de> for OneField {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_enum("OneField", &["Variant"], OneFieldVisitor)
    }
}

/// A struct variant whose visitor leaves a member unread is refused, from
/// text and from a `Value` (`serde_json` issue 795).
#[test]
fn a_struct_variant_left_unread_is_refused() {
    let text = r#" {"Variant":{"x":0,"y":0}} "#;
    let refused = from_str::<OneField>(text).unwrap_err().to_string();
    assert_eq!(refused, "trailing comma at line 1 column 19");
    let original = serde_json::from_str::<OneField>(text).unwrap_err();
    assert_eq!(refused, original.to_string());
    let value = json!({"Variant":{"x":0,"y":0}});
    assert_eq!(
        from_value::<OneField>(value).unwrap_err().to_string(),
        "invalid length 2, expected fewer elements in map"
    );
    let OneField::Variant { x } = from_str::<OneField>(r#"{"Variant":{"x":7}}"#).unwrap();
    assert_eq!(x, 7);
}

/// A visitor of an integer given as a number or as a string.
struct IntegerVisitor<T> {
    /// The integer's type.
    marker: PhantomData<T>,
}

impl<T> Visitor<'_> for IntegerVisitor<T>
where
    T: TryFrom<u64> + TryFrom<i64> + FromStr,
    <T as TryFrom<u64>>::Error: fmt::Display,
    <T as TryFrom<i64>>::Error: fmt::Display,
    <T as FromStr>::Err: fmt::Display,
{
    type Value = T;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an integer or string")
    }

    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<T, E> {
        T::try_from(v).map_err(serde::de::Error::custom)
    }

    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<T, E> {
        T::try_from(v).map_err(serde::de::Error::custom)
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<T, E> {
        v.parse().map_err(serde::de::Error::custom)
    }
}

/// An integer read by `deserialize_any`, from a number or a string.
fn integer_or_string<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: TryFrom<u64> + TryFrom<i64> + FromStr,
    <T as TryFrom<u64>>::Error: fmt::Display,
    <T as TryFrom<i64>>::Error: fmt::Display,
    <T as FromStr>::Err: fmt::Display,
{
    deserializer.deserialize_any(IntegerVisitor {
        marker: PhantomData,
    })
}

/// A struct whose integer is read by [`integer_or_string`].
#[derive(Debug, Deserialize)]
struct Lenient {
    /// The integer.
    #[serde(deserialize_with = "integer_or_string")]
    i: i64,
}

/// An integer read by `deserialize_any` reads from a number and from a
/// string of it (`serde_json` issue 845).
#[test]
fn an_integer_reads_by_any_from_a_number_or_a_string() {
    assert_eq!(from_str::<Lenient>(r#" {"i":100} "#).unwrap().i, 100);
    assert_eq!(from_str::<Lenient>(r#" {"i":"100"} "#).unwrap().i, 100);
    assert_eq!(from_str::<Lenient>(r#" {"i":-100} "#).unwrap().i, -100);
}

/// An integer at and past `u64::MAX` followed by a lone decimal point is
/// refused (`serde_json` issue 953).
#[test]
fn an_integer_with_a_lone_decimal_point_is_refused() {
    for text in ["18446744073709551615.", "18446744073709551616."] {
        let refused = from_str::<Value>(text).unwrap_err();
        assert_eq!(
            refused.to_string(),
            "EOF while parsing a value at line 1 column 21",
            "{text}"
        );
    }
}

/// A visitor of an enum whose variant is named by a sequence.
struct SequenceNamedVisitor;

impl<'de> Visitor<'de> for SequenceNamedVisitor {
    type Value = (Vec<bool>, ());

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("enum")
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
        let (key, variant) = data.variant()?;
        variant.newtype_variant::<()>()?;
        Ok((key, ()))
    }
}

/// An enum's variant named by a key that is no string is refused
/// (`serde_json` issue 979).
#[test]
fn an_enum_keyed_by_no_string_is_refused() {
    let mut reader = Deserializer::from_slice(b"{[true]: null}");
    let refused =
        serde::Deserializer::deserialize_enum(&mut reader, "name", &[], SequenceNamedVisitor)
            .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "key must be a string at line 1 column 2"
    );
}
