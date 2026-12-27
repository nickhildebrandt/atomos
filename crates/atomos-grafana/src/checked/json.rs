// SPDX-License-Identifier: Apache-2.0

//! A JSON document read as a tree that keeps every member as written:
//! each object's members in their order, a name written twice kept twice,
//! so that the checks see what a browser or Grafana's server would
//! otherwise read one way or the other -- JavaScript's `JSON.parse` keeps
//! the last of two members of one name, Go's `encoding/json` matches a
//! struct's field to a name in any case -- and refuse it.
//!
//! The text is read by `atomos-json`, the workspace's one reader of JSON
//! (CONTRIBUTING §4), into this tree, its nesting bounded by
//! `atomos-json`'s own limit of 128.

use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

/// One value.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Json {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number, as `atomos-json` holds it.
    Number(atomos_json::Number),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Json>),
    /// An object: its members in the order written, a name written twice
    /// kept twice.
    Object(Vec<(String, Json)>),
}

impl Json {
    /// The member `name` of an object, the first written; none of any
    /// other value.
    pub(crate) fn get(&self, name: &str) -> Option<&Self> {
        match self {
            Self::Object(members) => members
                .iter()
                .find(|(member, _)| member == name)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    /// Its text, where it is a string.
    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text),
            _ => None,
        }
    }

    /// Its elements, where it is an array; none of any other value.
    pub(crate) fn elements(&self) -> &[Self] {
        match self {
            Self::Array(elements) => elements,
            _ => &[],
        }
    }

    /// Its members that `keep` admits, where it is an object; any other
    /// value is left as it is.
    pub(crate) fn retain(&mut self, keep: impl FnMut(&(String, Self)) -> bool) {
        if let Self::Object(members) = self {
            members.retain(keep);
        }
    }

    /// The member `name` with `value` written last, where it is an
    /// object; any other value is left as it is.
    pub(crate) fn push(&mut self, name: &str, value: Self) {
        if let Self::Object(members) = self {
            members.push((name.to_owned(), value));
        }
    }

    /// As `atomos-json`'s value, a member's name written twice being
    /// refused before ([`super::read`]).
    pub(crate) fn value(&self) -> atomos_json::Value {
        match self {
            Self::Null => atomos_json::Value::Null,
            Self::Bool(value) => atomos_json::Value::Bool(*value),
            Self::Number(number) => atomos_json::Value::Number(number.clone()),
            Self::String(text) => atomos_json::Value::String(text.clone()),
            Self::Array(elements) => {
                atomos_json::Value::Array(elements.iter().map(Self::value).collect())
            }
            Self::Object(members) => atomos_json::Value::Object(
                members
                    .iter()
                    .map(|(name, value)| (name.clone(), value.value()))
                    .collect(),
            ),
        }
    }
}

struct Reading;

impl<'de> Visitor<'de> for Reading {
    type Value = Json;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Json, E> {
        Ok(Json::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Json, E> {
        Ok(Json::Number(value.into()))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Json, E> {
        Ok(Json::Number(value.into()))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Json, E> {
        // JSON's grammar has no NaN or infinity, so atomos-json hands over
        // a finite number alone, which a Number holds.
        Ok(atomos_json::Number::from_f64(value).map_or(Json::Null, Json::Number))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Json, E> {
        Ok(Json::String(value.to_owned()))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Json, A::Error> {
        let mut elements = Vec::new();
        while let Some(element) = sequence.next_element::<Json>()? {
            elements.push(element);
        }
        Ok(Json::Array(elements))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
        let mut members = Vec::new();
        while let Some((name, value)) = map.next_entry::<String, Json>()? {
            members.push((name, value));
        }
        Ok(Json::Object(members))
    }
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Reading)
    }
}

/// `bytes` read as one JSON document, or `atomos-json`'s refusal with its
/// line and column.
pub(crate) fn read(bytes: &[u8]) -> Result<Json, atomos_json::Error> {
    atomos_json::from_slice(bytes)
}

#[cfg(test)]
mod tests {
    use super::{Json, Reading, read};

    /// Verifies: REQ-APPOBS-6. Technique: partition. Oracle: specification.
    /// Every kind of value, and a name written twice. RFC 8259's values, each member kept in its
    /// order and a name written twice kept twice.
    #[test]
    fn every_member_is_kept_as_written_a_name_written_twice_twice() {
        let document = read(br#"{"b": [1, -2, 2.5, true, null, "x"], "a": {}, "b": false}"#)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let Json::Object(members) = &document else {
            panic!("{document:?}");
        };
        let names: Vec<&str> = members.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["b", "a", "b"]);
        assert_eq!(
            document.get("b").map(Json::elements).map(<[Json]>::len),
            Some(6)
        );
        assert_eq!(document.get("missing"), None);
        assert_eq!(Json::Null.get("b"), None);
        assert_eq!(Json::Null.elements(), &[]);
        assert_eq!(Json::String("x".to_owned()).text(), Some("x"));
        assert_eq!(Json::Null.text(), None);
        assert_eq!(
            document.get("b").map(Json::value),
            Some(atomos_json::json!([1, -2, 2.5, true, null, "x"]))
        );
    }

    /// Verifies: REQ-APPOBS-6. Technique: boundary. Oracle: specification.
    /// Nesting at `atomos-json`'s limit and past it, and text that is no JSON. A refusal with its line
    /// and column, never a panic.
    #[test]
    fn nesting_past_the_limit_and_text_that_is_no_json_are_refused_at_their_place() {
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        let refused = read(deep.as_bytes()).err();
        assert_eq!(
            refused.map(|error| (error.line(), error.column() > 0)),
            Some((1, true))
        );
        assert!(read(br#"{"a": }"#).is_err());
        assert!(read(&format!("{}{}", "[".repeat(100), "]".repeat(100)).into_bytes()).is_ok());
        let expected = <atomos_json::Error as serde::de::Error>::invalid_type(
            serde::de::Unexpected::Unit,
            &Reading,
        );
        assert!(expected.to_string().contains("a JSON value"), "{expected}");
    }

    /// Verifies: REQ-APPOBS-6. Technique: partition. Oracle: specification.
    /// Members kept and written last on an object, and on any other value, which has none: the
    /// object's changed in place, the other left as it is.
    #[test]
    fn an_object_s_members_are_kept_and_written_and_another_value_is_left_as_it_is() {
        let mut object = read(br#"{"id": 1, "title": "x"}"#)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        object.retain(|(name, _)| name != "id");
        object.push("uid", Json::String("u".to_owned()));
        assert_eq!(
            object.value(),
            atomos_json::json!({ "title": "x", "uid": "u" })
        );
        let mut other = Json::Array(Vec::new());
        other.retain(|_| false);
        other.push("uid", Json::Null);
        assert_eq!(other, Json::Array(Vec::new()));
    }
}
