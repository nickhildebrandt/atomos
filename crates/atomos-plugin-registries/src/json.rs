// SPDX-License-Identifier: Apache-2.0

//! The JSON of glvnd's and Vulkan's manifests, read as the cJSON both
//! bundle finds a member: by its key compared without ASCII case, the
//! first of two that compare equal (glvnd's `src/util/cJSON.c:1712-1743`,
//! the loader's `loader/cJSON.c:120-136`).
//!
//! The text itself is read by the workspace's JSON, which refuses more than
//! cJSON does -- text after the value, a byte order mark, a raw control
//! character in a string, a number with a leading zero, a literal followed
//! by letters --, never less: what is read here, cJSON reads alike. Two
//! keys of one object that compare equal without case are refused, since
//! cJSON would read the first and a person the last, and so is a string
//! with a `\u0000`, which cJSON ends there.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};

/// A JSON value, its objects' members in their order.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Json {
    /// `null`.
    Null,
    /// `true` or `false`.
    Boolean(bool),
    /// A number.
    Number(f64),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Json>),
    /// An object: its keys in their order.
    Object(Vec<(String, Json)>),
}

atomos_error::error! {
    /// Why a manifest's text is no JSON a manifest can be.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The text is no JSON.
        #[error("no JSON: {0}")]
        Syntax(String),
        /// An object has two keys that compare equal without case.
        #[error("the key {0:?} is written twice, which cJSON reads as its first")]
        Twice(String),
    }
}

impl Json {
    /// The value of the member of an object whose key is `key` without
    /// case; none for anything but an object.
    pub(crate) fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Self::Object(members) => members
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(key))
                .map(|(_, value)| value),
            _ => None,
        }
    }

    /// The text of a string; none for anything else.
    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text),
            _ => None,
        }
    }

    /// The keys of an object in their order; none for anything else.
    pub(crate) fn keys(&self) -> Option<Vec<&str>> {
        match self {
            Self::Object(members) => Some(members.iter().map(|(key, _)| key.as_str()).collect()),
            _ => None,
        }
    }
}

/// `text` read as one JSON value.
///
/// # Errors
///
/// [`Error`]: no JSON, or an object with a key twice.
pub(crate) fn read(text: &[u8]) -> Result<Json, Error> {
    let mut deserializer = atomos_json::Deserializer::from_slice(text);
    let value =
        deserializer
            .deserialize_any(JsonVisitor)
            .map_err(|error| match Twice::of(&error) {
                Some(key) => Error::Twice(key),
                None => Error::Syntax(atomos_error::said(&error)),
            })?;
    deserializer
        .end()
        .map_err(|error| Error::Syntax(atomos_error::said(&error)))?;
    Ok(value)
}

/// The marker a refusal of a key twice carries through serde's error.
struct Twice;

impl Twice {
    const MARK: &'static str = "a key twice: ";

    /// The key an error says is written twice.
    fn of(error: &atomos_json::Error) -> Option<String> {
        let text = error.to_string();
        let rest = text.strip_prefix(Self::MARK)?;
        let end = rest.rfind(" at line ").unwrap_or(rest.len());
        Some(rest[..end].to_owned())
    }
}

/// The visitor that builds a [`Json`].
struct JsonVisitor;

/// `text` where it holds no NUL: cJSON keeps a string as C does, so that
/// it ends at a `\u0000` -- a key compares, and a library is named, by what
/// comes before it.
fn whole<E: de::Error>(text: &str) -> Result<(), E> {
    if text.contains('\0') {
        return Err(E::custom("a string with a NUL, at which C ends it"));
    }
    Ok(())
}

impl<'de> de::Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonVisitor)
    }
}

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = Json;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Json, E> {
        Ok(Json::Boolean(value))
    }

    #[expect(
        clippy::cast_precision_loss,
        reason = "a manifest's number is read as cJSON reads it, a double"
    )]
    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Json, E> {
        Ok(Json::Number(value as f64))
    }

    #[expect(
        clippy::cast_precision_loss,
        reason = "a manifest's number is read as cJSON reads it, a double"
    )]
    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Json, E> {
        Ok(Json::Number(value as f64))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Json, E> {
        Ok(Json::Number(value))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Json, E> {
        self.visit_string(value.to_owned())
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Json, E> {
        whole(&value)?;
        Ok(Json::String(value))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Json, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element::<Json>()? {
            values.push(value);
        }
        Ok(Json::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
        let mut members: Vec<(String, Json)> = Vec::new();
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            whole(&key)?;
            if !seen.insert(key.to_ascii_lowercase()) {
                return Err(de::Error::custom(format_args!("{}{key}", Twice::MARK)));
            }
            let value = map.next_value::<Json>()?;
            members.push((key, value));
        }
        Ok(Json::Object(members))
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Json, read};

    /// Verifies: REQ-IMAGE-327. Technique: partition. Oracle: specification.
    /// A member is found by its key without case, as cJSON finds it; two keys
    /// equal without case are refused, since cJSON reads the first; what
    /// cJSON refuses or ends at a NUL is refused. Held to: glvnd 1.7.1's `cJSON.c:1712-1743`,
    /// the Vulkan loader's `cJSON.c:120-136`.
    #[test]
    fn a_member_is_found_by_its_key_without_case_and_a_key_twice_is_refused() {
        let value = read(br#"{"ICD": {"Library_Path": "x"}, "n": [1, true, null]}"#).expect("read");
        assert_eq!(
            value.get("icd").and_then(|icd| icd.get("library_path")),
            Some(&Json::String("x".to_owned()))
        );
        assert_eq!(value.keys(), Some(vec!["ICD", "n"]));
        assert_eq!(
            value.get("N"),
            Some(&Json::Array(vec![
                Json::Number(1.0),
                Json::Boolean(true),
                Json::Null
            ]))
        );
        assert_eq!(Json::Null.get("x"), None);
        assert_eq!(Json::Null.keys(), None);
        assert_eq!(
            read(br#"{"a": 1, "A": 2}"#),
            Err(Error::Twice("A".to_owned()))
        );
        assert_eq!(
            read(br#"{"a": {"b": 1, "b": 2}}"#),
            Err(Error::Twice("b".to_owned()))
        );
        for refused in [
            &b"{\"a\":1,}"[..],
            b"[1,]",
            b"// c\n{}",
            b"{\"a\":1} x",
            b"\xef\xbb\xbf{}",
            b"",
            br#"{"ICD\u0000x": 1}"#,
            br#"{"library_path": "evil.so\u0000x"}"#,
        ] {
            assert!(
                matches!(read(refused), Err(Error::Syntax(_))),
                "{}",
                String::from_utf8_lossy(refused)
            );
        }
        assert_eq!(read(b"-1.5e3"), Ok(Json::Number(-1500.0)));
        // What no JSON text makes is said as no JSON value.
        let bytes = serde::de::value::BytesDeserializer::<serde::de::value::Error>::new(b"x");
        let refused = <Json as serde::Deserialize>::deserialize(bytes).expect_err("no value");
        let said = atomos_error::said(&refused);
        assert!(said.contains("a JSON value"), "{said}");
        assert_eq!(
            read(b"18446744073709551615").map(|value| value.text().is_none()),
            Ok(true)
        );
        assert_eq!(
            read(b"-9").map(|value| value == Json::Number(-9.0)),
            Ok(true)
        );
    }
}
