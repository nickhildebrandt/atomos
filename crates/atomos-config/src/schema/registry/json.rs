// SPDX-License-Identifier: Apache-2.0

//! JSON as the registry builds its schema: objects keep the order they are
//! built in, so that the schema reads in the order of the reader's types,
//! and `atomos-json` writes it, as it writes every JSON of the crate's.

use serde::ser::{Serialize, Serializer};

/// A JSON value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Json {
    /// `true` or `false`.
    Boolean(bool),
    /// A whole number from nought.
    Number(u64),
    /// A string.
    Text(String),
    /// An array.
    Array(Vec<Json>),
    /// An object, its members in the order given.
    Object(Vec<(String, Json)>),
}

impl Json {
    /// A string of `text`.
    pub(super) fn text(text: &str) -> Self {
        Self::Text(text.to_owned())
    }

    /// The value as `atomos-json` writes it indented, and a line's end after
    /// it.
    pub(super) fn written(&self) -> String {
        // Booleans, numbers, strings and what holds only them, each
        // object's keys strings: nothing here can fail to serialise.
        let mut text = atomos_json::to_string_pretty(self).unwrap_or_default();
        text.push('\n');
        text
    }
}

impl Serialize for Json {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Boolean(value) => serializer.serialize_bool(*value),
            Self::Number(value) => serializer.serialize_u64(*value),
            Self::Text(text) => serializer.serialize_str(text),
            Self::Array(values) => serializer.collect_seq(values),
            Self::Object(members) => {
                serializer.collect_map(members.iter().map(|(key, value)| (key, value)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Json;

    /// Verifies: S-DOC-1. Technique: partition. Oracle: reference.
    ///
    /// Each shape of value, an object's members out of their keys' order
    /// among them, read back by `atomos-json` -- the reader of JSON the crate
    /// has -- as what was built, in the order it was built.
    #[test]
    fn a_value_is_written_as_built_and_objects_keep_their_order() {
        let built = Json::Object(vec![
            ("z".to_owned(), Json::Boolean(false)),
            (
                "a".to_owned(),
                Json::Array(vec![Json::Number(u64::MAX), Json::Array(Vec::new())]),
            ),
            ("m".to_owned(), Json::Object(Vec::new())),
            ("t".to_owned(), Json::text("a \"b\" \\ c\nd\u{1}")),
        ]);
        let written = built.written();
        assert!(written.ends_with("}\n"));
        let read: atomos_json::Value = atomos_json::from_str(&written).expect("JSON");
        assert_eq!(
            read,
            atomos_json::json!({
                "z": false,
                "a": [u64::MAX, []],
                "m": {},
                "t": "a \"b\" \\ c\nd\u{1}",
            })
        );
        let keys: Vec<usize> = ["\"z\"", "\"a\"", "\"m\"", "\"t\""]
            .iter()
            .map(|key| written.find(key).expect("each key written"))
            .collect();
        assert!(keys.is_sorted(), "{written}");
    }
}
