// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s`: `codegen/src/v2/smithy.rs`; the order of a shape's members
//! kept without `serde_json`'s `preserve_order`.
//!
//! The Smithy model, as AWS publishes S3's in Smithy's JSON form: what the
//! generator reads of it, typed.
//!
//! s3s's generator reads the whole model with `serde_json`'s
//! `preserve_order` (`v1/smithy.rs` re-exports `v2/smithy.rs`); here
//! the order of a shape's members is kept by [`Ordered`] alone, and only
//! the shapes, members and traits the generator walks are typed -- every
//! other trait is kept as JSON, and refused by nothing, since the model is
//! held to its pin before it is read.

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;

use serde::Deserialize;
use serde::de::{Deserializer, MapAccess, Visitor};

/// The trait of an operation's HTTP binding: its method, URI and status.
pub const HTTP: &str = "smithy.api#http";

/// The trait of a member bound to a label of the URI.
pub const LABEL: &str = "smithy.api#httpLabel";

/// The trait of a member bound to a parameter of the query.
pub const QUERY: &str = "smithy.api#httpQuery";

/// The trait of a member bound to a header.
pub const HEADER: &str = "smithy.api#httpHeader";

/// The trait of a member a request must carry.
pub const REQUIRED: &str = "smithy.api#required";

/// The trait of an enumeration's member: the word it is written with.
pub const ENUM_VALUE: &str = "smithy.api#enumValue";

/// A model: every shape, by its absolute name (`com.amazonaws.s3#GetObject`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Model {
    /// The shapes.
    pub shapes: BTreeMap<String, Shape>,
}

/// A shape: its kind, and what the generator reads of it.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Shape {
    /// Its kind: `service`, `operation`, `structure`, `enum`, `list` ...
    #[serde(rename = "type")]
    pub kind: String,
    /// A structure's, union's or enumeration's members, in the model's
    /// order.
    #[serde(default)]
    pub members: Ordered<Member>,
    /// A list's member.
    #[serde(default)]
    pub member: Option<Member>,
    /// A map's key.
    #[serde(default)]
    pub key: Option<Member>,
    /// A map's value.
    #[serde(default)]
    pub value: Option<Member>,
    /// A service's operations.
    #[serde(default)]
    pub operations: Vec<Target>,
    /// An operation's input.
    #[serde(default)]
    pub input: Option<Target>,
    /// An operation's output.
    #[serde(default)]
    pub output: Option<Target>,
    /// Its traits, by their absolute names.
    #[serde(default)]
    pub traits: BTreeMap<String, atomos_json::Value>,
}

/// A member of a shape.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Member {
    /// The shape it is of.
    pub target: String,
    /// Its traits, by their absolute names.
    #[serde(default)]
    pub traits: BTreeMap<String, atomos_json::Value>,
}

/// A reference to a shape.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Target {
    /// The shape's absolute name.
    pub target: String,
}

/// The entries of a JSON object in the order the document gives them.
#[derive(Debug, Clone, PartialEq)]
pub struct Ordered<T>(pub Vec<(String, T)>);

impl<T> Default for Ordered<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Ordered<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// Reads an object's entries one by one, in order.
        struct Entries<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for Entries<T> {
            type Value = Ordered<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Ordered<T>, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry::<String, T>()? {
                    entries.push(entry);
                }
                Ok(Ordered(entries))
            }
        }

        deserializer.deserialize_map(Entries(PhantomData))
    }
}

atomos_error::error! {
    /// The model is no Smithy JSON the generator reads.
    #[error("the model is no Smithy model in JSON")]
    #[derive(Debug)]
    pub struct Malformed(#[source] pub atomos_json::Error);
}

/// The model in `bytes`.
///
/// # Errors
///
/// [`Malformed`] for bytes that are no JSON of a Smithy model's shape.
pub fn read(bytes: &[u8]) -> Result<Model, Malformed> {
    atomos_json::from_slice(bytes).map_err(Malformed)
}

impl Shape {
    /// The trait `name`'s value, a string; `None` where it is absent or
    /// no string.
    #[must_use]
    pub fn text(&self, name: &str) -> Option<&str> {
        self.traits.get(name).and_then(atomos_json::Value::as_str)
    }
}

impl Member {
    /// Whether it carries the trait `name`.
    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        self.traits.contains_key(name)
    }

    /// The trait `name`'s value, a string; `None` where it is absent or
    /// no string.
    #[must_use]
    pub fn text(&self, name: &str) -> Option<&str> {
        self.traits.get(name).and_then(atomos_json::Value::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::{Ordered, read};

    #[test]
    fn a_shape_s_members_keep_the_order_the_document_gives_them() {
        let model = read(
            br#"{"smithy": "2.0", "shapes": {"a#E": {"type": "enum", "members": {
                "Z": {"target": "smithy.api#Unit", "traits": {"smithy.api#enumValue": "z"}},
                "A": {"target": "smithy.api#Unit"}}}}}"#,
        )
        .expect("a model");
        let shape = &model.shapes["a#E"];
        let names: Vec<&str> = shape
            .members
            .0
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(names, ["Z", "A"]);
        assert_eq!(shape.members.0[0].1.text(super::ENUM_VALUE), Some("z"));
        assert_eq!(shape.members.0[1].1.text(super::ENUM_VALUE), None);
        assert!(shape.members.0[0].1.has(super::ENUM_VALUE));
        assert_eq!(shape.text(super::HTTP), None);
    }

    #[test]
    fn json_that_is_no_model_is_refused() {
        let refused = read(b"[]").expect_err("no model");
        assert_eq!(refused.to_string(), "the model is no Smithy model in JSON");
        // Members that are no object.
        assert!(read(br#"{"shapes": {"a#E": {"type": "enum", "members": []}}}"#).is_err());
        assert_eq!(Ordered::<u8>::default(), Ordered(Vec::new()));
    }
}
