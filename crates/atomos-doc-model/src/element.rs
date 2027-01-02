// SPDX-License-Identifier: Apache-2.0

//! What every type of the model is: an [`Element`] -- written as JSON and
//! read from it through serde, its attributes beside the type, and
//! described by JSON Schema 2020-12 by its own implementation beside them,
//! so that the schema is generated from the types and never written apart
//! from them (decision 0314 §4) -- and the few shapes every part is built
//! of.
//!
//! **Never an empty field** (Q-461) is a property of these shapes, not a
//! check: a [`Text`] holds at least one character that is not white space,
//! a [`List`] at least one item, a [`Listing`] its items or the reason
//! there are none, an [`Applicability`] a part's content or the reason it
//! does not apply; and each is read as strictly as it is made. **Integers
//! and strings only**: [`Element`] is implemented for [`Text`] and the
//! model's own types, its integers each narrowed to what it counts, and for
//! no floating-point number, so a model that holds one has no schema and
//! does not compile.

use std::collections::BTreeMap;

use atomos_json::{Map, Value};
use serde::de::{self, DeserializeOwned};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The `$defs` of the schema being generated: each named type's schema,
/// by the name its references use.
#[derive(Debug, Default)]
pub struct Definitions {
    /// Each type's schema by its name.
    pub(crate) named: BTreeMap<&'static str, Value>,
}

impl Definitions {
    /// A reference to the definition called `name`, which `schema` gives
    /// the first time it is asked for.
    pub(crate) fn reference(
        &mut self,
        name: &'static str,
        schema: impl FnOnce(&mut Self) -> Value,
    ) -> Value {
        if !self.named.contains_key(name) {
            // Reserved first, so that a type reached again while its own
            // schema is made is referred to, not made twice.
            self.named.insert(name, Value::Null);
            let made = schema(self);
            self.named.insert(name, made);
        }
        object(vec![("$ref", Value::from(format!("#/$defs/{name}")))])
    }
}

/// A type of the model: written as JSON and read from it through serde,
/// and described by JSON Schema, the three side by side.
pub trait Element: Serialize + DeserializeOwned {
    /// Its schema: a reference into `definitions` for a type with a name, or
    /// the schema itself.
    fn schema(definitions: &mut Definitions) -> Value;
}

/// A JSON object of `members`.
pub(crate) fn object(members: Vec<(&str, Value)>) -> Value {
    Value::Object(
        members
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect::<Map<String, Value>>(),
    )
}

/// A JSON array of the words `words`.
fn words(words: &[&str]) -> Value {
    Value::Array(words.iter().map(|word| Value::from(*word)).collect())
}

/// The schema of a record of `members`, each required and no other
/// allowed.
pub(crate) fn record(members: Vec<(&str, Value)>) -> Value {
    let required: Vec<&str> = members.iter().map(|(name, _)| *name).collect();
    object(vec![
        ("type", Value::from("object")),
        ("properties", object(members)),
        ("required", words(&required)),
        ("additionalProperties", Value::Bool(false)),
    ])
}

/// The schema of a choice among `variants`: an object of exactly one
/// member, named for the variant, holding its content.
pub(crate) fn choice(variants: Vec<(&str, Value)>) -> Value {
    object(vec![(
        "oneOf",
        Value::Array(
            variants
                .into_iter()
                .map(|(name, schema)| record(vec![(name, schema)]))
                .collect(),
        ),
    )])
}

/// The schema of one of `words`.
pub(crate) fn enumeration(words: &[&str]) -> Value {
    object(vec![
        ("type", Value::from("string")),
        ("enum", self::words(words)),
    ])
}

/// Text for a person: at least one character that is not white space, so
/// that no field of the model is empty (Q-461).
///
/// ```compile_fail
/// // A text is made by its constructor alone, which refuses an empty one.
/// let empty = atomos_doc_model::Text(String::new());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Text(String);

/// Whether `character` is white space as the schema's pattern `\S` reads
/// it: ECMA-262's `\s`, its white space (section 12.2: tab, vertical tab,
/// form feed, space, U+00A0, U+FEFF and Unicode's `Zs`) and its line
/// terminators (section 12.3). Not Rust's `char::is_whitespace`, which
/// takes U+0085 and leaves U+FEFF, so that a text the type takes is one
/// its schema takes, and no other.
fn is_white_space(character: char) -> bool {
    matches!(
        character,
        '\t'..='\r'
            | ' '
            | '\u{A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
            | '\u{FEFF}'
    )
}

atomos_error::error! {
    /// Text that is empty or white space alone, which no field of the model
    /// holds.
    #[error("an empty text, which no field of the release document holds (Q-461)")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Empty;
}

impl Text {
    /// `text`, where it holds a character that is not white space.
    ///
    /// # Errors
    ///
    /// [`Empty`] where it holds none.
    pub fn new(text: impl Into<String>) -> Result<Self, Empty> {
        let text = text.into();
        if text.chars().all(is_white_space) {
            Err(Empty)
        } else {
            Ok(Self(text))
        }
    }

    /// The text.
    #[must_use]
    pub fn as_text(&self) -> &str {
        &self.0
    }
}

impl Serialize for Text {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?).map_err(de::Error::custom)
    }
}

impl Element for Text {
    fn schema(_: &mut Definitions) -> Value {
        // ECMA-262's `\S`, which a JSON Schema pattern is read as: a
        // character that is not white space, somewhere.
        object(vec![
            ("type", Value::from("string")),
            ("pattern", Value::from("\\S")),
        ])
    }
}

/// One item at least, in the order given.
///
/// ```compile_fail
/// // A list is made by its constructor alone, which refuses an empty one.
/// let empty: atomos_doc_model::List<atomos_doc_model::Text> = atomos_doc_model::List(Vec::new());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct List<T>(Vec<T>);

impl<T> List<T> {
    /// `items`, where there is one at least.
    ///
    /// # Errors
    ///
    /// [`Empty`] where there is none.
    pub fn new(items: Vec<T>) -> Result<Self, Empty> {
        if items.is_empty() {
            Err(Empty)
        } else {
            Ok(Self(items))
        }
    }

    /// The items.
    #[must_use]
    pub fn items(&self) -> &[T] {
        &self.0
    }
}

impl<T: Serialize> Serialize for List<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for List<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(Vec::deserialize(deserializer)?)
            .map_err(|Empty| de::Error::invalid_length(0, &"an array of one item at least"))
    }
}

impl<T: Element> Element for List<T> {
    fn schema(definitions: &mut Definitions) -> Value {
        object(vec![
            ("type", Value::from("array")),
            ("items", T::schema(definitions)),
            ("minItems", Value::from(1)),
        ])
    }
}

/// Items, or the reason there are none: a list that may be empty says why
/// it is (Q-461).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Listing<T> {
    /// The items, one at least.
    Of(List<T>),
    /// Why there is none.
    None(Text),
}

impl<T> Listing<T> {
    /// `items`, or `why` where there is none.
    #[must_use]
    pub fn of(items: Vec<T>, why: Text) -> Self {
        List::new(items).map_or(Self::None(why), Self::Of)
    }
}

impl<T: Element> Element for Listing<T> {
    fn schema(definitions: &mut Definitions) -> Value {
        choice(vec![
            ("of", List::<T>::schema(definitions)),
            ("none", Text::schema(definitions)),
        ])
    }
}

/// A part of the document for the project: present with its content, or
/// not applicable with the reason -- one row of the document's "not
/// applicable" table, never an empty part (decision 0314 §1, Q-461).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Applicability<T> {
    /// The part, as it holds for the project.
    Present(T),
    /// Why the part does not apply to the project.
    NotApplicable(Text),
}

impl<T: Element> Element for Applicability<T> {
    fn schema(definitions: &mut Definitions) -> Value {
        choice(vec![
            ("present", T::schema(definitions)),
            ("not_applicable", Text::schema(definitions)),
        ])
    }
}

#[cfg(test)]
mod tests {
    use atomos_json::Value;
    use atomos_json::canonical;

    use super::{Applicability, Definitions, Element, Empty, List, Listing, Text};

    /// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_type_referred_to_again_is_defined_once() {
        let mut definitions = Definitions::default();
        let mut made = 0;
        let mut schema = |_: &mut Definitions| {
            made += 1;
            Value::Null
        };
        let first = definitions.reference("text", &mut schema);
        let again = definitions.reference("text", &mut schema);
        assert_eq!(first, again);
        assert_eq!(first, atomos_json::json!({"$ref": "#/$defs/text"}));
        assert_eq!(made, 1);
        assert_eq!(definitions.named.len(), 1);
    }

    /// The refusal of `input` read as a `T`, said; empty where it is one.
    fn refusal<T: Element>(input: &str) -> String {
        atomos_json::from_str::<T>(input)
            .err()
            .map_or_else(String::new, |refused| refused.to_string())
    }

    /// Verifies: REQ-DOCUMENT-2. Technique: partition. Oracle: specification.
    /// A value of another kind is refused, the error saying what belongs
    /// there and the column it is found at.
    #[test]
    fn a_value_of_another_kind_is_refused_naming_what_belongs_there() {
        assert_eq!(
            refusal::<Text>("1"),
            "invalid type: an integer, expected a string at line 1 column 1"
        );
        assert!(
            refusal::<List<Text>>("[1]").contains("expected a string at line 1 column 2"),
            "{}",
            refusal::<List<Text>>("[1]")
        );
        assert!(refusal::<List<Text>>("1").contains("expected a sequence"));
        let unknown = refusal::<Listing<Text>>(r#"{"some":1}"#);
        assert!(
            unknown.starts_with("unknown variant, expected `of` or `none`"),
            "{unknown}"
        );
        let unknown = refusal::<Applicability<Text>>(r#"{"other":null}"#);
        assert!(
            unknown.starts_with("unknown variant, expected `present` or `not_applicable`"),
            "{unknown}"
        );
    }

    /// Verifies: REQ-DOCUMENT-2. Technique: boundary. Oracle: specification.
    #[test]
    fn a_text_of_white_space_alone_is_refused_as_empty() {
        assert_eq!(Text::new(""), Err(Empty));
        assert_eq!(Text::new(" \t\n"), Err(Empty));
        // ECMA-262's white space, which the schema's `\S` reads, at the
        // edges where it parts from Unicode's: U+FEFF is white space,
        // U+0085 is not.
        assert_eq!(Text::new("\u{feff}\u{3000}\u{2029}\u{b}"), Err(Empty));
        assert_eq!(
            Text::new("\u{85}").map(|text| text.as_text().to_owned()),
            Ok("\u{85}".to_owned())
        );
        assert_eq!(
            Text::new(" a ").map(|text| text.as_text().to_owned()),
            Ok(" a ".to_owned())
        );
        assert_eq!(
            refusal::<Text>(r#"" ""#),
            "an empty text, which no field of the release document holds (Q-461)"
        );
        // Within an array or an object, the refusal says where it stands.
        let within = refusal::<Listing<Text>>(r#"{"of":["a"," "]}"#);
        assert!(
            within.starts_with("an empty text, which no field")
                && within.contains(" at line 1 column "),
            "{within}"
        );
    }

    /// Verifies: REQ-DOCUMENT-2. Technique: boundary. Oracle: specification.
    #[test]
    fn a_list_without_items_is_refused_as_empty() {
        assert_eq!(List::<Text>::new(Vec::new()), Err(Empty));
        assert!(
            Listing::<Text>::of(
                Vec::new(),
                Text::new("none raised").unwrap_or_else(|_| unreachable!("a text"))
            )
            .eq(&Listing::None(
                Text::new("none raised").unwrap_or_else(|_| unreachable!("a text"))
            ))
        );
        assert_eq!(
            refusal::<List<Text>>("[]"),
            "invalid length 0, expected an array of one item at least"
        );
    }

    /// Verifies: REQ-DOCUMENT-1, REQ-DOCUMENT-2. Technique: partition. Oracle: specification.
    /// Each shape is written as its schema describes it, and read back.
    #[test]
    fn each_shape_is_written_as_its_schema_describes_it_and_read_back() {
        let text = |words: &str| Text::new(words).unwrap_or_else(|_| unreachable!("a text"));
        let list = List::new(vec![text("a"), text("b")]).unwrap_or_else(|_| unreachable!("two"));
        let cases: [(Applicability<Listing<Text>>, &str); 3] = [
            (
                Applicability::Present(Listing::Of(list)),
                r#"{"present":{"of":["a","b"]}}"#,
            ),
            (
                Applicability::Present(Listing::None(text("none"))),
                r#"{"present":{"none":"none"}}"#,
            ),
            (
                Applicability::NotApplicable(text("why")),
                r#"{"not_applicable":"why"}"#,
            ),
        ];
        for (shape, written) in cases {
            assert_eq!(canonical::to_string(&shape).ok().as_deref(), Some(written));
            let read: Applicability<Listing<Text>> =
                canonical::from_slice(written.as_bytes()).expect("read back");
            assert_eq!(read, shape);
        }
        let mut definitions = Definitions::default();
        assert_eq!(
            Applicability::<Listing<Text>>::schema(&mut definitions),
            atomos_json::json!({"oneOf": [
                {
                    "type": "object",
                    "properties": {"present": {"oneOf": [
                        {
                            "type": "object",
                            "properties": {"of": {
                                "type": "array",
                                "items": {"type": "string", "pattern": "\\S"},
                                "minItems": 1,
                            }},
                            "required": ["of"],
                            "additionalProperties": false,
                        },
                        {
                            "type": "object",
                            "properties": {"none": {"type": "string", "pattern": "\\S"}},
                            "required": ["none"],
                            "additionalProperties": false,
                        },
                    ]}},
                    "required": ["present"],
                    "additionalProperties": false,
                },
                {
                    "type": "object",
                    "properties": {"not_applicable": {"type": "string", "pattern": "\\S"}},
                    "required": ["not_applicable"],
                    "additionalProperties": false,
                },
            ]})
        );
    }

    /// Verifies: REQ-DOCUMENT-2. Technique: partition. Oracle: specification.
    /// A choice is an object of exactly one member: none, two, or a word
    /// for a variant with content is refused.
    #[test]
    fn a_choice_is_an_object_of_exactly_one_member() {
        for input in [
            "{}",
            r#"{"none":"a","of":["b"]}"#,
            r#""none""#,
            r#"{"none":null}"#,
        ] {
            assert!(
                canonical::from_slice::<Listing<Text>>(input.as_bytes()).is_err(),
                "{input}"
            );
        }
    }
}
