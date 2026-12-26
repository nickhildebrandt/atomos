// SPDX-License-Identifier: Apache-2.0

//! What every type of the model is: an [`Element`] -- encoded as JSON,
//! decoded from it and described by JSON Schema 2020-12, the three from
//! one implementation side by side, so that the schema is generated from
//! the types and never written apart from them (decision 0314 §4) -- and
//! the few shapes every part is built of.
//!
//! **Never an empty field** (Q-461) is a property of these shapes, not a
//! check: a [`Text`] holds at least one character that is not white space,
//! a [`List`] at least one item, a [`Listing`] its items or the reason
//! there are none, an [`Applicability`] a part's content or the reason it
//! does not apply. **Integers and strings only**: [`Element`] is
//! implemented for [`Integer`] and [`Text`] and the model's own types, and
//! for no floating-point number, so a model that holds one does not
//! compile.

use std::collections::BTreeMap;

use crate::json::{Integer, Value};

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
        object(vec![("$ref", Value::Text(format!("#/$defs/{name}")))])
    }
}

/// Why a JSON value is not the element it was read as.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{at}: {problem}")]
pub struct Malformed {
    /// Where, as an RFC 6901 JSON Pointer from the document's root.
    pub at: String,
    /// What is wrong there.
    pub problem: String,
}

/// A type of the model: encoded as JSON, decoded from it, and described by
/// JSON Schema, the three side by side.
pub trait Element: Sized {
    /// Its JSON.
    fn encode(&self) -> Value;

    /// The element `value` is, `at` a JSON Pointer.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where `value` is not one.
    fn decode(value: &Value, at: &str) -> Result<Self, Malformed>;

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
            .collect(),
    )
}

/// A JSON array of the words `words`.
fn words(words: &[&str]) -> Value {
    Value::Array(
        words
            .iter()
            .map(|word| Value::Text((*word).to_owned()))
            .collect(),
    )
}

/// The refusal of `value` `at` its place for want of `expected`.
pub(crate) fn wrong(at: &str, expected: &str) -> Malformed {
    Malformed {
        at: at.to_owned(),
        problem: format!("expected {expected}"),
    }
}

/// The JSON Pointer of the member `name` below `at` (RFC 6901 §3).
fn below(at: &str, name: &str) -> String {
    format!("{at}/{}", name.replace('~', "~0").replace('/', "~1"))
}

/// The members of a record being decoded: each taken once by its name, and
/// none left over.
pub(crate) struct Members<'a> {
    /// The record's place.
    at: &'a str,
    /// Its members not yet taken.
    left: Vec<&'a (String, Value)>,
}

impl<'a> Members<'a> {
    /// The members of `value`, a record `at` its place.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where `value` is no object.
    pub(crate) fn of(value: &'a Value, at: &'a str) -> Result<Self, Malformed> {
        match value {
            Value::Object(members) => Ok(Self {
                at,
                left: members.iter().collect(),
            }),
            _ => Err(wrong(at, "an object")),
        }
    }

    /// The member `name`, decoded.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where it is missing or not what it is read as.
    pub(crate) fn take<T: Element>(&mut self, name: &str) -> Result<T, Malformed> {
        let place = self
            .left
            .iter()
            .position(|(member, _)| member == name)
            .ok_or_else(|| Malformed {
                at: self.at.to_owned(),
                problem: format!("the member {name} is missing"),
            })?;
        let (_, value) = self.left.swap_remove(place);
        T::decode(value, &below(self.at, name))
    }

    /// The end of the record.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where a member is left that the record does not have.
    pub(crate) fn end(self) -> Result<(), Malformed> {
        match self.left.first() {
            None => Ok(()),
            Some((name, _)) => Err(Malformed {
                at: self.at.to_owned(),
                problem: format!("the record has no member {name}"),
            }),
        }
    }
}

/// The schema of a record of `members`, each required and no other
/// allowed.
pub(crate) fn record(members: Vec<(&str, Value)>) -> Value {
    let required: Vec<&str> = members.iter().map(|(name, _)| *name).collect();
    object(vec![
        ("type", Value::Text("object".to_owned())),
        ("properties", object(members)),
        ("required", words(&required)),
        ("additionalProperties", Value::Boolean(false)),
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

/// The variant of a choice `value` is, `at` its place: its name, its
/// content and the content's place.
///
/// # Errors
///
/// [`Malformed`] where `value` is no object of exactly one member.
pub(crate) fn variant<'a>(
    value: &'a Value,
    at: &str,
) -> Result<(&'a str, &'a Value, String), Malformed> {
    match value {
        Value::Object(members) => match members.as_slice() {
            [(name, content)] => Ok((name.as_str(), content, below(at, name))),
            _ => Err(wrong(at, "an object of exactly one member")),
        },
        _ => Err(wrong(at, "an object of exactly one member")),
    }
}

/// The schema of one of `words`.
pub(crate) fn enumeration(words: &[&str]) -> Value {
    object(vec![
        ("type", Value::Text("string".to_owned())),
        ("enum", self::words(words)),
    ])
}

/// The word of `all` that `value` is, `at` its place, by `word`.
///
/// # Errors
///
/// [`Malformed`] where `value` is none of them.
pub(crate) fn word_of<T: Copy>(
    value: &Value,
    at: &str,
    all: &[T],
    word: fn(T) -> &'static str,
) -> Result<T, Malformed> {
    if let Value::Text(text) = value
        && let Some(found) = all.iter().find(|candidate| word(**candidate) == text)
    {
        return Ok(*found);
    }
    let said: Vec<&str> = all.iter().map(|candidate| word(*candidate)).collect();
    Err(wrong(at, &format!("one of {}", said.join(", "))))
}

impl Element for Integer {
    fn encode(&self) -> Value {
        Value::Integer(*self)
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        match value {
            Value::Integer(integer) => Ok(*integer),
            _ => Err(wrong(at, "an integer")),
        }
    }

    fn schema(_: &mut Definitions) -> Value {
        object(vec![
            ("type", Value::Text("integer".to_owned())),
            ("minimum", Value::Integer(Integer::MIN)),
            ("maximum", Value::Integer(Integer::MAX)),
        ])
    }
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

/// Text that is empty or white space alone, which no field of the model
/// holds.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("an empty text, which no field of the release document holds (Q-461)")]
pub struct Empty;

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

impl Element for Text {
    fn encode(&self) -> Value {
        Value::Text(self.0.clone())
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        match value {
            Value::Text(text) => {
                Self::new(text.clone()).map_err(|_| wrong(at, "a text that is not empty"))
            }
            _ => Err(wrong(at, "a text")),
        }
    }

    fn schema(_: &mut Definitions) -> Value {
        // ECMA-262's `\S`, which a JSON Schema pattern is read as: a
        // character that is not white space, somewhere.
        object(vec![
            ("type", Value::Text("string".to_owned())),
            ("pattern", Value::Text("\\S".to_owned())),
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

impl<T: Element> Element for List<T> {
    fn encode(&self) -> Value {
        Value::Array(self.0.iter().map(Element::encode).collect())
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let Value::Array(items) = value else {
            return Err(wrong(at, "an array"));
        };
        let decoded = items
            .iter()
            .enumerate()
            .map(|(index, item)| T::decode(item, &format!("{at}/{index}")))
            .collect::<Result<Vec<T>, Malformed>>()?;
        Self::new(decoded).map_err(|_| wrong(at, "an array of one item at least"))
    }

    fn schema(definitions: &mut Definitions) -> Value {
        object(vec![
            ("type", Value::Text("array".to_owned())),
            ("items", T::schema(definitions)),
            ("minItems", Value::Integer(Integer::from(1_u8))),
        ])
    }
}

/// Items, or the reason there are none: a list that may be empty says why
/// it is (Q-461).
#[derive(Debug, Clone, PartialEq, Eq)]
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
    fn encode(&self) -> Value {
        match self {
            Self::Of(items) => object(vec![("of", items.encode())]),
            Self::None(why) => object(vec![("none", why.encode())]),
        }
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let (name, content, place) = variant(value, at)?;
        match name {
            "of" => Ok(Self::Of(List::decode(content, &place)?)),
            "none" => Ok(Self::None(Text::decode(content, &place)?)),
            _ => Err(wrong(at, "of or none")),
        }
    }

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applicability<T> {
    /// The part, as it holds for the project.
    Present(T),
    /// Why the part does not apply to the project.
    NotApplicable(Text),
}

impl<T: Element> Element for Applicability<T> {
    fn encode(&self) -> Value {
        match self {
            Self::Present(content) => object(vec![("present", content.encode())]),
            Self::NotApplicable(why) => object(vec![("not_applicable", why.encode())]),
        }
    }

    fn decode(value: &Value, at: &str) -> Result<Self, Malformed> {
        let (name, content, place) = variant(value, at)?;
        match name {
            "present" => Ok(Self::Present(T::decode(content, &place)?)),
            "not_applicable" => Ok(Self::NotApplicable(Text::decode(content, &place)?)),
            _ => Err(wrong(at, "present or not_applicable")),
        }
    }

    fn schema(definitions: &mut Definitions) -> Value {
        choice(vec![
            ("present", T::schema(definitions)),
            ("not_applicable", Text::schema(definitions)),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Applicability, Definitions, Element, Empty, List, Listing, Members, Text, below, object,
        variant, word_of,
    };
    use crate::json::{Integer, Value};

    /// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_type_referred_to_again_is_defined_once() {
        let mut definitions = Definitions::default();
        let mut made = 0;
        let first = definitions.reference("text", |_| {
            made += 1;
            Value::Null
        });
        let again = definitions.reference("text", |_| {
            made += 1;
            Value::Null
        });
        assert_eq!(first, again);
        assert_eq!(made, 1);
        assert_eq!(definitions.named.len(), 1);
    }

    /// The word of the numbers 1 and 2.
    fn numeral(number: u8) -> &'static str {
        if number == 1 { "one" } else { "two" }
    }

    /// Verifies: REQ-DOCUMENT-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_value_of_another_kind_is_refused_at_its_place_naming_what_belongs_there() {
        let one = Value::Integer(Integer::from(1_u8));
        let refused = Integer::decode(&Value::Text("1".to_owned()), "/a").expect_err("a text");
        assert_eq!(
            (refused.at.as_str(), refused.problem.as_str()),
            ("/a", "expected an integer")
        );
        assert_eq!(
            Text::decode(&one, "/b").map_err(|refused| refused.at),
            Err("/b".to_owned())
        );
        assert!(List::<Text>::decode(&one, "/c").is_err());
        let item = List::<Text>::decode(&Value::Array(vec![one.clone()]), "/d");
        assert_eq!(item.map_err(|refused| refused.at), Err("/d/0".to_owned()));
        let other = object(vec![("some", one)]);
        assert!(Listing::<Text>::decode(&other, "/e").is_err());
        let word = word_of(&Value::Text("three".to_owned()), "/f", &[1_u8, 2], numeral);
        assert_eq!(
            word.expect_err("no word").problem,
            "expected one of one, two"
        );
        assert_eq!(
            word_of(&Value::Text("two".to_owned()), "/f", &[1_u8, 2], numeral),
            Ok(2)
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
    }

    /// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_pointer_escapes_the_tilde_and_the_solidus_of_a_member_s_name() {
        assert_eq!(below("/a", "b~/c"), "/a/b~0~1c");
    }

    /// Verifies: REQ-DOCUMENT-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_record_refuses_a_missing_and_an_unknown_member() {
        let value = Value::Object(vec![(
            "known".to_owned(),
            Value::Integer(Integer::from(1_u8)),
        )]);
        let mut members = Members::of(&value, "").unwrap_or_else(|_| unreachable!("an object"));
        let missing = members.take::<Integer>("absent");
        assert_eq!(
            missing.map_err(|malformed| malformed.problem),
            Err("the member absent is missing".to_owned())
        );
        let unknown = Members::of(&value, "").and_then(Members::end);
        assert_eq!(
            unknown.map_err(|malformed| malformed.problem),
            Err("the record has no member known".to_owned())
        );
        assert!(Members::of(&Value::Null, "").is_err());
    }

    /// Verifies: REQ-DOCUMENT-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_choice_is_an_object_of_exactly_one_member() {
        assert!(variant(&Value::Object(Vec::new()), "").is_err());
        assert!(variant(&Value::Null, "").is_err());
        let applicability = Applicability::<Text>::decode(
            &Value::Object(vec![("other".to_owned(), Value::Null)]),
            "",
        );
        assert!(applicability.is_err());
        let listing =
            Listing::<Text>::decode(&Value::Object(vec![("other".to_owned(), Value::Null)]), "");
        assert!(listing.is_err());
    }
}
