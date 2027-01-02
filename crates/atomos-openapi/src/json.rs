// SPDX-License-Identifier: Apache-2.0

//! A JSON text read as I-JSON (RFC 7493) reads it: a value whose objects
//! name no member twice, kept in the order it was written, and the JSON
//! Pointer (RFC 6901) that names a place in it.
//!
//! The text is read by the workspace's one JSON reader, `atomos_json`,
//! through a visitor of this module's: an object that names a member twice
//! is refused where the second one stands, rather than read as its last
//! value, as a map would read it, so that no reader of a document takes
//! another meaning from it than this one did (RFC 7493 §2.3). Its depth is
//! `atomos_json`'s bound, 128 levels.

use std::fmt;
use std::str::FromStr;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

/// The largest magnitude of an integer I-JSON holds exactly, 2^53 - 1
/// (RFC 7493 §2.2).
pub const LARGEST_EXACT: i128 = 9_007_199_254_740_991;

/// A number as the text writes it: an integer, or a number with a
/// fraction or an exponent.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Number {
    /// An integer, of any magnitude a 64-bit integer holds, signed or not.
    Integer(i128),
    /// A number with a fraction or an exponent, or an integer beyond 64
    /// bits, as the nearest IEEE 754 double.
    Fraction(f64),
}

impl Number {
    /// Whether the number is one an IEEE 754 double holds exactly, as
    /// I-JSON asks: an integer within [`LARGEST_EXACT`], or a fraction.
    #[must_use]
    pub fn is_exact(self) -> bool {
        match self {
            Self::Integer(integer) => integer.abs() <= LARGEST_EXACT,
            Self::Fraction(_) => true,
        }
    }

    /// The number as a double, the nearest one where it holds no exact
    /// one.
    #[must_use]
    #[expect(
        clippy::cast_precision_loss,
        reason = "a schema's bound is compared as JSON Schema compares numbers, as doubles"
    )]
    pub fn value(self) -> f64 {
        match self {
            Self::Integer(integer) => integer as f64,
            Self::Fraction(fraction) => fraction,
        }
    }
}

impl fmt::Display for Number {
    /// The number as JSON text that reads back as itself: an integer as its
    /// digits, a fraction in the shortest form that is its double, always
    /// with a point or an exponent -- `1.0`, `-0.0`, `1e300` -- so that it is
    /// read back as a fraction again.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Integer(integer) => write!(formatter, "{integer}"),
            Self::Fraction(fraction) => write!(formatter, "{fraction:?}"),
        }
    }
}

/// A JSON value: its objects' members in the order they were written, each
/// name once.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    /// `null`.
    Null,
    /// `true` or `false`.
    Boolean(bool),
    /// A number.
    Number(Number),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Json>),
    /// An object: its members, each name once, in their order.
    Object(Vec<(String, Json)>),
}

impl Json {
    /// What kind of value it is, as a sentence names it: `null`, `a
    /// boolean`, `a number`, `a string`, `an array`, `an object`.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Boolean(_) => "a boolean",
            Self::Number(_) => "a number",
            Self::String(_) => "a string",
            Self::Array(_) => "an array",
            Self::Object(_) => "an object",
        }
    }

    /// The member `name` of an object; none for another value or a name
    /// it does not hold.
    #[must_use]
    pub fn member(&self, name: &str) -> Option<&Self> {
        match self {
            Self::Object(members) => members
                .iter()
                .find(|(member, _)| member == name)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    /// The value a JSON Pointer names within this one, where it names one:
    /// an array's item by an index of RFC 6901 §4, `0` or digits without a
    /// leading zero, nothing else.
    #[must_use]
    pub fn at(&self, pointer: &Pointer) -> Option<&Self> {
        pointer
            .steps
            .iter()
            .try_fold(self, |value, token| match value {
                Self::Object(_) => value.member(token),
                Self::Array(items) => Some(token)
                    .filter(|token| {
                        *token == "0"
                            || (!token.starts_with('0')
                                && !token.is_empty()
                                && token.bytes().all(|byte| byte.is_ascii_digit()))
                    })
                    .and_then(|token| token.parse::<usize>().ok())
                    .and_then(|index| items.get(index)),
                _ => None,
            })
    }
}

impl fmt::Display for Json {
    /// The value as compact JSON text, a string escaped as JSON escapes
    /// it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => formatter.write_str("null"),
            Self::Boolean(value) => write!(formatter, "{value}"),
            Self::Number(number) => write!(formatter, "{number}"),
            Self::String(text) => write!(formatter, "{}", quoted(text)),
            Self::Array(items) => {
                formatter.write_str("[")?;
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(",")?;
                    }
                    write!(formatter, "{item}")?;
                }
                formatter.write_str("]")
            }
            Self::Object(members) => {
                formatter.write_str("{")?;
                for (index, (name, value)) in members.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(",")?;
                    }
                    write!(formatter, "{}:{value}", quoted(name))?;
                }
                formatter.write_str("}")
            }
        }
    }
}

/// `text` as a JSON string, quoted and escaped.
fn quoted(text: &str) -> String {
    atomos_json::Value::String(text.to_owned()).to_string()
}

/// The visitor that reads a value, and refuses an object that names a
/// member twice.
struct Reading;

impl<'de> Visitor<'de> for Reading {
    type Value = Json;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Json, E> {
        Ok(Json::Boolean(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Json, E> {
        Ok(Json::Number(Number::Integer(i128::from(value))))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Json, E> {
        Ok(Json::Number(Number::Integer(i128::from(value))))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Json, E> {
        Ok(Json::Number(Number::Fraction(value)))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Json, E> {
        Ok(Json::String(value.to_owned()))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Json, A::Error> {
        let mut read = Vec::new();
        while let Some(item) = items.next_element::<Json>()? {
            read.push(item);
        }
        Ok(Json::Array(read))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Json, A::Error> {
        let mut read: Vec<(String, Json)> = Vec::new();
        while let Some(name) = members.next_key::<String>()? {
            if read.iter().any(|(member, _)| *member == name) {
                return Err(de::Error::custom(format!(
                    "the member {} is named twice in one object, which I-JSON refuses \
                     (RFC 7493 \u{a7}2.3)",
                    quoted(&name)
                )));
            }
            let value = members.next_value::<Json>()?;
            read.push((name, value));
        }
        Ok(Json::Object(read))
    }
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Reading)
    }
}

atomos_error::error! {
    /// Why a text is no JSON this module reads.
    #[error("line {line}, column {column}: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Malformed {
        /// The line it stops at, from one.
        pub line: usize,
        /// The column it stops at, from one.
        pub column: usize,
        /// What is wrong there, as the reader says it.
        pub why: String,
    }
}

/// `input` read as one JSON value, its objects each naming a member once.
///
/// # Errors
///
/// [`Malformed`] where the input is no JSON text, or an object in it names
/// a member twice.
pub fn read(input: &[u8]) -> Result<Json, Malformed> {
    atomos_json::from_slice::<Json>(input).map_err(|error| Malformed {
        line: error.line(),
        column: error.column(),
        why: atomos_error::said(&error),
    })
}

/// A JSON Pointer (RFC 6901): the place of a value in a document, as the
/// names and indices that lead to it from its root.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Pointer {
    steps: Vec<String>,
}

impl Pointer {
    /// The document's root, the empty pointer.
    #[must_use]
    pub fn root() -> Self {
        Self::default()
    }

    /// The place of the member or the item `token` within this one.
    #[must_use]
    pub fn join(&self, token: impl fmt::Display) -> Self {
        let mut steps = self.steps.clone();
        steps.push(token.to_string());
        Self { steps }
    }

    /// The names and indices that lead to the place, unescaped: RFC
    /// 6901's reference tokens.
    #[must_use]
    pub fn steps(&self) -> &[String] {
        &self.steps
    }
}

atomos_error::error! {
    /// A text that is no JSON Pointer: neither empty nor beginning with `/`, or
    /// with a `~` that is not `~0` or `~1` (RFC 6901 §3).
    #[error(
        "\"{text}\" is no JSON Pointer: one is empty, or each token after a '/', '~' written '~0' and '/' written '~1'"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unpointed {
        /// The text.
        pub text: String,
    }
}

impl FromStr for Pointer {
    type Err = Unpointed;

    /// The pointer `text` reads as: empty, or each token after a `/`, `~0`
    /// for `~` and `~1` for `/`.
    fn from_str(text: &str) -> Result<Self, Unpointed> {
        let unpointed = || Unpointed {
            text: text.to_owned(),
        };
        if text.is_empty() {
            return Ok(Self::root());
        }
        let rest = text.strip_prefix('/').ok_or_else(unpointed)?;
        let mut steps = Vec::new();
        for token in rest.split('/') {
            let mut unescaped = String::new();
            let mut characters = token.chars();
            while let Some(character) = characters.next() {
                if character == '~' {
                    match characters.next() {
                        Some('0') => unescaped.push('~'),
                        Some('1') => unescaped.push('/'),
                        _ => return Err(unpointed()),
                    }
                } else {
                    unescaped.push(character);
                }
            }
            steps.push(unescaped);
        }
        Ok(Self { steps })
    }
}

impl fmt::Display for Pointer {
    /// The pointer as RFC 6901 writes it: each token after a `/`, `~`
    /// written `~0` and `/` written `~1`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for token in &self.steps {
            let escaped = token.replace('~', "~0").replace('/', "~1");
            write!(formatter, "/{escaped}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde::Deserialize as _;

    use super::{Json, LARGEST_EXACT, Number, Pointer, read};

    /// Verifies: REQ-API-2. Technique: partition, each kind of value.
    /// Oracle: RFC 8259's grammar, the members in their written order.
    #[test]
    fn every_kind_of_value_is_read_in_its_order() {
        let read = read(br#"{"b": [1, -2, 2.5, "x", true, null], "a": {}}"#);
        assert_eq!(
            read,
            Ok(Json::Object(vec![
                (
                    "b".to_owned(),
                    Json::Array(vec![
                        Json::Number(Number::Integer(1)),
                        Json::Number(Number::Integer(-2)),
                        Json::Number(Number::Fraction(2.5)),
                        Json::String("x".to_owned()),
                        Json::Boolean(true),
                        Json::Null,
                    ])
                ),
                ("a".to_owned(), Json::Object(Vec::new())),
            ]))
        );
    }

    /// Verifies: REQ-API-2. Technique: partition, a member named twice at
    /// the top and deep down. Oracle: RFC 7493 §2.3.
    #[test]
    fn an_object_that_names_a_member_twice_is_refused_where_the_second_stands() {
        for (text, name) in [
            (r#"{"a": 1, "a": 2}"#, "a"),
            (r#"[{"x": {"y": 0, "y": 0}}]"#, "y"),
        ] {
            let refused = read(text.as_bytes()).expect_err("a member twice");
            // The second name, from its opening quote to its colon: the
            // column the reader stops at in it is no part of RFC 7493's.
            let quote = text.rfind(&format!("\"{name}\"")).expect("named") + 1;
            let colon = quote + name.len() + 2;
            assert_eq!(refused.line, 1, "{text}");
            assert!(
                (quote..=colon).contains(&refused.column),
                "{text}: {}",
                refused.column
            );
            assert!(refused.why.contains("named twice"), "{}", refused.why);
        }
    }

    /// Verifies: REQ-API-2. Technique: boundary, either side of 2^53 - 1.
    /// Oracle: RFC 7493 §2.2.
    #[test]
    fn an_integer_is_exact_up_to_two_to_the_fifty_third_less_one() {
        assert!(Number::Integer(LARGEST_EXACT).is_exact());
        assert!(Number::Integer(-LARGEST_EXACT).is_exact());
        assert!(!Number::Integer(LARGEST_EXACT + 1).is_exact());
        assert!(Number::Fraction(0.5).is_exact());
        assert!((Number::Integer(3).value() - 3.0).abs() < f64::EPSILON);
        assert_eq!(Number::Fraction(0.5).to_string(), "0.5");
        assert!((Number::Fraction(0.5).value() - 0.5).abs() < f64::EPSILON);
    }

    /// Verifies: REQ-API-2. Technique: partition, a value of a kind JSON
    /// has no place for. Oracle: serde's data model, whose bytes are no
    /// JSON value.
    #[test]
    fn bytes_are_no_json_value_and_said_so() {
        let refused = Json::deserialize(serde::de::value::BytesDeserializer::<
            serde::de::value::Error,
        >::new(b"x"))
        .expect_err("no JSON value");
        let why = atomos_error::said(&refused);
        assert!(why.contains("a JSON value"), "{why}");
    }

    /// Verifies: REQ-API-2. Technique: boundary, a fraction with no
    /// fraction left, a negative zero, a magnitude beyond 64 bits. Oracle:
    /// relation, the text written reads back as the same kind of number.
    #[test]
    fn a_fraction_is_written_as_a_fraction_however_whole_it_is() {
        for (text, written) in [("1.0", "1.0"), ("-0.0", "-0.0"), ("1e300", "1e300")] {
            let value = read(text.as_bytes()).expect("JSON");
            assert!(matches!(value, Json::Number(Number::Fraction(_))), "{text}");
            assert_eq!(value.to_string(), written);
            assert_eq!(read(written.as_bytes()), Ok(value));
        }
        let beyond = read(b"1180591620717411303424").expect("JSON");
        assert_eq!(read(beyond.to_string().as_bytes()), Ok(beyond));
    }

    /// Verifies: REQ-API-2. Technique: partition. Oracle: RFC 6901 §3 and
    /// §4, the escapes of `~` and `/`.
    #[test]
    fn a_pointer_escapes_its_tokens_and_names_the_value_it_leads_to() {
        let pointer = Pointer::root()
            .join("paths")
            .join("/people/{name}")
            .join("a~b");
        assert_eq!(pointer.to_string(), "/paths/~1people~1{name}/a~0b");
        assert_eq!(pointer.to_string().parse::<Pointer>(), Ok(pointer));
        assert_eq!("".parse::<Pointer>(), Ok(Pointer::root()));
        for text in ["x", "/a~2", "/a~"] {
            let refused = text.parse::<Pointer>().expect_err("no pointer");
            assert_eq!(refused.text, text);
            assert!(
                refused
                    .to_string()
                    .starts_with(&format!("\"{text}\" is no JSON Pointer"))
            );
        }
        let document = read(br#"{"a": [{"b": 7}], "c": 1}"#).expect("JSON");
        let seven = Pointer::root().join("a").join(0).join("b");
        assert_eq!(seven.steps(), ["a", "0", "b"]);
        assert_eq!(document.at(&seven), Some(&Json::Number(Number::Integer(7))));
        assert_eq!(document.at(&Pointer::root().join("a").join("x")), None);
        assert_eq!(document.at(&Pointer::root().join("c").join("d")), None);
        for index in ["01", "+0", "-0", ""] {
            assert_eq!(
                document.at(&Pointer::root().join("a").join(index)),
                None,
                "{index}"
            );
        }
        assert_eq!(document.member("c").map(Json::kind), Some("a number"));
        assert_eq!(Json::Null.member("c"), None);
    }

    /// Verifies: REQ-API-2. Technique: partition, each kind. Oracle: RFC
    /// 8259, the compact form reads back to the same value.
    #[test]
    fn a_value_written_out_reads_back_as_itself() {
        let text = r#"{"a":[1,2.5,"q\"",true,false,null],"b":{}}"#;
        let value = read(text.as_bytes()).expect("JSON");
        assert_eq!(value.to_string(), text);
        let kinds: Vec<&str> = [
            Json::Null,
            Json::Boolean(false),
            Json::Number(Number::Integer(0)),
            Json::String(String::new()),
            Json::Array(Vec::new()),
            Json::Object(Vec::new()),
        ]
        .iter()
        .map(Json::kind)
        .collect();
        assert_eq!(
            kinds,
            [
                "null",
                "a boolean",
                "a number",
                "a string",
                "an array",
                "an object"
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-API-2. Technique: property, over every byte
        /// string. Oracle: invariant, the reader answers and never panics.
        #[test]
        fn any_bytes_are_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = read(&bytes);
        }

        /// Verifies: REQ-API-2. Technique: property. Oracle: RFC 6901, a
        /// pointer written out reads back as itself.
        #[test]
        fn a_pointer_reads_back_as_itself(tokens in proptest::collection::vec(".{0,6}", 0..5)) {
            let pointer = tokens.iter().fold(Pointer::root(), |pointer, token| pointer.join(token));
            prop_assert_eq!(pointer.to_string().parse::<Pointer>(), Ok(pointer));
        }
    }
}
