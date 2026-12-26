// SPDX-License-Identifier: Apache-2.0

//! JSON as RFC 8785, the JSON Canonicalization Scheme, writes it, for the
//! values the release document holds: integers within I-JSON's exact range
//! (RFC 7493 §2.2), strings, the literals, arrays and objects -- and no
//! number with a fraction or an exponent, which the model never holds, so
//! that the canonical form needs no ECMAScript number formatting and is
//! exact by construction (decision 0314 §4).
//!
//! [`write()`] gives the one canonical text of a [`Value`]: no whitespace,
//! an object's members sorted by their names' UTF-16 code units (RFC 8785
//! §3.2.3), each string escaped as ECMAScript's `JSON.stringify` escapes
//! it (§3.2.2.2). [`read`] takes exactly that text back, and nothing else:
//! whatever it accepts is the canonical text of what it returns, as it
//! writes the value again and compares.

use std::collections::BTreeSet;
use std::fmt::Write as _;

/// The largest integer a JSON number holds exactly in every reader, I-JSON's
/// bound (RFC 7493 §2.2): 2^53 - 1.
pub const EXACT: i64 = 9_007_199_254_740_991;

/// How deep arrays and objects may nest before [`read`] refuses the text:
/// the model's deepest is a few levels, and a bound keeps a reader of
/// foreign bytes from running out of stack.
pub const DEPTH: usize = 64;

/// An integer JSON carries exactly: within [`EXACT`] either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Integer(i64);

impl Integer {
    /// The least integer JSON carries exactly.
    pub const MIN: Self = Self(-EXACT);

    /// The greatest integer JSON carries exactly.
    pub const MAX: Self = Self(EXACT);

    /// `value`, where JSON carries it exactly.
    ///
    /// # Errors
    ///
    /// [`Inexact`] where its magnitude is beyond [`EXACT`].
    pub fn new(value: i64) -> Result<Self, Inexact> {
        if (-EXACT..=EXACT).contains(&value) {
            Ok(Self(value))
        } else {
            Err(Inexact { value })
        }
    }

    /// Its value.
    #[must_use]
    pub fn value(self) -> i64 {
        self.0
    }
}

impl From<u32> for Integer {
    fn from(value: u32) -> Self {
        Self(i64::from(value))
    }
}

impl From<u8> for Integer {
    fn from(value: u8) -> Self {
        Self(i64::from(value))
    }
}

/// An integer beyond the range JSON carries exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{value} is beyond the integers JSON carries exactly, +/-(2^53 - 1) (RFC 7493 2.2)")]
pub struct Inexact {
    /// The integer.
    pub value: i64,
}

/// A JSON value of the kinds the release document's files hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` or `false`.
    Boolean(bool),
    /// A number without fraction or exponent.
    Integer(Integer),
    /// A string.
    Text(String),
    /// An array.
    Array(Vec<Value>),
    /// An object: its members in any order, each name once; [`write()`]
    /// sorts them.
    Object(Vec<(String, Value)>),
}

impl Value {
    /// The members of an object, in their order; none of any other value.
    pub(crate) fn into_members(self) -> Vec<(String, Value)> {
        match self {
            Self::Object(members) => members,
            _ => Vec::new(),
        }
    }
}

/// Why bytes are no canonical JSON of the values this module holds.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The bytes are not JSON as far as this reader goes.
    #[error("at byte {offset}: {problem}")]
    Syntax {
        /// Where, from 0.
        offset: usize,
        /// What was found there.
        problem: &'static str,
    },
    /// The bytes are JSON, but not its canonical form (RFC 8785): spaces,
    /// another escape, members out of order.
    #[error(
        "the JSON is not in its canonical form (RFC 8785): it differs from it at byte {offset}"
    )]
    NotCanonical {
        /// The first byte that differs.
        offset: usize,
    },
}

/// The canonical text of `value` (RFC 8785). An object's members named
/// twice are written twice: no value the model encodes has them, and
/// [`read`] refuses them.
#[must_use]
pub fn write(value: &Value) -> String {
    let mut text = String::new();
    written(value, &mut text);
    text
}

/// Appends `value`'s canonical text to `text`.
fn written(value: &Value, text: &mut String) {
    match value {
        Value::Null => text.push_str("null"),
        Value::Boolean(true) => text.push_str("true"),
        Value::Boolean(false) => text.push_str("false"),
        Value::Integer(integer) => {
            let _ = write!(text, "{}", integer.0);
        }
        Value::Text(string) => quoted(string, text),
        Value::Array(items) => {
            text.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    text.push(',');
                }
                written(item, text);
            }
            text.push(']');
        }
        Value::Object(members) => {
            let mut sorted: Vec<&(String, Value)> = members.iter().collect();
            sorted.sort_by(|(left, _), (right, _)| left.encode_utf16().cmp(right.encode_utf16()));
            text.push('{');
            for (index, (name, member)) in sorted.into_iter().enumerate() {
                if index > 0 {
                    text.push(',');
                }
                quoted(name, text);
                text.push(':');
                written(member, text);
            }
            text.push('}');
        }
    }
}

/// Appends `string` as ECMAScript's `JSON.stringify` quotes it (RFC 8785
/// §3.2.2.2): the quotation mark and the reverse solidus escaped, the five
/// control characters with a short escape by it, every other below U+0020
/// as `\u` and four lower-case hexadecimal digits, and everything else as
/// it is.
fn quoted(string: &str, text: &mut String) {
    text.push('"');
    for character in string.chars() {
        match character {
            '"' => text.push_str("\\\""),
            '\\' => text.push_str("\\\\"),
            '\u{8}' => text.push_str("\\b"),
            '\t' => text.push_str("\\t"),
            '\n' => text.push_str("\\n"),
            '\u{c}' => text.push_str("\\f"),
            '\r' => text.push_str("\\r"),
            control if u32::from(control) < 0x20 => {
                let _ = write!(text, "\\u{:04x}", u32::from(control));
            }
            other => text.push(other),
        }
    }
    text.push('"');
}

/// The value whose canonical text `input` is.
///
/// # Errors
///
/// [`Error::Syntax`] where `input` is no JSON this module reads -- a number
/// with a fraction or an exponent, or an integer beyond [`EXACT`], among
/// them -- and [`Error::NotCanonical`] where it is JSON but not its
/// canonical form.
pub fn read(input: &[u8]) -> Result<Value, Error> {
    let mut reader = Reader { input, offset: 0 };
    let value = reader.value(0)?;
    if reader.offset != input.len() {
        return Err(reader.refused("more after the value"));
    }
    let canonical = write(&value);
    let canonical = canonical.as_bytes();
    if canonical != input {
        let offset = canonical
            .iter()
            .zip(input)
            .position(|(written, read)| written != read)
            .unwrap_or(canonical.len().min(input.len()));
        return Err(Error::NotCanonical { offset });
    }
    Ok(value)
}

/// A reader of JSON text, by recursive descent, at its place in it.
struct Reader<'a> {
    /// The text.
    input: &'a [u8],
    /// Where the next byte is.
    offset: usize,
}

impl Reader<'_> {
    /// The refusal of the text at the reader's place.
    fn refused(&self, problem: &'static str) -> Error {
        Error::Syntax {
            offset: self.offset,
            problem,
        }
    }

    /// The next byte, without taking it.
    fn peek(&self) -> Option<u8> {
        self.input.get(self.offset).copied()
    }

    /// Takes the white space JSON allows between tokens; the canonical
    /// form has none, which the comparison in [`read`] holds.
    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.offset += 1;
        }
    }

    /// Takes `literal`, or refuses.
    fn expect(&mut self, literal: &'static [u8], problem: &'static str) -> Result<(), Error> {
        if self.input[self.offset..].starts_with(literal) {
            self.offset += literal.len();
            Ok(())
        } else {
            Err(self.refused(problem))
        }
    }

    /// The value at the reader's place, `depth` arrays and objects deep.
    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        self.skip_space();
        let value = match self.peek() {
            None => return Err(self.refused("the text ends where a value was expected")),
            Some(b'n') => self.expect(b"null", "no value").map(|()| Value::Null)?,
            Some(b't') => self
                .expect(b"true", "no value")
                .map(|()| Value::Boolean(true))?,
            Some(b'f') => self
                .expect(b"false", "no value")
                .map(|()| Value::Boolean(false))?,
            Some(b'"') => Value::Text(self.string()?),
            Some(b'-' | b'0'..=b'9') => Value::Integer(self.integer()?),
            Some(b'[') => self.array(depth)?,
            Some(b'{') => self.object(depth)?,
            Some(_) => return Err(self.refused("no value")),
        };
        self.skip_space();
        Ok(value)
    }

    /// The array at the reader's place.
    fn array(&mut self, depth: usize) -> Result<Value, Error> {
        if depth >= DEPTH {
            return Err(self.refused("arrays and objects nested deeper than the reader goes"));
        }
        self.offset += 1;
        let mut items = Vec::new();
        self.skip_space();
        if self.peek() == Some(b']') {
            self.offset += 1;
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            match self.peek() {
                Some(b',') => self.offset += 1,
                Some(b']') => {
                    self.offset += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(self.refused("no comma or end after an array's item")),
            }
        }
    }

    /// The object at the reader's place.
    fn object(&mut self, depth: usize) -> Result<Value, Error> {
        if depth >= DEPTH {
            return Err(self.refused("arrays and objects nested deeper than the reader goes"));
        }
        self.offset += 1;
        let mut members = Vec::new();
        let mut names = BTreeSet::new();
        self.skip_space();
        if self.peek() == Some(b'}') {
            self.offset += 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.skip_space();
            if self.peek() != Some(b'"') {
                return Err(self.refused("no member's name"));
            }
            let start = self.offset;
            let name = self.string()?;
            if !names.insert(name.clone()) {
                // RFC 8785 3.1 takes I-JSON's rule: every name once.
                return Err(Error::Syntax {
                    offset: start,
                    problem: "a member named twice in one object",
                });
            }
            self.skip_space();
            self.expect(b":", "no colon after a member's name")?;
            let member = self.value(depth + 1)?;
            members.push((name, member));
            match self.peek() {
                Some(b',') => self.offset += 1,
                Some(b'}') => {
                    self.offset += 1;
                    return Ok(Value::Object(members));
                }
                _ => return Err(self.refused("no comma or end after an object's member")),
            }
        }
    }

    /// The integer at the reader's place: RFC 8259's number without its
    /// fraction and exponent.
    fn integer(&mut self) -> Result<Integer, Error> {
        let start = self.offset;
        if self.peek() == Some(b'-') {
            self.offset += 1;
        }
        let digits = self.offset;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.offset += 1;
        }
        if self.offset == digits {
            return Err(self.refused("a minus sign without digits"));
        }
        if self.input[digits] == b'0' && self.offset - digits > 1 {
            return Err(Error::Syntax {
                offset: digits + 1,
                problem: "a number with a leading zero",
            });
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(self
                .refused("a number with a fraction or an exponent, which the model never holds"));
        }
        // The sign and the digits, which are ASCII and so text.
        std::str::from_utf8(&self.input[start..self.offset])
            .ok()
            .and_then(|text| text.parse::<i64>().ok())
            .and_then(|value| Integer::new(value).ok())
            .ok_or_else(|| self.refused("an integer beyond 2^53 - 1"))
    }

    /// The string at the reader's place, its escapes read.
    fn string(&mut self) -> Result<String, Error> {
        self.offset += 1;
        let mut string = String::new();
        loop {
            let start = self.offset;
            while let Some(byte) = self.peek() {
                if byte == b'"' || byte == b'\\' || byte < 0x20 {
                    break;
                }
                self.offset += 1;
            }
            let run = std::str::from_utf8(&self.input[start..self.offset]).map_err(|_| {
                Error::Syntax {
                    offset: start,
                    problem: "a string that is no UTF-8",
                }
            })?;
            string.push_str(run);
            match self.peek() {
                None => return Err(self.refused("a string without its end")),
                Some(b'"') => {
                    self.offset += 1;
                    return Ok(string);
                }
                Some(b'\\') => {
                    self.offset += 1;
                    string.push(self.escaped()?);
                }
                Some(_) => return Err(self.refused("a control character in a string")),
            }
        }
    }

    /// The character an escape stands for, the reverse solidus taken.
    fn escaped(&mut self) -> Result<char, Error> {
        let Some(letter) = self.peek() else {
            return Err(self.refused("a string without its end"));
        };
        self.offset += 1;
        Ok(match letter {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let first = self.code_unit()?;
                if (0xd800..0xdc00).contains(&first) {
                    self.expect(b"\\u", "a high surrogate without its low one")?;
                    let second = self.code_unit()?;
                    if !(0xdc00..0xe000).contains(&second) {
                        return Err(self.refused("a high surrogate without its low one"));
                    }
                    let scalar = 0x1_0000 + ((first - 0xd800) << 10) + (second - 0xdc00);
                    char::from_u32(scalar).ok_or_else(|| self.refused("no character"))?
                } else {
                    char::from_u32(first)
                        .ok_or_else(|| self.refused("a low surrogate without its high one"))?
                }
            }
            _ => return Err(self.refused("an escape JSON does not have")),
        })
    }

    /// The four hexadecimal digits of a `\u` escape.
    fn code_unit(&mut self) -> Result<u32, Error> {
        let unit = self
            .input
            .get(self.offset..self.offset + 4)
            .and_then(|digits| {
                digits.iter().try_fold(0, |unit, digit| {
                    Some(unit * 16 + char::from(*digit).to_digit(16)?)
                })
            })
            .ok_or_else(|| self.refused("a \\u escape without four digits"))?;
        self.offset += 4;
        Ok(unit)
    }
}

#[cfg(test)]
mod tests {
    use super::{EXACT, Error, Integer, Value, read, write};

    /// A text value.
    fn text(string: &str) -> Value {
        Value::Text(string.to_owned())
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: boundary. Oracle: specification.
    #[test]
    fn an_integer_at_the_exact_bound_is_kept_and_one_beyond_refused() {
        assert_eq!(Integer::new(EXACT).map(Integer::value), Ok(EXACT));
        assert_eq!(Integer::new(-EXACT).map(Integer::value), Ok(-EXACT));
        assert!(Integer::new(EXACT + 1).is_err());
        assert!(Integer::new(-EXACT - 1).is_err());
        assert!(read(b"9007199254740991").is_ok());
        assert!(matches!(
            read(b"9007199254740992"),
            Err(Error::Syntax { .. })
        ));
        assert!(matches!(
            read(b"99999999999999999999"),
            Err(Error::Syntax { .. })
        ));
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: partition. Oracle: specification.
    #[test]
    fn members_are_sorted_by_their_utf16_code_units_not_their_bytes() {
        // U+FB33 is above U+1F600 in UTF-8 and below it in UTF-16, whose
        // surrogates start at 0xD800 (RFC 8785 3.2.3).
        let value = Value::Object(vec![
            ("\u{fb33}".to_owned(), Value::Integer(Integer::from(1_u8))),
            ("\u{1f600}".to_owned(), Value::Integer(Integer::from(2_u8))),
        ]);
        assert_eq!(write(&value), "{\"\u{1f600}\":2,\"\u{fb33}\":1}");
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn control_characters_are_escaped_as_json_stringify_escapes_them() {
        let value = text("\u{8}\t\n\u{c}\r\u{1}\u{1f}\"\\/\u{7f}");
        assert_eq!(
            write(&value),
            "\"\\b\\t\\n\\f\\r\\u0001\\u001f\\\"\\\\/\u{7f}\""
        );
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_number_with_a_fraction_or_an_exponent_is_refused() {
        for input in [&b"1.0"[..], b"1e3", b"1E3", b"-0.5"] {
            assert!(
                matches!(read(input), Err(Error::Syntax { .. })),
                "{}",
                String::from_utf8_lossy(input)
            );
        }
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: partition. Oracle: specification.
    #[test]
    fn json_that_is_not_canonical_is_refused_at_its_first_difference() {
        assert_eq!(
            read(b"{\"b\":1,\"a\":2}"),
            Err(Error::NotCanonical { offset: 2 })
        );
        assert_eq!(read(b"[1, 2]"), Err(Error::NotCanonical { offset: 3 }));
        assert_eq!(read(b"\"\\u0041\""), Err(Error::NotCanonical { offset: 1 }));
        assert_eq!(read(b"\"a\\/b\""), Err(Error::NotCanonical { offset: 2 }));
        assert_eq!(read(b"-0"), Err(Error::NotCanonical { offset: 0 }));
        assert_eq!(
            read(b"{\"a\":1,\"a\":1}"),
            Err(Error::Syntax {
                offset: 7,
                problem: "a member named twice in one object"
            })
        );
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: syntax. Oracle: specification.
    #[test]
    fn malformed_json_is_refused_with_its_place() {
        for (input, offset) in [
            (&b""[..], 0),
            (b"[1,]", 3),
            (b"{\"a\" 1}", 5),
            (b"01", 1),
            (b"-", 1),
            (b"\"\x01\"", 1),
            (b"\"\\x\"", 3),
            (b"\"\\ud800\"", 7),
            (b"\"\\udc00\"", 7),
            (b"\"\\u12\"", 3),
            (b"\"open", 5),
            (b"\"\xff\"", 1),
            (b"nul", 0),
            (b"1 2", 2),
            (b"{1:2}", 1),
            (b"[1 2]", 3),
            (b"{\"a\":1]", 6),
            (b"\"\\", 2),
            (b"\"\\ud800\\u0041\"", 13),
            (b"\"\\u00g1\"", 3),
        ] {
            match read(input) {
                Err(Error::Syntax { offset: found, .. }) => {
                    assert_eq!(found, offset, "{}", String::from_utf8_lossy(input));
                }
                other => panic!("{}: {other:?}", String::from_utf8_lossy(input)),
            }
        }
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: boundary. Oracle: specification.
    #[test]
    fn nesting_deeper_than_the_bound_is_refused() {
        let deep = format!(
            "{}{}",
            "[".repeat(super::DEPTH + 1),
            "]".repeat(super::DEPTH + 1)
        );
        assert!(matches!(read(deep.as_bytes()), Err(Error::Syntax { .. })));
        let within = format!("{}{}", "[".repeat(super::DEPTH), "]".repeat(super::DEPTH));
        assert!(read(within.as_bytes()).is_ok());
        let objects = |depth: usize| format!("{}1{}", "{\"a\":".repeat(depth), "}".repeat(depth));
        assert!(matches!(
            read(objects(super::DEPTH + 1).as_bytes()),
            Err(Error::Syntax { .. })
        ));
        assert!(read(objects(super::DEPTH).as_bytes()).is_ok());
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: partition. Oracle: specification.
    #[test]
    fn each_short_escape_is_read_as_the_character_json_stringify_writes_it_for() {
        let canonical = b"\"\\\"\\\\\\b\\f\\n\\r\\t\"";
        assert_eq!(read(canonical), Ok(text("\"\\\u{8}\u{c}\n\r\t")));
        assert_eq!(Integer::from(7_u32).value(), 7);
    }

    /// Verifies: REQ-DOCUMENT-3. Technique: partition. Oracle: specification.
    #[test]
    fn an_object_gives_its_members_and_any_other_value_none() {
        let members = vec![("a".to_owned(), Value::Null)];
        assert_eq!(Value::Object(members.clone()).into_members(), members);
        assert_eq!(text("a").into_members(), Vec::new());
    }

    /// Verifies: REQ-DOCUMENT-1. Technique: partition. Oracle: relation.
    #[test]
    fn every_kind_of_value_is_read_back_from_its_canonical_text() {
        let value = Value::Object(vec![
            (
                "array".to_owned(),
                Value::Array(vec![
                    Value::Null,
                    Value::Boolean(true),
                    Value::Boolean(false),
                ]),
            ),
            ("empty".to_owned(), Value::Object(Vec::new())),
            (
                "integer".to_owned(),
                Value::Integer(Integer::new(-12).unwrap_or(Integer::from(0_u8))),
            ),
            ("none".to_owned(), Value::Array(Vec::new())),
            ("text".to_owned(), text("\u{1f600} \u{e9}\n")),
        ]);
        let canonical = write(&value);
        assert_eq!(read(canonical.as_bytes()), Ok(value));
    }
}
