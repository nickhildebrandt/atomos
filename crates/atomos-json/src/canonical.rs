// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! JSON in its canonical form, as RFC 8785, the JSON Canonicalization
//! Scheme, writes it, for values of integers and strings: so that a
//! document's bytes are the same wherever it is written, and a digest or a
//! signature taken of them holds (decision 0314 §4). The one canonical JSON
//! of atomos: every canonical document is written and read here.
//!
//! The form has no white space; an object's members are sorted by their
//! names' UTF-16 code units (RFC 8785 §3.2.3); a string is escaped as
//! ECMAScript's `JSON.stringify` escapes it (§3.2.2.2), which is how this
//! crate writes every string. Numbers are integers within I-JSON's exact
//! range (RFC 7493 §2.2), [`Integer`]: a number with a fraction or an
//! exponent is refused, read or written, so that the form needs no
//! ECMAScript number formatting and is exact by construction.
//!
//! Firefox writes its own canonical JSON (`CanonicalJSON` of its toolkit,
//! with `jsesc`'s escapes), over which Mozilla's content signatures are
//! taken -- its Remote Settings' changesets among them: RFC 8785's form for
//! these values, but that every UTF-16 code unit of a string that is no
//! printable ASCII character is written as `\u` and four lowercase
//! hexadecimal digits, so that the text is ASCII. [`to_ascii_string`]
//! writes that text; [`value_of`] reads the value of a JSON text in any
//! form -- white space and order as they come -- held to the form's
//! values, which is how a document signed over its canonical text is read
//! before that text is written again.
//!
//! [`to_string`] gives the one canonical text of a value. [`from_slice`]
//! takes exactly that text back, and nothing else: it reads the text with
//! this crate's reader, holding it to the form's values -- no member named
//! twice, no nesting deeper than [`DEPTH`], integers alone -- and compares
//! it with the canonical text of what it read; then it reads the value of
//! the type asked for and compares the text that value is written as, so
//! that whatever it accepts is the canonical text of what it returns, also
//! where the type's reader takes forms its writer never writes. Each
//! refusal names its cause and the place it is found at, its line and its
//! column.

use std::cell::Cell;
use std::fmt;

use atomos_text_location::{Lines, Location};
use serde::de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{Map, Number, Value};

/// The largest integer a JSON number holds exactly in every reader, I-JSON's
/// bound (RFC 7493 §2.2): 2^53 - 1.
pub const EXACT: i64 = 9_007_199_254_740_991;

/// How deep arrays and objects may nest before [`from_slice`] refuses the
/// text: a canonical document is a record of a few levels, and a bound keeps
/// a reader of foreign bytes from running out of stack.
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

impl From<Integer> for Value {
    fn from(integer: Integer) -> Self {
        Value::Number(Number::from(integer.0))
    }
}

impl Serialize for Integer {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_i64(self.0)
    }
}

impl<'de> Deserialize<'de> for Integer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = i64::deserialize(deserializer)?;
        // Refused by its kind, never by the integer read (C-SECRET-1).
        Self::new(value).map_err(|_| {
            de::Error::invalid_value(
                de::Unexpected::Signed(value),
                &"an integer JSON carries exactly, +/-(2^53 - 1) (RFC 7493 2.2)",
            )
        })
    }
}

/// An integer beyond the range JSON carries exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{value} is beyond the integers JSON carries exactly, +/-(2^53 - 1) (RFC 7493 2.2)")]
pub struct Inexact {
    /// The integer.
    pub value: i64,
}

/// Why a value has no canonical text, or bytes are none.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bytes are no JSON, or the value written refuses to be written.
    #[error(transparent)]
    Json(#[from] crate::Error),
    /// The bytes are canonical JSON, but of no value of the type asked for;
    /// the error says where, by its line and column.
    #[error("the canonical JSON is no value of the type asked for")]
    Data(#[source] crate::Error),
    /// A number with a fraction or an exponent, which the form holds none
    /// of.
    #[error(
        "at {at}: a number with a fraction or an exponent, which canonical JSON as \
         atomos writes it holds none of"
    )]
    Fraction {
        /// Where the number begins.
        at: Location,
    },
    /// An integer beyond [`EXACT`].
    #[error("at {at}: an integer beyond those JSON carries exactly, +/-(2^53 - 1) (RFC 7493 2.2)")]
    Inexact {
        /// Where the integer begins.
        at: Location,
    },
    /// An object that names a member twice (RFC 8785 §3.1, by I-JSON's
    /// rule): said by its place, never by the name read (C-SECRET-1).
    #[error("at {at}: a member's name is written twice in its object")]
    Twice {
        /// Where the second name begins, its quotation mark.
        at: Location,
    },
    /// Arrays and objects nested deeper than [`DEPTH`]: read, or handed
    /// to a writer, which refuses to write what the reader refuses.
    #[error("{}arrays and objects nested deeper than {DEPTH}", Placed(.at))]
    Deep {
        /// Where the array or object that is one too deep begins, in the
        /// bytes read; none in a value handed to a writer.
        at: Option<Location>,
    },
    /// White space, which the form has none of (RFC 8785 §3.2.1).
    #[error("at {at}: white space, which canonical JSON has none of (RFC 8785 3.2.1)")]
    Space {
        /// Where it is.
        at: Location,
    },
    /// JSON of the form's values, but not their canonical text: another
    /// escape, members out of order, a zero with a sign.
    #[error("the JSON is not in its canonical form (RFC 8785): it differs from it at {at}")]
    NotCanonical {
        /// The first character that differs.
        at: Location,
    },
    /// Canonical JSON of a value of the type asked for, but not the text
    /// that value is written as: a form the type's reader takes and its
    /// writer never writes, such as a record as an array.
    #[error(
        "the JSON is canonical, but not the text the value read is written as: it differs from \
         it at {at}"
    )]
    OtherForm {
        /// The first character that differs.
        at: Location,
    },
    /// Canonical JSON of a value of the type asked for, but a value that
    /// has no canonical text written back: a type that reads an integer as
    /// a float. Said without the number, which was read (C-SECRET-1).
    #[error(
        "the JSON is canonical, but the value read has no canonical text: the type asked for \
         holds a number as one with a fraction"
    )]
    Unwritable,
    /// A value to write that holds a number with no canonical text: a
    /// fraction, or an integer beyond [`EXACT`].
    #[error("{number} is no integer JSON carries exactly, so canonical JSON holds no text of it")]
    Number {
        /// The number.
        number: Number,
    },
}

/// The canonical text of `value` (RFC 8785).
///
/// # Errors
///
/// [`Error::Json`] where `value` refuses to be serialized, holds a NaN
/// or an infinity (RFC 8785 §3.2.2.3), or is a map whose keys are not
/// strings; [`Error::Deep`] where it nests arrays and objects deeper than
/// [`DEPTH`], which the reader refuses, however deep; and [`Error::Number`]
/// where it holds a number with a fraction or an integer beyond [`EXACT`].
pub fn to_string<T>(value: &T) -> Result<String, Error>
where
    T: ?Sized + Serialize,
{
    text_of(value, Strings::Unicode)
}

/// The canonical text of `value` as Firefox's `CanonicalJSON` writes it,
/// the text Mozilla's content signatures are taken over: RFC 8785's, but
/// that each UTF-16 code unit of a string -- a name or a value -- that is
/// no printable ASCII character, U+0020 to U+007E, and not escaped by a
/// letter (`\b`, `\t`, `\n`, `\f`, `\r`), is written `\u` and four
/// lowercase hexadecimal digits: a character beyond the Basic Multilingual
/// Plane as its two surrogates, DEL as `\u007f`. The text is ASCII.
///
/// # Errors
///
/// As [`to_string`].
pub fn to_ascii_string<T>(value: &T) -> Result<String, Error>
where
    T: ?Sized + Serialize,
{
    text_of(value, Strings::Ascii)
}

/// How a canonical text writes a string's characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Strings {
    /// As RFC 8785 writes them: each as itself but the quotation mark, the
    /// reverse solidus and the control characters.
    Unicode,
    /// As Firefox's `CanonicalJSON` writes them: what is no printable
    /// ASCII character escaped too.
    Ascii,
}

/// The canonical text of `value`, its strings written as `strings` says.
fn text_of<T>(value: &T, strings: Strings) -> Result<String, Error>
where
    T: ?Sized + Serialize,
{
    let value = canonical_value(value)?;
    let mut text = String::with_capacity(128);
    written(&value, &mut text, &|text, string| {
        quoted(text, string, strings);
    })?;
    Ok(text)
}

/// `value` as the canonical form of the value serializer makes it, which
/// refuses nesting deeper than [`DEPTH`] as it is made.
fn canonical_value<T>(value: &T) -> Result<Value, Error>
where
    T: ?Sized + Serialize,
{
    value
        .serialize(crate::value::Serializer::new(crate::value::Form::Canonical))
        .map_err(|error| {
            if error.is_too_deep() {
                Error::Deep { at: None }
            } else {
                Error::Json(error)
            }
        })
}

/// A place a refusal names before its words, where it has one.
struct Placed<'a>(&'a Option<Location>);

impl fmt::Display for Placed<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(at) => write!(f, "at {at}: "),
            None => Ok(()),
        }
    }
}

/// The canonical text of `value` as bytes, [`to_string`]'s.
///
/// # Errors
///
/// As [`to_string`].
pub fn to_vec<T>(value: &T) -> Result<Vec<u8>, Error>
where
    T: ?Sized + Serialize,
{
    to_string(value).map(String::into_bytes)
}

/// The canonical text of `value`, as [`to_string`] writes it, with each
/// character of its strings and its members' names that `picked` chooses
/// written as JSON's escape of its UTF-16 code units (RFC 8259 §7): the
/// same value, its text changed only inside its strings, where an escape
/// stands for the character it names. A character the form escapes
/// already -- a quotation mark, a reverse solidus, a control character --
/// keeps the form's escape. So a value's text can stand where a character
/// must not, as `<` in an HTML page's data block, written by this crate's
/// one writer of strings.
///
/// ```
/// use atomos_json::canonical::to_string_escaping;
///
/// let value = atomos_json::json!({"<": "</script>A"});
/// let text = to_string_escaping(&value, |character| character == '<' || character == 'A')
///     .expect("canonical");
/// assert_eq!(text, r#"{"\u003c":"\u003c/script>\u0041"}"#);
/// ```
///
/// # Errors
///
/// As [`to_string`].
pub fn to_string_escaping<T>(value: &T, picked: impl Fn(char) -> bool) -> Result<String, Error>
where
    T: ?Sized + Serialize,
{
    let value = canonical_value(value)?;
    let mut text = String::with_capacity(128);
    written(&value, &mut text, &|text, string| {
        crate::ser::quoted_picking(text, string, &picked);
    })?;
    Ok(text)
}

/// Appends `value`'s canonical text to `text`, each string and member's
/// name as `quoted` writes it. `value` nests no deeper than [`DEPTH`]: the
/// canonical reader refuses what is deeper, and so does the canonical form
/// of the value serializer, which refuses it as it is made.
fn written(
    value: &Value,
    text: &mut String,
    quoted: &dyn Fn(&mut String, &str),
) -> Result<(), Error> {
    match value {
        Value::Null => text.push_str("null"),
        Value::Bool(true) => text.push_str("true"),
        Value::Bool(false) => text.push_str("false"),
        Value::Number(number) => match number.as_i64() {
            Some(integer) if (-EXACT..=EXACT).contains(&integer) => {
                text.push_str(itoa::Buffer::new().format(integer));
            }
            _ => {
                return Err(Error::Number {
                    number: number.clone(),
                });
            }
        },
        Value::String(string) => quoted(text, string),
        Value::Array(items) => {
            text.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    text.push(',');
                }
                written(item, text, quoted)?;
            }
            text.push(']');
        }
        Value::Object(members) => {
            // A map holds its members by their names' code points, which is
            // their UTF-16 code units' order but where a name's character
            // beyond the Basic Multilingual Plane meets one of U+E000 to
            // U+FFFF: sorted again, by the code units themselves.
            let mut sorted: Vec<(&String, &Value)> = members.iter().collect();
            sorted.sort_by(|(left, _), (right, _)| left.encode_utf16().cmp(right.encode_utf16()));
            text.push('{');
            for (index, (name, member)) in sorted.into_iter().enumerate() {
                if index > 0 {
                    text.push(',');
                }
                quoted(text, name);
                text.push(':');
                written(member, text, quoted)?;
            }
            text.push('}');
        }
    }
    Ok(())
}

/// Appends `string` to `text`, quoted and escaped as `strings` says.
fn quoted(text: &mut String, string: &str, strings: Strings) {
    match strings {
        Strings::Unicode => crate::ser::quoted(text, string),
        // Firefox's `CanonicalJSON`, by `jsesc`'s escapes for JSON (`json:
        // true`, `lowercaseHex: true`): the form's escapes, and every other
        // code unit outside U+0020 to U+007E as `\u` and four lowercase
        // hexadecimal digits -- this crate's one writer of strings, picking.
        Strings::Ascii => {
            crate::ser::quoted_picking(text, string, &|character| !matches!(character, ' '..='~'));
        }
    }
}

/// The value a JSON text holds, in whatever form it is written -- white
/// space between its tokens, its members in any order, any escape --, held
/// to the canonical form's values: no member named twice, no nesting deeper
/// than [`DEPTH`], integers within [`EXACT`] alone. What a document signed
/// over its canonical text is read with before that text is written again
/// ([`to_string`], [`to_ascii_string`]).
///
/// # Errors
///
/// [`Error::Json`] where `input` is no JSON; [`Error::Fraction`],
/// [`Error::Inexact`], [`Error::Twice`] and [`Error::Deep`] where it is
/// JSON of other values than the form's, each saying where; and
/// [`Error::NotCanonical`] for a zero with a sign, which the form's
/// integers hold none of.
pub fn value_of(input: &[u8]) -> Result<Value, Error> {
    read(input)
}

/// The value whose canonical text `input` is.
///
/// # Errors
///
/// [`Error::Json`] where `input` is no JSON; [`Error::Fraction`],
/// [`Error::Inexact`], [`Error::Twice`] and [`Error::Deep`] where it is
/// JSON of other values than the form's; [`Error::Space`] and
/// [`Error::NotCanonical`] where it is JSON of the form's values but not
/// their canonical text; [`Error::Data`] where it is canonical JSON of no
/// `T`; and [`Error::OtherForm`] where it is of a `T`, but not the text
/// that `T` is written as -- [`Error::Unwritable`] where the `T` read has
/// no canonical text, or the error of writing it, where it refuses.
pub fn from_slice<T>(input: &[u8]) -> Result<T, Error>
where
    T: Serialize + DeserializeOwned,
{
    let value = read(input)?;
    let mut canonical = String::with_capacity(input.len());
    written(&value, &mut canonical, &crate::ser::quoted)?;
    if let Some(offset) = difference(canonical.as_bytes(), input) {
        let at = located(input, offset);
        return Err(match input.get(offset) {
            Some(b' ' | b'\t' | b'\n' | b'\r') => Error::Space { at },
            _ => Error::NotCanonical { at },
        });
    }
    // Read from the bytes, not from the value, so that a refusal says the
    // line and column it is found at.
    let read: T = crate::from_slice(input).map_err(Error::Data)?;
    // Its number is the input's, so said by none of it.
    let written = match to_string(&read) {
        Err(Error::Number { .. }) => return Err(Error::Unwritable),
        written => written?,
    };
    if let Some(offset) = difference(written.as_bytes(), input) {
        return Err(Error::OtherForm {
            at: located(input, offset),
        });
    }
    Ok(read)
}

/// The first byte at which `input` differs from `canonical`, where it does.
fn difference(canonical: &[u8], input: &[u8]) -> Option<usize> {
    (canonical != input).then(|| {
        canonical
            .iter()
            .zip(input)
            .position(|(written, read)| written != read)
            .unwrap_or(canonical.len().min(input.len()))
    })
}

/// What made the reader refuse a value its grammar allows, which a
/// [`Strict`] says beside the error it raises.
#[derive(Debug, Clone, Copy)]
enum Cause {
    /// A number that is no integer within [`EXACT`].
    Number,
    /// A member named twice.
    Twice,
    /// Nesting deeper than [`DEPTH`].
    Deep,
}

/// The value `input` holds, read as JSON and held to the form's values.
fn read(input: &[u8]) -> Result<Value, Error> {
    let cause = Cell::new(None);
    let mut deserializer = crate::Deserializer::from_slice(input);
    let value = Strict {
        depth: 0,
        cause: &cause,
    }
    .deserialize(&mut deserializer)
    .and_then(|value| deserializer.end().map(|()| value));
    value.map_err(|error| match cause.take() {
        None => Error::Json(error),
        Some(cause) => refused(input, &error, cause),
    })
}

/// The refusal of `input` for `cause`, raised where `error` says.
fn refused(input: &[u8], error: &crate::Error, cause: Cause) -> Error {
    let offset = after(input, error.location());
    match cause {
        Cause::Number => {
            // The reader stands after the number: back to its first byte.
            let start = input[..offset]
                .iter()
                .rposition(|byte| !matches!(byte, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'))
                .map_or(0, |before| before + 1);
            let number = &input[start..offset];
            if number.iter().any(|byte| matches!(byte, b'.' | b'e' | b'E')) {
                Error::Fraction {
                    at: located(input, start),
                }
            } else if number == b"-0" {
                // Zero, whose canonical text has no sign.
                Error::NotCanonical {
                    at: located(input, start),
                }
            } else {
                Error::Inexact {
                    at: located(input, start),
                }
            }
        }
        Cause::Twice => Error::Twice {
            at: located(input, name_begins(input, offset)),
        },
        Cause::Deep => Error::Deep {
            at: Some(located(input, too_deep(input))),
        },
    }
}

/// Where the name begins that the reader read last, standing after it at
/// `offset` -- before its colon, or after white space that follows it: the
/// name's opening quotation mark, the nearest before its closing one that
/// no reverse solidus escapes, which is one with an even run of them
/// before it. The run is counted before a quotation mark alone, so that
/// each byte is looked at a bounded number of times: a run ends at the
/// mark it is counted for, and no two marks share one.
fn name_begins(input: &[u8], offset: usize) -> usize {
    let closing = input[..offset]
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
        .unwrap_or(0);
    (0..closing)
        .rev()
        .find(|&at| {
            input[at] == b'"'
                && input[..at]
                    .iter()
                    .rev()
                    .take_while(|byte| **byte == b'\\')
                    .count()
                    % 2
                    == 0
        })
        .unwrap_or(0)
}

/// Where the first array or object of `input` begins that lies deeper than
/// [`DEPTH`]: the reader's error stands where it ended the deepest it read,
/// which may lie past it, so the brackets are counted outside strings.
fn too_deep(input: &[u8]) -> usize {
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    input
        .iter()
        .position(|byte| {
            if in_string {
                match byte {
                    _ if escaped => escaped = false,
                    b'\\' => escaped = true,
                    b'"' => in_string = false,
                    _ => {}
                }
                return false;
            }
            match byte {
                b'"' => in_string = true,
                b'[' | b'{' => depth += 1,
                b']' | b'}' => depth = depth.saturating_sub(1),
                _ => {}
            }
            depth > DEPTH
        })
        .unwrap_or(input.len())
}

/// The byte offset the reader stands at, after the character `at` names,
/// which it read last. A refusal of the form's values is raised after a
/// number, a member's name or an opening bracket, never right after a
/// line's end, so `at` names a character of its line.
fn after(input: &[u8], at: Location) -> usize {
    let next = at.offset() + 1;
    input.get(next..).map_or(input.len(), |rest| {
        next + rest
            .iter()
            .take_while(|byte| crate::read::is_continuation(**byte))
            .count()
    })
}

/// The place of the byte at `offset` of `input`: its line and its column
/// in characters, counted over the text the input is up to the first byte
/// that is no UTF-8 -- all of it, where it is canonical JSON.
fn located(input: &[u8], offset: usize) -> Location {
    let text = match std::str::from_utf8(input) {
        Ok(text) => text,
        Err(error) => std::str::from_utf8(&input[..error.valid_up_to()]).unwrap_or_default(),
    };
    Lines::of(text).location(offset)
}

/// A value read and held to the canonical form's values, at its depth.
#[derive(Clone, Copy)]
struct Strict<'a> {
    /// How many arrays and objects it lies in.
    depth: usize,
    /// Where a refusal says its cause.
    cause: &'a Cell<Option<Cause>>,
}

impl Strict<'_> {
    /// The reader's error, `cause` said beside it.
    fn refuse<E: de::Error>(self, cause: Cause) -> E {
        self.cause.set(Some(cause));
        E::custom("not a value of canonical JSON")
    }

    /// What an array or object at this depth holds: one level deeper,
    /// refused where that is too deep -- an empty one too, as the one
    /// bound holds every array and object, whatever it holds.
    fn deeper<E: de::Error>(self) -> Result<Self, E> {
        if self.depth >= DEPTH {
            return Err(self.refuse(Cause::Deep));
        }
        Ok(Strict {
            depth: self.depth + 1,
            cause: self.cause,
        })
    }

    /// `integer`, where it lies within [`EXACT`].
    fn integer<E: de::Error>(self, integer: Option<i64>) -> Result<Value, E> {
        match integer {
            Some(integer) if (-EXACT..=EXACT).contains(&integer) => Ok(Value::from(integer)),
            _ => Err(self.refuse(Cause::Number)),
        }
    }
}

impl<'de> DeserializeSeed<'de> for Strict<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a value of canonical JSON")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        self.integer(Some(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        self.integer(i64::try_from(value).ok())
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Value, E> {
        Err(self.refuse(Cause::Number))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
        let item = self.deeper()?;
        let mut read = Vec::new();
        while let Some(next) = items.next_element_seed(item)? {
            read.push(next);
        }
        Ok(Value::Array(read))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Value, A::Error> {
        let member = self.deeper()?;
        let mut read = Map::new();
        while let Some(name) = members.next_key::<String>()? {
            if read.contains_key(&name) {
                return Err(self.refuse(Cause::Twice));
            }
            let value = members.next_value_seed(member)?;
            read.insert(name, value);
        }
        Ok(Value::Object(read))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use serde::de::DeserializeSeed as _;
    use serde::de::value::{BytesDeserializer, Error};

    use super::Strict;

    /// Verifies: REQ-DOCUMENT-1. Technique: partition. Oracle: specification.
    /// A value of a kind JSON has none of, which no JSON text yields, is
    /// refused naming what the reader expects.
    #[test]
    fn a_value_of_no_kind_of_json_is_refused_naming_what_is_expected() {
        let cause = Cell::new(None);
        let strict = Strict {
            depth: 0,
            cause: &cause,
        };
        let refused = strict
            .deserialize(BytesDeserializer::<Error>::new(b"x"))
            .expect_err("bytes are no value of JSON");
        assert_eq!(
            refused.to_string(),
            "invalid type: byte array, expected a value of canonical JSON"
        );
    }
}
