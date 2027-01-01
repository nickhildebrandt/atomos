// SPDX-License-Identifier: Apache-2.0

//! The reader held to a second implementation of CBOR (decision 0322):
//! cbor2, Python's, whose readings `make-fixtures.py` recorded in
//! `tests/fixtures/reference/` -- its documentation names the version,
//! says what a row says and how the rows are recorded again. The inputs:
//! every input of one and two bytes and a spread of three, a serialisation
//! of each of 2048 values generated there from RFC 8949 alone, bytes
//! broken from 2048 more, and an input of each difference named below.
//! Where atomos-cbor reads the first item of one, cbor2 reads the same
//! value and stops at the same byte; where atomos-cbor refuses it, cbor2
//! refuses it too, as cut short where it is cut short. Where the two
//! differ, the difference is named, and each is atomos-cbor's stricter
//! reading or a defect of cbor2's, held to the byte atomos-cbor refuses at:
//!
//! - by design, refused here, and read by cbor2 or refused later: an
//!   indefinite length, at its head; a map's key twice, at the later key,
//!   which cbor2 keeps once with the last value; a tag not admitted, at its
//!   head, which cbor2 reads as that tag; and nesting past the admitted
//!   depth, which cbor2 reads that deep;
//! - a simple value below 32 in two bytes, which RFC 8949 says is not
//!   well-formed (section 3.3): cbor2 reads one below 24 as that simple
//!   value (`f8 14` as `simple(20)`, not `false`) and reads on, and refuses
//!   one from 24 to 31 by Python's `TypeError`, not as CBOR;
//! - a break that ends nothing (appendix F, subkind 4), which cbor2 reads
//!   as a value of its own (`81 ff` as an array holding it) and reads on;
//! - a NaN written as a half or a single: cbor2 widens it by Python's
//!   `struct`, which under the Python the readings were recorded with drops
//!   a half's payload and sets a single's quiet bit (`f9 7d 00` is read by
//!   cbor2 as `7ff8000000000000`), where atomos-cbor keeps both, as the
//!   bits the input wrote, which the recording keeps beside each such
//!   float, say (`7ff4000000000000`);
//! - keys Python counts equal -- `1`, `1.0`, `true` and `simple(1)` -- which
//!   are one key in cbor2's map and four here;
//! - a byte string's, a text string's or an array's length past 2^63 - 1,
//!   which cbor2 refuses as too long to hold before it reads, where the
//!   input is cut short.
//!
//! The generated values are fixed by the recording; values drawn anew on
//! every run are `tests/properties.rs`'s and the fuzz target's. Beside the
//! recording, the maps a property kept while ciborium was the reference,
//! with `null` and `undefined` as two keys at any depth, are held to RFC
//! 8949, read by hand.

mod common;

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use atomos_cbor::{Admission, Fault, Float, Integer, Map, Simple, Value, read_first};

use common::ADMIT_ALL;

/// The readings of every input of one and two bytes, and of three of a
/// spread, but those that are their prefix's.
const EXHAUSTIVE: &str = include_str!("fixtures/reference/exhaustive.tsv");

/// The readings of a serialisation of each of the generated values.
const SERIALISATIONS: &str = include_str!("fixtures/reference/serialisations.tsv");

/// The readings of bytes broken from serialisations of generated values.
const BROKEN: &str = include_str!("fixtures/reference/broken.tsv");

/// The readings of an input of each named difference.
const DIFFERENCES: &str = include_str!("fixtures/reference/differences.tsv");

/// The third bytes of the inputs of three bytes, as `make-fixtures.py`
/// spreads them.
const THIRD: [u8; 9] = [0x00, 0x01, 0x17, 0x18, 0x20, 0x7e, 0x80, 0xf4, 0xff];

/// How many values the generated files hold each.
const GENERATED: usize = 2048;

/// Every tag number an argument of up to two bytes holds: every one an
/// input of three bytes can hold, and the generated values' own.
static TAGS: LazyLock<Vec<u64>> = LazyLock::new(|| (0..1 << 16).collect());

/// What atomos-cbor is held to: [`TAGS`], floats, and nesting and length
/// as deep and long as they go.
fn compared() -> Admission<'static> {
    Admission {
        tags: &TAGS,
        ..ADMIT_ALL
    }
}

/// A double's quiet bit, the first of a NaN's significand.
const QUIET: u64 = 1 << 51;

/// A double's exponent of an infinity or a NaN, in its place.
const SPECIAL: u64 = 0x7ff << 52;

/// What cbor2 read, as a row of the fixtures writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Reading {
    /// An integer.
    Integer(i128),
    /// A byte string.
    Bytes(Vec<u8>),
    /// A text string.
    Text(String),
    /// An array.
    Array(Vec<Reading>),
    /// A map's entries, as cbor2 kept them.
    Map(Vec<(Reading, Reading)>),
    /// A tag's number and its content.
    Tag(u64, Box<Reading>),
    /// `false` or `true`.
    Bool(bool),
    /// `null`.
    Null,
    /// `undefined`.
    Undefined,
    /// A simple value of no meaning of its own, by its number.
    Simple(u8),
    /// A float.
    Float {
        /// The bits it was written in, where narrower than a double's.
        written: Option<Written>,
        /// The bits of the double cbor2 widened it to.
        bits: u64,
    },
    /// A break, which cbor2 reads as a value of its own.
    Break,
}

/// The bits a float was written in, narrower than a double's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Written {
    /// IEEE 754's binary16.
    Half(u16),
    /// IEEE 754's binary32.
    Single(u32),
}

/// What cbor2 made of an input.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    /// It raised the exception of this name.
    Refused(String),
    /// It read this value of the first item, which ends before byte `end`.
    Read {
        /// The byte after the item.
        end: usize,
        /// The value.
        reading: Reading,
    },
}

/// The rows of a fixture: each input and cbor2's answer.
fn rows(fixture: &str) -> Vec<(Vec<u8>, Answer)> {
    fixture
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let (input, answer) = line.split_once('\t').expect("an input and an answer");
            (common::bytes(input), answer_of(answer))
        })
        .collect()
}

/// The answer a row says.
fn answer_of(said: &str) -> Answer {
    if let Some(name) = said.strip_prefix("refused ") {
        return Answer::Refused(name.to_owned());
    }
    let (end, reading) = said.split_once(' ').expect("an end and a reading");
    let mut notation = Notation {
        rest: reading.as_bytes(),
    };
    let reading = notation.reading();
    assert!(notation.rest.is_empty(), "{said}: more after the reading");
    Answer::Read {
        end: end.parse().expect("an end"),
        reading,
    }
}

/// The notation of a reading, read from its start: `make-fixtures.py`'s
/// documentation says its forms.
struct Notation<'a> {
    /// What is left to read.
    rest: &'a [u8],
}

impl<'a> Notation<'a> {
    /// Takes `expected` if the rest begins with it.
    fn take(&mut self, expected: &str) -> bool {
        match self.rest.strip_prefix(expected.as_bytes()) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    /// Takes bytes while `wanted` holds of them, as text.
    fn take_while(&mut self, wanted: impl Fn(u8) -> bool) -> &'a str {
        let length = self
            .rest
            .iter()
            .position(|&byte| !wanted(byte))
            .unwrap_or(self.rest.len());
        let (taken, rest) = self.rest.split_at(length);
        self.rest = rest;
        std::str::from_utf8(taken).expect("ASCII")
    }

    /// Takes `expected`, which must follow.
    fn expect(&mut self, expected: &str) {
        assert!(
            self.take(expected),
            "{expected:?} expected before {:?}",
            String::from_utf8_lossy(self.rest)
        );
    }

    /// Reads one value.
    fn reading(&mut self) -> Reading {
        for (word, reading) in [
            ("false", Reading::Bool(false)),
            ("true", Reading::Bool(true)),
            ("null", Reading::Null),
            ("undefined", Reading::Undefined),
            ("break", Reading::Break),
        ] {
            if self.take(word) {
                return reading;
            }
        }
        if self.take("simple(") {
            let number = self.take_while(|byte| byte.is_ascii_digit()).parse();
            self.expect(")");
            return Reading::Simple(number.expect("a simple value's number"));
        }
        if self.take("binary16(") {
            let half = u16::from_str_radix(self.take_while(|byte| byte.is_ascii_hexdigit()), 16);
            self.expect(")=");
            return self.float(Some(Written::Half(half.expect("a half's bits"))));
        }
        if self.take("binary32(") {
            let single = u32::from_str_radix(self.take_while(|byte| byte.is_ascii_hexdigit()), 16);
            self.expect(")=");
            return self.float(Some(Written::Single(single.expect("a single's bits"))));
        }
        if self.rest.starts_with(b"binary64(") {
            return self.float(None);
        }
        if self.take("h'") {
            let bytes = common::bytes(self.take_while(|byte| byte.is_ascii_hexdigit()));
            self.expect("'");
            return Reading::Bytes(bytes);
        }
        if self.take("\"") {
            return Reading::Text(self.text());
        }
        if self.take("[") {
            let mut items = Vec::new();
            while !self.take("]") {
                if !items.is_empty() {
                    self.expect(", ");
                }
                items.push(self.reading());
            }
            return Reading::Array(items);
        }
        if self.take("{") {
            let mut entries = Vec::new();
            while !self.take("}") {
                if !entries.is_empty() {
                    self.expect(", ");
                }
                let key = self.reading();
                self.expect(": ");
                entries.push((key, self.reading()));
            }
            return Reading::Map(entries);
        }
        let number = self.take_while(|byte| byte == b'-' || byte.is_ascii_digit());
        if self.take("(") {
            let number = number.parse().expect("a tag's number");
            let content = self.reading();
            self.expect(")");
            return Reading::Tag(number, Box::new(content));
        }
        Reading::Integer(number.parse().expect("an integer"))
    }

    /// Reads the bits of the double cbor2 widened a float to, of a float
    /// written as `written` says.
    fn float(&mut self, written: Option<Written>) -> Reading {
        self.expect("binary64(");
        let bits = u64::from_str_radix(self.take_while(|byte| byte.is_ascii_hexdigit()), 16);
        self.expect(")");
        Reading::Float {
            written,
            bits: bits.expect("a double's bits"),
        }
    }

    /// Reads a text string's characters after its opening quote, as JSON
    /// escapes them, and its closing quote.
    fn text(&mut self) -> String {
        let mut units: Vec<u16> = Vec::new();
        loop {
            if self.take("\"") {
                return String::from_utf16(&units).expect("text of Unicode scalar values");
            }
            if self.take("\\u") {
                let digits = std::str::from_utf8(&self.rest[..4]).expect("ASCII");
                units.push(u16::from_str_radix(digits, 16).expect("four hexadecimal digits"));
                self.rest = &self.rest[4..];
            } else {
                self.take("\\");
                units.push(u16::from(self.rest[0]));
                self.rest = &self.rest[1..];
            }
        }
    }
}

/// A difference from cbor2 the module's documentation names where
/// atomos-cbor refuses: each is its stricter reading or a defect of
/// cbor2's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Difference {
    /// An indefinite length, refused here.
    IndefiniteLength,
    /// A map's key twice, refused here.
    KeyTwice,
    /// A tag not admitted, refused here.
    TagNotAdmitted,
    /// Nesting past the admitted depth, refused here.
    TooDeep,
    /// A simple value below 32 in two bytes, refused here, read by cbor2
    /// below 24 and refused by its `TypeError` from 24 to 31.
    SimpleValueInTwoBytes,
    /// A break that ends nothing, refused here, read by cbor2 as a value.
    StrayBreak,
    /// A string's or an array's length past 2^63 - 1, refused as invalid
    /// by cbor2 where the input is cut short.
    LengthPastPython,
}

/// The differences a reading of cbor2's may show where both read, each
/// named in the module's documentation, and which of them a comparison
/// allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
struct Allowed {
    /// A NaN written as a half, its payload dropped by cbor2.
    half_nan: bool,
    /// A signalling NaN written as a single, quieted by cbor2.
    single_nan: bool,
    /// Keys Python counts equal, one key in cbor2's map.
    python_keys: bool,
}

/// Whether atomos-cbor's `ours` is cbor2's `theirs`, beyond equality only
/// as `allowed` says.
fn alike(ours: &Value, theirs: &Reading, allowed: Allowed) -> bool {
    match (ours, theirs) {
        (Value::Integer(integer), Reading::Integer(number)) => integer.value() == *number,
        (Value::Bytes(bytes), Reading::Bytes(read)) => bytes == read,
        (Value::Text(text), Reading::Text(read)) => text == read,
        (Value::Bool(value), Reading::Bool(read)) => value == read,
        (Value::Null, Reading::Null) | (Value::Undefined, Reading::Undefined) => true,
        (Value::Simple(simple), Reading::Simple(number)) => simple.value() == *number,
        (Value::Float(float), Reading::Float { written, bits }) => {
            float_alike(*float, *written, *bits, allowed)
        }
        (Value::Tag(number, content), Reading::Tag(read, inside)) => {
            number == read && alike(content, inside, allowed)
        }
        (Value::Array(items), Reading::Array(read)) => {
            items.len() == read.len()
                && items
                    .iter()
                    .zip(read)
                    .all(|(item, read)| alike(item, read, allowed))
        }
        (Value::Map(map), Reading::Map(entries)) => map_alike(map, entries, allowed),
        _ => false,
    }
}

/// Whether the float `ours` is the double of `bits` cbor2 read from a
/// float `written` so: the same bits, or, where allowed, a NaN of a half
/// or a single whose payload atomos-cbor keeps as the input wrote it and
/// cbor2 does not.
fn float_alike(ours: Float, written: Option<Written>, bits: u64, allowed: Allowed) -> bool {
    let ours = ours.value().to_bits();
    if ours == bits {
        return true;
    }
    match written {
        Some(Written::Half(half)) if allowed.half_nan => {
            let sign = u64::from(half >> 15) << 63;
            let payload = u64::from(half & 0x03ff);
            half & 0x7c00 == 0x7c00
                && payload != 0
                && ours == (sign | SPECIAL | (payload << 42))
                && bits == (sign | SPECIAL | QUIET)
        }
        Some(Written::Single(single)) if allowed.single_nan => {
            let sign = u64::from(single >> 31) << 63;
            let payload = u64::from(single & 0x007f_ffff);
            single & 0x7f80_0000 == 0x7f80_0000
                && payload != 0
                && payload & 0x0040_0000 == 0
                && ours == (sign | SPECIAL | (payload << 29))
                && bits == (ours | QUIET)
        }
        _ => false,
    }
}

/// Whether atomos-cbor's map is cbor2's entries: entry for entry, or,
/// where allowed, with the keys Python counts equal made one.
fn map_alike(map: &Map, entries: &[(Reading, Reading)], allowed: Allowed) -> bool {
    if map.len() == entries.len() {
        let mut left: Vec<&(Reading, Reading)> = entries.iter().collect();
        let matched = map.iter().all(|(key, value)| {
            let found = left.iter().position(|(read, inside)| {
                alike(key, read, allowed) && alike(value, inside, allowed)
            });
            found.map(|found| left.swap_remove(found)).is_some()
        });
        if matched {
            return true;
        }
    }
    allowed.python_keys && merged_alike(map, entries, allowed)
}

/// Whether cbor2's entries are atomos-cbor's map with the keys Python
/// counts equal made one, as a Python dictionary makes them: two keys or
/// more of the map Python counts equal, and one entry of cbor2's for each
/// class of keys so equal, its key one of the class and its value the
/// value of one of it.
fn merged_alike(map: &Map, entries: &[(Reading, Reading)], allowed: Allowed) -> bool {
    let pairs: Vec<&(Value, Value)> = map.iter().collect();
    let mut class: Vec<usize> = Vec::with_capacity(pairs.len());
    for (index, (key, _)) in pairs.iter().enumerate() {
        let first = (0..index)
            .find(|&earlier| python_equal(&pairs[earlier].0, key))
            .map_or(index, |earlier| class[earlier]);
        class.push(first);
    }
    let classes = class
        .iter()
        .enumerate()
        .filter(|&(index, first)| index == *first)
        .count();
    let mut used = vec![false; pairs.len()];
    classes < pairs.len()
        && classes == entries.len()
        && entries.iter().all(|(read, inside)| {
            let Some(index) = (0..pairs.len()).find(|&index| alike(&pairs[index].0, read, allowed))
            else {
                return false;
            };
            let own = class[index];
            !std::mem::replace(&mut used[own], true)
                && (0..pairs.len())
                    .any(|member| class[member] == own && alike(&pairs[member].1, inside, allowed))
        })
}

/// Whether Python's `==` holds of the objects cbor2 makes of `one` and
/// `other`, whose hashes are then equal too: an integer, `false` and
/// `true` and a simple value equal as numbers, and an integer and a float
/// as numbers; arrays, maps and tags of equal items; a NaN equal to none.
fn python_equal(one: &Value, other: &Value) -> bool {
    match (python_integer(one), python_integer(other)) {
        (Some(first), Some(second)) => return first == second,
        (Some(number), None) | (None, Some(number)) => {
            let (float, integer_kind) = match (one, other) {
                (Value::Float(float), kind) | (kind, Value::Float(float)) => (float.value(), kind),
                _ => return false,
            };
            return !matches!(integer_kind, Value::Simple(_)) && float_is(float, number);
        }
        (None, None) => {}
    }
    match (one, other) {
        (Value::Float(first), Value::Float(second)) => {
            first.value().partial_cmp(&second.value()) == Some(Ordering::Equal)
        }
        (Value::Array(first), Value::Array(second)) => {
            first.len() == second.len()
                && first
                    .iter()
                    .zip(second)
                    .all(|(one, other)| python_equal(one, other))
        }
        (Value::Map(first), Value::Map(second)) => {
            first.len() == second.len()
                && first.iter().all(|(key, value)| {
                    second.iter().any(|(other, inside)| {
                        python_equal(key, other) && python_equal(value, inside)
                    })
                })
        }
        (Value::Tag(first, one), Value::Tag(second, other)) => {
            first == second && python_equal(one, other)
        }
        _ => one == other && !matches!(one, Value::Float(_)),
    }
}

/// The integer Python holds `value` as: an integer, `false` and `true`,
/// and a simple value, which cbor2 compares as its number.
fn python_integer(value: &Value) -> Option<i128> {
    match value {
        Value::Integer(integer) => Some(integer.value()),
        Value::Bool(value) => Some(i128::from(*value)),
        Value::Simple(simple) => Some(i128::from(simple.value())),
        _ => None,
    }
}

/// Whether the float `value` is the integer `number`.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    reason = "a double of at most 2^65 in size truncates to an i128, and is the integer \
              exactly where that integer converts back to it"
)]
fn float_is(value: f64, number: i128) -> bool {
    if !value.is_finite() || value.abs() > 2f64.powi(65) {
        return false;
    }
    let truncated = value as i128;
    truncated == number && (truncated as f64).partial_cmp(&value) == Some(Ordering::Equal)
}

/// What cbor2 read, as atomos-cbor's value, where it holds one: a map of
/// cbor2's keys twice keeps the last.
fn value_of(reading: &Reading) -> Option<Value> {
    Some(match reading {
        Reading::Integer(number) => Value::Integer(Integer::new(*number)?),
        Reading::Bytes(bytes) => Value::Bytes(bytes.clone()),
        Reading::Text(text) => Value::Text(text.clone()),
        Reading::Array(items) => Value::Array(items.iter().map(value_of).collect::<Option<_>>()?),
        Reading::Map(entries) => {
            let mut map = Map::new();
            for (key, value) in entries {
                map.insert(value_of(key)?, value_of(value)?);
            }
            Value::Map(map)
        }
        Reading::Tag(number, content) => Value::Tag(*number, Box::new(value_of(content)?)),
        Reading::Bool(value) => Value::Bool(*value),
        Reading::Null => Value::Null,
        Reading::Undefined => Value::Undefined,
        Reading::Simple(number) => Value::Simple(Simple::new(*number)?),
        Reading::Float { bits, .. } => Value::Float(Float::new(f64::from_bits(*bits))),
        Reading::Break => return None,
    })
}

/// Whether `reading` is or holds a value of which `wanted` is true.
fn holds(reading: &Reading, wanted: &dyn Fn(&Reading) -> bool) -> bool {
    wanted(reading)
        || match reading {
            Reading::Array(items) => items.iter().any(|item| holds(item, wanted)),
            Reading::Map(entries) => entries
                .iter()
                .any(|(key, value)| holds(key, wanted) || holds(value, wanted)),
            Reading::Tag(_, content) => holds(content, wanted),
            _ => false,
        }
}

/// How many arrays, maps and tags `reading` nests, itself counted.
fn depth(reading: &Reading) -> usize {
    match reading {
        Reading::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        Reading::Map(entries) => {
            1 + entries
                .iter()
                .map(|(key, value)| depth(key).max(depth(value)))
                .max()
                .unwrap_or(0)
        }
        Reading::Tag(_, content) => 1 + depth(content),
        _ => 0,
    }
}

/// How an input is judged: the two agree, or differ as the module's
/// documentation names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Judged {
    /// Both read the same value, ending at the same byte.
    BothRead,
    /// Both read a value, ending at the same byte, the same but for the
    /// differences named.
    ReadAllowing(Allowed),
    /// Both refuse, as cut short where either does.
    BothRefuse,
    /// A named difference.
    Differs(Difference),
}

/// How atomos-cbor's reading of `input` compares with cbor2's `answer`,
/// or what is wrong with it.
fn judged(input: &[u8], answer: &Answer) -> Result<Judged, String> {
    let ours = read_first(input, &compared());
    let said = || {
        format!(
            "{}: atomos-cbor {ours:?}, cbor2 {answer:?}",
            atomos_hexadecimal::encode(input)
        )
    };
    match (&ours, answer) {
        (Ok((decoded, end)), Answer::Read { end: read, reading }) => {
            if end != read {
                return Err(said());
            }
            let value = &decoded.value;
            if alike(value, reading, Allowed::default()) {
                return Ok(Judged::BothRead);
            }
            // The fewest differences that make the two alike.
            for (half_nan, single_nan, python_keys) in [
                (true, false, false),
                (false, true, false),
                (false, false, true),
                (true, true, false),
                (true, false, true),
                (false, true, true),
                (true, true, true),
            ] {
                let allowed = Allowed {
                    half_nan,
                    single_nan,
                    python_keys,
                };
                if alike(value, reading, allowed) {
                    return Ok(Judged::ReadAllowing(allowed));
                }
            }
            Err(said())
        }
        (Ok(_), Answer::Refused(_)) => Err(said()),
        (Err(error), answer) => refusal(input, error.at, error.fault, answer).ok_or_else(said),
    }
}

/// How a refusal here, of `fault` at byte `at`, compares with cbor2's
/// `answer`, if as the module's documentation says.
fn refusal(input: &[u8], at: usize, fault: Fault, answer: &Answer) -> Option<Judged> {
    let (refused, reading) = match answer {
        Answer::Refused(name) => (Some(name.as_str()), None),
        Answer::Read { reading, .. } => (None, Some(reading)),
    };
    let reads = |wanted: &dyn Fn(&Reading) -> bool| reading.is_some_and(|read| holds(read, wanted));
    let head = input.get(at).copied();
    let difference = match fault {
        Fault::IndefiniteLength if matches!(head, Some(0x5f | 0x7f | 0x9f | 0xbf)) => {
            Difference::IndefiniteLength
        }
        Fault::DuplicateKey if refused.is_some() || kept_once(&input[at..], reading) => {
            Difference::KeyTwice
        }
        Fault::TagNotAdmitted(number)
            if matches!(head, Some(0xda | 0xdb))
                && (refused.is_some()
                    || reads(&|read| matches!(read, Reading::Tag(tag, _) if *tag == number))) =>
        {
            Difference::TagNotAdmitted
        }
        Fault::TooDeep if refused.is_some() || reading.is_some_and(|read| depth(read) > 255) => {
            Difference::TooDeep
        }
        Fault::SimpleValueInTwoBytes => match (head, input.get(at + 1)) {
            (Some(0xf8), Some(24..=31)) if refused == Some("TypeError") => {
                Difference::SimpleValueInTwoBytes
            }
            (Some(0xf8), Some(&number @ 0..=23))
                if refused.is_some() || reads(&|read| *read == Reading::Simple(number)) =>
            {
                Difference::SimpleValueInTwoBytes
            }
            _ => return None,
        },
        Fault::StrayBreak
            if head == Some(0xff)
                && (refused.is_some() || reads(&|read| *read == Reading::Break)) =>
        {
            Difference::StrayBreak
        }
        Fault::CutShort if refused == Some("CBORDecodeEOF") => return Some(Judged::BothRefuse),
        Fault::CutShort
            if refused == Some("CBORDecodeValueError")
                && input
                    .windows(2)
                    .any(|pair| matches!(pair, [0x5b | 0x7b | 0x9b, 0x80..=0xff])) =>
        {
            Difference::LengthPastPython
        }
        Fault::TextNotUtf8
        | Fault::ReservedAdditionalInformation
        | Fault::IndefiniteIntegerOrTag
            if refused == Some("CBORDecodeValueError") =>
        {
            return Some(Judged::BothRefuse);
        }
        _ => return None,
    };
    Some(Judged::Differs(difference))
}

/// Whether cbor2's `reading` holds a map with a key equal to the first
/// item of `rest` -- the key atomos-cbor refused as a key twice -- as
/// atomos-cbor or Python counts keys equal.
fn kept_once(rest: &[u8], reading: Option<&Reading>) -> bool {
    let Ok((key, _)) = read_first(rest, &compared()) else {
        return false;
    };
    let holds_the_key = |read: &Reading| match read {
        Reading::Map(entries) => entries.iter().any(|(read, _)| {
            value_of(read).is_some_and(|kept| kept == key.value || python_equal(&kept, &key.value))
        }),
        _ => false,
    };
    reading.is_some_and(|read| holds(read, &holds_the_key))
}

/// How the inputs were judged so far, and those judged wrong.
#[derive(Debug, Default)]
struct Tally {
    /// How many inputs were judged each way.
    counts: BTreeMap<Judged, usize>,
    /// What is wrong with each input judged wrong.
    wrong: Vec<String>,
}

impl Tally {
    /// Judges `input` by cbor2's `answer`.
    fn judge(&mut self, input: &[u8], answer: &Answer) {
        match judged(input, answer) {
            Ok(judged) => *self.counts.entry(judged).or_insert(0) += 1,
            Err(said) => self.wrong.push(said),
        }
    }

    /// How the inputs were judged, none judged wrong.
    fn counts(self) -> BTreeMap<Judged, usize> {
        assert!(
            self.wrong.is_empty(),
            "{} inputs read otherwise than cbor2 reads them, beyond the named differences; \
             the first of them:\n{}",
            self.wrong.len(),
            self.wrong[..self.wrong.len().min(40)].join("\n")
        );
        self.counts
    }
}

/// Judges every row of a fixture.
fn judged_rows(rows: &[(Vec<u8>, Answer)]) -> BTreeMap<Judged, usize> {
    let mut tally = Tally::default();
    for (input, answer) in rows {
        tally.judge(input, answer);
    }
    tally.counts()
}

/// Every input of one and two bytes, and of three of the spread
/// `make-fixtures.py` writes, is read by both as the same value or refused
/// by both, but where a difference the module's documentation names is the
/// reason; among them are both reading, both refusing, an indefinite
/// length, a simple value in two bytes, a break that ends nothing and a
/// half's NaN. A row left out is its prefix's.
///
/// Verifies: REQ-CBOR-1, REQ-CBOR-2, REQ-CBOR-3, REQ-CBOR-5. Technique: differential, exhaustive. Oracle: reference.
#[test]
fn every_short_input_is_read_as_cbor2_reads_it_but_where_a_named_difference_is_the_reason() {
    let recorded: BTreeMap<Vec<u8>, Answer> = rows(EXHAUSTIVE).into_iter().collect();
    assert!(
        recorded.keys().all(|input| match input.as_slice() {
            [_] | [_, _] => true,
            [_, _, third] => THIRD.contains(third),
            _ => false,
        }),
        "a row of an input beyond the domain"
    );
    let mut tally = Tally::default();
    for first in 0..=u8::MAX {
        let one = &recorded[[first].as_slice()];
        tally.judge(&[first], one);
        for second in 0..=u8::MAX {
            let two = recorded.get([first, second].as_slice()).unwrap_or(one);
            tally.judge(&[first, second], two);
            for third in THIRD {
                let three = recorded
                    .get([first, second, third].as_slice())
                    .unwrap_or(two);
                tally.judge(&[first, second, third], three);
            }
        }
    }
    let counts = tally.counts();
    assert_eq!(
        counts.values().sum::<usize>(),
        256 + 256 * 256 * (1 + THIRD.len())
    );
    let half_nan = Judged::ReadAllowing(Allowed {
        half_nan: true,
        ..Allowed::default()
    });
    for judged in [
        Judged::BothRead,
        Judged::BothRefuse,
        Judged::Differs(Difference::IndefiniteLength),
        Judged::Differs(Difference::SimpleValueInTwoBytes),
        Judged::Differs(Difference::StrayBreak),
        half_nan,
    ] {
        assert!(
            counts.contains_key(&judged),
            "{judged:?} is shown by no input"
        );
    }
}

/// A serialisation of each generated value -- any width of each argument
/// and float, a map's pairs in any order -- is read by both as the same
/// value, whole, but for a NaN's payload cbor2 does not keep.
///
/// Verifies: REQ-CBOR-1. Technique: differential, property. Oracle: reference.
#[test]
fn every_serialisation_of_a_generated_value_is_read_as_cbor2_reads_it() {
    let rows = rows(SERIALISATIONS);
    assert_eq!(rows.len(), GENERATED);
    for (input, answer) in &rows {
        let Answer::Read { end, .. } = answer else {
            panic!(
                "{}: cbor2 refused a serialisation",
                atomos_hexadecimal::encode(input)
            );
        };
        assert_eq!(*end, input.len(), "{}", atomos_hexadecimal::encode(input));
    }
    let counts = judged_rows(&rows);
    assert!(
        counts.keys().all(|judged| matches!(
            judged,
            Judged::BothRead
                | Judged::ReadAllowing(Allowed {
                    python_keys: false,
                    ..
                })
        )),
        "{counts:?}"
    );
}

/// Bytes broken from a serialisation of a value -- a byte changed, the
/// rest cut off, a byte put in -- are read by both as the same value, or
/// refused by both, but where a difference the module's documentation
/// names is the reason.
///
/// Verifies: REQ-CBOR-1, REQ-CBOR-2, REQ-CBOR-5. Technique: differential, fault-injection. Oracle: reference.
#[test]
fn bytes_broken_from_a_serialisation_are_read_or_refused_as_cbor2_does() {
    let rows = rows(BROKEN);
    assert_eq!(rows.len(), GENERATED);
    let counts = judged_rows(&rows);
    assert!(counts.contains_key(&Judged::BothRead), "{counts:?}");
    assert!(counts.contains_key(&Judged::BothRefuse), "{counts:?}");
}

/// Each difference the module's documentation names, one input each, as
/// atomos-cbor and cbor2 answer it.
///
/// Verifies: REQ-CBOR-1, REQ-CBOR-2, REQ-CBOR-3, REQ-CBOR-5. Technique: differential, partition. Oracle: reference.
#[test]
fn each_named_difference_is_atomos_cbor_s_stricter_reading_or_a_defect_of_cbor2_s() {
    let recorded = rows(DIFFERENCES);
    let nested = format!("{}80", "81".repeat(259));
    let allowing = |half_nan, single_nan, python_keys| {
        Judged::ReadAllowing(Allowed {
            half_nan,
            single_nan,
            python_keys,
        })
    };
    let differs = Judged::Differs;
    let expected = [
        ("5f40ff", differs(Difference::IndefiniteLength)),
        ("a201000101", differs(Difference::KeyTwice)),
        ("a2f97e0000f97e0000", differs(Difference::KeyTwice)),
        ("a100a2f97e0000f97e0000", differs(Difference::KeyTwice)),
        ("da0001000000", differs(Difference::TagNotAdmitted)),
        (nested.as_str(), differs(Difference::TooDeep)),
        ("f814", differs(Difference::SimpleValueInTwoBytes)),
        ("f818", differs(Difference::SimpleValueInTwoBytes)),
        ("81ff", differs(Difference::StrayBreak)),
        ("f97d00", allowing(true, false, false)),
        ("fa7f800001", allowing(false, true, false)),
        ("a2f97e0000f97d0000", allowing(true, false, false)),
        ("a201f5f93c0002", allowing(false, false, true)),
        ("a301f5f5f6e100", allowing(false, false, true)),
        ("5b8000000000000000", differs(Difference::LengthPastPython)),
        ("9b8000000000000000", differs(Difference::LengthPastPython)),
    ];
    assert_eq!(recorded.len(), expected.len());
    for ((input, answer), (encoding, judged_so)) in recorded.iter().zip(expected) {
        assert_eq!(atomos_hexadecimal::encode(input), encoding);
        assert_eq!(judged(input, answer), Ok(judged_so), "{encoding}");
    }
    let answer = |encoding: &str| {
        let input = common::bytes(encoding);
        let (_, answer) = recorded
            .iter()
            .find(|(each, _)| *each == input)
            .expect("a row of the input");
        answer.clone()
    };
    let read = |end, reading| Answer::Read { end, reading };
    let entry = |key, value| Reading::Map(vec![(Reading::Integer(key), Reading::Integer(value))]);
    assert_eq!(answer("a201000101"), read(5, entry(1, 1)));
    assert_eq!(answer("f814"), read(2, Reading::Simple(20)));
    assert_eq!(answer("f818"), Answer::Refused("TypeError".to_owned()));
    assert_eq!(
        answer("81ff"),
        read(2, Reading::Array(vec![Reading::Break]))
    );
    let half = Reading::Float {
        written: Some(Written::Half(0x7d00)),
        bits: 0x7ff8_0000_0000_0000,
    };
    assert_eq!(answer("f97d00"), read(3, half));
    let (ours, _) = read_first(&common::bytes("f97d00"), &compared()).expect("a NaN");
    let Value::Float(float) = ours.value else {
        panic!("a float");
    };
    assert_eq!(float.value().to_bits(), 0x7ff4_0000_0000_0000);
    assert_eq!(answer("a201f5f93c0002"), read(7, entry(1, 2)));
}

/// A case the bytes-broken property kept while ciborium was the reference,
/// as the bytes it found: the item, the bytes after it, and the value
/// RFC 8949 says the item is.
struct Kept {
    /// The case's seed, as the property kept it.
    seed: &'static str,
    /// The item's encoding.
    item: &'static str,
    /// The bytes after the item, which no reader reads.
    after: &'static str,
    /// The item's value, read by hand by RFC 8949 sections 3, 3.3 and
    /// 3.4.
    value: Value,
}

/// The text the UTF-8 of `hexadecimal` is.
fn text_of(hexadecimal: &str) -> Value {
    Value::Text(String::from_utf8(common::bytes(hexadecimal)).expect("UTF-8"))
}

/// The cases the bytes-broken property kept from 2026-12-25 to 12-30, each
/// a map with `null` and `undefined` as keys; argument widths past the
/// preferred are as the property wrote them, well-formed all the same
/// (RFC 8949 section 3).
fn kept_cases() -> Vec<Kept> {
    let mut cases = kept_maps();
    cases.push(kept_inside_an_array());
    cases
}

/// The kept cases whose item is the map.
fn kept_maps() -> Vec<Kept> {
    vec![
        Kept {
            seed: "65430aa5",
            item: "b90002 f6 f6 f7 00",
            after: "0000000100370000005b0000000000000002a47c",
            value: common::map(vec![
                (Value::Null, Value::Null),
                (Value::Undefined, common::integer(0)),
            ]),
        },
        Kept {
            seed: "33f5c5c1",
            item: "ba00000003 f6 98 01 3a00000018 \
                   7a00000014 d1a8f3b7af975cf28796943145617df3b288916e \
                   9a00000001 fb7f2a6b53ba9e7f03 f7 fa5e8a1207",
            after: "f6",
            value: common::map(vec![
                (Value::Null, common::array(vec![common::integer(-25)])),
                (
                    text_of("d1a8f3b7af975cf28796943145617df3b288916e"),
                    common::array(vec![common::float(f64::from_bits(0x7f2a_6b53_ba9e_7f03))]),
                ),
                (
                    Value::Undefined,
                    common::float(f64::from(f32::from_bits(0x5e8a_1207))),
                ),
            ]),
        },
        Kept {
            seed: "40f6842c",
            item: "ba00000004 f6 1b9fe610dfada85046 \
                   f7 db0000000000000020 75 f2b3ba9ec2a5d1a8f1acba91f090938bf09f95b458 \
                   9b0000000000000002 \
                   5815 cac2c856afcb6ed921bfedaa3fed4b2c1af186235a \
                   59001b fc04321cec0877a8f5fbd70262955a33e0739c28be445906298954 \
                   b800 \
                   5b0000000000000026 \
                   2d893e1c49076244cd0ced87b72f58042b72fda69f94d2652cf9fb88dff0f059ddaf978ded3a \
                   613d",
            after: "9b0000000000000004fb3690000000000000f57a0000000b265bc39d7df0ac8fad1b3d1bb916a57017cae46c",
            value: common::map(vec![
                (Value::Null, common::integer(0x9fe6_10df_ada8_5046)),
                (
                    Value::Undefined,
                    common::tag(32, text_of("f2b3ba9ec2a5d1a8f1acba91f090938bf09f95b458")),
                ),
                (
                    common::array(vec![
                        Value::from(common::bytes("cac2c856afcb6ed921bfedaa3fed4b2c1af186235a")),
                        Value::from(common::bytes(
                            "fc04321cec0877a8f5fbd70262955a33e0739c28be445906298954",
                        )),
                    ]),
                    common::map(vec![]),
                ),
                (
                    Value::from(common::bytes(
                        "2d893e1c49076244cd0ced87b72f58042b72fda69f94d2652cf9fb88dff0f059ddaf978ded3a",
                    )),
                    text_of("3d"),
                ),
            ]),
        },
        Kept {
            seed: "cf30a78f",
            item: "ba00000004 fb3e70000000000000 390000 \
                   f6 fb2ef7ca89df599ea0 \
                   fbb9cc3c8e43ff3a57 98 02 7a0000000e 222a3df09cb7a25b7460f2b991a7 \
                   5821 533c7c1986c9f8bb71187e975eaa46ec94691b1b963a00ae1b15d200872329da25 \
                   f7 1818",
            after: "590009f4b9bca7f5a7f070d0",
            value: common::map(vec![
                (
                    common::float(f64::from_bits(0x3e70_0000_0000_0000)),
                    common::integer(-1),
                ),
                (
                    Value::Null,
                    common::float(f64::from_bits(0x2ef7_ca89_df59_9ea0)),
                ),
                (
                    common::float(f64::from_bits(0xb9cc_3c8e_43ff_3a57)),
                    common::array(vec![
                        text_of("222a3df09cb7a25b7460f2b991a7"),
                        Value::from(common::bytes(
                            "533c7c1986c9f8bb71187e975eaa46ec94691b1b963a00ae1b15d200872329da25",
                        )),
                    ]),
                ),
                (Value::Undefined, common::integer(24)),
            ]),
        },
    ]
}

/// The kept case whose map is an item of an array.
fn kept_inside_an_array() -> Kept {
    Kept {
        seed: "d2d59b70",
        item: "85 fb6b5aa7a16426b2a7 7b0000000000000000 \
               b802 f6 5b0000000000000005 3e49b2180c f7 fb3690000000000000 \
               f6 7810 efbbbf53057ff2ad97b1555c7c6d5c3a",
        after: "5b000000000000000dd420c103903d89292bd15ef4a5",
        value: common::array(vec![
            common::float(f64::from_bits(0x6b5a_a7a1_6426_b2a7)),
            text_of(""),
            common::map(vec![
                (Value::Null, Value::from(common::bytes("3e49b2180c"))),
                (
                    Value::Undefined,
                    common::float(f64::from_bits(0x3690_0000_0000_0000)),
                ),
            ]),
            Value::Null,
            text_of("efbbbf53057ff2ad97b1555c7c6d5c3a"),
        ]),
    }
}

/// A map with `null` and `undefined` as keys, as the item or inside one, is
/// read by atomos-cbor as RFC 8949 says, with two keys, which are not
/// equal (section 5.6.1), and ends where the item ends: each case the
/// bytes-broken property kept from 2026-12-25 to 12-30, when ciborium,
/// which reads `undefined` as `null`, was the reference.
///
/// Verifies: REQ-CBOR-1, REQ-CBOR-2. Technique: partition. Oracle: specification -- RFC 8949 sections 3, 3.3, 3.4 and 5.6.1, each case read by hand.
#[test]
fn a_map_with_null_and_undefined_as_keys_is_read_with_both_keys() {
    for kept in kept_cases() {
        let item = common::bytes(kept.item);
        let input = [item.as_slice(), &common::bytes(kept.after)].concat();
        let (ours, end) = read_first(&input, &compared()).expect(kept.seed);
        assert_eq!(
            (&ours.value, end),
            (&kept.value, item.len()),
            "{}",
            kept.seed
        );
    }
}

/// Maps whose keys differ only by `null` and `undefined`, at the top or at
/// any depth inside a key, and maps whose keys differ by more: each map's
/// encoding, its value read by hand, and whether two of its keys differ
/// only so.
fn null_and_undefined_maps() -> Vec<(&'static str, Value, bool)> {
    let null_and_undefined = || {
        common::map(vec![
            (Value::Null, common::integer(0)),
            (Value::Undefined, common::integer(1)),
        ])
    };
    let one = |key, value| common::map(vec![(key, common::integer(value))]);
    let two = |first, second| {
        common::map(vec![
            (first, common::integer(0)),
            (second, common::integer(1)),
        ])
    };
    vec![
        ("a2 f600 f701", null_and_undefined(), true),
        (
            "a2 81f6 00 81f7 01",
            two(
                common::array(vec![Value::Null]),
                common::array(vec![Value::Undefined]),
            ),
            true,
        ),
        (
            "a2 d820f6 00 d820f7 01",
            two(
                common::tag(32, Value::Null),
                common::tag(32, Value::Undefined),
            ),
            true,
        ),
        (
            "a2 a1f600 01 a1f700 02",
            common::map(vec![
                (one(Value::Null, 0), common::integer(1)),
                (one(Value::Undefined, 0), common::integer(2)),
            ]),
            true,
        ),
        (
            "a1 a2f600f701 02",
            common::map(vec![(null_and_undefined(), common::integer(2))]),
            true,
        ),
        (
            "a1 00 a2f600f701",
            common::map(vec![(common::integer(0), null_and_undefined())]),
            true,
        ),
        (
            "81 a2f600f701",
            common::array(vec![null_and_undefined()]),
            true,
        ),
        (
            "a2 f6f7 01f7",
            common::map(vec![
                (Value::Null, Value::Undefined),
                (common::integer(1), Value::Undefined),
            ]),
            false,
        ),
        (
            "a2 81f6 00 82f7f7 01",
            two(
                common::array(vec![Value::Null]),
                common::array(vec![Value::Undefined, Value::Undefined]),
            ),
            false,
        ),
        (
            "a2 a1f600 01 a1f701 02",
            common::map(vec![
                (one(Value::Null, 0), common::integer(1)),
                (one(Value::Undefined, 1), common::integer(2)),
            ]),
            false,
        ),
    ]
}

/// Keys that differ only by `null` and `undefined`, at any depth inside
/// them, are two keys, as are keys that differ by more: each map of
/// [`null_and_undefined_maps`] is read whole, as RFC 8949 says.
///
/// Verifies: REQ-CBOR-1. Technique: partition. Oracle: specification -- RFC 8949 sections 3, 3.3, 3.4 and 5.6.1, each map read by hand.
#[test]
fn keys_that_differ_only_by_undefined_are_two_keys() {
    for (encoding, value, _) in null_and_undefined_maps() {
        let input = common::bytes(encoding);
        let (ours, end) = read_first(&input, &compared()).expect(encoding);
        assert_eq!((ours.value, end), (value, input.len()), "{encoding}");
    }
}

/// `value` with `undefined` read as `null`, as ciborium read it: two keys
/// that differ only there are one key so.
fn undefined_as_null(value: &Value) -> Value {
    match value {
        Value::Undefined => Value::Null,
        Value::Array(items) => Value::Array(items.iter().map(undefined_as_null).collect()),
        Value::Map(map) => {
            let mut read = Map::new();
            for (key, value) in map {
                read.insert(undefined_as_null(key), undefined_as_null(value));
            }
            Value::Map(read)
        }
        Value::Tag(number, content) => Value::Tag(*number, Box::new(undefined_as_null(content))),
        other => other.clone(),
    }
}

/// `value` as a reader would read it that kept, of keys that differ only
/// by `null` and `undefined`, the first in the map's order only or,
/// `last`, the last only.
fn one_key_kept(value: &Value, last: bool) -> Value {
    match value {
        Value::Array(items) => {
            Value::Array(items.iter().map(|item| one_key_kept(item, last)).collect())
        }
        Value::Map(map) => {
            let mut pairs: Vec<&(Value, Value)> = map.iter().collect();
            if last {
                pairs.reverse();
            }
            let mut keys = BTreeSet::new();
            let mut read = Map::new();
            for (key, value) in pairs {
                let key = one_key_kept(key, last);
                if keys.insert(undefined_as_null(&key)) {
                    read.insert(key, one_key_kept(value, last));
                }
            }
            Value::Map(read)
        }
        Value::Tag(number, content) => Value::Tag(*number, Box::new(one_key_kept(content, last))),
        other => other.clone(),
    }
}

/// A breaker: a reading that lost one of two keys that differ only by
/// `null` and `undefined` -- the first or the last -- is not the value
/// RFC 8949 says, in each map of [`null_and_undefined_maps`] that has such
/// keys and in each kept case, so the two tests above find it; where no
/// keys differ so, nothing is lost.
///
/// Verifies: REQ-CBOR-1. Technique: partition. Oracle: specification -- RFC 8949 section 5.6.1, each case read by hand.
#[test]
fn a_reading_that_lost_one_of_two_keys_differing_only_by_undefined_is_found() {
    let kept = kept_cases()
        .into_iter()
        .map(|kept| (kept.seed, kept.value, true));
    for (name, value, twice) in kept.chain(null_and_undefined_maps()) {
        for last in [false, true] {
            let lost = one_key_kept(&value, last);
            assert_eq!(lost != value, twice, "{name}: {lost:?}");
        }
    }
}
