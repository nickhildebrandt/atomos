// SPDX-License-Identifier: MIT OR Apache-2.0

//! The adopted reader and writer held to the unchanged `serde_json` 1.0.158
//! they were adopted from, and to their own round trip. Over generated
//! values -- every kind, integers at any width, floats of any bits that are
//! finite, strings of the characters JSON escapes and of characters beyond
//! ASCII and beyond the BMP, and nesting up to the 127 levels the reader
//! takes -- both write the same bytes, compact and indented; each reads
//! what the other writes as the same value; any value written reads back
//! equal by every reader; and `Display` writes what `to_string` writes,
//! `{:#}` what `to_string_pretty` does. Over generated texts -- a value's
//! text with bytes changed, inserted and taken away, and numbers of every
//! form -- both accept or both refuse, and read the same value.
//!
//! Technique: differential testing against the original, and round-trip
//! properties, over proptest's generated values and texts. Oracle:
//! `serde_json` 1.0.158 itself, unchanged (decision D-20261226-1648), and
//! the identity of a value written and read.

mod common;

use atomos_json::{Map, Number, Value};
use proptest::prelude::*;

use common::names_other_than_zero;

/// The characters a generated string is made of: those JSON escapes
/// shortly and by `\u`, the solidus, the delete character, letters, and
/// characters beyond ASCII -- the line and paragraph separators, the last
/// of the BMP, one beyond it and the last of Unicode.
const CHARACTERS: [char; 18] = [
    'a',
    'Z',
    ' ',
    '0',
    '"',
    '\\',
    '/',
    '\u{0}',
    '\u{8}',
    '\n',
    '\u{1F}',
    '\u{7F}',
    '\u{E9}',
    '\u{2028}',
    '\u{2029}',
    '\u{FFFF}',
    '\u{1F600}',
    '\u{10FFFF}',
];

/// The deepest nesting the reader takes: 128 levels refused, 127 read.
const DEEPEST: usize = 127;

/// A string of [`CHARACTERS`].
fn string() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(&CHARACTERS[..]), 0..12)
        .prop_map(|characters| characters.into_iter().collect())
}

/// A finite float of any bits: subnormals, both zeros, the extremes.
fn float() -> impl Strategy<Value = f64> {
    any::<u64>()
        .prop_map(f64::from_bits)
        .prop_filter("a finite float", |float| float.is_finite())
}

/// A value that holds no other.
fn leaf() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        any::<u64>().prop_map(Value::from),
        float().prop_map(|float| Value::Number(Number::from_f64(float).unwrap())),
        string().prop_map(Value::String),
    ]
}

/// A value of any kind, nested a few levels.
fn value() -> impl Strategy<Value = Value> {
    leaf().prop_recursive(6, 48, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::vec((string(), inner), 0..6).prop_map(|members| Value::Object(
                members.into_iter().collect::<Map<String, Value>>()
            )),
        ]
    })
}

/// A value nested as deep as the reader takes, each level an array or an
/// object as `levels` says.
fn deep() -> impl Strategy<Value = Value> {
    (prop::collection::vec(any::<bool>(), 1..=DEEPEST), leaf()).prop_map(|(levels, leaf)| {
        levels.into_iter().fold(leaf, |inner, array| {
            if array {
                Value::Array(vec![inner])
            } else {
                Value::Object(std::iter::once(("k".to_owned(), inner)).collect())
            }
        })
    })
}

/// A value of any kind put in up to [`DEEPEST`] levels of arrays and
/// objects, the reader's bound reached where it leaves room for them.
fn nested_to_the_bound() -> impl Strategy<Value = Value> {
    (value(), prop::collection::vec(any::<bool>(), 0..=DEEPEST))
        .prop_map(|(value, wrapping)| common::wrapped(value, wrapping, DEEPEST))
}

/// What `serde_json` makes of `bytes`: its value written compactly, or
/// none where it refuses.
fn theirs(bytes: &[u8]) -> Option<String> {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .map(|value| serde_json::to_string(&value).unwrap())
}

/// What atomos-json makes of `bytes`: its value written compactly, or none
/// where it refuses.
fn ours(bytes: &[u8]) -> Option<String> {
    atomos_json::from_slice::<Value>(bytes)
        .ok()
        .map(|value| atomos_json::to_string(&value).unwrap())
}

/// Both writers write `value` as the same bytes, compact and indented, and
/// each reads the other's text as the same value.
fn written_alike(value: &Value) -> Result<(), TestCaseError> {
    let compact = atomos_json::to_string(value).unwrap();
    let pretty = atomos_json::to_string_pretty(value).unwrap();
    let original: serde_json::Value = serde_json::from_str(&compact).unwrap();
    prop_assert_eq!(&serde_json::to_string(&original).unwrap(), &compact);
    prop_assert_eq!(&serde_json::to_string_pretty(&original).unwrap(), &pretty);
    let read_back: Value =
        atomos_json::from_str(&serde_json::to_string(&original).unwrap()).unwrap();
    prop_assert_eq!(&read_back, value);
    Ok(())
}

/// `value` written, compact and indented, reads back equal by every
/// reader; `Display` writes it as `to_string` does and `{:#}` as
/// `to_string_pretty` does, and the writers of bytes and into a writer as
/// they do; `to_value` makes it again.
fn read_back_equal(value: &Value) -> Result<(), TestCaseError> {
    let compact = atomos_json::to_string(value).unwrap();
    let pretty = atomos_json::to_string_pretty(value).unwrap();
    prop_assert_eq!(&atomos_json::to_vec(value).unwrap(), compact.as_bytes());
    prop_assert_eq!(
        &atomos_json::to_vec_pretty(value).unwrap(),
        pretty.as_bytes()
    );
    let mut into = Vec::new();
    atomos_json::to_writer(&mut into, value).unwrap();
    prop_assert_eq!(&into, compact.as_bytes());
    into.clear();
    atomos_json::to_writer_pretty(&mut into, value).unwrap();
    prop_assert_eq!(&into, pretty.as_bytes());
    for text in [&compact, &pretty] {
        prop_assert_eq!(&atomos_json::from_str::<Value>(text).unwrap(), value);
        prop_assert_eq!(
            &atomos_json::from_slice::<Value>(text.as_bytes()).unwrap(),
            value
        );
        prop_assert_eq!(
            &atomos_json::from_reader::<_, Value>(text.as_bytes()).unwrap(),
            value
        );
    }
    prop_assert_eq!(&value.to_string(), &compact);
    prop_assert_eq!(&format!("{value:#}"), &pretty);
    prop_assert_eq!(&atomos_json::to_value(value).unwrap(), value);
    Ok(())
}

/// The digits of a generated number's part.
fn digits(range: std::ops::Range<usize>) -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(&b"0123456789"[..]), range)
        .prop_map(|digits| String::from_utf8(digits).unwrap())
}

/// A number's text of every form JSON's grammar has, and some it has not:
/// a sign, integer digits with or without a leading zero, a fraction of
/// up to 40 digits, an exponent of either case and sign.
fn number() -> impl Strategy<Value = String> {
    (
        prop::sample::select(&["", "-", "+"][..]),
        digits(0..30),
        prop::option::of(digits(0..40)),
        prop::option::of((
            prop::sample::select(&["e", "E", "e+", "E-", "e-"][..]),
            digits(0..5),
        )),
    )
        .prop_map(|(sign, integer, fraction, exponent)| {
            let mut text = format!("{sign}{integer}");
            if let Some(fraction) = fraction {
                text.push('.');
                text.push_str(&fraction);
            }
            if let Some((marker, digits)) = exponent {
                text.push_str(marker);
                text.push_str(&digits);
            }
            text
        })
}

/// A change to a text: a byte replaced, inserted or taken away at a place
/// given as a share of its length.
#[derive(Debug, Clone)]
enum Change {
    /// The byte at the place becomes this one.
    Replace(prop::sample::Index, u8),
    /// This byte goes in at the place.
    Insert(prop::sample::Index, u8),
    /// The byte at the place goes.
    Remove(prop::sample::Index),
}

/// The bytes a change brings: JSON's structure, whitespace, the starts of
/// its literals, escapes, a control character and bytes beyond ASCII.
const BYTES: [u8; 22] = [
    b'{', b'}', b'[', b']', b',', b':', b'"', b'\\', b' ', b'\n', b'\t', b'0', b'-', b'.', b'e',
    b'n', b't', b'u', 0x00, 0x7F, 0xC3, 0xFF,
];

/// A change of [`BYTES`].
fn change() -> impl Strategy<Value = Change> {
    let byte = || prop::sample::select(&BYTES[..]);
    prop_oneof![
        (any::<prop::sample::Index>(), byte()).prop_map(|(at, byte)| Change::Replace(at, byte)),
        (any::<prop::sample::Index>(), byte()).prop_map(|(at, byte)| Change::Insert(at, byte)),
        any::<prop::sample::Index>().prop_map(Change::Remove),
    ]
}

/// `bytes` with `changes` made in order.
fn changed(mut bytes: Vec<u8>, changes: &[Change]) -> Vec<u8> {
    for change in changes {
        match change {
            Change::Replace(at, byte) if !bytes.is_empty() => {
                let at = at.index(bytes.len());
                bytes[at] = *byte;
            }
            Change::Insert(at, byte) => {
                let at = at.index(bytes.len() + 1);
                bytes.insert(at, *byte);
            }
            Change::Remove(at) if !bytes.is_empty() => {
                let at = at.index(bytes.len());
                bytes.remove(at);
            }
            Change::Replace(..) | Change::Remove(_) => {}
        }
    }
    bytes
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Any value is written by atomos-json and by `serde_json` as the same
    /// bytes, compact and indented, and each reads the other's text as the
    /// same value.
    #[test]
    fn any_value_is_written_as_serde_json_writes_it(value in value()) {
        written_alike(&value)?;
    }

    /// A value nested as deep as the reader takes is written as `serde_json`
    /// writes it, and read back by both.
    #[test]
    fn a_deeply_nested_value_is_written_as_serde_json_writes_it(value in deep()) {
        written_alike(&value)?;
        read_back_equal(&value)?;
    }

    /// Any value written reads back equal from a string, from bytes and
    /// from a reader, compact and indented; `Display` and `{:#}` write the
    /// texts `to_string` and `to_string_pretty` write.
    #[test]
    fn any_value_written_reads_back_equal(value in value()) {
        read_back_equal(&value)?;
    }

    /// Requirement: archreview-r150 R150-9 (b) and M3.104 -- every value a
    /// writer writes, nested up to the 127 levels the reader takes, reads
    /// back equal, by every text writer and by `to_value`. Technique:
    /// property, over generated values of every kind put in up to 127
    /// generated levels of arrays and objects. Oracle: the reader, and the
    /// identity of a value written and read.
    #[test]
    fn any_value_nested_to_the_bound_is_written_and_reads_back_equal(value in nested_to_the_bound()) {
        prop_assert!(common::levels(&value) <= DEEPEST);
        read_back_equal(&value)?;
    }

    /// A value's text with bytes changed, inserted and taken away is
    /// accepted by atomos-json exactly where `serde_json` accepts it, as the
    /// same value.
    #[test]
    fn a_changed_text_is_judged_as_serde_json_judges_it(
        value in value(),
        pretty in any::<bool>(),
        changes in prop::collection::vec(change(), 1..4),
    ) {
        let text = if pretty {
            atomos_json::to_vec_pretty(&value).unwrap()
        } else {
            atomos_json::to_vec(&value).unwrap()
        };
        let bytes = changed(text, &changes);
        prop_assert_eq!(ours(&bytes), theirs(&bytes), "{:?}", String::from_utf8_lossy(&bytes));
        let by_reader = atomos_json::from_reader::<_, Value>(bytes.as_slice()).ok();
        let by_slice = atomos_json::from_slice::<Value>(&bytes).ok();
        prop_assert_eq!(by_reader, by_slice);
    }

    /// A number's text, well formed or not, is accepted by atomos-json
    /// exactly where `serde_json` accepts it, as the same value, and as an
    /// `f64` the same float to the bit -- but a number other than zero
    /// that `serde_json` reads as zero, which atomos-json refuses
    /// (REQ-FORMAT-312).
    #[test]
    fn a_number_text_is_read_as_serde_json_reads_it(text in number()) {
        let other = names_other_than_zero(&text);
        let their_value = theirs(text.as_bytes())
            .filter(|value| !(other && matches!(value.as_str(), "0.0" | "-0.0")));
        prop_assert_eq!(ours(text.as_bytes()), their_value, "{}", text);
        let our_float = atomos_json::from_str::<f64>(&text).ok().map(f64::to_bits);
        let their_float = serde_json::from_str::<f64>(&text)
            .ok()
            .filter(|float| !(other && *float == 0.0))
            .map(f64::to_bits);
        prop_assert_eq!(our_float, their_float, "{}", text);
        let our_float = atomos_json::from_str::<f32>(&text).ok().map(f32::to_bits);
        let their_float = serde_json::from_str::<f32>(&text)
            .ok()
            .filter(|float| !(other && *float == 0.0))
            .map(f32::to_bits);
        prop_assert_eq!(our_float, their_float, "{}", text);
    }

    /// Any float written by atomos-json is the text `serde_json` writes and
    /// reads back as the same float to the bit.
    #[test]
    fn any_float_is_written_as_serde_json_writes_it(float in float()) {
        let ours = atomos_json::to_string(&float).unwrap();
        prop_assert_eq!(&ours, &serde_json::to_string(&float).unwrap());
        prop_assert_eq!(atomos_json::from_str::<f64>(&ours).unwrap().to_bits(), float.to_bits());
    }

    /// Any bytes are accepted by atomos-json exactly where `serde_json`
    /// accepts them, as the same value.
    #[test]
    fn any_bytes_are_judged_as_serde_json_judges_them(
        bytes in prop::collection::vec(prop::sample::select(&BYTES[..]), 0..24),
    ) {
        prop_assert_eq!(ours(&bytes), theirs(&bytes));
    }
}
