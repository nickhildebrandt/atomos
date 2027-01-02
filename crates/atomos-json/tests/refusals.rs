// SPDX-License-Identifier: MIT OR Apache-2.0

//! Every way a text is refused, by every reader: a value of another type
//! than the one asked for, said with the kind of what was found and never
//! the value (C-SECRET-1); a number, a literal,
//! a string, an array or an object broken at each of its places, also
//! where the value is passed over unread; a reader that fails; and an
//! error made by a type's own reading or writing, said in its own words
//! and placed by the reader, never by a place written in its message.
//!
//! Technique: syntax -- each production of JSON's grammar broken at each
//! of its places, read through each of the three readers -- and partition
//! of the types serde asks for. Oracle: `serde_json` 1.0.158 itself,
//! unchanged, whose refusal of each text must be ours at the same place and
//! of the same category -- word for word where it says nothing read, a
//! refusal of syntax or of the input's end, while ours says the kind of a
//! refused value where it says the value -- and the message written beside
//! each case.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::error::Error as _;
use std::fmt;
use std::io;

use atomos_json::{Category, Value, from_reader, from_slice, from_str, from_value, json};
use proptest::prelude::*;
use serde::de::{self, DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize, Serializer};

thread_local! {
    /// Each refusal of the running test that departed from its message or
    /// from `serde_json`'s, said.
    static DEPARTURES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// Whether `serde_json` refuses where `ours` does, at the same place and of
/// the same category, in the same words but where it is a refusal of data,
/// whose words name the value read and ours its kind; or reads the same
/// value where ours does.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-json's own tests hold how it classifies a fault (roadmap M3.104)"
)]
fn agrees<T: fmt::Debug>(
    ours: &Result<T, atomos_json::Error>,
    theirs: &Result<T, serde_json::Error>,
) -> bool {
    match (ours, theirs) {
        (Ok(ours), Ok(theirs)) => format!("{ours:?}") == format!("{theirs:?}"),
        (Err(ours), Err(theirs)) => {
            (ours.line(), ours.column()) == (theirs.line(), theirs.column())
                && format!("{:?}", ours.classify()) == format!("{:?}", theirs.classify())
                && (ours.classify() == Category::Data || ours.to_string() == theirs.to_string())
        }
        _ => false,
    }
}

/// `text` refused as a `T` by each reader of atomos-json with `message`,
/// and by `serde_json` alike as [`agrees`] says; a departure is kept for
/// [`no_departures`], so that a test says all of its own at once.
fn refused_as<T>(text: &str, message: &str)
where
    T: DeserializeOwned + fmt::Debug,
{
    let said = |refused: &Result<T, atomos_json::Error>| match refused {
        Ok(read) => format!("read as {read:?}"),
        Err(refused) => atomos_error::said(refused),
    };
    let read = from_str::<T>(text);
    let ours = said(&read);
    let theirs = serde_json::from_str::<T>(text);
    let by_slice = said(&from_slice::<T>(text.as_bytes()));
    let read_by_reader = from_reader::<_, T>(text.as_bytes());
    let by_reader = said(&read_by_reader);
    let theirs_by_reader = serde_json::from_reader::<_, T>(text.as_bytes());
    // A stream's reader counts a column more where it stops past a value's
    // first byte, as `serde_json`'s does: the words are the same.
    let unplaced = |said: &str| {
        said.rsplit_once(" at line ")
            .map_or(said, |(words, _)| words)
            .to_owned()
    };
    if (&ours, &by_slice, unplaced(&by_reader)) != (&message.to_owned(), &ours, unplaced(&ours))
        || !agrees(&read, &theirs)
        || !agrees(&read_by_reader, &theirs_by_reader)
    {
        DEPARTURES.with_borrow_mut(|departures| {
            departures.push(format!(
                "{text:?}: ours {ours:?}, serde_json {theirs:?}, from_slice {by_slice:?}, \
                 from_reader {by_reader:?} (serde_json {theirs_by_reader:?}), written {message:?}"
            ));
        });
    }
}

/// The running test's refusals all said what they were written to say.
fn no_departures() {
    let departures = DEPARTURES.take();
    assert!(departures.is_empty(), "{departures:#?}");
}

/// A value of another type than a string is refused as one, saying what
/// it is -- null, a boolean, an integer of either sign, a float, an array,
/// an object, a string escaped -- or where it breaks off.
#[test]
fn a_value_of_another_type_is_refused_saying_what_it_is() {
    refused_as::<String>(
        "null",
        "invalid type: null, expected a string at line 1 column 4",
    );
    refused_as::<String>(
        "true",
        "invalid type: a boolean, expected a string at line 1 column 4",
    );
    refused_as::<String>(
        "false",
        "invalid type: a boolean, expected a string at line 1 column 5",
    );
    refused_as::<String>(
        "-1",
        "invalid type: an integer, expected a string at line 1 column 2",
    );
    refused_as::<String>(
        "1",
        "invalid type: an integer, expected a string at line 1 column 1",
    );
    refused_as::<String>(
        "1.5",
        "invalid type: a floating-point number, expected a string at line 1 column 3",
    );
    refused_as::<String>(
        "[1]",
        "invalid type: a sequence, expected a string at line 1 column 0",
    );
    refused_as::<String>(
        "{}",
        "invalid type: a map, expected a string at line 1 column 0",
    );
    refused_as::<u8>(
        "\"a\\nb\"",
        "invalid type: text, expected u8 at line 1 column 6",
    );
    refused_as::<String>("nul", "EOF while parsing a value at line 1 column 3");
    refused_as::<String>("tx", "expected ident at line 1 column 2");
    refused_as::<String>("fx", "expected ident at line 1 column 2");
    refused_as::<String>("-x", "invalid number at line 1 column 2");
    refused_as::<String>("x", "expected value at line 1 column 1");
    refused_as::<String>("\"\\x\"", "invalid escape at line 1 column 3");
    refused_as::<String>("", "EOF while parsing a value at line 1 column 0");
    refused_as::<String>("1e", "EOF while parsing a value at line 1 column 2");
    refused_as::<String>("-1e", "EOF while parsing a value at line 1 column 3");
    refused_as::<u8>("\"abc", "EOF while parsing a string at line 1 column 4");
    no_departures();
}

/// A boolean is refused at the input's end, as a number, and as a
/// misspelt literal.
#[test]
fn a_boolean_is_refused_where_none_is_written() {
    refused_as::<bool>("", "EOF while parsing a value at line 1 column 0");
    refused_as::<bool>(
        "1",
        "invalid type: an integer, expected a boolean at line 1 column 1",
    );
    refused_as::<bool>("tru", "EOF while parsing a value at line 1 column 3");
    refused_as::<bool>("fx", "expected ident at line 1 column 2");
    no_departures();
}

/// A 128-bit integer reads to its extremes, zero of either sign among
/// them, and is refused at the input's end, after a lone sign, with a
/// leading zero, as no number and beyond its range.
#[test]
fn a_128_bit_integer_is_refused_where_it_breaks() {
    assert_eq!(from_str::<i128>(" -0 ").unwrap(), 0);
    assert_eq!(from_str::<i128>("0").unwrap(), 0);
    assert_eq!(from_str::<u128>(" 0").unwrap(), 0);
    assert_eq!(from_reader::<_, u128>(&b"12"[..]).unwrap(), 12);
    refused_as::<i128>("", "EOF while parsing a value at line 1 column 0");
    refused_as::<i128>("-", "invalid number at line 1 column 1");
    refused_as::<i128>("00", "invalid number at line 1 column 2");
    refused_as::<i128>("x", "invalid number at line 1 column 1");
    refused_as::<u128>("", "EOF while parsing a value at line 1 column 0");
    refused_as::<u128>("01", "invalid number at line 1 column 2");
    refused_as::<u128>("x", "invalid number at line 1 column 1");
    refused_as::<u128>(
        "1000000000000000000000000000000000000000",
        "number out of range at line 1 column 40",
    );
    no_departures();
}

/// A visitor of no integer at all.
struct NoInteger;

impl de::Visitor<'_> for NoInteger {
    type Value = NoWide;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("no integer")
    }
}

/// A type that asks for a signed 128-bit integer and takes none.
#[derive(Debug)]
struct NoWide;

impl<'de> Deserialize<'de> for NoWide {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_i128(NoInteger)
    }
}

/// A type that asks for an unsigned 128-bit integer and takes none.
#[derive(Debug)]
struct NoWideUnsigned;

impl<'de> Deserialize<'de> for NoWideUnsigned {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_u128(NoInteger)
            .map(|_| NoWideUnsigned)
    }
}

/// A type that refuses the 128-bit integer it asked for is refused at the
/// integer's end, signed or not.
#[test]
fn a_128_bit_integer_refused_by_its_type_is_placed() {
    refused_as::<NoWide>(
        "-5",
        "invalid type: a value of another kind, expected no integer at line 1 column 2",
    );
    refused_as::<NoWideUnsigned>(
        "5",
        "invalid type: a value of another kind, expected no integer at line 1 column 1",
    );
    no_departures();
}

/// A number is refused where its grammar breaks: a decimal point or an
/// exponent without digits, an exponent past any float's of a long
/// significand either way, the number then nearer zero than a float holds
/// where the exponent is negative (REQ-FORMAT-312); and an exponent past
/// any float's reads as zero where its significand is zero.
#[test]
fn a_number_is_refused_where_its_grammar_breaks() {
    let long = "1234567890123456789012";
    refused_as::<f64>("1.]", "invalid number at line 1 column 3");
    refused_as::<f64>(&format!("{long}.]"), "invalid number at line 1 column 24");
    refused_as::<f64>(
        &format!("{long}."),
        "EOF while parsing a value at line 1 column 23",
    );
    refused_as::<f64>(&format!("{long}ex"), "invalid number at line 1 column 24");
    refused_as::<f64>(
        &format!("{long}e"),
        "EOF while parsing a value at line 1 column 23",
    );
    refused_as::<f64>(
        &format!("{long}e-"),
        "EOF while parsing a value at line 1 column 24",
    );
    refused_as::<f64>(
        &format!("{long}e99999999999999999999"),
        "number out of range at line 1 column 33",
    );
    // Where `serde_json` reads zero, the one departure from it here.
    let underflowing = format!("{long}e-99999999999999999999");
    assert_eq!(
        from_str::<f64>(&underflowing).map_err(|refused| atomos_error::said(&refused)),
        Err(
            "number nearer zero than a float holds, which would read as zero at line 1 column 44"
                .to_owned()
        )
    );
    assert_eq!(serde_json::from_str::<f64>(&underflowing).ok(), Some(0.0));
    for (text, read) in [
        (
            "0.0000000000000000000000e99999999999999999999".to_owned(),
            0.0_f64,
        ),
        (format!("{long}e2"), 1.234_567_890_123_456_8e23),
        (format!("-{long}.5E+1"), -1.234_567_890_123_456_8e22),
    ] {
        let ours = from_str::<f64>(&text).unwrap();
        assert_eq!(ours.to_bits(), read.to_bits(), "{text}");
        let theirs = serde_json::from_str::<f64>(&text).unwrap();
        assert_eq!(ours.to_bits(), theirs.to_bits(), "{text}");
    }
    no_departures();
}

/// `text` passed over unread refused, or read past, exactly as the same
/// text read as a value is, by the reader of bytes, of a stream and, where
/// it is text, of a string: in the same words, at the same place.
fn passed_over_as_read(text: &[u8]) {
    let said =
        |read: Result<(), atomos_json::Error>| read.map_err(|error| atomos_error::said(&error));
    let pairs = [
        (
            said(from_slice::<IgnoredAny>(text).map(drop)),
            said(from_slice::<Value>(text).map(drop)),
        ),
        (
            said(from_reader::<_, IgnoredAny>(text).map(drop)),
            said(from_reader::<_, Value>(text).map(drop)),
        ),
    ];
    for (passed, read) in pairs {
        assert_eq!(passed, read, "{text:02x?}");
    }
    if let Ok(text) = std::str::from_utf8(text) {
        assert_eq!(
            said(from_str::<IgnoredAny>(text).map(drop)),
            said(from_str::<Value>(text).map(drop)),
            "{text:?}"
        );
    }
}

/// Requirement: archreview-r173 R173-3 (a) and M3.104 -- a value passed
/// over unread is refused exactly where and as the same value read is, by
/// every reader: numbers of every form, literals, escapes, nested arrays
/// and objects broken at each of their places, and what upstream's own way
/// over a value took -- text that is no UTF-8, a lone surrogate, a number
/// beyond a float, nesting past the bound -- and read past where the value
/// is read. Technique: syntax, each production broken at each place, and
/// the four classes upstream's way took. Oracle: the same bytes read as a
/// `Value`, and the words written beside the four classes. `serde_json`'s
/// way over a value takes all four, and says `invalid number` where its
/// read says the input ended: it is no oracle here.
#[test]
fn a_value_passed_over_is_refused_where_and_as_the_value_read_is() {
    let read_past = [
        "[1.5e+3, -0, 0.25E-2, 1e5, 10, true, false, null]",
        r#"{"a":[1,{"b":"\u0041\n\"\\"}],"c":{}}"#,
        "[[], {}, [[{}]]]",
        "\"\\uD83D\\uDE00\"",
    ];
    for text in read_past {
        from_str::<IgnoredAny>(text).unwrap();
        from_slice::<IgnoredAny>(text.as_bytes()).unwrap();
        from_reader::<_, IgnoredAny>(text.as_bytes()).unwrap();
        passed_over_as_read(text.as_bytes());
    }
    let deepest = format!("{}{}", "[".repeat(127), "]".repeat(127));
    passed_over_as_read(deepest.as_bytes());
    let broken = [
        "[1,2 3]",
        "{\"a\":1 \"b\":2}",
        "{1:2}",
        "{\"a\" 1}",
        "{\"a\"",
        "{\"a\":1,",
        "{",
        "{\"a\":1,}",
        "[1,",
        "[1,]",
        "[",
        "[]]",
        "01",
        "1.",
        "1.x",
        "1.5ex",
        "1e",
        "1e+",
        "-",
        "-x",
        "[01]",
        "\"\\x\"",
        "\"\\u00x0\"",
        "\"a\u{1}\"",
        "\"abc",
        "x",
        "nulx",
    ];
    for text in broken {
        passed_over_as_read(text.as_bytes());
    }
    let taken_by_upstream: [(&[u8], &str); 8] = [
        (b"\"\xff\"", "invalid unicode code point at line 1 column 2"),
        (b"\"\xc0\xaf\"", "invalid unicode code point at line 1 column 2"),
        (b"\"\xed\xa0\x80\"", "invalid unicode code point at line 1 column 2"),
        (b"\"\\ud800\"", "unexpected end of hex escape at line 1 column 8"),
        (b"\"\\udc00\"", "lone leading surrogate in hex escape at line 1 column 7"),
        (b"1e400", "number out of range at line 1 column 5"),
        (b"-1e400", "number out of range at line 1 column 6"),
        (
            b"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[",
            "recursion limit exceeded at line 1 column 128",
        ),
    ];
    for (text, message) in taken_by_upstream {
        passed_over_as_read(text);
        let refused = from_slice::<IgnoredAny>(text).unwrap_err();
        assert_eq!(atomos_error::said(&refused), message, "{text:02x?}");
    }
}

/// A call of one member, any other passed over.
#[derive(Debug, Deserialize)]
struct Call {
    /// Its method.
    method: String,
}

/// A call of one member and no other.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Strict {
    /// Its method.
    method: String,
}

/// `payload` as the value of a member a [`Call`] does not name.
fn unnamed_member(payload: &[u8]) -> Vec<u8> {
    [&br#"{"method":"m","x":"#[..], payload, b"}"].concat()
}

/// Requirement: archreview-r173 R173-3 (a) and M3.104 -- a struct passes
/// over a member it does not name as the value read is refused: what
/// upstream's way over it took -- text that is no UTF-8, a lone surrogate,
/// a number beyond a float, nesting past the bound -- refused in the same
/// words at the same place; a struct that names every member refuses it as
/// unknown before it is read, and the canonical reader refuses it as the
/// value read is, or as nested past its own bound. Technique: the four
/// classes of archreview-r173's strand Q3, run 3. Oracle: the same bytes
/// read as a `Value`, and the words written beside each.
#[test]
fn a_member_no_field_names_is_refused_as_the_value_read_is() {
    let deep = "[".repeat(129);
    let payloads: [&[u8]; 9] = [
        b"\"\xff\"",
        b"\"\xc0\xaf\"",
        b"\"\xed\xa0\x80\"",
        b"\"\\ud800\"",
        b"\"\\udc00\"",
        b"1e400",
        b"-1e400",
        deep.as_bytes(),
        b"1",
    ];
    for payload in payloads {
        let document = unnamed_member(payload);
        let said = |refused: atomos_json::Error| atomos_error::said(&refused);
        let as_call = from_slice::<Call>(&document)
            .map(|call| call.method)
            .map_err(said);
        let as_value = from_slice::<Value>(&document)
            .map(|_| "m".to_owned())
            .map_err(said);
        assert_eq!(as_call, as_value, "{document:02x?}");
        let strict = from_slice::<Strict>(&document).unwrap_err();
        assert_eq!(
            atomos_error::said(&strict),
            "unknown field, expected `method` at line 1 column 17",
            "{document:02x?}"
        );
        let canonical = atomos_json::canonical::from_slice::<Value>(&document);
        assert_eq!(canonical.is_ok(), payload == b"1", "{document:02x?}");
    }
    let named = from_slice::<Strict>(br#"{"method":"m"}"#).unwrap();
    assert_eq!(named.method, "m");
}

/// Requirement: archreview-r173 R173-3 (a) and M3.104 -- every input a
/// value passed over took and the value read refused is refused alike now:
/// the 3,484 distinct inputs of the 3,577 archreview-r173's strand Q3 kept
/// (`tests/fixtures/passed-over/inputs.hex`), the 333 it cut at 200 bytes
/// held to be judged alike alone. Technique: regression, each input
/// replayed by every reader. Oracle: the same bytes read as a `Value`.
#[test]
fn every_input_a_value_passed_over_took_is_refused_as_read() {
    let inputs = include_str!("fixtures/passed-over/inputs.hex");
    let (mut whole, mut cut) = (0, 0);
    for line in inputs.lines().filter(|line| !line.starts_with('#')) {
        let input: Vec<u8> = atomos_hexadecimal::decode(line).unwrap();
        passed_over_as_read(&input);
        // An input the strand cut at 200 bytes is not the one refused.
        if input.len() < 200 {
            assert!(from_slice::<IgnoredAny>(&input).is_err(), "{line}");
            whole += 1;
        } else {
            cut += 1;
        }
    }
    assert_eq!((whole, cut), (3151, 333));
}

/// The pieces a member's value is made of in the property below: JSON's
/// tokens, broken ones beside them, and what upstream's way over a value
/// took -- bytes that are no UTF-8, lone surrogates, numbers beyond a
/// float, nesting past the bound.
const PIECES: [&[u8]; 30] = [
    b"[", b"]", b"{", b"}", b",", b":", b" ", b"\n", b"\"", b"\"a\"", b"\"\\u00e9\"",
    b"\"\\ud83d\\ude00\"", b"\"\\ud800\"", b"\"\\udc00\"", b"\"\\ud800\\u0041\"", b"\"\xff\"",
    b"\"\xc3\xa9\"", b"\"\xed\xa0\x80\"", b"\\", b"1", b"-0", b"0.5", b"1e400", b"-1e-400",
    b"1e", b"01", b"null", b"tru", b"\x01",
    b"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[",
];

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: archreview-r173 R173-3 (a) and M3.104 -- a document
    /// with one member no field names is taken, or refused in the same
    /// words at the same place, as the same bytes read as a value are,
    /// whatever the member holds. Technique: generated member values, of
    /// JSON's tokens, broken ones and the four classes upstream's way over
    /// a value took. Oracle: the read of the same bytes as a `Value`.
    #[test]
    fn a_document_with_a_member_no_field_names_is_judged_as_its_value(
        pieces in prop::collection::vec(prop::sample::select(PIECES.to_vec()), 0..12),
    ) {
        let payload = pieces.concat();
        // A second `method` is the struct's own refusal, of no value.
        prop_assume!(!payload.windows(6).any(|window| window == b"method"));
        let document = unnamed_member(&payload);
        let said = |refused: atomos_json::Error| atomos_error::said(&refused);
        let as_call = from_slice::<Call>(&document).map(|call| call.method).map_err(said);
        let as_value = from_slice::<Value>(&document).map(|_| "m".to_owned()).map_err(said);
        prop_assert_eq!(as_call, as_value);
        passed_over_as_read(&document);
    }
}

/// A sequence, a map, a struct, a tuple struct, a unit struct and a
/// newtype struct are refused at the input's end and as another type, and
/// read where they are written.
#[test]
fn each_compound_is_refused_where_none_is_written() {
    /// A struct of one field.
    #[derive(Debug, PartialEq, Deserialize)]
    struct Named {
        /// The field.
        a: u8,
    }
    /// A tuple struct.
    #[derive(Debug, PartialEq, Deserialize)]
    struct Pair(u8, u8);
    /// A unit struct.
    #[derive(Debug, PartialEq, Deserialize)]
    struct Nothing;
    /// A newtype struct.
    #[derive(Debug, PartialEq, Deserialize)]
    struct Wrapped(i8);

    let at_end = "EOF while parsing a value at line 1 column 0";
    refused_as::<Vec<u8>>("", at_end);
    refused_as::<Vec<u8>>(
        "1",
        "invalid type: an integer, expected a sequence at line 1 column 1",
    );
    refused_as::<BTreeMap<String, u8>>("", at_end);
    refused_as::<BTreeMap<String, u8>>(
        "1",
        "invalid type: an integer, expected a map at line 1 column 1",
    );
    refused_as::<Named>("", at_end);
    refused_as::<Pair>("", at_end);
    refused_as::<Nothing>(
        "1",
        "invalid type: an integer, expected unit struct Nothing at line 1 column 1",
    );
    assert_eq!(from_str::<Named>("{\"a\":1}").unwrap(), Named { a: 1 });
    assert_eq!(from_str::<Pair>("[1, 2]").unwrap(), Pair(1, 2));
    assert_eq!(from_str::<Nothing>("null").unwrap(), Nothing);
    assert_eq!(from_str::<Wrapped>("-5").unwrap(), Wrapped(-5));
    no_departures();
}

/// Every kind of variant.
#[derive(Debug, PartialEq, Deserialize)]
enum Variant {
    /// A unit variant.
    Unit,
    /// A newtype variant.
    Newtype(u8),
    /// A struct variant.
    Struct {
        /// Its field.
        a: u8,
    },
}

/// An enum is refused at the input's end, as no string or object, with
/// anything after its one member, unclosed, and a struct variant written
/// as a unit variant's name.
#[test]
fn an_enum_is_refused_where_its_variant_breaks() {
    refused_as::<Variant>("", "EOF while parsing a value at line 1 column 0");
    refused_as::<Variant>("{", "EOF while parsing an object at line 1 column 1");
    refused_as::<Variant>("{1", "key must be a string at line 1 column 2");
    refused_as::<Variant>("1", "expected value at line 1 column 1");
    refused_as::<Variant>("{\"Newtype\":1 x", "expected value at line 1 column 13");
    refused_as::<Variant>(
        "{\"Newtype\":1",
        "EOF while parsing an object at line 1 column 12",
    );
    refused_as::<Variant>(
        "\"Struct\"",
        "invalid type: a unit variant, expected struct variant",
    );
    refused_as::<Variant>(
        "\"Newtype\"",
        "invalid type: a unit variant, expected newtype variant",
    );
    assert_eq!(from_str::<Variant>("\"Unit\"").unwrap(), Variant::Unit);
    assert_eq!(
        from_str::<Variant>("{\"Struct\":{\"a\":3}}").unwrap(),
        Variant::Struct { a: 3 }
    );
    no_departures();
}

/// A map's next key is refused where it is no string, unwritten after a
/// comma, or cut off.
#[test]
fn a_map_key_is_refused_where_it_breaks() {
    refused_as::<BTreeMap<String, u8>>("{\"a\":1,}", "trailing comma at line 1 column 8");
    refused_as::<BTreeMap<String, u8>>("{\"a\":1,1}", "key must be a string at line 1 column 8");
    refused_as::<BTreeMap<String, u8>>("{\"a\":1,", "EOF while parsing a value at line 1 column 7");
    refused_as::<BTreeMap<String, u8>>(
        "{\"a\":1 ",
        "EOF while parsing an object at line 1 column 7",
    );
    refused_as::<BTreeMap<String, u8>>("{\"a\":1}x", "trailing characters at line 1 column 8");
    refused_as::<BTreeMap<String, u8>>(
        "{\"a\":1,\"b\"",
        "EOF while parsing an object at line 1 column 10",
    );
    no_departures();
}

/// A lone leading surrogate is refused in a string at the end of its
/// escape, followed by anything but a second escape.
#[test]
fn a_lone_leading_surrogate_is_refused_where_its_pair_should_be() {
    refused_as::<String>(
        "\"\\ud83c\"",
        "unexpected end of hex escape at line 1 column 8",
    );
    refused_as::<String>(
        "\"\\ud83c\\n\"",
        "unexpected end of hex escape at line 1 column 9",
    );
    no_departures();
}

/// A reader that gives some bytes and then fails.
struct FailingPartway {
    /// What it gives before it fails.
    given: &'static [u8],
}

impl io::Read for FailingPartway {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.given.is_empty() {
            return Err(io::Error::other(Cause));
        }
        let taken = buffer.len().min(self.given.len()).min(1);
        buffer[..taken].copy_from_slice(&self.given[..taken]);
        self.given = &self.given[taken..];
        Ok(taken)
    }
}

/// The cause of a failed read, with a cause of its own.
#[derive(Debug)]
struct Cause;

impl fmt::Display for Cause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the device is gone")
    }
}

impl std::error::Error for Cause {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&Underneath)
    }
}

/// What lies under [`Cause`].
#[derive(Debug)]
struct Underneath;

impl fmt::Display for Underneath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the cable is cut")
    }
}

impl std::error::Error for Underneath {}

/// A reader that fails partway is a refusal of the category `Io`, at the
/// place it failed at, saying the reader's failure and giving its cause's cause as its
/// source; a refusal of the text has no source.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-json's own tests hold how it classifies a fault (roadmap M3.104)"
)]
fn a_reader_that_fails_partway_is_a_refusal_of_input_and_output() {
    for given in [&b"[1, \"ab"[..], &b"[1, 2"[..], &b"{\"a\""[..], &b""[..]] {
        let refused = from_reader::<_, Value>(FailingPartway { given }).unwrap_err();
        assert_eq!(refused.classify(), Category::Io);
        let original =
            serde_json::from_reader::<_, serde_json::Value>(FailingPartway { given }).unwrap_err();
        assert_eq!(refused.to_string(), original.to_string());
        let (place, line) = if given.is_empty() {
            (String::new(), 0)
        } else {
            (format!(" at line 1 column {}", given.len()), 1)
        };
        assert_eq!(refused.to_string(), format!("the device is gone{place}"));
        assert_eq!(refused.line(), line);
        let source = refused.source().map(ToString::to_string);
        assert_eq!(source.as_deref(), Some("the cable is cut"));
    }
    let refused = from_reader::<_, IgnoredAny>(FailingPartway { given: b"[\"a" }).unwrap_err();
    assert_eq!(refused.classify(), Category::Io);
    assert!(from_str::<Value>("[").unwrap_err().source().is_none());
}

/// A type that refuses itself with a message of its own.
#[derive(Debug)]
struct SelfRefusing;

impl<'de> Deserialize<'de> for SelfRefusing {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let message = String::deserialize(deserializer)?;
        Err(de::Error::custom(message))
    }
}

/// A refusal of a type's own is said in its message's words, whatever they
/// are, and placed by the reader where it was refused: a message ending in
/// ` at line <n> column <n>` moves it nowhere, though `serde_json` reads
/// such a place back out of the message (clarity-r23 C23-a). From a
/// `Value`, which has no text, it has no place; from a text, the place is
/// where the reader stands, the list's end it holds.
#[test]
fn a_place_written_in_a_message_moves_no_refusal() {
    for message in [
        "bad at line 3 column 7",
        "bad at line 3",
        "bad at line 3 column 7x",
        "bad at line ",
        "plain",
    ] {
        let refused = from_value::<SelfRefusing>(json!(message)).unwrap_err();
        assert_eq!((refused.line(), refused.column()), (0, 0), "{message}");
        assert_eq!(refused.to_string(), message);
        let text = format!("[\"{message}\"]");
        let refused = from_str::<(SelfRefusing,)>(&text).unwrap_err();
        // The reader stands at the list's end, which it read before it
        // placed the refusal.
        let end = text.len();
        assert_eq!((refused.line(), refused.column()), (1, end), "{message}");
        assert_eq!(
            refused.to_string(),
            format!("{message} at line 1 column {end}")
        );
    }
    let original =
        serde_json::from_value::<SelfRefusing>(serde_json::json!("bad at line 3 column 7"))
            .unwrap_err();
    assert_eq!(
        (original.line(), original.column()),
        (3, 7),
        "serde_json reads the place back; atomos-json does not"
    );
}

/// A type that refuses to be written.
struct Unwritable;

impl Serialize for Unwritable {
    fn serialize<S: Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
        Err(serde::ser::Error::custom("this cannot be written"))
    }
}

/// A type's own refusal to be written is a refusal of the category `Data`
/// saying its message, by every writer.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-json's own tests hold how it classifies a fault (roadmap M3.104)"
)]
fn a_type_s_own_refusal_to_be_written_is_said() {
    let refused = atomos_json::to_string(&Unwritable).unwrap_err();
    assert_eq!(refused.to_string(), "this cannot be written");
    assert_eq!(refused.classify(), Category::Data);
    let refused = atomos_json::to_value(Unwritable).unwrap_err();
    assert_eq!(refused.to_string(), "this cannot be written");
}
