// SPDX-License-Identifier: Apache-2.0

//! Typed reads through serde: what each type takes, where a field's type
//! decides what its value is, and every refusal at the value it refuses,
//! said in the file's terms.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;
use std::net::IpAddr;
use std::num::NonZeroU8;

use atomos_error::said;
use atomos_text_location::{Location, ValueKind};
use atomos_yaml::{
    Expected, Found, Kind, SPANNED_DEFINED, SPANNED_NAME, SPANNED_VALUE, Shape, Spanned, Trap, read,
};
use serde::Deserialize;
use serde::de::{self, DeserializeOwned, Deserializer, MapAccess, SeqAccess, Visitor};

/// `text` read as a `T`, which it must be.
fn value_of<'a, T: Deserialize<'a>>(text: &'a str) -> T {
    read(text).unwrap_or_else(|error| panic!("{text:?}: {}", said(&error)))
}

/// The refusal of `text` read as a `T`, as it is said: its place, then its
/// reason.
fn refusal_of<T: DeserializeOwned + fmt::Debug>(text: &str) -> String {
    read::<T>(text).expect_err(text).to_string()
}

/// What a field of integers says where a value is past its bounds.
fn past_bounds(least: i128, most: u128) -> String {
    format!(
        "line 1, column 1: expected a whole number from {least} to {most} here, and found a \
         number past those bounds"
    )
}

/// An integer type read at its bounds, and refused one past each.
fn bounded<T: DeserializeOwned + fmt::Debug + ToString>(
    least: i128,
    most: u128,
    below: &str,
    above: &str,
) {
    for bound in [least.to_string(), most.to_string()] {
        assert_eq!(value_of::<T>(&bound).to_string(), bound);
    }
    for past in [below, above] {
        assert_eq!(refusal_of::<T>(past), past_bounds(least, most), "{past}");
    }
    // Nought with a sign before it is nought, which every type holds.
    assert_eq!(value_of::<T>("-0").to_string(), "0");
}

#[test]
fn every_integer_width_reads_to_its_bounds_and_refuses_one_past_them() {
    let below = |least: i128| (least - 1).to_string();
    let above = |most: u128| (most + 1).to_string();
    bounded::<u8>(0, 255, "-1", &above(255));
    bounded::<u16>(0, u128::from(u16::MAX), "-1", &above(u16::MAX.into()));
    bounded::<u32>(0, u128::from(u32::MAX), "-1", &above(u32::MAX.into()));
    bounded::<u64>(0, u128::from(u64::MAX), "-1", &above(u64::MAX.into()));
    bounded::<u128>(
        0,
        u128::MAX,
        "-1",
        "340282366920938463463374607431768211456",
    );
    bounded::<i8>(i8::MIN.into(), 127, &below(i8::MIN.into()), &above(127));
    bounded::<i16>(
        i16::MIN.into(),
        i16::MAX.unsigned_abs().into(),
        &below(i16::MIN.into()),
        &above(i16::MAX.unsigned_abs().into()),
    );
    bounded::<i32>(
        i32::MIN.into(),
        i32::MAX.unsigned_abs().into(),
        &below(i32::MIN.into()),
        &above(i32::MAX.unsigned_abs().into()),
    );
    bounded::<i64>(
        i64::MIN.into(),
        i64::MAX.unsigned_abs().into(),
        &below(i64::MIN.into()),
        &above(i64::MAX.unsigned_abs().into()),
    );
    bounded::<i128>(
        i128::MIN,
        i128::MAX.unsigned_abs(),
        "-170141183460469231731687303715884105729",
        "170141183460469231731687303715884105728",
    );
}

#[test]
fn a_whole_number_is_refused_by_what_was_written_instead() {
    let field = "expected a whole number from 0 to 65535 here";
    for (text, found) in [
        (
            "'80'",
            ", and found text in quotes, which is text whatever it says: write it without them",
        ),
        (
            "\"1.5\"",
            ", and found text in quotes, which is text whatever it says: write it without them",
        ),
        ("'abc'", ", and found text"),
        ("abc", ", and found text"),
        ("1.5", ", and found a number"),
        ("true", ", and found true or false"),
        ("[1]", ", and found a list"),
        ("{a: 1}", ", and found `key: value` lines"),
        (
            "0x1f",
            "; `0x1f` is text in the YAML atomos reads: write a whole number in decimal digits, \
             with `-` before it alone where it is negative, and no `+`, leading nought or \
             separator",
        ),
        (
            "007",
            "; `007` is text in the YAML atomos reads: write a whole number in decimal digits, \
             with `-` before it alone where it is negative, and no `+`, leading nought or \
             separator",
        ),
        (
            "+5",
            "; `+5` is text in the YAML atomos reads: write a whole number in decimal digits, \
             with `-` before it alone where it is negative, and no `+`, leading nought or \
             separator",
        ),
        (
            "1_000",
            "; `1_000` is text in the YAML atomos reads: write a whole number in decimal digits, \
             with `-` before it alone where it is negative, and no `+`, leading nought or \
             separator",
        ),
        // Past eight characters a word may be a secret pasted in the wrong
        // place, and is said by its kind alone.
        ("0x1f1f1f1f", ", and found text"),
    ] {
        assert_eq!(
            refusal_of::<u16>(text),
            format!("line 1, column 1: {field}{found}"),
            "{text}"
        );
    }
    let none = "line 1, column 1: expected a value here, and found none: nothing written, `~` \
                and `null` all mean no value";
    for text in ["", "~", "null"] {
        assert_eq!(refusal_of::<u16>(text), none, "{text:?}");
    }
    let error = read::<u16>("x").expect_err("text");
    assert_eq!(
        error.kind(),
        &Kind::Mismatch {
            expected: Expected::Integer {
                least: 0,
                most: 65535
            },
            found: Found::Shaped(Shape::Text),
        }
    );
}

/// A number with a fraction reads as JSON writes it, and one the type
/// cannot hold -- past its greatest, or other than zero and nearer zero
/// than its least -- is refused. Verifies: REQ-FORMAT-312. Technique:
/// boundary (the least subnormal, half of it). Oracle: IEEE 754 (2019)
/// section 7.5, each text's nearest float.
#[test]
fn a_number_with_a_fraction_reads_as_json_writes_it() {
    for (text, read) in [
        ("1.5", "1.5"),
        ("-2.5e3", "-2500"),
        ("7", "7"),
        (
            "123456789012345678901234567890",
            "123456789012345680000000000000",
        ),
    ] {
        assert_eq!(value_of::<f64>(text).to_string(), read, "{text}");
    }
    assert_eq!(value_of::<f32>("0.25").to_string(), "0.25");
    // A number past what the type holds would read as an infinity, which
    // no number written is: refused, whichever way it is read.
    let past = "line 1, column 1: expected a number here, and found a number past those bounds";
    assert_eq!(refusal_of::<f64>("1e400"), past);
    assert_eq!(refusal_of::<f32>("-1e39"), past);
    assert_eq!(refusal_of::<atomos_json::Value>("1e400"), past);
    // A number other than zero nearer zero than the type holds would read
    // as zero, which is not the number written either: refused as well
    // (REQ-FORMAT-312), where a zero written with any exponent reads as
    // zero and the least subnormal reads as itself.
    let nearer = "line 1, column 1: expected a number here, and found a number nearer zero than a \
                  float holds, which would read as zero";
    for text in ["1e-400", "-1e-400", "2e-324", "0.0000001e-320"] {
        assert_eq!(refusal_of::<f64>(text), nearer, "{text}");
        assert_eq!(refusal_of::<atomos_json::Value>(text), nearer, "{text}");
    }
    assert_eq!(refusal_of::<f32>("1e-46"), nearer);
    assert_eq!(value_of::<f64>("1e-46").to_bits(), 1e-46_f64.to_bits());
    assert_eq!(value_of::<f64>("5e-324").to_bits(), 5e-324_f64.to_bits());
    assert_eq!(value_of::<f64>("0e-400").to_bits(), 0.0_f64.to_bits());
    assert_eq!(value_of::<f64>("-0.0e-400").to_bits(), (-0.0_f64).to_bits());
    for (text, found) in [
        (
            ".5",
            "; `.5` is text in the YAML atomos reads: write a number as JSON does, in decimal \
             digits with one before any point -- `0.5`, `-2`, `1e3` -- and no `+`, leading \
             nought or separator",
        ),
        (
            "'1.5'",
            ", and found text in quotes, which is text whatever it says: write it without them",
        ),
        (".nan", ", and found text"),
        ("true", ", and found true or false"),
        ("[1.5]", ", and found a list"),
    ] {
        assert_eq!(
            refusal_of::<f64>(text),
            format!("line 1, column 1: expected a number here{found}"),
            "{text}"
        );
        assert_eq!(refusal_of::<f32>(text), refusal_of::<f64>(text), "{text}");
    }
}

#[test]
fn a_truth_value_is_true_or_false_written_plain() {
    assert!(value_of::<bool>("true"));
    assert!(!value_of::<bool>("false"));
    for (text, found) in [
        (
            "yes",
            "; `yes` is text in YAML 1.2, which atomos reads, though YAML 1.1 took it for a truth \
             value: write true or false",
        ),
        (
            "True",
            "; `True` is text in YAML 1.2, which atomos reads, though YAML 1.1 took it for a \
             truth value: write true or false",
        ),
        (
            "'true'",
            ", and found text in quotes, which is text whatever it says: write it without them",
        ),
        ("'yes'", ", and found text"),
        ("1", ", and found a number"),
        ("x", ", and found text"),
        ("[true]", ", and found a list"),
        ("{a: 1}", ", and found `key: value` lines"),
    ] {
        assert_eq!(
            refusal_of::<bool>(text),
            format!("line 1, column 1: expected true or false here{found}"),
            "{text}"
        );
    }
    let error = read::<bool>("off").expect_err("a word");
    assert_eq!(
        error.kind(),
        &Kind::Mismatch {
            expected: Expected::Boolean,
            found: Found::Word(Trap::Truth("off".to_owned())),
        }
    );
}

#[test]
fn a_character_is_one_character_written_any_way() {
    assert_eq!(value_of::<char>("x"), 'x');
    assert_eq!(value_of::<char>("'\u{e9}'"), '\u{e9}');
    assert_eq!(value_of::<char>("'~'"), '~');
    assert_eq!(value_of::<char>("\"\\t\""), '\t');
    let one = "line 1, column 1: expected one character here";
    assert_eq!(refusal_of::<char>("ab"), format!("{one}, and found text"));
    assert_eq!(
        refusal_of::<char>("[a]"),
        format!("{one}, and found a list")
    );
    assert_eq!(
        refusal_of::<char>("{a: b}"),
        format!("{one}, and found `key: value` lines")
    );
    // A number is the character it is written as, as for a string.
    assert_eq!(value_of::<char>("1"), '1');
    for text in ["", "~"] {
        assert_eq!(
            refusal_of::<char>(text),
            "line 1, column 1: expected a value here, and found none: nothing written, `~` and \
             `null` all mean no value"
        );
    }
}

/// A struct whose text is borrowed where it can be.
#[derive(Debug, Deserialize)]
struct Words<'a> {
    #[serde(borrow)]
    plain: Cow<'a, str>,
    #[serde(borrow)]
    single: Cow<'a, str>,
    #[serde(borrow)]
    doubled: Cow<'a, str>,
    #[serde(borrow)]
    escaped: Cow<'a, str>,
    #[serde(borrow)]
    literal: Cow<'a, str>,
}

#[test]
fn a_text_is_borrowed_where_it_is_written_as_it_is_and_owned_otherwise() {
    let text = "plain: a b\nsingle: 'c'\ndoubled: 'it''s'\nescaped: \"d\\te\"\nliteral: |\n  f\n";
    let words: Words<'_> = value_of(text);
    assert!(matches!(words.plain, Cow::Borrowed("a b")));
    assert!(matches!(words.single, Cow::Borrowed("c")));
    assert!(matches!(&words.doubled, Cow::Owned(owned) if owned == "it's"));
    assert!(matches!(&words.escaped, Cow::Owned(owned) if owned == "d\te"));
    assert!(matches!(&words.literal, Cow::Owned(owned) if owned == "f\n"));
    assert_eq!(value_of::<&str>("abc"), "abc");
    assert_eq!(
        read::<&str>("\"a\\nb\"").expect_err("owned").to_string(),
        "line 1, column 1: expected a borrowed string here, and found text"
    );
}

#[test]
fn a_string_takes_any_scalar_but_a_null_as_its_text() {
    for (text, read) in [
        ("on", "on"),
        ("2026.12", "2026.12"),
        ("1", "1"),
        ("true", "true"),
        ("'~'", "~"),
        ("'null'", "null"),
        ("''", ""),
        ("\"\\u00e9\"", "\u{e9}"),
        ("|\n  x\n", "x\n"),
    ] {
        assert_eq!(value_of::<String>(text), read, "{text}");
    }
    assert_eq!(
        refusal_of::<String>("[a]"),
        "line 1, column 1: expected a single value here, and found a list"
    );
    assert_eq!(
        refusal_of::<String>("a: b"),
        "line 1, column 1: expected a single value here, and found `key: value` lines"
    );
    assert_eq!(
        refusal_of::<BTreeMap<String, String>>("a: b\nc:\n"),
        "line 2, column 3: expected a value here, and found none: nothing written, `~` and \
         `null` all mean no value"
    );
}

/// Bytes, read as serde hands them: the type asks for bytes.
#[derive(Debug, PartialEq)]
struct Bytes(Vec<u8>);

/// What reads [`Bytes`].
struct BytesVisitor;

impl Visitor<'_> for BytesVisitor {
    type Value = Bytes;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("bytes")
    }

    fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<Bytes, E> {
        Ok(Bytes(bytes.to_vec()))
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_bytes(BytesVisitor)
    }
}

/// Bytes the type asks for as a buffer of its own.
#[derive(Debug, PartialEq)]
struct Buffer(Vec<u8>);

impl<'de> Deserialize<'de> for Buffer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_byte_buf(BytesVisitor)
            .map(|Bytes(bytes)| Self(bytes))
    }
}

#[test]
fn where_a_value_of_any_kind_goes_a_word_other_readers_type_is_refused() {
    // Q-525: no field says what the value is, and YAML 1.1 or 1.2 would
    // read another value than the text atomos reads -- the Norway problem.
    for (text, said) in [
        (
            "yes",
            "line 1, column 1: `yes` is text to atomos, but YAML 1.1 reads it as a truth \
             value: where a value of any kind goes, write it in quotes -- \"yes\"",
        ),
        (
            "NULL",
            "line 1, column 1: `NULL` is text to atomos, but YAML 1.1 and 1.2 read it as no \
             value: where a value of any kind goes, write it in quotes -- \"NULL\"",
        ),
        (
            "0o17",
            "line 1, column 1: `0o17` is text to atomos, but YAML 1.2 reads it as a number: \
             where a value of any kind goes, write it in quotes -- \"0o17\"",
        ),
        // Past eight characters the word may be a secret, and is not named.
        (
            "2026-12-20",
            "line 1, column 1: text that YAML 1.1 reads as a date: where a value of any kind \
             goes, write it in quotes",
        ),
    ] {
        assert_eq!(refusal_of::<atomos_json::Value>(text), said, "{text}");
    }
    // Inside a table and a list, at the word's own place.
    assert_eq!(
        refusal_of::<atomos_json::Value>("a:\n  - x\n  - off\n"),
        "line 3, column 5: `off` is text to atomos, but YAML 1.1 reads it as a truth value: \
         where a value of any kind goes, write it in quotes -- \"off\""
    );
    // Quoted, it is the text it says; in a field of text, the field says
    // what it is; and text no reader types is text.
    assert_eq!(
        value_of::<atomos_json::Value>("'yes'"),
        atomos_json::json!("yes")
    );
    assert_eq!(value_of::<String>("yes"), "yes");
    assert_eq!(value_of::<String>("0644"), "0644");
    assert_eq!(
        value_of::<atomos_json::Value>("gateway"),
        atomos_json::json!("gateway")
    );
}

#[test]
fn bytes_are_a_scalar_s_text_in_utf_8() {
    assert_eq!(value_of::<Bytes>("abc"), Bytes(b"abc".to_vec()));
    assert_eq!(
        value_of::<Bytes>("\"\\x41\\u00e9\""),
        Bytes("A\u{e9}".as_bytes().to_vec())
    );
    assert_eq!(value_of::<Buffer>("'1'"), Buffer(b"1".to_vec()));
    assert_eq!(
        refusal_of::<Bytes>("[1]"),
        "line 1, column 1: expected a single value here, and found a list"
    );
    assert_eq!(
        refusal_of::<Buffer>("~"),
        "line 1, column 1: expected a value here, and found none: nothing written, `~` and \
         `null` all mean no value"
    );
    assert_eq!(
        read::<Vec<Bytes>>("- [1]").expect_err("a list").location(),
        Location::new(1, 3, 2)
    );
}

#[test]
fn an_option_is_none_where_no_value_is_written() {
    for text in ["", "~", "null", "# nothing\n"] {
        assert_eq!(value_of::<Option<u8>>(text), None, "{text:?}");
    }
    assert_eq!(value_of::<Option<u8>>("5"), Some(5));
    assert_eq!(
        value_of::<Option<String>>("'null'"),
        Some("null".to_owned())
    );
    assert_eq!(value_of::<Option<String>>("Null"), Some("Null".to_owned()));
    assert_eq!(
        refusal_of::<Option<u8>>("x"),
        "line 1, column 1: expected a whole number from 0 to 255 here, and found text"
    );
}

/// A struct of no fields.
#[derive(Debug, PartialEq, Deserialize)]
struct Marker;

/// A struct of one field, unnamed.
#[derive(Debug, PartialEq, Deserialize)]
struct Port(u16);

/// A struct of two fields, unnamed.
#[derive(Debug, PartialEq, Deserialize)]
struct Pair(u8, u8);

#[test]
fn a_unit_is_no_value_and_refuses_a_value() {
    value_of::<()>("");
    value_of::<()>("~");
    assert_eq!(value_of::<Marker>("null"), Marker);
    let said = "line 1, column 1: expected nothing, `~` or `null` here, and found";
    assert_eq!(refusal_of::<()>("x"), format!("{said} text"));
    assert_eq!(refusal_of::<Marker>("[]"), format!("{said} a sequence"));
    let error = read::<()>("x").expect_err("a value");
    assert_eq!(
        error.kind(),
        &Kind::Invalid {
            found: ValueKind::Text,
            expected: "nothing, `~` or `null`".to_owned(),
        }
    );
}

#[test]
fn a_newtype_is_read_as_the_value_it_wraps() {
    assert_eq!(value_of::<Port>("80"), Port(80));
    assert_eq!(
        refusal_of::<Vec<Port>>("- 80\n- x"),
        "line 2, column 3: expected a whole number from 0 to 65535 here, and found text"
    );
}

#[test]
fn a_tuple_is_a_list_of_its_length() {
    assert_eq!(
        value_of::<(u8, String, bool)>("[1, a, true]"),
        (1, "a".to_owned(), true)
    );
    assert_eq!(
        value_of::<(u8, String, bool)>("- 1\n- a\n- true\n"),
        (1, "a".to_owned(), true)
    );
    assert_eq!(value_of::<Pair>("[1, 2]"), Pair(1, 2));
    assert_eq!(
        refusal_of::<(u8, String, bool)>("[1, a]"),
        "line 1, column 1: a list of 2, where a tuple of size 3 goes"
    );
    assert_eq!(
        refusal_of::<(u8, String, bool)>("[1, a, true, x]"),
        "line 1, column 1: a list of 4, where a list of 3 goes"
    );
    assert_eq!(
        refusal_of::<Pair>("x:\n  - 1\n"),
        "line 1, column 1: expected a list here, and found `key: value` lines"
    );
    assert_eq!(
        refusal_of::<BTreeMap<String, Pair>>("x: [1]\n"),
        "line 1, column 4: a list of 1, where tuple struct Pair with 2 elements goes"
    );
    assert_eq!(
        refusal_of::<BTreeMap<String, Pair>>("x: [1, 2, 3]\n"),
        "line 1, column 4: a list of 3, where a list of 2 goes"
    );
    let error = read::<(u8,)>("[1, 2]").expect_err("long");
    assert_eq!(
        error.kind(),
        &Kind::Length {
            length: 2,
            expected: "a list of 1".to_owned(),
        }
    );
}

#[test]
fn a_list_is_empty_where_no_value_is_written() {
    for text in ["", "~", "null", "[]"] {
        assert_eq!(value_of::<Vec<u8>>(text), Vec::<u8>::new(), "{text:?}");
    }
    assert_eq!(value_of::<Vec<u8>>("- 1\n- 2\n"), [1, 2]);
    assert_eq!(
        refusal_of::<Vec<u8>>("x"),
        "line 1, column 1: expected a list here, and found text"
    );
    assert_eq!(
        refusal_of::<Vec<u8>>("'~'"),
        "line 1, column 1: expected a list here, and found text"
    );
    assert_eq!(
        refusal_of::<Vec<u8>>("{a: 1}"),
        "line 1, column 1: expected a list here, and found `key: value` lines"
    );
    assert_eq!(
        refusal_of::<Vec<u8>>("- 1\n- x\n"),
        "line 2, column 3: expected a whole number from 0 to 255 here, and found text"
    );
}

#[test]
fn a_table_is_empty_where_no_value_is_written_and_its_keys_are_typed() {
    for text in ["", "~", "{}"] {
        assert!(
            value_of::<BTreeMap<String, u8>>(text).is_empty(),
            "{text:?}"
        );
    }
    assert_eq!(
        value_of::<BTreeMap<String, u8>>("b: 2\na: 1\n"),
        BTreeMap::from([("a".to_owned(), 1), ("b".to_owned(), 2)])
    );
    assert_eq!(
        value_of::<BTreeMap<u8, bool>>("1: true\n2: false\n"),
        BTreeMap::from([(1, true), (2, false)])
    );
    assert_eq!(
        refusal_of::<BTreeMap<u8, bool>>("1: true\nx: false\n"),
        "line 2, column 1: expected a whole number from 0 to 255 here, and found text"
    );
    assert_eq!(
        refusal_of::<BTreeMap<String, u8>>("[1]"),
        "line 1, column 1: expected `key: value` lines here, and found a list"
    );
    assert_eq!(
        refusal_of::<BTreeMap<String, u8>>("'a: 1'"),
        "line 1, column 1: expected `key: value` lines here, and found text"
    );
}

/// A table with fields it needs, fields it defaults, and no others.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Host {
    name: String,
    #[serde(default)]
    port: u16,
    #[serde(alias = "addr")]
    address: Option<String>,
}

/// A table that has no fields.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Nothing {}

/// A table that passes over the fields it does not have.
#[derive(Debug, PartialEq, Deserialize)]
struct Lenient {
    name: String,
}

#[test]
fn a_struct_reads_its_fields_and_refuses_what_it_does_not_have() {
    assert_eq!(
        value_of::<Host>("name: gw\n"),
        Host {
            name: "gw".to_owned(),
            port: 0,
            address: None,
        }
    );
    assert_eq!(
        value_of::<Host>("{'name': gw, port: 22, addr: 10.0.0.1}"),
        Host {
            name: "gw".to_owned(),
            port: 22,
            address: Some("10.0.0.1".to_owned()),
        }
    );
    assert_eq!(
        refusal_of::<Host>("name: gw\nprot: 22\n"),
        "line 2, column 1: expected one of name, port, addr, address here, and found an unknown field"
    );
    for text in ["port: 22\n", "", "~"] {
        assert_eq!(
            refusal_of::<Host>(text),
            "line 1, column 1: missing field `name`",
            "{text:?}"
        );
    }
    assert_eq!(
        refusal_of::<Host>("name: gw\naddress: a\naddr: b\n"),
        "line 1, column 1: duplicate field `address`"
    );
    assert_eq!(
        refusal_of::<Host>("[name]"),
        "line 1, column 1: expected `key: value` lines here, and found a list"
    );
    assert_eq!(
        refusal_of::<Nothing>("a: 1\n"),
        "line 1, column 1: an unknown field where the table takes none"
    );
    assert_eq!(
        value_of::<Lenient>("extra: {a: [1, {b: c}]}\nname: x\n"),
        Lenient {
            name: "x".to_owned()
        }
    );
    let error = read::<Host>("port: 1").expect_err("missing");
    assert_eq!(error.kind(), &Kind::MissingField("name"));
}

/// A choice of words, some of which carry a value.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Choice {
    Off,
    Port(u16),
    Pair(u8, u8),
    Named { name: String },
}

/// A choice of no words.
#[derive(Debug, PartialEq, Deserialize)]
enum Never {}

#[test]
fn a_choice_is_a_word_or_a_word_with_its_value() {
    for text in ["off", "'off'", "{off: ~}", "off:\n"] {
        assert_eq!(value_of::<Choice>(text), Choice::Off, "{text:?}");
    }
    assert_eq!(value_of::<Choice>("port: 80"), Choice::Port(80));
    assert_eq!(value_of::<Choice>("'port': 80"), Choice::Port(80));
    assert_eq!(value_of::<Choice>("pair: [1, 2]"), Choice::Pair(1, 2));
    assert_eq!(
        value_of::<Choice>("named:\n  name: x\n"),
        Choice::Named {
            name: "x".to_owned()
        }
    );
    assert_eq!(
        value_of::<Vec<Choice>>("- off\n- port: 1\n"),
        [Choice::Off, Choice::Port(1)]
    );
}

#[test]
fn a_choice_written_in_another_form_says_which_form_it_takes() {
    for (text, said) in [
        (
            "off: 1",
            "line 1, column 6: `off` takes no value: write the word alone",
        ),
        (
            "port",
            "line 1, column 1: `port` takes a value: write it as `port:` with the value after it",
        ),
        (
            "pair",
            "line 1, column 1: `pair` takes a value: write it as `pair:` with the value after it",
        ),
        (
            "named",
            "line 1, column 1: `named` takes a value: write it as `named:` with the value after \
             it",
        ),
        (
            "port: 80\noff: ~\n",
            "line 1, column 1: expected one of the field's words here, or one `word: value` for \
             a word that takes a value, and found a table of 2 entries",
        ),
        (
            "{}",
            "line 1, column 1: expected one of the field's words here, or one `word: value` for \
             a word that takes a value, and found a table of 0 entries",
        ),
        (
            "[off]",
            "line 1, column 1: expected one of the field's words here, and found a list",
        ),
        (
            "~",
            "line 1, column 1: expected a value here, and found none: nothing written, `~` and \
             `null` all mean no value",
        ),
        (
            "medium",
            "line 1, column 1: expected one of off, port, pair, named here, and found another \
             word",
        ),
        (
            "port: x",
            "line 1, column 7: expected a whole number from 0 to 65535 here, and found text",
        ),
        (
            "pair: x",
            "line 1, column 7: expected a list here, and found text",
        ),
        (
            "pair: [1, 2, 3]",
            "line 1, column 7: a list of 3, where a list of 2 goes",
        ),
        (
            "named: x",
            "line 1, column 8: expected `key: value` lines here, and found text",
        ),
        ("named: {}", "line 1, column 8: missing field `name`"),
    ] {
        assert_eq!(refusal_of::<Choice>(text), said, "{text:?}");
    }
    assert_eq!(
        refusal_of::<Never>("a"),
        "line 1, column 1: a word where there are no words to choose from"
    );
    let error = read::<Choice>("off: 1").expect_err("a value");
    assert!(
        matches!(error.kind(), Kind::Custom(_)),
        "{:?}",
        error.kind()
    );
}

/// A choice serde decides by trying each variant in turn on what was read.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(untagged)]
enum Loose {
    Nothing(()),
    Flag(bool),
    Number(u64),
    Negative(i64),
    Fraction(f64),
    Word(String),
    List(Vec<Loose>),
    Table(BTreeMap<String, Loose>),
}

/// A choice by its value alone, of which no variant takes text.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(untagged)]
enum Strict {
    Flag(bool),
    Number(u8),
}

/// A choice named by a field of its table.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum Figure {
    Circle { radius: f64 },
    Square { side: u8 },
    Dot,
}

/// A choice named by one field, its value in another.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(tag = "t", content = "c")]
enum Message {
    Ping,
    Text(String),
}

#[test]
fn a_choice_serde_buffers_reads_each_plain_scalar_by_its_resolution() {
    for (text, read) in [
        ("~", Loose::Nothing(())),
        ("true", Loose::Flag(true)),
        ("7", Loose::Number(7)),
        ("-7", Loose::Negative(-7)),
        ("1.5", Loose::Fraction(1.5)),
        ("'7'", Loose::Word("7".to_owned())),
        ("'yes'", Loose::Word("yes".to_owned())),
        (
            "[1, x]",
            Loose::List(vec![Loose::Number(1), Loose::Word("x".to_owned())]),
        ),
        (
            "a: ~",
            Loose::Table(BTreeMap::from([("a".to_owned(), Loose::Nothing(()))])),
        ),
    ] {
        assert_eq!(value_of::<Loose>(text), read, "{text}");
    }
    // Buffered, a key is read as a value of any kind too: a key YAML 1.1
    // and 1.2 read as a number is refused at its place, as the fuzz target
    // `read_yaml` found it inside a list, and quoted it is the text.
    assert_eq!(
        refusal_of::<Loose>("- 0211: x\n"),
        "line 1, column 3: `0211` is text to atomos, but YAML 1.1 and 1.2 read it as a number: \
         where a value of any kind goes, write it in quotes -- \"0211\""
    );
    assert_eq!(
        value_of::<Loose>("- '0211': x\n"),
        Loose::List(vec![Loose::Table(BTreeMap::from([(
            "0211".to_owned(),
            Loose::Word("x".to_owned())
        )]))])
    );
    // Buffered, a value is read as one of any kind: a word YAML 1.1 types
    // is refused before any variant is tried (Q-525).
    assert_eq!(
        refusal_of::<Loose>("yes"),
        "line 1, column 1: `yes` is text to atomos, but YAML 1.1 reads it as a truth value: \
         where a value of any kind goes, write it in quotes -- \"yes\""
    );
    assert_eq!(
        refusal_of::<Strict>("x"),
        "line 1, column 1: data did not match any variant of untagged enum Strict"
    );
    assert_eq!(
        value_of::<Figure>("kind: circle\nradius: 1.5\n"),
        Figure::Circle { radius: 1.5 }
    );
    assert_eq!(
        value_of::<Figure>("kind: square\nside: 3\n"),
        Figure::Square { side: 3 }
    );
    assert_eq!(value_of::<Figure>("{kind: dot}"), Figure::Dot);
    assert_eq!(
        refusal_of::<Figure>("radius: 1\n"),
        "line 1, column 1: missing field `kind`"
    );
    // A buffered value is said by its kind too, never by its text.
    assert_eq!(
        refusal_of::<Figure>("kind: square\nside: '3'\n"),
        "line 1, column 1: expected u8 here, and found text"
    );
    assert_eq!(value_of::<Message>("t: Ping"), Message::Ping);
    assert_eq!(
        value_of::<Message>("t: Text\nc: hello\n"),
        Message::Text("hello".to_owned())
    );
}

/// What a type that leaves the choice to the text was handed, by the
/// method serde called.
#[derive(Debug, PartialEq)]
enum Seen {
    Unit,
    Bool(bool),
    U64(u64),
    I64(i64),
    U128(u128),
    I128(i128),
    F64(f64),
    Borrowed(String),
    Owned(String),
    List(Vec<Seen>),
    Table(Vec<(Seen, Seen)>),
}

/// What reads [`Seen`].
struct SeenVisitor;

impl<'de> Visitor<'de> for SeenVisitor {
    type Value = Seen;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("anything")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Seen, E> {
        Ok(Seen::Unit)
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Seen, E> {
        Ok(Seen::Bool(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Seen, E> {
        Ok(Seen::U64(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Seen, E> {
        Ok(Seen::I64(value))
    }

    fn visit_u128<E: de::Error>(self, value: u128) -> Result<Seen, E> {
        Ok(Seen::U128(value))
    }

    fn visit_i128<E: de::Error>(self, value: i128) -> Result<Seen, E> {
        Ok(Seen::I128(value))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Seen, E> {
        Ok(Seen::F64(value))
    }

    fn visit_borrowed_str<E: de::Error>(self, value: &'de str) -> Result<Seen, E> {
        Ok(Seen::Borrowed(value.to_owned()))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Seen, E> {
        Ok(Seen::Owned(value.to_owned()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Seen, A::Error> {
        let mut seen = Vec::new();
        while let Some(item) = items.next_element()? {
            seen.push(item);
        }
        Ok(Seen::List(seen))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Seen, A::Error> {
        let mut seen = Vec::new();
        while let Some(entry) = entries.next_entry()? {
            seen.push(entry);
        }
        Ok(Seen::Table(seen))
    }
}

impl<'de> Deserialize<'de> for Seen {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(SeenVisitor)
    }
}

#[test]
fn an_untyped_value_is_handed_on_in_the_narrowest_type_that_holds_it() {
    for (text, seen) in [
        ("", Seen::Unit),
        ("~", Seen::Unit),
        ("null", Seen::Unit),
        ("true", Seen::Bool(true)),
        ("false", Seen::Bool(false)),
        ("7", Seen::U64(7)),
        ("18446744073709551615", Seen::U64(u64::MAX)),
        ("-7", Seen::I64(-7)),
        ("-9223372036854775808", Seen::I64(i64::MIN)),
        ("18446744073709551616", Seen::U128(u128::from(u64::MAX) + 1)),
        (
            "340282366920938463463374607431768211455",
            Seen::U128(u128::MAX),
        ),
        ("-9223372036854775809", Seen::I128(i128::from(i64::MIN) - 1)),
        (
            "-170141183460469231731687303715884105728",
            Seen::I128(i128::MIN),
        ),
        ("1.5", Seen::F64(1.5)),
        ("-2e3", Seen::F64(-2000.0)),
        ("abc", Seen::Borrowed("abc".to_owned())),
        ("'7'", Seen::Borrowed("7".to_owned())),
        ("'~'", Seen::Borrowed("~".to_owned())),
        ("\"a\\tb\"", Seen::Owned("a\tb".to_owned())),
        ("|\n  x\n", Seen::Owned("x\n".to_owned())),
        (
            "[1, a]",
            Seen::List(vec![Seen::U64(1), Seen::Borrowed("a".to_owned())]),
        ),
        (
            "a: 1",
            Seen::Table(vec![(Seen::Borrowed("a".to_owned()), Seen::U64(1))]),
        ),
    ] {
        assert_eq!(value_of::<Seen>(text), seen, "{text}");
    }
    let past = "line 1, column 1: expected a whole number from \
                -170141183460469231731687303715884105728 to \
                340282366920938463463374607431768211455 here, and found a number past those \
                bounds";
    for text in [
        "-170141183460469231731687303715884105729",
        "340282366920938463463374607431768211456",
    ] {
        assert_eq!(refusal_of::<Seen>(text), past, "{text}");
    }
}

/// A type that refuses every text with a reason of its own.
#[derive(Debug)]
struct Refusing;

impl<'de> Deserialize<'de> for Refusing {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let _: String = Deserialize::deserialize(deserializer)?;
        Err(de::Error::custom("refused by the type"))
    }
}

/// A table whose one field refuses its value.
#[derive(Debug, Deserialize)]
struct Outer {
    #[expect(dead_code, reason = "read only to be refused")]
    outer: Inner,
}

/// The table inside [`Outer`].
#[derive(Debug, Deserialize)]
struct Inner {
    #[expect(dead_code, reason = "read only to be refused")]
    inner: Refusing,
}

#[test]
fn a_type_s_own_refusal_is_placed_at_the_value_it_refuses() {
    assert_eq!(
        refusal_of::<Outer>("outer:\n  inner: x\n"),
        "line 2, column 10: refused by the type"
    );
    assert_eq!(
        refusal_of::<BTreeMap<String, IpAddr>>("router: 10.0.0.1\nbroken: 300.1.1.1\n"),
        "line 2, column 9: invalid IP address syntax"
    );
    assert_eq!(
        refusal_of::<Spanned<Vec<Spanned<IpAddr>>>>("- 10.0.0.1\n- x\n"),
        "line 2, column 3: invalid IP address syntax"
    );
    assert_eq!(
        refusal_of::<NonZeroU8>("0"),
        "line 1, column 1: expected a nonzero u8 here, and found an integer"
    );
    assert_eq!(
        refusal_of::<Vec<NonZeroU8>>("[1, 0]"),
        "line 1, column 5: expected a nonzero u8 here, and found an integer"
    );
    let error = read::<Refusing>("x").expect_err("refused");
    assert_eq!(
        error.kind(),
        &Kind::Custom("refused by the type".to_owned())
    );
}

/// Every kind of node with where it is written.
#[derive(Debug, Deserialize)]
struct Places {
    plain: Spanned<String>,
    quoted: Spanned<String>,
    literal: Spanned<String>,
    nothing: Spanned<Option<u8>>,
    tilde: Spanned<Option<u8>>,
    table: Spanned<BTreeMap<String, u8>>,
    braces: Spanned<BTreeMap<String, u8>>,
    list: Spanned<Vec<u8>>,
    brackets: Spanned<Vec<u8>>,
    nested: Spanned<Vec<Spanned<Option<u8>>>>,
    twice: Spanned<Spanned<u8>>,
}

#[test]
fn a_spanned_value_is_placed_where_its_node_begins() {
    let text = "plain: word\nquoted: 'it'\nliteral: |\n  x\nnothing:\ntilde: ~\ntable:\n  a: 1\n\
                braces: {a: 1}\nlist:\n  - 1\nbrackets: [1]\nnested:\n- 1\n-\ntwice: 2\n";
    let places: Spanned<Places> = value_of(text);
    assert_eq!(places.defined, Location::new(1, 1, 0));
    let places = places.value;
    let at = |spanned: Location| (spanned.line(), spanned.column(), spanned.offset());
    assert_eq!(at(places.plain.defined), (1, 8, 7));
    assert_eq!(places.plain.value, "word");
    assert_eq!(at(places.quoted.defined), (2, 9, 20));
    assert_eq!(at(places.literal.defined), (3, 10, 34));
    assert_eq!(places.literal.value, "x\n");
    // A null written as nothing is right after its `:`.
    assert_eq!(at(places.nothing.defined), (5, 9, 48));
    assert_eq!(places.nothing.value, None);
    assert_eq!(at(places.tilde.defined), (6, 8, 56));
    // A table in a block is where its first key is; in braces, its `{`.
    assert_eq!(at(places.table.defined), (8, 3, 67));
    assert_eq!(at(places.braces.defined), (9, 9, 80));
    // A list in a block is at its first `-`; in brackets, its `[`.
    assert_eq!(at(places.list.defined), (11, 3, 95));
    assert_eq!(at(places.brackets.defined), (12, 11, 109));
    assert_eq!(at(places.nested.defined), (14, 1, 121));
    let items: Vec<_> = places
        .nested
        .value
        .iter()
        .map(|item| (item.value, at(item.defined)))
        .collect();
    // ... and a null written as nothing in it, right after its `-`.
    assert_eq!(items, [(Some(1), (14, 3, 123)), (None, (15, 2, 126))]);
    assert_eq!(at(places.twice.defined), (16, 8, 134));
    assert_eq!(
        places.twice.value,
        Spanned::new(2, Location::new(16, 8, 134))
    );
}

#[test]
fn a_spanned_value_of_an_empty_text_is_at_its_start() {
    let read: Spanned<Option<u8>> = value_of("# nothing\n");
    assert_eq!(read, Spanned::new(None, Location::new(1, 1, 0)));
    assert_eq!(
        refusal_of::<BTreeMap<String, Spanned<u16>>>("port: x"),
        "line 1, column 7: expected a whole number from 0 to 65535 here, and found text"
    );
}

/// Whatever the deserializer hands a type that asks as a [`Spanned`] does.
#[derive(Debug, PartialEq)]
struct Handed(Vec<(String, atomos_json::Value)>);

impl<'de> Deserialize<'de> for Handed {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// What reads every entry handed.
        struct Entries(PhantomData<Handed>);

        impl<'de> Visitor<'de> for Entries {
            type Value = Handed;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a place and a value")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Handed, A::Error> {
                let mut handed = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    handed.push(entry);
                }
                Ok(Handed(handed))
            }
        }

        deserializer.deserialize_struct(
            SPANNED_NAME,
            &[SPANNED_DEFINED, SPANNED_VALUE],
            Entries(PhantomData),
        )
    }
}

#[test]
fn a_spanned_value_is_handed_its_place_then_its_value_and_no_more() {
    let handed: BTreeMap<String, Handed> = value_of("a:\n  b: [1]\n");
    assert_eq!(
        handed["a"],
        Handed(vec![
            (SPANNED_DEFINED.to_owned(), atomos_json::json!([2, 3, 5])),
            (SPANNED_VALUE.to_owned(), atomos_json::json!({ "b": [1] })),
        ])
    );
}

/// A type that asks a table for a value before any key, against serde's
/// contract.
#[derive(Debug, PartialEq)]
struct Keyless(atomos_json::Value);

impl<'de> Deserialize<'de> for Keyless {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// What asks for the value first.
        struct First;

        impl<'de> Visitor<'de> for First {
            type Value = Keyless;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a table")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Keyless, A::Error> {
                map.next_value().map(Keyless)
            }
        }

        deserializer.deserialize_map(First)
    }
}

#[test]
fn a_value_asked_for_before_its_key_is_the_table_itself() {
    assert_eq!(
        value_of::<Keyless>("a: 1\n"),
        Keyless(atomos_json::json!({ "a": 1 }))
    );
}

#[test]
fn a_spanned_value_refuses_another_deserializer_that_hands_it_no_place() {
    let error = Spanned::<u8>::deserialize(atomos_json::json!("x")).expect_err("no table");
    assert_eq!(
        error.to_string(),
        "invalid type: text, expected a value read by atomos-yaml, with where it is written"
    );
    let error = Spanned::<u8>::deserialize(atomos_json::json!({
        SPANNED_DEFINED: "line 1",
        SPANNED_VALUE: 1,
    }))
    .expect_err("no place");
    assert_eq!(
        error.to_string(),
        "invalid type: text, expected a tuple of size 3"
    );
}
