// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the reader reads and refuses: every kind of value serde asks a
//! deserializer for, read from a string, from bytes, from a reader and back
//! through a `Value`; each refusal said with its message, its line and its
//! column, and classified as a refusal of the syntax, of the data, of the
//! input's end or of the reader; strings unescaped, surrogates paired, and
//! bytes beyond UTF-8 refused where they are found.
//!
//! Ported from `serde_json` 1.0.158's `tests/test.rs`, each upstream test one
//! test here named for what it holds; `ATTRIBUTION.md` lists which. Tests
//! upstream wrote with `serde_bytes` read their bytes through serde's own
//! `deserialize_byte_buf` instead, and its exchange over a TCP socket runs
//! over a pair of Unix sockets. Technique: example-based tests, each
//! refusal at the first byte that makes the text no JSON and each value at
//! the boundaries of its kind. Oracle: the values and messages upstream's
//! tests assert, which RFC 8259's grammar and serde's data model define.

mod common;

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read as _};
use std::os::unix::net::UnixStream;

use atomos_json::{
    Category, Deserializer, Number, Value, from_reader, from_slice, from_str, from_value, json,
    to_writer,
};
use atomos_text_location::Location;
use proptest::prelude::*;
use serde::de::{self, IgnoredAny, IntoDeserializer as _};
use serde::{Deserialize, Serialize};

use common::{Animal, reads_as, reads_unusually_as, refuses_bytes_with, refuses_with, treemap};

/// A struct of a unit, a number and a list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Inner {
    /// The unit.
    a: (),
    /// The number.
    b: usize,
    /// The list.
    c: Vec<String>,
}

/// A struct around a list of structs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Outer {
    /// The list.
    inner: Vec<Inner>,
}

/// `null` reads as the unit; a prefix of it is refused for its end, and
/// anything after it as trailing.
#[test]
fn null_reads_as_the_unit_and_its_prefixes_are_refused() {
    refuses_with::<()>(&[
        ("n", "EOF while parsing a value at line 1 column 1"),
        ("nul", "EOF while parsing a value at line 1 column 3"),
        ("nulla", "trailing characters at line 1 column 5"),
    ]);
    reads_as(vec![("null", ())]);
}

/// `true` and `false` read as booleans, with whitespace around them; a
/// prefix, a misspelling and anything after them are refused.
#[test]
fn a_boolean_literal_reads_and_a_misspelling_is_refused() {
    refuses_with::<bool>(&[
        ("t", "EOF while parsing a value at line 1 column 1"),
        ("truz", "expected ident at line 1 column 4"),
        ("f", "EOF while parsing a value at line 1 column 1"),
        ("faz", "expected ident at line 1 column 3"),
        ("truea", "trailing characters at line 1 column 5"),
        ("falsea", "trailing characters at line 1 column 6"),
    ]);
    reads_as(vec![
        ("true", true),
        (" true ", true),
        ("false", false),
        (" false ", false),
    ]);
}

/// A string of one character reads as a character, escapes in either case
/// of hexadecimal; a string of two, or a number, is refused.
#[test]
fn a_string_of_one_character_reads_as_a_character() {
    refuses_with::<char>(&[
        (
            "\"ab\"",
            "invalid value: text, expected a character at line 1 column 4",
        ),
        (
            "10",
            "invalid type: an integer, expected a character at line 1 column 2",
        ),
    ]);
    reads_as(vec![
        ("\"n\"", 'n'),
        ("\"\\\"\"", '"'),
        ("\"\\\\\"", '\\'),
        ("\"/\"", '/'),
        ("\"\\b\"", '\x08'),
        ("\"\\f\"", '\x0C'),
        ("\"\\n\"", '\n'),
        ("\"\\r\"", '\r'),
        ("\"\\t\"", '\t'),
        ("\"\\u000b\"", '\x0B'),
        ("\"\\u000B\"", '\x0B'),
        ("\"\u{3A3}\"", '\u{3A3}'),
    ]);
}

/// A number JSON's grammar does not have is refused where it departs from
/// the grammar, and one beyond the largest float where its digits do.
#[test]
fn a_malformed_or_too_large_number_is_refused_where_it_fails() {
    let digits = "0".repeat(300);
    let beyond = format!("1{digits}000000000");
    let fraction = format!("1{digits}.0e9");
    let exponent = format!("1{digits}e9");
    refuses_with::<f64>(&[
        ("+", "expected value at line 1 column 1"),
        (".", "expected value at line 1 column 1"),
        ("-", "EOF while parsing a value at line 1 column 1"),
        ("00", "invalid number at line 1 column 2"),
        ("0x80", "trailing characters at line 1 column 2"),
        ("\\0", "expected value at line 1 column 1"),
        (".0", "expected value at line 1 column 1"),
        ("0.", "EOF while parsing a value at line 1 column 2"),
        ("1.", "EOF while parsing a value at line 1 column 2"),
        ("1.a", "invalid number at line 1 column 3"),
        ("1.e1", "invalid number at line 1 column 3"),
        ("1e", "EOF while parsing a value at line 1 column 2"),
        ("1e+", "EOF while parsing a value at line 1 column 3"),
        ("1a", "trailing characters at line 1 column 2"),
        (
            "100e777777777777777777777777777",
            "number out of range at line 1 column 14",
        ),
        (
            "-100e777777777777777777777777777",
            "number out of range at line 1 column 15",
        ),
        (&beyond, "number out of range at line 1 column 310"),
        (&fraction, "number out of range at line 1 column 305"),
        (&exponent, "number out of range at line 1 column 303"),
    ]);
}

/// A negative integer reads as an `i64` down to its least.
#[test]
fn a_negative_integer_reads_as_an_i64() {
    let least = i64::MIN.to_string();
    let most = i64::MAX.to_string();
    reads_as(vec![
        ("-2", -2),
        ("-1234", -1234),
        (" -1234 ", -1234),
        (least.as_str(), i64::MIN),
        (most.as_str(), i64::MAX),
    ]);
}

/// An unsigned integer reads as a `u64` up to its largest.
#[test]
fn an_unsigned_integer_reads_as_a_u64() {
    let largest = u64::MAX.to_string();
    reads_as(vec![
        ("0", 0_u64),
        ("3", 3_u64),
        ("1234", 1234),
        (largest.as_str(), u64::MAX),
    ]);
}

/// Every writing of a negative zero, with an exponent of any size, reads as
/// a float whose sign is negative.
#[test]
fn a_negative_zero_reads_with_its_sign() {
    for text in [
        "-0",
        "-0.0",
        "-0e2",
        "-0.0e2",
        "-0e-400",
        "-0.000e-4000000000000000000000000000000000000000000000000",
    ] {
        assert!(from_str::<f32>(text).unwrap().is_sign_negative(), "{text}");
        assert!(from_str::<f64>(text).unwrap().is_sign_negative(), "{text}");
    }
}

/// A negative zero read into a `Value` keeps its sign, converted to a
/// float and written; a positive zero beside it keeps its own.
#[test]
fn a_negative_zero_value_keeps_its_sign() {
    for text in ["-0", "-0.0", "-0e2"] {
        let value: Value = from_str(text).unwrap();
        assert!(value.as_f64().unwrap().is_sign_negative(), "{text}");
        assert!(
            from_value::<f64>(value.clone()).unwrap().is_sign_negative(),
            "{text}"
        );
        let written = atomos_json::to_string(&value).unwrap();
        assert!(written.starts_with('-'), "{text} written as {written}");
    }
    let value: Value = from_str("[-0, 0]").unwrap();
    assert!(value[0].as_f64().unwrap().is_sign_negative());
    assert!(value[1].as_f64().unwrap().is_sign_positive());
}

/// A decimal or exponential text reads as the nearest `f64`: exponents of
/// every sign and width, digits past the float's precision, the extremes
/// of the integers, and texts near the largest float.
#[test]
#[expect(
    clippy::unreadable_literal,
    clippy::excessive_precision,
    clippy::cast_precision_loss,
    reason = "the floats are upstream's, digit for digit, two of them an integer's extreme as a float"
)]
fn a_decimal_text_reads_as_the_nearest_f64() {
    let below_least = format!("{}", (i64::MIN as f64) - 1.0);
    let above_largest = format!("{}", (u64::MAX as f64) + 1.0);
    let epsilon = format!("{}", f64::EPSILON);
    let digits = "0".repeat(300);
    let near_largest = format!("1{digits}00000000");
    let near_largest_fraction = format!("1{digits}.0e8");
    let near_largest_exponent = format!("1{digits}e8");
    let near_largest_negative = format!("1{digits}000000000000000000e-10");
    reads_as(vec![
        ("0.0", 0.0_f64),
        ("3.0", 3.0_f64),
        ("3.1", 3.1),
        ("-1.2", -1.2),
        ("0.4", 0.4),
        ("2.638344616030823e-256", 2.638344616030823e-256),
        ("3.00", 3.0_f64),
        ("0.4e5", 0.4e5),
        ("0.4e+5", 0.4e5),
        ("0.4e15", 0.4e15),
        ("0.4e+15", 0.4e15),
        ("0.4e-01", 0.4e-1),
        (" 0.4e-01 ", 0.4e-1),
        ("0.4e-001", 0.4e-1),
        ("0.4e-0", 0.4e0),
        ("0.00e00", 0.0),
        ("0.00e+00", 0.0),
        ("0.00e-00", 0.0),
        ("0.0100000000000000000001", 0.01),
        (below_least.as_str(), (i64::MIN as f64) - 1.0),
        (above_largest.as_str(), (u64::MAX as f64) + 1.0),
        (epsilon.as_str(), f64::EPSILON),
        (
            "0.0000000000000000000000000000000000000000000000000123e50",
            1.23,
        ),
        (
            "1010101010101010101010101010101010101010",
            10101010101010101010e20,
        ),
        (
            "0.1010101010101010101010101010101010101010",
            0.1010101010101010101,
        ),
        ("0e1000000000000000000000000000000000000000000000", 0.0),
        (near_largest.as_str(), 1e308),
        (near_largest_fraction.as_str(), 1e308),
        (near_largest_exponent.as_str(), 1e308),
        (near_largest_negative.as_str(), 1e308),
    ]);
}

/// A number beyond the largest float is refused as a `Value`: a `Number`
/// holds no infinity.
#[test]
fn a_number_beyond_the_largest_float_is_refused_as_a_value() {
    let refused = from_str::<Value>("1e1000").unwrap_err();
    assert_eq!(
        refused.to_string(),
        "number out of range at line 1 column 6"
    );
}

/// A decimal text reads as a `Number` holding its float.
#[test]
fn a_decimal_text_reads_as_a_number_of_its_float() {
    reads_as(vec![
        ("0.0", Number::from_f64(0.0_f64).unwrap()),
        ("3.0", Number::from_f64(3.0_f64).unwrap()),
        ("3.1", Number::from_f64(3.1).unwrap()),
        ("-1.2", Number::from_f64(-1.2).unwrap()),
        ("0.4", Number::from_f64(0.4).unwrap()),
    ]);
}

/// A number's text reads as a `Number` by `str::parse` alone where it is
/// exactly a number -- a sign, an integer, a fraction, an exponent -- and
/// is refused with white space around it or anything else, as `serde_json`
/// refuses it.
#[test]
fn a_number_parses_from_its_text_alone() {
    for (text, read) in [
        ("1.0", Number::from_f64(1.0).unwrap()),
        ("-1", Number::from(-1)),
        ("18446744073709551615", Number::from(u64::MAX)),
        ("-2.5e3", Number::from_f64(-2500.0).unwrap()),
    ] {
        assert_eq!(text.parse::<Number>().unwrap(), read, "{text}");
    }
    for (text, message) in [
        (" 1.0", "invalid number at line 1 column 1"),
        ("1.0 ", "invalid number at line 1 column 4"),
        ("\t1.0", "invalid number at line 1 column 1"),
        ("1.0\t", "invalid number at line 1 column 4"),
        ("", "EOF while parsing a value at line 1 column 0"),
        ("x", "invalid number at line 1 column 1"),
        ("-", "EOF while parsing a value at line 1 column 1"),
        ("1e999", "number out of range at line 1 column 5"),
    ] {
        let refused = text.parse::<Number>().unwrap_err().to_string();
        assert_eq!(refused, message, "{text:?}");
        let original = text.parse::<serde_json::Number>().unwrap_err().to_string();
        assert_eq!(refused, original, "{text:?}");
    }
}

/// A string reads unescaped -- every short escape, a `\u` escape in either
/// case, a surrogate pair as one character -- and is refused at its
/// unclosed end, at a lone leading surrogate, at a control character, at a
/// byte that is no UTF-8 and at an escape whose digits are no hexadecimal.
#[test]
fn a_string_reads_unescaped_and_is_refused_where_it_fails() {
    refuses_with::<String>(&[
        ("\"", "EOF while parsing a string at line 1 column 1"),
        ("\"lol", "EOF while parsing a string at line 1 column 4"),
        ("\"lol\"a", "trailing characters at line 1 column 6"),
        (
            "\"\\uD83C\\uFFFF\"",
            "lone leading surrogate in hex escape at line 1 column 13",
        ),
        (
            "\"\n\"",
            "control character (\\u0000-\\u001F) found while parsing a string at line 2 column 0",
        ),
        (
            "\"\x1F\"",
            "control character (\\u0000-\\u001F) found while parsing a string at line 1 column 2",
        ),
    ]);
    refuses_bytes_with::<String>(&[
        (
            &[b'"', 159, 146, 150, b'"'],
            "invalid unicode code point at line 1 column 2",
        ),
        (
            &[b'"', b'\\', b'n', 159, 146, 150, b'"'],
            "invalid unicode code point at line 1 column 4",
        ),
        (
            &[b'"', b'\\', b'u', 48, 48, 51],
            "EOF while parsing a string at line 1 column 6",
        ),
        (
            &[b'"', b'\\', b'u', 250, 48, 51, 48, b'"'],
            "invalid escape at line 1 column 7",
        ),
        (
            &[b'"', b'\\', b'u', 48, 250, 51, 48, b'"'],
            "invalid escape at line 1 column 7",
        ),
        (
            &[b'"', b'\\', b'u', 48, 48, 250, 48, b'"'],
            "invalid escape at line 1 column 7",
        ),
        (
            &[b'"', b'\\', b'u', 48, 48, 51, 250, b'"'],
            "invalid escape at line 1 column 7",
        ),
        (
            b"\"\n\"",
            "control character (\\u0000-\\u001F) found while parsing a string at line 2 column 0",
        ),
        (
            b"\"\x1F\"",
            "control character (\\u0000-\\u001F) found while parsing a string at line 1 column 2",
        ),
    ]);
    reads_as(vec![
        ("\"\"", String::new()),
        ("\"foo\"", "foo".to_owned()),
        (" \"foo\" ", "foo".to_owned()),
        ("\"\\\"\"", "\"".to_owned()),
        ("\"\\b\"", "\x08".to_owned()),
        ("\"\\n\"", "\n".to_owned()),
        ("\"\\r\"", "\r".to_owned()),
        ("\"\\t\"", "\t".to_owned()),
        ("\"\\u12ab\"", "\u{12ab}".to_owned()),
        ("\"\\uAB12\"", "\u{AB12}".to_owned()),
        ("\"\\uD83C\\uDF95\"", "\u{1F395}".to_owned()),
    ]);
}

/// An array reads as a sequence or a tuple, nested too, with whitespace
/// anywhere between its tokens; it is refused unclosed, with a trailing
/// comma, without a comma and with anything after it.
#[test]
fn an_array_reads_as_a_sequence_or_a_tuple() {
    refuses_with::<Vec<f64>>(&[
        ("[", "EOF while parsing a list at line 1 column 1"),
        ("[ ", "EOF while parsing a list at line 1 column 2"),
        ("[1", "EOF while parsing a list at line 1 column 2"),
        ("[1,", "EOF while parsing a value at line 1 column 3"),
        ("[1,]", "trailing comma at line 1 column 4"),
        ("[1 2]", "expected `,` or `]` at line 1 column 4"),
        ("[]a", "trailing characters at line 1 column 3"),
    ]);
    reads_as(vec![
        ("[]", vec![]),
        ("[ ]", vec![]),
        ("[null]", vec![()]),
        (" [ null ] ", vec![()]),
    ]);
    reads_as(vec![("[true]", vec![true])]);
    reads_as(vec![("[3,1]", vec![3_u64, 1]), (" [ 3 , 1 ] ", vec![3, 1])]);
    reads_as(vec![("[[3], [1, 2]]", vec![vec![3_u64], vec![1, 2]])]);
    reads_as(vec![("[1]", (1_u64,))]);
    reads_as(vec![("[1, 2]", (1_u64, 2_u64))]);
    reads_as(vec![("[1, 2, 3]", (1_u64, 2_u64, 3_u64))]);
    reads_as(vec![("[1, [2, 3]]", (1_u64, (2_u64, 3_u64)))]);
}

/// An object reads as a map, nested too, with whitespace anywhere between
/// its tokens; it is refused unclosed, with a key that is no string,
/// without a colon or a comma, and with anything after it.
#[test]
fn an_object_reads_as_a_map() {
    refuses_with::<BTreeMap<String, u32>>(&[
        ("{", "EOF while parsing an object at line 1 column 1"),
        ("{ ", "EOF while parsing an object at line 1 column 2"),
        ("{1", "key must be a string at line 1 column 2"),
        ("{ \"a\"", "EOF while parsing an object at line 1 column 5"),
        ("{\"a\"", "EOF while parsing an object at line 1 column 4"),
        ("{\"a\" ", "EOF while parsing an object at line 1 column 5"),
        ("{\"a\" 1", "expected `:` at line 1 column 6"),
        ("{\"a\":", "EOF while parsing a value at line 1 column 5"),
        ("{\"a\":1", "EOF while parsing an object at line 1 column 6"),
        ("{\"a\":1 1", "expected `,` or `}` at line 1 column 8"),
        ("{\"a\":1,", "EOF while parsing a value at line 1 column 7"),
        ("{}a", "trailing characters at line 1 column 3"),
    ]);
    reads_as(vec![
        ("{}", treemap!()),
        ("{ }", treemap!()),
        ("{\"a\":3}", treemap!("a".to_owned() => 3_u64)),
        ("{ \"a\" : 3 }", treemap!("a".to_owned() => 3)),
        (
            "{\"a\":3,\"b\":4}",
            treemap!("a".to_owned() => 3, "b".to_owned() => 4),
        ),
        (
            " { \"a\" : 3 , \"b\" : 4 } ",
            treemap!("a".to_owned() => 3, "b".to_owned() => 4),
        ),
    ]);
    reads_as(vec![(
        "{\"a\": {\"b\": 3, \"c\": 4}}",
        treemap!(
            "a".to_owned() => treemap!(
                "b".to_owned() => 3_u64,
                "c".to_owned() => 4,
            ),
        ),
    )]);
    reads_as(vec![("{\"c\":null}", treemap!('c' => ()))]);
}

/// A struct reads from an object of its fields or an array of them in
/// order, from text and from a `Value` borrowed and owned; one of another
/// type, or missing a field, is refused with what was expected.
#[test]
fn a_struct_reads_from_an_object_or_an_array_of_its_fields() {
    refuses_with::<Outer>(&[
        (
            "5",
            "invalid type: an integer, expected struct Outer at line 1 column 1",
        ),
        (
            "\"hello\"",
            "invalid type: text, expected struct Outer at line 1 column 7",
        ),
        (
            "{\"inner\": true}",
            "invalid type: a boolean, expected a sequence at line 1 column 14",
        ),
        ("{}", "missing field `inner` at line 1 column 2"),
        (
            r#"{"inner": [{"b": 42, "c": []}]}"#,
            "missing field `a` at line 1 column 29",
        ),
    ]);
    let expected = Outer {
        inner: vec![Inner {
            a: (),
            b: 2,
            c: vec!["abc".to_owned(), "xyz".to_owned()],
        }],
    };
    reads_as(vec![
        ("{\n    \"inner\": []\n}", Outer { inner: vec![] }),
        (
            "{\n    \"inner\": [\n        { \"a\": null, \"b\": 2, \"c\": [\"abc\", \"xyz\"] }\n    ]\n}",
            expected.clone(),
        ),
    ]);
    let read: Outer = from_str("[\n  [\n    [ null, 2, [\"abc\", \"xyz\"] ]\n  ]\n]").unwrap();
    assert_eq!(read, expected);

    let positional = json!([null, 2, []]);
    let empty = Inner {
        a: (),
        b: 2,
        c: Vec::new(),
    };
    assert_eq!(Inner::deserialize(&positional).unwrap(), empty);
    assert_eq!(Inner::deserialize(positional).unwrap(), empty);
}

/// An option reads `null` as none and anything else as some, and a field
/// of an option that is absent as none.
#[test]
fn an_option_reads_null_as_none() {
    /// A struct of an optional field.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct Foo {
        /// The field.
        x: Option<isize>,
    }

    reads_as(vec![
        ("null", None::<String>),
        ("\"jodhpurs\"", Some("jodhpurs".to_owned())),
    ]);
    let read: Foo = from_str("{}").unwrap();
    assert_eq!(read, Foo { x: None });
    reads_as(vec![
        ("{\"x\": null}", Foo { x: None }),
        ("{\"x\": 5}", Foo { x: Some(5) }),
    ]);
}

/// An enum is refused for each way a text misses its variants: an object
/// of no member, an array, an unknown name, a variant's contents of the
/// wrong kind or length, an unknown field, a trailing comma.
#[test]
fn an_enum_is_refused_for_each_way_it_misses_a_variant() {
    refuses_with::<Animal>(&[
        ("{}", "expected value at line 1 column 2"),
        ("[]", "expected value at line 1 column 1"),
        (
            "\"unknown\"",
            "unknown variant, expected one of `Dog`, `Frog`, `Cat`, `AntHive` at line 1 column 9",
        ),
        (
            "{\"unknown\":null}",
            "unknown variant, expected one of `Dog`, `Frog`, `Cat`, `AntHive` at line 1 column 10",
        ),
        ("{\"Dog\":", "EOF while parsing a value at line 1 column 7"),
        ("{\"Dog\":}", "expected value at line 1 column 8"),
        (
            "{\"Dog\":{}}",
            "invalid type: a map, expected unit at line 1 column 7",
        ),
        (
            "\"Frog\"",
            "invalid type: a unit variant, expected tuple variant",
        ),
        (
            "\"Frog\" 0 ",
            "invalid type: a unit variant, expected tuple variant",
        ),
        (
            "{\"Frog\":{}}",
            "invalid type: a map, expected tuple variant Animal::Frog at line 1 column 8",
        ),
        (
            "{\"Cat\":[]}",
            "invalid length 0, expected struct variant Animal::Cat with 2 elements at line 1 column 9",
        ),
        (
            "{\"Cat\":[0]}",
            "invalid length 1, expected struct variant Animal::Cat with 2 elements at line 1 column 10",
        ),
        (
            "{\"Cat\":[0, \"\", 2]}",
            "trailing characters at line 1 column 16",
        ),
        (
            "{\"Cat\":{\"age\": 5, \"name\": \"Kate\", \"foo\":\"bar\"}",
            "unknown field, expected `age` or `name` at line 1 column 39",
        ),
        (
            "{\"Cat\":[0, \"Kate\",]}",
            "trailing comma at line 1 column 19",
        ),
        (
            "{\"Cat\":{\"age\": 2, \"name\": \"Kate\",}}",
            "trailing comma at line 1 column 34",
        ),
    ]);
}

/// An enum reads a unit variant from its name and any other from an
/// object of one member, its name; a unit variant also from a member whose
/// value is `null`.
#[test]
fn an_enum_reads_from_its_name_or_a_member_named_so() {
    reads_as(vec![
        ("\"Dog\"", Animal::Dog),
        (" \"Dog\" ", Animal::Dog),
        (
            "{\"Frog\":[\"Henry\",[]]}",
            Animal::Frog("Henry".to_owned(), vec![]),
        ),
        (
            " { \"Frog\": [ \"Henry\" , [ 349, 102 ] ] } ",
            Animal::Frog("Henry".to_owned(), vec![349, 102]),
        ),
        (
            "{\"Cat\": {\"age\": 5, \"name\": \"Kate\"}}",
            Animal::Cat {
                age: 5,
                name: "Kate".to_owned(),
            },
        ),
        (
            " { \"Cat\" : { \"age\" : 5 , \"name\" : \"Kate\" } } ",
            Animal::Cat {
                age: 5,
                name: "Kate".to_owned(),
            },
        ),
        (
            " { \"AntHive\" : [\"Bob\", \"Stuart\"] } ",
            Animal::AntHive(vec!["Bob".to_owned(), "Stuart".to_owned()]),
        ),
    ]);
    reads_unusually_as(vec![
        ("{\"Dog\":null}", Animal::Dog),
        (" { \"Dog\" : null } ", Animal::Dog),
    ]);
    reads_as(vec![(
        "{  \"a\": \"Dog\",  \"b\": {\"Frog\":[\"Henry\", []]}}",
        treemap!(
            "a".to_owned() => Animal::Dog,
            "b".to_owned() => Animal::Frog("Henry".to_owned(), vec![]),
        ),
    )]);
}

/// Whitespace after a value -- spaces, tabs and line feeds -- is read past.
#[test]
fn whitespace_after_a_value_is_read_past() {
    reads_as(vec![
        ("[1, 2] ", vec![1_u64, 2]),
        ("[1, 2]\n", vec![1, 2]),
        ("[1, 2]\t", vec![1, 2]),
        ("[1, 2]\t \n", vec![1, 2]),
    ]);
}

/// A refusal on a later line names that line and the column within it.
#[test]
fn a_refusal_names_its_line_and_column() {
    refuses_with::<BTreeMap<String, String>>(&[(
        "{\n  \"foo\":\n \"bar\"",
        "EOF while parsing an object at line 3 column 6",
    )]);
    let refused = from_str::<Value>("[\n1,\n  x]").unwrap_err();
    assert_eq!((refused.line(), refused.column()), (3, 3));
}

/// A struct of an optional field.
#[derive(Debug, PartialEq, Deserialize)]
struct Optional {
    /// The field.
    x: Option<u32>,
}

/// An optional field that is absent reads as none, from text and from a
/// `Value`.
#[test]
fn an_absent_optional_field_reads_as_none() {
    assert_eq!(from_str::<Optional>("{}").unwrap(), Optional { x: None });
    assert_eq!(
        from_str::<Optional>("{\"x\": 5}").unwrap(),
        Optional { x: Some(5) }
    );
    assert_eq!(
        from_value::<Optional>(json!({})).unwrap(),
        Optional { x: None }
    );
    assert_eq!(
        from_value::<Optional>(json!({"x": 5})).unwrap(),
        Optional { x: Some(5) }
    );
}

/// A field that is not optional and absent is refused, named.
#[test]
fn an_absent_required_field_is_refused_named() {
    /// A struct of a required field.
    #[derive(Debug, PartialEq, Deserialize)]
    struct Required {
        /// The field.
        x: u32,
    }
    refuses_with::<Required>(&[("{}", "missing field `x` at line 1 column 2")]);
}

/// A renamed optional field reads by its new name, and absent as none.
#[test]
fn a_renamed_optional_field_reads_by_its_new_name() {
    /// A struct of a renamed optional field.
    #[derive(Debug, PartialEq, Deserialize)]
    struct Renamed {
        /// The field, named `y`.
        #[serde(rename = "y")]
        x: Option<u32>,
    }
    assert_eq!(from_str::<Renamed>("{}").unwrap(), Renamed { x: None });
    assert_eq!(
        from_str::<Renamed>("{\"y\": 5}").unwrap(),
        Renamed { x: Some(5) }
    );
    assert_eq!(
        from_value::<Renamed>(json!({})).unwrap(),
        Renamed { x: None }
    );
    assert_eq!(
        from_value::<Renamed>(json!({"y": 5})).unwrap(),
        Renamed { x: Some(5) }
    );
}

/// A message of the exchange over a socket.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Message {
    /// What it says.
    message: String,
}

/// A value written to a stream socket is read from its other end by a
/// reader that stops at the value's end, with the stream still open; the
/// answer written back is read alike.
#[test]
fn a_value_is_read_from_a_stream_that_stays_open() {
    let (mut client, server) = UnixStream::pair().unwrap();
    let echo = std::thread::spawn(move || {
        let mut writer = server.try_clone().unwrap();
        let mut reader = Deserializer::from_reader(server);
        let request = Message::deserialize(&mut reader).unwrap();
        to_writer(&mut writer, &request).unwrap();
    });
    let request = Message {
        message: "hi there".to_owned(),
    };
    to_writer(&mut client, &request).unwrap();
    let mut reader = Deserializer::from_reader(client.try_clone().unwrap());
    let response = Message::deserialize(&mut reader).unwrap();
    echo.join().unwrap();
    assert_eq!(request, response);
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, Vec::<u8>::new());
}

/// Bytes, as serde's `deserialize_byte_buf` reads them (what upstream read
/// with `serde_bytes`).
#[derive(Debug, PartialEq)]
struct ByteBuf(Vec<u8>);

/// The visitor of [`ByteBuf`].
struct ByteBufVisitor;

impl<'de> de::Visitor<'de> for ByteBufVisitor {
    type Value = ByteBuf;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("bytes")
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut sequence: A) -> Result<ByteBuf, A::Error> {
        let mut bytes = Vec::new();
        while let Some(byte) = sequence.next_element()? {
            bytes.push(byte);
        }
        Ok(ByteBuf(bytes))
    }

    fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<ByteBuf, E> {
        Ok(ByteBuf(bytes.to_vec()))
    }
}

impl<'de> Deserialize<'de> for ByteBuf {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_byte_buf(ByteBufVisitor)
    }
}

/// An array of numbers reads as bytes, empty or not.
#[test]
fn an_array_of_numbers_reads_as_bytes() {
    assert_eq!(from_str::<ByteBuf>("[]").unwrap(), ByteBuf(Vec::new()));
    assert_eq!(
        from_str::<ByteBuf>("[1, 2, 3]").unwrap(),
        ByteBuf(vec![1, 2, 3])
    );
}

/// A string read as bytes keeps a lone surrogate as the three bytes of its
/// generalised UTF-8 (WTF-8), leading or trailing, before a character, an
/// escape or another surrogate; an escape that is none after it is
/// refused.
#[test]
fn a_lone_surrogate_read_as_bytes_is_kept_as_wtf_8() {
    let cases: [(&str, &[u8]); 9] = [
        (r#""\ud83c""#, &[237, 160, 188]),
        (r#""\ud83c\n""#, &[237, 160, 188, 10]),
        (r#""\ud83c ""#, &[237, 160, 188, 32]),
        (r#""\udc01""#, &[237, 176, 129]),
        (r#""\ud83c\ud83c""#, &[237, 160, 188, 237, 160, 188]),
        (r#""\ud83c\u0061""#, &[237, 160, 188, 97]),
        (r#""\ud83c\u0080""#, &[237, 160, 188, 194, 128]),
        (r#""\ud83c\uffff""#, &[237, 160, 188, 239, 191, 191]),
        (r#""\ud83c\udc00""#, &[240, 159, 128, 128]),
    ];
    for (text, bytes) in cases {
        assert_eq!(from_str::<ByteBuf>(text).unwrap().0, bytes, "{text}");
    }
    assert!(from_str::<ByteBuf>(r#""\ud83c\!""#).is_err());
    assert!(from_str::<ByteBuf>(r#""\ud83c\u""#).is_err());
}

/// A leading surrogate before a surrogate pair reads as bytes as its own
/// three bytes and the pair's character.
#[test]
fn a_surrogate_pair_read_as_bytes_is_one_character() {
    assert_eq!(
        from_str::<ByteBuf>(r#""\ud83c\ud83c\udc00""#).unwrap().0,
        [237, 160, 188, 240, 159, 128, 128]
    );
}

/// Several strings read as bytes each keep their own, escapes unescaped.
#[test]
fn several_strings_read_as_bytes_each() {
    let read: Vec<ByteBuf> = from_str(r#"["ab\nc", "cd\ne"]"#).unwrap();
    assert_eq!(
        read,
        [ByteBuf(b"ab\nc".to_vec()), ByteBuf(b"cd\ne".to_vec())]
    );
}

/// An array nested 127 deep reads; one nested 128 deep is refused at the
/// 128th bracket, before the stack can overflow.
#[test]
fn nesting_deeper_than_128_is_refused() {
    let deepest = format!("{}{}", "[".repeat(127), "]".repeat(127));
    let read: Value = from_str(&deepest).unwrap();
    assert!(read.is_array());
    let deeper = "[".repeat(129);
    refuses_with::<Value>(&[(&deeper, "recursion limit exceeded at line 1 column 128")]);
    let objects = "{\"a\":".repeat(129);
    let refused = from_str::<Value>(&objects).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "recursion limit exceeded at line 1 column 636"
    );
}

/// A deserializer read again after a refusal of nesting keeps its bound
/// (`serde_json` pull request 1409, its `test_recursion_limit_after_error`):
/// the rest of the text after the 128th bracket, a value nested 127 deep,
/// reads whole, every level of the refused read given back (a depth left
/// lowered by the refusal refused this one at its 127th bracket, and
/// enough such reads counted it below nought).
#[test]
fn a_read_after_a_refusal_of_nesting_has_its_whole_depth() {
    // Technique: example at the bound. Oracle: the bound itself, 127
    // levels read and the 128th refused, the same for every read.
    let text = format!("{}{}{}", "[".repeat(128), "[".repeat(126), "]".repeat(127));
    let mut deserializer = Deserializer::from_slice(text.as_bytes());
    let refused = Value::deserialize(&mut deserializer).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "recursion limit exceeded at line 1 column 128"
    );
    let read = Value::deserialize(&mut deserializer).unwrap();
    let mut depth = 0;
    let mut level = &read;
    while let Some(first) = level.as_array().and_then(|items| items.first()) {
        depth += 1;
        level = first;
    }
    assert_eq!((depth, level), (126, &json!([])));
    deserializer.end().unwrap();
}

/// A number whose fraction and written exponent together lie below the
/// least `i32` is refused as nearer zero than a float holds, on the short
/// path and on the long one: each path bounds the sum once, in the
/// function that makes the float, towards the least exponent (the breakers
/// of M3.333: a bound towards the greatest read these as out of range);
/// and a zero written so reads as zero of its sign. Verifies:
/// REQ-FORMAT-312.
#[test]
fn an_exponent_below_the_least_i32_is_refused_as_an_underflow() {
    // Technique: boundary values, the sum one below `i32::MIN` on the
    // short path and three below on the long one, the fraction's three
    // leading zeros its shift.
    // Oracle: the value, 10^-2147483649 and less, below the least
    // subnormal; a zero's own digits.
    for (text, column) in [
        ("0.01e-2147483647", 16),
        ("-0.01e-2147483647", 17),
        ("0.00012345678901234567890123e-2147483647", 40),
        ("-0.00012345678901234567890123e-2147483647", 41),
    ] {
        assert_eq!(
            from_str::<f64>(text).unwrap_err().to_string(),
            format!(
                "number nearer zero than a float holds, which would read as zero at line 1 \
                 column {column}"
            ),
            "{text}"
        );
    }
    for (text, zero) in [
        ("0.00e-2147483647", 0.0_f64),
        ("-0.00e-2147483647", -0.0),
        ("0.000000000000000000000000000e-2147483647", 0.0),
    ] {
        let read: f64 = from_str(text).unwrap();
        assert_eq!(read.to_bits(), zero.to_bits(), "{text}");
    }
}

/// A number other than zero nearer zero than the least float other than
/// zero is refused at its end, as one past the greatest is -- never read
/// as zero -- on every path a number is read by: with an exponent that
/// fits, with one past an `i32`, with more digits than 64 bits hold, as an
/// `f64`, an `f32` and a `Value`; the least subnormal and the numbers that
/// round up to it are read. Verifies: REQ-FORMAT-312. Technique: boundary
/// (half the least subnormal, just above it), partition (each path, each
/// width, each sign). Oracle: IEEE 754 (2019) section 7.5, the nearest
/// double of each text, and REQ-NUM-3's rule.
#[test]
fn a_number_nearer_zero_than_a_float_holds_is_refused() {
    let long = format!("1{}e-400", "0".repeat(30));
    let long_fraction = format!("0.{}1e-300", "0".repeat(40));
    for (text, column) in [
        ("1e-400", 6),
        ("-1e-400", 7),
        ("2e-324", 6),
        ("2.4703282292062327e-324", 23),
        ("1e-99999999999999999999", 23),
        (long.as_str(), long.len()),
        (long_fraction.as_str(), long_fraction.len()),
    ] {
        let words = format!(
            "number nearer zero than a float holds, which would read as zero at line 1 column \
             {column}"
        );
        assert_eq!(
            from_str::<f64>(text).unwrap_err().to_string(),
            words,
            "{text}"
        );
        assert_eq!(
            from_str::<Value>(text).unwrap_err().to_string(),
            words,
            "{text}"
        );
        assert_eq!(
            from_str::<Value>(text).unwrap_err().fault(),
            "it is no JSON"
        );
    }
    for text in ["1e-46", "-7e-46"] {
        assert!(
            from_str::<f32>(text)
                .unwrap_err()
                .to_string()
                .starts_with("number nearer zero than a float holds"),
            "{text}"
        );
        assert!(from_str::<f64>(text).unwrap() != 0.0, "{text}");
    }
    for (text, least) in [
        ("5e-324", 5e-324_f64),
        ("2.4703282292062328e-324", 5e-324),
        ("3e-324", 5e-324),
        ("-4.9406564584124654e-324", -5e-324),
    ] {
        assert_eq!(
            from_str::<f64>(text).unwrap().to_bits(),
            least.to_bits(),
            "{text}"
        );
    }
    assert_eq!(from_str::<f32>("1e-45").unwrap(), 1e-45_f32);
}

/// A string without an escape reads borrowed from the text, from a string
/// and from bytes.
#[test]
fn a_string_without_an_escape_reads_borrowed() {
    let borrowed: &str = from_str("\"borrowed\"").unwrap();
    assert_eq!(borrowed, "borrowed");
    let borrowed: &str = from_slice(b"\"borrowed\"").unwrap();
    assert_eq!(borrowed, "borrowed");
}

/// `null` is refused where a string is asked for, with what was expected.
#[test]
fn null_is_refused_as_a_string() {
    let refused = from_str::<String>("null").unwrap_err();
    assert_eq!(
        refused.to_string(),
        "invalid type: null, expected a string at line 1 column 4"
    );
}

/// A map's key reads borrowed from the text, directly and in a newtype.
#[test]
#[expect(
    clippy::zero_sized_map_values,
    reason = "upstream's maps of unit values: the key is what is read and written"
)]
fn a_map_key_reads_borrowed() {
    /// A newtype of a borrowed string.
    #[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
    struct NewtypeStr<'a>(&'a str);

    let map: BTreeMap<&str, ()> = from_str("{\"borrowed\":null}").unwrap();
    assert_eq!(map, treemap! { "borrowed" => () });
    let map: BTreeMap<NewtypeStr<'_>, ()> = from_str("{\"borrowed\":null}").unwrap();
    assert_eq!(map, treemap! { NewtypeStr("borrowed") => () });
}

/// A key read as a number from the borrowed string of a key.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct NumericKey(usize);

impl<'de> Deserialize<'de> for NumericKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <&str>::deserialize(deserializer)?;
        text.parse().map(NumericKey).map_err(de::Error::custom)
    }
}

/// A key of a `Value`'s object reads borrowed from the `Value`.
#[test]
#[expect(
    clippy::zero_sized_map_values,
    reason = "upstream's maps of unit values: the key is what is read and written"
)]
fn a_map_key_reads_borrowed_from_a_value() {
    /// A struct of a map keyed by numbers.
    #[derive(Debug, Deserialize)]
    struct Keyed {
        /// The map.
        map: BTreeMap<NumericKey, ()>,
    }
    let value = json!({ "map": { "1": null } });
    let read = Keyed::deserialize(&value).unwrap();
    assert_eq!(read.map, treemap! { NumericKey(1) => () });
}

/// A newtype variant is refused from its name alone followed by its value,
/// and read from an object of one member.
#[test]
fn a_newtype_variant_reads_only_from_an_object() {
    /// An enum of one newtype variant.
    #[derive(Debug, PartialEq, Eq, Deserialize)]
    enum E {
        /// The variant.
        V(u8),
    }
    assert!(from_str::<E>(r#" "V"0 "#).is_err());
    assert_eq!(from_str::<E>(r#"{"V": 0}"#).unwrap(), E::V(0));
}

/// A `Number` deserializes into an untagged enum of an integer.
#[test]
fn a_number_deserialises_into_an_untagged_enum() {
    /// An untagged enum of an integer.
    #[derive(Debug, PartialEq, Eq, Deserialize)]
    #[serde(untagged)]
    enum E {
        /// The integer.
        N(i64),
    }
    assert_eq!(E::deserialize(Number::from(0)).unwrap(), E::N(0));
    assert_eq!(E::deserialize(&Number::from(-7)).unwrap(), E::N(-7));
}

/// A control character in a string is refused at its place, whatever
/// spaces lie around it, and the first of several at the first.
#[test]
fn a_control_character_in_a_string_is_refused_at_its_place() {
    for before in 0..16 {
        for after in 0..16 {
            let text = format!("\"{}\n{}\"", " ".repeat(before), " ".repeat(after));
            refuses_with::<String>(&[(
                &text,
                "control character (\\u0000-\\u001F) found while parsing a string at line 2 column 0",
            )]);
        }
    }
    refuses_with::<String>(&[(
        "\"\t\n\r\"",
        "control character (\\u0000-\\u001F) found while parsing a string at line 1 column 2",
    )]);
}

/// A reader that fails every read with the kind it is given.
struct Failing(io::ErrorKind);

impl io::Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(self.0, "oh no!"))
    }
}

/// A refusal is classified: data of the wrong type, syntax, the input's
/// end -- also inside every part of a string's escape, of an array and of
/// an object -- and a reader's failure.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-json's own tests hold how it classifies a fault (roadmap M3.104)"
)]
fn a_refusal_is_classified_by_its_cause() {
    assert_eq!(
        from_str::<String>("123").unwrap_err().classify(),
        Category::Data
    );
    assert_eq!(
        from_str::<String>("]").unwrap_err().classify(),
        Category::Syntax
    );
    for text in ["", "\"", "\"\\", "\"\\u", "\"\\u0", "\"\\u00", "\"\\u000"] {
        let refused = from_str::<String>(text).unwrap_err();
        assert_eq!(refused.classify(), Category::Eof, "{text:?}");
    }
    for text in ["[", "[0", "[0,"] {
        let refused = from_str::<Vec<usize>>(text).unwrap_err();
        assert_eq!(refused.classify(), Category::Eof, "{text:?}");
    }
    for text in ["{", "{\"k\"", "{\"k\":", "{\"k\":0", "{\"k\":0,"] {
        let refused = from_str::<BTreeMap<String, usize>>(text).unwrap_err();
        assert_eq!(refused.classify(), Category::Eof, "{text:?}");
    }
    let refused = from_reader::<_, String>(Failing(io::ErrorKind::NotConnected)).unwrap_err();
    assert_eq!(refused.classify(), Category::Io);
}

/// A refusal's fault is the one wording of its category, never what was
/// read: atomos's own, beside upstream's `classify`.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-json's own tests hold how it classifies a fault (roadmap M3.104)"
)]
fn a_refusal_s_fault_is_the_wording_of_its_category() {
    let faults = [
        (
            from_str::<String>("123").unwrap_err(),
            "a value is not what the document holds there",
        ),
        (
            from_str::<String>("\"").unwrap_err(),
            "it ends before it is whole",
        ),
        (from_str::<String>("]").unwrap_err(), "it is no JSON"),
        (
            from_reader::<_, String>(Failing(io::ErrorKind::NotConnected)).unwrap_err(),
            "it could not be read",
        ),
    ];
    for (refused, fault) in faults {
        assert_eq!(refused.fault(), fault, "{:?}", refused.classify());
    }
}

/// A refusal's place is the one place type of every text format
/// (CONTRIBUTING §6, rule C-REFUSALS-1): its line, its column in
/// characters as an editor counts them -- a character of several bytes is
/// one column -- and the byte offset of the character it names, from a
/// `&str`, a slice and a stream alike. A line ends as atomos-text-location's
/// `Lines` ends one: with a line feed, a carriage return and a line feed, or
/// a carriage return alone.
#[test]
fn a_refusal_names_its_line_and_its_column_in_characters() {
    let text = "[\"\u{e9}\u{1f600}\",\n \"\u{e9}\" x]";
    let expected = Location::new(2, 6, 17);
    let refusals = [
        from_str::<Value>(text).unwrap_err(),
        from_slice::<Value>(text.as_bytes()).unwrap_err(),
        from_reader::<_, Value>(text.as_bytes()).unwrap_err(),
    ];
    for refused in refusals {
        assert_eq!(
            refused.location(),
            expected,
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!((refused.line(), refused.column()), (2, 6));
        assert_eq!(
            atomos_error::said(&refused),
            "expected `,` or `]` at line 2 column 6"
        );
    }
    // A string's characters are counted alike where the string is read
    // and where it is passed over, and a refusal inside one, at the end of
    // the input, names the character read last.
    let passed = "[\"\u{e9}\", x]";
    let ended = "[\"\u{e9}";
    for (refused, expected) in [
        (
            from_reader::<_, IgnoredAny>(passed.as_bytes()).unwrap_err(),
            Location::new(1, 7, 7),
        ),
        (
            from_slice::<IgnoredAny>(passed.as_bytes()).unwrap_err(),
            Location::new(1, 7, 7),
        ),
        (
            from_reader::<_, Value>(passed.as_bytes()).unwrap_err(),
            Location::new(1, 7, 7),
        ),
        (
            from_reader::<_, Value>(ended.as_bytes()).unwrap_err(),
            Location::new(1, 3, 2),
        ),
        (
            from_slice::<Value>(ended.as_bytes()).unwrap_err(),
            Location::new(1, 3, 2),
        ),
        (
            from_reader::<_, IgnoredAny>(ended.as_bytes()).unwrap_err(),
            Location::new(1, 3, 2),
        ),
        (
            from_str::<IgnoredAny>(ended).unwrap_err(),
            Location::new(1, 3, 2),
        ),
    ] {
        assert_eq!(
            refused.location(),
            expected,
            "{}",
            atomos_error::said(&refused)
        );
    }
    let returns = "[1,\r2,\r\n3 x]";
    for refused in [
        from_str::<Value>(returns).unwrap_err(),
        from_slice::<Value>(returns.as_bytes()).unwrap_err(),
        from_reader::<_, Value>(returns.as_bytes()).unwrap_err(),
    ] {
        assert_eq!(
            refused.location(),
            Location::new(3, 3, 10),
            "{}",
            atomos_error::said(&refused)
        );
    }
    // A carriage return read last ends its line, as a line feed does.
    for ended in [
        from_str::<Value>("[1\r").unwrap_err(),
        from_slice::<Value>(b"[1\r").unwrap_err(),
        from_reader::<_, Value>(&b"[1\r"[..]).unwrap_err(),
    ] {
        assert_eq!(
            (ended.line(), ended.column()),
            (2, 0),
            "{}",
            atomos_error::said(&ended)
        );
    }
    let unplaced = atomos_json::to_string(&BTreeMap::from([(vec![1], 2)])).unwrap_err();
    assert!(
        !unplaced.location().is_known(),
        "{}",
        atomos_error::said(&unplaced)
    );
}

/// Escapes are counted as they stand in the input, whatever they decode
/// to, by every reader and where a value is passed over alike: a string's
/// `\u` escapes beyond ASCII and beyond the BMP and a character of two
/// bytes before a refusal after the string, at the string's end inside an
/// escape, and at a control character, the character read last.
#[test]
fn a_string_s_escapes_count_as_they_stand_in_the_input() {
    // Technique: example per place of a refusal. Oracle: the characters
    // and bytes of each text, counted by hand.
    for (text, expected) in [
        (
            "[\"\\u00e9\\ud83d\\ude00\u{e9}\", x]",
            Location::new(1, 25, 25),
        ),
        ("[\"\\u00e9\u{e9}\\u00", Location::new(1, 13, 13)),
        ("[\"\\u00e9\u{e9}\u{1}\"]", Location::new(1, 10, 10)),
    ] {
        for refused in [
            from_str::<Value>(text).unwrap_err(),
            from_slice::<Value>(text.as_bytes()).unwrap_err(),
            from_reader::<_, Value>(text.as_bytes()).unwrap_err(),
            from_reader::<_, IgnoredAny>(text.as_bytes()).unwrap_err(),
            from_slice::<IgnoredAny>(text.as_bytes()).unwrap_err(),
        ] {
            assert_eq!(
                refused.location(),
                expected,
                "{text}: {}",
                atomos_error::said(&refused)
            );
        }
    }
}

/// A `\u` escape takes every hexadecimal digit, in either case, at each of
/// its four places, from a slice and from a stream alike, and refuses each
/// byte beside a digit's ranges: atomos's own, beside upstream's, for the
/// literal digit table that replaced upstream's computed ones.
#[test]
fn a_unicode_escape_takes_every_hexadecimal_digit_and_no_other() {
    let text = r#""\u0123\u4567\u89ab\uCDEF\u00aF""#;
    let read: String = from_str(text).unwrap();
    assert_eq!(read, "\u{0123}\u{4567}\u{89ab}\u{cdef}\u{00af}");
    let streamed: String = from_reader(text.as_bytes()).unwrap();
    assert_eq!(streamed, read);
    for byte in ['/', ':', '@', 'G', '`', 'g', '\u{7f}'] {
        for place in 0..4 {
            let mut digits = ['0'; 4];
            digits[place] = byte;
            let digits: String = digits.iter().collect();
            let text = format!("\"\\u{digits}\"");
            let refused = from_str::<String>(&text).unwrap_err();
            assert!(
                atomos_error::said(&refused).starts_with("invalid escape"),
                "{text:?}: {}",
                atomos_error::said(&refused)
            );
            assert!(
                from_reader::<_, String>(text.as_bytes()).is_err(),
                "{text:?}"
            );
        }
    }
}

/// A refusal made an `io::Error` keeps its kind: the input's end as
/// `UnexpectedEof`, syntax and data as `InvalidData`, a reader's failure
/// as its own.
#[test]
fn a_refusal_becomes_an_io_error_of_its_kind() {
    let kind = |refused: atomos_json::Error| io::Error::from(refused).kind();
    assert_eq!(
        kind(from_str::<String>("\"\\u").unwrap_err()),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(
        kind(from_str::<String>("0").unwrap_err()),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        kind(from_str::<String>("]").unwrap_err()),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        kind(from_reader::<_, u8>(Failing(io::ErrorKind::NotConnected)).unwrap_err()),
        io::ErrorKind::NotConnected
    );
}

/// A map of `Value`s deserializes a struct through serde's own map
/// deserializer and through the map's `into_deserializer`.
#[test]
fn a_value_deserialises_through_serde_s_map_deserializer() {
    /// A struct of a struct.
    #[derive(Deserialize)]
    struct Wrapping {
        /// The inner struct.
        inner: Wrapped,
    }
    /// A struct of a string.
    #[derive(Deserialize)]
    struct Wrapped {
        /// The string.
        string: String,
    }

    let map = treemap!("inner" => json!({ "string": "Hello World" }));
    let read = Wrapping::deserialize(de::value::MapDeserializer::new(
        map.iter().map(|(key, value)| (*key, value)),
    ))
    .unwrap();
    assert_eq!(read.inner.string, "Hello World");
    let read = Wrapping::deserialize(map.into_deserializer()).unwrap();
    assert_eq!(read.inner.string, "Hello World");
}

/// A record of bytes, which its reader takes unchecked.
#[derive(Debug, PartialEq, Deserialize)]
struct Data {
    /// The bytes.
    data: ByteBuf,
}

/// `input` read as a `T` by the stream's reader and by the slice's: the
/// same value, or a refusal at the same place, which is returned.
fn placed_alike<T>(input: &[u8]) -> Result<T, Location>
where
    T: de::DeserializeOwned + PartialEq + fmt::Debug,
{
    let by_slice = from_slice::<T>(input).map_err(|refused| refused.location());
    let by_reader = from_reader::<_, T>(input).map_err(|refused| refused.location());
    assert_eq!(by_reader, by_slice, "{input:02x?}");
    by_slice
}

/// Requirement: archreview-r150 R150-9 (a), R126-10 and M3.104 -- a
/// string read as bytes is not checked, so it may hold a line's end, a
/// line feed or a carriage return and a line feed, after bytes beyond
/// ASCII; the stream counts the bytes that continue a character on the
/// line they stand on, so that a refusal after such a string, or in it,
/// stands where the slice's reader puts it, and the count never passes
/// below nought, which stopped the program (`iter.rs`, "attempt to
/// subtract with overflow"). Technique: known answers, the eight inputs of
/// archreview-r150's strand Q2 (3a) that stopped it, in a string, an
/// object's member and an array, and the two it counted at a wrong column;
/// a refusal inside the string after its line's end, and an escape that
/// reads one (the property's first find, `a9 5c 0a`). Oracle: the places
/// counted by hand, the characters of the second line. Escape: ESC-81.
#[test]
fn a_byte_string_s_line_ends_start_the_stream_s_count_of_its_line_again() {
    let strings: [(&[u8], Location); 7] = [
        (b"\"\x80\x80\x80\n\"x", Location::new(2, 2, 6)),
        (b"\"\xc3\xa9\xc3\xa9\xc3\xa9\n\"x", Location::new(2, 2, 9)),
        (
            b"\"\x80\x80\x80\x80\x80\\u00e9\n\"x",
            Location::new(2, 2, 14),
        ),
        (
            b"\"\xc3\xa9\xc3\xa9\\ud800\xc3\xa9\n\"x",
            Location::new(2, 2, 15),
        ),
        (b"\"\x80\x80\x80\x80\\u00e9\r\n\"x", Location::new(2, 2, 14)),
        (b"\"\x80\n\"x", Location::new(2, 2, 4)),
        (b"\"\x80\x80\n\"x", Location::new(2, 2, 5)),
    ];
    for (input, place) in strings {
        assert_eq!(placed_alike::<ByteBuf>(input), Err(place), "{input:02x?}");
    }
    let members: [(&[u8], Location); 2] = [
        (
            b"{\"data\":\"\x80\x80\x80\x80\n\"}x",
            Location::new(2, 3, 16),
        ),
        (
            b"{\"data\":\"\xe2\x82\xac\xe2\x82\xac\n\"},",
            Location::new(2, 3, 18),
        ),
    ];
    for (input, place) in members {
        assert_eq!(placed_alike::<Data>(input), Err(place), "{input:02x?}");
    }
    assert_eq!(
        placed_alike::<Vec<ByteBuf>>(b"[\"\x80\x80\x80\x80\n\"]x"),
        Err(Location::new(2, 3, 9))
    );
    // Refused in the string, at the input's end after its line's end: the
    // character read last, its first byte.
    assert_eq!(
        placed_alike::<ByteBuf>(b"\"\x80\x80\n\x80\xc3\xa9"),
        Err(Location::new(2, 1, 5))
    );
    // An escape that reads a line's end, where a character of it was
    // awaited or after a lone surrogate, in a string read as bytes or as
    // text: refused at the line's start, or at the byte of the next line
    // that ends a `\u` escape's four, or read on.
    let escapes: [(&[u8], Location); 3] = [
        (b"\"\x80\x80\\\nx\"", Location::new(2, 0, 5)),
        (b"\"\x80\\u00\n\"", Location::new(2, 1, 7)),
        (b"\"\x80\\ud800\n\"x", Location::new(2, 2, 10)),
    ];
    for (input, place) in escapes {
        assert_eq!(placed_alike::<ByteBuf>(input), Err(place), "{input:02x?}");
    }
    assert_eq!(
        placed_alike::<String>(b"\"\xc3\xa9\\\nx\""),
        Err(Location::new(2, 0, 5))
    );
    // Read whole, the string holds its line's end.
    assert_eq!(
        placed_alike::<ByteBuf>(b"\"\xc3\xa9\r\n\xc3\xa9\""),
        Ok(ByteBuf(b"\xc3\xa9\r\n\xc3\xa9".to_vec()))
    );
}

/// Whether a `\u` escape of `input` has a byte beyond ASCII among the four
/// that should be its digits: the stream counts such a character's bytes
/// each a column where it refuses the escape after the four, the slice one
/// (upstream's way, before this block too; its report defers it).
fn hex_digits_beyond_ascii(input: &[u8]) -> bool {
    input.windows(2).enumerate().any(|(at, pair)| {
        pair == b"\\u"
            && input
                .iter()
                .skip(at + 2)
                .take(4)
                .any(|byte| !byte.is_ascii())
    })
}

/// The bytes a string read as bytes is made of in the property below:
/// line ends, a character of two and of three bytes, a byte that continues
/// one, an escape's parts and the string's end.
const STRING_BYTES: [u8; 15] = [
    b'a', b'\n', b'\r', 0xc3, 0xa9, 0xe2, 0x82, 0xac, 0x80, b'\\', b'u', b'0', b'e', b'"', b' ',
];

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: archreview-r150 R150-9 (a) and M3.104 -- whatever a
    /// string read as bytes holds, the stream reads it as the slice does,
    /// never stopping: the same bytes, or a refusal of the same kind, and
    /// where the input is UTF-8 at the same place, but for a `\u` escape
    /// whose digits hold a character ([`hex_digits_beyond_ascii`]).
    /// Technique: generated strings of line ends, characters of two and
    /// three bytes, stray bytes that continue one, escapes and a string's
    /// end, in an array and followed by more. Oracle: the slice's reader,
    /// which places a refusal from the slice itself, not from a count kept
    /// as it reads. Escape: ESC-81.
    #[test]
    fn any_byte_string_is_read_and_placed_by_the_stream_as_by_the_slice(
        inside in prop::collection::vec(prop::sample::select(STRING_BYTES.to_vec()), 0..24),
        after in prop::sample::select(vec![&b"\"]"[..], b"\"] x", b"\",\"\xc3\xa9\n\"]", b""]),
    ) {
        let input = [&b"[\""[..], &inside, after].concat();
        let by_slice = from_slice::<Vec<ByteBuf>>(&input);
        let by_reader = from_reader::<_, Vec<ByteBuf>>(&input[..]);
        match (&by_slice, &by_reader) {
            (Ok(slice), Ok(reader)) => prop_assert_eq!(slice, reader),
            (Err(slice), Err(reader)) => {
                prop_assert_eq!(slice.fault(), reader.fault());
                if std::str::from_utf8(&input).is_ok() && !hex_digits_beyond_ascii(&input) {
                    prop_assert_eq!(slice.location(), reader.location());
                }
            }
            _ => prop_assert!(false, "{by_slice:?} / {by_reader:?}"),
        }
    }
}
