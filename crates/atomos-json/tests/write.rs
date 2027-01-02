// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the writer writes: every kind of value serde hands a serializer,
//! written compactly and indented, directly and by way of a `Value`, as
//! exactly the text JSON's grammar (RFC 8259) and `serde_json` 1.0.158 give
//! it; a map's keys written as strings or refused; floats written as the
//! shortest text that reads back as the same float; and a `Value` shown by
//! `Display` as the writer writes it.
//!
//! Ported from `serde_json` 1.0.158's `tests/test.rs`, each upstream test one
//! test here named for what it holds; `ATTRIBUTION.md` lists which. Tests
//! upstream wrote with `serde_bytes` write their bytes through serde's own
//! `serialize_bytes` instead. Technique: example-based tests at each kind's
//! boundaries -- the extreme integers, the floats nearest the limits, every
//! escaped character, empty and nested collections. Oracle: the texts
//! upstream's tests assert, which RFC 8259 and the shortest round-trip
//! float text define.

mod common;

use std::collections::BTreeMap;
use std::fmt;

use atomos_json::{Value, json, to_string, to_string_pretty, to_value, to_vec};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Serialize, Serializer};

use common::{
    Animal, encodes_as, json_str, pretty_encodes_as, pretty_str, pretty_str_impl, reads_as,
    refuses_with, treemap,
};

/// Writing the unit gives `null`, compact and indented.
#[test]
fn the_unit_is_written_as_null() {
    let cases = &[((), "null")];
    encodes_as(cases);
    pretty_encodes_as(cases);
}

/// Writing an unsigned integer gives its decimal digits, up to `u64::MAX`.
#[test]
fn an_unsigned_integer_is_written_as_its_digits() {
    let largest = u64::MAX.to_string();
    let cases = &[(3_u64, "3"), (u64::MAX, largest.as_str())];
    encodes_as(cases);
    pretty_encodes_as(cases);
}

/// Writing a signed integer gives its sign and digits, down to `i64::MIN`.
#[test]
fn a_signed_integer_is_written_with_its_sign() {
    let least = i64::MIN.to_string();
    let cases = &[
        (3_i64, "3"),
        (-2_i64, "-2"),
        (-1234_i64, "-1234"),
        (i64::MIN, least.as_str()),
    ];
    encodes_as(cases);
    pretty_encodes_as(cases);
}

/// Writing a float gives the shortest text that reads back as it, with a
/// fraction or an exponent so that it reads as a float again.
#[test]
fn a_float_is_written_as_its_shortest_round_trip_text() {
    let cases = &[
        (3.0, "3.0"),
        (3.1, "3.1"),
        (-1.5, "-1.5"),
        (0.5, "0.5"),
        (f64::MIN, "-1.7976931348623157e+308"),
        (f64::MAX, "1.7976931348623157e+308"),
        (f64::EPSILON, "2.220446049250313e-16"),
    ];
    encodes_as(cases);
    pretty_encodes_as(cases);
}

/// Converting a NaN or an infinity of either width and sign to a `Value`
/// is refused at its place with the writer's own error, where `serde_json`
/// makes it `null`, which reads back as no number: `to_value` and the
/// writer say the same of every value. `json!` alone, which has no way to
/// say an error but to end the program, makes it `null` as `serde_json`
/// does (ATTRIBUTION.md). Verifies: REQ-FORMAT-311. Technique: partition
/// (each kind of float that is not finite, each kind of compound around
/// it, and `json!`'s own path), round trip. Oracle: the writer's refusal
/// of the same value, RFC 8259 section 6.
#[test]
fn a_float_that_is_not_finite_is_refused_as_a_value_at_its_place() {
    use erased::Either as _;

    #[derive(Serialize)]
    struct Reading {
        ratio: f64,
    }
    #[derive(Serialize)]
    enum Measured {
        Alone(f32),
        Pair(f64, f64),
        Named { ratio: f64 },
    }
    for (refusals, said) in [
        (
            f64::NAN.copysign(-1.0).refusals(),
            "NaN is no number JSON writes (RFC 8259 6), at the value itself",
        ),
        (
            f32::INFINITY.refusals(),
            "infinity is no number JSON writes (RFC 8259 6), at the value itself",
        ),
        (
            f64::NEG_INFINITY.refusals(),
            "negative infinity is no number JSON writes (RFC 8259 6), at the value itself",
        ),
        (
            vec![1.5, f64::NAN].refusals(),
            "NaN is no number JSON writes (RFC 8259 6), at /1",
        ),
        (
            vec![Reading {
                ratio: f64::INFINITY,
            }]
            .refusals(),
            "infinity is no number JSON writes (RFC 8259 6), at /0/ratio",
        ),
        (
            treemap!("a secret key" => f64::NAN).refusals(),
            "NaN is no number JSON writes (RFC 8259 6), at /(a member of a map)",
        ),
        (
            Measured::Alone(f32::NAN).refusals(),
            "NaN is no number JSON writes (RFC 8259 6), at /Alone",
        ),
        (
            Measured::Pair(1.0, f64::NEG_INFINITY).refusals(),
            "negative infinity is no number JSON writes (RFC 8259 6), at /Pair/1",
        ),
        (
            Measured::Named { ratio: f64::NAN }.refusals(),
            "NaN is no number JSON writes (RFC 8259 6), at /Named/ratio",
        ),
    ] {
        assert_eq!(refusals, [said, said], "to_value and to_string");
    }
    // The round trip a `null` broke: made a value, written, read back.
    let refused = to_value(Reading { ratio: f64::NAN })
        .and_then(|value| to_string(&value))
        .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "NaN is no number JSON writes (RFC 8259 6), at /ratio"
    );
    assert_eq!(
        refused.fault(),
        "a value is not what the document holds there"
    );
    // `json!`'s own path: `null`, as `serde_json` makes it.
    let made = json!({ "ratio": f64::NAN, "all": [f32::INFINITY] });
    assert_eq!(to_string(&made).unwrap(), r#"{"all":[null],"ratio":null}"#);
}

/// What `to_value` and `to_string` refuse a value for, said.
mod erased {
    use serde::Serialize;

    /// A value either way of making JSON takes.
    pub(crate) trait Either {
        /// The words `to_value`'s refusal and `to_string`'s say, or
        /// `"made"` and `"written"` where they take it.
        fn refusals(&self) -> [String; 2];
    }

    impl<T: Serialize> Either for T {
        fn refusals(&self) -> [String; 2] {
            [
                atomos_json::to_value(self).map_or_else(
                    |refused| atomos_error::said(&refused),
                    |_| "made".to_owned(),
                ),
                atomos_json::to_string(self).map_or_else(
                    |refused| atomos_error::said(&refused),
                    |_| "written".to_owned(),
                ),
            ]
        }
    }
}

/// Writing a string gives it between quotation marks.
#[test]
fn a_string_is_written_between_quotation_marks() {
    let cases = &[("", "\"\""), ("foo", "\"foo\"")];
    encodes_as(cases);
    pretty_encodes_as(cases);
}

/// Every ASCII character is written as `serde_json` writes it -- each one
/// JSON escapes by its short escape or by `\u` and four hexadecimal
/// digits, which the writer takes from its tables at twice and at six
/// times the character's value -- alone, between letters, and in a run of
/// escapes, which the writer takes without scanning again, compact, bytes
/// and indented.
#[test]
fn every_ascii_character_is_written_as_serde_json_writes_it() {
    // Technique: exhaustive over ASCII. Oracle: the unchanged
    // `serde_json` 1.0.158.
    let all: String = (0_u8..0x80).map(char::from).collect();
    let mut strings: Vec<String> = (0_u8..0x80)
        .map(|byte| format!("a{}b", char::from(byte)))
        .collect();
    strings.push(all.clone());
    strings.push(all.chars().rev().collect());
    strings.push("\"\\".repeat(9));
    for string in &strings {
        assert_eq!(
            to_string(string).unwrap(),
            serde_json::to_string(string).unwrap()
        );
        assert_eq!(to_vec(string).unwrap(), serde_json::to_vec(string).unwrap());
        assert_eq!(
            to_string_pretty(&[string]).unwrap(),
            serde_json::to_string_pretty(&[string]).unwrap()
        );
        assert_eq!(
            Value::String(string.clone()).to_string(),
            serde_json::to_string(string).unwrap()
        );
    }
}

/// Writing a boolean gives `true` or `false`.
#[test]
fn a_boolean_is_written_as_its_literal() {
    let cases = &[(true, "true"), (false, "false")];
    encodes_as(cases);
    pretty_encodes_as(cases);
}

/// Writing a character gives a string of it, each character JSON escapes
/// written by its short escape or its `\u` escape in lower case, and the
/// solidus and a letter beyond ASCII as themselves.
#[test]
fn a_character_is_written_as_a_string_escaped_where_json_asks() {
    let cases = &[
        ('n', "\"n\""),
        ('"', "\"\\\"\""),
        ('\\', "\"\\\\\""),
        ('/', "\"/\""),
        ('\x08', "\"\\b\""),
        ('\x0C', "\"\\f\""),
        ('\n', "\"\\n\""),
        ('\r', "\"\\r\""),
        ('\t', "\"\\t\""),
        ('\x0B', "\"\\u000b\""),
        ('\u{3A3}', "\"\u{3A3}\""),
    ];
    encodes_as(cases);
    pretty_encodes_as(cases);
}

/// Writing a sequence gives its elements in brackets, compactly without
/// spaces, indented one element a line two spaces deeper a level, an empty
/// one as `[]` either way.
#[test]
fn a_sequence_is_written_in_brackets_compact_and_indented() {
    encodes_as(&[
        (vec![], "[]"),
        (vec![true], "[true]"),
        (vec![true, false], "[true,false]"),
    ]);
    encodes_as(&[
        (vec![vec![], vec![], vec![]], "[[],[],[]]"),
        (vec![vec![1, 2, 3], vec![], vec![]], "[[1,2,3],[],[]]"),
        (vec![vec![], vec![1, 2, 3], vec![]], "[[],[1,2,3],[]]"),
        (vec![vec![], vec![], vec![1, 2, 3]], "[[],[],[1,2,3]]"),
    ]);
    pretty_encodes_as(&[
        (vec![vec![], vec![], vec![]], pretty_str!([[], [], []])),
        (
            vec![vec![1, 2, 3], vec![], vec![]],
            pretty_str!([[1, 2, 3], [], []]),
        ),
        (
            vec![vec![], vec![1, 2, 3], vec![]],
            pretty_str!([[], [1, 2, 3], []]),
        ),
        (
            vec![vec![], vec![], vec![1, 2, 3]],
            pretty_str!([[], [], [1, 2, 3]]),
        ),
    ]);
    pretty_encodes_as(&[
        (vec![], "[]"),
        (vec![true], pretty_str!([true])),
        (vec![true, false], pretty_str!([true, false])),
    ]);

    let mixed = json!([false, null, ["foo\nbar", 3.5]]);
    encodes_as(&[(mixed.clone(), json_str!([false, null, ["foo\nbar", 3.5]]))]);
    pretty_encodes_as(&[(mixed, pretty_str!([false, null, ["foo\nbar", 3.5]]))]);
}

/// Writing a map gives its members in braces in the map's order, a key and
/// its value parted by a colon, compactly without spaces and indented a
/// member a line; an empty map as `{}` either way.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "upstream's one test of maps, its texts written out in full"
)]
fn a_map_is_written_in_braces_compact_and_indented() {
    encodes_as(&[
        (treemap!(), "{}"),
        (treemap!("a".to_owned() => true), "{\"a\":true}"),
        (
            treemap!(
                "a".to_owned() => true,
                "b".to_owned() => false,
            ),
            "{\"a\":true,\"b\":false}",
        ),
    ]);

    encodes_as(&[
        (
            treemap![
                "a".to_owned() => treemap![],
                "b".to_owned() => treemap![],
                "c".to_owned() => treemap![],
            ],
            "{\"a\":{},\"b\":{},\"c\":{}}",
        ),
        (
            treemap![
                "a".to_owned() => treemap![
                    "a".to_owned() => treemap!["a" => vec![1,2,3]],
                    "b".to_owned() => treemap![],
                    "c".to_owned() => treemap![],
                ],
                "b".to_owned() => treemap![],
                "c".to_owned() => treemap![],
            ],
            "{\"a\":{\"a\":{\"a\":[1,2,3]},\"b\":{},\"c\":{}},\"b\":{},\"c\":{}}",
        ),
        (
            treemap![
                "a".to_owned() => treemap![],
                "b".to_owned() => treemap![
                    "a".to_owned() => treemap!["a" => vec![1,2,3]],
                    "b".to_owned() => treemap![],
                    "c".to_owned() => treemap![],
                ],
                "c".to_owned() => treemap![],
            ],
            "{\"a\":{},\"b\":{\"a\":{\"a\":[1,2,3]},\"b\":{},\"c\":{}},\"c\":{}}",
        ),
        (
            treemap![
                "a".to_owned() => treemap![],
                "b".to_owned() => treemap![],
                "c".to_owned() => treemap![
                    "a".to_owned() => treemap!["a" => vec![1,2,3]],
                    "b".to_owned() => treemap![],
                    "c".to_owned() => treemap![],
                ],
            ],
            "{\"a\":{},\"b\":{},\"c\":{\"a\":{\"a\":[1,2,3]},\"b\":{},\"c\":{}}}",
        ),
    ]);

    encodes_as(&[(treemap!['c' => ()], "{\"c\":null}")]);

    pretty_encodes_as(&[
        (
            treemap![
                "a".to_owned() => treemap![],
                "b".to_owned() => treemap![],
                "c".to_owned() => treemap![],
            ],
            pretty_str!({
                "a": {},
                "b": {},
                "c": {}
            }),
        ),
        (
            treemap![
                "a".to_owned() => treemap![
                    "a".to_owned() => treemap!["a" => vec![1,2,3]],
                    "b".to_owned() => treemap![],
                    "c".to_owned() => treemap![],
                ],
                "b".to_owned() => treemap![],
                "c".to_owned() => treemap![],
            ],
            pretty_str!({
                "a": {
                    "a": {
                        "a": [
                            1,
                            2,
                            3
                        ]
                    },
                    "b": {},
                    "c": {}
                },
                "b": {},
                "c": {}
            }),
        ),
        (
            treemap![
                "a".to_owned() => treemap![],
                "b".to_owned() => treemap![
                    "a".to_owned() => treemap!["a" => vec![1,2,3]],
                    "b".to_owned() => treemap![],
                    "c".to_owned() => treemap![],
                ],
                "c".to_owned() => treemap![],
            ],
            pretty_str!({
                "a": {},
                "b": {
                    "a": {
                        "a": [
                            1,
                            2,
                            3
                        ]
                    },
                    "b": {},
                    "c": {}
                },
                "c": {}
            }),
        ),
        (
            treemap![
                "a".to_owned() => treemap![],
                "b".to_owned() => treemap![],
                "c".to_owned() => treemap![
                    "a".to_owned() => treemap!["a" => vec![1,2,3]],
                    "b".to_owned() => treemap![],
                    "c".to_owned() => treemap![],
                ],
            ],
            pretty_str!({
                "a": {},
                "b": {},
                "c": {
                    "a": {
                        "a": [
                            1,
                            2,
                            3
                        ]
                    },
                    "b": {},
                    "c": {}
                }
            }),
        ),
    ]);

    pretty_encodes_as(&[
        (treemap!(), "{}"),
        (
            treemap!("a".to_owned() => true),
            pretty_str!({
                "a": true
            }),
        ),
        (
            treemap!(
                "a".to_owned() => true,
                "b".to_owned() => false,
            ),
            pretty_str!( {
                "a": true,
                "b": false
            }),
        ),
    ]);

    let complex = json!({
        "b": [
            {"c": "\x0c\x1f\r"},
            {"d": ""}
        ]
    });
    encodes_as(&[(
        complex.clone(),
        json_str!({
            "b": [
                {
                    "c": (r#""\f\u001f\r""#)
                },
                {
                    "d": ""
                }
            ]
        }),
    )]);
    pretty_encodes_as(&[(
        complex,
        pretty_str!({
            "b": [
                {
                    "c": (r#""\f\u001f\r""#)
                },
                {
                    "d": ""
                }
            ]
        }),
    )]);
}

/// Writing a tuple gives an array of its elements, nested tuples nested
/// arrays.
#[test]
fn a_tuple_is_written_as_an_array() {
    encodes_as(&[((5,), "[5]")]);
    pretty_encodes_as(&[((5,), pretty_str!([5]))]);
    encodes_as(&[((5, (6, "abc")), "[5,[6,\"abc\"]]")]);
    pretty_encodes_as(&[((5, (6, "abc")), pretty_str!([5, [6, "abc"]]))]);
}

/// Writing an enum gives a unit variant as its name and any other as an
/// object of one member, its name, whose value is the variant's contents.
#[test]
fn an_enum_variant_is_written_as_its_name_or_a_member_named_so() {
    encodes_as(&[
        (Animal::Dog, "\"Dog\""),
        (
            Animal::Frog("Henry".to_owned(), vec![]),
            "{\"Frog\":[\"Henry\",[]]}",
        ),
        (
            Animal::Frog("Henry".to_owned(), vec![349]),
            "{\"Frog\":[\"Henry\",[349]]}",
        ),
        (
            Animal::Frog("Henry".to_owned(), vec![349, 102]),
            "{\"Frog\":[\"Henry\",[349,102]]}",
        ),
        (
            Animal::Cat {
                age: 5,
                name: "Kate".to_owned(),
            },
            "{\"Cat\":{\"age\":5,\"name\":\"Kate\"}}",
        ),
        (
            Animal::AntHive(vec!["Bob".to_owned(), "Stuart".to_owned()]),
            "{\"AntHive\":[\"Bob\",\"Stuart\"]}",
        ),
    ]);

    pretty_encodes_as(&[
        (Animal::Dog, "\"Dog\""),
        (
            Animal::Frog("Henry".to_owned(), vec![]),
            pretty_str!({
                "Frog": [
                    "Henry",
                    []
                ]
            }),
        ),
        (
            Animal::Frog("Henry".to_owned(), vec![349]),
            pretty_str!({
                "Frog": [
                    "Henry",
                    [
                        349
                    ]
                ]
            }),
        ),
        (
            Animal::Frog("Henry".to_owned(), vec![349, 102]),
            pretty_str!({
                "Frog": [
                    "Henry",
                    [
                      349,
                      102
                    ]
                ]
            }),
        ),
    ]);
}

/// Writing an option gives `null` for none and its contents for some.
#[test]
fn an_option_is_written_as_null_or_its_contents() {
    encodes_as(&[(None, "null"), (Some("jodhpurs"), "\"jodhpurs\"")]);
    encodes_as(&[
        (None, "null"),
        (Some(vec!["foo", "bar"]), "[\"foo\",\"bar\"]"),
    ]);
    pretty_encodes_as(&[(None, "null"), (Some("jodhpurs"), "\"jodhpurs\"")]);
    pretty_encodes_as(&[
        (None, "null"),
        (Some(vec!["foo", "bar"]), pretty_str!(["foo", "bar"])),
    ]);
}

/// Writing a newtype struct gives its one field, also where the field's
/// `Value` is inside another map.
#[test]
fn a_newtype_struct_is_written_as_its_field() {
    /// A newtype around a map.
    #[derive(Debug, PartialEq, Serialize)]
    struct Newtype(BTreeMap<String, i32>);

    let inner = Newtype(treemap!(String::from("inner") => 123));
    let outer = treemap!(String::from("outer") => to_value(&inner).unwrap());
    encodes_as(&[(inner, r#"{"inner":123}"#)]);
    encodes_as(&[(outer, r#"{"outer":{"inner":123}}"#)]);
}

/// A sequence whose length is not said beforehand.
#[derive(Debug, Clone, PartialEq)]
struct Unsized<T>(Vec<T>);

impl<T: Serialize> Serialize for Unsized<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(None)?;
        for element in &self.0 {
            sequence.serialize_element(element)?;
        }
        sequence.end()
    }
}

/// A map whose length is not said beforehand.
#[derive(Debug, Clone, PartialEq)]
struct UnsizedMap<K, V>(BTreeMap<K, V>);

impl<K: Serialize + Ord, V: Serialize> Serialize for UnsizedMap<K, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        for (key, value) in &self.0 {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

/// Writing a sequence that does not say its length gives the same text as
/// one that does, empty ones nested.
#[test]
fn a_sequence_without_its_length_is_written_alike() {
    let nested: Unsized<Unsized<u32>> = Unsized(vec![Unsized(Vec::new()), Unsized(Vec::new())]);
    encodes_as(&[(nested.clone(), "[[],[]]")]);
    assert_eq!(to_string_pretty(&nested).unwrap(), pretty_str!([[], []]));
}

/// Writing a map that does not say its length gives the same text as one
/// that does, empty ones nested.
#[test]
fn a_map_without_its_length_is_written_alike() {
    let nested: UnsizedMap<_, UnsizedMap<u32, u32>> = UnsizedMap(treemap!(
        "a" => UnsizedMap(BTreeMap::new()),
        "b" => UnsizedMap(BTreeMap::new()),
    ));
    encodes_as(&[(nested.clone(), "{\"a\":{},\"b\":{}}")]);
    assert_eq!(
        to_string_pretty(&nested).unwrap(),
        pretty_str!({
            "a": {},
            "b": {}
        })
    );
}

/// Writing a map whose keys are options is refused: a key must be a
/// string.
#[test]
fn a_map_keyed_by_an_option_is_refused() {
    let map = treemap!(
        Some("a") => 2,
        Some("b") => 4,
        None => 6,
    );
    assert_eq!(
        to_vec(&map).unwrap_err().to_string(),
        "key must be a string"
    );
}

/// Bytes, as serde's `serialize_bytes` hands them (what upstream wrote
/// with `serde_bytes`).
struct Bytes<'a>(&'a [u8]);

impl Serialize for Bytes<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0)
    }
}

/// Writing bytes gives an array of their numbers, empty or not.
#[test]
fn bytes_are_written_as_an_array_of_numbers() {
    assert_eq!(to_string(&Bytes(&[])).unwrap(), "[]");
    assert_eq!(to_string(&Bytes(&[1, 2, 3])).unwrap(), "[1,2,3]");
    assert_eq!(
        to_string_pretty(&Bytes(&[1, 2])).unwrap(),
        pretty_str!([1, 2])
    );
    assert_eq!(to_value(Bytes(&[7])).unwrap(), json!([7]));
}

/// A map keyed by integers is written with each key a string of its
/// digits, and read back; a key that is no number in quotes is refused, a
/// space inside the quotes too.
#[test]
#[expect(
    clippy::zero_sized_map_values,
    reason = "upstream's maps of unit values: the key is what is read and written"
)]
fn an_integer_key_is_written_and_read_as_a_string_of_its_digits() {
    let map = treemap!(
        1 => 2,
        -1 => 6,
    );
    let text = r#"{"-1":6,"1":2}"#;
    encodes_as(&[(&map, text)]);
    reads_as(vec![(text, map)]);

    refuses_with::<BTreeMap<i32, ()>>(&[
        (
            r#"{"x":null}"#,
            "invalid value: expected key to be a number in quotes at line 1 column 2",
        ),
        (
            r#"{" 123":null}"#,
            "invalid value: expected key to be a number in quotes at line 1 column 2",
        ),
        (r#"{"123 ":null}"#, "expected `\"` at line 1 column 6"),
    ]);

    for key in [" 123", "123 "] {
        let refused = atomos_json::from_value::<BTreeMap<i32, ()>>(json!({ key: null }));
        assert_eq!(
            refused.unwrap_err().to_string(),
            "invalid value: expected key to be a number in quotes",
        );
    }
}

/// A map keyed by a 128-bit integer beyond 64 bits is written with the key
/// its digits, and read back.
#[test]
#[expect(
    clippy::zero_sized_map_values,
    reason = "upstream's maps of unit values: the key is what is read and written"
)]
fn a_128_bit_integer_key_is_written_and_read_whole() {
    let map = treemap! {
        100_000_000_000_000_000_000_000_000_000_000_000_000_u128 => (),
    };
    let text = r#"{"100000000000000000000000000000000000000":null}"#;
    assert_eq!(to_string(&map).unwrap(), text);
    assert_eq!(
        atomos_json::from_str::<BTreeMap<u128, ()>>(text).unwrap(),
        map
    );
}

/// A key that writes itself as an `f32`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Float;

impl Serialize for Float {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f32(1.23)
    }
}

impl<'de> Deserialize<'de> for Float {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        f32::deserialize(deserializer).map(|_| Float)
    }
}

/// A map keyed by a float is written with the key a string of its shortest
/// text, and read back; a key that is no number is refused.
#[test]
#[expect(
    clippy::zero_sized_map_values,
    reason = "upstream's maps of unit values: the key is what is read and written"
)]
fn a_float_key_is_written_and_read_as_a_string_of_its_text() {
    let map = treemap!(Float => "x".to_owned());
    let text = r#"{"1.23":"x"}"#;
    encodes_as(&[(&map, text)]);
    reads_as(vec![(text, map)]);
    refuses_with::<BTreeMap<Float, ()>>(&[(
        r#"{"x": null}"#,
        "invalid value: expected key to be a number in quotes at line 1 column 2",
    )]);
}

/// A key that writes itself as the `f32` of its bits.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct F32Bits(u32);

impl Serialize for F32Bits {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f32(f32::from_bits(self.0))
    }
}

/// A key that writes itself as the `f64` of its bits.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct F64Bits(u64);

impl Serialize for F64Bits {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f64(f64::from_bits(self.0))
    }
}

/// A map keyed by an `f32` that is not finite is refused, written and
/// converted.
#[test]
fn an_f32_key_that_is_not_finite_is_refused() {
    for float in [f32::INFINITY, f32::NEG_INFINITY, f32::NAN] {
        let map = treemap!(F32Bits(float.to_bits()) => "x".to_owned());
        assert_eq!(
            to_string(&map).unwrap_err().to_string(),
            "float key must be finite (got NaN or +/-inf)"
        );
        assert!(to_value(map).is_err());
    }
}

/// A map keyed by an `f64` that is not finite is refused, written and
/// converted.
#[test]
fn an_f64_key_that_is_not_finite_is_refused() {
    for float in [f64::INFINITY, f64::NEG_INFINITY, f64::NAN] {
        let map = treemap!(F64Bits(float.to_bits()) => "x".to_owned());
        assert_eq!(
            to_string(&map).unwrap_err().to_string(),
            "float key must be finite (got NaN or +/-inf)"
        );
        assert!(to_value(map).is_err());
    }
}

/// A map keyed by booleans is written with each key `"true"` or `"false"`,
/// and read back.
#[test]
fn a_boolean_key_is_written_and_read_as_a_string() {
    let map = treemap!(false => 0, true => 1);
    let text = r#"{"false":0,"true":1}"#;
    encodes_as(&[(&map, text)]);
    reads_as(vec![(text, map)]);
}

/// A map keyed by unit variants or by newtypes of strings is written with
/// each key the string it stands for, and read back.
#[test]
#[expect(
    clippy::items_after_statements,
    reason = "each type is declared beside the cases that use it, as upstream does"
)]
fn a_key_that_is_a_string_in_effect_is_written_as_one() {
    /// Unit variants.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
    enum Enum {
        /// The first.
        One,
        /// The second.
        Two,
    }
    let map = treemap! {
        Enum::One => 1,
        Enum::Two => 2,
    };
    let text = r#"{"One":1,"Two":2}"#;
    encodes_as(&[(&map, text)]);
    reads_as(vec![(text, map)]);

    /// A newtype of a string.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
    struct Wrapper(String);
    let map = treemap! {
        Wrapper("zero".to_owned()) => 0,
        Wrapper("one".to_owned()) => 1,
    };
    let text = r#"{"one":1,"zero":0}"#;
    encodes_as(&[(&map, text)]);
    reads_as(vec![(text, map)]);
}

/// A 128-bit integer is written as its digits and read back at both of its
/// extremes; one beyond either is refused as out of range.
#[test]
fn a_128_bit_integer_is_written_and_read_to_its_extremes() {
    for integer in [i128::MIN, -1, 0, 1, i128::MAX] {
        let text = integer.to_string();
        assert_eq!(to_string(&integer).unwrap(), text);
        assert_eq!(atomos_json::from_str::<i128>(&text).unwrap(), integer);
    }
    for integer in [0, 1, u128::MAX] {
        let text = integer.to_string();
        assert_eq!(to_string(&integer).unwrap(), text);
        assert_eq!(atomos_json::from_str::<u128>(&text).unwrap(), integer);
    }
    refuses_with::<i128>(&[
        (
            "-170141183460469231731687303715884105729",
            "number out of range at line 1 column 40",
        ),
        (
            "170141183460469231731687303715884105728",
            "number out of range at line 1 column 39",
        ),
    ]);
    refuses_with::<u128>(&[
        ("-1", "number out of range at line 1 column 1"),
        (
            "340282366920938463463374607431768211456",
            "number out of range at line 1 column 39",
        ),
    ]);
}

/// A 128-bit integer within 64 bits converts to a `Value` of its digits;
/// one beyond is refused, a `Number` holding 64 bits.
#[test]
fn a_128_bit_integer_converts_to_a_value_within_64_bits() {
    for integer in [i128::from(i64::MIN), i128::from(u64::MAX)] {
        assert_eq!(to_value(integer).unwrap().to_string(), integer.to_string());
    }
    for integer in [0, u128::from(u64::MAX)] {
        assert_eq!(to_value(integer).unwrap().to_string(), integer.to_string());
    }
    let refused = to_value(u128::from(u64::MAX) + 1).unwrap_err();
    assert_eq!(refused.to_string(), "number out of range");
    let refused = to_value(i128::from(i64::MIN) - 1).unwrap_err();
    assert_eq!(refused.to_string(), "number out of range");
}

/// Floats an older reader did not read back exactly are written and read
/// back as the same float.
#[test]
#[expect(
    clippy::unreadable_literal,
    clippy::large_digit_groups,
    reason = "the floats are upstream's samples, digit for digit"
)]
fn a_float_written_reads_back_as_the_same_float() {
    for float in [
        51.24817837550540_4_f64,
        -93.3113703768803_3,
        -36.5739948427534_36,
        52.31400820410624_4,
        97.4536532003468_5,
        2.0030397744267762e-253,
        7.101215824554616e260,
        1.769268377902049e74,
        -1.6727517818542075e58,
        3.9287532173373315e299,
    ] {
        let text = to_string(&float).unwrap();
        let read: f64 = atomos_json::from_str(&text).unwrap();
        assert_eq!(read.to_bits(), float.to_bits(), "{text}");
    }
}

/// An `f32` that reads one unit in the last place off by way of an `f64`
/// is written and read back as itself.
#[test]
fn an_f32_written_reads_back_as_the_same_f32() {
    let float = 7.038_531e-26_f32;
    let text = to_string(&float).unwrap();
    let read: f32 = atomos_json::from_str(&text).unwrap();
    assert_eq!(read.to_bits(), float.to_bits());
}

/// A map keyed by a character converts to an object keyed by the string of
/// it.
#[test]
fn a_character_key_converts_to_a_string_key() {
    let value = json!(treemap!('c' => ()));
    assert_eq!(value.get("c"), Some(&Value::Null));
}

/// A writer of text that refuses every write.
struct Refusing;

impl fmt::Write for Refusing {
    fn write_str(&mut self, _: &str) -> fmt::Result {
        Err(fmt::Error)
    }
}

/// `Display` shows a value as `to_string` writes it and `{:#}` as
/// `to_string_pretty` does, for strings around the size of its buffer; a
/// refused write is a failure of the format.
#[test]
fn display_shows_a_value_as_the_writer_writes_it() {
    for length in [0, 1, 63, 64, 127, 128, 129, 255, 256, 1000] {
        let value = json!({ "a": "x".repeat(length), "b": [1, "y".repeat(length), null] });
        assert_eq!(value.to_string(), to_string(&value).unwrap());
        assert_eq!(format!("{value:#}"), to_string_pretty(&value).unwrap());
    }
    for value in [json!(1), json!("x".repeat(1000))] {
        assert!(fmt::Write::write_fmt(&mut Refusing, format_args!("{value}")).is_err());
        assert!(fmt::Write::write_fmt(&mut Refusing, format_args!("{value:#}")).is_err());
    }
}

/// `to_writer` and `to_writer_pretty` write into any writer the bytes
/// `to_vec` and `to_vec_pretty` give, which are `to_string`'s and
/// `to_string_pretty`'s.
#[test]
fn every_writer_writes_the_same_bytes() {
    let value = json!({ "a": [1, 2.5, "x\u{1F}"], "b": { "c": null } });
    let mut written = Vec::new();
    atomos_json::to_writer(&mut written, &value).unwrap();
    assert_eq!(written, to_vec(&value).unwrap());
    assert_eq!(written, to_string(&value).unwrap().into_bytes());
    let mut written = Vec::new();
    atomos_json::to_writer_pretty(&mut written, &value).unwrap();
    assert_eq!(written, atomos_json::to_vec_pretty(&value).unwrap());
    assert_eq!(written, to_string_pretty(&value).unwrap().into_bytes());
}

/// Writing a NaN or an infinity of either width and sign is refused, where
/// `serde_json` writes `null`, a text that reads back as no number: by
/// every writer, at the value's own place -- a JSON Pointer's steps
/// through arrays, struct fields and enum variants, a map's member named
/// without its key. Verifies: REQ-FORMAT-311. Technique: partition (each
/// kind of float that is not finite, each kind of compound around it),
/// boundary (the value alone, the last element). Oracle: RFC 8259
/// section 6, which has no text of them, and RFC 6901's steps.
#[test]
fn a_float_that_is_not_finite_is_refused_at_its_place() {
    #[derive(Serialize)]
    struct Reading {
        name: &'static str,
        ratio: f64,
    }
    #[derive(Serialize)]
    enum Measured {
        Alone(f32),
        Pair(f64, f64),
        Named { ratio: f64 },
    }
    for (text, words) in [
        (
            to_string(&f64::NAN),
            "NaN is no number JSON writes (RFC 8259 6), at the value itself",
        ),
        (
            to_string(&f64::INFINITY),
            "infinity is no number JSON writes (RFC 8259 6), at the value itself",
        ),
        (
            to_string(&f64::NEG_INFINITY),
            "negative infinity is no number JSON writes (RFC 8259 6), at the value itself",
        ),
        (
            to_string(&f32::NAN),
            "NaN is no number JSON writes (RFC 8259 6), at the value itself",
        ),
        (
            to_string(&f32::INFINITY),
            "infinity is no number JSON writes (RFC 8259 6), at the value itself",
        ),
        (
            to_string(&f32::NEG_INFINITY),
            "negative infinity is no number JSON writes (RFC 8259 6), at the value itself",
        ),
        (
            to_string(&[1.5, 2.5, f64::NAN]),
            "NaN is no number JSON writes (RFC 8259 6), at /2",
        ),
        (
            to_string(&vec![Reading {
                name: "a",
                ratio: f64::INFINITY,
            }]),
            "infinity is no number JSON writes (RFC 8259 6), at /0/ratio",
        ),
        (
            to_string(&treemap!("a secret key" => f64::NAN)),
            "NaN is no number JSON writes (RFC 8259 6), at /(a member of a map)",
        ),
        (
            to_string(&Measured::Alone(f32::NAN)),
            "NaN is no number JSON writes (RFC 8259 6), at /Alone",
        ),
        (
            to_string(&Measured::Pair(1.0, f64::NEG_INFINITY)),
            "negative infinity is no number JSON writes (RFC 8259 6), at /Pair/1",
        ),
        (
            to_string_pretty(&Measured::Named { ratio: f64::NAN }),
            "NaN is no number JSON writes (RFC 8259 6), at /Named/ratio",
        ),
    ] {
        let refused = text.unwrap_err();
        assert_eq!(refused.to_string(), words);
        assert_eq!(
            refused.fault(),
            "a value is not what the document holds there"
        );
        assert!(!refused.to_string().contains("secret"));
    }
    let mut written = Vec::new();
    let refused = atomos_json::to_writer(&mut written, &[f64::NAN]).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "NaN is no number JSON writes (RFC 8259 6), at /0"
    );
}

/// A field's name is written as a step of a JSON Pointer, its `~` and `/`
/// escaped as RFC 6901 section 3 escapes them. Verifies: REQ-FORMAT-311.
/// Technique: partition (each escaped character and none). Oracle: RFC
/// 6901 section 3.
#[test]
fn a_refused_float_s_place_escapes_a_field_s_name_as_a_pointer_does() {
    struct Odd;
    impl Serialize for Odd {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeStruct;
            let mut fields = serializer.serialize_struct("Odd", 1)?;
            fields.serialize_field("a~b/c", &f64::NAN)?;
            fields.end()
        }
    }
    assert_eq!(
        to_string(&Odd).unwrap_err().to_string(),
        "NaN is no number JSON writes (RFC 8259 6), at /a~0b~1c"
    );
}

/// `levels` arrays nested around null, made by code, as no reader makes
/// one past its bound.
fn nested(levels: usize) -> Value {
    (0..levels).fold(Value::Null, |inner, _| Value::Array(vec![inner]))
}

/// Bytes within as many arrays as it says, each opened by the serializer.
struct BytesWithin(usize);

impl Serialize for BytesWithin {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Some(within) = self.0.checked_sub(1) else {
            return serializer.serialize_bytes(&[1, 2]);
        };
        let mut sequence = serializer.serialize_seq(Some(1))?;
        sequence.serialize_element(&BytesWithin(within))?;
        sequence.end()
    }
}

/// A variant of each kind that opens levels in its text: a newtype's one
/// object, a tuple's object and array, a struct's two objects.
#[derive(Serialize)]
enum Opening {
    /// `{"Newtype":...}`.
    Newtype(Value),
    /// `{"Tuple":[...]}`.
    Tuple(Value, u8),
    /// `{"Struct":{"inner":...}}`.
    Struct {
        /// What it holds.
        inner: Value,
    },
}

/// Requirement: archreview-r150 R150-9 (b), R96-9 and M3.104 -- every
/// writer refuses what the reader refuses, and writes what it reads back:
/// arrays and objects nested 127 deep are written, compact and indented,
/// into text and into a value, and read back equal; 128 deep are refused
/// with the reader's own words, each level a variant or bytes opens
/// counted as the reader counts its brackets; a value nested 100,000 deep
/// by code is refused, never exhausting the stack. Technique: boundary
/// values, 127 and 128 levels, by each writer and each opening; the far
/// side, 100,000. Oracle: the reader's bound, which refuses the 128th
/// bracket, and the text read back.
#[test]
fn every_writer_writes_127_levels_and_refuses_the_128th() {
    let deepest = nested(127);
    let refused = "recursion limit exceeded";
    for text in [
        to_string(&deepest).unwrap(),
        to_string_pretty(&deepest).unwrap(),
        String::from_utf8(to_vec(&deepest).unwrap()).unwrap(),
        deepest.to_string(),
    ] {
        assert_eq!(atomos_json::from_str::<Value>(&text).unwrap(), deepest);
    }
    assert_eq!(to_value(&deepest).unwrap(), deepest);
    let deeper = nested(128);
    let said = |error: atomos_json::Error| error.to_string();
    assert_eq!(to_string(&deeper).map_err(said), Err(refused.to_owned()));
    assert_eq!(
        to_string_pretty(&deeper).map_err(said),
        Err(refused.to_owned())
    );
    assert_eq!(to_value(&deeper).map_err(said), Err(refused.to_owned()));
    let mut written = Vec::new();
    assert_eq!(
        atomos_json::to_writer(&mut written, &deeper).map_err(said),
        Err(refused.to_owned())
    );
    assert!(fmt::write(&mut String::new(), format_args!("{deeper}")).is_err());
    // Each variant opens its levels around what it holds: at the bound, as
    // deep as the reader reads, and one past it, refused.
    for (opening, levels) in [
        (Opening::Newtype(nested(126)), 127),
        (Opening::Tuple(nested(125), 0), 127),
        (Opening::Struct { inner: nested(125) }, 127),
        (Opening::Newtype(nested(127)), 128),
        (Opening::Tuple(nested(126), 0), 128),
        (Opening::Struct { inner: nested(126) }, 128),
    ] {
        let text = to_string(&opening).map_err(said);
        let value = to_value(&opening).map_err(said);
        if levels == 127 {
            let text = text.unwrap();
            let read = atomos_json::from_str::<Value>(&text).unwrap();
            assert_eq!(value.unwrap(), read);
        } else {
            assert_eq!(text, Err(refused.to_owned()));
            assert_eq!(value, Err(refused.to_owned()));
        }
    }
    // Bytes are an array: a level, beneath 126 others and beneath 127.
    let within = to_string(&BytesWithin(126)).unwrap();
    assert_eq!(
        atomos_json::from_str::<Value>(&within).unwrap(),
        to_value(BytesWithin(126)).unwrap()
    );
    assert_eq!(
        to_string(&BytesWithin(127)).map_err(said),
        Err(refused.to_owned())
    );
    assert_eq!(
        to_value(BytesWithin(127)).map_err(said),
        Err(refused.to_owned())
    );
    // Far past the bound, by code: refused, the stack unexhausted; the
    // value wiped level by level, as its drop would recurse.
    let far = nested(100_000);
    assert_eq!(to_string(&far).map_err(said), Err(refused.to_owned()));
    assert_eq!(to_value(&far).map_err(said), Err(refused.to_owned()));
    assert!(atomos_json::canonical::to_string(&far).is_err());
    atomos_json::wiped(far);
}

/// Requirement: `serde_json` pull request 1408 (1.0.158, its
/// `test_some_map_key`) and M3.104 -- a map whose keys are `Some` is made
/// into the value whose text the writer writes, has the canonical text of
/// that value and is read back from it; a key that is `None`, or `Some`
/// of no key, is refused. Technique: partition of an optional key,
/// present and absent, nested once. Oracle: the text the writer of text
/// writes, which the two others now agree with (archreview-r173 strand
/// Q2, run 2: `{Some("k"):1}` written `{"k":1}` and refused by the
/// value's and the canonical writer).
#[test]
fn a_map_keyed_by_some_is_written_by_every_writer_alike() {
    let present = BTreeMap::from([(Some("k"), 1)]);
    assert_eq!(to_string(&present).unwrap(), r#"{"k":1}"#);
    assert_eq!(to_value(&present).unwrap(), json!({"k": 1}));
    assert_eq!(
        atomos_json::canonical::to_string(&present).unwrap(),
        r#"{"k":1}"#
    );
    let twice = BTreeMap::from([(Some(Some(1)), 2)]);
    assert_eq!(to_string(&twice).unwrap(), r#"{"1":2}"#);
    assert_eq!(to_value(&twice).unwrap(), json!({"1": 2}));
    assert_eq!(
        atomos_json::canonical::to_string(&twice).unwrap(),
        r#"{"1":2}"#
    );
    let absent = BTreeMap::from([(None::<&str>, 3)]);
    let said = |error: atomos_json::Error| error.to_string();
    assert_eq!(
        to_string(&absent).map_err(said),
        Err("key must be a string".to_owned())
    );
    assert_eq!(
        to_value(&absent).map_err(said),
        Err("key must be a string".to_owned())
    );
    assert!(atomos_json::canonical::to_string(&absent).is_err());
    let read: BTreeMap<Option<String>, i32> = atomos_json::from_str(r#"{"k":1}"#).unwrap();
    assert_eq!(read, BTreeMap::from([(Some("k".to_owned()), 1)]));
    let pair = BTreeMap::from([(Some((1, 2)), 1)]);
    assert_eq!(
        to_value(&pair).map_err(said),
        Err("key must be a string".to_owned())
    );
}
