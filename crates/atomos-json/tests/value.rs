// SPDX-License-Identifier: MIT OR Apache-2.0

//! The `Value`, its `Map` and its `Number` as a program holds them: a JSON
//! Pointer (RFC 6901) resolved, shared and mutable; a value compared with
//! Rust's strings, booleans and numbers; numbers hashed by their value;
//! the `json!` macro over expressions of every shape; `Debug` showing
//! each kind as its variant; and a map kept in the order of its keys.
//!
//! Ported from `serde_json` 1.0.158's `tests/test.rs`, `tests/map.rs` and
//! `tests/debug.rs`, each upstream test one test here named for what it
//! holds; `ATTRIBUTION.md` lists which. Upstream's indented `Debug` text,
//! written with `indoc`, is written out here. Technique: example-based
//! tests, each pointer of RFC 6901's own example document and each kind
//! of number at its extremes. Oracle: RFC 6901 section 5's table, and the
//! values and texts upstream's tests assert.

use std::hash::BuildHasher as _;

use atomos_json::{Map, Number, Value, from_str, json, to_value};

/// RFC 6901 section 5's example document.
const POINTED: &str = r#"{
    "foo": ["bar", "baz"],
    "": 0,
    "a/b": 1,
    "c%d": 2,
    "e^f": 3,
    "g|h": 4,
    "i\\j": 5,
    "k\"l": 6,
    " ": 7,
    "m~n": 8
}"#;

/// Each pointer of RFC 6901's example resolves to the value its table
/// gives; a pointer through a missing member, through a number, or with a
/// leading zero in an index resolves to none.
#[test]
fn a_json_pointer_resolves_as_rfc_6901_says() {
    let data: Value = from_str(POINTED).unwrap();
    assert_eq!(data.pointer(""), Some(&data));
    assert_eq!(data.pointer("/foo"), Some(&json!(["bar", "baz"])));
    assert_eq!(data.pointer("/foo/0"), Some(&json!("bar")));
    assert_eq!(data.pointer("/"), Some(&json!(0)));
    assert_eq!(data.pointer("/a~1b"), Some(&json!(1)));
    assert_eq!(data.pointer("/c%d"), Some(&json!(2)));
    assert_eq!(data.pointer("/e^f"), Some(&json!(3)));
    assert_eq!(data.pointer("/g|h"), Some(&json!(4)));
    assert_eq!(data.pointer("/i\\j"), Some(&json!(5)));
    assert_eq!(data.pointer("/k\"l"), Some(&json!(6)));
    assert_eq!(data.pointer("/ "), Some(&json!(7)));
    assert_eq!(data.pointer("/m~0n"), Some(&json!(8)));
    assert_eq!(data.pointer("/unknown"), None);
    assert_eq!(data.pointer("/e^f/ertz"), None);
    assert_eq!(data.pointer("/foo/00"), None);
    assert_eq!(data.pointer("/foo/01"), None);
    assert_eq!(data.pointer("foo"), None);
    assert_eq!(data.pointer("/foo/2"), None);
}

/// Each pointer of RFC 6901's example resolves mutably to the value its
/// table gives, which can be replaced or taken through it.
#[test]
fn a_json_pointer_resolves_mutably_to_the_same_values() {
    let mut data: Value = from_str(POINTED).unwrap();
    assert_eq!(data.pointer_mut("/foo"), Some(&mut json!(["bar", "baz"])));
    assert_eq!(data.pointer_mut("/foo/0"), Some(&mut json!("bar")));
    assert_eq!(data.pointer_mut("/").unwrap(), 0);
    assert_eq!(data.pointer_mut("/a~1b").unwrap(), 1);
    assert_eq!(data.pointer_mut("/c%d").unwrap(), 2);
    assert_eq!(data.pointer_mut("/e^f").unwrap(), 3);
    assert_eq!(data.pointer_mut("/g|h").unwrap(), 4);
    assert_eq!(data.pointer_mut("/i\\j").unwrap(), 5);
    assert_eq!(data.pointer_mut("/k\"l").unwrap(), 6);
    assert_eq!(data.pointer_mut("/ ").unwrap(), 7);
    assert_eq!(data.pointer_mut("/m~0n").unwrap(), 8);
    assert_eq!(data.pointer_mut("/unknown"), None);
    assert_eq!(data.pointer_mut("/e^f/ertz"), None);
    assert_eq!(data.pointer_mut("/foo/00"), None);
    assert_eq!(data.pointer_mut("/foo/01"), None);
    assert_eq!(data.pointer_mut("foo"), None);

    *data.pointer_mut("/").unwrap() = 100.into();
    assert_eq!(data.pointer("/").unwrap(), 100);
    *data.pointer_mut("/foo/0").unwrap() = json!("buzz");
    assert_eq!(data.pointer("/foo/0"), Some(&json!("buzz")));

    let taken = data.pointer_mut("/a~1b").map(Value::take);
    assert_eq!(taken, Some(json!(1)));
    assert_eq!(data.pointer("/a~1b"), Some(&json!(null)));

    let mut copy = data.clone();
    assert_eq!(data.pointer_mut(""), Some(&mut copy));
}

/// A value converted from a number of any primitive type equals that
/// number, either way round, and not the string of it.
#[test]
fn a_number_value_equals_its_primitive_either_way_round() {
    macro_rules! equal_both_ways {
        ($($n:expr)*) => {
            $(
                let value = to_value($n).unwrap();
                let text = $n.to_string();
                assert_eq!(value, $n);
                assert_eq!($n, value);
                assert_ne!(value, text);
            )*
        };
    }

    equal_both_ways!(0 1 100
        i8::MIN i8::MAX i16::MIN i16::MAX i32::MIN i32::MAX i64::MIN i64::MAX
        u8::MIN u8::MAX u16::MIN u16::MAX u32::MIN u32::MAX u64::MIN u64::MAX
        f32::MIN f32::MAX f32::MIN_EXP f32::MAX_EXP f32::MIN_POSITIVE
        f64::MIN f64::MAX f64::MIN_EXP f64::MAX_EXP f64::MIN_POSITIVE
        std::f32::consts::E std::f32::consts::PI std::f32::consts::LN_2 std::f32::consts::LOG2_E
        std::f64::consts::E std::f64::consts::PI std::f64::consts::LN_2 std::f64::consts::LOG2_E
    );
}

/// A number beyond the range of an `f32` equals no infinite `f32`, nor the
/// `f64` of one; the largest `f32` read equals it.
#[test]
fn a_number_beyond_f32_equals_no_infinite_f32() {
    for (text, infinite) in [("1e300", f32::INFINITY), ("-1e39", f32::NEG_INFINITY)] {
        let value: Value = from_str(text).unwrap();
        assert_ne!(value, infinite);
        assert_ne!(infinite, value);
        assert_ne!(value, f64::from(infinite));
    }
    let largest: Value = from_str("3.4028235e38").unwrap();
    assert_eq!(largest, f32::MAX);
}

/// A string value equals the string, borrowed and owned, either way
/// round, and not a number.
#[test]
fn a_string_value_equals_its_string_either_way_round() {
    let value = to_value("42").unwrap();
    assert_eq!(value, "42");
    assert_eq!("42", value);
    assert_ne!(value, 42);
    assert_eq!(value, String::from("42"));
    assert_eq!(String::from("42"), value);
    assert_eq!(&value, "42");
    assert_eq!(*"42", value);
    assert_eq!(value, *"42");
}

/// A boolean value equals its boolean either way round, and neither the
/// other boolean, a string nor a number.
#[test]
fn a_boolean_value_equals_its_boolean_either_way_round() {
    let value = to_value(true).unwrap();
    assert_eq!(value, true);
    assert_eq!(true, value);
    assert_ne!(value, false);
    assert_ne!(value, "true");
    assert_ne!(value, 1);
    assert_ne!(value, 0);
}

/// A positive and a negative zero are equal numbers and hash alike.
#[test]
fn both_zeros_are_equal_numbers_and_hash_alike() {
    let hasher = std::hash::RandomState::new();
    let positive = from_str::<Number>("0.0").unwrap();
    let negative = from_str::<Number>("-0.0").unwrap();
    assert_eq!(positive, negative);
    assert_eq!(hasher.hash_one(&positive), hasher.hash_one(&negative));
}

/// The `json!` macro takes expressions with generic arguments, whose
/// commas are no separators, as elements, as values and -- parenthesised
/// -- as keys.
#[test]
#[expect(
    clippy::clone_on_copy,
    reason = "the generic paths with their commas are the macro's input under test, as upstream writes them"
)]
fn the_json_macro_takes_expressions_with_generic_arguments() {
    let elements = json!([
        <Result<(), ()> as Clone>::clone(&Ok(())),
        <Result<(), ()> as Clone>::clone(&Err(()))
    ]);
    assert_eq!(elements, json!([{ "Ok": null }, { "Err": null }]));

    let values = json!({
        "ok": <Result<(), ()> as Clone>::clone(&Ok(())),
        "err": <Result<(), ()> as Clone>::clone(&Err(()))
    });
    assert_eq!(
        values,
        json!({ "ok": { "Ok": null }, "err": { "Err": null } })
    );

    let keys = json!({
        (<Result<&str, ()> as Clone>::clone(&Ok("")).unwrap()): "ok",
        (<Result<(), &str> as Clone>::clone(&Err("")).unwrap_err()): "err"
    });
    assert_eq!(keys, json!({ "": "err" }));

    #[deny(unused_results)]
    let built = json!({ "architecture": [true, null] });
    assert_eq!(built["architecture"][0], true);
}

/// `Debug` shows a number as `Number` of its text, an integer without a
/// fraction and a float with one.
#[test]
fn debug_shows_a_number_with_its_text() {
    assert_eq!(format!("{:?}", Number::from(1)), "Number(1)");
    assert_eq!(format!("{:?}", Number::from(-1)), "Number(-1)");
    assert_eq!(
        format!("{:?}", Number::from_f64(1.0).unwrap()),
        "Number(1.0)"
    );
}

/// `Debug` shows `null` as `Null`.
#[test]
fn debug_shows_null_as_its_variant() {
    assert_eq!(format!("{:?}", json!(null)), "Null");
}

/// `Debug` shows a boolean as `Bool` of it.
#[test]
fn debug_shows_a_boolean_as_its_variant() {
    assert_eq!(format!("{:?}", json!(true)), "Bool(true)");
    assert_eq!(format!("{:?}", json!(false)), "Bool(false)");
}

/// `Debug` shows a number value as `Number` of its text, and `Display`
/// writes a float with a fraction or an exponent.
#[test]
fn debug_shows_a_number_value_as_its_variant() {
    assert_eq!(format!("{:?}", json!(1)), "Number(1)");
    assert_eq!(format!("{:?}", json!(-1)), "Number(-1)");
    assert_eq!(format!("{:?}", json!(1.0)), "Number(1.0)");
    assert_eq!(Number::from_f64(1.0).unwrap().to_string(), "1.0");
    assert_eq!(Number::from_f64(12e40).unwrap().to_string(), "1.2e+41");
}

/// `Debug` shows a string value as `String` of the quoted string.
#[test]
fn debug_shows_a_string_as_its_variant() {
    assert_eq!(format!("{:?}", json!("s")), "String(\"s\")");
}

/// `Debug` shows an empty array as `Array []`.
#[test]
fn debug_shows_an_array_as_its_variant() {
    assert_eq!(format!("{:?}", json!([])), "Array []");
}

/// `Debug` shows an empty object as `Object {}`.
#[test]
fn debug_shows_an_object_as_its_variant() {
    assert_eq!(format!("{:?}", json!({})), "Object {}");
}

/// `Debug` shows a refusal with its message, its line and its column.
#[test]
fn debug_shows_a_refusal_with_its_place() {
    let refused = from_str::<Value>("{0}").unwrap_err();
    assert_eq!(
        format!("{refused:?}"),
        "Error(\"key must be a string\", line: 1, column: 2)"
    );
}

/// `Debug` with `{:#?}` shows a value indented, a member or element a
/// line, each closed by a comma.
#[test]
fn alternate_debug_shows_a_value_indented() {
    let value = json!({
        "Array": [true],
        "Bool": true,
        "EmptyArray": [],
        "EmptyObject": {},
        "Null": null,
        "Number": 1,
        "String": "...",
    });
    let expected = concat!(
        "Object {\n",
        "    \"Array\": Array [\n",
        "        Bool(true),\n",
        "    ],\n",
        "    \"Bool\": Bool(true),\n",
        "    \"EmptyArray\": Array [],\n",
        "    \"EmptyObject\": Object {},\n",
        "    \"Null\": Null,\n",
        "    \"Number\": Number(1),\n",
        "    \"String\": String(\"...\"),\n",
        "}",
    );
    assert_eq!(format!("{value:#?}"), expected);
}

/// An object's members are kept in the order of their keys, whatever the
/// order they were read in.
#[test]
fn an_object_keeps_its_members_in_key_order() {
    let value: Value = from_str(r#"{"b":null,"a":null,"c":null}"#).unwrap();
    let keys: Vec<&String> = value.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["a", "b", "c"]);
}

/// Appending a map moves all its members into another, in key order, and
/// leaves it empty.
#[test]
fn appending_a_map_moves_its_members() {
    let mut value: Value = from_str(r#"{"b":null,"a":null,"c":null}"#).unwrap();
    let moved = value.as_object_mut().unwrap();
    let mut map = Map::new();
    map.append(moved);
    let keys: Vec<&String> = map.keys().collect();
    assert_eq!(keys, ["a", "b", "c"]);
    assert!(moved.is_empty());
}

/// Retaining a map's members keeps exactly those the predicate keeps.
#[test]
fn retaining_keeps_the_members_the_predicate_keeps() {
    let mut value: Value = from_str(r#"{"b":null,"a":null,"c":null}"#).unwrap();
    let map = value.as_object_mut().unwrap();
    map.retain(|key, _| key.as_str() != "b");
    let keys: Vec<&String> = map.keys().collect();
    assert_eq!(keys, ["a", "c"]);
}

/// `json!` of a value that does not serialise to JSON -- a map whose keys
/// are no strings -- panics saying so, as it can return no error.
#[test]
#[should_panic(expected = "json! takes a value that serialises to JSON")]
fn the_json_macro_panics_on_a_value_that_is_no_json() {
    let keyed_by_lists = std::collections::BTreeMap::from([(vec![1], 2)]);
    let _ = json!({ "map": keyed_by_lists });
}
