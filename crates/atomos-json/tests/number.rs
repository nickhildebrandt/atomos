// SPDX-License-Identifier: MIT OR Apache-2.0

//! A JSON `Number` as a program holds it: made from every integer type and
//! from a float, refused for a float that is not finite; asked whether it
//! is and what it is as each of `i64`, `u64` and `f64`; shown, hashed and
//! compared -- both zeros alike; written, and read from every visitor path
//! serde's own deserializers take; and itself a serde deserializer, owned
//! and borrowed, of every type.
//!
//! Technique: partition of the number's three kinds -- a non-negative
//! integer, a negative one, a float -- and boundary at the extremes of each
//! integer type, with differential against the unchanged `serde_json` 1.0.158
//! for the number as a deserializer. Oracle: the integer types' own range
//! and Rust's conversions, and `serde_json`'s `Number`.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use atomos_json::{Number, Value};
use serde::de::value::{
    F64Deserializer, I64Deserializer, I128Deserializer, StrDeserializer, U64Deserializer,
    U128Deserializer,
};
use serde::{Deserialize, Serialize};

#[path = "common/theirs.rs"]
mod theirs;

/// The hash of `number` by the standard library's default hasher.
fn hash_of_number(number: &Number) -> u64 {
    let mut hasher = DefaultHasher::new();
    number.hash(&mut hasher);
    hasher.finish()
}

/// Every integer type converts to the number of its value: non-negative
/// ones as unsigned, negative ones as signed, each extreme kept.
#[test]
fn every_integer_type_converts_to_its_number() {
    let cases: [(Number, &str); 20] = [
        (Number::from(u8::MAX), "255"),
        (Number::from(u16::MAX), "65535"),
        (Number::from(u32::MAX), "4294967295"),
        (Number::from(u64::MAX), "18446744073709551615"),
        (Number::from(usize::MAX), "18446744073709551615"),
        (Number::from(i8::MIN), "-128"),
        (Number::from(i8::MAX), "127"),
        (Number::from(i16::MIN), "-32768"),
        (Number::from(i16::MAX), "32767"),
        (Number::from(i32::MIN), "-2147483648"),
        (Number::from(i32::MAX), "2147483647"),
        (Number::from(i64::MIN), "-9223372036854775808"),
        (Number::from(i64::MAX), "9223372036854775807"),
        (Number::from(isize::MIN), "-9223372036854775808"),
        (Number::from(isize::MAX), "9223372036854775807"),
        (Number::from(0_i8), "0"),
        (Number::from(0_u8), "0"),
        (Number::from(-1_i64), "-1"),
        (Number::from_f64(1.5).unwrap(), "1.5"),
        (Number::from_f64(-0.0).unwrap(), "-0.0"),
    ];
    for (number, text) in cases {
        assert_eq!(number.to_string(), text);
        assert_eq!(format!("{number:?}"), format!("Number({text})"));
    }
    assert!(
        Number::from(0_i8).is_u64(),
        "a non-negative signed integer is unsigned"
    );
}

/// A float that is not finite makes no number.
#[test]
fn a_float_that_is_not_finite_makes_no_number() {
    for float in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert_eq!(Number::from_f64(float), None);
    }
}

/// Each kind of number answers `is_` and `as_` for `i64`, `u64` and `f64`
/// by whether its value fits: an unsigned integer past `i64::MAX` no
/// `i64`, a negative one no `u64`, a float neither.
#[test]
fn each_kind_of_number_says_what_it_fits() {
    let small = Number::from(7_u64);
    assert!(small.is_i64() && small.is_u64());
    assert_eq!(
        (small.as_i64(), small.as_u64(), small.as_f64()),
        (Some(7), Some(7), Some(7.0))
    );

    let large = Number::from(u64::MAX);
    assert!(!large.is_i64() && large.is_u64());
    assert_eq!(large.as_i64(), None);
    assert_eq!(large.as_u64(), Some(u64::MAX));
    assert_eq!(large.as_f64(), Some(18_446_744_073_709_551_615.0));

    let negative = Number::from(-7_i64);
    assert!(negative.is_i64() && !negative.is_u64());
    assert_eq!(
        (negative.as_i64(), negative.as_u64(), negative.as_f64()),
        (Some(-7), None, Some(-7.0))
    );

    let float = Number::from_f64(2.5).unwrap();
    assert!(!float.is_i64() && !float.is_u64());
    assert_eq!(
        (float.as_i64(), float.as_u64(), float.as_f64()),
        (None, None, Some(2.5))
    );
}

/// Numbers are equal exactly where their kind and value are: an integer
/// and the float of its value are not; both zeros are, and hash alike;
/// every kind hashes as an equal number does.
#[test]
fn numbers_are_equal_by_kind_and_value() {
    assert_eq!(Number::from(1_u8), Number::from(1_u64));
    assert_eq!(Number::from(-1_i8), Number::from(-1_i64));
    assert_ne!(Number::from(1_u8), Number::from_f64(1.0).unwrap());
    assert_ne!(Number::from(-1_i8), Number::from(1_u8));
    assert_ne!(Number::from(-1_i8), Number::from_f64(-1.0).unwrap());
    let positive = Number::from_f64(0.0).unwrap();
    let negative = Number::from_f64(-0.0).unwrap();
    assert_eq!(positive, negative);
    assert_eq!(hash_of_number(&positive), hash_of_number(&negative));
    assert_eq!(
        hash_of_number(&Number::from(-5_i32)),
        hash_of_number(&Number::from(-5_i64))
    );
    assert_eq!(
        hash_of_number(&Number::from(5_u32)),
        hash_of_number(&Number::from(5_u64))
    );
    assert_eq!(
        hash_of_number(&Number::from_f64(2.5).unwrap()),
        hash_of_number(&Number::from_f64(2.5).unwrap())
    );
    assert_ne!(
        hash_of_number(&Number::from_f64(2.5).unwrap()),
        hash_of_number(&Number::from_f64(-2.5).unwrap())
    );
}

/// Each kind of number is written as its JSON text.
#[test]
fn each_kind_of_number_is_written_as_its_text() {
    for (number, text) in [
        (Number::from(3_u8), "3"),
        (Number::from(-3_i8), "-3"),
        (Number::from_f64(0.25).unwrap(), "0.25"),
    ] {
        assert_eq!(atomos_json::to_string(&number).unwrap(), text);
    }
}

/// A number is read from each visitor path a deserializer may take: a
/// signed and an unsigned integer, one of 128 bits within 64 and one
/// beyond, and a float, finite or not; anything else is refused as no
/// JSON number.
#[test]
fn a_number_is_read_from_each_visitor_path() {
    type Refusal = atomos_json::Error;
    assert_eq!(
        Number::deserialize(I64Deserializer::<Refusal>::new(-3)).unwrap(),
        Number::from(-3)
    );
    assert_eq!(
        Number::deserialize(U64Deserializer::<Refusal>::new(3)).unwrap(),
        Number::from(3_u8)
    );
    assert_eq!(
        Number::deserialize(I128Deserializer::<Refusal>::new(-3)).unwrap(),
        Number::from(-3)
    );
    assert_eq!(
        Number::deserialize(I128Deserializer::<Refusal>::new(3)).unwrap(),
        Number::from(3_u8)
    );
    assert_eq!(
        Number::deserialize(U128Deserializer::<Refusal>::new(3)).unwrap(),
        Number::from(3_u8)
    );
    for refused in [
        Number::deserialize(I128Deserializer::<Refusal>::new(i128::MIN)).unwrap_err(),
        Number::deserialize(U128Deserializer::<Refusal>::new(u128::MAX)).unwrap_err(),
    ] {
        assert_eq!(refused.to_string(), "JSON number out of range");
    }
    assert_eq!(
        Number::deserialize(F64Deserializer::<Refusal>::new(0.5)).unwrap(),
        Number::from_f64(0.5).unwrap()
    );
    let refused = Number::deserialize(F64Deserializer::<Refusal>::new(f64::NAN)).unwrap_err();
    assert_eq!(refused.to_string(), "not a JSON number");
    let refused = Number::deserialize(StrDeserializer::<Refusal>::new("1")).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "invalid type: text, expected a JSON number"
    );
}

/// A value of a test type as text: what it was read as, or the refusal.
fn said<T: Serialize, E: std::fmt::Display>(read: Result<T, E>) -> String {
    match read {
        Ok(value) => atomos_json::to_string(&value).unwrap(),
        Err(refused) => refused.to_string(),
    }
}

/// Each type read from `number`, owned and borrowed, as atomos-json and as
/// `serde_json` read it from the number of the same text -- `serde_json`'s
/// refusal as `theirs::REFUSED`.
fn read_as_each_type(text: &str) -> Vec<[String; 3]> {
    let ours: Number = atomos_json::from_str(text).unwrap();
    let theirs: serde_json::Number = serde_json::from_str(text).unwrap();
    macro_rules! each {
        ($($ty:ty),*) => {
            vec![$([
                said(<$ty>::deserialize(ours.clone())),
                said(<$ty>::deserialize(&ours)),
                theirs::told(<$ty>::deserialize(theirs.clone()), |value| {
                    atomos_json::to_string(&value).unwrap()
                }),
            ]),*]
        };
    }
    each!(
        bool, i8, i16, i32, i64, i128, u8, u16, u32, u64, u128, f32, f64, char, String,
        Option<u8>, (), Vec<u8>, (u8,), std::collections::BTreeMap<String, u8>, Value
    )
}

/// A number as a deserializer, owned and borrowed, gives every type what
/// `serde_json`'s number gives it: the value where it fits, a refusal
/// otherwise, which names the number's kind and never the number.
#[test]
fn a_number_deserialises_every_type_as_serde_json_s_does() {
    for text in ["7", "-7", "300", "2.5", "18446744073709551615"] {
        for [owned, borrowed, their_reading] in read_as_each_type(text) {
            assert_eq!(borrowed, owned, "{text}");
            assert!(
                theirs::agree(&owned, &their_reading),
                "{text}: {owned}, {their_reading}"
            );
            assert!(
                !owned.contains(text) || owned == their_reading,
                "{text}: {owned}"
            );
        }
    }
    let read = read_as_each_type("-7");
    assert_eq!(read[1][0], "-7", "an i8 takes -7");
    assert_eq!(
        read[6][0], "invalid value: an integer, expected u8",
        "a u8 refuses -7"
    );
}
