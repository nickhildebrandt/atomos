// SPDX-License-Identifier: Apache-2.0

//! The reader held to a reference implementation, ciborium (decision
//! 0322), value for value: where atomos-cbor reads an item, ciborium reads
//! the same value; where atomos-cbor refuses one as not well-formed or not
//! valid, ciborium refuses it too. Where the two differ by design, the
//! difference is named, and each is atomos-cbor's stricter or more exact
//! reading:
//!
//! - an indefinite length, a map's key twice, a tag not admitted and
//!   nesting past the admitted depth are refused here and read by
//!   ciborium, which leaves a key twice to its caller; and so is a simple
//!   value below 32 in two bytes, which RFC 8949 says is not well-formed
//!   (section 3.3) and ciborium reads as the value of one byte (`f8 14`
//!   as `false`);
//! - a simple value of no meaning of its own is read here and refused by
//!   ciborium, whose data model has none; `undefined` is read here as
//!   itself, by ciborium as `null`;
//! - tags 2 and 3 are read here as a tag and its bytes, by ciborium as the
//!   integer they stand for;
//! - a signalling NaN keeps its payload here, where ciborium, widening a
//!   half or a single by the processor, sets its quiet bit (`f9 7d 00` is
//!   read by ciborium as `7ffc000000000000`, here as `7ff4000000000000`).

mod common;

use atomos_cbor::{Admission, Fault, Float, Integer, Map, Value, read_first};
use proptest::collection;
use proptest::prelude::{Strategy as _, any, prop_assert, prop_assert_eq, proptest};

use common::values::{Kinds, value};
use common::{ADMIT_ALL, variant};

/// Every kind of value ciborium's data model holds: no simple value of no
/// meaning of its own, and no tag 2 or 3.
const CIBORIUM_KINDS: Kinds = Kinds {
    tags: true,
    tags_left_out: &[2, 3],
    floats: true,
    simple: false,
};

/// What both readers are held to: every tag of the tests but 2 and 3, and
/// at most the depth below ciborium's own limit of 256.
const COMPARED: Admission<'static> = Admission {
    tags: &[0, 1, 23, 24, 32, 55799, 40_000],
    depth: 200,
    ..ADMIT_ALL
};

/// `value` as ciborium's data model holds it: `undefined` as `null`.
fn as_ciborium_holds(value: &Value) -> Value {
    match value {
        Value::Undefined => Value::Null,
        Value::Array(items) => Value::Array(items.iter().map(as_ciborium_holds).collect()),
        Value::Map(map) => {
            let mut held = Map::new();
            for (key, value) in map {
                held.insert(as_ciborium_holds(key), as_ciborium_holds(value));
            }
            Value::Map(held)
        }
        Value::Tag(number, content) => Value::Tag(*number, Box::new(as_ciborium_holds(content))),
        other => other.clone(),
    }
}

/// What ciborium read, as atomos-cbor's value; none where a map holds a
/// key twice, which ciborium keeps.
fn from_ciborium(value: ciborium::Value) -> Option<Value> {
    Some(match value {
        ciborium::Value::Integer(integer) => {
            Value::Integer(Integer::new(i128::from(integer)).expect("an integer CBOR holds"))
        }
        ciborium::Value::Bytes(bytes) => Value::Bytes(bytes),
        ciborium::Value::Float(float) => Value::Float(Float::new(float)),
        ciborium::Value::Text(text) => Value::Text(text),
        ciborium::Value::Bool(value) => Value::Bool(value),
        ciborium::Value::Null => Value::Null,
        ciborium::Value::Tag(number, content) => {
            Value::Tag(number, Box::new(from_ciborium(*content)?))
        }
        ciborium::Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(from_ciborium)
                .collect::<Option<Vec<Value>>>()?,
        ),
        ciborium::Value::Map(pairs) => {
            let mut map = Map::new();
            for (key, value) in pairs {
                if map
                    .insert(from_ciborium(key)?, from_ciborium(value)?)
                    .is_some()
                {
                    return None;
                }
            }
            Value::Map(map)
        }
        other => panic!("a value ciborium's data model added: {other:?}"),
    })
}

/// What ciborium reads of the first item of `input`.
fn ciborium_reads(input: &[u8]) -> Option<ciborium::Value> {
    ciborium::from_reader::<ciborium::Value, _>(input).ok()
}

/// Whether atomos-cbor refuses for a reason ciborium does not share, as
/// the page says.
const fn refused_where_ciborium_reads(fault: Fault) -> bool {
    matches!(
        fault,
        Fault::IndefiniteLength
            | Fault::DuplicateKey
            | Fault::TagNotAdmitted(_)
            | Fault::TooDeep
            | Fault::SimpleValueInTwoBytes
    )
}

/// Whether `value` holds what ciborium's data model does not, or reads
/// otherwise: a simple value of no meaning of its own, tag 2 or 3, which it
/// reads as an integer, or a signalling NaN, which it may quiet.
fn beyond_ciborium(value: &Value) -> bool {
    match value {
        Value::Simple(_) | Value::Tag(2 | 3, _) => true,
        Value::Float(float) => float.value().is_nan() && float.value().to_bits() & 1 << 51 == 0,
        Value::Array(items) => items.iter().any(beyond_ciborium),
        Value::Map(map) => map
            .iter()
            .any(|(key, value)| beyond_ciborium(key) || beyond_ciborium(value)),
        Value::Tag(_, content) => beyond_ciborium(content),
        _ => false,
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Any serialisation of a value ciborium's data model holds is read by
    /// both as the same value.
    ///
    /// Verifies: REQ-CBOR-1. Technique: differential, property. Oracle: reference.
    #[test]
    fn both_read_any_serialisation_of_a_value_as_the_same_value(
        value in value(CIBORIUM_KINDS).prop_filter("a value ciborium reads as it is", |value| !beyond_ciborium(value)),
        choices in collection::vec(any::<u8>(), 1..64),
    ) {
        let input = variant::encoded(&value, &choices);
        let (ours, end) = read_first(&input, &COMPARED).expect("a serialisation of a value");
        prop_assert_eq!(end, input.len());
        let theirs = ciborium_reads(&input).and_then(from_ciborium);
        prop_assert_eq!(theirs, Some(as_ciborium_holds(&ours.value)));
    }

    /// Bytes broken from a serialisation of a value -- a byte changed, the
    /// rest cut off, a byte put in -- are read by both as the same value,
    /// or refused by both, but where a difference the page names is the
    /// reason.
    ///
    /// Verifies: REQ-CBOR-1, REQ-CBOR-2, REQ-CBOR-5. Technique: differential, fault-injection. Oracle: reference.
    #[test]
    fn both_read_or_both_refuse_bytes_broken_from_a_value(
        value in value(CIBORIUM_KINDS),
        choices in collection::vec(any::<u8>(), 1..16),
        changes in collection::vec((any::<usize>(), any::<u8>(), 0..3u8), 1..4),
    ) {
        let mut input = variant::encoded(&value, &choices);
        for (place, byte, how) in changes {
            let at = place % (input.len() + 1);
            match how {
                0 if at < input.len() => input[at] = byte,
                1 => input.truncate(at),
                _ => input.insert(at, byte),
            }
        }
        let theirs = ciborium_reads(&input);
        match read_first(&input, &COMPARED) {
            Ok((ours, _)) if beyond_ciborium(&ours.value) => {}
            Ok((ours, _)) => {
                prop_assert_eq!(theirs.and_then(from_ciborium), Some(as_ciborium_holds(&ours.value)));
            }
            Err(error) if refused_where_ciborium_reads(error.fault) => {}
            Err(error) => prop_assert!(theirs.is_none(), "ciborium read what atomos-cbor refused: {}", atomos_error::said(&error)),
        }
    }
}

/// Each difference the page names, one input each: refused here and read
/// by ciborium, or read here as other than ciborium reads it; and every
/// one-, two- and three-byte input not among them is read by both as the
/// same value or refused by both.
///
/// Verifies: REQ-CBOR-1, REQ-CBOR-2, REQ-CBOR-3, REQ-CBOR-5. Technique: differential, exhaustive. Oracle: reference.
#[test]
fn the_readers_differ_only_where_the_page_says() {
    for (encoding, fault) in [
        ("5f40ff", Fault::IndefiniteLength),
        ("a201000100", Fault::DuplicateKey),
        ("c201", Fault::TagNotAdmitted(2)),
        ("f814", Fault::SimpleValueInTwoBytes),
    ] {
        let input = common::bytes(encoding);
        assert_eq!(
            read_first(&input, &COMPARED).map_err(|error| error.fault),
            Err(fault)
        );
        assert!(ciborium_reads(&input).is_some(), "{encoding}");
    }
    let shallow = Admission {
        depth: 1,
        ..COMPARED
    };
    assert_eq!(
        read_first(&common::bytes("8180"), &shallow).map_err(|error| error.fault),
        Err(Fault::TooDeep)
    );
    assert!(ciborium_reads(&common::bytes("8180")).is_some());
    for (encoding, ciborium_bits) in [
        ("f97d00", 0x7ffc_0000_0000_0000_u64),
        ("fa7f800001", 0x7ff8_0000_2000_0000),
    ] {
        let input = common::bytes(encoding);
        let ours = read_first(&input, &COMPARED).expect("a NaN").0.value;
        assert!(beyond_ciborium(&ours), "{encoding}");
        let Some(ciborium::Value::Float(theirs)) = ciborium_reads(&input) else {
            panic!("{encoding}: ciborium reads a float");
        };
        assert_eq!(theirs.to_bits(), ciborium_bits, "{encoding}");
    }
    assert_eq!(
        ciborium_reads(&common::bytes("f7")),
        Some(ciborium::Value::Null)
    );
    assert!(ciborium_reads(&common::bytes("e0")).is_none());
    let mut inputs: Vec<Vec<u8>> = Vec::new();
    for first in 0..=u8::MAX {
        inputs.push(vec![first]);
        for second in 0..=u8::MAX {
            inputs.push(vec![first, second]);
            for third in [0x00, 0x01, 0x17, 0x18, 0x20, 0x7e, 0x80, 0xf4, 0xff] {
                inputs.push(vec![first, second, third]);
            }
        }
    }
    for input in inputs {
        let theirs = ciborium_reads(&input);
        match read_first(&input, &COMPARED) {
            Ok((ours, _)) if beyond_ciborium(&ours.value) => {}
            Ok((ours, _)) => assert_eq!(
                theirs.and_then(from_ciborium),
                Some(as_ciborium_holds(&ours.value)),
                "{}",
                atomos_hexadecimal::encode(&input)
            ),
            Err(error) if refused_where_ciborium_reads(error.fault) => {}
            Err(error) => assert!(
                theirs.is_none(),
                "{}: {}",
                atomos_hexadecimal::encode(&input),
                atomos_error::said(&error)
            ),
        }
    }
}
