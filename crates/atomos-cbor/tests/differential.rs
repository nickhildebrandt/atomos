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
//!   itself, by ciborium as `null`; and so a map whose keys differ only
//!   there -- `null` and `undefined`, or `[null]` and `[undefined]`, at
//!   any depth of a key -- holds two keys here, as RFC 8949 has it (two
//!   simple values are equal only where they are the same value, section
//!   5.6.1), and one key twice in ciborium's data model, where its pairs
//!   are compared all the same;
//! - tags 2 and 3 are read here as a tag and its bytes, by ciborium as the
//!   integer they stand for;
//! - a signalling NaN keeps its payload here, where ciborium, widening a
//!   half or a single by the processor, sets its quiet bit (`f9 7d 00` is
//!   read by ciborium as `7ffc000000000000`, here as `7ff4000000000000`).

mod common;

use std::collections::BTreeSet;

use atomos_cbor::{Admission, Error, Fault, Float, Integer, Map, Value, read_first};
use proptest::collection;
use proptest::prelude::{Strategy as _, any, prop_assert_eq, proptest};

use common::values::{Kinds, value};
use common::{ADMIT_ALL, array, bytes, float, integer, map, tag, variant};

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

/// A value as ciborium's data model holds it: `undefined` as `null`, and
/// a map as its pairs in order, so that keys that differ only there --
/// `null` and `undefined`, two keys of atomos-cbor's -- are held as one key
/// twice, as ciborium holds them.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Held {
    /// A value with no item inside it.
    Leaf(Value),
    /// An array's items.
    Array(Vec<Held>),
    /// A map's pairs, in order.
    Map(Vec<(Held, Held)>),
    /// A tag's number and its content.
    Tag(u64, Box<Held>),
}

/// The map of `pairs`, put in order: two readings of one map in different
/// orders are held alike.
fn ordered(mut pairs: Vec<(Held, Held)>) -> Held {
    pairs.sort();
    Held::Map(pairs)
}

/// What atomos-cbor read, as ciborium's data model holds it.
fn held(value: &Value) -> Held {
    match value {
        Value::Undefined => Held::Leaf(Value::Null),
        Value::Array(items) => Held::Array(items.iter().map(held).collect()),
        Value::Map(map) => ordered(
            map.iter()
                .map(|(key, value)| (held(key), held(value)))
                .collect(),
        ),
        Value::Tag(number, content) => Held::Tag(*number, Box::new(held(content))),
        leaf => Held::Leaf(leaf.clone()),
    }
}

/// What ciborium read, in the same terms.
fn from_ciborium(value: ciborium::Value) -> Held {
    match value {
        ciborium::Value::Integer(integer) => Held::Leaf(Value::Integer(
            Integer::new(i128::from(integer)).expect("an integer CBOR holds"),
        )),
        ciborium::Value::Bytes(bytes) => Held::Leaf(Value::Bytes(bytes)),
        ciborium::Value::Float(float) => Held::Leaf(Value::Float(Float::new(float))),
        ciborium::Value::Text(text) => Held::Leaf(Value::Text(text)),
        ciborium::Value::Bool(value) => Held::Leaf(Value::Bool(value)),
        ciborium::Value::Null => Held::Leaf(Value::Null),
        ciborium::Value::Tag(number, content) => {
            Held::Tag(number, Box::new(from_ciborium(*content)))
        }
        ciborium::Value::Array(items) => {
            Held::Array(items.into_iter().map(from_ciborium).collect())
        }
        ciborium::Value::Map(pairs) => ordered(
            pairs
                .into_iter()
                .map(|(key, value)| (from_ciborium(key), from_ciborium(value)))
                .collect(),
        ),
        other => panic!("a value ciborium's data model added: {other:?}"),
    }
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

/// How atomos-cbor's reading `ours` of an input parts from ciborium's,
/// `theirs`, beyond the differences the page names; none where the two
/// agree.
fn parting(ours: Result<&Value, &Error>, theirs: Option<ciborium::Value>) -> Option<String> {
    match ours {
        Ok(ours) if beyond_ciborium(ours) => None,
        Ok(ours) => {
            let ours = Some(held(ours));
            let theirs = theirs.map(from_ciborium);
            (theirs != ours).then(|| format!("atomos-cbor read {ours:?}, ciborium {theirs:?}"))
        }
        Err(error) if refused_where_ciborium_reads(error.fault) => None,
        Err(error) => theirs.is_some().then(|| {
            format!(
                "ciborium read what atomos-cbor refused: {}",
                atomos_error::said(error)
            )
        }),
    }
}

/// How the two readers' readings of the first item of `input` part; none
/// where they agree.
fn readings_part(input: &[u8]) -> Option<String> {
    let ours = read_first(input, &COMPARED);
    parting(
        ours.as_ref().map(|(ours, _)| &ours.value),
        ciborium_reads(input),
    )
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
        let theirs = ciborium_reads(&input).map(from_ciborium);
        prop_assert_eq!(theirs, Some(held(&ours.value)));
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
        prop_assert_eq!(readings_part(&input), None, "{}", atomos_hexadecimal::encode(&input));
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
        let input = bytes(encoding);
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
        read_first(&bytes("8180"), &shallow).map_err(|error| error.fault),
        Err(Fault::TooDeep)
    );
    assert!(ciborium_reads(&bytes("8180")).is_some());
    for (encoding, ciborium_bits) in [
        ("f97d00", 0x7ffc_0000_0000_0000_u64),
        ("fa7f800001", 0x7ff8_0000_2000_0000),
    ] {
        let input = bytes(encoding);
        let ours = read_first(&input, &COMPARED).expect("a NaN").0.value;
        assert!(beyond_ciborium(&ours), "{encoding}");
        let Some(ciborium::Value::Float(theirs)) = ciborium_reads(&input) else {
            panic!("{encoding}: ciborium reads a float");
        };
        assert_eq!(theirs.to_bits(), ciborium_bits, "{encoding}");
    }
    assert_eq!(ciborium_reads(&bytes("f7")), Some(ciborium::Value::Null));
    assert!(ciborium_reads(&bytes("e0")).is_none());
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
        assert_eq!(
            readings_part(&input),
            None,
            "{}",
            atomos_hexadecimal::encode(&input)
        );
    }
}

/// A case the bytes-broken property kept, as the bytes it found: the item,
/// the bytes after it, and the value RFC 8949 says the item is.
struct Kept {
    /// The case's seed in `differential.proptest-regressions`.
    seed: &'static str,
    /// The item's encoding.
    item: &'static str,
    /// The bytes after the item, which neither reader reads.
    after: &'static str,
    /// The item's value, read by hand by RFC 8949 sections 3, 3.3 and
    /// 3.4.
    value: Value,
}

/// The text the UTF-8 of `hexadecimal` is.
fn text_of(hexadecimal: &str) -> Value {
    Value::Text(String::from_utf8(bytes(hexadecimal)).expect("UTF-8"))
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
            value: map(vec![
                (Value::Null, Value::Null),
                (Value::Undefined, integer(0)),
            ]),
        },
        Kept {
            seed: "33f5c5c1",
            item: "ba00000003 f6 98 01 3a00000018 \
                   7a00000014 d1a8f3b7af975cf28796943145617df3b288916e \
                   9a00000001 fb7f2a6b53ba9e7f03 f7 fa5e8a1207",
            after: "f6",
            value: map(vec![
                (Value::Null, array(vec![integer(-25)])),
                (
                    text_of("d1a8f3b7af975cf28796943145617df3b288916e"),
                    array(vec![float(f64::from_bits(0x7f2a_6b53_ba9e_7f03))]),
                ),
                (
                    Value::Undefined,
                    float(f64::from(f32::from_bits(0x5e8a_1207))),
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
            value: map(vec![
                (Value::Null, integer(0x9fe6_10df_ada8_5046)),
                (
                    Value::Undefined,
                    tag(32, text_of("f2b3ba9ec2a5d1a8f1acba91f090938bf09f95b458")),
                ),
                (
                    array(vec![
                        Value::from(bytes("cac2c856afcb6ed921bfedaa3fed4b2c1af186235a")),
                        Value::from(bytes(
                            "fc04321cec0877a8f5fbd70262955a33e0739c28be445906298954",
                        )),
                    ]),
                    map(vec![]),
                ),
                (
                    Value::from(bytes(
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
            value: map(vec![
                (float(f64::from_bits(0x3e70_0000_0000_0000)), integer(-1)),
                (Value::Null, float(f64::from_bits(0x2ef7_ca89_df59_9ea0))),
                (
                    float(f64::from_bits(0xb9cc_3c8e_43ff_3a57)),
                    array(vec![
                        text_of("222a3df09cb7a25b7460f2b991a7"),
                        Value::from(bytes(
                            "533c7c1986c9f8bb71187e975eaa46ec94691b1b963a00ae1b15d200872329da25",
                        )),
                    ]),
                ),
                (Value::Undefined, integer(24)),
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
        value: array(vec![
            float(f64::from_bits(0x6b5a_a7a1_6426_b2a7)),
            text_of(""),
            map(vec![
                (Value::Null, Value::from(bytes("3e49b2180c"))),
                (
                    Value::Undefined,
                    float(f64::from_bits(0x3690_0000_0000_0000)),
                ),
            ]),
            Value::Null,
            text_of("efbbbf53057ff2ad97b1555c7c6d5c3a"),
        ]),
    }
}

/// A map with `null` and `undefined` as keys, as the item or inside one, is
/// read by atomos-cbor as RFC 8949 says, with two keys, which are not
/// equal (section 5.6.1), and by ciborium as the same pairs, `null` twice:
/// each case the bytes-broken property kept from 2026-12-25 to 12-30.
///
/// Verifies: REQ-CBOR-1, REQ-CBOR-2. Technique: partition. Oracle: specification -- RFC 8949 sections 3, 3.3, 3.4 and 5.6.1, each case read by hand.
#[test]
fn a_map_with_null_and_undefined_as_keys_is_read_with_both_keys() {
    for kept in kept_cases() {
        let item = bytes(kept.item);
        let input = [item.as_slice(), &bytes(kept.after)].concat();
        let (ours, end) = read_first(&input, &COMPARED).expect(kept.seed);
        assert_eq!(
            (&ours.value, end),
            (&kept.value, item.len()),
            "{}",
            kept.seed
        );
        let theirs = from_ciborium(ciborium_reads(&input).expect(kept.seed));
        assert!(a_key_twice(&theirs), "{}: {theirs:?}", kept.seed);
        assert_eq!(theirs, held(&kept.value), "{}", kept.seed);
    }
}

/// Whether `held` holds a map with a key twice, at any depth.
fn a_key_twice(held: &Held) -> bool {
    match held {
        Held::Leaf(_) => false,
        Held::Array(items) => items.iter().any(a_key_twice),
        Held::Map(pairs) => {
            pairs
                .windows(2)
                .any(|two| matches!(two, [(first, _), (second, _)] if first == second))
                || pairs
                    .iter()
                    .any(|(key, value)| a_key_twice(key) || a_key_twice(value))
        }
        Held::Tag(_, content) => a_key_twice(content),
    }
}

/// Maps whose keys differ only by `null` and `undefined`, at the top or at
/// any depth inside a key, and maps whose keys differ by more.
const KEYS: [(&str, bool); 10] = [
    ("a2 f600 f701", true),
    ("a2 81f6 00 81f7 01", true),
    ("a2 d820f6 00 d820f7 01", true),
    ("a2 a1f600 01 a1f700 02", true),
    ("a1 a2f600f701 02", true),
    ("a1 00 a2f600f701", true),
    ("81 a2f600f701", true),
    ("a2 f6f7 01f7", false),
    ("a2 81f6 00 82f7f7 01", false),
    ("a2 a1f600 01 a1f701 02", false),
];

/// Keys that differ only by `null` and `undefined`, at any depth inside
/// them, are one key twice in ciborium's data model, and only those; both
/// readers' pairs are compared all the same, and agree.
///
/// Verifies: REQ-CBOR-1. Technique: differential, partition. Oracle: reference.
#[test]
fn keys_that_differ_only_by_undefined_are_one_key_twice_in_ciborium_s_model() {
    for (encoding, twice) in KEYS {
        let input = bytes(encoding);
        let theirs = from_ciborium(ciborium_reads(&input).expect(encoding));
        assert_eq!(a_key_twice(&theirs), twice, "{encoding}: {theirs:?}");
        assert_eq!(readings_part(&input), None, "{encoding}");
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
                if keys.insert(held(&key)) {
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
/// `null` and `undefined` -- the first or the last -- parts from
/// ciborium's, in each map of [`KEYS`] that has such keys and in each kept
/// case; where no keys differ so, nothing is lost.
///
/// Verifies: REQ-CBOR-1. Technique: differential, partition. Oracle: reference.
#[test]
fn a_reading_that_lost_one_of_two_keys_differing_only_by_undefined_is_found() {
    let kept = kept_cases()
        .into_iter()
        .map(|kept| (format!("{}{}", kept.item, kept.after), true));
    let keys = KEYS
        .into_iter()
        .map(|(encoding, twice)| (encoding.to_owned(), twice));
    for (encoding, twice) in kept.chain(keys) {
        let input = bytes(&encoding);
        let ours = read_first(&input, &COMPARED).expect(&encoding).0.value;
        for last in [false, true] {
            let lost = one_key_kept(&ours, last);
            assert_eq!(lost != ours, twice, "{encoding}: {lost:?}");
            assert_eq!(
                parting(Ok(&lost), ciborium_reads(&input)).is_some(),
                twice,
                "{encoding}: {lost:?}"
            );
        }
    }
}
