// SPDX-License-Identifier: MIT OR Apache-2.0

//! The `Value` as serde's data model meets it, both ways: a `Value`, owned
//! and borrowed, as the deserializer of every type serde knows -- each
//! integer width, the floats, `char`, strings and bytes, options, the unit
//! and unit structs, newtype, tuple and plain structs, sequences, tuples,
//! maps, every kind of enum variant, identifiers and ignored values -- and
//! of a map's keys of every type; a `Value` made by any deserializer; every
//! type serde serializes made a `Value`, its map keys of every type among
//! it, and refused where JSON has no form for it; and the `Value`'s own
//! conversions, accessors, indexing and comparisons with Rust's values.
//!
//! Technique: differential against the unchanged `serde_json` 1.0.158 over
//! the product of every type and a partition of JSON values -- each kind,
//! each enum shape, each width's edge -- with the expected values of the
//! readable cases written out; partition for the accessors and indexing,
//! each kind of value once. Oracle: `serde_json` 1.0.158 itself, and the
//! texts its documentation and the panics' messages give.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::panic::{self, AssertUnwindSafe};

use atomos_json::{Map, Number, Value, json, to_value};
use serde::de::value::{BytesDeserializer, F64Deserializer, I128Deserializer, U128Deserializer};
use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Serialize, Serializer, forward_to_deserialize_any};

#[path = "common/theirs.rs"]
mod theirs;

/// A unit struct.
#[derive(Debug, Serialize, Deserialize)]
struct ModelUnit;

/// A newtype struct.
#[derive(Debug, Serialize, Deserialize)]
struct ModelNewtype(u8);

/// A tuple struct.
#[derive(Debug, Serialize, Deserialize)]
struct ModelPair(u8, u8);

/// A struct of two fields.
#[derive(Debug, Serialize, Deserialize)]
struct ModelFields {
    /// The first.
    a: u8,
    /// The second, absent as none.
    b: Option<u8>,
}

/// An enum of every kind of variant.
#[derive(Debug, Serialize, Deserialize)]
enum ModelKinds {
    /// A unit variant.
    Unit,
    /// A newtype variant.
    Newtype(u8),
    /// A tuple variant.
    Pair(u8, u8),
    /// A tuple variant of no field.
    Empty(),
    /// A struct variant.
    Fields {
        /// Its field.
        a: u8,
    },
}

/// Bytes, as serde's `deserialize_bytes` and `serialize_bytes` take them.
#[derive(Debug)]
struct ModelBytes(Vec<u8>);

impl Serialize for ModelBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for ModelBytes {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// The visitor of bytes.
        struct BytesVisitor;
        impl<'de> Visitor<'de> for BytesVisitor {
            type Value = ModelBytes;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("bytes")
            }
            fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<ModelBytes, E> {
                Ok(ModelBytes(bytes.to_vec()))
            }
            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<ModelBytes, E> {
                Ok(ModelBytes(text.as_bytes().to_vec()))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<ModelBytes, A::Error> {
                let mut bytes = Vec::new();
                while let Some(byte) = sequence.next_element()? {
                    bytes.push(byte);
                }
                Ok(ModelBytes(bytes))
            }
        }
        deserializer.deserialize_bytes(BytesVisitor)
    }
}

/// Bytes asked for by `deserialize_byte_buf`.
#[derive(Debug)]
struct ModelByteBuf(ModelBytes);

impl Serialize for ModelByteBuf {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ModelByteBuf {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// The visitor of bytes, asked by `deserialize_byte_buf`.
        struct ByteBufVisitor;
        impl<'de> Visitor<'de> for ByteBufVisitor {
            type Value = ModelByteBuf;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a byte buffer")
            }
            fn visit_string<E: serde::de::Error>(self, text: String) -> Result<ModelByteBuf, E> {
                Ok(ModelByteBuf(ModelBytes(text.into_bytes())))
            }
            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<ModelByteBuf, E> {
                Ok(ModelByteBuf(ModelBytes(text.as_bytes().to_vec())))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<ModelByteBuf, A::Error> {
                let mut bytes = Vec::new();
                while let Some(byte) = sequence.next_element()? {
                    bytes.push(byte);
                }
                Ok(ModelByteBuf(ModelBytes(bytes)))
            }
        }
        deserializer.deserialize_byte_buf(ByteBufVisitor)
    }
}

/// What `IgnoredAny` makes of anything, written as `null`.
#[derive(Debug)]
struct ModelIgnored;

impl Serialize for ModelIgnored {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_unit()
    }
}

impl<'de> Deserialize<'de> for ModelIgnored {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        IgnoredAny::deserialize(deserializer).map(|_| ModelIgnored)
    }
}

/// A sequence read by a visitor that takes its first element alone.
#[derive(Debug)]
struct ModelFirst(Option<u8>);

impl Serialize for ModelFirst {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ModelFirst {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// The visitor that stops after one element.
        struct FirstVisitor;
        impl<'de> Visitor<'de> for FirstVisitor {
            type Value = ModelFirst;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a sequence")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<ModelFirst, A::Error> {
                let hint = sequence.size_hint();
                let first = sequence.next_element()?;
                assert_eq!(
                    hint,
                    Some(usize::from(first.is_some()) + sequence.size_hint().unwrap_or(0))
                );
                Ok(ModelFirst(first))
            }
        }
        deserializer.deserialize_seq(FirstVisitor)
    }
}

/// A name read by `deserialize_identifier`, as a field's or a variant's
/// name is.
#[derive(Debug)]
struct ModelIdentifier(String);

impl Serialize for ModelIdentifier {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ModelIdentifier {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// The visitor of a name.
        struct IdentifierVisitor;
        impl Visitor<'_> for IdentifierVisitor {
            type Value = ModelIdentifier;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an identifier")
            }
            fn visit_str<E: serde::de::Error>(self, name: &str) -> Result<ModelIdentifier, E> {
                Ok(ModelIdentifier(name.to_owned()))
            }
        }
        deserializer.deserialize_identifier(IdentifierVisitor)
    }
}

/// A map read by a visitor that asks for a value before any key.
#[derive(Debug)]
struct ModelValueBeforeKey;

impl Serialize for ModelValueBeforeKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_unit()
    }
}

impl<'de> Deserialize<'de> for ModelValueBeforeKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// The visitor that asks for a value first.
        struct ValueFirstVisitor;
        impl<'de> Visitor<'de> for ValueFirstVisitor {
            type Value = ModelValueBeforeKey;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a map")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<ModelValueBeforeKey, A::Error> {
                map.next_value::<IgnoredAny>()?;
                Ok(ModelValueBeforeKey)
            }
        }
        deserializer.deserialize_map(ValueFirstVisitor)
    }
}

/// A value of a test type as text: what it was read as, or the refusal.
fn told<T: Serialize, E: fmt::Display>(read: Result<T, E>) -> String {
    match read {
        Ok(value) => serde_json::to_string(&value).unwrap(),
        Err(refused) => refused.to_string(),
    }
}

/// A value of a test type as `serde_json` read it, as text: what it was
/// read as, or `theirs::REFUSED`.
fn told_theirs<T: Serialize>(read: Result<T, serde_json::Error>) -> String {
    theirs::told(read, |value| serde_json::to_string(&value).unwrap())
}

/// What each type makes of `text` read as a `Value`: by atomos-json owned
/// and borrowed, by `serde_json` owned and borrowed, each its type's name
/// first.
fn each_type_reads(text: &str) -> Vec<(&'static str, [String; 4])> {
    let ours: Value = atomos_json::from_str(text).unwrap();
    let theirs: serde_json::Value = serde_json::from_str(text).unwrap();
    macro_rules! each {
        ($($ty:ty),* $(,)?) => {
            vec![$((stringify!($ty), [
                told(<$ty>::deserialize(ours.clone())),
                told(<$ty>::deserialize(&ours)),
                told_theirs(<$ty>::deserialize(theirs.clone())),
                told_theirs(<$ty>::deserialize(&theirs)),
            ])),*]
        };
    }
    each!(
        bool,
        i8,
        i16,
        i32,
        i64,
        i128,
        u8,
        u16,
        u32,
        u64,
        u128,
        f32,
        f64,
        char,
        String,
        Cow<'static, str>,
        ModelBytes,
        ModelByteBuf,
        Option<u8>,
        (),
        ModelUnit,
        ModelNewtype,
        ModelPair,
        ModelFields,
        Vec<u8>,
        (u8,),
        (u8, u8, u8),
        BTreeMap<String, u8>,
        ModelKinds,
        ModelIgnored,
        ModelFirst,
        ModelIdentifier,
        ModelValueBeforeKey,
        Value,
    )
}

/// The JSON values each type is read from: each kind, each width's edge,
/// and each shape an enum's variant is written in or mistaken for.
const READ_FROM: [&str; 32] = [
    "null",
    "true",
    "7",
    "-7",
    "300",
    "-70000",
    "2.5",
    "18446744073709551615",
    "\"a\"",
    "\"ab\"",
    "\"Unit\"",
    "\"Newtype\"",
    "\"Pair\"",
    "\"Fields\"",
    "[]",
    "[1]",
    "[1,2]",
    "[1,2,3]",
    "{}",
    "{\"a\":1}",
    "{\"a\":1,\"b\":2}",
    "{\"Unit\":null}",
    "{\"Unit\":1}",
    "{\"Newtype\":5}",
    "{\"Pair\":[1,2]}",
    "{\"Pair\":[]}",
    "{\"Pair\":1}",
    "{\"Empty\":[]}",
    "{\"Fields\":{\"a\":1}}",
    "{\"Fields\":[1]}",
    "{\"Fields\":1}",
    "{\"Unit\":null,\"Newtype\":1}",
];

/// The readings in which atomos-json departs from `serde_json` on
/// purpose, each the type, the text, and what atomos-json reads: a tuple
/// variant's empty array is read as the variant's fields -- an empty
/// tuple variant read, one of two fields refused for its length --
/// where `serde_json` hands the variant's visitor a unit, which no
/// derived visitor takes, so that a variant `serde_json` writes as
/// `{"Empty":[]}` did not read back.
const DEPARTURES: [(&str, &str, &str); 2] = [
    (
        "ModelKinds",
        "{\"Pair\":[]}",
        "invalid length 0, expected tuple variant ModelKinds::Pair with 2 elements",
    ),
    ("ModelKinds", "{\"Empty\":[]}", "{\"Empty\":[]}"),
];

/// A `Value`, owned and borrowed, gives every type what `serde_json`'s
/// `Value` gives it, read, or refused -- its refusal naming the kind of what
/// it found where `serde_json`'s names the value -- but for the departures
/// listed, where it gives what they say.
#[test]
fn a_value_deserialises_every_type_as_serde_json_s_does() {
    let mut differences = Vec::new();
    for text in READ_FROM {
        for (name, [owned, borrowed, mut their_owned, mut their_borrowed]) in each_type_reads(text)
        {
            if let Some((_, _, ours)) = DEPARTURES
                .iter()
                .find(|(departing, input, _)| *departing == name && *input == text)
            {
                their_owned = (*ours).to_owned();
                their_borrowed = (*ours).to_owned();
            }
            if !theirs::agree(&owned, &their_owned) {
                differences.push(format!(
                    "{name} from owned {text}: {owned} and {their_owned}"
                ));
            }
            if !theirs::agree(&borrowed, &their_borrowed) {
                differences.push(format!(
                    "{name} from borrowed {text}: {borrowed} and {their_borrowed}"
                ));
            }
        }
    }
    assert!(differences.is_empty(), "{differences:#?}");
}

/// What a type is read as from `text`, owned and borrowed, which must
/// agree.
fn read_from<T: for<'de> Deserialize<'de> + Serialize>(text: &str) -> String {
    let value: Value = atomos_json::from_str(text).unwrap();
    let owned = told(T::deserialize(value.clone()));
    let borrowed = told(T::deserialize(&value));
    assert_eq!(owned, borrowed, "{text}");
    owned
}

/// The readings serde's data model asks for are those its documentation
/// gives: each a value or a refusal naming what was found and expected.
#[test]
fn a_value_reads_each_shape_of_the_data_model() {
    let cases: [(String, &str); 27] = [
        (read_from::<i8>("-7"), "-7"),
        (
            read_from::<u8>("300"),
            "invalid value: an integer, expected u8",
        ),
        (read_from::<u8>("\"a\""), "invalid type: text, expected u8"),
        (
            read_from::<bool>("2.5"),
            "invalid type: a floating-point number, expected a boolean",
        ),
        (
            read_from::<String>("-7"),
            "invalid type: an integer, expected a string",
        ),
        (read_from::<char>("\"a\""), "\"a\""),
        (read_from::<ModelBytes>("[1,2]"), "[1,2]"),
        (read_from::<ModelBytes>("\"ab\""), "[97,98]"),
        (
            read_from::<ModelByteBuf>("true"),
            "invalid type: a boolean, expected a byte buffer",
        ),
        (read_from::<Option<u8>>("null"), "null"),
        (read_from::<Option<u8>>("7"), "7"),
        (
            read_from::<()>("[]"),
            "invalid type: a sequence, expected unit",
        ),
        (read_from::<ModelUnit>("null"), "null"),
        (read_from::<ModelNewtype>("7"), "7"),
        (read_from::<ModelPair>("[1,2]"), "[1,2]"),
        (read_from::<ModelFields>("[1,2]"), "{\"a\":1,\"b\":2}"),
        (
            read_from::<ModelFields>("{\"a\":1}"),
            "{\"a\":1,\"b\":null}",
        ),
        (
            read_from::<ModelFields>("7"),
            "invalid type: an integer, expected struct ModelFields",
        ),
        (
            read_from::<(u8,)>("[1,2]"),
            "invalid length 2, expected fewer elements in array",
        ),
        (
            read_from::<ModelKinds>("{\"Pair\":[]}"),
            "invalid length 0, expected tuple variant ModelKinds::Pair with 2 elements",
        ),
        (
            read_from::<ModelKinds>("\"Newtype\""),
            "invalid type: a unit variant, expected newtype variant",
        ),
        (
            read_from::<ModelKinds>("{\"Fields\":1}"),
            "invalid type: an integer, expected struct variant",
        ),
        (
            read_from::<ModelKinds>("7"),
            "invalid type: an integer, expected string or map",
        ),
        (read_from::<ModelIgnored>("{\"a\":[1]}"), "null"),
        (read_from::<ModelIdentifier>("\"name\""), "\"name\""),
        (
            read_from::<ModelIdentifier>("7"),
            "invalid type: an integer, expected an identifier",
        ),
        (
            read_from::<ModelValueBeforeKey>("{\"a\":1}"),
            "value is missing",
        ),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .filter(|(read, expected)| read != expected)
        .map(|(read, expected)| format!("{read} where {expected}"))
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A borrowed string is read from a borrowed `Value` and refused from an
/// owned one, whose string is gone when the read ends.
#[test]
fn a_borrowed_string_is_read_only_from_a_borrowed_value() {
    let value = json!("text");
    assert_eq!(<&str>::deserialize(&value).unwrap(), "text");
    let refused = <&str>::deserialize(value.clone()).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "invalid type: text, expected a borrowed string"
    );
    let refused = <&str>::deserialize(&json!(1)).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "invalid type: an integer, expected a borrowed string"
    );
    let identifier = ModelFields::deserialize(&json!({"a": 1, "b": null, "c": 3})).unwrap();
    assert_eq!((identifier.a, identifier.b), (1, None));
}

/// Pairs read from a map by its key's own `Deserialize`, in order, with
/// no ordering asked of the key.
#[derive(Debug)]
struct ModelPairs<K>(Vec<(K, u8)>);

impl<'de, K: Deserialize<'de>> Deserialize<'de> for ModelPairs<K> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// The visitor of the pairs.
        struct PairsVisitor<K>(std::marker::PhantomData<K>);
        impl<'de, K: Deserialize<'de>> Visitor<'de> for PairsVisitor<K> {
            type Value = ModelPairs<K>;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a map")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ModelPairs<K>, A::Error> {
                let mut pairs = Vec::new();
                while let Some(pair) = map.next_entry()? {
                    pairs.push(pair);
                }
                Ok(ModelPairs(pairs))
            }
        }
        deserializer.deserialize_map(PairsVisitor(std::marker::PhantomData))
    }
}

impl<K: Serialize> Serialize for ModelPairs<K> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for pair in &self.0 {
            sequence.serialize_element(pair)?;
        }
        sequence.end()
    }
}

/// A unit-variant enum read as a map's key.
#[derive(Debug, Serialize, Deserialize)]
enum ModelKeyVariant {
    /// The one variant.
    Unit,
    /// A newtype variant no key can name.
    Newtype(u8),
}

/// A newtype of a string, read as a map's key.
#[derive(Debug, Serialize, Deserialize)]
struct ModelKeyName(String);

/// What each key type makes of the one key of `text` read as a `Value`:
/// by atomos-json owned and borrowed, by `serde_json` owned and borrowed.
fn each_key_type_reads(text: &str) -> Vec<(&'static str, [String; 4])> {
    let ours: Value = atomos_json::from_str(text).unwrap();
    let theirs: serde_json::Value = serde_json::from_str(text).unwrap();
    macro_rules! each {
        ($($ty:ty),* $(,)?) => {
            vec![$((stringify!($ty), [
                told(ModelPairs::<$ty>::deserialize(ours.clone())),
                told(ModelPairs::<$ty>::deserialize(&ours)),
                told_theirs(ModelPairs::<$ty>::deserialize(theirs.clone())),
                told_theirs(ModelPairs::<$ty>::deserialize(&theirs)),
            ])),*]
        };
    }
    each!(
        bool,
        i8,
        i16,
        i32,
        i64,
        i128,
        u8,
        u16,
        u32,
        u64,
        u128,
        f32,
        f64,
        char,
        String,
        Option<String>,
        ModelKeyVariant,
        ModelKeyName,
        (),
        Vec<u8>,
        ModelIgnored,
    )
}

/// A map's key, owned and borrowed, is read as each key type as
/// `serde_json` reads it: a number from its digits, a boolean from its word,
/// a variant from its name, and refused where it is none of them.
#[test]
fn a_map_key_deserialises_every_type_as_serde_json_s_does() {
    let mut differences = Vec::new();
    for key in [
        "1",
        "-1",
        "300",
        "1.5",
        "true",
        "false",
        "x",
        "xy",
        " 1",
        "1 ",
        "",
        "Unit",
        "Newtype",
        "18446744073709551616",
        "-170141183460469231731687303715884105728",
        "1e400",
    ] {
        let text = format!("{{{key:?}:1}}");
        for (name, [owned, borrowed, their_owned, their_borrowed]) in each_key_type_reads(&text) {
            if !theirs::agree(&owned, &their_owned) || !theirs::agree(&borrowed, &their_borrowed) {
                differences.push(format!(
                    "{name} from {text}: {owned} | {borrowed} and {their_owned} | {their_borrowed}"
                ));
            }
        }
    }
    assert!(differences.is_empty(), "{differences:#?}");
}

/// The readings of a key are those the map's key rules give: digits for a
/// number, the words for a boolean, a variant's name for an enum.
#[test]
fn a_map_key_reads_as_its_type_or_is_refused() {
    let key = |text: &str| -> Value { atomos_json::from_str(text).unwrap() };
    assert_eq!(
        told(ModelPairs::<i8>::deserialize(&key("{\"-1\":1}"))),
        "[[-1,1]]"
    );
    assert_eq!(
        told(ModelPairs::<f32>::deserialize(key("{\"1.5\":1}"))),
        "[[1.5,1]]"
    );
    assert_eq!(
        told(ModelPairs::<u8>::deserialize(key("{\"x\":1}"))),
        "invalid value: expected key to be a number in quotes"
    );
    assert_eq!(
        told(ModelPairs::<bool>::deserialize(key("{\"false\":1}"))),
        "[[false,1]]"
    );
    assert_eq!(
        told(ModelPairs::<bool>::deserialize(key("{\"yes\":1}"))),
        "invalid type: text, expected a boolean"
    );
    assert_eq!(
        told(ModelPairs::<ModelKeyVariant>::deserialize(key(
            "{\"Unit\":1}"
        ))),
        "[[\"Unit\",1]]"
    );
    assert_eq!(
        told(ModelPairs::<Option<String>>::deserialize(&key("{\"k\":1}"))),
        "[[\"k\",1]]"
    );
    assert_eq!(
        told(ModelPairs::<ModelKeyName>::deserialize(&key("{\"k\":1}"))),
        "[[\"k\",1]]"
    );
    let borrowed = key("{\"k\":1}");
    let pairs = ModelPairs::<&str>::deserialize(&borrowed).unwrap();
    assert_eq!(pairs.0, [("k", 1)]);
}

/// A deserializer of an option, for what makes a `Value` of one.
struct ModelOptionGiver(Option<u8>);

impl<'de> serde::Deserializer<'de> for ModelOptionGiver {
    type Error = atomos_json::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.0 {
            None => visitor.visit_none(),
            Some(byte) => visitor.visit_some(serde::de::value::U8Deserializer::new(byte)),
        }
    }

    forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct enum identifier ignored_any
    }
}

/// A `Value` is made by any deserializer: 128-bit integers within 64 bits
/// as numbers and beyond them refused, a float that is not finite as
/// `null`, an option as `null` or its contents, and bytes refused as no
/// JSON value.
#[test]
fn a_value_is_made_by_any_deserializer() {
    type Refusal = atomos_json::Error;
    assert_eq!(
        Value::deserialize(I128Deserializer::<Refusal>::new(-5)).unwrap(),
        json!(-5)
    );
    assert_eq!(
        Value::deserialize(U128Deserializer::<Refusal>::new(5)).unwrap(),
        json!(5)
    );
    assert_eq!(
        Value::deserialize(U128Deserializer::<Refusal>::new(u128::MAX))
            .unwrap_err()
            .to_string(),
        "JSON number out of range"
    );
    assert_eq!(
        Value::deserialize(F64Deserializer::<Refusal>::new(f64::NAN)).unwrap(),
        Value::Null
    );
    assert_eq!(
        Value::deserialize(ModelOptionGiver(None)).unwrap(),
        Value::Null
    );
    assert_eq!(
        Value::deserialize(ModelOptionGiver(Some(4))).unwrap(),
        json!(4)
    );
    let refused = Value::deserialize(serde::de::value::MapDeserializer::<_, Refusal>::new(
        [(1_u8, 2_u8)].into_iter(),
    ))
    .unwrap_err();
    assert_eq!(
        refused.to_string(),
        "invalid type: an integer, expected a string key"
    );
    let refused = Value::deserialize(BytesDeserializer::<Refusal>::new(b"x")).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "invalid type: bytes, expected any valid JSON value"
    );
    assert_eq!("[1]".parse::<Value>().unwrap(), json!([1]));
    assert!("[".parse::<Value>().is_err());
}

/// A map of one entry whose key is the value given, as `Serialize` writes
/// it.
struct ModelKeyed<K>(K);

impl<K: Serialize> Serialize for ModelKeyed<K> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry(&self.0, &0)?;
        map.end()
    }
}

/// A value written through `collect_str`, its `Display` text.
struct ModelShown;

impl fmt::Display for ModelShown {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("shown")
    }
}

impl Serialize for ModelShown {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// A map whose value comes before its key, a fault of its `Serialize`.
struct ModelValueFirst;

impl Serialize for ModelValueFirst {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_value(&1)?;
        map.end()
    }
}

/// A tuple-struct of two fields, written by `serialize_tuple_struct`.
#[derive(Serialize)]
struct ModelTupleOut(u8, ModelKeyed<()>);

/// An enum whose variants each hold a value that cannot be written.
#[derive(Serialize)]
enum ModelBadVariants {
    /// A newtype variant.
    Newtype(ModelKeyed<()>),
    /// A tuple variant.
    Pair(u8, ModelKeyed<()>),
    /// A struct variant.
    Fields {
        /// Its field.
        a: ModelKeyed<()>,
    },
}

/// Whatever atomos-json makes of `value` as a `Value` and as text, and
/// what `serde_json` makes of it, written as text or refused.
fn made<T: Serialize>(value: &T) -> [String; 4] {
    [
        told(to_value(value)),
        match atomos_json::to_string(value) {
            Ok(text) => text,
            Err(refused) => refused.to_string(),
        },
        told(serde_json::to_value(value)),
        match serde_json::to_string(value) {
            Ok(text) => text,
            Err(refused) => refused.to_string(),
        },
    ]
}

/// Every type serde serializes is made a `Value` and written as text as
/// `serde_json` makes and writes it, with the expected forms below -- but a
/// float that is not finite, which is refused as a value and as text, where
/// `serde_json` makes and writes `null` (REQ-FORMAT-311).
#[test]
fn every_serialised_type_is_made_a_value_as_serde_json_makes_it() {
    let [value, text, their_value, their_text] = made(&f32::NAN);
    assert_eq!([their_value, their_text], ["null", "null"]);
    assert_eq!(
        [value, text],
        ["NaN is no number JSON writes (RFC 8259 6), at the value itself"; 2]
    );
    let cases: [([String; 4], &str); 21] = [
        (made(&true), "true"),
        (made(&-1_i8), "-1"),
        (made(&-1_i16), "-1"),
        (made(&-1_i32), "-1"),
        (made(&1_u16), "1"),
        (made(&1_u32), "1"),
        (made(&i128::from(i64::MIN)), "-9223372036854775808"),
        (made(&(i128::from(i64::MIN) - 1)), "number out of range"),
        (made(&u128::from(u64::MAX)), "18446744073709551615"),
        (made(&1.5_f32), "1.5"),
        (made(&'c'), "\"c\""),
        (made(&ModelBytes(vec![1, 2])), "[1,2]"),
        (made(&ModelUnit), "null"),
        (made(&ModelNewtype(3)), "3"),
        (made(&ModelPair(1, 2)), "[1,2]"),
        (made(&ModelKinds::Unit), "\"Unit\""),
        (made(&ModelKinds::Newtype(1)), "{\"Newtype\":1}"),
        (made(&ModelKinds::Pair(1, 2)), "{\"Pair\":[1,2]}"),
        (made(&ModelKinds::Fields { a: 1 }), "{\"Fields\":{\"a\":1}}"),
        (made(&Some(ModelShown)), "\"shown\""),
        (made(&None::<u8>), "null"),
    ];
    for ([value, text, their_value, their_text], expected) in cases {
        assert_eq!(value, expected);
        assert_eq!(their_value, expected);
        if expected != "number out of range" {
            assert_eq!(text, expected);
            assert_eq!(their_text, expected);
        }
    }
}

/// A map's key of every type is made a string -- a number's digits, a
/// float's shortest text, a boolean's word, a variant's name, a newtype's
/// contents, a displayed value's text -- as `serde_json` makes it; a key of
/// any other type, and a float that is not finite, is refused.
#[test]
fn a_map_key_of_every_type_is_made_as_serde_json_makes_it() {
    let cases: [([String; 4], &str); 31] = [
        (made(&ModelKeyed(true)), "{\"true\":0}"),
        (made(&ModelKeyed(false)), "{\"false\":0}"),
        (made(&ModelKeyed(-1_i8)), "{\"-1\":0}"),
        (made(&ModelKeyed(-1_i16)), "{\"-1\":0}"),
        (made(&ModelKeyed(-1_i32)), "{\"-1\":0}"),
        (made(&ModelKeyed(-1_i64)), "{\"-1\":0}"),
        (made(&ModelKeyed(-1_i128)), "{\"-1\":0}"),
        (made(&ModelKeyed(1_u8)), "{\"1\":0}"),
        (made(&ModelKeyed(1_u16)), "{\"1\":0}"),
        (made(&ModelKeyed(1_u32)), "{\"1\":0}"),
        (made(&ModelKeyed(1_u64)), "{\"1\":0}"),
        (
            made(&ModelKeyed(u128::MAX)),
            "{\"340282366920938463463374607431768211455\":0}",
        ),
        (made(&ModelKeyed(1.5_f32)), "{\"1.5\":0}"),
        (made(&ModelKeyed(-0.25_f64)), "{\"-0.25\":0}"),
        (
            made(&ModelKeyed(f32::INFINITY)),
            "float key must be finite (got NaN or +/-inf)",
        ),
        (
            made(&ModelKeyed(f64::NAN)),
            "float key must be finite (got NaN or +/-inf)",
        ),
        (made(&ModelKeyed('k')), "{\"k\":0}"),
        (made(&ModelKeyed("k")), "{\"k\":0}"),
        (made(&ModelKeyed(ModelKeyVariant::Unit)), "{\"Unit\":0}"),
        (made(&ModelKeyed(ModelKeyName("n".to_owned()))), "{\"n\":0}"),
        (made(&ModelKeyed(ModelShown)), "{\"shown\":0}"),
        (
            made(&ModelKeyed(ModelBytes(vec![1]))),
            "key must be a string",
        ),
        (made(&ModelKeyed(())), "key must be a string"),
        (made(&ModelKeyed(ModelUnit)), "key must be a string"),
        (
            made(&ModelKeyed(ModelKeyVariant::Newtype(1))),
            "key must be a string",
        ),
        (made(&ModelKeyed(None::<u8>)), "key must be a string"),
        (made(&ModelKeyed(vec![1_u8])), "key must be a string"),
        (made(&ModelKeyed((1_u8, 2_u8))), "key must be a string"),
        (made(&ModelKeyed(ModelPair(1, 2))), "key must be a string"),
        (
            made(&ModelKeyed(ModelKinds::Pair(1, 2))),
            "key must be a string",
        ),
        (
            made(&ModelKeyed(ModelKinds::Fields { a: 1 })),
            "key must be a string",
        ),
    ];
    let mut differences = Vec::new();
    for (index, ([value, text, their_value, their_text], expected)) in cases.iter().enumerate() {
        if [value, text, their_value, their_text]
            .iter()
            .any(|made| made != expected)
        {
            differences.push(format!(
                "case {index}: {value} {text} {their_value} {their_text}"
            ));
        }
    }
    assert!(differences.is_empty(), "{differences:#?}");
    let [value, text, their_value, their_text] = made(&ModelKeyed(Some(1_u8)));
    assert_eq!(
        [value, text, their_value, their_text],
        ["{\"1\":0}", "{\"1\":0}", "{\"1\":0}", "{\"1\":0}"],
        "a key of some value is the value's key, in a Value and written (`serde_json` pull request 1408)"
    );
    let [value, ..] = made(&ModelKeyed(BTreeMap::from([(1, 2)])));
    assert_eq!(value, "key must be a string");
    let [value, ..] = made(&ModelKeyed(ModelFields { a: 1, b: None }));
    assert_eq!(value, "key must be a string");
}

/// A refusal deep inside a value -- an element of a sequence, a tuple, a
/// tuple struct, a field of every kind of variant, a map's value -- is the
/// refusal of the whole; a map's value before its key is refused as the
/// fault it is.
#[test]
fn a_refusal_inside_a_value_refuses_the_whole() {
    let refused = "key must be a string";
    assert_eq!(told(to_value(vec![ModelKeyed(())])), refused);
    assert_eq!(told(to_value((1, ModelKeyed(())))), refused);
    assert_eq!(told(to_value(ModelTupleOut(1, ModelKeyed(())))), refused);
    assert_eq!(
        told(to_value(ModelBadVariants::Newtype(ModelKeyed(())))),
        refused
    );
    assert_eq!(
        told(to_value(ModelBadVariants::Pair(1, ModelKeyed(())))),
        refused
    );
    assert_eq!(
        told(to_value(ModelBadVariants::Fields { a: ModelKeyed(()) })),
        refused
    );
    assert_eq!(
        told(to_value(BTreeMap::from([(
            "k",
            ModelBadVariants::Pair(1, ModelKeyed(()))
        )]))),
        refused
    );
    assert_eq!(
        told(to_value(ModelValueFirst)),
        "serialize_value called before serialize_key"
    );
}

/// Every conversion into a `Value` gives the value it names: integers and
/// floats as numbers -- a float that is not finite as `null` -- booleans,
/// strings borrowed, owned and copied on write, numbers, maps, vectors,
/// arrays and slices of anything convertible, collections of values and
/// of pairs, the unit and options.
#[test]
fn every_conversion_gives_the_value_it_names() {
    let conversions: [(Value, &str); 30] = [
        (Value::from(-1_i8), "-1"),
        (Value::from(-1_i16), "-1"),
        (Value::from(-1_i32), "-1"),
        (Value::from(-1_i64), "-1"),
        (Value::from(-1_isize), "-1"),
        (Value::from(1_u8), "1"),
        (Value::from(1_u16), "1"),
        (Value::from(1_u32), "1"),
        (Value::from(1_u64), "1"),
        (Value::from(1_usize), "1"),
        (Value::from(0.5_f32), "0.5"),
        (Value::from(f32::NAN), "null"),
        (Value::from(0.5_f64), "0.5"),
        (Value::from(f64::INFINITY), "null"),
        (Value::from(true), "true"),
        (Value::from("s"), "\"s\""),
        (Value::from(String::from("s")), "\"s\""),
        (Value::from(Cow::Borrowed("b")), "\"b\""),
        (Value::from(Cow::<str>::Owned("o".to_owned())), "\"o\""),
        (Value::from(Number::from(9)), "9"),
        (Value::from(Map::new()), "{}"),
        (Value::from(vec![1, 2]), "[1,2]"),
        (Value::from([true, false]), "[true,false]"),
        (Value::from(&["a", "b"][..]), "[\"a\",\"b\"]"),
        ((1..=3).collect::<Value>(), "[1,2,3]"),
        ([("k", 1)].into_iter().collect::<Value>(), "{\"k\":1}"),
        (Value::from(()), "null"),
        (Value::from(None::<u8>), "null"),
        (Value::from(Some("x")), "\"x\""),
        (Value::from(Some(Some(2))), "2"),
    ];
    for (value, text) in conversions {
        assert_eq!(value.to_string(), text);
    }
}

/// Each kind of value answers each accessor: its own `as_` gives its
/// contents and its `is_` true; every other gives none and false.
#[test]
fn each_kind_of_value_answers_each_accessor() {
    let mut kinds = [
        json!(null),
        json!(true),
        json!(-3),
        json!("s"),
        json!([1]),
        json!({"k": 1}),
    ];
    for (index, kind) in kinds.iter_mut().enumerate() {
        assert_eq!(kind.is_null(), index == 0);
        assert_eq!(kind.is_boolean(), index == 1);
        assert_eq!(kind.as_bool().is_some(), index == 1);
        assert_eq!(kind.is_number(), index == 2);
        assert_eq!(kind.as_number().is_some(), index == 2);
        assert_eq!(kind.is_i64(), index == 2);
        assert!(!kind.is_u64());
        assert_eq!(kind.as_i64(), (index == 2).then_some(-3));
        assert_eq!(kind.as_u64(), None);
        assert_eq!(kind.as_f64(), (index == 2).then_some(-3.0));
        assert_eq!(kind.is_string(), index == 3);
        assert_eq!(kind.as_str(), (index == 3).then_some("s"));
        assert_eq!(kind.is_array(), index == 4);
        assert_eq!(kind.as_array().is_some(), index == 4);
        assert_eq!(kind.as_array_mut().is_some(), index == 4);
        assert_eq!(kind.is_object(), index == 5);
        assert_eq!(kind.as_object().is_some(), index == 5);
        assert_eq!(kind.as_object_mut().is_some(), index == 5);
    }
    assert!(json!(3).is_u64());
    assert_eq!(json!(3).as_u64(), Some(3));
    kinds[4].as_array_mut().unwrap().push(json!(2));
    assert_eq!(kinds[4], json!([1, 2]));
    kinds[5]
        .as_object_mut()
        .unwrap()
        .insert("j".to_owned(), json!(2));
    assert_eq!(kinds[5], json!({"k": 1, "j": 2}));
    let taken = kinds[3].take();
    assert_eq!((taken, &kinds[3]), (json!("s"), &Value::Null));
    assert_eq!(Value::default(), Value::Null);
    assert_eq!(<&Value>::default(), &Value::Null);
    assert_eq!(
        format!("{:?}", json!([{"a": [null]}])),
        "Array [Object {\"a\": Array [Null]}]"
    );
}

/// Getting by an index or a key -- a `usize`, a `str`, a `String` and a
/// reference to any -- finds the element or member, and none in a value
/// of another kind or past the end; getting mutably changes it in place.
#[test]
fn getting_by_index_or_key_finds_only_what_is_there() {
    let mut value = json!({"list": [10, 20], "name": "n"});
    assert_eq!(value.get("list"), Some(&json!([10, 20])));
    assert_eq!(value.get(String::from("name")), Some(&json!("n")));
    let name: &&str = &"name";
    assert_eq!(value.get(name), Some(&json!("n")));
    assert_eq!(value.get(0), None);
    assert_eq!(value["list"].get(1), Some(&json!(20)));
    assert_eq!(value["list"].get(2), None);
    assert_eq!(value["list"].get("x"), None);
    assert_eq!(value["absent"], Value::Null);
    assert_eq!(value["list"][7], Value::Null);
    *value.get_mut("name").unwrap() = json!("m");
    *value["list"].get_mut(0).unwrap() = json!(11);
    let one: &usize = &1;
    *value
        .get_mut(String::from("list"))
        .unwrap()
        .get_mut(one)
        .unwrap() = json!(21);
    assert_eq!(value.get_mut(0), None);
    assert_eq!(value["list"].get_mut("x"), None);
    assert_eq!(value, json!({"list": [11, 21], "name": "m"}));
}

/// Indexing mutably by a key makes `null` an object and adds a missing
/// member as `null`; by an index it reaches an element in range.
#[test]
fn indexing_mutably_adds_members_where_it_can() {
    let mut value = Value::Null;
    value["a"]["b"] = json!(1);
    value[String::from("c")] = json!([0, 0]);
    value[&String::from("c")][1] = json!(2);
    value["c"][&0] = json!(3);
    assert_eq!(value, json!({"a": {"b": 1}, "c": [3, 2]}));
}

/// The message a panic of `change` gives.
fn panic_message(change: impl FnMut()) -> String {
    let caught = panic::catch_unwind(AssertUnwindSafe(change)).unwrap_err();
    match caught.downcast::<String>() {
        Ok(message) => *message,
        Err(other) => (*other.downcast::<&str>().unwrap()).to_owned(),
    }
}

/// Indexing mutably where no element or member can be is a panic naming
/// the index or key and the kind of value: an index past an array's end,
/// an index into anything but an array, a key into anything but an object
/// or `null`.
#[test]
fn indexing_mutably_where_nothing_can_be_panics_naming_the_kind() {
    let mut kinds = [
        json!(null),
        json!(true),
        json!(1),
        json!("s"),
        json!([0]),
        json!({}),
    ];
    let names = ["null", "boolean", "number", "string", "array", "object"];
    for (kind, name) in kinds.iter_mut().zip(names) {
        if name != "array" {
            assert_eq!(
                panic_message(|| kind[2] = json!(0)),
                format!("cannot access index 2 of JSON {name}")
            );
        }
        if name != "null" && name != "object" {
            assert_eq!(
                panic_message(|| kind["k"] = json!(0)),
                format!("cannot access key \"k\" in JSON {name}")
            );
        }
    }
    assert_eq!(
        panic_message(|| kinds[4][1] = json!(0)),
        "cannot access index 1 of JSON array of length 1"
    );
}

/// A value equals each numeric type's value, either way round and through
/// shared and mutable references, and a value of another kind equals none.
#[test]
#[expect(
    clippy::float_cmp,
    reason = "a value is compared with floats that are exact, as `PartialEq` compares them"
)]
fn a_value_compares_with_every_numeric_type() {
    let mut number = json!(5);
    assert!(number == 5_i8 && 5_i16 == number && number == 5_i32 && number == 5_i64);
    assert!(number == 5_isize && number == 5_u8 && 5_u16 == number && number == 5_u32);
    assert!(number == 5_u64 && number == 5_usize && number == 5.0_f32 && 5.0_f64 == number);
    assert!(&number == 5_u8 && &number == 5.0_f32);
    let reference = &mut number;
    assert!(reference == 5_i64 && reference == 5.0_f64);
    assert!(json!(-5) == -5.0_f32 && json!(-5) != 5.0_f32);
    let text = json!("5");
    assert!(text != 5.0_f32 && text != 5.0_f64 && text != 5_u8 && text != 5_i8);
    assert!(json!(true) == true && true == json!(true) && json!(1) != true);
}
