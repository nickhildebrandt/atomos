// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serde's whole data model through the writer and the reader of text:
//! every type serde hands a serializer -- each width of integer, both
//! floats, characters, strings, bytes, options, the unit and unit structs,
//! newtype structs, sequences, tuples, tuple structs, maps, structs and
//! every kind of enum variant, the empty ones among them -- written,
//! compact and indented, by every writer, and read back by every reader;
//! a map's key of every type written as a string or refused; a value shown
//! through `collect_str`; and a writer that fails.
//!
//! Technique: partition over serde's data model, each type a class, at
//! the extremes of each numeric type. Oracle: `serde_json` 1.0.157 itself,
//! unchanged, for every text written and every refusal; the value itself
//! for what is read back.

use std::collections::BTreeMap;
use std::fmt;
use std::io;

use atomos_json::{
    Category, Deserializer, Value, from_reader, from_slice, from_str, json, to_string,
};
use serde::de::{self, IgnoredAny};
use serde::ser::{SerializeMap as _, SerializeStruct as _};
use serde::{Deserialize, Serialize, Serializer};

/// A unit struct.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Nothing;

/// A newtype struct.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Wrapped(i32);

/// A tuple struct.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Pair(u8, String);

/// Every kind of variant, the empty tuple and struct variants among them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum Kinds {
    /// A unit variant.
    Unit,
    /// A newtype variant.
    Newtype(u16),
    /// A tuple variant.
    Tuple(i8, i16),
    /// A tuple variant of no field.
    EmptyTuple(),
    /// A struct variant.
    Struct {
        /// Its field.
        a: u32,
    },
    /// A struct variant of no field.
    EmptyStruct {},
}

/// Bytes, as serde's `serialize_bytes` and `deserialize_bytes` hand them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Octets(Vec<u8>);

impl Serialize for Octets {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

/// The visitor of [`Octets`].
struct OctetsVisitor;

impl<'de> de::Visitor<'de> for OctetsVisitor {
    type Value = Octets;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("bytes")
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut sequence: A) -> Result<Octets, A::Error> {
        let mut bytes = Vec::new();
        while let Some(byte) = sequence.next_element()? {
            bytes.push(byte);
        }
        Ok(Octets(bytes))
    }

    fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<Octets, E> {
        Ok(Octets(bytes.to_vec()))
    }

    fn visit_borrowed_bytes<E: de::Error>(self, bytes: &'de [u8]) -> Result<Octets, E> {
        Ok(Octets(bytes.iter().map(|byte| byte ^ 0xFF).collect()))
    }
}

impl<'de> Deserialize<'de> for Octets {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_bytes(OctetsVisitor)
    }
}

/// Bytes, as serde's `deserialize_byte_buf` hands them.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct OwnedOctets(Octets);

impl<'de> Deserialize<'de> for OwnedOctets {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_byte_buf(OctetsVisitor)
            .map(OwnedOctets)
    }
}

/// A struct of every type of serde's data model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Everything {
    /// An `i8`.
    i8: i8,
    /// An `i16`.
    i16: i16,
    /// An `i32`.
    i32: i32,
    /// An `i64`.
    i64: i64,
    /// An `i128`.
    i128: i128,
    /// A `u8`.
    u8: u8,
    /// A `u16`.
    u16: u16,
    /// A `u32`.
    u32: u32,
    /// A `u64`.
    u64: u64,
    /// A `u128`.
    u128: u128,
    /// An `f32`.
    f32: f32,
    /// An `f64`.
    f64: f64,
    /// A boolean.
    boolean: bool,
    /// A character.
    character: char,
    /// A string.
    string: String,
    /// Bytes, read back as a sequence of numbers.
    bytes: Vec<u8>,
    /// No value.
    none: Option<u8>,
    /// Some value.
    some: Option<u8>,
    /// The unit.
    unit: (),
    /// A unit struct.
    nothing: Nothing,
    /// A newtype struct.
    wrapped: Wrapped,
    /// A sequence.
    sequence: Vec<u8>,
    /// A tuple.
    tuple: (u8, bool),
    /// A tuple struct.
    pair: Pair,
    /// A map.
    map: BTreeMap<String, i64>,
    /// Every kind of variant.
    kinds: Vec<Kinds>,
}

impl Everything {
    /// The struct at the extremes `low` chooses -- the least values of
    /// each type, or the greatest -- its 128-bit integers within 64 bits
    /// where `narrow`, as a `Value` holds them.
    fn at(low: bool, narrow: bool) -> Self {
        macro_rules! pick {
            ($least:expr, $greatest:expr) => {
                if low { $least } else { $greatest }
            };
        }
        Everything {
            i8: pick!(i8::MIN, i8::MAX),
            i16: pick!(i16::MIN, i16::MAX),
            i32: pick!(i32::MIN, i32::MAX),
            i64: pick!(i64::MIN, i64::MAX),
            i128: match (low, narrow) {
                (true, true) => i128::from(i64::MIN),
                (false, true) => i128::from(i64::MAX),
                (true, false) => i128::MIN,
                (false, false) => i128::MAX,
            },
            u8: pick!(u8::MIN, u8::MAX),
            u16: pick!(u16::MIN, u16::MAX),
            u32: pick!(u32::MIN, u32::MAX),
            u64: pick!(u64::MIN, u64::MAX),
            u128: if narrow {
                u128::from(pick!(u64::MIN, u64::MAX))
            } else {
                pick!(u128::MIN, u128::MAX)
            },
            f32: if low { f32::MIN_POSITIVE } else { f32::MAX },
            f64: if low { -f64::MIN_POSITIVE } else { f64::MAX },
            boolean: !low,
            character: if low { '\u{1F}' } else { '\u{10FFFF}' },
            string: if low {
                String::new()
            } else {
                "\"\\/\u{8}\u{C}\n\r\t\u{0}\u{7F}\u{E9}".to_owned()
            },
            bytes: if low { Vec::new() } else { vec![0, 127, 255] },
            none: None,
            some: Some(pick!(0, 255)),
            unit: (),
            nothing: Nothing,
            wrapped: Wrapped(pick!(-1, 1)),
            sequence: if low { Vec::new() } else { vec![1, 2] },
            tuple: (pick!(0, 9), low),
            pair: Pair(pick!(0, 7), "p".to_owned()),
            map: if low {
                BTreeMap::new()
            } else {
                [("a".to_owned(), -1), ("b".to_owned(), 2)].into()
            },
            kinds: vec![
                Kinds::Unit,
                Kinds::Newtype(pick!(0, u16::MAX)),
                Kinds::Tuple(pick!(i8::MIN, i8::MAX), pick!(i16::MIN, i16::MAX)),
                Kinds::EmptyTuple(),
                Kinds::Struct {
                    a: pick!(0, u32::MAX),
                },
                Kinds::EmptyStruct {},
            ],
        }
    }
}

/// The bytes of [`Everything`]'s field `bytes` written as serde's bytes,
/// beside the struct: what upstream writes for a `serde_bytes` field.
#[derive(Serialize)]
struct WithOctets<'a> {
    /// The struct.
    everything: &'a Everything,
    /// Its bytes, as bytes.
    octets: Octets,
}

/// [`WithOctets`] as it is read back.
#[derive(Deserialize)]
struct ReadBack {
    /// The struct.
    everything: Everything,
    /// Its bytes.
    octets: Octets,
}

/// Every writer writes each struct of the data model as `serde_json` 1.0.157
/// writes it, compact and indented, and every reader reads it back.
#[test]
fn every_type_of_the_data_model_is_written_as_serde_json_writes_it() {
    for low in [true, false] {
        for narrow in [true, false] {
            let everything = Everything::at(low, narrow);
            let value = WithOctets {
                everything: &everything,
                octets: Octets(everything.bytes.clone()),
            };
            let compact = to_string(&value).unwrap();
            assert_eq!(compact, serde_json::to_string(&value).unwrap());
            let pretty = atomos_json::to_string_pretty(&value).unwrap();
            assert_eq!(pretty, serde_json::to_string_pretty(&value).unwrap());
            assert_eq!(atomos_json::to_vec(&value).unwrap(), compact.as_bytes());
            assert_eq!(
                atomos_json::to_vec_pretty(&value).unwrap(),
                pretty.as_bytes()
            );

            for text in [&compact, &pretty] {
                let ours = from_str::<Value>(text).map(|value| value.to_string());
                let theirs =
                    serde_json::from_str::<serde_json::Value>(text).map(|value| value.to_string());
                assert_eq!(
                    ours.map_err(|refused| atomos_error::said(&refused)),
                    theirs.map_err(|refused| atomos_error::said(&refused)),
                    "{text}"
                );
                let read: ReadBack = from_str(text).unwrap();
                assert_eq!(read.everything, everything);
                assert_eq!(read.octets, Octets(everything.bytes.clone()));
                let read: ReadBack = from_slice(text.as_bytes()).unwrap();
                assert_eq!(read.everything, everything);
                let read: ReadBack = from_reader(text.as_bytes()).unwrap();
                assert_eq!(read.everything, everything);
            }
        }
    }
}

/// A struct of the data model whose 128-bit integers lie within 64 bits
/// converts to a `Value` that `serde_json`'s converts to as well, and back
/// from it, owned and borrowed.
#[test]
fn every_type_of_the_data_model_converts_to_a_value_and_back() {
    for low in [true, false] {
        let everything = Everything::at(low, true);
        let value = atomos_json::to_value(&everything).unwrap();
        let original = serde_json::to_value(&everything).unwrap();
        assert_eq!(value.to_string(), original.to_string());
        assert_eq!(Everything::deserialize(&value).unwrap(), everything);
        assert_eq!(
            atomos_json::from_value::<Everything>(value).unwrap(),
            everything
        );
    }
}

/// An empty tuple variant, converted to a `Value` as `{"V":[]}`, reads
/// back from that `Value`, owned and borrowed, as from its text. `serde_json`
/// 1.0.157 refuses this ("invalid type: null, expected tuple variant"):
/// its reader of a `Value` hands an empty array to the variant's visitor
/// as a unit, which atomos-json does not.
#[test]
fn an_empty_tuple_variant_reads_back_from_a_value() {
    let value = atomos_json::to_value(Kinds::EmptyTuple()).unwrap();
    assert_eq!(value, json!({ "EmptyTuple": [] }));
    assert_eq!(Kinds::deserialize(&value).unwrap(), Kinds::EmptyTuple());
    assert_eq!(
        atomos_json::from_value::<Kinds>(value).unwrap(),
        Kinds::EmptyTuple()
    );
    assert_eq!(
        from_str::<Kinds>(r#"{"EmptyTuple":[]}"#).unwrap(),
        Kinds::EmptyTuple()
    );
}

/// Bytes read from a string borrowed from the input are handed over
/// borrowed, and from a string with an escape, or from a reader, copied.
#[test]
fn bytes_are_read_borrowed_where_the_input_allows() {
    let borrowed: Octets = from_slice(b"\"ab\"").unwrap();
    assert_eq!(borrowed, Octets(vec![b'a' ^ 0xFF, b'b' ^ 0xFF]));
    let copied: Octets = from_slice(b"\"a\\nb\"").unwrap();
    assert_eq!(copied, Octets(b"a\nb".to_vec()));
    let read: Octets = from_reader(&b"\"ab\""[..]).unwrap();
    assert_eq!(read, Octets(b"ab".to_vec()));
    let with_control: Octets = from_reader(&b"\"a\x01b\""[..]).unwrap();
    assert_eq!(with_control, Octets(b"a\x01b".to_vec()));
    let sequence: Octets = from_str("[1, 2]").unwrap();
    assert_eq!(sequence, Octets(vec![1, 2]));
    for (text, message) in [
        ("", "EOF while parsing a value at line 1 column 0"),
        (
            "1",
            "invalid type: an integer, expected bytes at line 1 column 1",
        ),
    ] {
        let refused = from_str::<Octets>(text).unwrap_err();
        assert_eq!(refused.to_string(), message);
        let original = serde_json::from_str::<Octets>(text).unwrap_err();
        assert_eq!(
            (refused.line(), refused.column()),
            (original.line(), original.column())
        );
    }
}

/// A map of one entry, its key of any type.
struct OneKey<K>(K);

impl<K: Serialize> Serialize for OneKey<K> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry(&self.0, &0)?;
        map.end()
    }
}

/// A map's text written directly and by way of a `Value`, or the
/// refusal of each.
type Written = (Result<String, String>, Result<String, String>);

/// What writing a map keyed by `key` gives -- the text, or the refusal --
/// by atomos-json and by `serde_json`, written directly and by way of a
/// `Value`; each pair must be equal.
fn key_written<K: Serialize>(key: K) -> Written {
    let entry = OneKey(key);
    let ours = to_string(&entry).map_err(|refused| atomos_error::said(&refused));
    let theirs = serde_json::to_string(&entry).map_err(|refused| atomos_error::said(&refused));
    assert_eq!(ours, theirs, "written");
    let ours_by_value = atomos_json::to_value(&entry)
        .map(|value| value.to_string())
        .map_err(|refused| atomos_error::said(&refused));
    let theirs_by_value = serde_json::to_value(&entry)
        .map(|value| value.to_string())
        .map_err(|refused| atomos_error::said(&refused));
    assert_eq!(ours_by_value, theirs_by_value, "by way of a value");
    (ours, ours_by_value)
}

/// A map's key of every type serde's data model has is written as
/// `serde_json` writes it -- a string of a boolean, an integer of each
/// width, a float, a character, a string, a unit variant or a newtype
/// struct -- or refused as it refuses it, directly and by way of a
/// `Value`.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one case a line, for every type of serde's data model"
)]
fn a_key_of_every_type_is_written_or_refused_as_serde_json_does() {
    let mut departures = Vec::new();
    let mut held = |key: &str, found: Written, expected: Written| {
        if found != expected {
            departures.push(format!("{key}: {found:?}"));
        }
    };
    let written = |text: &str| (Ok(format!("{{{text}:0}}")), Ok(format!("{{{text}:0}}")));
    held(stringify!(true), key_written(true), written("\"true\""));
    held(
        stringify!(i8::MIN),
        key_written(i8::MIN),
        written("\"-128\""),
    );
    held(
        stringify!(i16::MIN),
        key_written(i16::MIN),
        written("\"-32768\""),
    );
    held(
        stringify!(i32::MIN),
        key_written(i32::MIN),
        written("\"-2147483648\""),
    );
    held(
        stringify!(i64::MIN),
        key_written(i64::MIN),
        written("\"-9223372036854775808\""),
    );
    held(
        stringify!(u8::MAX),
        key_written(u8::MAX),
        written("\"255\""),
    );
    held(
        stringify!(u16::MAX),
        key_written(u16::MAX),
        written("\"65535\""),
    );
    held(
        stringify!(u32::MAX),
        key_written(u32::MAX),
        written("\"4294967295\""),
    );
    held(
        stringify!(u64::MAX),
        key_written(u64::MAX),
        written("\"18446744073709551615\""),
    );
    held(
        stringify!(1.5_f32),
        key_written(1.5_f32),
        written("\"1.5\""),
    );
    held(
        stringify!(2.5_f64),
        key_written(2.5_f64),
        written("\"2.5\""),
    );
    held(stringify!('c'), key_written('c'), written("\"c\""));
    held(stringify!("s"), key_written("s"), written("\"s\""));
    held(
        stringify!(Kinds::Unit),
        key_written(Kinds::Unit),
        written("\"Unit\""),
    );
    held(
        stringify!(Wrapped(-3)),
        key_written(Wrapped(-3)),
        written("\"-3\""),
    );
    held(
        stringify!(Shown(12)),
        key_written(Shown(12)),
        written("\"12\""),
    );

    let wide = key_written(i128::MIN);
    assert_eq!(
        wide.0,
        Ok("{\"-170141183460469231731687303715884105728\":0}".to_owned())
    );
    let wide = key_written(u128::MAX);
    assert_eq!(
        wide.0,
        Ok("{\"340282366920938463463374607431768211455\":0}".to_owned())
    );

    let must_be_a_string = || {
        (
            Err("key must be a string".to_owned()),
            Err("key must be a string".to_owned()),
        )
    };
    held(stringify!(()), key_written(()), must_be_a_string());
    held(
        stringify!(Nothing),
        key_written(Nothing),
        must_be_a_string(),
    );
    held(
        stringify!(None::<u8>),
        key_written(None::<u8>),
        must_be_a_string(),
    );
    held(
        "Some(1)",
        key_written(Some(1)),
        (
            Ok("{\"1\":0}".to_owned()),
            Err("key must be a string".to_owned()),
        ),
    );
    held(
        stringify!(Octets(vec![1])),
        key_written(Octets(vec![1])),
        must_be_a_string(),
    );
    held(
        stringify!(vec![1]),
        key_written(vec![1]),
        must_be_a_string(),
    );
    held(stringify!((1, 2)), key_written((1, 2)), must_be_a_string());
    held(
        stringify!(Pair(1, String::new())),
        key_written(Pair(1, String::new())),
        must_be_a_string(),
    );
    held(
        stringify!(BTreeMap::<u8, u8>::new()),
        key_written(BTreeMap::<u8, u8>::new()),
        must_be_a_string(),
    );
    held(
        stringify!(Kinds::Newtype(1)),
        key_written(Kinds::Newtype(1)),
        must_be_a_string(),
    );
    held(
        stringify!(Kinds::Tuple(1, 2)),
        key_written(Kinds::Tuple(1, 2)),
        must_be_a_string(),
    );
    held(
        stringify!(Kinds::Struct { a: 1 }),
        key_written(Kinds::Struct { a: 1 }),
        must_be_a_string(),
    );
    held(stringify!(Field), key_written(Field), must_be_a_string());
    let not_finite = || {
        (
            Err("float key must be finite (got NaN or +/-inf)".to_owned()),
            Err("float key must be finite (got NaN or +/-inf)".to_owned()),
        )
    };
    held(stringify!(f32::NAN), key_written(f32::NAN), not_finite());
    held(
        stringify!(f64::INFINITY),
        key_written(f64::INFINITY),
        not_finite(),
    );
    assert!(departures.is_empty(), "{departures:#?}");
}

/// A struct of one field, written by hand.
struct Field;

impl Serialize for Field {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut fields = serializer.serialize_struct("Field", 1)?;
        fields.serialize_field("f", &1)?;
        fields.end()
    }
}

/// A value written through serde's `collect_str`, as its `Display` shows
/// it.
struct Shown<T>(T);

impl<T: fmt::Display> Serialize for Shown<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

/// A `Display` that fails of itself.
struct Broken;

impl fmt::Display for Broken {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        Err(fmt::Error)
    }
}

/// A value written through `collect_str` is the string its `Display`
/// shows, escaped as any string is; one whose `Display` fails of itself is
/// refused, and one whose writer fails is refused with the writer's
/// failure.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-json's own tests hold how it classifies a fault (roadmap M3.104)"
)]
fn collect_str_writes_what_display_shows() {
    let shown = Shown("a\"b\n");
    assert_eq!(to_string(&shown).unwrap(), "\"a\\\"b\\n\"");
    assert_eq!(
        to_string(&shown).unwrap(),
        serde_json::to_string(&shown).unwrap()
    );
    assert_eq!(atomos_json::to_value(&shown).unwrap(), json!("a\"b\n"));

    let refused = to_string(&Shown(Broken)).unwrap_err();
    assert_eq!(refused.to_string(), "the value's Display failed");
    assert_eq!(refused.classify(), Category::Data);

    let refused = atomos_json::to_writer(Full::after(1), &Shown("abc")).unwrap_err();
    assert_eq!(refused.classify(), Category::Io);
    assert_eq!(refused.to_string(), "the writer is full");
}

/// A writer that takes so many bytes and fails at the next.
struct Full {
    /// The bytes it takes yet.
    left: usize,
}

impl Full {
    /// A writer that takes `left` bytes.
    fn after(left: usize) -> Self {
        Full { left }
    }
}

impl io::Write for Full {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.left == 0 {
            return Err(io::Error::other("the writer is full"));
        }
        let taken = bytes.len().min(self.left);
        self.left -= taken;
        Ok(taken)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A writer that fails, at any byte of a value's text, is a refusal of the
/// category `Io` saying the writer's failure, compact and indented.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-json's own tests hold how it classifies a fault (roadmap M3.104)"
)]
fn a_writer_that_fails_is_a_refusal_of_input_and_output() {
    let everything = Everything::at(false, false);
    let length = to_string(&everything).unwrap().len();
    for left in 0..length {
        let refused = atomos_json::to_writer(Full::after(left), &everything).unwrap_err();
        assert_eq!(refused.classify(), Category::Io, "after {left}");
        assert_eq!(refused.to_string(), "the writer is full");
        assert_eq!((refused.line(), refused.column()), (0, 0));
    }
    let length = atomos_json::to_string_pretty(&everything).unwrap().len();
    for left in 0..length {
        let refused = atomos_json::to_writer_pretty(Full::after(left), &everything).unwrap_err();
        assert_eq!(refused.classify(), Category::Io, "after {left}");
    }
    assert!(atomos_json::to_writer(Full::after(length), &everything).is_ok());
}

/// A map's key of every type serde reads one as is read from its string as
/// `serde_json` reads it: a boolean, an integer of each width, a float, a
/// character, a string, a unit variant, a newtype, an option and bytes.
#[test]
#[expect(
    clippy::items_after_statements,
    reason = "each type is declared beside the cases that use it, as upstream does"
)]
fn a_key_of_every_type_is_read_as_serde_json_reads_it() {
    /// `text` read as a map keyed by `K`, by atomos-json and by `serde_json`
    /// alike, and its one key.
    fn key<K>(text: &str) -> K
    where
        K: Ord + fmt::Debug + de::DeserializeOwned,
    {
        let ours: BTreeMap<K, u8> = from_str(text).unwrap();
        let theirs: BTreeMap<K, u8> = serde_json::from_str(text).unwrap();
        assert_eq!(ours, theirs, "{text}");
        ours.into_keys().next().unwrap()
    }
    assert!(key::<bool>(r#"{"true":0}"#));
    assert!(!key::<bool>(r#"{"false":0}"#));
    assert_eq!(key::<i8>(r#"{"-128":0}"#), i8::MIN);
    assert_eq!(key::<i16>(r#"{"-32768":0}"#), i16::MIN);
    assert_eq!(key::<i32>(r#"{"-1":0}"#), -1);
    assert_eq!(key::<i64>(r#"{"-9223372036854775808":0}"#), i64::MIN);
    assert_eq!(
        key::<i128>(r#"{"-170141183460469231731687303715884105728":0}"#),
        i128::MIN
    );
    assert_eq!(key::<u8>(r#"{"255":0}"#), u8::MAX);
    assert_eq!(key::<u16>(r#"{"65535":0}"#), u16::MAX);
    assert_eq!(key::<u32>(r#"{"4294967295":0}"#), u32::MAX);
    assert_eq!(key::<u64>(r#"{"18446744073709551615":0}"#), u64::MAX);
    assert_eq!(
        key::<u128>(r#"{"340282366920938463463374607431768211455":0}"#),
        u128::MAX
    );
    assert_eq!(key::<char>(r#"{"c":0}"#), 'c');
    assert_eq!(key::<String>(r#"{"a\nb":0}"#), "a\nb");
    assert_eq!(key::<Option<u8>>(r#"{"7":0}"#), Some(7));
    assert_eq!(
        key::<Octets>(r#"{"ab":0}"#),
        Octets(vec![b'a' ^ 0xFF, b'b' ^ 0xFF])
    );
    assert_eq!(key::<Octets>(r#"{"a\nb":0}"#), Octets(b"a\nb".to_vec()));
    assert_eq!(
        key::<OwnedOctets>(r#"{"a\nb":0}"#),
        OwnedOctets(Octets(b"a\nb".to_vec()))
    );

    /// A newtype of an integer, as a key.
    #[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
    struct Numbered(u16);
    assert_eq!(key::<Numbered>(r#"{"9":0}"#), Numbered(9));

    /// Unit variants, as a key.
    #[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
    enum Side {
        /// One.
        Left,
        /// The other.
        Right,
    }
    assert_eq!(key::<Side>(r#"{"Right":0}"#), Side::Right);
}

/// A boolean key that is neither word is refused as text, never by the
/// word; one that ends early, or within a word's first letters, is refused
/// for that, in `serde_json`'s words, which say nothing read; each where
/// `serde_json` refuses it.
#[test]
fn a_boolean_key_that_is_no_boolean_is_refused() {
    for (text, said) in [
        (r#"{"tru":0}"#, ""),
        (r#"{"fals":0}"#, ""),
        (
            r#"{"maybe":0}"#,
            "invalid type: text, expected a boolean at line 1 column 8",
        ),
        (r#"{""#, ""),
        (r#"{"t"#, ""),
    ] {
        let refused = from_str::<BTreeMap<bool, u8>>(text).unwrap_err();
        let original = serde_json::from_str::<BTreeMap<bool, u8>>(text).unwrap_err();
        // A key that ends early, or within a word's first letters, is
        // refused for that, which says nothing read: in `serde_json`'s words.
        let said = if said.is_empty() {
            original.to_string()
        } else {
            said.to_owned()
        };
        assert_eq!(refused.to_string(), said, "{text}");
        assert_eq!(
            (refused.line(), refused.column()),
            (original.line(), original.column()),
            "{text}"
        );
    }
}

/// A float as a map's key.
#[derive(Debug, PartialEq, PartialOrd)]
struct FloatKey(f64);

impl<'de> Deserialize<'de> for FloatKey {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        f64::deserialize(deserializer).map(FloatKey)
    }
}

/// A map's key read as a float or an integer is refused where its string
/// is no number, spaces around it, and read where it is one.
#[test]
fn a_numeric_key_is_read_only_from_a_number_in_quotes() {
    /// The one key of `text` read as a float.
    fn float(text: &str) -> Result<f64, String> {
        from_str::<FloatKeyMap>(text)
            .map(|map| map.0)
            .map_err(|refused| atomos_error::said(&refused))
    }
    assert_eq!(float(r#"{"1.5":null}"#), Ok(1.5));
    assert_eq!(float(r#"{"-2e3":null}"#), Ok(-2000.0));
    assert_eq!(
        float(r#"{"x":null}"#),
        Err("invalid value: expected key to be a number in quotes at line 1 column 2".to_owned())
    );
    assert_eq!(
        float(r#"{"1.5 ":null}"#),
        Err("expected `\"` at line 1 column 6".to_owned())
    );
}

/// A map whose one key is read as a [`FloatKey`], kept as its float.
#[derive(Debug)]
struct FloatKeyMap(f64);

impl<'de> Deserialize<'de> for FloatKeyMap {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// The visitor of [`FloatKeyMap`].
        struct MapVisitor;
        impl<'de> de::Visitor<'de> for MapVisitor {
            type Value = FloatKeyMap;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a map of one float key")
            }
            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<FloatKeyMap, A::Error> {
                let (key, ()) = map
                    .next_entry::<FloatKey, ()>()?
                    .ok_or_else(|| de::Error::custom("no key"))?;
                Ok(FloatKeyMap(key.0))
            }
        }
        deserializer.deserialize_map(MapVisitor)
    }
}

/// A value read whole by a `Deserializer` ends where its text does: white
/// space after it is passed over, and anything else is refused as
/// trailing, from bytes and from a reader.
#[test]
fn the_end_of_a_value_is_held_to_the_end_of_its_text() {
    let mut reader = Deserializer::from_slice(b"1 \n");
    assert_eq!(u8::deserialize(&mut reader).unwrap(), 1);
    reader.end().unwrap();
    let mut reader = Deserializer::from_slice(b"1 2");
    assert_eq!(u8::deserialize(&mut reader).unwrap(), 1);
    assert_eq!(
        reader.end().unwrap_err().to_string(),
        "trailing characters at line 1 column 3"
    );
    let mut reader = Deserializer::from_reader(&b"[] x"[..]);
    IgnoredAny::deserialize(&mut reader).unwrap();
    assert_eq!(
        reader.end().unwrap_err().to_string(),
        "trailing characters at line 1 column 4"
    );
}
