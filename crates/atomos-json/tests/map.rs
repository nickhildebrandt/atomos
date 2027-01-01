// SPDX-License-Identifier: MIT OR Apache-2.0

//! The `Map` of a JSON object as a program uses it: each method's effect on
//! the members, each iterator front to back and back to front with its
//! length, the entry of a key vacant and occupied, indexing and its panic
//! for a missing key, the traits a map carries (`Debug`, `Hash`, `Clone`,
//! `Default`, `PartialEq`, `FromIterator`, `Extend`, `FromStr`), and the map
//! written, read and taken as a serde deserializer of its own, owned and
//! borrowed.
//!
//! Technique: partition -- each method on an empty map, on a key present
//! and on one absent -- and differential, the map as a deserializer held
//! to the unchanged `serde_json` 1.0.158's `Map`. Oracle: `BTreeMap`'s
//! documented behaviour, which the map delegates to, and `serde_json`.

use std::collections::BTreeMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use atomos_json::{Map, Value, json};
use serde::de::value::UnitDeserializer;
use serde::de::{IgnoredAny, IntoDeserializer};
use serde::{Deserialize, Serialize};

#[path = "common/theirs.rs"]
mod theirs;

/// A map of three members, `a` to `c`, inserted out of order.
fn three() -> Map<String, Value> {
    let mut map = Map::new();
    assert_eq!(map.insert("b".to_owned(), json!(2)), None);
    assert_eq!(map.insert("a".to_owned(), json!(1)), None);
    assert_eq!(map.insert("c".to_owned(), json!(3)), None);
    map
}

/// The hash of `value` by the standard library's default hasher.
fn hash_of<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// Inserting returns the value a key held before; getting, getting
/// mutably, getting the key with its value and asking for the key answer
/// for a present key and none for an absent one.
#[test]
fn a_key_is_found_after_its_insertion_and_not_before() {
    let mut map = three();
    assert_eq!(map.insert("a".to_owned(), json!(10)), Some(json!(1)));
    assert_eq!(map.get("a"), Some(&json!(10)));
    assert_eq!(map.get("z"), None);
    assert!(map.contains_key("b"));
    assert!(!map.contains_key("z"));
    *map.get_mut("b").unwrap() = json!("two");
    assert_eq!(map["b"], "two");
    assert_eq!(map.get_mut("z"), None);
    assert_eq!(map.get_key_value("c"), Some((&"c".to_owned(), &json!(3))));
    assert_eq!(map.get_key_value("z"), None);
}

/// Removing returns the value of a present key and takes it out; an absent
/// key gives none; clearing empties the map.
#[test]
fn removing_and_clearing_take_members_out() {
    let mut map = three();
    assert_eq!(map.remove("b"), Some(json!(2)));
    assert_eq!(map.remove("b"), None);
    assert_eq!(map.len(), 2);
    assert!(!map.is_empty());
    map.clear();
    assert_eq!(map.len(), 0);
    assert!(map.is_empty());
}

/// An entry of an absent key inserts the value given, or the closure's;
/// one of a present key keeps its value and gives it.
#[test]
fn an_entry_inserts_only_where_its_key_is_vacant() {
    let mut map = Map::new();
    *map.entry("a").or_insert(json!(1)) = json!(5);
    assert_eq!(map["a"], 5);
    assert_eq!(map.entry("a").or_insert(json!(9)), &json!(5));
    assert_eq!(
        map.entry(String::from("b")).or_insert_with(|| json!("x")),
        &json!("x")
    );
    assert_eq!(
        map.entry("b")
            .or_insert_with(|| panic!("an occupied entry calls no closure")),
        &json!("x")
    );
    assert!(format!("{:?}", map.entry("a")).starts_with("Occupied"));
    assert!(format!("{:?}", map.entry("z")).starts_with("Vacant"));
}

/// Every iterator gives the members in key order from the front and in
/// reverse from the back, says its exact length, and ends.
#[test]
fn every_iterator_runs_both_ways_with_its_length() {
    let mut map = three();

    let mut iter = map.iter();
    assert_eq!(iter.len(), 3);
    assert_eq!(iter.size_hint(), (3, Some(3)));
    assert_eq!(iter.next(), Some((&"a".to_owned(), &json!(1))));
    assert_eq!(iter.next_back(), Some((&"c".to_owned(), &json!(3))));
    assert_eq!(iter.clone().count(), 1);
    assert_eq!(iter.next(), Some((&"b".to_owned(), &json!(2))));
    assert_eq!(iter.next(), None);
    assert!(format!("{iter:?}").starts_with("Iter"));

    let keys: Vec<&String> = map.keys().rev().collect();
    assert_eq!(keys, ["c", "b", "a"]);
    assert_eq!(map.keys().len(), 3);
    assert!(format!("{:?}", map.keys()).starts_with("Keys"));
    let values: Vec<&Value> = map.values().rev().collect();
    assert_eq!(values, [&json!(3), &json!(2), &json!(1)]);
    assert_eq!(map.values().size_hint(), (3, Some(3)));
    assert!(format!("{:?}", map.values()).starts_with("Values"));

    for (key, value) in map.iter_mut().rev() {
        *value = json!(format!("{key}!"));
    }
    assert_eq!(map.iter_mut().len(), 3);
    assert!(format!("{:?}", map.iter_mut()).starts_with("IterMut"));
    assert_eq!(map["a"], "a!");
    for value in map.values_mut() {
        *value = json!(0);
    }
    let mut values_mut = map.values_mut();
    assert_eq!(values_mut.len(), 3);
    assert_eq!(values_mut.next_back(), Some(&mut json!(0)));
    assert!(format!("{values_mut:?}").starts_with("ValuesMut"));

    for (_, value) in &mut map {
        *value = json!(true);
    }
    let mut seen = Vec::new();
    for (key, value) in &map {
        seen.push((key.clone(), value.clone()));
    }
    assert_eq!(
        seen,
        [
            ("a".to_owned(), json!(true)),
            ("b".to_owned(), json!(true)),
            ("c".to_owned(), json!(true))
        ]
    );

    let mut owned = map.clone().into_iter();
    assert_eq!(owned.len(), 3);
    assert_eq!(owned.next_back(), Some(("c".to_owned(), json!(true))));
    assert_eq!(owned.next(), Some(("a".to_owned(), json!(true))));
    assert_eq!(owned.size_hint(), (1, Some(1)));
    assert!(format!("{owned:?}").starts_with("IntoIter"));

    let mut values = map.into_values();
    assert_eq!(values.len(), 3);
    assert_eq!(values.next_back(), Some(json!(true)));
    assert_eq!(values.size_hint(), (2, Some(2)));
    assert!(format!("{values:?}").starts_with("IntoValues"));
}

/// Indexing finds a present key's value, and indexing mutably sets it.
#[test]
fn indexing_reads_and_writes_a_present_key() {
    let mut map = three();
    assert_eq!(map["a"], 1);
    map["a"] = json!("one");
    assert_eq!(map["a"], "one");
}

/// Indexing a missing key panics, as indexing a `BTreeMap` does.
#[test]
#[should_panic(expected = "no entry found for key")]
fn indexing_a_missing_key_panics() {
    let map = three();
    let _ = &map["z"];
}

/// Indexing a missing key mutably panics, naming no entry for the key.
#[test]
#[should_panic(expected = "no entry found for key")]
fn indexing_a_missing_key_mutably_panics() {
    let mut map = three();
    map["z"] = json!(0);
}

/// A map shows itself as its members, equals a map of the same members,
/// hashes as one, clones and clones into another as itself, and defaults
/// to the empty map.
#[test]
fn a_map_carries_the_traits_of_its_members() {
    let map = three();
    assert_eq!(
        format!("{map:?}"),
        r#"{"a": Number(1), "b": Number(2), "c": Number(3)}"#
    );
    let copy = map.clone();
    assert_eq!(copy, map);
    assert_eq!(hash_of(&copy), hash_of(&map));
    let mut other = Map::new();
    assert_ne!(other, map);
    other.clone_from(&map);
    assert_eq!(other, map);
    assert_eq!(Map::default(), Map::new());
    assert!(Map::default().is_empty());
}

/// A map collects from pairs, and is extended by more, a key given again
/// taking the later value.
#[test]
fn a_map_collects_and_extends_from_pairs() {
    let mut map: Map<String, Value> = [("x".to_owned(), json!(1)), ("y".to_owned(), json!(2))]
        .into_iter()
        .collect();
    map.extend([("y".to_owned(), json!(3)), ("z".to_owned(), json!(4))]);
    assert_eq!(Value::Object(map), json!({"x": 1, "y": 3, "z": 4}));
}

/// A map is written as a JSON object and read back from one, and from
/// `null` as the empty map; anything else is refused as no map.
#[test]
fn a_map_is_written_and_read_as_an_object() {
    let map = three();
    assert_eq!(
        atomos_json::to_string(&map).unwrap(),
        r#"{"a":1,"b":2,"c":3}"#
    );
    let read: Map<String, Value> = atomos_json::from_str(r#"{"a":1,"b":2,"c":3}"#).unwrap();
    assert_eq!(read, map);
    let read = Map::deserialize(UnitDeserializer::<atomos_json::Error>::new()).unwrap();
    assert!(read.is_empty(), "a unit reads as the empty map");
    let refused = atomos_json::from_value::<Map<String, Value>>(Value::Null).unwrap_err();
    assert_eq!(refused.to_string(), "invalid type: null, expected a map");
    let refused = atomos_json::from_str::<Map<String, Value>>("[1]").unwrap_err();
    let original =
        serde_json::from_str::<serde_json::Map<String, serde_json::Value>>("[1]").unwrap_err();
    assert_eq!(
        (refused.line(), refused.column()),
        (original.line(), original.column())
    );
    assert!(
        refused
            .to_string()
            .starts_with("invalid type: a sequence, expected a map")
    );
    let parsed: Map<String, Value> = r#"{"k":[true]}"#.parse().unwrap();
    assert_eq!(parsed["k"], json!([true]));
    assert!("[".parse::<Map<String, Value>>().is_err());
}

/// What a judge of a map's text gives: the four readings of `both_ways`.
type Judge = fn(&str) -> [String; 4];

/// What a type deserializes from a map, owned and borrowed, by atomos-json
/// and by `serde_json`, written as text: the value read, or the refusal --
/// `serde_json`'s as `theirs::REFUSED`.
fn both_ways<T>(text: &str) -> [String; 4]
where
    T: for<'de> Deserialize<'de> + Serialize,
{
    let ours: Map<String, Value> = atomos_json::from_str(text).unwrap();
    let theirs: serde_json::Map<String, serde_json::Value> = serde_json::from_str(text).unwrap();
    let say_ours = |read: Result<T, atomos_json::Error>| match read {
        Ok(value) => atomos_json::to_string(&value).unwrap(),
        Err(refused) => refused.to_string(),
    };
    let say_theirs = |read: Result<T, serde_json::Error>| {
        theirs::told(read, |value| serde_json::to_string(&value).unwrap())
    };
    [
        say_ours(T::deserialize(&ours)),
        say_ours(T::deserialize(ours)),
        say_theirs(T::deserialize(&theirs)),
        say_theirs(T::deserialize(theirs)),
    ]
}

/// An enum of every kind of variant.
#[derive(Debug, Serialize, Deserialize)]
enum MapVariant {
    /// A unit variant.
    Unit,
    /// A newtype variant.
    Newtype(u8),
    /// A struct variant.
    Fields {
        /// Its field.
        a: u8,
    },
}

/// A struct of one field.
#[derive(Debug, Serialize, Deserialize)]
struct OneMember {
    /// Its field.
    a: u8,
}

/// A map as a deserializer, owned and borrowed, gives a struct, a map and
/// an enum of one member as `serde_json`'s map does, and refuses an enum of
/// none or of two members, and a struct with a member left over, alike.
#[test]
fn a_map_deserialises_as_serde_json_s_map_does() {
    let cases: [(&str, Judge, &str); 9] = [
        (r#"{"a":1}"#, both_ways::<OneMember>, r#"{"a":1}"#),
        (
            r#"{"a":1}"#,
            both_ways::<BTreeMap<String, u8>>,
            r#"{"a":1}"#,
        ),
        (
            r#"{"Newtype":7}"#,
            both_ways::<MapVariant>,
            r#"{"Newtype":7}"#,
        ),
        (r#"{"Unit":null}"#, both_ways::<MapVariant>, r#""Unit""#),
        (
            r#"{"Fields":{"a":2}}"#,
            both_ways::<MapVariant>,
            r#"{"Fields":{"a":2}}"#,
        ),
        (
            "{}",
            both_ways::<MapVariant>,
            "invalid value: a map, expected map with a single key",
        ),
        (
            r#"{"Unit":null,"Newtype":1}"#,
            both_ways::<MapVariant>,
            "invalid value: a map, expected map with a single key",
        ),
        (r#"{"a":1,"b":2}"#, both_ways::<IgnoredAnyUnit>, "null"),
        (
            r#"{"a":1,"b":2}"#,
            both_ways::<(u8,)>,
            "invalid type: a map, expected a tuple of size 1",
        ),
    ];
    for (text, judge, expected) in cases {
        let [borrowed, owned, their_borrowed, their_owned] = judge(text);
        assert_eq!(borrowed, expected, "{text}");
        assert_eq!(owned, expected, "{text}");
        assert!(
            theirs::agree(expected, &their_borrowed),
            "{text}: {their_borrowed}"
        );
        assert!(
            theirs::agree(expected, &their_owned),
            "{text}: {their_owned}"
        );
    }
}

/// What `IgnoredAny` makes of anything, written as `null`.
#[derive(Debug)]
struct IgnoredAnyUnit;

impl Serialize for IgnoredAnyUnit {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_unit()
    }
}

impl<'de> Deserialize<'de> for IgnoredAnyUnit {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        IgnoredAny::deserialize(deserializer).map(|_| IgnoredAnyUnit)
    }
}

/// A struct that a visitor reads only the first member of.
#[derive(Debug)]
struct FirstMemberOnly;

impl<'de> Deserialize<'de> for FirstMemberOnly {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// The visitor that stops after one member.
        struct First;
        impl<'de> serde::de::Visitor<'de> for First {
            type Value = FirstMemberOnly;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a map")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<FirstMemberOnly, A::Error> {
                assert_eq!(map.size_hint(), Some(2));
                let (_, value): (String, u8) = map.next_entry()?.unwrap();
                assert_eq!(map.size_hint(), Some(1));
                assert_eq!(value, 1, "the first member is read");
                Ok(FirstMemberOnly)
            }
        }
        deserializer.deserialize_map(First)
    }
}

/// A map read by a visitor that leaves members unread is refused, owned
/// and borrowed, as having more members than the visitor took.
#[test]
fn a_map_with_members_left_unread_is_refused() {
    let map: Map<String, Value> = atomos_json::from_str(r#"{"a":1,"b":2}"#).unwrap();
    for refused in [
        FirstMemberOnly::deserialize(&map).unwrap_err(),
        FirstMemberOnly::deserialize(map.clone()).unwrap_err(),
    ] {
        assert_eq!(
            refused.to_string(),
            "invalid length 2, expected fewer elements in map"
        );
    }
}

/// A map turned into a deserializer, owned and borrowed, reads as itself.
#[test]
fn a_map_into_a_deserializer_reads_as_itself() {
    let map = three();
    let owned: BTreeMap<String, u8> =
        BTreeMap::deserialize(<Map<String, Value> as IntoDeserializer<
            '_,
            atomos_json::Error,
        >>::into_deserializer(map.clone()))
        .unwrap();
    assert_eq!(owned.len(), 3);
    let borrowed: BTreeMap<String, u8> =
        BTreeMap::deserialize(<&Map<String, Value> as IntoDeserializer<
            '_,
            atomos_json::Error,
        >>::into_deserializer(&map))
        .unwrap();
    assert_eq!(borrowed, owned);
}
