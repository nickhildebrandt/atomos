// SPDX-License-Identifier: Apache-2.0

//! The lookup's own tests: each method held to what it is to do, and
//! every walk to a `BTreeMap`'s order for any order of insertion; a module
//! of its own, so that lib.rs holds the interface alone.

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;

use super::{Entry, Lookup, Members};

/// A table of `entries` put in in the order given.
fn table(entries: &[(u32, &'static str)]) -> Lookup<u32, &'static str> {
    let mut table = Lookup::new();
    for &(key, value) in entries {
        assert_eq!(table.insert(key, value), None);
    }
    table
}

/// Verifies: M0.784. Technique: state-transition. Oracle: specification.
#[test]
fn a_key_is_found_changed_and_taken_out_by_its_value() {
    let mut table = table(&[(7, "seven"), (3, "three")]);
    assert_eq!(table.len(), 2);
    assert!(!table.is_empty());
    assert_eq!(table.get(&7), Some(&"seven"));
    assert_eq!(table.get(&4), None);
    assert!(table.contains(&3));
    assert!(!table.contains(&4));
    *table.get_mut(&7).expect("7 was put in") = "sieben";
    assert_eq!(table.insert(7, "seven"), Some("sieben"));
    assert_eq!(table.remove(&7), Some("seven"));
    assert_eq!(table.remove(&7), None);
    assert_eq!(table.remove(&3), Some("three"));
    assert!(table.is_empty());
}

/// Verifies: M0.784. Technique: partition. Oracle: specification.
#[test]
fn a_string_key_is_looked_up_by_the_text_it_holds() {
    let mut names: Lookup<String, u8> = Lookup::with_capacity(4);
    names.insert("uid".to_owned(), 1);
    assert_eq!(names.get("uid"), Some(&1));
    assert!(names.contains("uid"));
    assert_eq!(names.remove("uid"), Some(1));
    assert!(names.is_empty());
}

/// Verifies: M0.784. Technique: state-transition. Oracle: specification.
#[test]
fn an_entry_fills_an_empty_place_and_changes_a_held_one() {
    let mut counts: Lookup<char, u32> = Lookup::new();
    for character in "abracadabra".chars() {
        *counts.entry(character).or_default() += 1;
    }
    assert_eq!(
        counts.sorted(),
        [(&'a', &5), (&'b', &2), (&'c', &1), (&'d', &1), (&'r', &2)]
    );
    let Entry::Occupied(held) = counts.entry('c') else {
        panic!("c was counted");
    };
    assert_eq!(held.remove(), 1);
    assert!(matches!(counts.entry('c'), Entry::Vacant(_)));
}

/// Verifies: M0.784. Technique: partition. Oracle: invariant.
#[test]
fn the_walks_give_every_entry_in_the_order_of_its_key() {
    let mut table = table(&[(30, "c"), (10, "a"), (20, "b")]);
    assert_eq!(table.sorted(), [(&10, &"a"), (&20, &"b"), (&30, &"c")]);
    for (key, value) in table.sorted_mut() {
        *value = if *key == 20 { "B" } else { "-" };
    }
    assert_eq!(table.sorted(), [(&10, &"-"), (&20, &"B"), (&30, &"-")]);
}

/// Verifies: M0.784. Technique: partition. Oracle: specification.
#[test]
fn the_reductions_answer_what_no_order_changes() {
    let table: Lookup<u32, u64> = [(1, 40), (2, 2), (3, 0)].into_iter().collect();
    assert_eq!(table.count(|_, value| *value > 0), 2);
    assert!(table.any(|key, value| *key == 2 && *value == 2));
    assert!(!table.any(|_, value| *value > 40));
    assert!(table.all(|key, _| *key <= 3));
    assert!(!table.all(|_, value| *value > 0));
    assert_eq!(table.sum(|_, value| *value), 42);
    let empty: Lookup<u32, u64> = Lookup::default();
    assert_eq!(empty.count(|_, _| true), 0);
    assert!(!empty.any(|_, _| true));
    assert_eq!(empty.sum(|_, value| *value), 0);
    assert!(empty.all(|_, _| false));
}

/// Verifies: M0.784. Technique: boundary. Oracle: specification.
#[test]
fn a_sum_past_the_widest_number_stops_at_it() {
    let table: Lookup<u8, u64> = [(1, u64::MAX - 1), (2, 1), (3, 1)].into_iter().collect();
    assert_eq!(table.sum(|_, value| *value), u64::MAX);
    assert_eq!(
        table.sum(|key, value| if *key == 3 { 0 } else { *value }),
        u64::MAX
    );
    assert_eq!(
        table.sum(|key, value| if *key == 1 { 0 } else { *value }),
        2
    );
}

/// Verifies: M0.784. Technique: partition. Oracle: specification.
#[test]
fn each_value_is_changed_or_dropped_by_what_its_entry_holds() {
    let mut table: Lookup<u32, u32> = (1..=6).map(|key| (key, key * 10)).collect();
    table.change_each(|key, value| *value += key);
    table.retain(|key, value| {
        *value += 1;
        key % 2 == 0
    });
    assert_eq!(table.sorted(), [(&2, &23), (&4, &45), (&6, &67)]);
}

/// Verifies: M0.784. Technique: partition. Oracle: specification.
#[test]
fn a_later_entry_of_a_key_replaces_an_earlier_one() {
    let mut table: Lookup<u8, char> = [(1, 'a'), (1, 'b')].into_iter().collect();
    table.extend([(2, 'c'), (1, 'd')]);
    assert_eq!(table.sorted(), [(&1, &'d'), (&2, &'c')]);
    table.clear();
    assert!(table.is_empty());
}

/// Verifies: M0.784. Technique: state-transition. Oracle: specification.
#[test]
fn room_is_made_before_it_is_needed_and_kept_when_emptied() {
    let mut table: Lookup<u16, u16> = Lookup::new();
    assert_eq!(table.capacity(), 0);
    table.reserve(100);
    let room = table.capacity();
    assert!(room >= 100);
    table.extend((0..100).map(|key| (key, key)));
    assert_eq!(table.capacity(), room);
    table.clear();
    assert!(table.is_empty());
    assert_eq!(table.capacity(), room);
}

/// Verifies: M0.784. Technique: boundary. Oracle: the standard
/// library's table (hashbrown): no room holds no storage; room holds a
/// place and a control byte for each entry it has room for, at least; and
/// room given back takes storage back with it.
#[test]
fn the_bytes_held_follow_the_room_and_fall_when_it_is_given_back() {
    let mut table: Lookup<u64, u64> = Lookup::new();
    assert_eq!(table.held_bytes(), 0);
    table.reserve(3);
    assert_eq!(table.capacity(), 3);
    assert_eq!(
        table.held_bytes(),
        4 * 17 + 16,
        "three entries take four places"
    );
    table.extend((0..1000).map(|key| (key, key)));
    let grown = table.held_bytes();
    assert!(grown >= table.capacity() * 17);
    assert!(grown <= table.capacity() * 17 * 8 / 7 + 17 + 16);
    table.retain(|key, _| *key < 10);
    assert_eq!(table.held_bytes(), grown, "taken out, the room is kept");
    table.shrink_to(0);
    assert!(table.capacity() >= 10);
    assert!(table.held_bytes() < grown / 10);
    table.clear();
    table.shrink_to(0);
    assert_eq!(table.held_bytes(), 0);
}

/// Verifies: M0.784. Technique: partition. Oracle: specification.
#[test]
fn tables_are_equal_by_their_entries_whatever_their_making() {
    let left: Lookup<u8, u8> = [(1, 1), (2, 2)].into_iter().collect();
    let mut right: Lookup<u8, u8> = Lookup::with_capacity(64);
    right.insert(2, 2);
    right.insert(1, 1);
    assert_eq!(left, right);
    right.insert(2, 3);
    assert_ne!(left, right);
}

/// Verifies: M0.784. Technique: partition. Oracle: invariant.
#[test]
fn a_table_and_a_set_are_written_in_the_order_of_their_keys() {
    let table: Lookup<u32, &str> = [(20, "b"), (3, "a")].into_iter().collect();
    assert_eq!(format!("{table:?}"), r#"{3: "a", 20: "b"}"#);
    let members: Members<&str> = ["udp", "tcp", "icmp"].into_iter().collect();
    assert_eq!(format!("{members:?}"), r#"{"icmp", "tcp", "udp"}"#);
}

/// Verifies: M0.784. Technique: state-transition. Oracle: specification.
#[test]
fn a_member_is_put_in_once_asked_for_and_taken_out() {
    let mut members: Members<String> = Members::new();
    assert!(members.is_empty());
    assert_eq!(members.capacity(), 0);
    assert!(members.insert("a".to_owned()));
    assert!(!members.insert("a".to_owned()));
    assert!(members.insert("b".to_owned()));
    assert_eq!(members.len(), 2);
    assert!(members.contains("a"));
    assert!(!members.contains("c"));
    assert!(members.remove("a"));
    assert!(!members.remove("a"));
    assert!(members.remove("b"));
    assert!(members.is_empty());
    assert!(members.capacity() >= 2);
}

/// Verifies: M0.784. Technique: partition. Oracle: specification.
#[test]
fn a_set_is_made_extended_and_compared_by_its_members() {
    let mut members: Members<u16> = [443, 22, 80, 8080].into_iter().collect();
    members.extend([22, 53]);
    assert_eq!(members.sorted(), [&22, &53, &80, &443, &8080]);
    assert_eq!(members.len(), 5);
    let same: Members<u16> = [8080, 53, 443, 80, 22].into_iter().collect();
    assert_eq!(members, same);
    let few: Members<u16> = [80, 443].into_iter().collect();
    assert_ne!(few, members);
    members.clear();
    assert_eq!(members, Members::default());
}

/// Distinct keys in an order of their own: proptest's shuffle of a set
/// drawn at random.
fn insertion_orders() -> impl Strategy<Value = Vec<u32>> {
    prop::collection::btree_set(any::<u32>(), 0..64)
        .prop_map(|keys| keys.into_iter().collect::<Vec<u32>>())
        .prop_shuffle()
}

proptest! {
    // A thousand orders of insertion, the figure the brief of roadmap M0.784
    // names: the walk is to be the keys' order for any of them.
    #![proptest_config(atomos_testkit::properties::with_cases(1000))]

    /// Verifies: M0.784. Technique: property. Oracle: reference, std's `BTreeMap` and `BTreeSet` given the same keys.
    #[test]
    fn a_walk_is_in_the_order_of_the_keys_whatever_the_order_they_came_in(
        keys in insertion_orders(),
    ) {
        let mut table = Lookup::new();
        let mut members = Members::new();
        let mut model = BTreeMap::new();
        for (place, key) in keys.iter().enumerate() {
            table.insert(*key, place);
            members.insert(*key);
            model.insert(*key, place);
        }
        let walked: Vec<(&u32, &usize)> = table.sorted();
        prop_assert!(walked.windows(2).all(|pair| pair[0].0 < pair[1].0));
        prop_assert_eq!(walked, model.iter().collect::<Vec<(&u32, &usize)>>());
        let changed: Vec<u32> = table.sorted_mut().into_iter().map(|(key, _)| *key).collect();
        prop_assert_eq!(&changed, &model.keys().copied().collect::<Vec<u32>>());
        // Most of the keys dropped: what is left is walked in their order still.
        let dropped = |key: &u32| key % 5 != 0;
        table.retain(|key, _| !dropped(key));
        model.retain(|key, _| !dropped(key));
        prop_assert_eq!(table.sorted(), model.iter().collect::<Vec<(&u32, &usize)>>());
        let set: BTreeSet<u32> = keys.iter().copied().collect();
        prop_assert_eq!(members.sorted(), set.iter().collect::<Vec<&u32>>());
    }
}
