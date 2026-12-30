// SPDX-License-Identifier: GPL-3.0-or-later

//! A place read again, kept as it is shown (`reread`): what a reading
//! changes of the items a view lists -- the items gone, changed and new --
//! held to a plain model over any two readings, and the cases a person
//! meets by example: nothing changed, a file added, one saved anew, one of
//! several deleted, a name listed twice.

use atomos_files_model::reread::{Changes, changes};
use proptest::prelude::*;

/// An item of a test: its key, a file's path, and what it was read as.
type Item = (&'static str, u32);

/// The key of `item`.
fn key(item: &Item) -> &str {
    item.0
}

#[test]
fn a_place_read_again_as_it_was_changes_nothing() {
    let shown = vec![("a", 1), ("b", 2)];
    assert_eq!(
        changes(&shown, shown.clone(), key),
        Changes {
            gone: Vec::new(),
            changed: Vec::new(),
            new: Vec::new(),
        }
    );
}

/// Partition: a file added, a file saved anew, a file gone -- each alone,
/// the item shown kept wherever its key is read again.
#[test]
fn a_file_added_saved_or_gone_changes_that_file_alone() {
    let shown = vec![("a", 1), ("b", 2), ("c", 3)];
    // Added: listed after the rest, in the order read.
    let read = vec![("d", 4), ("a", 1), ("b", 2), ("c", 3)];
    let added = changes(&shown, read.clone(), key);
    assert_eq!(added.new, [("d", 4)]);
    assert!(added.gone.is_empty() && added.changed.is_empty());
    let mut kept = shown.clone();
    added.apply(&mut kept);
    assert_eq!(kept, [("a", 1), ("b", 2), ("c", 3), ("d", 4)]);
    // Saved anew: the item shown told what it is now, where it is.
    let saved = changes(&shown, vec![("c", 3), ("b", 9), ("a", 1)], key);
    assert_eq!(saved.changed, [(1, ("b", 9))]);
    assert!(saved.gone.is_empty() && saved.new.is_empty());
    let mut kept = shown.clone();
    saved.apply(&mut kept);
    assert_eq!(kept, [("a", 1), ("b", 9), ("c", 3)]);
    // Gone.
    let gone = changes(&shown, vec![("a", 1), ("c", 3)], key);
    assert_eq!(gone.gone, [1]);
    let mut kept = shown;
    gone.apply(&mut kept);
    assert_eq!(kept, [("a", 1), ("c", 3)]);
}

/// Several selected, one of them deleted, and one saved anew at once: the
/// places gone come last first, so that each taken away leaves the others'
/// places as they are, and no other item takes a place gone.
#[test]
fn of_several_files_one_deleted_and_one_saved_leave_the_others_where_they_are() {
    let shown = vec![("a", 1), ("b", 2), ("c", 3), ("d", 4), ("e", 5)];
    let read = vec![("a", 1), ("c", 30), ("e", 5)];
    let reading = changes(&shown, read, key);
    assert_eq!(reading.gone, [3, 1], "the last first");
    assert_eq!(reading.changed, [(2, ("c", 30))]);
    assert_eq!(reading.new, Vec::<Item>::new());
    let mut kept = shown;
    reading.apply(&mut kept);
    assert_eq!(kept, [("a", 1), ("c", 30), ("e", 5)]);
}

/// Boundary: a key listed more than once -- as a list of many places may
/// -- is matched in its order, the n-th shown with the n-th read; nothing
/// shown and nothing read are the two ends.
#[test]
fn a_key_listed_twice_is_matched_in_order_and_an_empty_reading_takes_all_away() {
    let shown = vec![("a", 1), ("a", 2), ("b", 3)];
    let reading = changes(&shown, vec![("a", 1), ("a", 7), ("a", 8)], key);
    assert_eq!(reading.gone, [2]);
    assert_eq!(reading.changed, [(1, ("a", 7))]);
    assert_eq!(reading.new, [("a", 8)]);
    let everything = changes(&shown, Vec::new(), key);
    assert_eq!(everything.gone, [2, 1, 0]);
    let first = changes(&[], shown.clone(), key);
    assert_eq!(first.new, shown);
    // A change of a place past the list is no place of it, and changes
    // nothing: a list applied to is the list the changes were read from.
    let mut kept = vec![("a", 1)];
    Changes {
        gone: vec![5],
        changed: vec![(5, ("z", 0))],
        new: Vec::new(),
    }
    .apply(&mut kept);
    assert_eq!(kept, [("a", 1)]);
}

/// Items of a few keys and values, so that keys repeat and values match.
fn items() -> impl Strategy<Value = Vec<Item>> {
    proptest::collection::vec(
        (prop::sample::select(vec!["a", "b", "c", "d"]), 0_u32..3),
        0..12,
    )
}

/// How many of `items` have `key`.
fn counted(items: &[Item], key: &str) -> usize {
    items.iter().filter(|item| item.0 == key).count()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Against the plain model of a list read again: applied, the changes
    /// make the list shown hold what was read, each as read; of each key,
    /// as many items shown are kept as both readings hold, in the order
    /// shown and before every new one, and only an item read otherwise is
    /// changed.
    #[test]
    fn the_changes_applied_make_the_list_shown_what_was_read_keeping_every_item_read_again(
        shown in items(),
        read in items(),
    ) {
        let reading = changes(&shown, read.clone(), key);
        prop_assert!(reading.gone.windows(2).all(|pair| pair[0] > pair[1]));
        prop_assert!(reading.changed.windows(2).all(|pair| pair[0].0 < pair[1].0));
        for (place, now) in &reading.changed {
            prop_assert!(!reading.gone.contains(place));
            prop_assert_eq!(shown.get(*place).map(|item| item.0), Some(now.0));
            prop_assert_ne!(shown.get(*place), Some(now));
        }
        for name in ["a", "b", "c", "d"] {
            let (before, after) = (counted(&shown, name), counted(&read, name));
            let gone = reading.gone.iter().filter(|place| shown.get(**place).is_some_and(|item| item.0 == name)).count();
            prop_assert_eq!(before - gone, before.min(after));
            prop_assert_eq!(counted(&reading.new, name), after.saturating_sub(before));
        }
        let kept: Vec<usize> = (0..shown.len()).filter(|place| !reading.gone.contains(place)).collect();
        let mut applied = shown.clone();
        reading.clone().apply(&mut applied);
        let mut sorted_applied = applied.clone();
        let mut sorted_read = read;
        sorted_applied.sort_unstable();
        sorted_read.sort_unstable();
        prop_assert_eq!(sorted_applied, sorted_read);
        // The items kept come first, in the order shown, each with its key.
        for (at, place) in kept.iter().enumerate() {
            prop_assert_eq!(applied.get(at).map(|item| item.0), shown.get(*place).map(|item| item.0));
        }
        prop_assert_eq!(&applied[kept.len()..], &reading.new[..]);
    }
}
