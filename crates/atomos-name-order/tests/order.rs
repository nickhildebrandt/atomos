// SPDX-License-Identifier: GPL-3.0-or-later

//! The order of names: as GLib's filename collation key reads them, with
//! GNOME Files's names sorted last, and the laws of a total order.

use std::cmp::Ordering;

use atomos_name_order::{NameKey, compare_names};
use proptest::prelude::*;

/// `names` sorted as a person reads them.
fn sorted_names<'a>(names: &[&'a str]) -> Vec<&'a str> {
    let mut sorted = names.to_vec();
    sorted.sort_by(|a, b| compare_names(a, b));
    sorted
}

/// Verifies: M22.27, M22.23. Technique: partition. Oracle: specification (GLib's
/// `g_utf8_collate_key_for_filename`, by hand).
#[test]
fn numbers_sort_by_their_value() {
    assert_eq!(
        sorted_names(&["file10", "file2", "file1", "file20b", "file3"]),
        ["file1", "file2", "file3", "file10", "file20b"]
    );
    assert_eq!(
        sorted_names(&["a100", "a99", "a0100"]),
        ["a99", "a100", "a0100"]
    );
}

/// Verifies: M22.27, M22.23. Technique: partition. Oracle: specification (GLib's
/// `g_utf8_collate_key_for_filename`, by hand).
#[test]
fn leading_zeros_sort_after_the_same_number_without() {
    assert_eq!(
        sorted_names(&["file001", "file01", "file1", "file2"]),
        ["file1", "file01", "file001", "file2"]
    );
    assert_eq!(sorted_names(&["a00", "a0", "a1"]), ["a0", "a00", "a1"]);
}

/// Verifies: M22.27, M22.23. Technique: partition. Oracle: specification (GLib's
/// `g_utf8_collate_key_for_filename`, by hand).
#[test]
fn a_dot_sorts_before_any_other_character() {
    // GLib's own example: event.c and event.h stand together.
    assert_eq!(
        sorted_names(&["eventgenerator.c", "event.h", "event.c"]),
        ["event.c", "event.h", "eventgenerator.c"]
    );
    assert_eq!(
        sorted_names(&["a1", "a.1", "ab", "a"]),
        ["a", "a.1", "a1", "ab"]
    );
}

/// Verifies: M22.27, M22.23. Technique: partition. Oracle: specification (GLib's
/// `g_utf8_collate_key_for_filename`, by hand).
#[test]
fn case_and_accents_count_only_between_names_alike() {
    assert_eq!(
        sorted_names(&["c", "B", "a", "\u{e9}", "f", "e", "E"]),
        ["a", "B", "c", "e", "E", "\u{e9}", "f"]
    );
    // A compatibility form sorts with its letters.
    assert_eq!(
        sorted_names(&["\u{fb01}x", "fj", "fia"]),
        ["fia", "\u{fb01}x", "fj"]
    );
}

/// Verifies: M22.27, M22.23. Technique: partition. Oracle: specification (GNOME
/// Files's `SORT_LAST_CHAR1` and `2` in `nautilus_file_compare_for_sort`).
#[test]
fn names_starting_with_a_dot_or_a_hash_sort_last() {
    assert_eq!(
        sorted_names(&[".config", "zebra", "#draft#", "Apple"]),
        ["Apple", "zebra", ".config", "#draft#"]
    );
}

/// Verifies: M22.27, M22.23. Technique: boundary. Oracle: specification (the
/// names' bytes where their keys are equal).
#[test]
fn equal_keys_are_ordered_by_their_bytes() {
    let composed = "\u{e9}";
    let decomposed = "e\u{301}";
    assert_eq!(NameKey::of(composed), NameKey::of(decomposed));
    assert_eq!(
        compare_names(composed, decomposed),
        composed.as_bytes().cmp(decomposed.as_bytes())
    );
    assert_eq!(compare_names("x", "x"), Ordering::Equal);
}

/// A name of the characters that matter to the key.
fn a_sortable_name() -> impl Strategy<Value = String> {
    proptest::collection::vec(
        prop::sample::select(vec![
            "a", "A", "b", "0", "1", "9", "00", ".", "#", " ", "\u{e9}", "e\u{301}", "\u{fb01}",
            "~", "-",
        ]),
        0..8,
    )
    .prop_map(|parts| parts.concat())
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: M22.27, M22.23. Technique: property. Oracle: invariant (the laws
    /// of a total order: antisymmetry, equality of equal names alone,
    /// transitivity).
    #[test]
    fn names_are_in_a_total_order(a in a_sortable_name(), b in a_sortable_name(), c in a_sortable_name()) {
        prop_assert_eq!(compare_names(&a, &b), compare_names(&b, &a).reverse());
        prop_assert_eq!(compare_names(&a, &b) == Ordering::Equal, a == b);
        let mut three = [a, b, c];
        three.sort_by(|x, y| compare_names(x, y));
        prop_assert_ne!(compare_names(&three[0], &three[2]), Ordering::Greater);
    }
}
