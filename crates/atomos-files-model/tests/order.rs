// SPDX-License-Identifier: GPL-3.0-or-later

//! How a view sorts: names as GLib's filename collation key reads them,
//! each sort key of upstream's `nautilus_file_compare_for_sort`, folders
//! first and reversed, and the laws of a total order.

use std::cmp::Ordering;

use atomos_files_model::order::{NameKey, SortKey, Sorted, compare, compare_names};
use proptest::prelude::*;

/// A file of the given name, size and time, of the type "Text".
fn file_entry(name: &str, size: u64, modified: Option<i64>) -> Sorted<'_> {
    Sorted {
        name,
        folder: false,
        size,
        modified,
        kind: "Text",
    }
}

/// A folder of the given name.
fn folder_entry(name: &str) -> Sorted<'_> {
    Sorted {
        name,
        folder: true,
        size: 0,
        modified: Some(0),
        kind: "Folder",
    }
}

/// `names` sorted as a view sorts them by name.
fn sorted_names<'a>(names: &[&'a str]) -> Vec<&'a str> {
    let mut sorted = names.to_vec();
    sorted.sort_by(|a, b| compare_names(a, b));
    sorted
}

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

#[test]
fn leading_zeros_sort_after_the_same_number_without() {
    assert_eq!(
        sorted_names(&["file001", "file01", "file1", "file2"]),
        ["file1", "file01", "file001", "file2"]
    );
    assert_eq!(sorted_names(&["a00", "a0", "a1"]), ["a0", "a00", "a1"]);
}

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

#[test]
fn names_starting_with_a_dot_or_a_hash_sort_last() {
    assert_eq!(
        sorted_names(&[".config", "zebra", "#draft#", "Apple"]),
        ["Apple", "zebra", ".config", "#draft#"]
    );
}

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

#[test]
fn sort_keys_are_written_with_upstreams_nicks() {
    for key in SortKey::ALL {
        assert_eq!(key.word().parse::<SortKey>(), Ok(key));
        assert_eq!(key.to_string(), key.word());
    }
    assert_eq!(SortKey::Modified.word(), "date_modified");
    assert_eq!(SortKey::default(), SortKey::Name);
    let unknown = "mtime"
        .parse::<SortKey>()
        .expect_err("an alias of the schema is no nick");
    assert_eq!(unknown.word, "mtime");
    assert!(unknown.to_string().contains("\"mtime\""));
}

#[test]
fn etc_sorts_before_usr_by_name_and_after_reversed() {
    // test/displayless/test-file.c:57-71 and :74-90.
    let etc = folder_entry("etc");
    let usr = folder_entry("usr");
    assert_eq!(
        compare(&etc, &usr, SortKey::Name, false, false),
        Ordering::Less
    );
    assert_eq!(
        compare(&etc, &usr, SortKey::Name, true, false),
        Ordering::Greater
    );
    for reversed in [false, true] {
        for folders_first in [false, true] {
            assert_eq!(
                compare(&etc, &etc, SortKey::Name, reversed, folders_first),
                Ordering::Equal
            );
        }
    }
}

#[test]
fn folders_first_holds_whichever_way_the_rest_turns() {
    let a = file_entry("a", 1, Some(1));
    let z = folder_entry("z");
    for key in SortKey::ALL {
        assert_eq!(compare(&z, &a, key, false, true), Ordering::Less, "{key}");
        assert_eq!(compare(&z, &a, key, true, true), Ordering::Less, "{key}");
    }
    assert_eq!(
        compare(&z, &a, SortKey::Name, false, false),
        Ordering::Greater
    );
}

#[test]
fn size_puts_folders_first_then_files_from_the_smallest() {
    let small = file_entry("b", 10, None);
    let large = file_entry("a", 20, None);
    let twin = file_entry("c", 10, None);
    let photos = folder_entry("photos");
    let music = folder_entry("music");
    assert_eq!(
        compare(&small, &large, SortKey::Size, false, false),
        Ordering::Less
    );
    assert_eq!(
        compare(&small, &twin, SortKey::Size, false, false),
        Ordering::Less
    );
    assert_eq!(
        compare(&photos, &small, SortKey::Size, false, false),
        Ordering::Less
    );
    // Folders hold no size the model counts: they sort by name.
    assert_eq!(
        compare(&music, &photos, SortKey::Size, false, false),
        Ordering::Less
    );
    // Reversed, the folders turn to the end with the rest.
    assert_eq!(
        compare(&photos, &small, SortKey::Size, true, false),
        Ordering::Greater
    );
    assert_eq!(
        compare(&large, &small, SortKey::Size, true, false),
        Ordering::Less
    );
}

#[test]
fn type_puts_folders_first_then_known_types_by_name() {
    let image = Sorted {
        kind: "Image",
        ..file_entry("b", 1, None)
    };
    let text = file_entry("a", 1, None);
    let unknown = Sorted {
        kind: "",
        ..file_entry("0", 1, None)
    };
    let photos = folder_entry("photos");
    assert_eq!(
        compare(&image, &text, SortKey::Type, false, false),
        Ordering::Less
    );
    assert_eq!(
        compare(&text, &unknown, SortKey::Type, false, false),
        Ordering::Less
    );
    assert_eq!(
        compare(&photos, &image, SortKey::Type, false, false),
        Ordering::Less
    );
    assert_eq!(
        compare(&image, &photos, SortKey::Type, false, false),
        Ordering::Greater
    );
    assert_eq!(
        compare(&folder_entry("a"), &photos, SortKey::Type, false, false),
        Ordering::Less
    );
    let other_text = file_entry("b", 1, None);
    assert_eq!(
        compare(&text, &other_text, SortKey::Type, false, false),
        Ordering::Less
    );
}

#[test]
fn modified_puts_unknown_times_first_then_the_oldest() {
    let unknown = file_entry("z", 0, None);
    let old = file_entry("y", 0, Some(-5));
    let new = file_entry("a", 0, Some(1_000));
    assert_eq!(
        compare(&unknown, &old, SortKey::Modified, false, false),
        Ordering::Less
    );
    assert_eq!(
        compare(&old, &new, SortKey::Modified, false, false),
        Ordering::Less
    );
    assert_eq!(
        compare(&new, &old, SortKey::Modified, true, false),
        Ordering::Less
    );
}

#[test]
fn entries_of_one_name_are_ordered_by_their_other_fields() {
    let smaller = file_entry("same", 1, None);
    let larger = file_entry("same", 2, None);
    let timed = file_entry("same", 2, Some(0));
    let zipped = Sorted {
        kind: "Zip",
        ..timed
    };
    let folder_first = Sorted {
        folder: true,
        ..smaller
    };
    for (first, second) in [
        (smaller, larger),
        (larger, timed),
        (timed, zipped),
        (folder_first, smaller),
    ] {
        assert_eq!(
            compare(&first, &second, SortKey::Name, false, false),
            Ordering::Less
        );
        assert_eq!(
            compare(&second, &first, SortKey::Name, false, false),
            Ordering::Greater
        );
    }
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

/// The sort key's choice for the strategy's index.
fn the_key(index: usize) -> SortKey {
    SortKey::ALL[index % SortKey::ALL.len()]
}

/// An entry for the laws.
fn a_sorted_entry() -> impl Strategy<Value = Fields> {
    (
        a_sortable_name(),
        any::<bool>(),
        0u64..3,
        proptest::option::of(-1i64..2),
        prop::sample::select(vec!["", "Text", "Image"]).prop_map(str::to_owned),
    )
}

/// The fields made into an entry.
type Fields = (String, bool, u64, Option<i64>, String);

/// The entry of `fields`.
fn an_entry(fields: &Fields) -> Sorted<'_> {
    let (name, folder, size, modified, kind) = fields;
    Sorted {
        name: name.as_str(),
        folder: *folder,
        size: *size,
        modified: *modified,
        kind: kind.as_str(),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn names_are_in_a_total_order(a in a_sortable_name(), b in a_sortable_name(), c in a_sortable_name()) {
        prop_assert_eq!(compare_names(&a, &b), compare_names(&b, &a).reverse());
        prop_assert_eq!(compare_names(&a, &b) == Ordering::Equal, a == b);
        let mut three = [a, b, c];
        three.sort_by(|x, y| compare_names(x, y));
        prop_assert_ne!(compare_names(&three[0], &three[2]), Ordering::Greater);
    }

    #[test]
    fn every_sort_is_a_total_order(
        a in a_sorted_entry(),
        b in a_sorted_entry(),
        c in a_sorted_entry(),
        key in 0usize..4,
        reversed in any::<bool>(),
        folders_first in any::<bool>(),
    ) {
        let key = the_key(key);
        let (x, y, z) = (an_entry(&a), an_entry(&b), an_entry(&c));
        let order = |p: &Sorted<'_>, q: &Sorted<'_>| compare(p, q, key, reversed, folders_first);
        prop_assert_eq!(order(&x, &y), order(&y, &x).reverse());
        prop_assert_eq!(order(&x, &y) == Ordering::Equal, x == y);
        prop_assert_eq!(order(&x, &x), Ordering::Equal);
        if order(&x, &y) != Ordering::Greater && order(&y, &z) != Ordering::Greater {
            prop_assert_ne!(order(&x, &z), Ordering::Greater);
        }
    }
}
