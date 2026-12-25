// SPDX-License-Identifier: GPL-3.0-or-later

//! How a view sorts: each sort key of upstream's
//! `nautilus_file_compare_for_sort`, folders first and reversed, and the
//! laws of a total order. Names are ordered by the desktop's one order of
//! names with a name that starts with `.` or `#` last,
//! `atomos_matching::compare_file_names`, whose own tests hold it.

use std::cmp::Ordering;
use std::time::Instant;

use atomos_files_model::order::{SortKey, Sorted, compare};
use atomos_matching::{compare_file_names, file_collation_key};
use proptest::prelude::*;

/// The key of `name`, made once and kept for the test's run.
fn key_of(name: &str) -> &'static str {
    Box::leak(file_collation_key(name).into_boxed_str())
}

/// A file of the given name, size and time, of the type "Text".
fn file_entry(name: &str, size: u64, modified: Option<i64>) -> Sorted<'static> {
    Sorted {
        name_key: key_of(name),
        folder: false,
        size,
        modified,
        kind: "Text",
    }
}

/// A folder of the given name.
fn folder_entry(name: &str) -> Sorted<'static> {
    Sorted {
        name_key: key_of(name),
        folder: true,
        size: 0,
        modified: Some(0),
        kind: "Folder",
    }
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
        a_sortable_name().prop_map(|name| file_collation_key(&name)),
        any::<bool>(),
        0u64..3,
        proptest::option::of(-1i64..2),
        prop::sample::select(vec!["", "Text", "Image"]).prop_map(str::to_owned),
    )
}

/// The fields made into an entry: the name's key, then the rest.
type Fields = (String, bool, u64, Option<i64>, String);

/// The entry of `fields`.
fn an_entry(fields: &Fields) -> Sorted<'_> {
    let (name_key, folder, size, modified, kind) = fields;
    Sorted {
        name_key,
        folder: *folder,
        size: *size,
        modified: *modified,
        kind: kind.as_str(),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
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

/// How many names the measurement sorts.
const MEASURED: usize = 100_000;

/// The runs of the measurement, the fastest and the median said.
const RUNS: usize = 7;

/// The words the measured names begin with: ASCII, accented, upper case,
/// a compatibility form.
const WORDS: [&str; 12] = [
    "Report",
    "notes",
    "Photo",
    "R\u{E9}sum\u{E9}",
    "backup",
    "\u{DC}bersicht",
    "IMG_",
    "invoice",
    "Stra\u{DF}e",
    "caf\u{E9}",
    "Music",
    "\u{FB01}le",
];

/// The extensions of the measured names.
const EXTENSIONS: [&str; 5] = ["txt", "jpg", "png", "pdf", "tar.gz"];

/// The measured names, in an order a folder might list them: a word, a
/// number -- every third with leading zeros -- and an extension, every
/// twentieth hidden; each name once.
fn measured_names() -> Vec<String> {
    (0..MEASURED)
        .map(|index| {
            // A step prime to the count takes every number once, out of
            // order.
            let at = index * 7_919 % MEASURED;
            let word = WORDS[at % WORDS.len()];
            let extension = EXTENSIONS[at / WORDS.len() % EXTENSIONS.len()];
            let hidden = if at % 20 == 0 { "." } else { "" };
            if at % 3 == 0 {
                format!("{hidden}{word} {at:06}.{extension}")
            } else {
                format!("{hidden}{word} {at}.{extension}")
            }
        })
        .collect()
}

/// The process's peak resident memory so far, in KiB (`VmHWM`, proc(5)).
fn peak_resident() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|kib| kib.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap_or_else(|| panic!("no VmHWM in /proc/self/status"))
}

/// Files' sort of a folder of 100,000 names by name, folders first, each
/// name's key made once as the view makes it: the time of each run, the
/// keys made with it, and the peak resident memory before and after.
#[test]
#[ignore = "a measurement: run it with --ignored when Files' sort by name is measured again, alone, in a release build"]
fn a_hundred_thousand_names_sorted_by_name() {
    let names = measured_names();
    // The first and the last name of the list, by the comparison itself.
    let first = names.iter().min_by(|a, b| compare_file_names(a, b));
    let last = names.iter().max_by(|a, b| compare_file_names(a, b));
    let (first, last) = (
        first.map(|name| file_collation_key(name)),
        last.map(|name| file_collation_key(name)),
    );
    let resident = peak_resident();
    let mut runs = Vec::new();
    for _ in 0..RUNS {
        let started = Instant::now();
        let keys: Vec<String> = names.iter().map(|name| file_collation_key(name)).collect();
        let mut entries: Vec<Sorted<'_>> = keys
            .iter()
            .map(|name_key| Sorted {
                name_key,
                folder: false,
                size: 1,
                modified: Some(0),
                kind: "Text",
            })
            .collect();
        entries.sort_by(|a, b| compare(a, b, SortKey::Name, false, true));
        runs.push(started.elapsed());
        assert_eq!(
            entries.first().map(|entry| entry.name_key),
            first.as_deref()
        );
        assert_eq!(entries.last().map(|entry| entry.name_key), last.as_deref());
    }
    runs.sort_unstable();
    println!(
        "names\tfastest ms\tmedian ms\tslowest ms\tpeak KiB with the names\tpeak KiB after the sorts"
    );
    println!(
        "{MEASURED}\t{:.1}\t{:.1}\t{:.1}\t{resident}\t{}",
        runs[0].as_secs_f64() * 1e3,
        runs[RUNS / 2].as_secs_f64() * 1e3,
        runs[RUNS - 1].as_secs_f64() * 1e3,
        peak_resident()
    );
}
