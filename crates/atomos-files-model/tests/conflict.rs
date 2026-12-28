// SPDX-License-Identifier: GPL-3.0-or-later

//! A name kept free beside what a copy would replace: upstream's own rows
//! in tests/fixtures/conflict/names.tsv, the free name found among taken
//! ones, the bound of `NAME_MAX`, and the laws: no taken name is returned,
//! none is longer than `NAME_MAX`, and the extension stays.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

use atomos_files_model::conflict::{
    Appendix, COPY, NAME_MAX, NTH_COPY, TRIES, as_of, duplicate, for_conflict, for_copy, keep_both,
};
use atomos_files_model::naming::extension_start;
use proptest::prelude::*;

/// Upstream's rows of copy names, and the port's.
const NAMES: &str = include_str!("fixtures/conflict/names.tsv");

/// A folder holding `names`: whether a name is taken in it.
fn taken_among(names: &[&str]) -> impl Fn(&OsStr) -> bool + use<> {
    let names: BTreeSet<OsString> = names.iter().map(OsString::from).collect();
    move |name| names.contains(name)
}

#[test]
fn every_upstream_row_names_the_copy_it_records() {
    let mut rows = 0;
    for (index, line) in NAMES.lines().enumerate() {
        if line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let [function, name, expected, source] = fields[..] else {
            panic!("line {} has four fields", index + 1);
        };
        let made = match function {
            "copy" => for_copy(name, 1, false, &Appendix::ENGLISH),
            "copy-folder" => for_copy(name, 1, true, &Appendix::ENGLISH),
            "conflict" => for_conflict(name, 1, false),
            other => panic!("line {}: no function {other}", index + 1),
        };
        assert_eq!(made, expected, "{function} of {name:?} ({source})");
        rows += 1;
    }
    assert_eq!(rows, 57);
}

/// A copy of an earlier version is named by the moment it was kept at,
/// where a conflict's number goes: before a file's extension, after a
/// folder's whole name, shortened to `NAME_MAX` bytes at a character's
/// boundary with the moment and the extension kept.
#[test]
fn a_copy_as_of_a_moment_carries_it_where_a_conflict_s_number_goes() {
    let stamp = "2026-12-15 02-00";
    assert_eq!(
        as_of("report.txt", stamp, false),
        "report (2026-12-15 02-00).txt"
    );
    assert_eq!(
        as_of("archive.tar.gz", stamp, false),
        "archive (2026-12-15 02-00).tar.gz"
    );
    assert_eq!(
        as_of("Documents", stamp, true),
        "Documents (2026-12-15 02-00)"
    );
    assert_eq!(as_of("v1.2", stamp, true), "v1.2 (2026-12-15 02-00)");
    assert_eq!(as_of(".bashrc", stamp, false), ".bashrc (2026-12-15 02-00)");
    assert_eq!(
        as_of("report (2).txt", stamp, false),
        "report (2) (2026-12-15 02-00).txt"
    );
    let long = format!("{}.txt", "\u{e4}".repeat(126));
    let shortened = as_of(&long, stamp, false);
    assert!(shortened.len() <= NAME_MAX, "{} bytes", shortened.len());
    assert!(
        shortened.ends_with(" (2026-12-15 02-00).txt"),
        "{shortened}"
    );
    assert!(shortened.starts_with('\u{e4}'), "{shortened}");
}

#[test]
fn the_copy_words_are_upstream_s_nouns() {
    assert_eq!(COPY.context, Some("Noun"));
    assert_eq!(COPY.identifier, "Copy");
    assert_eq!(NTH_COPY.context, Some("Noun"));
    assert_eq!(NTH_COPY.identifier, "Copy %zu");
    assert_eq!(Appendix::ENGLISH.first, "Copy");
    assert_eq!(Appendix::ENGLISH.nth, "Copy %zu");
}

#[test]
fn a_free_name_is_kept_and_a_taken_one_counts_on() {
    let none = taken_among(&[]);
    assert_eq!(
        keep_both(OsStr::new("a.txt"), false, &none),
        Some("a.txt".into())
    );
    let some = taken_among(&["a.txt", "a (2).txt"]);
    assert_eq!(
        keep_both(OsStr::new("a.txt"), false, &some),
        Some("a (3).txt".into())
    );
    // A folder's name has no extension.
    let folders = taken_among(&["a.d"]);
    assert_eq!(
        keep_both(OsStr::new("a.d"), true, &folders),
        Some("a.d (2)".into())
    );
    // A name that counts already counts on.
    let counted = taken_among(&["b (7)"]);
    assert_eq!(
        keep_both(OsStr::new("b (7)"), false, &counted),
        Some("b (8)".into())
    );
}

#[test]
fn a_duplicate_is_never_the_name_itself() {
    let none = taken_among(&[]);
    assert_eq!(
        duplicate(OsStr::new("a.txt"), false, &Appendix::ENGLISH, &none),
        Some("a (Copy).txt".into())
    );
    let first = taken_among(&["a (Copy).txt"]);
    assert_eq!(
        duplicate(OsStr::new("a.txt"), false, &Appendix::ENGLISH, &first),
        Some("a (Copy 2).txt".into())
    );
    let second = taken_among(&["a (Copy 2).txt"]);
    assert_eq!(
        duplicate(
            OsStr::new("a (Copy).txt"),
            false,
            &Appendix::ENGLISH,
            &second
        ),
        Some("a (Copy 3).txt".into())
    );
}

#[test]
fn a_translated_appendix_is_written_and_read_in_its_language() {
    let german = Appendix {
        first: "Kopie",
        nth: "Kopie %zu",
    };
    assert_eq!(for_copy("a.txt", 1, false, &german), "a (Kopie).txt");
    assert_eq!(
        for_copy("a (Kopie).txt", 1, false, &german),
        "a (Kopie 2).txt"
    );
    assert_eq!(
        for_copy("a (Kopie 9).txt", 1, false, &german),
        "a (Kopie 10).txt"
    );
    // A language that puts the number first.
    let numbered = Appendix {
        first: "copy",
        nth: "%zu. copy",
    };
    assert_eq!(for_copy("a (3. copy)", 1, true, &numbered), "a (4. copy)");
    // A translation without its number never counts on: every name is the
    // same, and no free one is found once that is taken.
    let broken = Appendix {
        first: "Kopie",
        nth: "Kopie",
    };
    assert_eq!(for_copy("a (Kopie)", 1, true, &broken), "a (Kopie)");
    let taken = taken_among(&["a (Kopie)"]);
    assert_eq!(duplicate(OsStr::new("a"), true, &broken, &taken), None);
}

#[test]
fn the_increment_counts_on_from_the_name_s_own_number() {
    assert_eq!(for_conflict("a.txt", 1, false), "a (2).txt");
    assert_eq!(for_conflict("a.txt", 2, false), "a (2).txt");
    assert_eq!(for_conflict("a.txt", 3, false), "a (3).txt");
    assert_eq!(for_conflict("a (5).txt", 3, false), "a (8).txt");
    assert_eq!(
        for_copy("a.txt", 4, false, &Appendix::ENGLISH),
        "a (Copy 4).txt"
    );
}

#[test]
fn a_long_name_is_cut_before_its_appendix_to_fit() {
    let long = format!("{}.txt", "x".repeat(251));
    assert_eq!(long.len(), NAME_MAX);
    let copied = for_copy(&long, 1, false, &Appendix::ENGLISH);
    assert_eq!(copied.len(), NAME_MAX);
    assert!(copied.ends_with(" (Copy).txt"), "{copied}");
    let conflicted = for_conflict(&long, 1, false);
    assert_eq!(conflicted.len(), NAME_MAX);
    assert!(conflicted.ends_with(" (2).txt"), "{conflicted}");
    // Cut at a character's boundary: two bytes each.
    let wide = "\u{e9}".repeat(127);
    let cut = for_conflict(&wide, 1, true);
    assert!(cut.len() <= NAME_MAX);
    assert!(cut.ends_with(" (2)"));
}

#[test]
fn a_name_whose_extension_leaves_no_room_has_no_free_name() {
    let name = format!("a.{}", "x".repeat(253));
    assert_eq!(name.len(), NAME_MAX);
    let none = taken_among(&[]);
    assert_eq!(
        duplicate(OsStr::new(&name), false, &Appendix::ENGLISH, &none),
        None
    );
    // Its own name, where free, is kept; " (2)" is one byte more than the
    // one byte before the extension that could be cut.
    assert_eq!(
        keep_both(OsStr::new(&name), false, &none),
        Some(name.clone().into())
    );
    let itself = taken_among(&[name.as_str()]);
    assert_eq!(keep_both(OsStr::new(&name), false, &itself), None);
}

#[test]
fn a_name_that_is_no_utf8_is_numbered_after_its_last_dot() {
    let name = OsString::from_vec(b"a.3\xff".to_vec());
    let taken = |candidate: &OsStr| candidate.as_bytes() == b"a.3\xff";
    let kept = keep_both(&name, false, &taken);
    assert_eq!(kept, Some(OsString::from_vec(b"a.3\xff.4".to_vec())));
    let plain = OsString::from_vec(b"\xfe".to_vec());
    let copied = duplicate(&plain, false, &Appendix::ENGLISH, &|_: &OsStr| false);
    assert_eq!(copied, Some(OsString::from_vec(b"\xfe.1".to_vec())));
    let negative = OsString::from_vec(b"\xfe.-9".to_vec());
    let copied = duplicate(&negative, false, &Appendix::ENGLISH, &|_: &OsStr| false);
    assert_eq!(copied, Some(OsString::from_vec(b"\xfe.-9.-8".to_vec())));
}

#[test]
fn no_free_name_is_found_where_every_one_is_taken() {
    let calls = std::cell::Cell::new(0_u64);
    let everything = |_: &OsStr| {
        calls.set(calls.get() + 1);
        true
    };
    assert_eq!(keep_both(OsStr::new("a"), false, &everything), None);
    // The name itself, then every one tried.
    assert_eq!(calls.get(), TRIES + 1);
}

/// A name of letters, dots, blanks, brackets and digits.
fn name() -> impl Strategy<Value = String> {
    proptest::string::string_regex("[ab. ()0-9]{1,16}|[a-z]{200,255}|[a-c]{1,4}\\.[a-z]{240,250}")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn keep_both_never_returns_a_taken_name_or_one_too_long(
        wanted in name(),
        folder in any::<bool>(),
        taken in proptest::collection::btree_set(name(), 0..8),
    ) {
        let mut taken: BTreeSet<OsString> = taken.into_iter().map(OsString::from).collect();
        taken.insert(OsString::from(&wanted));
        let found = keep_both(OsStr::new(&wanted), folder, &|candidate| taken.contains(candidate));
        if let Some(found) = found {
            prop_assert!(!taken.contains(&found));
            prop_assert!(found.len() <= NAME_MAX);
            let found = found.to_string_lossy().into_owned();
            if !folder {
                let extension = &wanted[extension_start(&wanted)..];
                prop_assert!(found.ends_with(extension), "{found:?} keeps {extension:?}");
            }
        }
    }

    #[test]
    fn a_duplicate_never_returns_its_name_or_a_taken_one(
        wanted in name(),
        folder in any::<bool>(),
        taken in proptest::collection::btree_set(name(), 0..8),
    ) {
        let taken: BTreeSet<OsString> = taken.into_iter().map(OsString::from).collect();
        let found = duplicate(OsStr::new(&wanted), folder, &Appendix::ENGLISH, &|candidate| taken.contains(candidate));
        if let Some(found) = found {
            prop_assert!(!taken.contains(&found));
            prop_assert_ne!(found.as_os_str(), OsStr::new(&wanted));
            prop_assert!(found.len() <= NAME_MAX);
            if !folder {
                let extension = &wanted[extension_start(&wanted)..];
                prop_assert!(found.to_string_lossy().ends_with(extension));
            }
        }
    }
}
