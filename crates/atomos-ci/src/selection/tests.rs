// SPDX-License-Identifier: Apache-2.0

//! Verifies: M0.614 -- a change inside a function's body selects
//! every test that ran it; every other change, and every test the map
//! cannot vouch for, runs at crate level.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use proptest::prelude::*;

use super::change::{Change, Compiled, classified};
use super::map::{Function, Map, Test};
use super::{Crates, Reached, select};
use crate::repository::{Hunk, Sides};

/// A crate's file of the map.
const PATH: &str = "crates/atomos-a/src/lib.rs";

/// A map of `functions` -- each named and whether compiled -- all of
/// `PATH`, and of `tests` -- each the functions it ran, whether whole,
/// whether a property test -- all of crate `atomos-a` but the last two,
/// which are of `atomos-b`.
fn map(functions: &[(&str, bool)], tests: &[(&[u32], bool, bool)]) -> Map {
    Map {
        unlisted: vec![
            "atomos-a/test/whole".to_owned(),
            "atomos-c/test/whole".to_owned(),
        ],
        tree: "0".repeat(40),
        functions: functions
            .iter()
            .map(|(name, compiled)| Function {
                path: PATH.to_owned(),
                name: (*name).to_owned(),
                compiled: *compiled,
            })
            .collect(),
        tests: tests
            .iter()
            .enumerate()
            .map(|(at, (ran, whole, property))| Test {
                identity: format!(
                    "{}/lib/{}/case_{at}",
                    if at + 2 >= tests.len() {
                        "atomos-b"
                    } else {
                        "atomos-a"
                    },
                    if at + 2 >= tests.len() {
                        "atomos_b"
                    } else {
                        "atomos_a"
                    },
                ),
                seconds: 1.0,
                whole: *whole,
                property: *property,
                ran: ran.to_vec(),
            })
            .collect(),
    }
}

/// The crates of `names`.
fn named(names: &[&str]) -> Crates {
    Crates::Named(names.iter().map(|name| (*name).to_owned()).collect())
}

/// `affected`'s rule for this map's two crates: a path of `atomos-a`
/// reaches it, `atomos-b` depending on it, reaches both; no crate reads
/// it as data.
fn reach(paths: &[String]) -> Reached {
    Reached {
        crates: if paths.is_empty() {
            Crates::none()
        } else {
            named(&["atomos-a", "atomos-b"])
        },
        readers: Crates::none(),
    }
}

/// A change of the bodies of `names` of `PATH`.
fn bodies(names: &[&str]) -> Change {
    Change::Bodies {
        path: PATH.to_owned(),
        names: names.iter().map(|name| (*name).to_owned()).collect(),
    }
}

// Technique: specification-based partition over a body's change; oracle:
// the map -- the tests that ran the function, and no other whole fixed
// test.
#[test]
fn a_change_inside_a_body_selects_the_tests_that_ran_it_and_no_other() {
    let map = map(
        &[("first", true), ("second", true)],
        &[
            (&[0], true, false),
            (&[1], true, false),
            (&[0, 1], true, false),
            (&[], true, false),
        ],
    );
    let selection = select(&[bodies(&["first"])], &map, &reach);
    assert_eq!(selection.crates, Crates::none());
    assert_eq!(selection.tests, BTreeSet::from([0, 2]));
    assert!(!selection.runs(&map, 3));
    // A program whose tests the map could not list runs whole where its
    // crate is in reach, and not where it is not.
    assert_eq!(
        selection.programs,
        BTreeSet::from(["atomos-a/test/whole".to_owned()])
    );
}

// Technique: partition over the changes taken whole; oracle: the module's
// list of what stays crate-level.
#[test]
fn a_change_taken_whole_or_of_a_function_the_map_cannot_vouch_for_runs_its_crates() {
    let map = map(
        &[("first", true), ("uncompiled", false)],
        &[(&[0], true, false), (&[], true, false), (&[], true, false)],
    );
    let everything = named(&["atomos-a", "atomos-b"]);
    for change in [
        Change::Whole(PATH.to_owned()),
        bodies(&["uncompiled"]),
        bodies(&["unknown"]),
        bodies(&["first", "unknown"]),
    ] {
        let selection = select(std::slice::from_ref(&change), &map, &reach);
        assert_eq!(selection.crates, everything, "{change:?}");
        assert!((0..3).all(|test| selection.runs(&map, test)), "{change:?}");
    }
}

// Technique: partition over the crates a file of a body's change reaches
// -- one that reads it as data, and none; oracle: `affected`'s readers
// (M0.27), whose tests read the file's text, not its functions.
#[test]
fn a_crate_that_reads_a_file_as_data_runs_whole_when_only_bodies_in_it_change() {
    let map = map(
        &[("first", true), ("second", true)],
        &[
            (&[0], true, false),
            (&[1], true, false),
            (&[1], true, false),
            (&[], true, false),
        ],
    );
    // `atomos-c`'s tests read the file, and `atomos-b`'s library: what
    // `affected` takes of them, beside the crates of the file.
    let read = |paths: &[String]| Reached {
        crates: if paths.is_empty() {
            Crates::none()
        } else {
            named(&["atomos-a", "atomos-b", "atomos-c"])
        },
        readers: if paths.is_empty() {
            Crates::none()
        } else {
            named(&["atomos-b", "atomos-c"])
        },
    };
    let selection = select(&[bodies(&["first"])], &map, &read);
    assert_eq!(selection.crates, named(&["atomos-b", "atomos-c"]));
    assert_eq!(selection.tests, BTreeSet::from([0]));
    // The test of `atomos-a` that ran no changed body stays out; every
    // test of a reader runs, whatever it ran.
    assert!(!selection.runs(&map, 1));
    assert!(selection.runs(&map, 2) && selection.runs(&map, 3));
    // Read by no crate, the same change runs only the test that ran it.
    let selection = select(&[bodies(&["first"])], &map, &reach);
    assert_eq!(selection.crates, Crates::none());
    assert!(!selection.runs(&map, 2) && !selection.runs(&map, 3));
}

// Technique: partition over the tests the map cannot bound; oracle: a test
// without a whole run, or a property test, runs wherever `affected` runs
// its crate.
#[test]
fn a_test_without_a_whole_run_and_a_property_test_run_with_any_change_of_their_crates() {
    let map = map(
        &[("first", true), ("second", true)],
        &[
            (&[1], false, false),
            (&[1], true, true),
            (&[1], true, false),
            (&[], true, false),
        ],
    );
    let selection = select(&[bodies(&["first"])], &map, &reach);
    assert_eq!(selection.tests, BTreeSet::from([0, 1]));
    // No change: `affected` takes no crate, and nothing runs.
    let selection = select(&[], &map, &reach);
    assert!(selection.tests.is_empty());
    assert!(selection.programs.is_empty());
    assert_eq!(selection.crates, Crates::none());
}

// Technique: partition over the two kinds of a set of crates; oracle: the
// union of sets, every crate absorbing what it is joined with.
#[test]
fn every_crate_holds_any_and_absorbs_what_it_is_joined_with() {
    assert!(Crates::Every.holds("atomos-z"));
    assert_eq!(
        named(&["atomos-a"]).joined(named(&["atomos-b"])),
        named(&["atomos-a", "atomos-b"])
    );
    assert_eq!(named(&["atomos-a"]).joined(Crates::Every), Crates::Every);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    // Technique: property over random maps and edits inside random
    // functions' bodies of a file, the file's change read as the selection
    // reads one -- its syntax on both sides, each hunk placed -- and
    // selected, `affected` reaching `atomos-a` alone; oracle: the map --
    // every test that ran a function whose body changed is selected, and
    // every other test selected is of a crate `affected` takes.
    #[test]
    fn every_test_that_ran_a_changed_body_runs_and_any_other_is_of_affected(
        whole in proptest::collection::vec(any::<bool>(), 10),
        compiled in proptest::collection::vec(any::<bool>(), 1..8),
        ran in proptest::collection::vec(proptest::collection::btree_set(0u32..8, 0..4), 2..10),
        changed in proptest::collection::btree_set(0usize..8, 0..4),
    ) {
        let functions: Vec<(String, bool)> = compiled
            .iter()
            .enumerate()
            .map(|(at, compiled)| (format!("f{at}"), *compiled))
            .collect();
        let names: Vec<(&str, bool)> = functions.iter().map(|(name, compiled)| (name.as_str(), *compiled)).collect();
        let count = u32::try_from(functions.len()).expect("few");
        let ran: Vec<Vec<u32>> = ran
            .iter()
            .map(|ran| ran.iter().copied().filter(|function| *function < count).collect())
            .collect();
        let tests: Vec<(&[u32], bool, bool)> = ran
            .iter()
            .zip(&whole)
            .map(|(ran, whole)| (ran.as_slice(), *whole, false))
            .collect();
        let map = map(&names, &tests);
        let changed: Vec<&str> = changed
            .iter()
            .filter(|at| **at < functions.len())
            .map(|at| functions[*at].0.as_str())
            .collect();
        // The file of the functions, each five lines; each changed one's
        // second line altered, a hunk of its own.
        let old = (0..functions.len()).fold(String::new(), |mut old, at| {
            let _ = write!(old, "fn f{at}() -> u32 {{\n    let v = {at};\n    v\n}}\n\n");
            old
        });
        let mut new = old.clone();
        let mut hunks = Vec::new();
        for name in &changed {
            let at: usize = name.trim_start_matches('f').parse().expect("a function's number");
            new = new.replace(&format!("let v = {at};"), &format!("let v = {at} + 1;"));
            let line = 5 * at + 2;
            hunks.push(Hunk { old_start: line, old_count: 1, new_start: line, new_count: 1 });
        }
        let sides = Sides { old: Some(PATH.to_owned()), new: Some(PATH.to_owned()), hunks };
        let changes = classified(&sides, Some(old.as_bytes()), Some(new.as_bytes()), &Compiled::default());
        let read: BTreeSet<&str> = changes
            .iter()
            .flat_map(|change| match change {
                Change::Bodies { names, .. } => names.iter().map(String::as_str).collect(),
                Change::Whole(_) => vec!["the whole file"],
            })
            .collect();
        prop_assert_eq!(&read, &changed.iter().copied().collect::<BTreeSet<&str>>());
        // `affected` takes `atomos-a` alone, so that a test of `atomos-b`
        // that ran a changed body is selected beyond it.
        let only_a = |paths: &[String]| Reached {
            crates: if paths.is_empty() { Crates::none() } else { named(&["atomos-a"]) },
            readers: Crates::none(),
        };
        let selection = select(&changes, &map, &only_a);
        let in_bodies = changed.iter().all(|name| {
            functions.iter().any(|(function, compiled)| function == name && *compiled)
        });
        if !in_bodies {
            prop_assert_eq!(&selection.crates, &named(&["atomos-a"]));
        }
        let scope = only_a(&[PATH.to_owned()]).crates;
        for (at, test) in map.tests.iter().enumerate() {
            let touched = test.ran.iter().any(|function| {
                changed.contains(&functions[*function as usize].0.as_str())
            });
            // Where a changed function is one the map does not hold as
            // compiled, the file is taken whole, and what runs is what
            // `affected` says of it.
            if touched && in_bodies {
                prop_assert!(selection.runs(&map, at), "test {at} ran a changed body");
            }
            if selection.runs(&map, at) {
                prop_assert!(
                    touched || scope.holds(&test.crate_name()),
                    "test {at} ran no changed body and is beyond affected"
                );
            }
        }
    }
}
