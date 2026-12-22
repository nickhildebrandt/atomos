// SPDX-License-Identifier: Apache-2.0

//! The rules hold on this repository: every file under the places they
//! read, as the working tree has it, breaks none of them; a rule of the
//! whole tree reads the crates here. The CI reads the whole index instead
//! (`atomos_ci::rules`); this test reads what a person has written, before
//! it is staged.

use std::path::{Path, PathBuf};

use atomos_conformance::{
    CHANGE_RULES, Change, Day, RULES, Tree, change_places, check, check_change, places,
};

/// The workspace's crates, where every place the rules read is: named
/// rather than the repository's root, so that a change to a crate's file
/// tests this (M0.27).
const CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");

/// The lists the rules over a change read, named rather than the
/// repository's root, so that a change to a list tests this (M0.27).
const LISTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci");

/// The roadmap, whose rows end the lists' debts.
const ROADMAP: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/planning/roadmap.md"
);

/// The owner's questions, whose settled answers are the lists' grants.
const QUESTIONS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/QUESTIONS.md");

/// Every file under `directory`, by its path from `root`, into `tree`.
fn read(root: &Path, directory: &Path, tree: &mut Tree) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(directory)
        .expect("a place the rules read is a directory")
        .map(|entry| entry.expect("an entry").path())
        .collect();
    entries.sort();
    for path in entries {
        let name = path
            .strip_prefix(root)
            .expect("under the root")
            .to_string_lossy()
            .into_owned();
        // A link is the tree's as a link, as the index holds it: never
        // followed.
        let kind = std::fs::symlink_metadata(&path)
            .expect("an entry's kind")
            .file_type();
        if kind.is_symlink() {
            tree.insert_link(name);
        } else if kind.is_dir() {
            read(root, &path, tree);
        } else {
            tree.insert(name, std::fs::read(&path).expect("read"));
        }
    }
}

#[test]
fn the_repository_breaks_none_of_its_rules() {
    let crates = PathBuf::from(CRATES);
    let root = crates.join("..");
    let mut tree = Tree::new();
    for place in places(RULES) {
        // The whole tree is read as its crates here: the index, which the
        // lint stage reads whole, is the CI's (`atomos_ci::rules`).
        let place = if place.is_empty() { "crates/" } else { place };
        let path = root.join(place);
        if path.is_dir() {
            read(&root, &path, &mut tree);
        } else if path.is_file() {
            tree.insert(place, std::fs::read(&path).expect("read"));
        }
    }
    assert!(tree.len() > 20, "the rules read {} file(s)", tree.len());
    assert!(
        tree.under(&["docs/QUESTIONS.md"]).next().is_some(),
        "the indices are read"
    );
    let found: Vec<String> = check(RULES, &tree)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// The rules over a change hold on the working tree as its own base -- no
/// list grown against itself -- on the day its earliest debt ends: every
/// list of `ci/` declared, every debt within the horizon and its row
/// unbuilt, every grant a settled question. The day is the tree's own, not
/// the clock's, so that a commit passes this test whenever it is run, as on
/// a bisection; the gate's driver holds the lists to the calendar.
/// Verifies: STD-HYG-06
#[test]
fn the_repository_s_lists_break_none_of_their_rules() {
    let mut tree = Tree::new();
    let lists = PathBuf::from(LISTS);
    let mut days = Vec::new();
    for entry in std::fs::read_dir(&lists).expect("the lists' directory") {
        let path = entry.expect("an entry").path();
        if path.is_file() {
            let name = path.file_name().expect("a name").to_string_lossy();
            let text = std::fs::read(&path).expect("read");
            days.extend(
                String::from_utf8_lossy(&text)
                    .split('\t')
                    .filter_map(|column| column.strip_prefix("until: "))
                    .filter_map(|until| Day::written(until.trim_end())),
            );
            tree.insert(format!("ci/{name}"), text);
        }
    }
    for (place, path) in [
        ("docs/planning/roadmap.md", ROADMAP),
        ("docs/QUESTIONS.md", QUESTIONS),
    ] {
        tree.insert(place, std::fs::read(path).expect("read"));
    }
    assert!(change_places(CHANGE_RULES).contains(&"ci/"));
    let today = days
        .into_iter()
        .min()
        .unwrap_or_else(|| Day::from_unix_days(0));
    let change = Change {
        base: tree.clone(),
        tree,
        today,
    };
    let found: Vec<String> = check_change(CHANGE_RULES, &change)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(found.is_empty(), "{}", found.join("\n"));
}
