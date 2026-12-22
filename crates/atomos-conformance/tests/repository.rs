// SPDX-License-Identifier: Apache-2.0

//! The rules hold on this repository: every file under the places they
//! read, as the working tree has it, breaks none of them; a rule of the
//! whole tree reads the crates here. The CI reads the whole index instead
//! (`atomos_ci::rules`); this test reads what a person has written, before
//! it is staged.

use std::path::{Path, PathBuf};

use atomos_conformance::{RULES, Tree, check, places};

/// The workspace's crates, where every place the rules read is: named
/// rather than the repository's root, so that a change to a crate's file
/// tests this (M0.27).
const CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");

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
