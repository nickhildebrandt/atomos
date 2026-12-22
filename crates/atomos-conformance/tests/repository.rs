// SPDX-License-Identifier: Apache-2.0

//! The rules hold on this repository: every file under the places they
//! read, as the working tree has it, breaks none of them. The CI reads the
//! index instead (`atomos_ci::rules`); this test reads what a person has
//! written, before it is staged.

use std::path::{Path, PathBuf};

use atomos_conformance::{RULES, Tree, check, places};

/// The workspace's crates, where every place the rules read is: named
/// rather than the repository's root, so that a change to a crate's file
/// tests this (M0.27).
const CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");

/// The places the rules read outside the crates, each by its path from the
/// repository's root and named as itself, for the same reason.
const OUTSIDE: &[(&str, &str)] = &[
    (
        "ci/bench-accepted.tsv",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/bench-accepted.tsv"),
    ),
    (
        "docs/planning/roadmap.md",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/planning/roadmap.md"
        ),
    ),
];

/// Every file under `directory`, by its path from `root`, into `tree`.
fn read(root: &Path, directory: &Path, tree: &mut Tree) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(directory)
        .expect("a place the rules read is a directory")
        .map(|entry| entry.expect("an entry").path())
        .collect();
    entries.sort();
    for path in entries {
        let name = format!(
            "crates/{}",
            path.strip_prefix(root)
                .expect("under the crates")
                .to_string_lossy()
        );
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
    let root = PathBuf::from(CRATES);
    let mut tree = Tree::new();
    for place in places(RULES) {
        let Some(crate_place) = place.strip_prefix("crates/") else {
            let (_, file) = OUTSIDE
                .iter()
                .find(|(named, _)| *named == place)
                .unwrap_or_else(|| panic!("{place}, outside the crates, is named in OUTSIDE"));
            tree.insert(place, std::fs::read(file).expect("read"));
            continue;
        };
        let directory = root.join(crate_place);
        if directory.is_dir() {
            read(&root, &directory, &mut tree);
        }
    }
    assert!(tree.len() > 20, "the rules read {} file(s)", tree.len());
    let found: Vec<String> = check(RULES, &tree)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(found.is_empty(), "{}", found.join("\n"));
}
