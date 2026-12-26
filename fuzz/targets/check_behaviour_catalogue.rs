// SPDX-License-Identifier: Apache-2.0

//! The program behaviour catalogue as the repository's rule §13 reads it
//! (`atomos-conformance`, roadmap M3.165 point 5): the input cut at its
//! first three NUL bytes into the table, the control table, the lock list
//! and the generator, each a file of a tree, and every rule that reads
//! them alone asked: §13. A rule that reads the lock list beside files of
//! its own -- C-ORACLES-1, the oracles' list held to it -- is
//! `check_conformance`'s. Whoever generates the table or writes the controls
//! writes it. Whatever the four are, the rules answer with findings, each
//! in one of them, and never stop. The other rules read files of their own
//! the four are not -- a Rust file, a docs page -- which they say absent
//! (D8), and `check_conformance` asks them.
//!
//! Checksums: none.

use atomos_conformance::{RULES, Rule, Scope, Tree, check};

/// The files the input is, in its order.
const PATHS: [&str; 4] = [
    "crates/atomos-config/data/program-behaviour.tab",
    "crates/atomos-config/data/program-controls.tab",
    "ci/oracles/packages.lock",
    "crates/atomos-config/data/program-behaviour.py",
];

/// One run: the input as the four files of a tree, and the rules that read
/// them alone asked.
fn exercise(data: &[u8]) {
    let mut tree = Tree::new();
    for (path, part) in PATHS
        .iter()
        .zip(data.splitn(PATHS.len(), |byte| *byte == 0))
    {
        tree.insert(*path, part);
    }
    let reading: Vec<Rule> = RULES
        .iter()
        .filter(|rule| rule.places.iter().all(|place| PATHS.contains(place)))
        .copied()
        .collect();
    assert!(!reading.is_empty(), "no rule reads the catalogue");
    for finding in check(&reading, &tree, Scope::Whole) {
        assert!(PATHS.contains(&finding.path.as_str()), "{finding}");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
