// SPDX-License-Identifier: Apache-2.0

//! A file of the CI's own crates as the repository's rules read it
//! (`atomos-conformance`, decision 0200): its bytes parsed as Rust, its
//! syntax tree visited by every rule, and a file that is no Rust the rules
//! can read a finding of its own -- the same bytes also the bench's list
//! of accepted slowdowns and its scenarios, as §10's rule reads them.
//! Whoever changes the checkout writes them. Whatever they are, the rules
//! answer with findings, each in one of those files, and never stop.

use atomos_conformance::{RULES, Tree, check};

/// The files the input is: ones the rules read.
const PATHS: [&str; 3] = [
    "crates/atomos-ci/src/fuzzed.rs",
    "crates/atomos-ci/src/bench/scenario.rs",
    "ci/bench-accepted.tsv",
];

/// One run: the input as each file of a tree, and every rule asked.
fn exercise(data: &[u8]) {
    let mut tree = Tree::new();
    for path in PATHS {
        tree.insert(path, data);
    }
    for finding in check(RULES, &tree) {
        assert!(PATHS.contains(&finding.path.as_str()), "{finding}");
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("check_conformance: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
