// SPDX-License-Identifier: Apache-2.0

//! A file of the CI's own crates as the repository's rules read it
//! (`atomos-conformance`, decision 0200): its bytes parsed as Rust, its
//! syntax tree visited by every rule, and a file that is no Rust the rules
//! can read a finding of its own. Whoever changes the checkout writes it.
//! Whatever it is, the rules answer with findings, each in that file, and
//! never stop.

use atomos_conformance::{RULES, Tree, check};

/// The file the input is: one the rules read.
const PATH: &str = "crates/atomos-ci/src/fuzzed.rs";

/// One run: the input as the one file of a tree, and every rule asked.
fn exercise(data: &[u8]) {
    let mut tree = Tree::new();
    tree.insert(PATH, data);
    for finding in check(RULES, &tree) {
        assert_eq!(finding.path, PATH, "{finding}");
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
