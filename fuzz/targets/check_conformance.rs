// SPDX-License-Identifier: Apache-2.0

//! A file of the CI's own crates as the repository's rules read it
//! (`atomos-conformance`, decision 0200): its bytes parsed as Rust, its
//! syntax tree visited by every rule, and a file that is no Rust the rules
//! can read a finding of its own. Whoever changes the checkout writes it.
//! The same bytes stand as a member's manifest, its crate root and its
//! `raw` module too, so that every rule reads them (decision 0286): the
//! manifests' keys, a root's attributes, a precondition's definition and
//! its `SAFETY:` comments. They are a test's file as well, and each list a
//! rule holds the Rust to -- `ci/pauses.tsv` (C-TEST-44) and
//! `ci/polls.tsv` (C-CODE-44) -- read row by row; the registry of generated
//! files, read as every list is and held to the files it names
//! (C-GENERATED-1); and the documentation's two entries and a page, whose
//! links are walked (C-DOCS-1). Whatever they are, the rules answer with
//! findings, each in one of those files, and never stop.

use atomos_conformance::{RULES, Tree, check};

/// The files the input is, each one a rule reads.
const PATHS: &[&str] = &[
    "crates/atomos-ci/src/fuzzed.rs",
    "crates/atomos-ci/tests/fuzzed.rs",
    "crates/atomos-fuzzed/Cargo.toml",
    "crates/atomos-fuzzed/src/lib.rs",
    "crates/atomos-fuzzed/src/raw.rs",
    "ci/pauses.tsv",
    "ci/polls.tsv",
    "ci/generated.tsv",
    "docs/README.md",
    "docs/fuzzed.md",
    "manual/src/SUMMARY.md",
];

/// One run: the input as each file of a tree, and every rule asked.
fn exercise(data: &[u8]) {
    let mut tree = Tree::new();
    for path in PATHS {
        tree.insert(*path, data);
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
