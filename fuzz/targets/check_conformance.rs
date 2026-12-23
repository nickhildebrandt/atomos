// SPDX-License-Identifier: Apache-2.0

//! A file as the repository's rules read it (`atomos-conformance`, decision
//! 0200): a Rust source of the CI's own crates -- its bytes parsed as Rust,
//! its syntax tree visited by every rule, and a file that is no Rust the
//! rules can read a finding of its own -- the gtk-rs macros' list, and a
//! module's page, read as CommonMark by the docs rules. Whoever changes the
//! checkout writes them. Whatever they are, the rules answer with findings,
//! each in a file of the tree, at a place of the docs rules it does not
//! hold (D8), or at a record the records' rule reads and it does not hold,
//! and never stop.
//!
//! Under AFL, which builds with `--cfg fuzzing`, proc-macro2 places every
//! token at the start of the file, so what the order rules make of a
//! token's place -- a blank line between two imports, a derive's column --
//! is not what they make of it in a run; their unit tests and properties
//! hold that, and this target that no input ends a rule.

use atomos_conformance::{RULES, Set, Tree, check};

/// The files the input is: each one the rules read.
const PATHS: [&str; 3] = [
    "crates/atomos-ci/src/fuzzed.rs",
    "ci/gtk-macros.tsv",
    "docs/modules/fuzzed.md",
];

/// One run: the input as each file of a tree, and every rule asked.
fn exercise(data: &[u8]) {
    let mut tree = Tree::new();
    for path in PATHS {
        tree.insert(path, data);
    }
    for finding in check(RULES, &tree) {
        let absent = RULES
            .iter()
            .filter(|rule| rule.set == Set::Docs)
            .any(|rule| {
                rule.places
                    .iter()
                    .any(|place| !place.is_empty() && finding.path.starts_with(place))
            });
        // The records' rule says each record it reads that the tree does
        // not hold, at no line of it (\u{a7}8 records).
        let unrecorded = finding.rule == "\u{a7}8 records" && finding.line == 0;
        assert!(
            PATHS.contains(&finding.path.as_str())
                || absent
                || unrecorded
                || finding.path.starts_with("crates/"),
            "{finding}"
        );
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
