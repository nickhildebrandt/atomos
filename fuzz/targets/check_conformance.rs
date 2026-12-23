// SPDX-License-Identifier: Apache-2.0

//! A file as the repository's rules read it (`atomos-conformance`, decision
//! 0200): a Rust source of the CI's own crates -- its bytes parsed as Rust,
//! its syntax tree visited by every rule, and a file that is no Rust the
//! rules can read a finding of its own -- the gtk-rs macros' list, a
//! module's page, read as CommonMark by the docs rules, and the bench's
//! scenarios and its list of accepted slowdowns, as §10's rule reads
//! them; and the same bytes stand as a member's manifest, its crate root
//! and its `raw` module, so that the rules of decision 0286 read them too:
//! the manifests' keys, a root's attributes, a precondition's definition
//! and its `SAFETY:` comments. They are a test's file as well, and each
//! list a rule holds the Rust to -- `ci/pauses.tsv` (C-TEST-44) and
//! `ci/polls.tsv` (C-CODE-44) -- read row by row; the registry of
//! generated files, read as every list is and held to the files it names
//! (C-GENERATED-1); and the documentation's two entries and a page, whose
//! links are walked (C-DOCS-1). Whoever changes the
//! checkout writes them. Whatever they are, the rules answer with findings,
//! each in a file of the tree or at a named place of a rule that the tree
//! does not hold (D8) -- a docs rule's page, a deps rule's manifest or
//! `CONTRIBUTING.md` -- and never stop.
//!
//! Under AFL, which builds with `--cfg fuzzing`, proc-macro2 places every
//! token at the start of the file, so what the order rules make of a
//! token's place -- a blank line between two imports, a derive's column --
//! is not what they make of it in a run; their unit tests and properties
//! hold that, and this target that no input ends a rule.

use atomos_conformance::{RULES, Tree, check};

/// The files the input is: each one the rules read.
const PATHS: [&str; 15] = [
    "crates/atomos-ci/src/fuzzed.rs",
    "crates/atomos-ci/tests/fuzzed.rs",
    "crates/atomos-fuzzed/Cargo.toml",
    "crates/atomos-fuzzed/src/lib.rs",
    "crates/atomos-fuzzed/src/raw.rs",
    "crates/atomos-ci/src/bench/scenario.rs",
    "ci/bench-accepted.tsv",
    "ci/gtk-macros.tsv",
    "docs/modules/fuzzed.md",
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
        tree.insert(path, data);
    }
    for finding in check(RULES, &tree) {
        let absent = RULES.iter().any(|rule| {
            rule.places
                .iter()
                .any(|place| !place.is_empty() && finding.path.starts_with(place))
        });
        assert!(
            PATHS.contains(&finding.path.as_str()) || absent || finding.path.starts_with("crates/"),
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
