// SPDX-License-Identifier: Apache-2.0

//! The registry of standards, rules and checks as the repository's rules
//! read it (`atomos-conformance`, decision 0279 section 1): the input split
//! at its NUL bytes into a book of each form -- CONTRIBUTING's ids in
//! parentheses, the API Standard's table rows, the configuration
//! rulebook's bold leads -- the registry's tables, a setting, the
//! workspace's lints, the legacy checks' table and a test, each read by
//! its one reader, judged by the registry's rules, and the page generated.
//! Whoever changes the checkout writes it. Whatever it is, the rules answer
//! with findings, each in a file of the tree, and never stop.
//!
//! Verifies: C-RULES-1, C-RULES-2, C-RULES-3, C-TRACE-2.

use atomos_conformance::registry::page::page;
use atomos_conformance::{
    CHANGE_RULES, Change, Day, RULES, Rule, Scope, Tree, check, check_change,
};

/// The files the input's parts become, in order.
const PATHS: [&str; 10] = [
    "CONTRIBUTING.md",
    "docs/api/standard.md",
    "docs/schema/rules.md",
    "ci/rules/standards.tsv",
    "ci/rules/reviews.tsv",
    "ci/rules/withdrawn.tsv",
    "ci/rules/legacy-checks.tsv",
    "clippy.toml",
    "Cargo.toml",
    "crates/a/tests/a.rs",
];

/// The registry's rules over one tree.
const OWN: [&str; 3] = ["C-RULES-1", "C-RULES-2", "C-TRACE-2"];

/// One run: the input's parts as the registry's files, its rules asked over
/// the tree, and over the tree against a base of the same parts each one
/// file on -- the books of one the tables of the other -- and its page made.
fn exercise(data: &[u8]) {
    let mut tree = Tree::new();
    let mut base = Tree::new();
    let parts: Vec<&[u8]> = data.splitn(PATHS.len(), |byte| *byte == 0).collect();
    for (at, part) in parts.iter().enumerate() {
        tree.insert(PATHS[at], *part);
        base.insert(PATHS[(at + 1) % PATHS.len()], *part);
    }
    let rules: Vec<Rule> = RULES
        .iter()
        .filter(|rule| OWN.contains(&rule.id))
        .copied()
        .collect();
    for finding in check(&rules, &tree, Scope::Whole) {
        assert!(
            PATHS.contains(&finding.path.as_str())
                || finding.path == "crates/atomos-conformance/src/lib.rs",
            "{finding}"
        );
    }
    let growth: Vec<_> = CHANGE_RULES
        .iter()
        .filter(|rule| rule.id == "C-RULES-3")
        .copied()
        .collect();
    let change = Change {
        base,
        tree: tree.clone(),
        today: Day::from_unix_days(20_000),
    };
    for finding in check_change(&growth, &change) {
        assert!(PATHS.contains(&finding.path.as_str()), "{finding}");
    }
    let _ = page(&tree);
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
        eprintln!("check_registry: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
