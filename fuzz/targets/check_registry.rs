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
//!
//! Checksums: none.
//!
//! Verifies: C-RULES-1, C-RULES-2, C-RULES-3, C-TRACE-2.

use atomos_conformance::registry::page::page;
use atomos_conformance::{
    CHANGE_RULES, Day, History, RULES, Rule, Scope, Step, Tree, check, check_history,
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
    let base = Step {
        name: "the base".to_owned(),
        tree: base,
    };
    let history = History {
        start: Some(base.clone()),
        base,
        based: std::collections::BTreeSet::new(),
        steps: vec![Step {
            name: "the change".to_owned(),
            tree: tree.clone(),
        }],
        today: Day::from_unix_days(20_000),
    };
    for finding in check_history(&growth, &history).findings {
        assert!(PATHS.contains(&finding.path.as_str()), "{finding}");
    }
    let _ = page(&tree);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
