// SPDX-License-Identifier: Apache-2.0

//! The specification of requirements as the repository's rules read it
//! (`atomos-conformance`, CONTRIBUTING §7a rules 1, 2 and 10): the input
//! split at its NUL bytes into the README, a page of requirements and the
//! inventory of sources, each read as Markdown tables -- the areas, the
//! levels by path, the rows and their cells, the references they make --
//! and judged by the book's three rules. Whoever changes the checkout
//! writes it. Whatever it is, the rules answer with findings, each in the
//! book or in CONTRIBUTING, whose tables the cells are read against, and
//! never stop.
//!
//! Checksums: none.

use atomos_conformance::{RULES, Rule, Scope, Tree, check, specification};

/// The book's files the input's parts become, in order.
const PATHS: [&str; 3] = [
    "docs/specification/README.md",
    "docs/specification/page.md",
    "docs/specification/sources.md",
];

/// One run: the input's parts as the book's files, the book's rules -- the
/// rules of §7a, C-SPEC-1 to C-SPEC-3 -- asked, and the requirements read.
/// The other rules read places this tree does not hold, and say so; that is
/// theirs.
fn exercise(data: &[u8]) {
    let mut tree = Tree::new();
    for (path, part) in PATHS
        .iter()
        .zip(data.splitn(PATHS.len(), |byte| *byte == 0))
    {
        tree.insert(*path, part);
    }
    let book: Vec<Rule> = RULES
        .iter()
        .filter(|rule| rule.id.starts_with("C-SPEC-"))
        .copied()
        .collect();
    for finding in check(&book, &tree, Scope::Whole) {
        assert!(
            finding.path.starts_with("docs/specification/") || finding.path == "CONTRIBUTING.md",
            "{finding}"
        );
    }
    for requirement in specification::requirements(&tree) {
        assert_eq!(requirement.path, PATHS[1], "{requirement:?}");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
