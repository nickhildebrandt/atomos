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

use atomos_conformance::{RULES, Tree, check, specification};

/// The book's files the input's parts become, in order.
const PATHS: [&str; 3] = [
    "docs/specification/README.md",
    "docs/specification/page.md",
    "docs/specification/sources.md",
];

/// One run: the input's parts as the book's files, every rule asked, and
/// the requirements read.
fn exercise(data: &[u8]) {
    let mut tree = Tree::new();
    for (path, part) in PATHS
        .iter()
        .zip(data.splitn(PATHS.len(), |byte| *byte == 0))
    {
        tree.insert(*path, part);
    }
    for finding in check(RULES, &tree) {
        assert!(
            finding.path.starts_with("docs/specification/") || finding.path == "CONTRIBUTING.md",
            "{finding}"
        );
    }
    for requirement in specification::requirements(&tree) {
        assert_eq!(requirement.path, PATHS[1], "{requirement:?}");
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
        eprintln!("check_specification: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
