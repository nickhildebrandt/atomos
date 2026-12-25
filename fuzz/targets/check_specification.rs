// SPDX-License-Identifier: Apache-2.0

//! The specification of requirements as the repository's rules read it
//! (`atomos-conformance`, CONTRIBUTING §7a rules 1, 2 and 10): the input
//! split at its NUL bytes into the README, a page of requirements, the
//! inventory of sources and the desktop's rulebook, each read as Markdown
//! -- the areas, the levels by path, the rows and their cells, the rules
//! and the records beside them, the references they make -- and judged by
//! the book's three rules. Whoever changes the checkout
//! writes it. Whatever it is, the rules answer with findings, each in the
//! book or in CONTRIBUTING, whose tables the cells are read against, and
//! never stop.

use atomos_conformance::{RULES, Rule, Tree, check, specification};

/// The book's files the input's parts become, in order.
const PATHS: [&str; 4] = [
    "docs/specification/README.md",
    "docs/specification/page.md",
    "docs/specification/sources.md",
    "docs/desktop/rules.md",
];

/// One run: the input's parts as the book's files, the book's rules -- the
/// paragraphs of §7a -- asked, and the requirements read. The other rules
/// read places this tree does not hold, and say so; that is theirs.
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
        .filter(|rule| rule.paragraph.starts_with("\u{a7}7a."))
        .copied()
        .collect();
    for finding in check(&book, &tree) {
        assert!(
            finding.path.starts_with("docs/specification/")
                || finding.path == PATHS[3]
                || finding.path == "CONTRIBUTING.md",
            "{finding}"
        );
    }
    for requirement in specification::requirements(&tree) {
        assert!(
            requirement.path == PATHS[1] || requirement.path == PATHS[3],
            "{requirement:?}"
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
        eprintln!("check_specification: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
