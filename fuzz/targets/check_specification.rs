// SPDX-License-Identifier: Apache-2.0

//! The specification of requirements as the repository's rules read it
//! (`atomos-conformance`, CONTRIBUTING §7a rules 1, 2 and 10): the input
//! split at its NUL bytes into the README, a page of requirements, the
//! inventory of sources and the desktop's rulebook, each read as Markdown
//! -- the areas, the levels by path, the rows and their cells, the rules
//! and the records beside them, the references they make, the table of
//! cited standards -- and judged by the book's rules over one tree and by
//! its rule over a change's last tree on a fixed day, and the table's
//! lapses named. Whoever changes the checkout
//! writes it. Whatever it is, the rules answer with findings, each in the
//! book or in CONTRIBUTING, whose tables the cells are read against, and
//! never stop.
//!
//! Checksums: none.

use atomos_conformance::specification::SOURCES;
use atomos_conformance::specification::cited::lapsed;
use atomos_conformance::{
    CHANGE_RULES, ChangeRule, Day, History, RULES, Rule, Scope, Step, Tree, check, check_history,
    specification,
};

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
    for finding in check(&book, &tree, Scope::Whole) {
        assert!(
            finding.path.starts_with("docs/specification/")
                || finding.path == PATHS[3]
                || finding.path == "CONTRIBUTING.md",
            "{finding}"
        );
    }
    // The day the book's rule over a change judges the tree on: any day
    // will do, the same for every input.
    let today = Day::from_unix_days(20_817);
    let lapses = lapsed(tree.file(SOURCES), today);
    let changed: Vec<ChangeRule> = CHANGE_RULES
        .iter()
        .filter(|rule| rule.paragraph.starts_with("\u{a7}7a."))
        .copied()
        .collect();
    let history = History {
        base: Step {
            name: "the base".to_owned(),
            tree: Tree::new(),
            day: None,
        },
        start: None,
        steps: vec![Step {
            name: "the input".to_owned(),
            tree: tree.clone(),
            day: Some(today),
        }],
        today,
        based: std::collections::BTreeSet::new(),
    };
    for finding in check_history(&changed, &history).findings {
        assert!(
            finding.path.starts_with("docs/specification/") || finding.path == PATHS[3],
            "{finding}"
        );
    }
    for named in lapses.into_iter().flatten() {
        assert!(named.starts_with(SOURCES), "{named}");
    }
    for requirement in specification::requirements(&tree) {
        assert!(
            requirement.path == PATHS[1] || requirement.path == PATHS[3],
            "{requirement:?}"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
