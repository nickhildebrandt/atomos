// SPDX-License-Identifier: Apache-2.0

//! A list of `ci/` as the lists' rules read it over a change
//! (`atomos-conformance`, rules C-LISTS-1 and C-LISTS-2, CONTRIBUTING §10):
//! its header's declaration, each row against the columns it declares, its
//! debts' days and rows, its grants, and the list against its base -- the
//! input's text up to its first NUL the base's list, the rest the change's,
//! or the whole input both. Whoever changes the checkout writes it. Whatever
//! it is, the rules answer with findings, each in that list or, where the
//! base declares none, in `ci/`, and never stop.
//!
//! Checksums: none.

use atomos_conformance::{CHANGE_RULES, Day, History, Step, Tree, check_history, lists};

/// The list the input is.
const PATH: &str = "ci/fuzzed.tsv";

/// The records a debt and a grant point into.
const RECORDS: [(&str, &str); 2] = [
    (
        "docs/planning/roadmap.md",
        "| M0.7 | built | 1 | 90 | x |\n| M0.8 | planned | 1 | 0 | x |\n",
    ),
    (
        "docs/QUESTIONS.md",
        "| Q-1 | granted for `ci/fuzzed.tsv` |\n| Q-2 | **Open** |\n| Q-3 | granted elsewhere |\n",
    ),
];

/// A tree of the list `bytes` beside the records.
fn tree(bytes: &[u8]) -> Tree {
    let mut tree = Tree::new();
    tree.insert(PATH, bytes);
    for (path, text) in RECORDS {
        tree.insert(path, text);
    }
    tree
}

/// One run: the input as the base's list and the change's, written on the
/// day of the run, every rule asked, and the debts ending soon and past
/// their day said.
fn exercise(data: &[u8]) {
    let (base, now) = match data.iter().position(|byte| *byte == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, data),
    };
    let today = Day::from_unix_days(20_809);
    let base = Step {
        name: "the base".to_owned(),
        tree: tree(base),
        day: None,
    };
    let history = History {
        start: Some(base.clone()),
        base,
        steps: vec![Step {
            name: "the change".to_owned(),
            tree: tree(now),
            day: Some(today),
        }],
        today,
        based: std::collections::BTreeSet::new(),
    };
    for finding in check_history(CHANGE_RULES, &history).findings {
        assert!(finding.path == PATH || finding.path == "ci/", "{finding}");
    }
    for ending in lists::ending(history.last(), today) {
        assert!(ending.starts_with(PATH), "{ending}");
    }
    for expired in lists::expired(history.last(), today) {
        assert!(expired.path == PATH && expired.until < today, "{expired}");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
