// SPDX-License-Identifier: Apache-2.0

//! §7, the core: every file `ci/core-paths.tsv` names is a Rust file of
//! the crates, named once, with why it is of the core.
//!
//! The core is held to 100 % coverage and to every mutant caught: the
//! coverage stage measures it and the mutation stage tries its mutants
//! from the list, which `ci/legacy.sh` reads into `CORE_PATHS`. A name that
//! is no file holds nothing to 100 % and no mutant to account, and says
//! nothing of where the code went; a name given twice counts one file twice
//! in the figure the coverage stage reports. The list is a data list
//! (decision 0279, section 5): rows of a path, a tab and a reason, `#`
//! comments and blank lines aside. A list without a row is a core of
//! nothing, which holds nothing: a finding (§10).
//!
//! It ports the shell's `check_core_paths`, which held the array in the
//! script itself to files that exist and to no path named twice. The list
//! is a file of its own now, so its rows are held to their form too: each
//! with its reason, and each a Rust file of the crates -- the coverage and
//! the mutants of the core are the crates' code's -- where the shell took
//! any file. A path named three times is two findings, each at its line,
//! where the shell said the path once.

use std::collections::BTreeMap;

use crate::syntax;
use crate::test_code::CRATES;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-INVENTORY-2";

/// The list.
const LIST: &str = "ci/core-paths.tsv";

/// What the rule reads: the list, and the crates whose files it names.
const PLACES: &[&str] = &[LIST, CRATES];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every row of ci/core-paths.tsv names a Rust file of the crates, once, with a why \
            of its own",
    verifies: &["REQ-CI-42"],
    // Positive (decision 0279): the list equals files the tree holds, each
    // once.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a core path that is no file",
            files: &[
                (LIST, "# The core.\ncrates/a/src/gone.rs\tthe planner\n"),
                ("crates/a/src/plan.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 2,
                says: "which does not exist",
            }]),
        },
        Breaker {
            name: "a core path named twice",
            files: &[
                (
                    LIST,
                    "crates/a/src/plan.rs\tthe planner\n\ncrates/a/src/plan.rs\tagain\n",
                ),
                ("crates/a/src/plan.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 3,
                says: "again, first on line 1",
            }]),
        },
        Breaker {
            name: "a row without its reason",
            files: &[
                (LIST, "crates/a/src/plan.rs\n"),
                ("crates/a/src/plan.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 1,
                says: "without why it is of the core",
            }]),
        },
        Breaker {
            name: "a core path that is no Rust file of the crates",
            files: &[
                (LIST, "crates/a/Cargo.toml\tthe manifest\n"),
                ("crates/a/Cargo.toml", "[package]\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 1,
                says: "which is no Rust file of the crates",
            }]),
        },
        Breaker {
            name: "a reason that says nothing, and a reason another row gives",
            files: &[
                (
                    LIST,
                    "crates/a/src/plan.rs\t-\ncrates/a/src/keys.rs\ta silent mistake\n\
                     crates/a/src/run.rs\ta silent mistake\n",
                ),
                ("crates/a/src/plan.rs", "fn f() {}\n"),
                ("crates/a/src/keys.rs", "fn f() {}\n"),
                ("crates/a/src/run.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: LIST,
                    line: 1,
                    says: "without why it is of the core",
                },
                Expected {
                    path: LIST,
                    line: 3,
                    says: "the reason line 2 gives",
                },
            ]),
        },
        Breaker {
            name: "no list",
            files: &[("crates/a/src/plan.rs", "fn f() {}\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 0,
                says: "is no file of the tree, and the core",
            }]),
        },
        Breaker {
            name: "a list of no row",
            files: &[(LIST, "# The core.\n\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 0,
                says: "names no file: a core of nothing holds nothing",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "every core path a file, once, with why",
        files: &[
            (
                LIST,
                "# The core.\n\ncrates/a/src/plan.rs\tthe planner\ncrates/a/src/keys.rs\tcache keys\n",
            ),
            ("crates/a/src/plan.rs", "fn f() {}\n"),
            ("crates/a/src/keys.rs", "fn f() {}\n"),
        ],
        links: &[],
    }]),
};

/// Every row of the list that breaks the rule, and the list itself where
/// it is gone or names nothing.
fn check(tree: &Tree) -> Vec<Finding> {
    let at = |line: usize, message: String| Finding {
        path: LIST.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    };
    let Some(bytes) = tree.file(LIST) else {
        return vec![at(
            0,
            "is no file of the tree, and the core (\u{a7}7) is what it names: restore the list"
                .to_owned(),
        )];
    };
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(why) => return vec![at(0, format!("is no text the rule can read ({why})"))],
    };
    let mut findings = Vec::new();
    let mut named: BTreeMap<&str, usize> = BTreeMap::new();
    let mut given: BTreeMap<&str, usize> = BTreeMap::new();
    for (index, row) in text.lines().enumerate() {
        let line = index + 1;
        if row.is_empty() || row.starts_with('#') {
            continue;
        }
        let (path, why) = row.split_once('\t').unwrap_or((row, ""));
        let why = why.trim();
        if why.is_empty() || why == "-" {
            findings.push(at(
                line,
                format!("names {path} without why it is of the core: write <path>\\t<why>"),
            ));
        } else if let Some(first) = given.get(why) {
            findings.push(at(
                line,
                format!(
                    "gives {path} the reason line {first} gives: say what makes this file of \
                     the core, as no other row says it"
                ),
            ));
        } else {
            given.insert(why, line);
        }
        if let Some(first) = named.get(path) {
            findings.push(at(
                line,
                format!(
                    "names {path} again, first on line {first}: a file named twice counts twice \
                     in the core's figure; take this row out"
                ),
            ));
            continue;
        }
        named.insert(path, line);
        if !(path.starts_with(CRATES) && syntax::is_rust(path)) {
            findings.push(at(
                line,
                format!(
                    "names {path}, which is no Rust file of the crates: the core is the crates' \
                     code that coverage measures and mutants change"
                ),
            ));
        } else if tree.file(path).is_none() {
            findings.push(at(
                line,
                format!(
                    "names {path}, which does not exist (\u{a7}7): name the file the code moved \
                     to, or take the row out with the reason in the commit"
                ),
            ));
        }
    }
    if named.is_empty() {
        findings.push(at(
            0,
            "names no file: a core of nothing holds nothing (\u{a7}10); list the core's files"
                .to_owned(),
        ));
    }
    findings
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{LIST, RULE, check};
    use crate::Tree;

    /// Verifies: REQ-CI-42. Technique: partition (each of the rule's
    /// findings). Oracle: specification -- §7's core and the shell's
    /// messages.
    #[test]
    fn each_breaker_is_found_at_the_row_that_breaks_the_rule() {
        let said: Vec<Vec<String>> = RULE
            .breakers
            .all()
            .iter()
            .map(|breaker| {
                check(&breaker.tree())
                    .iter()
                    .map(ToString::to_string)
                    .collect()
            })
            .collect();
        assert_eq!(
            said,
            [
                vec![
                    "ci/core-paths.tsv:2:0: names crates/a/src/gone.rs, which does not exist \
                     (\u{a7}7): name the file the code moved to, or take the row out with the \
                     reason in the commit (C-INVENTORY-2)"
                ],
                vec![
                    "ci/core-paths.tsv:3:0: names crates/a/src/plan.rs again, first on line 1: a \
                     file named twice counts twice in the core's figure; take this row out \
                     (C-INVENTORY-2)"
                ],
                vec![
                    "ci/core-paths.tsv:1:0: names crates/a/src/plan.rs without why it is of the \
                     core: write <path>\\t<why> (C-INVENTORY-2)"
                ],
                vec![
                    "ci/core-paths.tsv:1:0: names crates/a/Cargo.toml, which is no Rust file of \
                     the crates: the core is the crates' code that coverage measures and \
                     mutants change (C-INVENTORY-2)"
                ],
                vec![
                    "ci/core-paths.tsv:1:0: names crates/a/src/plan.rs without why it is of the \
                     core: write <path>\\t<why> (C-INVENTORY-2)",
                    "ci/core-paths.tsv:3:0: gives crates/a/src/run.rs the reason line 2 gives: \
                     say what makes this file of the core, as no other row says it (C-INVENTORY-2)"
                ],
                vec![
                    "ci/core-paths.tsv:0:0: is no file of the tree, and the core (\u{a7}7) is \
                     what it names: restore the list (C-INVENTORY-2)"
                ],
                vec![
                    "ci/core-paths.tsv:0:0: names no file: a core of nothing holds nothing \
                     (\u{a7}10); list the core's files (C-INVENTORY-2)"
                ],
            ]
        );
    }

    /// Verifies: REQ-CI-42. Technique: boundary (a list that is no text; a
    /// path outside the crates; a path named three times; a reason of
    /// blanks). Oracle: specification -- the list's header.
    #[test]
    fn a_list_s_odd_rows_are_each_found_once_at_their_line() {
        let mut tree = Tree::new();
        tree.insert(LIST, [0xff_u8]);
        let said: Vec<String> = check(&tree).iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "ci/core-paths.tsv:0:0: is no text the rule can read (invalid utf-8 sequence of 1 \
              bytes from index 0) (C-INVENTORY-2)"
            ]
        );
        tree.insert(
            LIST,
            "ci/coverage.py\tthe coverage\ncrates/a/src/a.rs\ta\ncrates/a/src/a.rs\tb\n\
             crates/a/src/a.rs\tc\ncrates/a/src/b.rs\t  \n",
        );
        tree.insert("ci/coverage.py", "");
        tree.insert("crates/a/src/a.rs", "");
        tree.insert("crates/a/src/b.rs", "");
        let lines: Vec<usize> = check(&tree).iter().map(|finding| finding.line).collect();
        assert_eq!(lines, [1, 3, 4, 5]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-42. Technique: property. Oracle: invariant --
        /// any list is read without a panic, and each finding is the
        /// list's, at a line it has.
        #[test]
        fn any_list_is_read_and_found_only_at_its_own_lines(text in "[a-z/.\t#\n ]{0,200}") {
            let mut tree = Tree::new();
            tree.insert(LIST, text.as_bytes());
            tree.insert("crates/a/src/a.rs", "");
            let lines = text.lines().count();
            for finding in check(&tree) {
                prop_assert_eq!(finding.path.as_str(), LIST);
                prop_assert!(finding.line <= lines, "{}", finding);
            }
        }
    }
}
