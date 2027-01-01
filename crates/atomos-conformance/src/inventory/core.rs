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
//! (decision 0279, section 5): its header declares its columns, a path and
//! a reason, and its rows are read by them, a tab between, `#` comments
//! and blank lines aside. A list without a row is a core of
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

use atomos_tsv::{Fields, Form, Misfit, Refused};

use crate::syntax;
use crate::test_code::CRATES;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-INVENTORY-2";

/// The list.
const LIST: &str = "ci/core-paths.tsv";

/// The list's columns, as its header declares them: a path, and why it is
/// of the core.
const CORE: Form<2> = Form::new(["path", "why"]);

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
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a core path that is no file",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\twhy\n# The core.\n\
                     crates/a/src/gone.rs\tthe planner\n",
                ),
                ("crates/a/src/plan.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/core-paths.tsv",
                line: 4,
                says: "names crates/a/src/gone.rs, which does not exist (\u{a7}7): name the file the code moved to, or take the row out with the reason in the commit",
            }]),
        },
        Breaker {
            name: "a core path named twice",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\twhy\n\
                     crates/a/src/plan.rs\tthe planner\n\ncrates/a/src/plan.rs\tagain\n",
                ),
                ("crates/a/src/plan.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/core-paths.tsv",
                line: 5,
                says: "names crates/a/src/plan.rs again, first on line 3: a file named twice counts twice in the core's figure; take this row out",
            }]),
        },
        Breaker {
            name: "a row without its reason",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\twhy\ncrates/a/src/plan.rs\n",
                ),
                ("crates/a/src/plan.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/core-paths.tsv",
                line: 3,
                says: "names crates/a/src/plan.rs without why it is of the core: write <path>\\t<why>",
            }]),
        },
        Breaker {
            name: "a core path that is no Rust file of the crates",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\twhy\ncrates/a/Cargo.toml\tthe manifest\n",
                ),
                ("crates/a/Cargo.toml", "[package]\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/core-paths.tsv",
                line: 3,
                says: "names crates/a/Cargo.toml, which is no Rust file of the crates: the core is the crates' code that coverage measures and mutants change",
            }]),
        },
        Breaker {
            name: "a reason that says nothing, and a reason another row gives",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tpath\twhy\n\
                     crates/a/src/plan.rs\t-\ncrates/a/src/keys.rs\ta silent mistake\n\
                     crates/a/src/run.rs\ta silent mistake\n",
                ),
                ("crates/a/src/plan.rs", "fn f() {}\n"),
                ("crates/a/src/keys.rs", "fn f() {}\n"),
                ("crates/a/src/run.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/core-paths.tsv",
                    line: 3,
                    says: "names crates/a/src/plan.rs without why it is of the core: write <path>\\t<why>",
                },
                Expected {
                    path: "ci/core-paths.tsv",
                    line: 5,
                    says: "gives crates/a/src/run.rs the reason line 4 gives: say what makes this file of the core, as no other row says it",
                },
            ]),
        },
        Breaker {
            name: "no list",
            files: &[("crates/a/src/plan.rs", "fn f() {}\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/core-paths.tsv",
                line: 0,
                says: "is no file of the tree, and the core",
            }]),
        },
        Breaker {
            name: "a list of no row",
            files: &[(LIST, "# kind: data\n# columns:\tpath\twhy\n# The core.\n\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/core-paths.tsv",
                line: 0,
                says: "names no file: a core of nothing holds nothing",
            }]),
        },
        Breaker {
            name: "a list whose header declares other columns",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tfile\twhy\ncrates/a/src/plan.rs\tthe planner\n",
                ),
                ("crates/a/src/plan.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/core-paths.tsv",
                line: 0,
                says: "declares the columns `file why`, where its reader reads `path why`",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "every core path a file, once, with why",
        files: &[
            (
                LIST,
                "# kind: data\n# columns:\tpath\twhy\n# The core.\n\n\
                 crates/a/src/plan.rs\tthe planner\ncrates/a/src/keys.rs\tcache keys\n",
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
    if let Err(undeclared) = CORE.declared(text) {
        return vec![at(0, atomos_error::said(&undeclared))];
    }
    let mut findings = Vec::new();
    let mut named: BTreeMap<&str, usize> = BTreeMap::new();
    let mut given: BTreeMap<&str, usize> = BTreeMap::new();
    for row in CORE.rows(text) {
        let (line, path, why) = match row {
            Ok(Fields {
                line,
                values: [path, why],
            }) => (line, path, why.trim()),
            // A path alone, the row's whole line: a file named without why.
            Err(Refused {
                line,
                misfit: Misfit::Missing("why"),
            }) => (line, text.lines().nth(line - 1).unwrap_or_default(), ""),
            Err(Refused { line, misfit }) => {
                findings.push(at(line, atomos_error::said(&misfit)));
                continue;
            }
        };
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
                    "ci/core-paths.tsv:4:0: names crates/a/src/gone.rs, which does not exist \
                     (\u{a7}7): name the file the code moved to, or take the row out with the \
                     reason in the commit (C-INVENTORY-2)"
                ],
                vec![
                    "ci/core-paths.tsv:5:0: names crates/a/src/plan.rs again, first on line 3: a \
                     file named twice counts twice in the core's figure; take this row out \
                     (C-INVENTORY-2)"
                ],
                vec![
                    "ci/core-paths.tsv:3:0: names crates/a/src/plan.rs without why it is of the \
                     core: write <path>\\t<why> (C-INVENTORY-2)"
                ],
                vec![
                    "ci/core-paths.tsv:3:0: names crates/a/Cargo.toml, which is no Rust file of \
                     the crates: the core is the crates' code that coverage measures and \
                     mutants change (C-INVENTORY-2)"
                ],
                vec![
                    "ci/core-paths.tsv:3:0: names crates/a/src/plan.rs without why it is of the \
                     core: write <path>\\t<why> (C-INVENTORY-2)",
                    "ci/core-paths.tsv:5:0: gives crates/a/src/run.rs the reason line 4 gives: \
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
                vec![
                    "ci/core-paths.tsv:0:0: declares the columns `file why`, where its reader \
                     reads `path why` (C-INVENTORY-2)"
                ],
            ]
        );
    }

    /// Verifies: REQ-CI-42. Technique: boundary (a list that is no text; a
    /// path outside the crates; a path named three times; a reason of
    /// blanks; a column more than the header declares). Oracle:
    /// specification -- the list's header.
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
            "# kind: data\n# columns:\tpath\twhy\n\
             ci/flakes.py\tthe flakes\ncrates/a/src/a.rs\ta\ncrates/a/src/a.rs\tb\n\
             crates/a/src/a.rs\tc\ncrates/a/src/b.rs\t  \ncrates/a/src/a.rs\td\te\n",
        );
        tree.insert("ci/flakes.py", "");
        tree.insert("crates/a/src/a.rs", "");
        tree.insert("crates/a/src/b.rs", "");
        let said: Vec<(usize, String)> = check(&tree)
            .into_iter()
            .map(|finding| (finding.line, finding.message))
            .collect();
        assert_eq!(
            said.iter().map(|(line, _)| *line).collect::<Vec<_>>(),
            [3, 5, 6, 7, 8]
        );
        // A row of a reason of blanks, and one of a column more, are no
        // rows of the list's two columns: each said as the reader says it.
        assert_eq!(
            said[3].1,
            "has the column `why` empty: every row writes every column"
        );
        assert_eq!(said[4].1, "has more columns than its 2, from `e` on");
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
