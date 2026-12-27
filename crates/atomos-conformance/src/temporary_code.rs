// SPDX-License-Identifier: Apache-2.0

//! CONTRIBUTING §10, temporary code: every row of `ci/temporary-code.tsv`
//! names code the tree holds -- a file, or a folder with a file beneath it.
//!
//! The list's days and rows are the lists' rule C-LISTS-1's, as every
//! list of exceptions' are ([`crate::lists`]); what no list rule judges is
//! a row's path, so that a row outlives the code it excepts and the list
//! keeps an exception for code nobody has any more. A row whose path is
//! gone is a finding: its row goes with the code.

use crate::listed::Listed;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The id of the rule (decision 0279), of §10.
const ID: &str = "C-TEMPORARY-1";

/// The list of the code that stands for a time, from the repository's
/// root.
const LIST: &str = "ci/temporary-code.tsv";

/// How a row of the list is written, as a finding of a row without a
/// column says.
const FORM: &str = "the path of the code, a tab, its last day, its row, and why";

/// The list's header, as the repository's begins.
const HEADER: &str = "# kind: exceptions\n# columns:\tpath\twhy\n";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every row of ci/temporary-code.tsv names code the tree holds: a file, or a \
                folder with a file beneath it",
    verifies: &["REQ-CI-600"],
    // Positive (decision 0279): each row is matched to the code it names.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &[""],
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a row whose folder is gone",
            files: &[(
                LIST,
                "# kind: exceptions\n# columns:\tpath\twhy\ncrates/a/src/gone\tuntil: \
                 2027-01-16\trow: M0.8\tthe program of a move\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 3,
                says: "names crates/a/src/gone, which the tree does not hold",
            }]),
        },
        Breaker {
            name: "a row whose file is gone, its folder's other files there",
            files: &[
                (
                    LIST,
                    "# kind: exceptions\n# columns:\tpath\twhy\ncrates/a/src/gone.rs\tuntil: \
                     2027-01-16\trow: M0.8\tthe program of a move\n",
                ),
                ("crates/a/src/kept.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 3,
                says: "names crates/a/src/gone.rs, which the tree does not hold",
            }]),
        },
        Breaker {
            name: "a row whose path is a prefix of another folder alone",
            files: &[
                (
                    LIST,
                    "# kind: exceptions\n# columns:\tpath\twhy\ncrates/a/src/move\tuntil: \
                     2027-01-16\trow: M0.8\tthe program of a move\n",
                ),
                ("crates/a/src/moved/mod.rs", "fn f() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 3,
                says: "names crates/a/src/move, which the tree does not hold",
            }]),
        },
        Breaker {
            name: "no list",
            files: &[("crates/a/src/lib.rs", "fn f() {}\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LIST,
                line: 0,
                says: "is no file of the tree, and the rule reads its exceptions there",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a folder and a file the tree holds",
            files: &[
                (
                    LIST,
                    "# kind: exceptions\n# columns:\tpath\twhy\ncrates/a/src/move\tuntil: \
                     2027-01-16\trow: M0.8\tthe program of a move\ncrates/a/src/once.rs\tuntil: \
                     2027-01-16\trow: M0.8\ta step run once\n",
                ),
                ("crates/a/src/move/mod.rs", "fn f() {}\n"),
                ("crates/a/src/once.rs", "fn g() {}\n"),
            ],
            links: &[],
        },
        Case {
            name: "the list's header alone",
            files: &[(LIST, HEADER)],
            links: &[],
        },
    ]),
};

/// Whether `tree` holds code at `path`: the file, or a file beneath the
/// folder.
fn holds(tree: &Tree, path: &str) -> bool {
    let folder = format!("{}/", path.trim_end_matches('/'));
    tree.file(path).is_some() || tree.holds_under(&folder)
}

/// Every row of the list whose path the tree does not hold, and every row
/// the list cannot take.
fn check(tree: &Tree) -> Vec<Finding> {
    if let Some(absent) = Listed::absent(tree, LIST, ID) {
        return vec![absent];
    }
    let (list, mut findings) = Listed::read(tree, LIST, 1, ID, FORM);
    // A row's key is its one column, the path.
    for (key, line) in list.rows() {
        let path = key.concat();
        if !holds(tree, &path) {
            findings.push(Finding {
                path: LIST.to_owned(),
                line,
                column: 0,
                rule: ID,
                message: format!(
                    "names {path}, which the tree does not hold: its row goes with the code"
                ),
            });
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::Tree;

    /// Verifies: REQ-CI-600. Technique: partition. Oracle: specification.
    /// A gone path is said at its row, with the path, and a missing list as
    /// the list itself.
    #[test]
    fn a_gone_path_is_said_at_its_row() {
        let said = |case: usize| -> Vec<String> {
            (RULE.check)(&RULE.breakers.all()[case].tree())
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            said(0),
            [
                "ci/temporary-code.tsv:3:0: names crates/a/src/gone, which the tree does not \
                 hold: its row goes with the code (C-TEMPORARY-1)"
            ]
        );
        assert_eq!(said(1).len(), 1);
        assert_eq!(said(2).len(), 1);
        assert!(
            said(3)[0].starts_with("ci/temporary-code.tsv:0:0: is no file of the tree"),
            "{:?}",
            said(3)
        );
    }

    /// Verifies: REQ-CI-600. Technique: metamorphic. Oracle: invariant.
    /// Removing the code a row names turns no finding into one; removing
    /// the row as well turns it back into none.
    #[test]
    fn the_row_goes_with_the_code() {
        let mut tree = Tree::new();
        let row = "# kind: exceptions\n# columns:\tpath\twhy\ncrates/a/src/move\tuntil: \
                   2027-01-16\trow: M0.8\twhy\n";
        tree.insert("ci/temporary-code.tsv", row);
        tree.insert("crates/a/src/move/mod.rs", "fn f() {}\n");
        assert_eq!((RULE.check)(&tree), []);
        let mut gone = Tree::new();
        gone.insert("ci/temporary-code.tsv", row);
        assert_eq!((RULE.check)(&gone).len(), 1);
        gone.insert(
            "ci/temporary-code.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\n",
        );
        assert_eq!((RULE.check)(&gone), []);
    }
}
