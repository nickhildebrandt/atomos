// SPDX-License-Identifier: Apache-2.0

//! §5: the workspace's crates, each with why it is.
//!
//! `ci/dependency-direction.tsv` is §5's table of the crates in one place:
//! each crate of the workspace and why it is, what it links and why, so
//! that adding a crate is a deliberate, reviewable diff. The rule reads the
//! table and the manifests from the index ([`crate::workspace`]) and holds
//! the two to each other: every member is a row and every row a member.
//! Which crate may link which is the domain table's, with the edges it
//! names and those a decision refuses (C-CRATES-8,
//! [`crate::domains::NAMED_EDGES`], [`crate::domains::REFUSED_EDGES`]), so
//! that every edge is in one place (the coordinator's ruling of 2026-12-23
//! on the one direction). A row's `links:` column, the crates a build of it
//! links, stays as the table had it before, declared and read by no rule:
//! dropping a column is the owner's to grant, and the interface edges' row
//! names it as an open tidying (the coordinator's ruling of 2026-12-30).

use std::collections::BTreeMap;

use atomos_tsv::list;

use crate::manifests::ROOT;
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree, workspace};

/// The rule's id (decision 0279).
const ID: &str = "C-CRATES-2";

/// The table.
const TABLE: &str = "ci/dependency-direction.tsv";

/// A finding of the rule at `path`, line `line`.
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// The table's columns, as its header declares them: the crate, the crates
/// it links -- a column a leaf's row has none of, and no rule reads -- and
/// why.
const COLUMNS: [&str; 3] = ["crate", "[links:]", "why"];

/// The table's rows: each crate, with the line it is on.
type Rows = BTreeMap<String, usize>;

/// The table's rows, and a finding for each line that is no row; or the
/// finding that its header does not declare the columns the rule reads.
fn table(text: &str) -> Result<(Rows, Vec<Finding>), Finding> {
    let declaration = list::declaration(text, &COLUMNS)
        .map_err(|undeclared| finding(TABLE, 0, atomos_error::said(&undeclared)))?;
    let (read, misread) = list::rows(text, &declaration);
    let mut findings: Vec<Finding> = misread
        .into_iter()
        .map(|(line, _)| {
            let row = text.lines().nth(line - 1).unwrap_or_default();
            finding(
                TABLE,
                line,
                format!(
                    "\"{row}\" is no row: write the crate, a tab, `links:` and the crates it \
                     links, a tab, and why"
                ),
            )
        })
        .collect();
    let mut rows = BTreeMap::new();
    for row in read {
        if rows.insert(row.first.clone(), row.line).is_some() {
            findings.push(finding(
                TABLE,
                row.line,
                format!("names {} a second time: a crate has one row", row.first),
            ));
        }
    }
    Ok((rows, findings))
}

/// Every member that is no row, and every row that is no member.
fn check(tree: &Tree) -> Vec<Finding> {
    let Some(text) = tree.file(TABLE) else {
        return vec![finding(
            TABLE,
            0,
            "is not in the index, so nothing says why each crate is".to_owned(),
        )];
    };
    let text = String::from_utf8_lossy(text);
    let (rows, mut findings) = match table(&text) {
        Ok(table) => table,
        Err(undeclared) => return vec![undeclared],
    };
    let workspace = workspace::read(tree);
    // A manifest unread -- the `deps` stage's §5 says it -- leaves its
    // crate's name unknown: whether a row is a member's is then not known
    // either.
    let known = workspace.complete;
    for member in &workspace.members {
        if !rows.contains_key(member.name.as_str()) {
            findings.push(finding(
                &member.path(),
                0,
                format!(
                    "declares crate \"{}\", not one of the crates in §5: either rename it or \
                     amend §5 and {TABLE} together",
                    member.name
                ),
            ));
        }
    }
    for (name, line) in &rows {
        if known && workspace.member(name).is_none() {
            findings.push(finding(
                TABLE,
                *line,
                format!(
                    "names {name}, which is no member of the workspace: the table and the \
                     members in {ROOT} are two halves of one statement; change both"
                ),
            ));
        }
    }
    findings
}

/// The root manifest, the members' and the table.
const PLACES: &[&str] = &[ROOT, "crates/", TABLE];

/// A workspace of two leaves, `atomos-gettext` and `atomos-textdomain`,
/// for the cases.
const ROOT_OF_TWO: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-gettext\", \"crates/atomos-textdomain\"]\n",
);

/// The first leaf.
const GETTEXT: (&str, &str) = (
    "crates/atomos-gettext/Cargo.toml",
    "[package]\nname = \"atomos-gettext\"\n",
);

/// The second leaf.
const TEXTDOMAIN: (&str, &str) = (
    "crates/atomos-textdomain/Cargo.toml",
    "[package]\nname = \"atomos-textdomain\"\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "§5 direction",
    holds: "every member of the workspace is a row of ci/dependency-direction.tsv, with why it \
            is, and every row a member",
    // Positive (decision 0279): the table matched to the manifests, both
    // ways.
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: &[
        Case {
            name: "a member that is no row, a row that is no member, a row twice and a line that is no row",
            files: &[
                ROOT_OF_TWO,
                TEXTDOMAIN,
                GETTEXT,
                (
                    TABLE,
                    "# kind: data\n# columns:\tcrate\t[links:]\twhy\n\
                     atomos-textdomain\twhy\natomos-textdomain\twhy\natomos-gone\twhy\nno row\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the table moved away",
            files: &[ROOT_OF_TWO, TEXTDOMAIN, GETTEXT],
            links: &[],
        },
        Case {
            name: "a table whose header declares other columns",
            files: &[
                ROOT_OF_TWO,
                TEXTDOMAIN,
                GETTEXT,
                (
                    TABLE,
                    "# kind: data\n# columns:\tcrate\t[uses:]\twhy\n\
                     atomos-gettext\twhy\natomos-textdomain\twhy\n",
                ),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "a workspace of two, each member a row with why, and a links column no rule \
               reads",
        files: &[
            ROOT_OF_TWO,
            TEXTDOMAIN,
            GETTEXT,
            (
                TABLE,
                "# kind: data\n# columns:\tcrate\t[links:]\twhy\n# Two crates.\n\n\
                 atomos-gettext\tlinks: atomos-textdomain\tthe catalogues' reader\natomos-textdomain\tthe domains' names\n",
            ),
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use super::RULE;

    /// Verifies: REQ-CI-38. Technique: partition. Oracle: specification
    /// (CONTRIBUTING §5's table of the crates).
    /// Each way the table departs from the workspace is said with its
    /// remedy: each side of the table without the other, a row twice, a
    /// line that is no row, the table moved away, and a table whose header
    /// declares other columns than the rule reads, said at the table.
    #[test]
    fn each_departure_from_the_table_is_said_with_its_remedy() {
        let said = |case: usize| -> Vec<String> {
            let mut said: Vec<String> = (RULE.check)(&RULE.breakers[case].tree())
                .iter()
                .map(ToString::to_string)
                .collect();
            said.sort();
            said
        };
        assert_eq!(
            said(0),
            [
                "ci/dependency-direction.tsv:4:0: names atomos-textdomain a second time: a crate \
                 has one row (C-CRATES-2, §5 direction)",
                "ci/dependency-direction.tsv:5:0: names atomos-gone, which is no member of the \
                 workspace: the table and the members in Cargo.toml are two halves of one \
                 statement; change both (C-CRATES-2, §5 direction)",
                "ci/dependency-direction.tsv:6:0: \"no row\" is no row: write the crate, a tab, \
                 `links:` and the crates it links, a tab, and why (C-CRATES-2, §5 direction)",
                "crates/atomos-gettext/Cargo.toml:0:0: declares crate \"atomos-gettext\", not one \
                 of the crates in §5: either rename it or amend §5 and \
                 ci/dependency-direction.tsv together (C-CRATES-2, §5 direction)",
            ]
        );
        assert_eq!(
            said(1),
            [
                "ci/dependency-direction.tsv:0:0: is not in the index, so nothing says why each \
                 crate is (C-CRATES-2, §5 direction)"
            ]
        );
        assert_eq!(
            said(2),
            [
                "ci/dependency-direction.tsv:0:0: declares the columns `crate [uses:] why`, where \
                 its reader reads `crate [links:] why` (C-CRATES-2, §5 direction)"
            ]
        );
        assert_eq!(RULE.breakers.len(), 3);
    }

    /// Verifies: REQ-CI-38. Technique: fault-injection. Oracle: specification
    /// (one cause, one finding: the `deps` stage's §5 says a manifest it
    /// cannot read).
    /// A member's manifest that cannot be read leaves its crate unknown, so
    /// no row is called a row of no member for it.
    #[test]
    fn a_manifest_unread_calls_no_row_one_of_no_member() {
        let mut tree = RULE.passers[0].tree();
        tree.insert("crates/atomos-gettext/Cargo.toml", "[package\n");
        assert_eq!((RULE.check)(&tree), []);
    }
}
