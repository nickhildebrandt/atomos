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
//!
//! A row may name, after its links, the crates a build of it reaches
//! through no chain of links at all (`unreached:`): the configuration, the
//! build and the engine link no program's loader (decision 0086, the
//! dependency audit's item 9), which a permitted edge of a crate between --
//! a program's crate the build writes a file for -- would bring back with
//! no edge of their own. The rule follows every chain of the members'
//! builds and names the first it finds to each such crate.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use atomos_tsv::list;

use crate::manifests::ROOT;
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree, workspace};

/// The rule's id (decision 0279).
const ID: &str = "C-CRATES-2";

/// The table.
const TABLE: &str = "ci/dependency-direction.tsv";

/// The key of a row's column of the crates a build of it reaches through
/// no chain of links, which most rows have none of.
const UNREACHED: &str = "unreached:";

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
/// it links -- a column a leaf's row has none of, and no rule reads --, the
/// crates a build of it reaches through no chain of links -- a column most
/// rows have none of -- and why.
const COLUMNS: [&str; 4] = ["crate", "[links:]", "[unreached:]", "why"];

/// The table's rows: each crate, with the line it is on and the crates it
/// reaches through no chain of links.
type Rows = BTreeMap<String, (usize, Vec<String>)>;

/// The words of the row's keyed column that begins with `key`: none where
/// the row has no such column.
fn column(keyed: &[String], key: &str) -> Vec<String> {
    keyed
        .iter()
        .find_map(|column| column.strip_prefix(key))
        .map_or_else(Vec::new, |words| {
            words.split_whitespace().map(str::to_owned).collect()
        })
}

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
        let unreached = column(&row.keyed, UNREACHED);
        if rows
            .insert(row.first.clone(), (row.line, unreached))
            .is_some()
        {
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
    findings.extend(reached(&workspace, &rows));
    for (name, (line, _)) in &rows {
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

/// A finding for each crate a row says its builds never reach that a
/// chain of the members' build edges reaches from it, naming the chain;
/// and for each such crate that is no member, which no chain could reach
/// and so nothing would hold.
fn reached(workspace: &workspace::Workspace, rows: &Rows) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (name, (line, unreached)) in rows {
        if unreached.is_empty() {
            continue;
        }
        for never in unreached {
            if workspace.complete && workspace.member(never).is_none() {
                findings.push(finding(
                    TABLE,
                    *line,
                    format!(
                        "says {name} never reaches {never}, which is no member of the \
                         workspace: name a member, or no row holds anything"
                    ),
                ));
            }
        }
        let Some(start) = workspace.member(name) else {
            continue;
        };
        // Breadth first, so that the chain said is a shortest one: each
        // crate reached, with the crate it was first reached from.
        let mut from: BTreeMap<&str, &str> = BTreeMap::new();
        let mut seen: BTreeSet<&str> = BTreeSet::from([start.name.as_str()]);
        let mut queue = VecDeque::from([start]);
        while let Some(member) = queue.pop_front() {
            for (_, linked) in workspace.edges(member) {
                if !seen.insert(linked.name.as_str()) {
                    continue;
                }
                from.insert(linked.name.as_str(), member.name.as_str());
                queue.push_back(linked);
            }
        }
        for never in unreached {
            if !seen.contains(never.as_str()) {
                continue;
            }
            let mut chain = vec![never.as_str()];
            let mut at = never.as_str();
            while let Some(&before) = from.get(at) {
                chain.push(before);
                at = before;
            }
            chain.reverse();
            findings.push(finding(
                &start.path(),
                0,
                format!(
                    "{name} reaches {never} through {}, which its row says no build of it \
                     reaches: link what the crate between holds of it from a crate of its own \
                     that does not link {never}, as a program's definition stands beside the \
                     program",
                    chain.join(" -> ")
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

/// A workspace of the configuration, a program's crate and the program's
/// loader, each linked by its version alone.
const LOADER_ROOT: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-config\", \"crates/atomos-lease-names\", \
     \"crates/atomos-lease-names-definition\", \"crates/atomos-ingress\"]\n",
);

/// The program's crate, which links the loader.
const PROGRAM: (&str, &str) = (
    "crates/atomos-lease-names/Cargo.toml",
    "[package]\nname = \"atomos-lease-names\"\n\n[dependencies]\natomos-ingress = \"0\"\n",
);

/// The program's definition, a leaf.
const DEFINITION: (&str, &str) = (
    "crates/atomos-lease-names-definition/Cargo.toml",
    "[package]\nname = \"atomos-lease-names-definition\"\n",
);

/// The loader, a leaf.
const LOADER: (&str, &str) = (
    "crates/atomos-ingress/Cargo.toml",
    "[package]\nname = \"atomos-ingress\"\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "§5 direction",
    holds: "every member of the workspace is a row of ci/dependency-direction.tsv, with why it \
            is, every row a member, and no chain of links reaches a crate a row says its crate \
            never reaches",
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
                    "# kind: data\n# columns:\tcrate\t[links:]\t[unreached:]\twhy\n\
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
        Case {
            name: "the configuration reaching a program's loader through the program's crate, \
                   which its row says it never reaches",
            files: &[
                LOADER_ROOT,
                PROGRAM,
                DEFINITION,
                LOADER,
                (
                    "crates/atomos-config/Cargo.toml",
                    "[package]\nname = \"atomos-config\"\n\n[dependencies]\natomos-lease-names = \"0\"\n",
                ),
                (
                    TABLE,
                    "# kind: data\n# columns:\tcrate\t[links:]\t[unreached:]\twhy\n\
                     atomos-config\tlinks: atomos-lease-names\tunreached: atomos-ingress\twhy\n\
                     atomos-lease-names\tlinks: atomos-ingress\twhy\n\
                     atomos-lease-names-definition\twhy\natomos-ingress\twhy\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a row that says its crate never reaches a crate that is no member",
            files: &[
                LOADER_ROOT,
                PROGRAM,
                DEFINITION,
                LOADER,
                (
                    "crates/atomos-config/Cargo.toml",
                    "[package]\nname = \"atomos-config\"\n",
                ),
                (
                    TABLE,
                    "# kind: data\n# columns:\tcrate\t[links:]\t[unreached:]\twhy\n\
                     atomos-config\tunreached: atomos-ingres\twhy\n\
                     atomos-lease-names\tlinks: atomos-ingress\twhy\n\
                     atomos-lease-names-definition\twhy\natomos-ingress\twhy\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a row of a crate that is no member, saying what its builds never reach",
            files: &[
                LOADER_ROOT,
                PROGRAM,
                DEFINITION,
                LOADER,
                (
                    "crates/atomos-config/Cargo.toml",
                    "[package]\nname = \"atomos-config\"\n",
                ),
                (
                    TABLE,
                    "# kind: data\n# columns:\tcrate\t[links:]\t[unreached:]\twhy\n\
                     atomos-config\twhy\natomos-gone\tunreached: atomos-ingress\twhy\n\
                     atomos-lease-names\tlinks: atomos-ingress\twhy\n\
                     atomos-lease-names-definition\twhy\natomos-ingress\twhy\n",
                ),
            ],
            links: &[],
        },
    ],
    passers: &[
        Case {
            name: "the configuration linking a program's definition alone, and the program, \
                   which links the loader, for its tests alone",
            files: &[
                LOADER_ROOT,
                PROGRAM,
                DEFINITION,
                LOADER,
                (
                    "crates/atomos-config/Cargo.toml",
                    "[package]\nname = \"atomos-config\"\n\n[dependencies]\n\
                     atomos-lease-names-definition = \"0\"\n\n[dev-dependencies]\n\
                     atomos-lease-names = \"0\"\n",
                ),
                (
                    TABLE,
                    "# kind: data\n# columns:\tcrate\t[links:]\t[unreached:]\twhy\n\
                     atomos-config\tlinks: atomos-lease-names-definition\tunreached: atomos-ingress\twhy\n\
                     atomos-lease-names\tlinks: atomos-ingress\twhy\n\
                     atomos-lease-names-definition\twhy\natomos-ingress\twhy\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a workspace of two, each member a row with why, and a links column no rule \
                   reads",
            files: &[
                ROOT_OF_TWO,
                TEXTDOMAIN,
                GETTEXT,
                (
                    TABLE,
                    "# kind: data\n# columns:\tcrate\t[links:]\t[unreached:]\twhy\n# Two crates.\n\n\
                     atomos-gettext\tlinks: atomos-textdomain\tthe catalogues' reader\natomos-textdomain\tthe domains' names\n",
                ),
            ],
            links: &[],
        },
    ],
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
                 its reader reads `crate [links:] [unreached:] why` (C-CRATES-2, §5 direction)"
            ]
        );
        assert_eq!(RULE.breakers.len(), 6);
    }

    /// Verifies: REQ-CI-38 and decision 0086 (the configuration, the build
    /// and the engine link no program's loader). Technique: partition -- a
    /// chain through a crate between, a crate never reached that is no
    /// member, a row of no member that says what it never reaches. Oracle:
    /// specification (CONTRIBUTING §5's `unreached:`).
    /// A crate a row says its builds never reach is reached through no chain
    /// of build edges, the chain said where one is; the development
    /// dependencies are in no chain (the passer).
    #[test]
    fn a_crate_reached_through_a_crate_between_is_said_with_its_chain() {
        let said = |case: usize| -> Vec<String> {
            (RULE.check)(&RULE.breakers[case].tree())
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            said(3),
            [
                "crates/atomos-config/Cargo.toml:0:0: atomos-config reaches atomos-ingress \
                 through atomos-config -> atomos-lease-names -> atomos-ingress, which its row \
                 says no build of it reaches: link what the crate between holds of it from a \
                 crate of its own that does not link atomos-ingress, as a program's definition \
                 stands beside the program (C-CRATES-2, §5 direction)"
            ]
        );
        assert_eq!(
            said(4),
            [
                "ci/dependency-direction.tsv:3:0: says atomos-config never reaches \
                 atomos-ingres, which is no member of the workspace: name a member, or no row \
                 holds anything (C-CRATES-2, §5 direction)"
            ]
        );
        // A row of no member is said as such, once, and no chain is looked
        // for from a crate that is not there.
        let gone = said(5);
        assert_eq!(gone.len(), 1, "{gone:?}");
        assert!(
            gone[0].starts_with(
                "ci/dependency-direction.tsv:4:0: names atomos-gone, which is no member of the \
                 workspace"
            ),
            "{gone:?}"
        );
    }

    /// Verifies: REQ-CI-38. Technique: fault-injection. Oracle: specification
    /// (one cause, one finding: the `deps` stage's §5 says a manifest it
    /// cannot read).
    /// A member's manifest that cannot be read leaves its crate unknown, so
    /// no row is called a row of no member for it.
    #[test]
    fn a_manifest_unread_calls_no_row_one_of_no_member() {
        let mut tree = RULE.passers[1].tree();
        tree.insert("crates/atomos-gettext/Cargo.toml", "[package\n");
        assert_eq!((RULE.check)(&tree), []);
    }
}
