// SPDX-License-Identifier: Apache-2.0

//! §5: the CI's driver links what decision 0200's table says, and nothing
//! of the product.
//!
//! Decision 0200 lists the crates of the driver in one table -- each
//! crate, what it holds and what it links -- so that the driver compiles
//! while the product does not, as the commit-msg hook needs (decisions 0059
//! and 0200). The direction table ([`crate::direction`]) holds each crate's
//! own edges; what the driver reaches is their closure, which no row of it
//! says: a leaf that took on a crate of the product would bring it into
//! the driver without a line of the driver changing (the architecture
//! review's R16-3).
//!
//! So the table is held to the manifests as two halves of one statement.
//! From `atomos-xtask`, the driver's one entry, the rule follows every
//! crate of the workspace a build of the driver links -- its
//! `[dependencies]` and `[build-dependencies]`, a target's among them, read
//! as the direction rule reads them ([`crate::workspace`]) -- breadth
//! first, and holds that each has a row, that each row's `Links` are the
//! packages its own build links, of the workspace and of crates.io alike,
//! and that the table has no row beyond them. Each difference is said once,
//! where it is mended: an edge the row does not list at the manifest that
//! makes it, with the way from the entry; a link the row lists that the
//! crate does not make, or a row of a crate the driver does not link, at
//! the row; a crate linked without a row at the table's header. A crate
//! reached only past an edge already said is not said again.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::manifests::ROOT;
use crate::{
    Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree, workspace,
};

/// The rule's id (decision 0279, section 1).
const ID: &str = "C-CRATES-5";

/// The decision whose table lists the driver's crates.
const DECISION: &str = "docs/decisions/0200-the-ci-in-rust.md";

/// The table's header row, by which it is found.
const HEADER: &str = "| Crate | Holds | Links |";

/// The driver's one entry, `cargo xtask`: where its closure starts.
const ENTRY: &str = "atomos-xtask";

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

/// A row of the table: the line it is on and every name its `Links`
/// column writes as code.
struct Row<'a> {
    /// Its line, counting from one.
    line: usize,
    /// The names its `Links` column writes between backquotes.
    links: BTreeSet<&'a str>,
}

/// The table's rows by their crate, and the line of its header; none where
/// the decision has no such table.
fn table(text: &str) -> Option<(usize, BTreeMap<&str, Row<'_>>)> {
    let mut lines = text.lines().enumerate();
    let (header, _) = lines.find(|(_, line)| line.trim_end() == HEADER)?;
    let mut rows = BTreeMap::new();
    for (index, line) in lines {
        let Some(cells) = line
            .trim_end()
            .strip_prefix("| ")
            .and_then(|line| line.strip_suffix(" |"))
        else {
            break;
        };
        let columns: Vec<&str> = cells.split(" | ").collect();
        let [crate_cell, _, links_cell, ..] = columns.as_slice() else {
            continue;
        };
        let Some(name) = crate_cell
            .strip_prefix('`')
            .and_then(|cell| cell.strip_suffix('`'))
        else {
            // The rule under the header, `| --- | --- | --- |`.
            continue;
        };
        rows.insert(
            name,
            Row {
                line: index + 1,
                links: code(links_cell),
            },
        );
    }
    Some((header + 1, rows))
}

/// Every name `cell` writes between backquotes.
fn code(cell: &str) -> BTreeSet<&str> {
    cell.split('`').skip(1).step_by(2).collect()
}

/// The crates reached from the entry, each with a shortest way to it.
type Reached<'a> = BTreeMap<&'a str, Vec<&'a str>>;

/// Every crate of the workspace a build of the driver links, each with a
/// shortest way from `entry`: breadth first, each crate's edges in their
/// order, each a member as the workspace hands it on.
fn reached<'a>(workspace: &'a workspace::Workspace, entry: &'a workspace::Member) -> Reached<'a> {
    let mut ways = BTreeMap::from([(entry.name.as_str(), vec![entry.name.as_str()])]);
    let mut queue = VecDeque::from([entry]);
    while let Some(member) = queue.pop_front() {
        for (_, linked) in workspace.edges(member) {
            let name = linked.name.as_str();
            if ways.contains_key(name) {
                continue;
            }
            let mut way = ways.get(member.name.as_str()).cloned().unwrap_or_default();
            way.push(name);
            ways.insert(name, way);
            queue.push_back(linked);
        }
    }
    ways
}

/// The crates the table holds the driver to, in the order they are
/// reached: from `entry`, each crate with a row followed along the edges
/// its row lists, and none past a crate without one -- what lies past an
/// edge or a crate already said is not said again.
fn held<'a>(
    workspace: &'a workspace::Workspace,
    entry: &'a workspace::Member,
    rows: &BTreeMap<&str, Row<'_>>,
) -> Vec<&'a workspace::Member> {
    let mut held = vec![entry];
    let mut seen = BTreeSet::from([entry.name.as_str()]);
    let mut queue = VecDeque::from([entry]);
    while let Some(member) = queue.pop_front() {
        let Some(row) = rows.get(member.name.as_str()) else {
            continue;
        };
        for (_, linked) in workspace.edges(member) {
            if row.links.contains(linked.name.as_str()) && seen.insert(linked.name.as_str()) {
                held.push(linked);
                queue.push_back(linked);
            }
        }
    }
    held
}

/// Where the `Links` of `row`, the row of `member`, reached by `way`,
/// differ from what its build links: a package it links that the row does
/// not list, at its manifest, and a link the row lists that it does not
/// make, at the row.
fn differences(
    workspace: &workspace::Workspace,
    member: &workspace::Member,
    way: &str,
    row: &Row<'_>,
) -> Vec<Finding> {
    let name = &member.name;
    let mut findings = Vec::new();
    let linked: BTreeSet<String> = workspace
        .linked(member)
        .into_iter()
        .map(|(_, package)| package)
        .collect();
    for package in &linked {
        if row.links.contains(package.as_str()) {
            continue;
        }
        let mend = if workspace.member(package).is_some() {
            format!(
                "the driver links nothing of the product, so that it builds while the \
                 product does not (decisions 0059 and 0200); take the edge out, or, for a \
                 leaf, name it in the Links of {name}'s row and give it a row of its own"
            )
        } else {
            format!("name it in the Links of {name}'s row")
        };
        findings.push(finding(
            &member.path(),
            0,
            format!(
                "{name} links {package} ({way} -> {package}), which its row in decision \
                 0200's table does not list: {mend}"
            ),
        ));
    }
    for listed in &row.links {
        if !linked.contains(*listed) {
            findings.push(finding(
                DECISION,
                row.line,
                format!(
                    "lists {listed} in the Links of {name} ({way}), which no build of \
                     {name} links: the table and the manifests are two halves of one \
                     statement; change both"
                ),
            ));
        }
    }
    findings
}

/// Every difference of the driver's closure and decision 0200's table.
fn check(tree: &Tree) -> Vec<Finding> {
    let workspace = workspace::read(tree);
    let Some(entry) = workspace.member(ENTRY) else {
        return without_entry(tree, &workspace);
    };
    let Some(text) = tree.file(DECISION) else {
        return vec![finding(
            DECISION,
            0,
            "is not in the index, so nothing says which crates the CI's driver links".to_owned(),
        )];
    };
    let text = String::from_utf8_lossy(text);
    let Some((header, rows)) = table(&text) else {
        return vec![finding(
            DECISION,
            0,
            format!(
                "has no table headed `{HEADER}`, so nothing says which crates the CI's driver \
                 links"
            ),
        )];
    };
    let ways = reached(&workspace, entry);
    let mut findings = Vec::new();
    for member in held(&workspace, entry, &rows) {
        let name = member.name.as_str();
        let way = ways
            .get(name)
            .map_or_else(|| ENTRY.to_owned(), |way| way.join(" -> "));
        let Some(row) = rows.get(name) else {
            findings.push(finding(
                DECISION,
                header,
                format!(
                    "has no row for {name}, which the CI's driver links ({way}): write what it \
                     holds and every package it links"
                ),
            ));
            continue;
        };
        findings.extend(differences(&workspace, member, &way, row));
    }
    if workspace.complete {
        for (name, row) in &rows {
            if !ways.contains_key(name) {
                findings.push(finding(
                    DECISION,
                    row.line,
                    format!(
                        "has a row for {name}, which no build of the CI's driver links: the \
                         table lists the driver's closure, nothing beside it; take the row out, \
                         and say in prose what starts {name} rather than linking it"
                    ),
                ));
            }
        }
    }
    findings
}

/// What is said where the workspace, read whole, has no member
/// `atomos-xtask` while decision 0200 has its table: the entry renamed or
/// split -- in the workspace alone, or in the table's row too -- leaves the
/// rule holding nothing while it passes, so it is said at the entry's row,
/// or at the table's header where the row went with it. Nothing where a
/// manifest is unread (the deps stage's §5 says so), and nothing where the
/// decision or its table is not there either: a tree without the driver.
fn without_entry(tree: &Tree, workspace: &workspace::Workspace) -> Vec<Finding> {
    if !workspace.complete {
        return Vec::new();
    }
    let Some(text) = tree.file(DECISION) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(text);
    let Some((header, rows)) = table(&text) else {
        return Vec::new();
    };
    vec![finding(
        DECISION,
        rows.get(ENTRY).map_or(header, |row| row.line),
        format!(
            "holds the CI's driver's closure from {ENTRY}, its one entry, and the workspace has \
             no such member: without it nothing is held; name the driver's entry as it is now \
             in the table and in the rule"
        ),
    )]
}

/// The root manifest, the members' and the decision.
const PLACES: &[&str] = &[ROOT, "crates/", DECISION];

/// A workspace of the driver's entry, its driver, a leaf and a crate of
/// the product.
const ROOT_OF_FOUR: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-xtask\", \"crates/atomos-ci\", \"crates/atomos-leaf\", \
     \"crates/atomos-product\"]\n\n[workspace.dependencies]\n\
     atomos-ci = { path = \"crates/atomos-ci\" }\n\
     shared = { package = \"atomos-leaf\", path = \"crates/atomos-leaf\" }\n\
     atomos-product = { path = \"crates/atomos-product\" }\n",
);

/// The workspace of four, without the entry: the driver's crates under
/// another entry.
const ROOT_WITHOUT_ENTRY: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-ci\", \"crates/atomos-leaf\", \
     \"crates/atomos-product\"]\n\n[workspace.dependencies]\n\
     shared = { package = \"atomos-leaf\", path = \"crates/atomos-leaf\" }\n\
     atomos-product = { path = \"crates/atomos-product\" }\n",
);

/// The entry, linking the driver alone.
const XTASK: (&str, &str) = (
    "crates/atomos-xtask/Cargo.toml",
    "[package]\nname = \"atomos-xtask\"\n\n[dependencies]\natomos-ci = { workspace = true }\n",
);

/// The driver, linking the leaf under the name the workspace gives it and
/// a crate of crates.io, and the product for its tests alone.
const CI: (&str, &str) = (
    "crates/atomos-ci/Cargo.toml",
    "[package]\nname = \"atomos-ci\"\n\n[dependencies]\nshared = { workspace = true }\n\
     thiserror = \"2\"\n\n[dev-dependencies]\natomos-product = { workspace = true }\n",
);

/// The product's crate, which links nothing.
const PRODUCT: (&str, &str) = (
    "crates/atomos-product/Cargo.toml",
    "[package]\nname = \"atomos-product\"\n",
);

/// The leaf, linking nothing.
const LEAF: (&str, &str) = (
    "crates/atomos-leaf/Cargo.toml",
    "[package]\nname = \"atomos-leaf\"\n",
);

/// The decision's table for the workspace of four: the entry, the driver
/// and the leaf.
const DRIVER_TABLE: (&str, &str) = (
    DECISION,
    "# The CI in Rust\n\n| Crate | Holds | Links |\n| --- | --- | --- |\n\
     | `atomos-xtask` | the entry | `atomos-ci` |\n\
     | `atomos-ci` | the driver | `atomos-leaf`; `thiserror` |\n\
     | `atomos-leaf` | a leaf | nothing |\n\nAfter the table.\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "decision 0200's table has a row for every crate of the workspace a build of the CI's \
            driver links, from atomos-xtask through every crate between, and none beside, each \
            row's Links every package its crate's build links",
    verifies: &[],
    // Positive (decision 0279): two enumerations of one closure, the
    // manifests' and the table's, held equal.
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a crate of the product reached through a leaf's build script",
            files: &[
                ROOT_OF_FOUR,
                XTASK,
                CI,
                (
                    "crates/atomos-leaf/Cargo.toml",
                    "[package]\nname = \"atomos-leaf\"\n\n[build-dependencies]\n\
                     atomos-product = { workspace = true }\n",
                ),
                PRODUCT,
                DRIVER_TABLE,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-leaf/Cargo.toml",
                line: 0,
                says: "atomos-leaf links atomos-product (atomos-xtask -> atomos-ci -> atomos-leaf -> atomos-product), which its row in decision 0200's table does not list: the driver",
            }]),
        },
        Breaker {
            name: "a crate of crates.io the driver links beyond its row",
            files: &[
                ROOT_OF_FOUR,
                XTASK,
                (
                    "crates/atomos-ci/Cargo.toml",
                    "[package]\nname = \"atomos-ci\"\n\n[dependencies]\nshared = { workspace = true }\n\
                     regex = \"1\"\nthiserror = \"2\"\n",
                ),
                LEAF,
                PRODUCT,
                DRIVER_TABLE,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-ci/Cargo.toml",
                line: 0,
                says: "atomos-ci links regex (atomos-xtask -> atomos-ci -> regex), which its row in decision 0200's table does not list: name it in the Links of atomos-ci's row",
            }]),
        },
        Breaker {
            name: "a link a row lists that its crate does not make",
            files: &[
                ROOT_OF_FOUR,
                XTASK,
                (
                    "crates/atomos-ci/Cargo.toml",
                    "[package]\nname = \"atomos-ci\"\n\n[dependencies]\nshared = { workspace = true }\n",
                ),
                LEAF,
                PRODUCT,
                DRIVER_TABLE,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/decisions/0200-the-ci-in-rust.md",
                line: 6,
                says: "lists thiserror in the Links of atomos-ci (atomos-xtask -> atomos-ci), which no build of atomos-ci links: the table and the manifests are two halves of one",
            }]),
        },
        Breaker {
            name: "a row of a crate the driver starts rather than links",
            files: &[
                ROOT_OF_FOUR,
                XTASK,
                CI,
                LEAF,
                PRODUCT,
                (
                    DECISION,
                    "| Crate | Holds | Links |\n| --- | --- | --- |\n\
                     | `atomos-xtask` | the entry | `atomos-ci` |\n\
                     | `atomos-ci` | the driver | `atomos-leaf`; `thiserror` |\n\
                     | `atomos-leaf` | a leaf | nothing |\n\
                     | `atomos-product` | started, never linked | nothing |\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/decisions/0200-the-ci-in-rust.md",
                line: 6,
                says: "has a row for atomos-product, which no build of the CI's driver links: the table lists the driver's closure, nothing beside it; take the row out, and say in",
            }]),
        },
        Breaker {
            name: "a crate the driver links that has no row",
            files: &[
                ROOT_OF_FOUR,
                XTASK,
                CI,
                LEAF,
                PRODUCT,
                (
                    DECISION,
                    "| Crate | Holds | Links |\n| --- | --- | --- |\n\
                     | `atomos-xtask` | the entry | `atomos-ci` |\n\
                     | `atomos-ci` | the driver | `atomos-leaf`; `thiserror` |\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/decisions/0200-the-ci-in-rust.md",
                line: 1,
                says: "has no row for atomos-leaf, which the CI's driver links (atomos-xtask -> atomos-ci -> atomos-leaf): write what it holds and every package it links",
            }]),
        },
        Breaker {
            name: "the decision without its table",
            files: &[
                ROOT_OF_FOUR,
                XTASK,
                CI,
                LEAF,
                PRODUCT,
                (DECISION, "# The CI in Rust\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/decisions/0200-the-ci-in-rust.md",
                line: 0,
                says: "has no table headed `| Crate | Holds | Links |`, so nothing says which crates the CI's driver links",
            }]),
        },
        Breaker {
            name: "the decision moved away",
            files: &[ROOT_OF_FOUR, XTASK, CI, LEAF, PRODUCT],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/decisions/0200-the-ci-in-rust.md",
                line: 0,
                says: "is not in the index, so nothing says which crates the CI's driver links",
            }]),
        },
        Breaker {
            name: "the entry the table names gone from the workspace",
            files: &[ROOT_WITHOUT_ENTRY, CI, LEAF, PRODUCT, DRIVER_TABLE],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/decisions/0200-the-ci-in-rust.md",
                line: 5,
                says: "holds the CI's driver's closure from atomos-xtask, its one entry, and the workspace has no such member: without it nothing is held; name the driver's entry as",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "a driver whose closure -- a leaf renamed by the workspace, a crate of crates.io \
               and a development dependency on the product aside -- is the table's",
        files: &[ROOT_OF_FOUR, XTASK, CI, LEAF, PRODUCT, DRIVER_TABLE],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::{RULE, table};

    /// The rule's findings over the breaker `case`, said.
    fn said(case: usize) -> Vec<String> {
        (RULE.check)(&RULE.breakers.all()[case].tree())
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Verifies: REQ-CI-736. Technique: partition. Oracle: specification
    /// (decision 0200: the driver links nothing of the product; its table
    /// lists the crates it links and what each links).
    /// Each way the table and the manifests differ is said once, where it
    /// is mended: an edge beyond a row at the manifest that makes it, with
    /// the way from the entry, and nothing again past it; a link a row
    /// lists that its crate does not make, and a row of a crate the driver
    /// does not link, at the row; a crate linked without a row at the
    /// table's header; the table or the decision missing as such.
    #[test]
    fn each_difference_of_the_table_and_the_manifests_is_said_where_it_is_mended() {
        assert_eq!(
            said(0),
            [
                "crates/atomos-leaf/Cargo.toml:0:0: atomos-leaf links atomos-product \
                 (atomos-xtask -> atomos-ci -> atomos-leaf -> atomos-product), which its row in \
                 decision 0200's table does not list: the driver links nothing of the product, \
                 so that it builds while the product does not (decisions 0059 and 0200); take \
                 the edge out, or, for a leaf, name it in the Links of atomos-leaf's row and \
                 give it a row of its own (C-CRATES-5)"
            ]
        );
        assert_eq!(
            said(1),
            [
                "crates/atomos-ci/Cargo.toml:0:0: atomos-ci links regex (atomos-xtask -> \
                 atomos-ci -> regex), which its row in decision 0200's table does not list: \
                 name it in the Links of atomos-ci's row (C-CRATES-5)"
            ]
        );
        assert_eq!(
            said(2),
            [
                "docs/decisions/0200-the-ci-in-rust.md:6:0: lists thiserror in the Links of \
                 atomos-ci (atomos-xtask -> atomos-ci), which no build of atomos-ci links: the \
                 table and the manifests are two halves of one statement; change both \
                 (C-CRATES-5)"
            ]
        );
        assert_eq!(
            said(3),
            [
                "docs/decisions/0200-the-ci-in-rust.md:6:0: has a row for atomos-product, which \
                 no build of the CI's driver links: the table lists the driver's closure, \
                 nothing beside it; take the row out, and say in prose what starts \
                 atomos-product rather than linking it (C-CRATES-5)"
            ]
        );
        assert_eq!(
            said(4),
            [
                "docs/decisions/0200-the-ci-in-rust.md:1:0: has no row for atomos-leaf, which \
                 the CI's driver links (atomos-xtask -> atomos-ci -> atomos-leaf): write what it \
                 holds and every package it links (C-CRATES-5)"
            ]
        );
        assert_eq!(
            said(5),
            [
                "docs/decisions/0200-the-ci-in-rust.md:0:0: has no table headed `| Crate | Holds \
                 | Links |`, so nothing says which crates the CI's driver links (C-CRATES-5)"
            ]
        );
        assert_eq!(
            said(6),
            [
                "docs/decisions/0200-the-ci-in-rust.md:0:0: is not in the index, so nothing says \
                 which crates the CI's driver links (C-CRATES-5)"
            ]
        );
        assert_eq!(
            said(7),
            [
                "docs/decisions/0200-the-ci-in-rust.md:5:0: holds the CI's driver's closure from \
                 atomos-xtask, its one entry, and the workspace has no such member: without it \
                 nothing is held; name the driver's entry as it is now in the table and in the \
                 rule (C-CRATES-5)"
            ]
        );
    }

    /// Verifies: REQ-CI-736. Technique: fault-injection. Oracle: specification
    /// (one cause, one finding: the `deps` stage's §5 says a manifest it
    /// cannot read).
    /// A member's manifest that cannot be read leaves the driver's closure
    /// short, so no row is called one of a crate the driver does not link;
    /// with the driver's own entry unread, or no driver at all, nothing is
    /// said.
    #[test]
    fn a_manifest_unread_calls_no_row_unlinked() {
        let mut tree = RULE.passers.all()[0].tree();
        tree.insert("crates/atomos-ci/Cargo.toml", "[package\n");
        assert_eq!((RULE.check)(&tree), []);
        let mut tree = RULE.passers.all()[0].tree();
        tree.insert("crates/atomos-xtask/Cargo.toml", "[package\n");
        assert_eq!((RULE.check)(&tree), []);
        // A workspace without the driver holds nothing to it.
        assert_eq!((RULE.check)(&crate::Tree::new()), []);
        // Nor does one read whole without the entry whose decision, or
        // the decision's table, is gone too: a tree without the driver.
        let mut tree = crate::Tree::new();
        for (path, text) in RULE.breakers.all()[7].files {
            if *path != super::DECISION {
                tree.insert(*path, *text);
            }
        }
        assert_eq!((RULE.check)(&tree), []);
        tree.insert(super::DECISION, "# The CI in Rust\n");
        assert_eq!((RULE.check)(&tree), []);
        // The entry renamed in the workspace and in the table alike is
        // said all the same, at the table's header.
        tree.insert(
            super::DECISION,
            "| Crate | Holds | Links |\n| --- | --- | --- |\n| `atomos-tasks` | the entry | \
             `atomos-ci` |\n",
        );
        let said: Vec<String> = (RULE.check)(&tree)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            said,
            [
                "docs/decisions/0200-the-ci-in-rust.md:1:0: holds the CI's driver's closure from \
                 atomos-xtask, its one entry, and the workspace has no such member: without it \
                 nothing is held; name the driver's entry as it is now in the table and in the \
                 rule (C-CRATES-5)"
            ]
        );
    }

    /// Verifies: REQ-CI-736. Technique: partition. Oracle: specification
    /// (the table's form in decision 0200: a header, its rule, a row a
    /// line until the first line that is none).
    /// The table is read from its header to the first line that is no row:
    /// each row's crate by its code, its links every name in code of its
    /// third column, a row of other cells passed over, and nothing after
    /// the table read as a row of it.
    #[test]
    fn the_table_is_its_rows_from_the_header_to_the_first_line_that_is_none() {
        let text = "intro\n| Crate | Holds | Links |\n| --- | --- | --- |\n\
                    | `a` | holds `x` | `b`, `c`; `d` |\n| two | cells |\n\
                    | `e` | nothing | nothing |\n\n| `f` | after | `g` |\n";
        let (header, rows) = table(text).unwrap_or_default();
        assert_eq!(header, 2);
        assert_eq!(rows.keys().copied().collect::<Vec<_>>(), ["a", "e"]);
        assert_eq!(rows["a"].line, 4);
        assert_eq!(
            rows["a"].links.iter().copied().collect::<Vec<_>>(),
            ["b", "c", "d"]
        );
        assert!(rows["e"].links.is_empty());
        assert!(table("| Crate | Holds |\n").is_none());
    }
}
