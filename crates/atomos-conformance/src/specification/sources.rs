// SPDX-License-Identifier: Apache-2.0

//! §7a.2: every decision yields its requirements, or says why it yields
//! none.
//!
//! Class P (positive, decision 0279): the rule states what a row of the
//! inventory is, and a row is that or a finding.
//!
//! The inventory of sources, `docs/specification/sources.md`, holds a row
//! for each decision record, settled question, entry of `decided.md`,
//! roadmap row and paragraph of CONTRIBUTING, in tables whose header is
//! `Source | Newest amendment | Status | Yields`:
//!
//! - **Source**: one record the repository holds, given once;
//! - **Newest amendment**: `-`, or the newest amendment, every record it
//!   names held by the repository;
//! - **Status**: `in force`, or `superseded` and the records that
//!   superseded it, perhaps in part, every record it names held;
//! - **Yields**: `none:` and why, for a source of process alone; or the
//!   requirements it yields, each defined on a page, and `owed:` with the
//!   codes of the areas whose rows are not written yet, separated by `; `.
//!   A requirement whose Source cell names a decision, a measurement, a
//!   question, an entry of decided.md, a roadmap row or an escape is among
//!   the yields of that record's row.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    Index, PLACES, Reference, Requirement, SOURCES, areas, is_requirement, references, tables, text,
};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-SPEC-2";

/// The inventory's header.
pub(crate) const HEADER: [&str; 4] = ["Source", "Newest amendment", "Status", "Yields"];

/// Why the `yields` of a row are none, or nothing where they are a
/// requirement's or an owed area's.
fn yields(yields: &str, codes: &BTreeSet<String>, index: &Index<'_>) -> Option<String> {
    if let Some(why) = yields.strip_prefix("none:") {
        return why
            .trim()
            .is_empty()
            .then(|| "says it yields none without why".to_owned());
    }
    for clause in yields.split("; ") {
        if let Some(owed) = clause.strip_prefix("owed: ") {
            let unknown: Vec<&str> = owed
                .split(", ")
                .filter(|code| !codes.contains(*code))
                .collect();
            if !unknown.is_empty() {
                return Some(format!(
                    "owes rows to {}, which the README registers as no area",
                    unknown.join(", ")
                ));
            }
            continue;
        }
        for id in clause.split(", ") {
            if !is_requirement(id) {
                return Some(format!(
                    "'{clause}' is no yield: `none: <why>`, or requirements' ids and `owed: <CODE>, ...` \
                     separated by `; `"
                ));
            }
            if !index.resolves(&Reference::Requirement(id.to_owned())) {
                return Some(format!("yields {id}, which no page defines"));
            }
        }
    }
    None
}

/// The ids among the `yields` of a row.
fn yielded(yields: &str) -> BTreeSet<&str> {
    yields
        .split("; ")
        .flat_map(|clause| clause.split(", "))
        .filter(|id| is_requirement(id))
        .collect()
}

/// Whether a requirement's Source cell naming `reference` names one row of
/// the inventory: a record of one number or id. A paragraph of CONTRIBUTING
/// has rows by its subsections, which a requirement need not name.
fn is_one_row(reference: &Reference) -> bool {
    matches!(
        reference,
        Reference::Record { .. }
            | Reference::Question(_)
            | Reference::Decided(_)
            | Reference::Row(_)
            | Reference::Escape(_)
    )
}

/// What is wrong with the row `cells` at `line`: each finding's column and
/// message.
fn row(
    cells: &[super::Cell<'_>],
    codes: &BTreeSet<String>,
    index: &Index<'_>,
) -> Vec<(usize, String)> {
    let mut wrong = Vec::new();
    let [source, amendment, status, yielded] = cells else {
        let column = cells.first().map_or(1, |cell| cell.column);
        return vec![(
            column,
            format!("has {} cells, not the inventory's four", cells.len()),
        )];
    };
    match references(source.text).as_slice() {
        [one] if !one.is_record() => wrong.push((
            source.column,
            format!("the source {} is no record", one.said()),
        )),
        [one] if index.resolves(one) => {}
        [one] => wrong.push((
            source.column,
            format!("the source {} is not in the repository", one.said()),
        )),
        found => wrong.push((
            source.column,
            format!("names {} records: a source is one record", found.len()),
        )),
    }
    let amended = amendment.text != "-" && !references(amendment.text).is_empty();
    if let Some(said) = amended.then(|| index.unresolved(amendment.text)).flatten() {
        wrong.push((amendment.column, format!("the newest amendment {said}")));
    }
    if status.text != "in force" {
        if !(status.text.starts_with("superseded")
            || status.text.starts_with("in force in part; superseded"))
        {
            wrong.push((
                status.column,
                format!(
                    "'{}' is no status: `in force`, `superseded by <record>` or `in force in part; \
                     superseded in part by <record>`",
                    status.text
                ),
            ));
        } else if let Some(said) = index.unresolved(status.text) {
            wrong.push((status.column, format!("the status {said}")));
        } else if !references(status.text).iter().any(Reference::is_record) {
            wrong.push((
                status.column,
                "is superseded by no record: name the decision, question or row".to_owned(),
            ));
        }
    }
    if let Some(said) = yields(yielded.text, codes, index) {
        wrong.push((yielded.column, format!("the row {said}")));
    }
    wrong
}

/// Every requirement whose Source cell names the record of a row of
/// `rows`, which that row's yields leave out: the row's line and what it
/// leaves out.
fn left_out(
    rows: &BTreeMap<Reference, (usize, BTreeSet<&str>)>,
    book: &[Requirement],
) -> Vec<(usize, String)> {
    let mut wrong = Vec::new();
    for requirement in book {
        for reference in references(&requirement.source) {
            let Some((line, ids)) = rows.get(&reference).filter(|_| is_one_row(&reference)) else {
                continue;
            };
            if !ids.contains(requirement.id.as_str()) {
                wrong.push((
                    *line,
                    format!(
                        "yields no {}, whose source it is ({}:{})",
                        requirement.id, requirement.path, requirement.line
                    ),
                ));
            }
        }
    }
    wrong
}

/// Every place in the inventory that breaks rule 2.
fn check(tree: &Tree) -> Vec<Finding> {
    let Some(inventory) = text(tree, SOURCES) else {
        return tree
            .holds(super::README)
            .then(|| Finding {
                path: SOURCES.to_owned(),
                line: 0,
                column: 0,
                rule: ID,
                message: format!(
                    "is the book's inventory of sources, which a book with a README holds: | {} |",
                    HEADER.join(" | ")
                ),
            })
            .into_iter()
            .collect();
    };
    let (areas, _) = areas(tree, ID);
    let codes: BTreeSet<String> = areas.into_keys().collect();
    let book = super::requirements(tree);
    let ids = book.iter().map(|found| found.id.clone()).collect();
    let index = Index::new(tree, ids);
    let found = |line: usize, column: usize, message: String| Finding {
        path: SOURCES.to_owned(),
        line,
        column,
        rule: ID,
        message,
    };
    let mut findings = Vec::new();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut rows: BTreeMap<Reference, (usize, BTreeSet<&str>)> = BTreeMap::new();
    let all = tables(&inventory);
    for table in &all {
        if !table.is(&HEADER) {
            findings.push(found(
                table.header.line,
                1,
                format!(
                    "is a table of another header: the inventory's is | {} |",
                    HEADER.join(" | ")
                ),
            ));
            continue;
        }
        for line in &table.rows {
            for (column, message) in row(&line.cells, &codes, &index) {
                findings.push(found(line.line, column, message));
            }
            let source = line.cells.first().map_or("", |cell| cell.text).to_owned();
            if let Some(earlier) = seen.insert(source.clone(), line.line) {
                findings.push(found(
                    line.line,
                    1,
                    format!("{source} has a row on line {earlier} already"),
                ));
            }
            if let ([record], Some(yields)) = (references(&source).as_slice(), line.cells.get(3)) {
                rows.insert(record.clone(), (line.line, yielded(yields.text)));
            }
        }
    }
    for (line, message) in left_out(&rows, &book) {
        findings.push(found(line, 4, message));
    }
    if all.is_empty() {
        findings.push(found(
            0,
            0,
            format!("holds no table: | {} |", HEADER.join(" | ")),
        ));
    }
    findings
}

/// The cases' tree: a README of two areas, a page of one requirement, and
/// the records the inventory names -- a passer, or with the findings it
/// expects, a breaker.
macro_rules! case {
    (@files $rows:expr) => {
        &[
            ("CONTRIBUTING.md", super::pages::RULEBOOK),
            ("docs/specification/README.md", super::pages::AREAS),
            (
                "docs/specification/vault.md",
                "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
                 | --- | --- | --- | --- | --- | --- | --- |\n\
                 | REQ-VAULT-1 | The vault shall refuse a changed line. | Q-115 | in force | security | critical | test: partition |\n",
            ),
            (
                "docs/specification/sources.md",
                concat!(
                    "# Sources\n\n| Source | Newest amendment | Status | Yields |\n",
                    "| --- | --- | --- | --- |\n",
                    $rows
                ),
            ),
            ("docs/decisions/0019-the-vault-sealed-whole.md", "# 0019\n"),
            ("docs/decisions/0030-a-later-vault.md", "# 0030\n"),
            ("docs/QUESTIONS.md", "## Settled\n\n| Q-115 | the vault at boot |\n"),
            ("docs/planning/decided.md", "## Round 14 -- answered 2026-10-18\n"),
            ("docs/planning/roadmap.md", "| M4.12 | the vault | 1 | 0 | x |\n"),
            ("docs/desktop/rules.md", ""),
            ("crates/atomos-vault/src/lib.rs", ""),
            ("crates/atomos-init/src/lib.rs", ""),
            ("crates/atomos-shell/src/lib.rs", ""),
        ]
    };
    ($name:expr, $rows:expr) => {
        Case {
            name: $name,
            files: case!(@files $rows),
            links: &[],
        }
    };
    ($name:expr, $rows:expr, $($expected:expr),+ $(,)?) => {
        Breaker {
            name: $name,
            files: case!(@files $rows),
            links: &[],
            expects: Cases::of(&[$($expected),+]),
        }
    };
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every source of the inventory is a record mapped to its requirements or to why it yields none",
    verifies: &["REQ-CI-70"],
    class: Class::Positive,
    set: Set::Lint,
    // Every source of the inventory mapped against the pages: a finding
    // rests on the tree as a whole.
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: Cases::of(&[
        case!(
            "a source the repository does not hold",
            "| Q-999 | - | in force | owed: VAULT |\n",
            Expected {
                path: SOURCES,
                line: 5,
                says: "the source Q-999 is not in the repository"
            }
        ),
        case!(
            "a source of two records",
            "| Q-115 and M4.12 | - | in force | owed: VAULT |\n",
            Expected {
                path: SOURCES,
                line: 5,
                says: "names 2 records: a source is one record"
            }
        ),
        case!(
            "a source of no record",
            "| the owner | - | in force | none: process |\n",
            Expected {
                path: SOURCES,
                line: 5,
                says: "names 0 records: a source is one record"
            }
        ),
        case!(
            "a source that is a path of code, no record",
            "| `crates/atomos-vault/src/lib.rs` | - | in force | none: code |\n",
            Expected {
                path: SOURCES,
                line: 5,
                says: "the source crates/atomos-vault/src/lib.rs is no record"
            }
        ),
        case!(
            "a source given twice",
            "| Q-115 | - | in force | REQ-VAULT-1 |\n| Q-115 | - | in force | REQ-VAULT-1 |\n",
            Expected {
                path: SOURCES,
                line: 6,
                says: "Q-115 has a row on line 5 already"
            }
        ),
        case!(
            "an amendment by a record not held",
            "| Q-115 | amended by [0031](../decisions/0031-none.md) | in force | REQ-VAULT-1 |\n",
            Expected {
                path: SOURCES,
                line: 5,
                says: "the newest amendment names what the repository does not hold"
            }
        ),
        case!(
            "a status of no form",
            "| Q-115 | - | open | REQ-VAULT-1 |\n",
            Expected {
                path: SOURCES,
                line: 5,
                says: "'open' is no status"
            }
        ),
        case!(
            "a supersession by a record not held",
            "| Q-115 | - | superseded by Q-998 | REQ-VAULT-1 |\n",
            Expected {
                path: SOURCES,
                line: 5,
                says: "the status names what the repository does not hold: Q-998"
            }
        ),
        case!(
            "a supersession by a path of code, no record",
            "| Q-115 | - | superseded by `crates/atomos-vault/src/lib.rs` | REQ-VAULT-1 |\n",
            Expected {
                path: SOURCES,
                line: 5,
                says: "is superseded by no record"
            }
        ),
        case!(
            "a yield of none without why",
            "| M4.12 | - | in force | none: |\n",
            Expected {
                path: SOURCES,
                line: 5,
                says: "says it yields none without why"
            }
        ),
        case!(
            "a yield of a requirement no page defines",
            "| Q-115 | - | in force | REQ-VAULT-1, REQ-VAULT-7 |\n",
            Expected {
                path: SOURCES,
                line: 5,
                says: "yields REQ-VAULT-7, which no page defines"
            }
        ),
        case!(
            "a yield of no form",
            "| Q-115 | - | in force | REQ-VAULT-1; some rows |\n",
            Expected {
                path: SOURCES,
                line: 5,
                says: "'some rows' is no yield"
            }
        ),
        case!(
            "rows owed to an unregistered area",
            "| Q-115 | - | in force | REQ-VAULT-1; owed: KEYS |\n",
            Expected {
                path: SOURCES,
                line: 5,
                says: "owes rows to KEYS, which the README registers as no area"
            }
        ),
        case!(
            "a source whose yields leave out a requirement that names it",
            "| Q-115 | - | in force | owed: BOOT |\n",
            Expected {
                path: SOURCES,
                line: 5,
                says: "yields no REQ-VAULT-1, whose source it is"
            }
        ),
        case!(
            "a row of three cells",
            "| Q-115 | - | REQ-VAULT-1 |\n",
            Expected {
                path: SOURCES,
                line: 5,
                says: "has 3 cells, not the inventory's four"
            }
        ),
        case!(
            "a table of another header",
            "\n| Source | Status |\n| --- | --- |\n",
            Expected {
                path: SOURCES,
                line: 6,
                says: "is a table of another header"
            }
        ),
        Breaker {
            name: "a book with a README and no inventory",
            files: &[("docs/specification/README.md", super::pages::AREAS)],
            links: &[],
            expects: Cases::of(&[Expected {
                path: SOURCES,
                line: 0,
                says: "is the book's inventory of sources, which a book with a README holds",
            }]),
        },
        Breaker {
            name: "an inventory of no table",
            files: &[("docs/specification/sources.md", "# Sources\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: SOURCES,
                line: 0,
                says: "holds no table: | Source",
            }]),
        },
    ]),
    passers: Cases::of(&[case!(
        "a source of each kind, each status, and each kind of yield",
        concat!(
            "| [0019](../decisions/0019-the-vault-sealed-whole.md) | amended by [0030](../decisions/0030-a-later-vault.md) | in force | REQ-VAULT-1; owed: BOOT |\n",
            "| Q-115 | - | superseded by [0030](../decisions/0030-a-later-vault.md) | REQ-VAULT-1 |\n",
            "| decided.md \"Round 14\" | amended 2026-12-20 | in force in part; superseded in part by Q-115 | owed: BOOT |\n",
            "| M4.12 | - | in force | none: a study with no product outcome |\n",
            "| CONTRIBUTING §7a \"Kinds\" | - | in force | REQ-VAULT-1 |\n",
            "| [CONTRIBUTING, the test strategy](../../CONTRIBUTING.md) | - | in force | none: the paragraph a section's rows name |\n",
        )
    )]),
};
