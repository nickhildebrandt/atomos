// SPDX-License-Identifier: Apache-2.0

//! §7a.1: every requirement is a row of one table, in rule 1's form.
//!
//! Class P (positive, decision 0279): the rule states what a page of the
//! specification is, cell by cell, and a page is that or a finding.
//!
//! A page of `docs/specification/` -- every Markdown file there but the
//! README and the inventory of sources -- is an area's, registered in the
//! README's table of areas with its code, and holds one table, whose header
//! is rule 1's: `ID | Requirement | Source | Status | Quality | Level |
//! Verified by`. Each row is a requirement:
//!
//! - **ID**: `REQ-<CODE>-<n>`, the page's own code and a number from one,
//!   given once across every page of the book (decision 0259 section 1: an
//!   id is unique across the one registry and never reused);
//! - **Requirement**: one sentence in one of EARS's five patterns or a
//!   combination of them ([`ears`]);
//! - **Source**: the records it rests on, each of which the repository
//!   holds (the book's [`references`](super::references));
//! - **Status**: `in force`, or `superseded by` a record the repository
//!   holds and, where one replaced it, `, REQ-...`, a requirement of the
//!   book;
//! - **Quality**: a key of rule 13's table, perhaps with one of the
//!   subcharacteristics its row names;
//! - **Level**: `critical`, `major` or `minor` (rule 10);
//! - **Verified by**: clauses separated by `; `, each `test:` and techniques
//!   of rule 6's table, or `inspection:` or `analysis:` and what verifies
//!   it.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    Area, CONTRIBUTING, Cell, DIRECTORY, Index, PLACES, README, Row, SOURCES, Vocabulary, areas,
    is_requirement, tables, text,
};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-SPEC-1";

/// Rule 1's header.
pub(crate) const HEADER: [&str; 7] = [
    "ID",
    "Requirement",
    "Source",
    "Status",
    "Quality",
    "Level",
    "Verified by",
];

/// The levels of rule 10.
pub(crate) const LEVELS: [&str; 3] = ["critical", "major", "minor"];

/// Whether the file at `path` is a page of requirements.
pub(crate) fn is_page(path: &str) -> bool {
    path.strip_prefix(DIRECTORY).is_some_and(|name| {
        !name.contains('/')
            && std::path::Path::new(name)
                .extension()
                .is_some_and(|extension| extension == "md")
    }) && path != README
        && path != SOURCES
}

/// The words a clause of EARS's four patterns with a precondition begins
/// with: When (event), While (state), If (unwanted behaviour) and Where
/// (optional feature); a ubiquitous requirement has none.
const PRECONDITIONS: [&str; 4] = ["When ", "While ", "If ", "Where "];

/// Where the last `, ` of `lead` stands outside a parenthesis, a code
/// span and a pair of ` -- ` dashes: the comma that ends a requirement's
/// clauses, since what such a span holds belongs to the words around it.
fn last_comma(lead: &str) -> Option<usize> {
    let (mut parentheses, mut code, mut dashed, mut last) = (0_usize, false, false, None);
    let bytes = lead.as_bytes();
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'`' {
            code = !code;
        } else if !code && bytes[at..].starts_with(b" -- ") {
            dashed = !dashed;
            at += 3;
        } else if !code && byte == b'(' {
            parentheses += 1;
        } else if !code && byte == b')' {
            parentheses = parentheses.saturating_sub(1);
        } else if !code && !dashed && parentheses == 0 && bytes[at..].starts_with(b", ") {
            last = Some(at);
        }
        at += 1;
    }
    last
}

/// Why `sentence` is no requirement in EARS (Mavin et al., RE 2009), or
/// nothing where it is one. Its grammar: one sentence whose text before its
/// first ` shall ` is a system alone (ubiquitous), or clauses that begin
/// with `When`, `While`, `If` or `Where`, a comma and the system -- the
/// text after the last comma outside a parenthesis, a code span or a pair
/// of dashes -- which follows `then` where a clause is an unwanted
/// behaviour's `If`.
pub(crate) fn ears(sentence: &str) -> Option<&'static str> {
    let Some(body) = sentence.strip_suffix('.') else {
        return Some("ends with no full stop: a requirement is one sentence");
    };
    let bytes = body.as_bytes();
    if body
        .match_indices(". ")
        .any(|(at, _)| bytes.get(at + 2).is_some_and(u8::is_ascii_uppercase))
    {
        return Some("holds more than one sentence: a requirement is singular (29148 5.2.5)");
    }
    let Some(shall) = body.find(" shall ") else {
        return Some("says nothing the system shall do");
    };
    let lead = &body[..shall];
    let preconditioned = PRECONDITIONS.iter().any(|word| lead.starts_with(word));
    let (clauses, system) = match last_comma(lead) {
        Some(at) => (&lead[..at], &lead[at + 2..]),
        None => ("", lead),
    };
    if !clauses.is_empty() && !preconditioned {
        return Some(
            "begins with no pattern of EARS: before `shall` stands the system alone, or \
             clauses beginning When (event), While (state), If (unwanted behaviour) or Where \
             (optional feature), a comma and the system",
        );
    }
    let conditioned = lead.starts_with("If ") || lead.contains(", if ");
    let system = match system.strip_prefix("then ") {
        Some(system) => system,
        None if conditioned => {
            return Some("states an unwanted behaviour (If) with no `, then` before its response");
        }
        None => system,
    };
    if clauses.is_empty() && preconditioned
        || PRECONDITIONS
            .iter()
            .any(|word| system.starts_with(&word.to_ascii_lowercase()))
    {
        return Some("names no system after its precondition: `<precondition>, <system> shall`");
    }
    None
}

/// The status of a requirement in force that the code does not meet yet,
/// before the roadmap row that carries it.
pub(crate) const NOT_MET: &str = "in force; not met until ";

/// Why `status` is no status, or nothing where it is one.
fn status(status: &str, index: &Index<'_>) -> Option<String> {
    if status == "in force" {
        return None;
    }
    if let Some(carrier) = status.strip_prefix(NOT_MET) {
        return match super::references(carrier).as_slice() {
            [row @ super::Reference::Row(_)] if index.resolves(row) => None,
            _ => Some(format!(
                "is not met until '{carrier}', which is no row of the roadmap: \
                 `{NOT_MET}M<milestone>.<row>`"
            )),
        };
    }
    let Some(rest) = status.strip_prefix("superseded by ") else {
        return Some(format!(
            "'{status}' is no status: `in force`, `{NOT_MET}<roadmap row>`, or `superseded by \
             <record>` with `, REQ-...` where a requirement replaced it"
        ));
    };
    let (record, replacements) = match rest.split_once(", REQ-") {
        Some((record, ids)) => (record, format!("REQ-{ids}")),
        None => (rest, String::new()),
    };
    if let Some(said) = index.unresolved(record) {
        return Some(format!("supersedes by a record that {said}"));
    }
    if !super::references(record)
        .iter()
        .any(super::Reference::is_record)
    {
        return Some(format!(
            "supersedes by '{record}', which names no record: a decision, a question, an entry \
             of decided.md, a roadmap row or a paragraph of CONTRIBUTING"
        ));
    }
    replacements
        .split(", ")
        .filter(|id| !id.is_empty())
        .find(|id| {
            !is_requirement(id) || !index.resolves(&super::Reference::Requirement((*id).to_owned()))
        })
        .map(|id| format!("is replaced by {id}, which no page defines"))
}

/// Why `verified` is no verification, or nothing where it is one.
fn verified(verified: &str, vocabulary: &Vocabulary) -> Option<String> {
    for clause in verified.split("; ") {
        if let Some(techniques) = clause.strip_prefix("test: ") {
            let unknown: Vec<&str> = techniques
                .split(", ")
                .filter(|technique| !vocabulary.techniques.contains(*technique))
                .collect();
            if !unknown.is_empty() {
                return Some(format!(
                    "names {} as a technique, which rule 6's table does not: {}",
                    unknown.join(", "),
                    vocabulary
                        .techniques
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        } else if !["inspection: ", "analysis: "].iter().any(|kind| {
            clause
                .strip_prefix(kind)
                .is_some_and(|what| !what.trim().is_empty())
        }) {
            return Some(format!(
                "'{clause}' is no verification: `test: <technique>, ...`, `inspection: <what>` \
                 or `analysis: <what>`, separated by `; `"
            ));
        }
    }
    None
}

/// A row of a page, read: what is wrong with each of its cells.
struct Reading<'r, 't> {
    path: &'r str,
    row: &'r Row<'t>,
    findings: &'r mut Vec<Finding>,
}

impl Reading<'_, '_> {
    /// The finding `message` at `cell`.
    fn at(&mut self, cell: Cell<'_>, message: String) {
        self.findings.push(Finding {
            path: self.path.to_owned(),
            line: self.row.line,
            column: cell.column,
            rule: ID,
            message,
        });
    }
}

/// What is wrong with the requirement in `row` of the page at `path`, whose
/// area has `code`.
fn requirement(
    reading: &mut Reading<'_, '_>,
    code: Option<&str>,
    index: &Index<'_>,
    vocabulary: &Vocabulary,
) {
    let [id, sentence, source, state, quality, level, verification] = reading.row.cells[..] else {
        let cell = reading.row.cells.first().copied().unwrap_or(Cell {
            column: 1,
            text: "",
        });
        let count = reading.row.cells.len();
        reading.at(cell, format!("has {count} cells, not rule 1's seven"));
        return;
    };
    let number = code.and_then(|code| id.text.strip_prefix(&format!("REQ-{code}-")));
    if !number.is_some_and(|number| super::numbered(number, "") && !number.starts_with('0')) {
        let wanted = format!("REQ-{}-<n>", code.unwrap_or("<CODE>"));
        reading.at(
            id,
            format!("'{}' is no id of this page: {wanted}, n from 1", id.text),
        );
    }
    if let Some(why) = ears(sentence.text) {
        reading.at(sentence, format!("the requirement {why}"));
    }
    if let Some(said) = index.unresolved(source.text) {
        reading.at(source, format!("the source {said}"));
    }
    if let Some(said) = status(state.text, index) {
        reading.at(state, format!("the status {said}"));
    }
    if !vocabulary.qualities.contains(quality.text) {
        reading.at(
            quality,
            format!(
                "'{}' is no key of rule 13's table, nor a key with one of its row's \
                 subcharacteristics",
                quality.text
            ),
        );
    }
    if !LEVELS.contains(&level.text) {
        reading.at(
            level,
            format!("'{}' is no level: critical, major or minor", level.text),
        );
    }
    if let Some(said) = verified(verification.text, vocabulary) {
        reading.at(verification, format!("verified by {said}"));
    }
}

/// The code each page is registered with, by its path.
fn codes(areas: &BTreeMap<String, Area>) -> BTreeMap<&str, &str> {
    areas
        .values()
        .filter_map(|area| Some((area.page.as_deref()?, area.code.as_str())))
        .collect()
}

/// Every place in the book that breaks rule 1.
fn check(tree: &Tree) -> Vec<Finding> {
    let (areas, mut findings) = areas(tree, ID);
    let codes = codes(&areas);
    let pages: Vec<(&str, String)> = tree
        .under(&[DIRECTORY])
        .filter(|(path, _)| is_page(path))
        .map(|(path, bytes)| (path, String::from_utf8_lossy(bytes).into_owned()))
        .collect();
    if pages.is_empty() && !tree.holds(README) {
        return findings;
    }
    let ids: BTreeSet<String> = super::requirements(tree)
        .into_iter()
        .map(|found| found.id)
        .collect();
    let index = Index::new(tree, ids);
    let vocabulary =
        text(tree, CONTRIBUTING).map_or_else(Vocabulary::default, |text| Vocabulary::read(&text));
    if !vocabulary.is_whole() {
        findings.push(Finding {
            path: CONTRIBUTING.to_owned(),
            line: 0,
            column: 0,
            rule: ID,
            message: "holds no table of §7a rule 13's quality keys or of rule 6's techniques, \
                      which the specification's cells are read against"
                .to_owned(),
        });
    }
    let mut seen: BTreeMap<String, (String, usize)> = BTreeMap::new();
    for (path, page) in &pages {
        let code = codes.get(path).copied();
        let found = |line: usize, message: String| Finding {
            path: (*path).to_owned(),
            line,
            column: 1,
            rule: ID,
            message,
        };
        if code.is_none() {
            findings.push(found(
                0,
                format!(
                    "is no area's page: register it in {README}'s table of areas, with its code"
                ),
            ));
        }
        let all = tables(page);
        let mut ruled = all.iter().filter(|table| table.is(&HEADER));
        let Some(table) = ruled.next() else {
            findings.push(found(
                0,
                format!("holds no table of rule 1: | {} |", HEADER.join(" | ")),
            ));
            continue;
        };
        for other in all.iter().filter(|other| *other != table) {
            findings.push(found(
                other.header.line,
                "is a second table: a page holds one, rule 1's".to_owned(),
            ));
        }
        for row in &table.rows {
            let mut reading = Reading {
                path,
                row,
                findings: &mut findings,
            };
            requirement(&mut reading, code, &index, &vocabulary);
            let id = row.cells.first().map_or("", |cell| cell.text).to_owned();
            if let Some((earlier, line)) = seen.get(&id) {
                findings.push(found(
                    row.line,
                    format!("{id} is defined at {earlier}:{line} already: an id is given once"),
                ));
            } else {
                seen.insert(id, ((*path).to_owned(), row.line));
            }
        }
    }
    findings
}

/// CONTRIBUTING's tables of qualities and techniques, as the cases have it.
pub(crate) const RULEBOOK: &str = "## §7a The test strategy\n\n### Kinds\n\n\
| Technique | 29119-4 | Its coverage items |\n| --- | --- | --- |\n\
| `partition` | 5.2.1 | every class |\n| `property` | 5.2.10 | a generator |\n\n\
| Key | Quality | Its requirements state |\n| --- | --- | --- |\n\
| `security` | security: confidentiality, integrity | threats |\n\
| `performance.time-behaviour`, `performance.capacity` | performance efficiency: time behaviour, capacity | a time |\n";

/// A README registering the page `vault.md` as REQ-VAULT's.
pub(crate) const AREAS: &str = "# The specification\n\n\
| Code | Area | Ids | Page | Crates and modules |\n| --- | --- | --- | --- | --- |\n\
| VAULT | the vault | `REQ-VAULT-<n>` | [vault.md](vault.md) | `atomos-vault`, `crates/atomos-vault/src/lib.rs` |\n\
| BOOT | boot | `REQ-BOOT-<n>` | -- | `atomos-init` |\n\
| DESKTOP | the desktop | `R<section>.<rule>` | [the rulebook](../desktop/rules.md) | `atomos-shell` |\n";

/// The header of a page, rule 1's.
macro_rules! page {
    ($($row:expr),* $(,)?) => {
        concat!(
            "# Specification: the vault\n\n",
            "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n",
            "| --- | --- | --- | --- | --- | --- | --- |\n",
            $($row, "\n",)*
        )
    };
}

/// The page the cases write their requirements on.
const VAULT: &str = "docs/specification/vault.md";

/// The records and code the cases' references name: a passer, or with the
/// findings it expects, a breaker.
macro_rules! case {
    (@files $page:expr) => {
        &[
            ("CONTRIBUTING.md", RULEBOOK),
            ("docs/specification/README.md", AREAS),
            ("docs/specification/vault.md", $page),
            ("docs/decisions/0019-the-vault-sealed-whole.md", "# 0019\n"),
            ("docs/decisions/0030-a-later-vault.md", "# 0030\n"),
            (
                "docs/QUESTIONS.md",
                "## Settled\n\n| Q-115 | the vault at boot |\n",
            ),
            (
                "docs/planning/roadmap.md",
                "| M4.12 | the vault | 1 | 0 | x |\n## Dropped or changed\n\
                 | M4.13 | merged into M4.12 | x |\n",
            ),
            ("docs/desktop/rules.md", "# Rules\n"),
            ("crates/atomos-vault/src/lib.rs", "//! The vault.\n"),
            ("crates/atomos-init/src/lib.rs", "//! PID 1.\n"),
            ("crates/atomos-shell/src/lib.rs", "//! The shell.\n"),
        ]
    };
    ($name:expr, $page:expr) => {
        Case {
            name: $name,
            files: case!(@files $page),
            links: &[],
        }
    };
    ($name:expr, $page:expr, $($expected:expr),+ $(,)?) => {
        Breaker {
            name: $name,
            files: case!(@files $page),
            links: &[],
            expects: Cases::of(&[$($expected),+]),
        }
    };
}

/// A README of the areas `rows` alone, over a tree that holds the vault's
/// crate and the rulebook, with the findings it expects.
macro_rules! areas {
    ($name:expr, $rows:expr, $($expected:expr),+ $(,)?) => {
        Breaker {
            name: $name,
            files: &[
                ("CONTRIBUTING.md", RULEBOOK),
                (
                    "docs/specification/README.md",
                    concat!(
                        "| Code | Area | Ids | Page | Crates and modules |\n| --- | --- | --- | --- | --- |\n",
                        $rows
                    ),
                ),
                ("docs/desktop/rules.md", "# Rules\n"),
                ("crates/atomos-vault/src/lib.rs", ""),
            ],
            links: &[],
            expects: Cases::of(&[$($expected),+]),
        }
    };
}

/// A row that keeps the rule: each cell in its form.
macro_rules! sound {
    ($id:expr) => {
        concat!(
            "| ", $id, " | If a line under the vault's seal is changed, then the vault shall refuse to open. ",
            "| [0019](../decisions/0019-the-vault-sealed-whole.md); Q-115; M4.12; CONTRIBUTING §7a ",
            "| in force | security.integrity | critical | test: partition, property |"
        )
    };
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every requirement is a row of its area's page in rule 1's form, its id given once",
    verifies: &["REQ-CI-69"],
    class: Class::Positive,
    set: Set::Lint,
    // A requirement's page against every other page and the index: one
    // id given once across the tree.
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: Cases::of(&[
        case!(
            "a requirement that says nothing the system shall do",
            page!(
                "| REQ-VAULT-1 | Vault must refuse a changed line. | Q-115 | in force | security | critical | test: partition |"
            ),
            Expected {
                path: VAULT,
                line: 5,
                says: "says nothing the system shall do"
            }
        ),
        case!(
            "a requirement whose clause begins with no pattern of EARS",
            page!(
                "| REQ-VAULT-1 | Once the vault opens, the keyring shall hold its keys. | Q-115 | in force | security | critical | test: partition |"
            ),
            Expected {
                path: VAULT,
                line: 5,
                says: "begins with no pattern of EARS"
            }
        ),
        case!(
            "a requirement with no system after its precondition",
            page!(
                "| REQ-VAULT-1 | When the vault opens the keyring shall hold its keys. | Q-115 | in force | security | critical | test: partition |"
            ),
            Expected {
                path: VAULT,
                line: 5,
                says: "names no system after its precondition"
            }
        ),
        case!(
            "an unwanted behaviour with no then",
            page!(
                "| REQ-VAULT-1 | If a line is changed the vault shall refuse to open. | Q-115 | in force | security | critical | test: partition |"
            ),
            Expected {
                path: VAULT,
                line: 5,
                says: "states an unwanted behaviour (If) with no `, then`"
            }
        ),
        case!(
            "two sentences in one requirement",
            page!(
                "| REQ-VAULT-1 | The vault shall refuse a changed line. It shall say which. | Q-115 | in force | security | critical | test: partition |"
            ),
            Expected {
                path: VAULT,
                line: 5,
                says: "holds more than one sentence"
            }
        ),
        case!(
            "a source the repository does not hold",
            page!(
                "| REQ-VAULT-1 | The vault shall refuse a changed line. | Q-999; [0020](../decisions/0020-none.md) | in force | security | critical | test: partition |"
            ),
            Expected {
                path: VAULT,
                line: 5,
                says: "the source names what the repository does not hold"
            }
        ),
        case!(
            "a source that names no record",
            page!(
                "| REQ-VAULT-1 | The vault shall refuse a changed line. | the owner, by voice | in force | security | critical | test: partition |"
            ),
            Expected {
                path: VAULT,
                line: 5,
                says: "the source names no record"
            }
        ),
        case!(
            "a status of neither form",
            page!(
                "| REQ-VAULT-1 | The vault shall refuse a changed line. | Q-115 | planned | security | critical | test: partition |"
            ),
            Expected {
                path: VAULT,
                line: 5,
                says: "'planned' is no status"
            }
        ),
        case!(
            "a requirement not met until what is no row of the roadmap",
            page!(
                "| REQ-VAULT-1 | The vault shall refuse a changed line. | Q-115 | in force; not met until M9.99 | security | critical | test: partition |"
            ),
            Expected {
                path: VAULT,
                line: 5,
                says: "is not met until 'M9.99', which is no row of the roadmap"
            }
        ),
        case!(
            "a requirement not met until a row only the table of what was dropped or changed names",
            page!(
                "| REQ-VAULT-1 | The vault shall refuse a changed line. | Q-115 | in force; not met until M4.13 | security | critical | test: partition |"
            ),
            Expected {
                path: VAULT,
                line: 5,
                says: "is not met until 'M4.13', which is no row of the roadmap"
            }
        ),
        case!(
            "a supersession by a record the repository does not hold",
            page!(
                "| REQ-VAULT-1 | The vault shall refuse a changed line. | Q-115 | superseded by Q-999 | security | critical | test: partition |"
            ),
            Expected {
                path: VAULT,
                line: 5,
                says: "supersedes by a record that names what the repository does not hold"
            }
        ),
        case!(
            "a supersession by a path of code, which is no record",
            page!(
                "| REQ-VAULT-1 | The vault shall refuse a changed line. | Q-115 | superseded by `crates/atomos-vault/src/lib.rs` | security | critical | test: partition |"
            ),
            Expected {
                path: VAULT,
                line: 5,
                says: "which names no record: a decision"
            }
        ),
        case!(
            "a supersession by requirements of which one no page defines",
            page!(
                "| REQ-VAULT-1 | The vault shall refuse a changed line. | Q-115 | superseded by [0030](../decisions/0030-a-later-vault.md), REQ-VAULT-1, REQ-VAULT-9 | security | critical | test: partition |"
            ),
            Expected {
                path: VAULT,
                line: 5,
                says: "is replaced by REQ-VAULT-9, which no page defines"
            }
        ),
        case!(
            "a quality key outside rule 13's table",
            page!(
                "| REQ-VAULT-1 | The vault shall refuse a changed line. | Q-115 | in force | security.speed | critical | test: partition |"
            ),
            Expected {
                path: VAULT,
                line: 5,
                says: "'security.speed' is no key of rule 13's table"
            }
        ),
        case!(
            "a level of no name",
            page!(
                "| REQ-VAULT-1 | The vault shall refuse a changed line. | Q-115 | in force | security | high | test: partition |"
            ),
            Expected {
                path: VAULT,
                line: 5,
                says: "'high' is no level"
            }
        ),
        case!(
            "a technique outside rule 6's table",
            page!(
                "| REQ-VAULT-1 | The vault shall refuse a changed line. | Q-115 | in force | security | critical | test: fuzzing |"
            ),
            Expected {
                path: VAULT,
                line: 5,
                says: "names fuzzing as a technique, which rule 6's table does not"
            }
        ),
        case!(
            "a verification of no kind",
            page!(
                "| REQ-VAULT-1 | The vault shall refuse a changed line. | Q-115 | in force | security | critical | Tests: `a_test` |"
            ),
            Expected {
                path: VAULT,
                line: 5,
                says: "is no verification"
            }
        ),
        case!(
            "an id of another area",
            page!(sound!("REQ-BOOT-1")),
            Expected {
                path: VAULT,
                line: 5,
                says: "'REQ-BOOT-1' is no id of this page"
            }
        ),
        case!(
            "an id given twice",
            page!(sound!("REQ-VAULT-1"), sound!("REQ-VAULT-1")),
            Expected {
                path: VAULT,
                line: 6,
                says: "is defined at docs/specification/vault.md:5 already"
            }
        ),
        case!(
            "a row of six cells",
            page!(
                "| REQ-VAULT-1 | The vault shall refuse a changed line. | Q-115 | in force | security | critical |"
            ),
            Expected {
                path: VAULT,
                line: 5,
                says: "has 6 cells, not rule 1's seven"
            }
        ),
        case!(
            "a page of another table's header",
            "| Id | Requirement | Source | Status | Characteristic | Integrity | Verified by |\n| --- | --- | --- | --- | --- | --- | --- |\n",
            Expected {
                path: VAULT,
                line: 0,
                says: "holds no table of rule 1"
            }
        ),
        case!(
            "a second table on a page",
            page!(sound!("REQ-VAULT-1"), "", "| A | B |", "| --- | --- |"),
            Expected {
                path: VAULT,
                line: 7,
                says: "is a second table"
            }
        ),
        Breaker {
            name: "a README with no table of areas",
            files: &[
                ("CONTRIBUTING.md", RULEBOOK),
                ("docs/specification/README.md", "# The specification\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: README,
                line: 0,
                says: "holds no table of areas",
            }]),
        },
        Breaker {
            name: "a page no area registers",
            files: &[
                ("CONTRIBUTING.md", RULEBOOK),
                ("docs/specification/README.md", AREAS),
                ("docs/specification/vault.md", page!()),
                ("docs/specification/firewall.md", page!()),
                ("docs/desktop/rules.md", "# Rules\n"),
                ("crates/atomos-vault/src/lib.rs", ""),
                ("crates/atomos-init/src/lib.rs", ""),
                ("crates/atomos-shell/src/lib.rs", ""),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/specification/firewall.md",
                line: 0,
                says: "is no area's page",
            }]),
        },
        Breaker {
            name: "a CONTRIBUTING without the tables the cells are read against",
            files: &[
                ("CONTRIBUTING.md", "## §7a The test strategy\n"),
                ("docs/specification/README.md", AREAS),
                ("docs/specification/vault.md", page!()),
                ("crates/atomos-vault/src/lib.rs", ""),
                ("crates/atomos-init/src/lib.rs", ""),
                ("crates/atomos-shell/src/lib.rs", ""),
                ("docs/desktop/rules.md", ""),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: CONTRIBUTING,
                line: 0,
                says: "rule 13's quality keys or of rule 6's techniques",
            }]),
        },
        areas!(
            "an area's code not in capitals",
            "| vault | the vault | `REQ-vault-<n>` | -- | `atomos-vault` |\n",
            Expected {
                path: README,
                line: 3,
                says: "'vault' is no code: capitals alone"
            }
        ),
        areas!(
            "an area's page the tree does not hold",
            "| BOOT | boot | `REQ-BOOT-<n>` | [boot.md](boot.md) | |\n",
            Expected {
                path: README,
                line: 3,
                says: "'[boot.md](boot.md)' is no page"
            }
        ),
        areas!(
            "an area's crate the tree does not hold",
            "| BOOT | boot | `REQ-BOOT-<n>` | -- | `atomos-nothing` |\n",
            Expected {
                path: README,
                line: 3,
                says: "names `atomos-nothing`, which is no crate or path of the tree"
            }
        ),
        areas!(
            "an area's code twice",
            "| BOOT | boot | `REQ-BOOT-<n>` | -- | |\n| BOOT | boot again | `REQ-BOOT-<n>` | -- | |\n",
            Expected {
                path: README,
                line: 4,
                says: "BOOT is registered on line 3 already"
            }
        ),
        areas!(
            "the rulebook as the page of an area of REQ ids",
            "| UI | elsewhere | `REQ-UI-<n>` | [the rulebook](../desktop/rules.md) | |\n",
            Expected {
                path: README,
                line: 3,
                says: "'[the rulebook](../desktop/rules.md)' is no page"
            }
        ),
        areas!(
            "an area's ids of another area",
            "| SEAL | the seal | `REQ-VAULT-<n>` | -- | |\n",
            Expected {
                path: README,
                line: 3,
                says: "'`REQ-VAULT-<n>`' are no ids of SEAL"
            }
        ),
        areas!(
            "an area of four cells",
            "| X | four cells | `REQ-X-<n>` | -- |\n",
            Expected {
                path: README,
                line: 3,
                says: "has 4 cells, not 5"
            }
        ),
    ]),
    passers: Cases::of(&[
        case!(
            "a requirement in each of EARS's patterns, each status and every kind of verification",
            page!(
                sound!("REQ-VAULT-1"),
                "| REQ-VAULT-2 | When the vault opens, the keyring shall hold its keys. | [0019](../decisions/0019-the-vault-sealed-whole.md), amended by [0030](../decisions/0030-a-later-vault.md) | superseded by [0030](../decisions/0030-a-later-vault.md), REQ-VAULT-3, REQ-VAULT-6 | security.confidentiality | major | test: partition; inspection: the review |",
                "| REQ-VAULT-3 | While the machine runs, the vault shall stay sealed on its disk. | derived from REQ-VAULT-1, `crates/atomos-vault/src/lib.rs` | in force | performance.time-behaviour | minor | analysis: the deps stage |",
                "| REQ-VAULT-4 | Where a TPM is included, if the seal fails, then the vault shall say why. | CONTRIBUTING §7a | superseded by Q-115 | security | critical | test: property |",
                "| REQ-VAULT-5 | While the vault is open, when a key is asked, the keyring shall answer at once. | [the vault](../decisions/0019-the-vault-sealed-whole.md) | in force | security | major | test: partition |",
                "| REQ-VAULT-6 | Every vault shall hold its seal's line last. | Q-115 | in force | security | major | test: partition |",
                "| REQ-VAULT-7 | The vault shall hold a second seal. | Q-115 | in force; not met until M4.12 | security | critical | test: partition |",
            )
        ),
        Case {
            name: "a book of no page and a README of areas alone, and a tree of no book",
            files: &[
                ("CONTRIBUTING.md", RULEBOOK),
                ("docs/specification/README.md", AREAS),
                ("docs/specification/sources.md", "| Source | x |\n"),
                ("docs/specification/vault.md", page!()),
                ("docs/desktop/rules.md", ""),
                ("crates/atomos-vault/src/lib.rs", ""),
                ("crates/atomos-init/src/lib.rs", ""),
                ("crates/atomos-shell/src/lib.rs", ""),
            ],
            links: &[],
        },
    ]),
};
