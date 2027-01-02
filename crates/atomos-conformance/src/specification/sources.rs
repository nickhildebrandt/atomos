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
//! - **Status**: `in force`, `superseded` or `absorbed` and the records
//!   that superseded it, perhaps in part, every record it names held, or
//!   `proposed` or `withdrawn`;
//! - **Yields**: `none:` and why, for a source of process alone; or the
//!   requirements it yields, separated by `, `: a page's `REQ-` ids and the
//!   desktop rulebook's R-ids, each defined in the book.
//!
//! Three of the four are derived ([`derived`], written by `cargo xtask
//! build derived`), and the rule holds the inventory to its derivation --
//! a page that is not as derived is one finding, at its first line apart:
//!
//! - the **Yields** of every row, exactly the requirements whose Source
//!   names its record -- the converse of the book's Sources (§7a rule 2),
//!   in their ids' order: every requirement whose Source names a record is
//!   among the yields of that record's row, and one that names a paragraph
//!   of CONTRIBUTING among those of the row of its subsection, or of its
//!   section where the inventory has no row of the subsection, or of the
//!   section's first row; where none names it, the row's `none:` and its
//!   why, the one fact of the column a person writes;
//! - the **Newest amendment** and the **Status** of a decision's and a
//!   settled question's row, as the records' one reader reads the record's
//!   header and the question's row (`crate::records::states`): a relation
//!   to an owner's answer, which a record's field may name where no record
//!   did (C-RECORDS-1), in that field's words; of every other row as
//!   written.
//!
//! The section `## Cited standards` holds the table of the standards the
//! book cites, which is no table of sources: C-SPEC-6 reads it
//! (`cited`), and this rule every other table of the inventory.

use std::collections::{BTreeMap, BTreeSet};

use super::{Index, PLACES, Reference, Requirement, SOURCES, references, tables, text};
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-SPEC-2";

/// The inventory's header.
pub(crate) const HEADER: [&str; 4] = ["Source", "Newest amendment", "Status", "Yields"];

/// The command that writes the inventory's derived columns.
pub(crate) const DERIVE: &str = crate::generated::DERIVED;

/// What a row yields where no requirement names its record and its why is
/// not written yet: the derivation writes it so, and the rule asks for the
/// why.
const NONE: &str = "none:";

/// Why the derived `yields` of a row are none, where it does not say: the
/// one fact of the column a person writes. The ids the derivation writes
/// are those of requirements the book defines.
fn yields(yields: &str) -> Option<String> {
    yields
        .strip_prefix(NONE)
        .is_some_and(|why| why.trim().is_empty())
        .then(|| {
            "says it yields none without why: no requirement's Source names it -- write why \
             after the `none:`, or name it in the Source of what it yields"
                .to_owned()
        })
}

/// The words and the numbers of a requirement's `id` in turn, by which the
/// yields of a row are ordered: `REQ-BUILD-9` before `REQ-BUILD-10`, `R2.9`
/// before `R10.1`.
fn order(id: &str) -> Vec<(&str, u64)> {
    let mut key = Vec::new();
    let mut rest = id;
    while !rest.is_empty() {
        let (word, after) = rest.split_at(
            rest.find(|character: char| character.is_ascii_digit())
                .unwrap_or(rest.len()),
        );
        let (digits, next) = after.split_at(
            after
                .find(|character: char| !character.is_ascii_digit())
                .unwrap_or(after.len()),
        );
        // Digits past u64 are no id's; they order as the largest.
        key.push((word, digits.parse().unwrap_or(u64::MAX)));
        rest = next;
    }
    key
}

/// The requirements of the `book` each of the inventory's `rows` -- its
/// line and its record -- yields, by the row's line, in their ids' order:
/// every requirement whose Source names a row's record, and one that names
/// a paragraph of CONTRIBUTING the row of its subsection -- named by its
/// title in quotes, or where its Source names the section alone, by a
/// subsection's title its Source holds anyhow, in brackets or bare, the
/// longest of them -- or of its section alone where there is none, or
/// else the section's first row.
fn yielded<'b>(
    rows: &[(usize, Reference)],
    book: &'b [Requirement],
) -> BTreeMap<usize, Vec<&'b str>> {
    let mut lines: BTreeMap<&Reference, usize> = BTreeMap::new();
    let mut sections: BTreeMap<&str, usize> = BTreeMap::new();
    let mut titles: BTreeMap<&str, Vec<(&str, usize)>> = BTreeMap::new();
    for (line, record) in rows {
        lines.entry(record).or_insert(*line);
        if let Reference::Section { section, title } = record {
            sections.entry(section.as_str()).or_insert(*line);
            if let Some(title) = title {
                titles
                    .entry(section.as_str())
                    .or_default()
                    .push((title.as_str(), *line));
            }
        }
    }
    let mut yields: BTreeMap<usize, BTreeSet<&str>> = BTreeMap::new();
    for requirement in book {
        for reference in references(&requirement.source) {
            let line = match &reference {
                Reference::Section { section, title } => {
                    // A subsection named by a title the Source holds
                    // unquoted after the section, where it names the
                    // section alone.
                    let by_title = title.is_none().then(|| {
                        let after = bare(&requirement.source, section);
                        titles
                            .get(section.as_str())
                            .into_iter()
                            .flatten()
                            .filter(|(named, _)| after.contains(&named.to_lowercase()))
                            .max_by_key(|(named, _)| named.len())
                            .map(|(_, line)| *line)
                    });
                    by_title
                        .flatten()
                        .or_else(|| lines.get(&reference).copied())
                        .or_else(|| {
                            lines
                                .get(&Reference::Section {
                                    section: section.clone(),
                                    title: None,
                                })
                                .copied()
                        })
                        .or_else(|| sections.get(section.as_str()).copied())
                }
                _ => lines.get(&reference).copied(),
            };
            if let Some(line) = line {
                yields
                    .entry(line)
                    .or_default()
                    .insert(requirement.id.as_str());
            }
        }
    }
    yields
        .into_iter()
        .map(|(line, ids)| {
            let mut ids: Vec<&str> = ids.into_iter().collect();
            ids.sort_by_key(|id| order(id));
            (line, ids)
        })
        .collect()
}

/// What a requirement's `source` says after each place it names the
/// paragraph `section` of CONTRIBUTING without a title in quotes, to the
/// next `;` -- where a subsection's title may stand bare or in brackets --
/// lower-cased, the places apart by `;`.
fn bare(source: &str, section: &str) -> String {
    let named = format!("CONTRIBUTING {section}");
    source
        .match_indices(&named)
        .filter_map(|(at, _)| {
            let after = &source[at + named.len()..];
            // The section whole, `§7a` and not `§7a.1`, and no title in
            // quotes after it.
            let whole =
                !after.starts_with(|next: char| next.is_ascii_alphanumeric() || next == '.');
            (whole && !after.starts_with(" \""))
                .then(|| after.split(';').next().unwrap_or_default().to_lowercase())
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// The key of the records' states a source `record` has its state under:
/// a decision's number, `0001`, and a question's id, `Q-117`; none for a
/// source of another kind, whose state is written by hand.
fn stated_as(record: &Reference) -> Option<String> {
    match record {
        Reference::Record { number, path } if path.starts_with("docs/decisions/") => {
            Some(number.clone())
        }
        Reference::Question(id) => id
            .strip_prefix("Q-")
            .and_then(|digits| digits.parse::<u32>().ok())
            .map(|number| format!("Q-{number:03}")),
        _ => None,
    }
}

/// The inventory of sources of `tree` with its derived cells written: each
/// row's Yields, and a decision's and a settled question's Newest
/// amendment and Status, as the module's documentation says, every other
/// cell and line as it is. Derived anew, it is the same.
#[must_use]
pub(crate) fn derived(tree: &Tree) -> Option<String> {
    let inventory = text(tree, SOURCES)?;
    Some(derive(
        &inventory,
        &super::requirements(tree),
        &crate::records::states(tree),
    ))
}

/// The `inventory` with its derived cells written, of the requirements of
/// the `book` and the `records`' states.
fn derive(
    inventory: &str,
    book: &[Requirement],
    records: &BTreeMap<String, crate::records::Stated>,
) -> String {
    let cited = super::cited::section(inventory).unwrap_or_default();
    let all: Vec<_> = tables(inventory)
        .into_iter()
        .filter(|table| !cited.contains(&table.header.line) && table.is(&HEADER))
        .collect();
    let rows: Vec<(usize, Reference)> = all
        .iter()
        .flat_map(|table| &table.rows)
        .filter_map(|row| match references(row.cells.first()?.text).as_slice() {
            [one] => Some((row.line, one.clone())),
            _ => None,
        })
        .collect();
    let yields = yielded(&rows, book);
    let mut lines: Vec<String> = inventory.lines().map(str::to_owned).collect();
    for row in all.iter().flat_map(|table| &table.rows) {
        let [source, amendment, status, written] = row.cells.as_slice() else {
            continue;
        };
        let yielding = match yields.get(&row.line) {
            Some(ids) => ids.join(", "),
            None if written.text.starts_with(NONE) => written.text.to_owned(),
            None => NONE.to_owned(),
        };
        let recorded = match references(source.text).as_slice() {
            [one] => stated_as(one).and_then(|key| records.get(&key)),
            _ => None,
        };
        let (amended, said) = recorded.map_or((amendment.text, status.text), |recorded| {
            (recorded.amendment.as_str(), recorded.status.as_str())
        });
        if (amended, said, yielding.as_str()) != (amendment.text, status.text, written.text) {
            lines[row.line - 1] = format!("| {} | {amended} | {said} | {yielding} |", source.text);
        }
    }
    let mut derived = lines.join("\n");
    if inventory.ends_with('\n') {
        derived.push('\n');
    }
    derived
}

/// The first line `held` and `derived` hold apart, from one, with each
/// one's text there: none where they are alike.
fn apart<'a>(held: &'a str, derived: &'a str) -> Option<(usize, &'a str, &'a str)> {
    held.lines()
        .zip(derived.lines())
        .zip(1..)
        .find(|((one, other), _)| one != other)
        .map(|((one, other), line)| (line, one, other))
}

/// What is wrong with the row `cells`, its state `recorded` by the records
/// where it is a decision's or a settled question's: each finding's column
/// and message.
fn row(cells: &[super::Cell<'_>], index: &Index<'_>, recorded: bool) -> Vec<(usize, String)> {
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
    if !["in force", "proposed", "withdrawn"].contains(&status.text) {
        if !(status.text.starts_with("superseded")
            || status.text.starts_with("absorbed")
            || status.text.starts_with("in force in part; superseded"))
        {
            wrong.push((
                status.column,
                format!(
                    "'{}' is no status: `in force`, `superseded by <record>`, `in force in part; \
                     superseded in part by <record>`, `absorbed by <record>`, `proposed` or \
                     `withdrawn`",
                    status.text
                ),
            ));
        } else if recorded && references(status.text).is_empty() {
            // An owner's answer, in the words of the record's field.
        } else if let Some(said) = index.unresolved(status.text) {
            wrong.push((status.column, format!("the status {said}")));
        } else if !recorded && !references(status.text).iter().any(Reference::is_record) {
            wrong.push((
                status.column,
                "is superseded by no record: name the decision, question or row".to_owned(),
            ));
        }
    }
    if let Some(said) = yields(yielded.text) {
        wrong.push((yielded.column, format!("the row {said}")));
    }
    wrong
}

/// Every place in the inventory that breaks rule 2: where it is not as
/// derived, and each row of its derivation out of the inventory's form --
/// the derivation keeps every line where it is, so a row's finding is at
/// its line either way.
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
    let book = super::requirements(tree);
    let states = crate::records::states(tree);
    let derived = derive(&inventory, &book, &states);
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
    if let Some((line, held, fresh)) = apart(&inventory, &derived) {
        findings.push(found(
            line,
            0,
            format!(
                "is not as `{DERIVE}` writes it from the requirements and the records: the line \
                 reads \"{held}\", and the derivation writes \"{fresh}\""
            ),
        ));
    }
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    // The table of cited standards is C-SPEC-6's.
    let cited = super::cited::section(&derived).unwrap_or_default();
    let all: Vec<_> = tables(&derived)
        .into_iter()
        .filter(|table| !cited.contains(&table.header.line))
        .collect();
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
            // A state the records give may be an owner's answer, which
            // C-RECORDS-1 lets a record's field name where no record did.
            let recorded =
                line.cells
                    .first()
                    .is_some_and(|cell| match references(cell.text).as_slice() {
                        [one] => stated_as(one).is_some_and(|key| states.contains_key(&key)),
                        _ => false,
                    });
            for (column, message) in row(&line.cells, &index, recorded) {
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
        }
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

/// A later decision of the cases' tree, read whole by the one header
/// reader: accepted, amending the first and superseding Q-115.
const LATER: &str = "# 0030 -- A later vault\n\n**Date:** 2026-12-20 · **Status:** accepted · \
                     **Amends:** [0019](0019-the-vault-sealed-whole.md) · **Supersedes:** Q-115\n";

/// The later decision of a case whose header has since said it withdrawn.
const WITHDRAWN: &str = "# 0030 -- A later vault\n\n**Date:** 2026-12-20 · **Status:** \
                         withdrawn · **Amends:** [0019](0019-the-vault-sealed-whole.md) · \
                         **Supersedes:** Q-115\n";

/// The cases' tree: a README of two areas, a page of one requirement, a
/// rulebook of one rule, and the records the inventory names -- the later
/// decision `LATER` where no other is given.
macro_rules! case {
    ($name:expr, $rows:expr) => {
        case!($name, $rows, LATER)
    };
    ($name:expr, $rows:expr, $later:expr) => {
        Case {
            name: $name,
            files: &[
                ("CONTRIBUTING.md", super::pages::RULEBOOK),
                ("docs/specification/README.md", super::pages::AREAS),
                (
                    "docs/specification/vault.md",
                    "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
                     | --- | --- | --- | --- | --- | --- | --- |\n\
                     | REQ-VAULT-1 | The vault shall refuse a changed line. | Q-115; [0019](../decisions/0019-the-vault-sealed-whole.md); CONTRIBUTING §7a | in force | security | critical | test: partition |\n",
                ),
                (
                    "docs/specification/sources.md",
                    concat!(
                        "# Sources\n\n| Source | Newest amendment | Status | Yields |\n",
                        "| --- | --- | --- | --- |\n",
                        $rows
                    ),
                ),
                (
                    "docs/decisions/0019-the-vault-sealed-whole.md",
                    "# 0019 -- The vault sealed whole\n\n**Date:** 2026-12-01 · **Status:** \
                     amended · **Amended by:** [0030](0030-a-later-vault.md)\n",
                ),
                ("docs/decisions/0030-a-later-vault.md", $later),
                (
                    "docs/QUESTIONS.md",
                    "## Settled\n\n| Q-115 | the vault at boot |\n| Q-116 | the vault's key; \
                     **Amended 2026-12-24:** sealed too |\n",
                ),
                ("docs/planning/decided.md", "## Round 14 -- answered 2026-10-18\n"),
                ("docs/planning/roadmap.md", "| M4.12 | the vault | 1 | 0 | x |\n"),
                (
                    "docs/desktop/rules.md",
                    "## 1. Apps\n\n- **R1.1** Every app is one crate.\n\n\
                     | Source | Status | Quality | Level | Verified by |\n| --- | --- | --- | --- | --- |\n\
                     | M4.12; decided.md \"Round 14\" | in force | maintainability | minor | analysis: the lint stage |\n",
                ),
                ("crates/atomos-vault/src/lib.rs", ""),
                ("crates/atomos-init/src/lib.rs", ""),
                ("crates/atomos-shell/src/lib.rs", ""),
            ],
            links: &[],
        }
    };
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "§7a.2",
    holds: "every source of the inventory is a record mapped to its requirements or to why it \
            yields none, its yields and its records' states as derived",
    class: Class::Positive,
    set: Set::Lint,
    // Every source of the inventory mapped against the pages: a finding
    // rests on the tree as a whole.
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: &[
        case!(
            "a source the repository does not hold",
            "| Q-999 | - | in force | none: a study |\n"
        ),
        case!(
            "a source of two records",
            "| Q-115 and M4.12 | - | in force | none: a study |\n"
        ),
        case!(
            "a source of no record",
            "| the owner | - | in force | none: process |\n"
        ),
        case!(
            "a source that is a path of code, no record",
            "| `crates/atomos-vault/src/lib.rs` | - | in force | none: code |\n"
        ),
        case!(
            "a source given twice",
            "| M4.12 | - | in force | R1.1 |\n| M4.12 | - | in force | R1.1 |\n"
        ),
        case!(
            "an amendment by a record not held",
            "| M4.12 | amended by [0031](../decisions/0031-none.md) | in force | R1.1 |\n"
        ),
        case!("a status of no form", "| M4.12 | - | open | R1.1 |\n"),
        case!(
            "a supersession by a record not held",
            "| M4.12 | - | superseded by Q-998 | R1.1 |\n"
        ),
        case!(
            "a supersession by a path of code, no record",
            "| M4.12 | - | superseded by `crates/atomos-vault/src/lib.rs` | R1.1 |\n"
        ),
        case!(
            "a yield of none without why",
            "| [0030](../decisions/0030-a-later-vault.md) | - | in force | none: |\n"
        ),
        case!(
            "a yield of a requirement whose Source does not name the row",
            "| M4.12 | - | in force | R1.1, REQ-VAULT-1 |\n"
        ),
        case!(
            "a yield of ids no requirement has",
            "| M4.12 | - | in force | R1.1, R9.9 |\n"
        ),
        case!(
            "a source whose yields leave out a requirement that names it",
            "| M4.12 | - | in force | none: a study |\n"
        ),
        case!(
            "a rule of CONTRIBUTING that yields a requirement naming its section alone",
            "| CONTRIBUTING §7a.1 | - | in force | REQ-VAULT-1 |\n"
        ),
        case!(
            "a decision's row whose status its header does not say",
            "| [0030](../decisions/0030-a-later-vault.md) | - | superseded by Q-115 | none: a study |\n"
        ),
        case!(
            "a decision's row whose amendment its header does not say",
            "| [0019](../decisions/0019-the-vault-sealed-whole.md) | - | in force | REQ-VAULT-1 |\n"
        ),
        case!(
            "a settled question's row whose status its row and the decisions do not say",
            "| Q-115 | - | in force | REQ-VAULT-1 |\n"
        ),
        case!(
            "a settled question's row whose amendment its row does not say",
            "| Q-116 | - | in force | none: the key's question |\n"
        ),
        case!(
            "a row of a decision whose header has since said it withdrawn",
            "| [0030](../decisions/0030-a-later-vault.md) | - | in force | none: a study |\n",
            WITHDRAWN
        ),
        case!("a row of three cells", "| M4.12 | - | R1.1 |\n"),
        case!(
            "a table of another header",
            "\n| Source | Status |\n| --- | --- |\n"
        ),
        Case {
            name: "a book with a README and no inventory",
            files: &[("docs/specification/README.md", super::pages::AREAS)],
            links: &[],
        },
        Case {
            name: "an inventory of no table",
            files: &[("docs/specification/sources.md", "# Sources\n")],
            links: &[],
        },
    ],
    passers: &[case!(
        "a source of each kind, each status, and each kind of yield, the book's every requirement \
         yielded by every row its Source names, and every record's state as its header and its \
         row say",
        concat!(
            "| [0019](../decisions/0019-the-vault-sealed-whole.md) | amended by [0030](../decisions/0030-a-later-vault.md) | in force | REQ-VAULT-1 |\n",
            "| Q-115 | - | superseded by [0030](../decisions/0030-a-later-vault.md) | REQ-VAULT-1 |\n",
            "| Q-116 | amended 2026-12-24 | in force | none: the key's question, settled by a row of the vault's page to come |\n",
            "| decided.md \"Round 14\" | amended 2026-12-20 | in force in part; superseded in part by Q-115 | R1.1 |\n",
            "| M4.12 | - | in force | R1.1 |\n",
            "| CONTRIBUTING §7a \"Kinds\" | - | in force | REQ-VAULT-1 |\n",
            "| [0030](../decisions/0030-a-later-vault.md) | - | in force | none: a study with no product outcome |\n",
            "| [CONTRIBUTING, the test strategy](../../CONTRIBUTING.md) | - | in force | none: the paragraph a section's rows name |\n",
            "\n## Cited standards\n\n| Standard | Edition | State | Checked |\n| --- | --- | --- | --- |\n",
            "| RFC 9846 | 2026-07 | current | 2026-12-30 |\n",
        )
    )],
};

#[cfg(test)]
mod tests {
    use super::{RULE, derived};
    use crate::specification::{Reference, Requirement};

    /// Verifies: REQ-CI-679. Technique: partition over how a Source names
    /// a paragraph of CONTRIBUTING -- a subsection's title in quotes, in
    /// brackets, bare after the section; the section alone with a row of
    /// its own, and without one; a subsection in quotes and its section
    /// alone beside it. Oracle: specification -- the row of the subsection
    /// the Source names, the longest title it holds after the section,
    /// else the section's own row, else the section's first.
    #[test]
    fn a_paragraph_of_contributing_is_yielded_by_the_row_its_source_names() {
        let section = |section: &str, title: Option<&str>| Reference::Section {
            section: section.to_owned(),
            title: title.map(str::to_owned),
        };
        let rows = [
            (10, section("§7a", None)),
            (11, section("§7a", Some("Kinds"))),
            (12, section("§7a", Some("Kinds of tests"))),
            (13, section("§10", Some("Three stages"))),
        ];
        let requirement = |id: &str, source: &str| Requirement {
            id: id.to_owned(),
            path: "docs/specification/ci.md".to_owned(),
            line: 1,
            quality: "functional.correctness".to_owned(),
            level: "major".to_owned(),
            in_force: true,
            carrier: None,
            source: source.to_owned(),
            techniques: Vec::new(),
        };
        let book = [
            requirement("REQ-CI-1", "CONTRIBUTING §7a (Kinds of tests)"),
            requirement("REQ-CI-2", "CONTRIBUTING §7a"),
            requirement("REQ-CI-3", "CONTRIBUTING §10 Three stages"),
            requirement("REQ-CI-4", "CONTRIBUTING §7a \"Kinds\""),
            requirement("REQ-CI-5", "CONTRIBUTING §10"),
            requirement(
                "REQ-CI-6",
                "CONTRIBUTING §7a \"Kinds of tests\"; CONTRIBUTING §7a",
            ),
        ];
        let yields = super::yielded(&rows, &book);
        let said: Vec<(usize, Vec<&str>)> = yields.into_iter().collect();
        assert_eq!(
            said,
            [
                (10, vec!["REQ-CI-2", "REQ-CI-6"]),
                (11, vec!["REQ-CI-4"]),
                (12, vec!["REQ-CI-1", "REQ-CI-6"]),
                (13, vec!["REQ-CI-3", "REQ-CI-5"])
            ]
        );
    }

    /// Verifies: REQ-CI-679. Technique: example -- a stale
    /// inventory of every derived cell wrong, derived; the derivation
    /// derived again. Oracle: specification -- each row's yields the
    /// requirements whose Source names it, a decision's and a settled
    /// question's state as its header and its row say, every written cell
    /// and other line as it was. Its golden is the inventory below, the
    /// passer's rows.
    #[test]
    fn a_stale_inventory_is_derived_cell_by_cell_and_a_derived_one_again_alike() {
        let case = RULE.passers.first().expect("the passer");
        let passer = case
            .files
            .iter()
            .find(|(path, _)| *path == super::SOURCES)
            .map(|(_, text)| *text)
            .expect("the passer's inventory");
        let mut tree = case.tree();
        tree.insert(
            super::SOURCES,
            concat!(
                "# Sources\n\n| Source | Newest amendment | Status | Yields |\n",
                "| --- | --- | --- | --- |\n",
                "| [0019](../decisions/0019-the-vault-sealed-whole.md) | - | superseded by Q-115 | none: |\n",
                "| Q-115 | amended 2026-01-01 | in force | REQ-VAULT-7 |\n",
                "| Q-116 | - | in force | none: the key's question, settled by a row of the vault's page to come |\n",
                "| decided.md \"Round 14\" | amended 2026-12-20 | in force in part; superseded in part by Q-115 | none: |\n",
                "| M4.12 | - | in force | R1.1, REQ-VAULT-1 |\n",
                "| CONTRIBUTING §7a \"Kinds\" | - | in force | none: process |\n",
                "| [0030](../decisions/0030-a-later-vault.md) | amended 2026-12-21 | proposed | none: a study with no product outcome |\n",
                "| [CONTRIBUTING, the test strategy](../../CONTRIBUTING.md) | - | in force | none: the paragraph a section's rows name |\n",
            ),
        );
        let fresh = derived(&tree).expect("derived");
        assert_eq!(
            fresh,
            passer
                .split("\n## Cited standards")
                .next()
                .unwrap_or_default()
        );
        tree.insert(super::SOURCES, fresh.clone());
        assert_eq!(derived(&tree).expect("derived again"), fresh);
        assert_eq!(derived(&crate::Tree::new()), None);
    }
}
