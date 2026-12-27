// SPDX-License-Identifier: Apache-2.0

//! One id, one row: an index's id names one row.
//!
//! A row's id is what the dashboard and every reference name it by: a
//! roadmap row's `M<n>.<m>`, an answer's `Q-<n>`, a decision's and a
//! measurement's number in its index -- each the first cell of its table
//! row. Two rows with one id are two things under one name, and one of
//! them goes missing wherever the id is followed; a fold that keeps both
//! sides' rows makes them. The roadmap's rows are read as every rule reads
//! them ([`atomos_roadmap`]), and its milestones' alone are counted: its
//! table of what was dropped or changed names an id again on purpose. An
//! index that is not there, or is no UTF-8, is a finding of its own, as
//! every document of the records' rule is, never "no id twice".
//!
//! A milestone of the roadmap is one section in the same way: its heading
//! stands once, and its rows are the one table under it, so that a row is
//! found where its number says. A heading of a milestone written again is
//! found at the later one, by its line.

use std::collections::BTreeMap;

use super::{ID, document};
use crate::{Finding, Tree};

/// An index: its path, and how its rows' ids are read.
struct Index {
    /// Its path in the repository.
    path: &'static str,
    /// The id of each of its rows in `text`, with the row's line from one.
    ids: fn(&str) -> Vec<(&str, usize)>,
}

/// The indices, by their paths.
const INDICES: [Index; 4] = [
    Index {
        path: "docs/QUESTIONS.md",
        ids: questions,
    },
    Index {
        path: "docs/decisions/README.md",
        ids: record_numbers,
    },
    Index {
        path: "docs/measurements/README.md",
        ids: record_numbers,
    },
    Index {
        path: atomos_roadmap::PATH,
        ids: milestones,
    },
];

/// The questions' ids in `text`, each with its line.
fn questions(text: &str) -> Vec<(&str, usize)> {
    first_cells(text, question)
}

/// The numbered records' ids in `text` -- each a decision's or a
/// measurement's number -- each with its line.
fn record_numbers(text: &str) -> Vec<(&str, usize)> {
    first_cells(text, record)
}

/// The ids of the roadmap's milestones' rows in `text`, each with its line.
fn milestones(text: &str) -> Vec<(&str, usize)> {
    atomos_roadmap::rows(text)
        .into_iter()
        .filter(|row| row.part == atomos_roadmap::Part::Milestones)
        .map(|row| (row.id, row.line))
        .collect()
}

/// The id each line of `text` that is a table's row begins with, as `id`
/// reads it from the row's first cell, with the line from one.
fn first_cells<'t>(text: &'t str, id: fn(&'t str) -> Option<&'t str>) -> Vec<(&'t str, usize)> {
    text.lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let cell = line.strip_prefix('|')?.split('|').next()?.trim();
            id(cell).map(|id| (id, index + 1))
        })
        .collect()
}

/// The question's id `cell` is, `Q-<n>`.
fn question(cell: &str) -> Option<&str> {
    cell.strip_prefix("Q-").is_some_and(digits).then_some(cell)
}

/// The number of the record `cell` links to, `[<nnnn>](...)`.
fn record(cell: &str) -> Option<&str> {
    let (number, _) = cell.strip_prefix('[')?.split_once("](")?;
    (number.len() == 4 && digits(number)).then_some(number)
}

/// Whether `text` is one or more ASCII digits.
fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Every row of an index whose id an earlier row has, and every index
/// that cannot be read.
pub(super) fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for index in &INDICES {
        let path = index.path;
        let text = match document(tree, path) {
            Ok(text) => text,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        for (id, lines) in lines_of((index.ids)(text)) {
            let said: Vec<String> = lines.iter().map(ToString::to_string).collect();
            for line in lines.iter().skip(1) {
                findings.push(Finding {
                    path: path.to_owned(),
                    line: *line,
                    column: 1,
                    rule: ID,
                    message: format!(
                        "{id} is the id of {} rows, lines {}: give the newer row the next free id \
                         (claim-number.sh), and name it so wherever it is referred to",
                        lines.len(),
                        said.join(", ")
                    ),
                });
            }
        }
    }
    if let Ok(text) = document(tree, atomos_roadmap::PATH) {
        findings.extend(headings_again(text));
    }
    findings
}

/// The lines each id of `entries` stands on, in their order, by the id.
fn lines_of(entries: Vec<(&str, usize)>) -> BTreeMap<&str, Vec<usize>> {
    let mut lines: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (id, line) in entries {
        lines.entry(id).or_default().push(line);
    }
    lines
}

/// Every heading of a milestone of the roadmap `text` that a heading of the
/// same milestone stands before: a milestone is one section, its rows one
/// table under its one heading.
fn headings_again(text: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (milestone, lines) in lines_of(atomos_roadmap::milestone_headings(text)) {
        let said: Vec<String> = lines.iter().map(ToString::to_string).collect();
        for line in lines.iter().skip(1) {
            findings.push(Finding {
                path: atomos_roadmap::PATH.to_owned(),
                line: *line,
                column: 1,
                rule: ID,
                message: format!(
                    "the milestone {milestone} has {} headings, lines {}: a milestone is one \
                     section -- move the later section's rows into the first one's table by \
                     their numbers, and drop the later heading",
                    lines.len(),
                    said.join(", ")
                ),
            });
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::{INDICES, check, question, record};
    use crate::Tree;

    /// The four indices, each with ids once.
    const LEVEL: [(&str, &str); 4] = [
        (
            "docs/QUESTIONS.md",
            "| Q-1 | a |\n| Q-2 | Q-1 again in prose |\n",
        ),
        (
            "docs/decisions/README.md",
            "| [0001](0001-a.md) | a |\n| [0002](0002-b.md) | see [0001](0001-a.md) |\n",
        ),
        ("docs/measurements/README.md", "| Document | Question |\n"),
        (
            "docs/planning/roadmap.md",
            "| Row | What |\n| --- | --- |\n| M0.1 | a |\n| M0.2 | b |\n\
             ## Dropped or changed\n| M0.1 | dropped |\n",
        ),
    ];

    /// The findings of `check` over the level indices with `path` written
    /// as `text`, each as `path:line:column: message`.
    fn said(path: &str, text: &str) -> Vec<String> {
        let mut tree = Tree::new();
        for (level, level_text) in LEVEL {
            tree.insert(level, if level == path { text } else { level_text });
        }
        tree.insert(path, text);
        check(&tree).iter().map(ToString::to_string).collect()
    }

    /// Technique: equivalence partitioning by index -- each of the four
    /// with one id on two rows, and all four with ids once, a roadmap row
    /// named again in the table of what changed and a file whose name
    /// begins with an index's beside them. Oracle: §8, one id names one
    /// row; the row named twice is the later one, by its line.
    #[test]
    fn an_id_on_two_rows_of_any_index_is_found_at_the_later_row() {
        assert_eq!(
            said(
                "docs/QUESTIONS.md",
                "| Q-1 | a |\n| Q-2 | b |\n| Q-1 | c |\n"
            ),
            [
                "docs/QUESTIONS.md:3:1: Q-1 is the id of 2 rows, lines 1, 3: give the newer row \
                 the next free id (claim-number.sh), and name it so wherever it is referred to \
                 (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
        assert_eq!(
            said(
                "docs/decisions/README.md",
                "| [0251](0251-a.md) | a |\n| [0251](0251-b.md) | b |\n"
            )
            .len(),
            1
        );
        assert_eq!(
            said(
                "docs/measurements/README.md",
                "| [0007](0007-a.md) | a |\n| [0007](0007-b.md) | b |\n"
            )
            .len(),
            1
        );
        assert_eq!(
            said(
                "docs/planning/roadmap.md",
                "| M0.1 | a |\n| M0.1 | b |\n## Dropped or changed\n"
            )
            .len(),
            1
        );
        assert_eq!(
            said("docs/QUESTIONS.md.orig", "| Q-1 | a |\n| Q-1 | a |\n"),
            Vec::<String>::new()
        );
    }

    /// Verifies: C-RECORDS-1. Technique: partition of the roadmap's
    /// headings -- a milestone's heading once and again, a heading of
    /// level three with its number, another milestone's, and one beneath
    /// the table of what was dropped or changed. Oracle: §8, a milestone is
    /// one section; the heading written again is the later one, by its
    /// line.
    #[test]
    fn a_milestone_s_heading_written_again_is_found_at_the_later_one() {
        assert_eq!(
            said(
                "docs/planning/roadmap.md",
                "## M0 -- Foundation\n| M0.1 | a |\n### M0 -- a part\n## M1 -- After\n\
                 ## M0 -- Foundation\n| M0.2 | b |\n## Dropped or changed\n## M1 -- After\n"
            ),
            [
                "docs/planning/roadmap.md:5:1: the milestone M0 has 2 headings, lines 1, 5: a \
                 milestone is one section -- move the later section's rows into the first one's \
                 table by their numbers, and drop the later heading (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
    }

    /// Technique: partition of an index's bytes -- not there, no UTF-8,
    /// text. Oracle: §10, a place a check reads that is not there fails
    /// the check; the brief of the records' reconciliation, "fail, not
    /// skip, an unreadable file".
    #[test]
    fn an_index_not_there_or_no_utf_8_is_a_finding_of_its_own() {
        let mut tree = Tree::new();
        tree.insert("docs/QUESTIONS.md", vec![0xff]);
        tree.insert("docs/decisions/README.md", "| [0001](0001-a.md) | a |\n");
        tree.insert("docs/planning/roadmap.md", "| M0.1 | a |\n");
        let said: Vec<String> = check(&tree)
            .iter()
            .map(|finding| format!("{}:{}: {}", finding.path, finding.line, finding.message))
            .collect();
        assert_eq!(
            said,
            [
                "docs/QUESTIONS.md:0: is no UTF-8 (invalid utf-8 sequence of 1 bytes from index \
                 0), and the records' rule reads it as text",
                "docs/measurements/README.md:0: is not there, and the records' rule reads it: a \
                 record moved is a rule moved with it (§10)",
            ]
        );
    }

    /// Verifies: C-RECORDS-1. Technique: partition. Oracle: specification.
    ///
    /// A first cell by index -- an id of the index's form, a cell of
    /// another form, prose, a table's head, and the roadmap's two parts --
    /// against §8: an index's id is the first cell of its row, the
    /// roadmap's milestones' alone.
    #[test]
    fn an_id_is_read_from_the_first_cell_of_its_row() {
        assert_eq!(question("Q-12"), Some("Q-12"));
        assert_eq!((question("Q-"), question("Q-1a")), (None, None));
        assert_eq!(record("[0001](0001-a.md)"), Some("0001"));
        assert_eq!((record("[01](x)"), record("0001")), (None, None));
        assert_eq!(
            (INDICES[0].ids)("| Q-3 | y |\nQ-4 in prose\n| Q-5 |\n"),
            [("Q-3", 1), ("Q-5", 3)]
        );
        assert_eq!(
            (INDICES[1].ids)("| Document | Decision |\n| [0042](0042-x.md) | y |\n"),
            [("0042", 2)]
        );
        assert_eq!(
            (INDICES[3].ids)(
                "| Row | What |\n| M0.117 | a |\n## Dropped or changed\n| M0.117 | dropped |\n"
            ),
            [("M0.117", 2)]
        );
    }
}
