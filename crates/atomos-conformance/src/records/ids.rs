// SPDX-License-Identifier: Apache-2.0

//! One id, one row: an index's id names one row.
//!
//! A row's id is what the dashboard and every reference name it by: a
//! roadmap row's `M<n>.<m>`, an answer's `Q-<n>`, a decision's and a
//! measurement's number in its index -- each the first cell of its table
//! row. Two rows with one id are two things under one name, and one of
//! them goes missing wherever the id is followed; a fold that keeps both
//! sides' rows makes them. The roadmap's table of what was dropped or
//! changed names an id again on purpose, so its milestones are read up to
//! that table's heading. An index that is not there, or is no UTF-8, is a
//! finding of its own, as every document of the records' rule is, never
//! "no id twice".

use std::collections::BTreeMap;

use super::{PARAGRAPH, document};
use crate::{Finding, Tree};

/// An index: its path, the heading its ids are read up to, and what an id
/// of it looks like.
struct Index {
    path: &'static str,
    until: Option<&'static str>,
    id: fn(&str) -> bool,
}

/// The indices, by their paths.
const INDICES: [Index; 4] = [
    Index {
        path: "docs/QUESTIONS.md",
        until: None,
        id: is_question,
    },
    Index {
        path: "docs/decisions/README.md",
        until: None,
        id: is_numbered,
    },
    Index {
        path: "docs/measurements/README.md",
        until: None,
        id: is_numbered,
    },
    ROADMAP_INDEX,
];

/// The roadmap's index: its milestones' rows, up to the table of what was
/// dropped or changed, which names ids again.
const ROADMAP_INDEX: Index = Index {
    path: ROADMAP,
    until: Some("## Dropped or changed"),
    id: is_roadmap_row,
};

/// `Q-<n>`.
fn is_question(cell: &str) -> bool {
    cell.strip_prefix("Q-").is_some_and(digits)
}

/// `[<nnnn>](...)`, a link to a numbered record.
fn is_numbered(cell: &str) -> bool {
    cell.strip_prefix('[')
        .and_then(|rest| rest.split_once("]("))
        .is_some_and(|(number, _)| number.len() == 4 && digits(number))
}

/// `M<n>.<m>`.
fn is_roadmap_row(cell: &str) -> bool {
    cell.strip_prefix('M')
        .and_then(|rest| rest.split_once('.'))
        .is_some_and(|(milestone, row)| digits(milestone) && digits(row))
}

/// Whether `text` is one or more ASCII digits.
fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// The id a row of `index` begins with, where the line is such a row: the
/// first cell, a numbered record's by its number.
fn id_of(index: &Index, line: &str) -> Option<String> {
    let cell = line.strip_prefix('|')?.split('|').next()?.trim();
    if !(index.id)(cell) {
        return None;
    }
    Some(
        cell.strip_prefix('[')
            .and_then(|rest| rest.split_once(']'))
            .map_or(cell, |(number, _)| number)
            .to_owned(),
    )
}

/// The roadmap's path.
pub(crate) const ROADMAP: &str = "docs/planning/roadmap.md";

/// The ids of the roadmap's rows in `text`, its milestones' alone: read up
/// to the table of what was dropped or changed, which names ids again.
pub(crate) fn roadmap_rows(text: &str) -> std::collections::BTreeSet<String> {
    let index = &ROADMAP_INDEX;
    text.lines()
        .take_while(|line| !index.until.is_some_and(|until| line.starts_with(until)))
        .filter_map(|line| id_of(index, line))
        .collect()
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
        let mut seen: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (number, line) in text.lines().enumerate() {
            if index.until.is_some_and(|until| line.starts_with(until)) {
                break;
            }
            if let Some(id) = id_of(index, line) {
                seen.entry(id).or_default().push(number + 1);
            }
        }
        for (id, lines) in seen {
            let said: Vec<String> = lines.iter().map(ToString::to_string).collect();
            for line in lines.iter().skip(1) {
                findings.push(Finding {
                    path: path.to_owned(),
                    line: *line,
                    column: 1,
                    rule: PARAGRAPH,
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
    findings
}

#[cfg(test)]
mod tests {
    use super::{INDICES, check, id_of, is_numbered, is_question, is_roadmap_row};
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
                 (\u{a7}8 records)"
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

    #[test]
    fn an_id_is_read_from_the_first_cell_of_its_row() {
        assert!(is_question("Q-12") && !is_question("Q-") && !is_question("Q-1a"));
        assert!(
            is_numbered("[0001](0001-a.md)") && !is_numbered("[01](x)") && !is_numbered("0001")
        );
        assert!(is_roadmap_row("M0.117") && !is_roadmap_row("M0") && !is_roadmap_row("M.1"));
        assert_eq!(
            id_of(&INDICES[1], "| [0042](0042-x.md) | y |"),
            Some("0042".to_owned())
        );
        assert_eq!(id_of(&INDICES[0], "| Q-3 | y |"), Some("Q-3".to_owned()));
        assert_eq!(id_of(&INDICES[0], "Q-3 in prose"), None);
        assert_eq!(id_of(&INDICES[3], "| Row | What |"), None);
    }
}
