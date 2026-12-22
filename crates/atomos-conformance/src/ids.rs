// SPDX-License-Identifier: Apache-2.0

//! §8: an index's id names one row.
//!
//! A row's id is what the dashboard and every reference name it by: a
//! roadmap row's `M<n>.<m>`, an answer's `Q-<n>`, a decision's and a
//! measurement's number in its index -- each the first cell of its table
//! row. Two rows with one id are two things under one name, and one of
//! them goes missing wherever the id is followed; a fold that keeps both
//! sides' rows makes them. The roadmap's table of what was dropped or
//! changed names an id again on purpose, so its milestones are read up to
//! that table's heading.

use std::collections::BTreeMap;

use crate::{Case, Class, Finding, Rule, Sources};

/// The paragraph.
const PARAGRAPH: &str = "§8";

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
    Index {
        path: "docs/planning/roadmap.md",
        until: Some("## Dropped or changed"),
        id: is_roadmap_row,
    },
];

/// Every index's path.
const PLACES: &[&str] = &[
    "docs/QUESTIONS.md",
    "docs/decisions/README.md",
    "docs/measurements/README.md",
    "docs/planning/roadmap.md",
];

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

/// Every row of an index whose id an earlier row has.
fn check(sources: &Sources<'_>) -> Vec<Finding> {
    let tree = sources.tree();
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        let Some(index) = INDICES.iter().find(|index| index.path == path) else {
            continue;
        };
        let text = String::from_utf8_lossy(bytes);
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

/// The rule.
pub(crate) const RULE: Rule = Rule {
    paragraph: PARAGRAPH,
    holds: "every id of an index names one row",
    // It says what an index is: each id the first cell of one row.
    class: Class::Positive,
    places: PLACES,
    reads_rust: |_, _| false,
    check,
    breakers: &[
        Case {
            name: "one question's id on two rows",
            files: &[(
                "docs/QUESTIONS.md",
                "| Q-1 | a |\n| Q-2 | b |\n| Q-1 | c |\n",
            )],
            links: &[],
        },
        Case {
            name: "one decision's number on two rows",
            files: &[(
                "docs/decisions/README.md",
                "| [0251](0251-a.md) | a |\n| [0251](0251-b.md) | b |\n",
            )],
            links: &[],
        },
        Case {
            name: "one measurement's number on two rows",
            files: &[(
                "docs/measurements/README.md",
                "| [0007](0007-a.md) | a |\n| [0007](0007-b.md) | b |\n",
            )],
            links: &[],
        },
        Case {
            name: "one roadmap row's id twice above the table of what changed",
            files: &[(
                "docs/planning/roadmap.md",
                "| M0.1 | a |\n| M0.1 | b |\n## Dropped or changed\n",
            )],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "ids once each, and a roadmap row named again in the table of what changed",
        files: &[
            (
                "docs/planning/roadmap.md",
                "| Row | What |\n| --- | --- |\n| M0.1 | a |\n| M0.2 | b |\n## Dropped or changed\n| M0.1 | dropped |\n",
            ),
            (
                "docs/QUESTIONS.md",
                "| Q-1 | a |\n| Q-2 | Q-1 again in prose |\n",
            ),
            (
                "docs/decisions/README.md",
                "| [0001](0001-a.md) | a |\n| [0002](0002-b.md) | see [0001](0001-a.md) |\n",
            ),
            ("docs/measurements/README.md", "| Document | Question |\n"),
            // A file whose name begins with an index's is no index.
            ("docs/QUESTIONS.md.orig", "| Q-1 | a |\n| Q-1 | a |\n"),
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use super::{INDICES, PLACES, id_of, is_numbered, is_question, is_roadmap_row};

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
        let paths: Vec<&str> = INDICES.iter().map(|index| index.path).collect();
        assert_eq!(paths, PLACES);
    }
}
