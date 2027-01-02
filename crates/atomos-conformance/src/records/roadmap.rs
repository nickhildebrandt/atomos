// SPDX-License-Identifier: Apache-2.0

//! The roadmap's pages are level with one another: one id, one row, found
//! where its number says; one page a milestone, opened by its one heading;
//! a ledger of the shares done that names rows the pages hold; and a row
//! that says its item and at most one dated line of state.
//!
//! The roadmap is a directory ([`atomos_roadmap::DIRECTORY`]): a page each
//! milestone, `M<n>.md`, its table of what was dropped or changed and its
//! ledger of the shares done, read as every rule reads them
//! ([`atomos_roadmap::Roadmap`]). The milestones' rows are an index -- the
//! dashboard and every reference name a row by its id -- so two rows of one
//! id are two things under one name, and a row in another milestone's page
//! is not found where its number says. A page opens with its milestone's
//! heading, once. The ledger is written by the commits that land the work
//! (the commit stage holds each commit's ledger to its statements): each of
//! its lines names a row of the pages with a share from 1 to 100 per cent,
//! once, in the order of the rows' numbers, a row with none done having no
//! line. A row is its item and at most one dated line of state -- its mark,
//! or `**State <YYYY-MM-DD>:**` and what stands ([`atomos_roadmap::dated_marks`])
//! -- within [`BOUND`] bytes: its history stays in Git and in the decision
//! records it cites, so that no row grows into a diary again (study
//! qualityconcept A7; the roadmap split of 2026-12-31). A page that is no
//! UTF-8, and a directory without a milestone's page, its table or its
//! ledger, are findings of their own.

use std::collections::BTreeMap;

use atomos_roadmap::done::{self, order};
use atomos_roadmap::{
    DIRECTORY, DONE, DROPPED_OR_CHANGED, INDEX, MilestonePage, Part, Roadmap, milestone_of,
};

use super::{ID, document};
use crate::{Finding, Tree};

/// The most bytes a milestone's row holds, its line whole. Measured once
/// the history left the rows (2026-12-31): of 3,193 rows the median held
/// 903 bytes, the 90th percentile 2,672, the 99th 4,532 and the longest,
/// M7.6 with its ten numbered parts, 8,791 -- so that every row of today
/// holds its item and one dated line of state within it, and no diary
/// grows back.
pub(super) const BOUND: usize = 9_000;

/// The columns of a milestone's row: its id, its item, its Days and its
/// Source.
const COLUMNS: usize = 4;

/// A finding of this rule at `line` of `path`, its first column.
fn at(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: usize::from(line > 0),
        rule: ID,
        message,
    }
}

/// Every place where the roadmap of `tree` is not level.
pub(super) fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for path in [INDEX, DROPPED_OR_CHANGED, DONE] {
        if let Err(unread) = document(tree, path) {
            findings.push(unread);
        }
    }
    for (path, _) in tree.under(&[DIRECTORY]) {
        if milestone_of(path).is_some()
            && let Err(unread) = document(tree, path)
        {
            findings.push(unread);
        }
    }
    let roadmap = crate::roadmap::pages(tree);
    if roadmap.pages().is_empty() {
        findings.push(at(
            DIRECTORY,
            0,
            "holds no milestone's page, and the records' rule reads the roadmap's rows from \
             them: a page `M<n>.md` a milestone, its rows its one table"
                .to_owned(),
        ));
    }
    findings.extend(rows_once_in_their_pages(&roadmap));
    findings.extend(headings(&roadmap));
    findings.extend(ledger(&roadmap));
    findings.extend(rows_bounded(&roadmap));
    findings
}

/// Every row of the milestones whose id an earlier row has, and every row
/// standing in another milestone's page.
fn rows_once_in_their_pages(roadmap: &Roadmap<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut places: BTreeMap<&str, Vec<(&str, usize)>> = BTreeMap::new();
    for row in roadmap.rows() {
        if row.part != Part::Milestones {
            continue;
        }
        places.entry(row.id).or_default().push((row.path, row.line));
        let milestone = row.id.split('.').next().unwrap_or(row.id);
        if milestone_of(row.path) != Some(milestone) {
            findings.push(at(
                row.path,
                row.line,
                format!(
                    "{} stands in another milestone's page: a row is found where its number \
                     says -- move it into {DIRECTORY}{milestone}.md's table",
                    row.id
                ),
            ));
        }
    }
    for (id, rows) in places {
        let said: Vec<String> = rows
            .iter()
            .map(|(path, line)| format!("{path}:{line}"))
            .collect();
        for (path, line) in rows.iter().skip(1) {
            findings.push(at(
                path,
                *line,
                format!(
                    "{id} is the id of {} rows, {}: give the newer row the next free id \
                     (claim-number.sh), and name it so wherever it is referred to",
                    rows.len(),
                    said.join(", ")
                ),
            ));
        }
    }
    findings
}

/// Every milestone's page that does not open with its own milestone's one
/// heading.
fn headings(roadmap: &Roadmap<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for &MilestonePage { milestone, page } in roadmap.pages() {
        let headings: Vec<_> = roadmap
            .headings()
            .into_iter()
            .filter(|heading| heading.path == page.path)
            .collect();
        match headings.first() {
            None => findings.push(at(
                page.path,
                0,
                format!(
                    "opens with no heading of its milestone: write `# {milestone} -- <its \
                     title>` as its first heading"
                ),
            )),
            Some(first) if first.milestone != milestone => findings.push(at(
                page.path,
                first.line,
                format!(
                    "is {milestone}'s page, and its heading names {}: a page is its own \
                     milestone's, `# {milestone} -- <its title>`",
                    first.milestone
                ),
            )),
            Some(_) => {}
        }
        for again in headings.iter().skip(1) {
            findings.push(at(
                page.path,
                again.line,
                format!(
                    "a second heading of a milestone, {}, in {milestone}'s page: a milestone is \
                     one page, its rows the one table under its one heading -- move the rows \
                     into their milestones' pages by their numbers, and drop the heading",
                    again.milestone
                ),
            ));
        }
    }
    findings
}

/// Every line of the ledger that is no entry, names no row of the pages,
/// says no share above nought, names a row again or stands out of the
/// rows' order.
fn ledger(roadmap: &Roadmap<'_>) -> Vec<Finding> {
    let Some(page) = roadmap.ledger() else {
        return Vec::new();
    };
    let rows = roadmap.milestones();
    let mut findings = Vec::new();
    let mut previous: Option<&str> = None;
    let mut seen = BTreeMap::new();
    for entry in done::entries(page.text) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(refused) => {
                findings.push(at(
                    DONE,
                    refused.line,
                    format!(
                        "is no line of the ledger ({}): a line is a row's id and its share, a \
                         tab between",
                        refused.misfit
                    ),
                ));
                continue;
            }
        };
        let wrong = if !rows.contains_key(entry.row) {
            Some(format!(
                "names {}, no row of the milestones' pages: the ledger names the rows the \
                 landings moved",
                entry.row
            ))
        } else if let Some(first) = seen.get(entry.row) {
            Some(format!(
                "names {} again, first on line {first}: a row has one share, one line",
                entry.row
            ))
        } else {
            match entry.share() {
                None | Some(0) => Some(format!(
                    "says {} for {}, no share above nought in per cent: a share is a whole \
                     number from 1 to 100, and a row with none done has no line",
                    entry.written, entry.row
                )),
                Some(_) => previous
                    .filter(|before| order(before, entry.row).is_ge())
                    .map(|before| {
                        format!(
                            "names {} after {before}: the ledger's lines stand in the order of \
                             the rows' numbers, as the landings write them",
                            entry.row
                        )
                    }),
            }
        };
        // A line found wrong is no line the others are judged against: the
        // order and the first naming are the right lines'.
        if let Some(wrong) = wrong {
            findings.push(at(DONE, entry.line, wrong));
        } else {
            seen.insert(entry.row, entry.line);
            previous = Some(entry.row);
        }
    }
    findings
}

/// Every milestone's row that says more than its item and one dated line
/// of state, holds more columns than a row's four -- a share done written
/// in a column of its own among them -- or more than [`BOUND`] bytes.
fn rows_bounded(roadmap: &Roadmap<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for row in roadmap.rows() {
        if row.part != Part::Milestones {
            continue;
        }
        let marks = atomos_roadmap::dated_marks(row.text);
        if marks > 1 {
            findings.push(at(
                row.path,
                row.line,
                format!(
                    "{} holds {marks} dated marks in bold: a row says its item and at most one \
                     dated line of state, its mark or `**State <YYYY-MM-DD>:**` -- its history \
                     stays in Git and in the records it cites",
                    row.id
                ),
            ));
        }
        let columns = atomos_roadmap::columns(row.text);
        if columns > COLUMNS {
            findings.push(at(
                row.path,
                row.line,
                format!(
                    "{} holds {columns} columns, more than a row's {COLUMNS}, `| ID | Item | Days \
                     | Source |`: a share done is the landing's statement, in {DONE} \
                     (CONTRIBUTING \u{a7}9), never a column of the row -- drop the column, and \
                     say the share in the block's report; a bar in an item is written `\\|`",
                    row.id
                ),
            ));
        }
        if row.text.len() > BOUND {
            findings.push(at(
                row.path,
                row.line,
                format!(
                    "{} holds {} bytes, more than a row's {BOUND}: a row is its item and one \
                     dated line of state -- what it says beyond that is history, Git's, or \
                     scope for a row of its own",
                    row.id,
                    row.text.len()
                ),
            ));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::{BOUND, check};
    use crate::Tree;

    /// The pages of a level roadmap: two milestones' pages, the opening
    /// page, the table and the ledger.
    const LEVEL: [(&str, &str); 5] = [
        (
            "docs/planning/roadmap/M0.md",
            "# M0 -- Foundation\n\n| ID | Item | Days | Source |\n| --- | --- | --- | --- |\n\
             | M0.1 | a **State 2026-12-24:** built | 1 | x |\n| M0.2 | b | 1 | x |\n",
        ),
        (
            "docs/planning/roadmap/M1.md",
            "# M1 -- After\n\n| M1.1 | gone **Dropped 2026-12-20**: why | 0 | x |\n",
        ),
        ("docs/planning/roadmap/README.md", "# Roadmap\n"),
        (
            "docs/planning/roadmap/dropped-or-changed.md",
            "# Dropped or changed\n| M0.2 | merged into M0.1 | why |\n",
        ),
        (
            "docs/planning/roadmap/done.tsv",
            "# Shares.\nM0.1\t90\nM0.2\t5\n",
        ),
    ];

    /// The findings over the level roadmap with `path` written as `text`
    /// (none: taken out), each as `path:line:column: message`.
    fn said(path: &str, text: Option<&str>) -> Vec<String> {
        let mut tree = Tree::new();
        for (level, level_text) in LEVEL {
            if level != path {
                tree.insert(level, level_text);
            }
        }
        if let Some(text) = text {
            tree.insert(path, text);
        }
        check(&tree).iter().map(ToString::to_string).collect()
    }

    /// Verifies: C-RECORDS-1. Technique: partition. Oracle: specification
    /// -- §8, one id a row, in its milestone's page.
    ///
    /// A level roadmap; a row written twice in one page and once more in
    /// another milestone's page, each later one found by its page and line
    /// and the one out of its page found as such; the table of what was
    /// dropped or changed naming a row again, which is no second row.
    #[test]
    fn a_row_stands_once_in_its_milestone_s_page() {
        assert_eq!(said("", None), Vec::<String>::new());
        assert_eq!(
            said(
                "docs/planning/roadmap/M1.md",
                Some(
                    "# M1 -- After\n| M1.1 | a | 1 | x |\n| M1.1 | b | 1 | x |\n| M0.2 | c | 1 | x |\n"
                )
            ),
            [
                "docs/planning/roadmap/M1.md:4:1: M0.2 stands in another milestone's page: a row \
                 is found where its number says -- move it into docs/planning/roadmap/M0.md's \
                 table (C-RECORDS-1, \u{a7}8 records)",
                "docs/planning/roadmap/M1.md:4:1: M0.2 is the id of 2 rows, \
                 docs/planning/roadmap/M0.md:6, docs/planning/roadmap/M1.md:4: give the newer \
                 row the next free id (claim-number.sh), and name it so wherever it is referred \
                 to (C-RECORDS-1, \u{a7}8 records)",
                "docs/planning/roadmap/M1.md:3:1: M1.1 is the id of 2 rows, \
                 docs/planning/roadmap/M1.md:2, docs/planning/roadmap/M1.md:3: give the newer \
                 row the next free id (claim-number.sh), and name it so wherever it is referred \
                 to (C-RECORDS-1, \u{a7}8 records)",
            ]
        );
    }

    /// Verifies: C-RECORDS-1. Technique: partition. Oracle: specification
    /// -- a page opens with its own milestone's one heading.
    ///
    /// A page without a heading, one whose heading names another
    /// milestone, and one with a second heading.
    #[test]
    fn a_page_opens_with_its_milestone_s_one_heading() {
        let path = "docs/planning/roadmap/M1.md";
        assert_eq!(
            said(path, Some("| M1.1 | a | 1 | x |\n")),
            [
                "docs/planning/roadmap/M1.md:0:0: opens with no heading of its milestone: write \
                 `# M1 -- <its title>` as its first heading (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
        assert_eq!(
            said(path, Some("# M2 -- Other\n| M1.1 | a | 1 | x |\n")),
            [
                "docs/planning/roadmap/M1.md:1:1: is M1's page, and its heading names M2: a page \
                 is its own milestone's, `# M1 -- <its title>` (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
        assert_eq!(
            said(
                path,
                Some("# M1 -- After\n| M1.1 | a | 1 | x |\n# M1 -- After\n")
            ),
            [
                "docs/planning/roadmap/M1.md:3:1: a second heading of a milestone, M1, in M1's \
                 page: a milestone is one page, its rows the one table under its one heading -- \
                 move the rows into their milestones' pages by their numbers, and drop the \
                 heading (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
    }

    /// Verifies: C-RECORDS-1. Technique: partition. Oracle: specification
    /// -- the ledger names rows of the pages, each once with a share from
    /// 1 to 100, in the rows' order.
    ///
    /// Each way a line of the ledger is wrong: no tab, a row no page
    /// holds, a row named again, a share of nought, one that is no share,
    /// a row out of order; and the ledger, the table and the opening page
    /// gone, each said where it belongs.
    #[test]
    fn the_ledger_names_the_pages_rows_once_with_a_share_in_their_order() {
        let ledger = "docs/planning/roadmap/done.tsv";
        let wrong = said(
            ledger,
            Some("M0.1 90\nM9.9\t5\nM0.1\t90\nM0.1\t40\nM0.2\t0\nM1.1\tsoon\nM0.2\t5\nM0.1\t9\n"),
        );
        let expected = [
            "docs/planning/roadmap/done.tsv:1:1: is no line of the ledger (",
            "docs/planning/roadmap/done.tsv:2:1: names M9.9, no row of the milestones' pages",
            "docs/planning/roadmap/done.tsv:4:1: names M0.1 again, first on line 3",
            "docs/planning/roadmap/done.tsv:5:1: says 0 for M0.2, no share above nought",
            "docs/planning/roadmap/done.tsv:6:1: says soon for M1.1, no share above nought",
            "docs/planning/roadmap/done.tsv:8:1: names M0.1 again, first on line 3",
        ];
        assert_eq!(wrong.len(), expected.len(), "{wrong:#?}");
        for (finding, expected) in wrong.iter().zip(expected) {
            assert!(finding.starts_with(expected), "{finding}");
        }
        assert_eq!(
            said(ledger, Some("M0.2\t5\nM0.1\t90\n")),
            [
                "docs/planning/roadmap/done.tsv:2:1: names M0.1 after M0.2: the ledger's lines \
                 stand in the order of the rows' numbers, as the landings write them \
                 (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
        for gone in [
            ledger,
            "docs/planning/roadmap/dropped-or-changed.md",
            "docs/planning/roadmap/README.md",
        ] {
            assert_eq!(
                said(gone, None),
                [format!(
                    "{gone}:0:0: is not there, and the records' rule reads it: a record moved is \
                     a rule moved with it (\u{a7}10) (C-RECORDS-1, \u{a7}8 records)"
                )]
            );
        }
    }

    /// Verifies: C-RECORDS-1. Technique: partition, boundary. Oracle:
    /// specification -- a row says its item and at most one dated line of
    /// state, within the bound (roadmapsplit's addendum, item 5).
    ///
    /// A row with a second dated paragraph; a row at the bound and one byte
    /// past it; a row of the table of what was dropped or changed, which
    /// is no milestone's row, past both.
    #[test]
    fn a_row_says_one_dated_line_within_the_bound() {
        let path = "docs/planning/roadmap/M1.md";
        assert_eq!(
            said(
                path,
                Some(
                    "# M1 -- After\n| M1.1 | an item **Amended 2026-12-20** (Q-1): more \
                     **State 2026-12-24:** built | 1 | x |\n"
                )
            ),
            [
                "docs/planning/roadmap/M1.md:2:1: M1.1 holds 2 dated marks in bold: a row says \
                 its item and at most one dated line of state, its mark or `**State \
                 <YYYY-MM-DD>:**` -- its history stays in Git and in the records it cites \
                 (C-RECORDS-1, \u{a7}8 records)"
            ]
        );
        let row = |bytes: usize| {
            let frame = "| M1.1 |  | 1 | x |".len();
            format!(
                "# M1 -- After\n| M1.1 | {} | 1 | x |\n",
                "a".repeat(bytes - frame)
            )
        };
        assert_eq!(said(path, Some(&row(BOUND))), Vec::<String>::new());
        assert_eq!(
            said(path, Some(&row(BOUND + 1))),
            [format!(
                "docs/planning/roadmap/M1.md:2:1: M1.1 holds {} bytes, more than a row's {BOUND}: \
                 a row is its item and one dated line of state -- what it says beyond that is \
                 history, Git's, or scope for a row of its own (C-RECORDS-1, \u{a7}8 records)",
                BOUND + 1
            )]
        );
        let long = format!(
            "# Dropped or changed\n| M0.2 | {} **Dropped 2026-12-20** **Dropped 2026-12-21** | why |\n",
            "a".repeat(BOUND)
        );
        assert_eq!(
            said("docs/planning/roadmap/dropped-or-changed.md", Some(&long)),
            Vec::<String>::new()
        );
    }

    /// Verifies: C-RECORDS-1. Technique: partition. Oracle: §10, a place a
    /// check reads that is not there fails it.
    ///
    /// A directory with no milestone's page, and a page that is no UTF-8.
    #[test]
    fn a_directory_without_pages_or_a_page_no_utf_8_is_a_finding() {
        let mut tree = Tree::new();
        for (path, text) in super::tests::LEVEL.iter().skip(2) {
            tree.insert(*path, *text);
        }
        let said: Vec<String> = check(&tree).iter().map(ToString::to_string).collect();
        assert!(
            said.iter().any(|finding| finding
                .starts_with("docs/planning/roadmap/:0:0: holds no milestone's page")),
            "{said:?}"
        );
        tree.insert("docs/planning/roadmap/M3.md", vec![0xff_u8]);
        let said: Vec<String> = check(&tree).iter().map(ToString::to_string).collect();
        assert!(
            said.iter()
                .any(|finding| finding.starts_with("docs/planning/roadmap/M3.md:0:0: is no UTF-8")),
            "{said:?}"
        );
    }
}
