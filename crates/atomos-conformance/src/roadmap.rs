// SPDX-License-Identifier: Apache-2.0

//! The roadmap's rows (`docs/planning/roadmap.md`), read in one place.
//!
//! The roadmap is a page of tables, one a milestone's, each row an item of
//! the plan: `| M0.8 | <item> | <days> | <done> | <source> |`. At its end,
//! under the heading `## Dropped or changed`, a table says what was dropped
//! or changed, and names a milestone's row again on purpose
//! (`| M0.9 | merged into M0.28 (2026-12-22) | ... |`). Every rule of this
//! crate that reads the roadmap reads it here, by [`rows`], and asks of each
//! row what it needs: the lists' debts (C-LISTS-1) the Done of the
//! milestone row that ends them, the records' rule (C-RECORDS-1) each
//! milestone row's id and line, the bench's accepted slowdowns (C-BENCH-1)
//! and the specification's references the ids of the milestones' rows.
//!
//! A row is a line of a table whose first cell is a row's id ([`is_id`]).
//! Its cells are cut at every bar that no backslash escapes, as GitHub cuts
//! a table's row; its Done is the third cell from its end. It is counted
//! from the end because an unescaped bar inside an item's code span -- the
//! page has such rows -- adds a cell before it, and would shift every column
//! counted from the start; a reader of `CommonMark` tables would do just
//! that, so the page is read by its lines. The part of the page a row
//! stands in ([`Part`]) is the milestones' up to the heading of the table
//! of what was dropped or changed, and that table's from there to the
//! page's end, which it closes (CONTRIBUTING §8, "An index's id names one
//! row"; REQ-CI-506).

use std::collections::BTreeMap;

/// The roadmap, in the repository.
pub(crate) const PATH: &str = "docs/planning/roadmap.md";

/// The heading of the table of what was dropped or changed: a line that
/// begins with it opens the table's part.
const DROPPED_OR_CHANGED: &str = "## Dropped or changed";

/// The part of the page a row stands in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Part {
    /// The plan: the milestones' tables, above the heading of the table of
    /// what was dropped or changed. A row here is the item its id names.
    Milestones,
    /// The table of what was dropped or changed, from its heading to the
    /// page's end, which names a milestone's row again: a row here says
    /// what became of the item, and is not it.
    DroppedOrChanged,
}

/// A row of the roadmap, as its line writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Row<'t> {
    /// Its id, `M<milestone>.<item>`.
    pub(crate) id: &'t str,
    /// Its line in the page, from one.
    pub(crate) line: usize,
    /// The part of the page it stands in.
    pub(crate) part: Part,
    /// Its Done column as written, trimmed: the third cell from its end,
    /// where the row ends with a bar and has three cells or more between
    /// its id and its last; none where it is shorter.
    pub(crate) done: Option<&'t str>,
}

/// Every row of the roadmap `text`, in the order of its lines.
pub(crate) fn rows(text: &str) -> Vec<Row<'_>> {
    let mut part = Part::Milestones;
    let mut rows = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.starts_with(DROPPED_OR_CHANGED) {
            part = Part::DroppedOrChanged;
            continue;
        }
        let cells = cells(line.trim());
        let [first, id, ..] = cells.as_slice() else {
            continue;
        };
        let id = id.trim();
        if !first.is_empty() || !is_id(id) {
            continue;
        }
        let done = match cells.as_slice() {
            [.., done, _, last] if cells.len() >= 6 && last.is_empty() => Some(done.trim()),
            _ => None,
        };
        rows.push(Row {
            id,
            line: index + 1,
            part,
            done,
        });
    }
    rows
}

/// The Done of each row of the roadmap `text` that can end a debt or be
/// named, by its id: the rows of its milestones -- the table of what was
/// dropped or changed names a row again, and is not it -- each id's first,
/// where one is written twice (one id, one row, is the records' rule,
/// C-RECORDS-1).
pub(crate) fn done(text: &str) -> BTreeMap<String, Option<String>> {
    let mut done = BTreeMap::new();
    for row in rows(text) {
        if row.part == Part::Milestones {
            done.entry(row.id.to_owned())
                .or_insert_with(|| row.done.map(ToOwned::to_owned));
        }
    }
    done
}

/// The heading of each milestone of the roadmap `text` -- a line of level
/// two whose first word is `M` and the milestone's number, as `## M24 --
/// The own base` -- as the milestone's id with its line from one: the
/// milestones' part alone, above the table of what was dropped or changed
/// (CONTRIBUTING §8, "An index's id names one row").
pub(crate) fn milestone_headings(text: &str) -> Vec<(&str, usize)> {
    let mut headings = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.starts_with(DROPPED_OR_CHANGED) {
            break;
        }
        let Some(heading) = line.strip_prefix("## ") else {
            continue;
        };
        let milestone = heading.split(' ').next().unwrap_or(heading);
        if milestone.strip_prefix('M').is_some_and(digits) {
            headings.push((milestone, index + 1));
        }
    }
    headings
}

/// The cells of the table row `line`: its text cut at every bar that does
/// not follow a backslash -- the empty text before a leading bar and after
/// a closing one among them.
fn cells(line: &str) -> Vec<&str> {
    let mut cells = Vec::new();
    let mut start = 0;
    let mut previous = None;
    for (at, character) in line.char_indices() {
        if character == '|' && previous != Some('\\') {
            cells.extend(line.get(start..at));
            start = at + 1;
        }
        previous = Some(character);
    }
    cells.extend(line.get(start..));
    cells
}

/// Whether `text` is a roadmap row's id: `M`, the milestone, a point and
/// the item, each in digits (CONTRIBUTING §8, "An index's id names one
/// row").
pub(crate) fn is_id(text: &str) -> bool {
    text.strip_prefix('M')
        .and_then(|rest| rest.split_once('.'))
        .is_some_and(|(milestone, item)| digits(milestone) && digits(item))
}

/// Whether `text` is one digit or more and nothing else.
fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Part, Row, cells, is_id, rows};

    /// The rows of `text`, each as its id, its line, its part and its Done.
    fn said(text: &str) -> Vec<(&str, usize, Part, Option<&str>)> {
        rows(text)
            .into_iter()
            .map(|row| (row.id, row.line, row.part, row.done))
            .collect()
    }

    /// Verifies: C-LISTS-1, C-RECORDS-1. Technique: partition, boundary.
    /// Oracle: specification -- the roadmap's own table form, Done the
    /// third cell from the end.
    ///
    /// The lines of a milestone's table: a row read from its end past an
    /// escaped bar and past an unescaped one in a code span, a row of two
    /// cells, a row of the fewest cells that has a Done and one cell short
    /// of it, a row whose last bar is escaped, a row whose Done is no
    /// number, an id written twice -- each given, the first by its line --
    /// an indented row; and the lines that are no row: text before the
    /// first bar, an id not of the form, the table's head and rule.
    #[test]
    fn a_row_says_its_id_its_line_and_its_done_counted_from_its_end() {
        let text = "# Roadmap\n| ID | Item | Days | Done | Source |\n\
                    |----|------|------|------|--------|\n\
                    | M0.7 | a machine measured, `a \\| b` | 1 | 90 | breaker |\n\
                    | M0.9 | a machine measured, `a | b` unescaped | 1 | 40 | breaker |   \n\
                    | M0.10 | short |\n\
                    | M0.12 | a | 75 | b |\n\
                    | M0.13 | 75 | b |\n\
                    | M0.14 | a | 1 | 90 | x \\|\n\
                    | M0.11 | no share | 1 | soon | breaker |\n\
                    | M0.7 | a second row of the same id | 1 | 0 | x |\n  \
                    | M0.15 | indented | 1 | 20 | x |\n\
                    text | M0.16 | 1 | 0 | x |\n\
                    | Mx.1 | 1 | 2 | 3 | x |\n";
        assert_eq!(
            said(text),
            [
                ("M0.7", 4, Part::Milestones, Some("90")),
                ("M0.9", 5, Part::Milestones, Some("40")),
                ("M0.10", 6, Part::Milestones, None),
                ("M0.12", 7, Part::Milestones, Some("75")),
                ("M0.13", 8, Part::Milestones, None),
                ("M0.14", 9, Part::Milestones, None),
                ("M0.11", 10, Part::Milestones, Some("soon")),
                ("M0.7", 11, Part::Milestones, Some("0")),
                ("M0.15", 12, Part::Milestones, Some("20")),
            ]
        );
    }

    /// Verifies: C-RECORDS-1, C-LISTS-1. Technique: state-transition.
    /// Oracle: specification -- REQ-CI-506, the milestones above the table
    /// of what was dropped or changed.
    ///
    /// Each line that could move the part: rows before any heading and
    /// under a milestone's; the table's heading, which opens its part; a
    /// heading of level three and one of level two after it, which leave
    /// the part as it is -- the table closes the page; and, on pages of
    /// their own, a heading that begins with the table's words, which is
    /// the table's, and a heading of level four with them and one of level
    /// two with a space more, neither of which is: the heading is matched
    /// by its exact beginning, as the records' rule always matched it.
    #[test]
    fn the_table_of_what_was_dropped_or_changed_runs_from_its_heading_to_the_end() {
        let text = "| M0.1 | before any heading | 1 | 0 | x |\n\
                    ## M0 -- Foundation\n| M0.2 | a | 1 | 0 | x |\n\
                    ## Dropped or changed\n| Was | Now | Why |\n| --- | --- | --- |\n\
                    | M0.2 | merged into M0.1 | the same work |\n\
                    ### Of the milestone M0\n| M0.1 | dropped | why |\n\
                    ## M1 -- After\n| M1.1 | a | 1 | 0 | x |\n";
        let parts = |text| -> Vec<(String, Part)> {
            rows(text)
                .into_iter()
                .map(|row| (row.id.to_owned(), row.part))
                .collect()
        };
        assert_eq!(
            parts(text),
            [
                ("M0.1".to_owned(), Part::Milestones),
                ("M0.2".to_owned(), Part::Milestones),
                ("M0.2".to_owned(), Part::DroppedOrChanged),
                ("M0.1".to_owned(), Part::DroppedOrChanged),
                ("M1.1".to_owned(), Part::DroppedOrChanged),
            ]
        );
        assert_eq!(
            parts("## Dropped or changed (amended)\n| M1.4 | a |\n"),
            [("M1.4".to_owned(), Part::DroppedOrChanged)]
        );
        assert_eq!(
            parts("#### Dropped or changed\n| M1.2 | a |\n##  Dropped or changed\n| M1.3 | a |\n"),
            [
                ("M1.2".to_owned(), Part::Milestones),
                ("M1.3".to_owned(), Part::Milestones),
            ]
        );
    }

    /// Verifies: C-LISTS-1, C-RECORDS-1, C-BENCH-1, C-TEST-44, C-CODE-44.
    /// Technique: partition, boundary. Oracle: specification -- the id's
    /// form, `M<milestone>.<item>`, CONTRIBUTING §8.
    ///
    /// Each part of the form at its boundaries: one digit and many on each
    /// side of the point, and each way to miss it -- no milestone, no item,
    /// no point, a second point, a letter, a lower-case `m`, white space,
    /// nothing.
    #[test]
    fn an_id_is_its_form_alone() {
        for id in ["M0.8", "M22.112", "M0.171", "M1234567890.0"] {
            assert!(is_id(id), "{id}");
        }
        for not in [
            "M0", "M.8", "M0.", "0.8", "M0.8a", "m0.8", "M0.8.1", "M0171", "M0.17a", " M0.8",
            "M0.8 ", "M", "",
        ] {
            assert!(!is_id(not), "{not}");
        }
    }

    /// Verifies: C-LISTS-1. Technique: partition. Oracle: specification --
    /// GitHub's table form, a bar after a backslash is the cell's text.
    ///
    /// A line cut at its bars: none, a leading and a closing one, an
    /// escaped one, two backslashes before a bar (the bar still escaped,
    /// as GitHub reads it), and characters of more than one byte beside a
    /// bar.
    #[test]
    fn a_line_is_cut_at_every_bar_no_backslash_escapes() {
        assert_eq!(cells("no bar"), ["no bar"]);
        assert_eq!(cells("| a | b |"), ["", " a ", " b ", ""]);
        assert_eq!(cells("| a \\| b |"), ["", " a \\| b ", ""]);
        assert_eq!(cells("|a\\\\|b|"), ["", "a\\\\|b", ""]);
        assert_eq!(cells("|\u{e9}|\u{2014}|"), ["", "\u{e9}", "\u{2014}", ""]);
    }

    /// The headings a generated roadmap holds, each with whether it opens
    /// the table of what was dropped or changed: the table's own, one that
    /// begins with its words, a milestone's, and the near misses -- a space
    /// more, a heading of level three and of level four.
    const HEADINGS: [(&str, bool); 6] = [
        ("## Dropped or changed", true),
        ("## Dropped or changed (amended 2026-12-24)", true),
        ("## M1 -- A", false),
        ("##  Dropped or changed", false),
        ("### Dropped or changed", false),
        ("#### Dropped or changed", false),
    ];

    /// Lines of a generated roadmap that hold bars and are no row: a
    /// table's head and rule, text before the first bar, ids not of the
    /// form, a leading bar a backslash escapes.
    const NO_ROWS: [&str; 6] = [
        "| ID | Item | Days | Done | Source |",
        "|----|------|------|------|--------|",
        "text | M0.1 | 1 | 0 | x |",
        "| Mx.1 | a | 1 | 0 | x |",
        "| M0.1x | a | 1 | 0 | x |",
        "\\| M0.1 | a | 1 | 0 | x |",
    ];

    /// How a generated row ends.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum End {
        /// With its closing bar: the row has its Done where it was written.
        Closed,
        /// With no bar: the row has no Done.
        Open,
        /// With a bar a backslash escapes, which closes nothing: the row
        /// has no Done.
        Escaped,
    }

    /// A line of a generated roadmap.
    #[derive(Debug, Clone)]
    enum Line {
        /// A heading of [`HEADINGS`].
        Heading(&'static str, bool),
        /// A row: its id's milestone and item, its item's text, its Done
        /// where it is written with one, whether it is indented, and how it
        /// ends.
        Row(u32, u32, String, Option<String>, bool, End),
        /// A line that is no row and no heading of the table.
        Other(String),
    }

    /// Lines of a roadmap, of every kind.
    fn line() -> impl Strategy<Value = Line> {
        prop_oneof![
            proptest::sample::select(HEADINGS.to_vec())
                .prop_map(|(heading, dropped)| Line::Heading(heading, dropped)),
            (
                0_u32..40,
                0_u32..400,
                "[a-z `|\\\\]{0,12}",
                proptest::option::of("[0-9a-z]{0,3}"),
                any::<bool>(),
                proptest::sample::select(vec![End::Closed, End::Open, End::Escaped]),
            )
                .prop_map(|(milestone, item, words, done, indented, end)| {
                    Line::Row(milestone, item, words, done, indented, end)
                }),
            proptest::sample::select(NO_ROWS.to_vec())
                .prop_map(|line| Line::Other(line.to_owned())),
            "[a-z #M.0-9]{0,16}".prop_map(Line::Other),
        ]
    }

    /// The text of a generated row, given by the fields of its
    /// [`Line::Row`], and the Done the reader is to give it.
    fn written(
        (milestone, item, words, done, indented, end): (u32, u32, &str, Option<&str>, bool, End),
    ) -> (String, Option<String>) {
        let indent = if indented { "   " } else { "" };
        let Some(done) = done else {
            // A row without its Done has no bar in its item: counted from
            // the end, a bar there would make one of its words the Done.
            let close = match end {
                End::Closed => "|",
                End::Open => "",
                End::Escaped => "\\|",
            };
            let words = words.replace('|', "");
            return (
                format!("{indent}| M{milestone}.{item} | {words}{close}"),
                None,
            );
        };
        // The item's text runs up to the bar after it, so that a backslash
        // it ends with escapes that bar: counted from the end, the Done
        // stays where it is.
        let close = match end {
            End::Closed => " |",
            End::Open => "",
            End::Escaped => " \\|",
        };
        (
            format!("{indent}| M{milestone}.{item} | {words}| 1 | {done} | x{close}"),
            (end == End::Closed).then(|| done.to_owned()),
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: C-LISTS-1, C-RECORDS-1. Technique: property.
        /// Oracle: specification -- the roadmap's table form and its two
        /// parts, each row's id, line, part and Done known from the form it
        /// was written in.
        ///
        /// A page of every heading of [`HEADINGS`], rows -- with and
        /// without their Done, indented or not, closed, open or ending in
        /// an escaped bar, their items holding bars, escaped or not, and
        /// backslashes -- lines with bars that are no row, and other lines
        /// is read as the rows it was made of: every row after the first
        /// heading that opens the table of what was dropped or changed in
        /// that table's part, every other in the milestones'.
        #[test]
        fn a_page_is_read_as_the_rows_it_was_made_of(
            lines in proptest::collection::vec(line(), 0..40),
        ) {
            let mut page = Vec::new();
            let mut part = Part::Milestones;
            let mut expected = Vec::new();
            for (index, line) in lines.iter().enumerate() {
                match line {
                    Line::Heading(heading, dropped) => {
                        if *dropped {
                            part = Part::DroppedOrChanged;
                        }
                        page.push((*heading).to_owned());
                    }
                    Line::Row(milestone, item, words, done, indented, end) => {
                        let (text, done) =
                            written((*milestone, *item, words, done.as_deref(), *indented, *end));
                        page.push(text);
                        expected.push((format!("M{milestone}.{item}"), index + 1, part, done));
                    }
                    Line::Other(other) => page.push(other.clone()),
                }
            }
            let text: String = page.iter().flat_map(|line| [line.as_str(), "\n"]).collect();
            let read: Vec<(String, usize, Part, Option<String>)> = rows(&text)
                .iter()
                .map(|row: &Row<'_>| {
                    (row.id.to_owned(), row.line, row.part, row.done.map(ToOwned::to_owned))
                })
                .collect();
            prop_assert_eq!(read, expected);
        }
    }
}
