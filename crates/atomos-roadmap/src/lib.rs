// SPDX-License-Identifier: Apache-2.0

//! The workspace's one reader of the roadmap (`docs/planning/roadmap.md`):
//! its rows, each row's Done and share done, and the rows its table of what
//! was dropped or changed names -- a leaf, depending on nothing of the
//! workspace, so that every reader of the roadmap can afford it.
//!
//! The roadmap is a page of tables, one a milestone's, each row an item of
//! the plan: `| M0.8 | <item> | <days> | <done> | <source> |`. At its end,
//! under the heading `## Dropped or changed`, a table says what was dropped
//! or changed, and names a milestone's row again on purpose
//! (`| M0.9 | merged into M0.28 (2026-12-22) | ... |`). Every reader of the
//! roadmap reads it here (REQ-CI-6096) and asks of each row what it needs:
//! the repository's rules (`atomos-conformance`) -- the lists' debts
//! (C-LISTS-1) the Done of the milestone row that ends them, the records'
//! rule (C-RECORDS-1) each milestone row's id and line and each
//! milestone's heading ([`milestone_headings`]), the bench's
//! accepted slowdowns (C-BENCH-1) and the specification's references the
//! ids of the milestones' rows -- and the manual's build, which holds the
//! website's claims (CONTRIBUTING §8b) to each claimed row's share done
//! ([`done`], [`share`]) and to whether the table of what was dropped or
//! changed names it ([`dropped_or_changed`]).
//!
//! ```
//! let page = "| M1.1 | built | 1 | 100 | s |\n| M1.2 | planned | 1 | 40 | s |\n\
//!             \n## Dropped or changed\n| Was | Now | Why |\n\
//!             | M1.2's second half | dropped | why |\n";
//! let done = atomos_roadmap::done(page);
//! let share = |row: &str| done[row].as_deref().and_then(atomos_roadmap::share);
//! assert_eq!((share("M1.1"), share("M1.2")), (Some(100), Some(40)));
//! assert!(atomos_roadmap::dropped_or_changed(page).contains("M1.2"));
//! ```
//!
//! A row is a line of a table whose first cell is a row's id ([`is_id`]).
//! Its cells are cut at every bar that no backslash escapes, as GitHub cuts
//! a table's row; its Done is the third cell from its end. It is counted
//! from the end because an unescaped bar inside an item's code span -- the
//! page has such rows -- adds a cell before it, and would shift every column
//! counted from the start; a reader of `CommonMark` tables would do just
//! that, so the page is read by its lines. A Done is a share in per cent
//! where it is a whole number from 0 to 100 ([`share`]). The part of the
//! page a row stands in ([`Part`]) is the milestones' up to the heading of
//! the table of what was dropped or changed, and that table's from there to
//! the page's end, which it closes (CONTRIBUTING §8, "An index's id names
//! one row"; REQ-CI-506).
//!
//! That table's first column, Was, says in words what was dropped or
//! changed, and names its rows where a clause of it begins: the cell, and
//! each part after a comma, a colon, a semicolon or a parenthesis. A clause
//! names one id (`| M0.9 | merged into M0.28 |`), a list of them joined by
//! `and` (`M15.38 and M15.41`; a list by commas is a clause each), a run of
//! one milestone's (`M6.1-M6.4 Kanidm`, `M3.70 to M3.74`), or one in the
//! possessive (`M22.5's wlroots layer protocol`), which ends it: `M10.2
//! "backup on" and a target; M10.4 pruning`, `keepalived for virtual
//! addresses (decision 0047, M5.5)`. An id further on in a clause's words
//! is a reference, not the row the clause names (`not shipped since
//! M15.57`, `the principal built in M18.43`), and is not read as one
//! ([`dropped_or_changed`]). A run is kept as its bounds ([`RowSet`]), its
//! items as their digits, so that no text makes the reader list more rows
//! than it writes or count past what a number holds.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

/// The roadmap, in the repository, from the workspace's root.
pub const PATH: &str = "docs/planning/roadmap.md";

/// The heading of the table of what was dropped or changed: a line that
/// begins with it opens the table's part.
const DROPPED_OR_CHANGED: &str = "## Dropped or changed";

/// The part of the page a row stands in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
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
pub struct Row<'t> {
    /// Its id, `M<milestone>.<item>`.
    pub id: &'t str,
    /// Its line in the page, from one.
    pub line: usize,
    /// The part of the page it stands in.
    pub part: Part,
    /// Its Done column as written, trimmed: the third cell from its end,
    /// where the row ends with a bar and has three cells or more between
    /// its id and its last; none where it is shorter.
    pub done: Option<&'t str>,
}

/// Every row of the roadmap `text`, in the order of its lines.
#[must_use]
pub fn rows(text: &str) -> Vec<Row<'_>> {
    let mut rows = Vec::new();
    for (line, part, cells) in table_lines(text) {
        let [_, id, ..] = cells.as_slice() else {
            continue;
        };
        let id = id.trim();
        if !is_id(id) {
            continue;
        }
        let done = match cells.as_slice() {
            [.., done, _, last] if cells.len() >= 6 && last.is_empty() => Some(done.trim()),
            _ => None,
        };
        rows.push(Row {
            id,
            line,
            part,
            done,
        });
    }
    rows
}

/// The rows the table of what was dropped or changed in the roadmap `text`
/// names: on each of its lines, the ids each clause of its first cell
/// begins with, as the module says.
#[must_use]
pub fn dropped_or_changed(text: &str) -> RowSet {
    let mut set = RowSet::default();
    for (_, part, cells) in table_lines(text) {
        if let (Part::DroppedOrChanged, [_, was, ..]) = (part, cells.as_slice()) {
            for clause in was.split([',', ':', ';', '(', ')']) {
                set.runs.extend(begun(clause));
            }
        }
    }
    set
}

/// The lines of the roadmap `text` that are a table's, or blank -- their
/// first cell empty, past any indentation -- each with its line from one,
/// the part of the page it stands in and its cells.
fn table_lines(text: &str) -> impl Iterator<Item = (usize, Part, Vec<&str>)> {
    let mut part = Part::Milestones;
    text.lines().enumerate().filter_map(move |(index, line)| {
        if line.starts_with(DROPPED_OR_CHANGED) {
            part = Part::DroppedOrChanged;
            return None;
        }
        let cells = cells(line.trim());
        cells
            .first()
            .is_some_and(|first| first.is_empty())
            .then_some((index + 1, part, cells))
    })
}

/// A set of the roadmap's rows, each run of one milestone's held as its
/// bounds: what the table of what was dropped or changed names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RowSet {
    /// The runs, in the order the table names them.
    runs: Vec<Run>,
}

impl RowSet {
    /// Whether the set holds the row `id`, `M<milestone>.<item>`: a row of
    /// one of its runs, its milestone and its item counted as numbers, so
    /// that `M6.01` is `M6.1`.
    #[must_use]
    pub fn contains(&self, id: &str) -> bool {
        Run::single(id).is_some_and(|row| {
            self.runs.iter().any(|run| {
                run.milestone == row.milestone && run.first <= row.first && row.first <= run.last
            })
        })
    }
}

/// A run of one milestone's rows, from `M<milestone>.<first>` to
/// `M<milestone>.<last>`; one row where the two are one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Run {
    /// The milestone.
    milestone: Number,
    /// The first row's item.
    first: Number,
    /// The last row's item, never below the first.
    last: Number,
}

/// A number of an id, as its digits without leading zeros: ordered as the
/// numbers are, however many digits it has.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Number {
    /// How many digits it has: a number of fewer is the smaller.
    length: usize,
    /// Its digits, the first no zero but in zero itself.
    digits: String,
}

impl Number {
    /// The number the digits `text` write; none where `text` is no digits.
    fn read(text: &str) -> Option<Self> {
        if !digits(text) {
            return None;
        }
        let digits = match text.trim_start_matches('0') {
            "" => "0",
            significant => significant,
        };
        Some(Self {
            length: digits.len(),
            digits: digits.to_owned(),
        })
    }
}

impl Run {
    /// The one row `id` names: none where it is no id.
    fn single(id: &str) -> Option<Self> {
        let (milestone, item) = id.strip_prefix('M')?.split_once('.')?;
        let item = Number::read(item)?;
        Some(Self {
            milestone: Number::read(milestone)?,
            first: item.clone(),
            last: item,
        })
    }

    /// The rows `named` names: one id, or two of one milestone joined by a
    /// hyphen, `M6.1-M6.4`, the second not before the first.
    fn read(named: &str) -> Option<Self> {
        match named.split_once('-') {
            Some((first, last)) => Self::single(first)?.through(Self::single(last)?),
            None => Self::single(named),
        }
    }

    /// The rows from this run's first to `last`'s last: none where they
    /// are two milestones', or `last` ends before this run begins.
    fn through(self, last: Self) -> Option<Self> {
        (self.milestone == last.milestone && self.first <= last.last).then_some(Self {
            last: last.last,
            ..self
        })
    }
}

/// The runs the words of `clause` begin with, as the module says: ids and
/// runs joined by `and`, `to` closing a run, up to the first word that is
/// none of these, or the first row in the possessive.
fn begun(clause: &str) -> Vec<Run> {
    let mut runs: Vec<Run> = Vec::new();
    let mut words = clause.split_whitespace().map(possessive);
    while let Some((word, possessive)) = words.next() {
        let read = match (word, runs.last()) {
            ("and", _) if !possessive => continue,
            ("to", Some(previous)) if !possessive => {
                let previous = previous.clone();
                words.next().and_then(|(last, possessive)| {
                    let run = previous.through(Run::single(last)?)?;
                    runs.pop();
                    Some((run, possessive))
                })
            }
            (word, _) => Run::read(word).map(|run| (run, possessive)),
        };
        let Some((run, possessive)) = read else {
            break;
        };
        runs.push(run);
        if possessive {
            break;
        }
    }
    runs
}

/// A word of the table's first column, without the `'s` of the possessive
/// (`M22.5's`), and whether it had one.
fn possessive(word: &str) -> (&str, bool) {
    word.strip_suffix("'s")
        .map_or((word, false), |stem| (stem, true))
}

/// The Done of each row of the roadmap `text` that can end a debt or be
/// named, by its id: the rows of its milestones -- the table of what was
/// dropped or changed names a row again, and is not it -- each id's first,
/// where one is written twice (one id, one row, is the records' rule,
/// C-RECORDS-1).
#[must_use]
pub fn done(text: &str) -> BTreeMap<String, Option<String>> {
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
#[must_use]
pub fn milestone_headings(text: &str) -> Vec<(&str, usize)> {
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

/// The share done that the Done `done` says, in per cent: a whole number
/// from 0 to 100, written in digits alone; none where it is anything else
/// -- a word, a sign, a fraction, past 100.
#[must_use]
pub fn share(done: &str) -> Option<u8> {
    if !digits(done) {
        return None;
    }
    done.parse().ok().filter(|share| *share <= 100)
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
#[must_use]
pub fn is_id(text: &str) -> bool {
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

    use super::{Part, Row, cells, dropped_or_changed, is_id, rows, share};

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

    /// Verifies: REQ-CI-6096. Technique: partition, boundary. Oracle:
    /// specification -- the forms the table of what was dropped or changed
    /// names its rows in, in the module's documentation, each from today's
    /// roadmap.
    ///
    /// Each way a clause names its rows -- one id, a list by `and`, by
    /// commas and by both, a run by a hyphen and by `to`, the possessive --
    /// and each place a clause begins: the cell, a comma, a colon, a
    /// semicolon, a parenthesis; and each place an id is no row the cell
    /// names: further on in a clause's words, in another column, in a row
    /// of a milestone above the table, under a heading of level three with
    /// the table's words. A heading that begins with the table's words,
    /// amended, opens it, and the table runs to the page's end past a
    /// heading of a milestone.
    #[test]
    fn the_table_of_what_was_dropped_or_changed_names_the_rows_its_clauses_begin_with() {
        let text = "| M9.1 | a row above the table | 1 | 0 | x |\n\
                    ### Dropped or changed\n| M9.2 | not yet the table |\n\
                    ## Dropped or changed (amended 2026-12-26)\n\
                    | Was | Now | Why |\n| --- | --- | --- |\n\n\
                    | M0.9 | merged into M0.28 | the same work |\n\
                    | M15.1, M15.2 owners kept as data | gone | M15.3 why |\n\
                    | M15.36, M15.37, M15.38 and M15.41 | gone | why |\n\
                    | M16.1, M16.2, and M16.3 | gone | why |\n\
                    | M6.1-M6.4 Kanidm | Identity | why |\n\
                    | M3.66, M3.70 to M3.72 simulations | gone | why |\n\
                    | M22.5's layer protocol and M22.7, and its grant (M22.240, withdrawn) | gone | |\n\
                    | M10.2 a target; M10.4 pruning; the key (M10.21); M10.13 | gone | why |\n\
                    | M8.2: the disk, not shipped since M8.5 | gone | why |\n\
                    | Git as a store: M4.21 (a repository), M9.21 (on a server) | gone | why |\n\
                    | keepalived (decision 0047, M5.5); a rule (Q-527's point, M5.120) | gone | |\n\
                    | W8 apps, M4.4 | gone | why |\n\
                    ## M1 -- After\n  | M1.7 and M1.8 | indented, after a milestone's heading |\n";
        let named = dropped_or_changed(text);
        for row in [
            "M0.9", "M15.1", "M15.2", "M15.36", "M15.37", "M15.38", "M15.41", "M16.1", "M16.2",
            "M16.3", "M6.1", "M6.2", "M6.4", "M3.66", "M3.70", "M3.71", "M3.72", "M22.5",
            "M22.240", "M10.2", "M10.4", "M10.21", "M10.13", "M8.2", "M4.21", "M9.21", "M5.5",
            "M5.120", "M4.4", "M1.7", "M1.8",
        ] {
            assert!(named.contains(row), "{row}");
        }
        for not in [
            "M0.28", "M15.3", "M15.39", "M15.40", "M6.5", "M3.67", "M3.73", "M22.7", "M8.5",
            "M9.1", "M9.2", "M6.x", "M6", "Mx.1", "W8", "",
        ] {
            assert!(!named.contains(not), "{not}");
        }
    }

    /// Verifies: REQ-CI-6096. Technique: boundary, partition. Oracle:
    /// specification -- a run is of one milestone, from its first row to
    /// its last, its items counted as numbers.
    ///
    /// The runs that name nothing, each ending the clause it stands in: two
    /// milestones', backwards by one, a hyphen with nothing after it, `to`
    /// with no id after it, with a run of another milestone after it or
    /// with nothing at all, `to` before any id, and `and` and `to` in the
    /// possessive; the narrowest run, one row written as a run both ways;
    /// and a run wider than 64 bits count, held by its bounds and asked at
    /// both ends, just past them and with its digits led by zeros.
    #[test]
    fn a_run_that_names_nothing_ends_its_clause_and_any_run_is_held_by_its_bounds() {
        let named =
            |cell: &str| dropped_or_changed(&format!("## Dropped or changed\n| {cell} |\n"));
        for (cell, row) in [
            ("M6.1-M7.2 M6.3", "M6.3"),
            ("M6.4-M6.3 M6.5", "M6.5"),
            ("M6.4-M6.3", "M6.4"),
            ("M6.1- M6.7", "M6.7"),
            ("M6.1 to the end and M6.2", "M6.2"),
            ("M6.1 to M7.1 and M6.3", "M6.3"),
            ("to M6.1", "M6.1"),
            ("M6.1 to's M6.3", "M6.2"),
            ("M6.1 and's M6.3", "M6.3"),
        ] {
            assert!(!named(cell).contains(row), "{cell}");
        }
        for (cell, row) in [
            ("M6.1 to the end", "M6.1"),
            ("M6.1 to", "M6.1"),
            ("M6.1 to M7.1", "M6.1"),
            ("M6.1 to M6.3's work and M6.9", "M6.2"),
            ("M6.1 to's M6.3", "M6.1"),
            ("M6.3-M6.3", "M6.3"),
            ("M6.3 to M6.3", "M6.3"),
        ] {
            assert!(named(cell).contains(row), "{cell}");
        }
        assert!(!named("M6.1 to M6.3's work and M6.9").contains("M6.9"));
        for narrow in ["M6.3-M6.3", "M6.3 to M6.3"] {
            for not in ["M6.2", "M6.4"] {
                assert!(!named(narrow).contains(not), "{narrow} {not}");
            }
        }
        let widest = named("M6.0-M6.99999999999999999999999");
        for row in [
            "M6.0",
            "M6.000",
            "M6.18446744073709551616",
            "M6.99999999999999999999999",
            "M06.0099999999999999999999999",
        ] {
            assert!(widest.contains(row), "{row}");
        }
        for not in ["M6.100000000000000000000000", "M7.0", "M5.1", "M6.-1"] {
            assert!(!widest.contains(not), "{not}");
        }
    }

    /// Verifies: REQ-CI-6096. Technique: boundary, partition. Oracle:
    /// specification -- a share in per cent, a whole number from 0 to 100.
    ///
    /// The shares at both ends and inside, one led by zeros, and the values
    /// that are none: just past 100, past what a byte holds and past what
    /// any number holds, a sign, a fraction, a word, a space, nothing.
    #[test]
    fn a_done_is_a_share_where_it_is_a_whole_per_cent() {
        for (done, read) in [("0", 0), ("1", 1), ("99", 99), ("100", 100), ("0040", 40)] {
            assert_eq!(share(done), Some(read), "{done}");
        }
        for not in [
            "101",
            "256",
            "99999999999999999999999",
            "+5",
            "-0",
            "12.5",
            "soon",
            " 5",
            "",
        ] {
            assert_eq!(share(not), None, "{not}");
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

    /// A row or a run a generated clause names: its milestone, its first
    /// item, how many items it runs on past it, and whether a run is
    /// written with a hyphen or with `to`.
    type Named = (u64, u64, u64, bool);

    /// A generated clause: what it names, joined by `and` or `, and`,
    /// whether its last is in the possessive, the prose after them, the
    /// row that prose refers to, which the clause does not name, and the
    /// separator before the next clause.
    type Clause = (Vec<Named>, bool, String, (u64, u64), &'static str);

    /// The text of the generated clause `clause`.
    fn clause((named, possessive, prose, (milestone, item), next): &Clause) -> String {
        let mut words = Vec::new();
        for (index, (of, first, on, hyphen)) in named.iter().enumerate() {
            if index > 0 {
                words.push(if index % 2 == 0 { ", and " } else { " and " }.to_owned());
            }
            let last = first + on;
            words.push(match (on, hyphen) {
                (0, _) => format!("M{of}.{first}"),
                (_, true) => format!("M{of}.{first}-M{of}.{last}"),
                (_, false) => format!("M{of}.{first} to M{of}.{last}"),
            });
        }
        let possessive = if *possessive { "'s" } else { "" };
        format!(
            "{}{possessive} {prose} since M{milestone}.{item}{next}",
            words.concat()
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6096. Technique: property. Oracle:
        /// specification -- the forms of the module's documentation: the
        /// rows a cell's clauses are made to begin with are the rows the
        /// reader names, and no other.
        ///
        /// Lines of the table of what was dropped or changed, each a first
        /// cell of clauses after commas, colons, semicolons and
        /// parentheses, each clause rows and runs written with a hyphen or
        /// with `to`, joined by `and`, its last in the possessive or not,
        /// then prose and a row it refers to, which it does not name: every
        /// row of the milestones and items the clauses draw from is named
        /// exactly where a clause holds it.
        #[test]
        fn a_first_cell_names_the_rows_its_clauses_begin_with_and_no_other(
            lines in proptest::collection::vec(
                proptest::collection::vec(
                    (
                        proptest::collection::vec(
                            (0_u64..3, 0_u64..12, 0_u64..4, any::<bool>()),
                            1..4,
                        ),
                        any::<bool>(),
                        "[a-z ]{0,12}",
                        (0_u64..3, 0_u64..18),
                        proptest::sample::select(vec![", ", ": ", "; ", " (", ") ", ")"]),
                    ),
                    1..4,
                ),
                0..6,
            ),
        ) {
            let table: Vec<String> = lines
                .iter()
                .map(|clauses| {
                    let cell: Vec<String> = clauses.iter().map(clause).collect();
                    format!("| {} | gone | why |\n", cell.concat())
                })
                .collect();
            let text = format!(
                "| M0.0 | above the table | 1 | 0 | x |\n\
                 ## Dropped or changed\n| Was | Now | Why |\n{}",
                table.concat()
            );
            let named = dropped_or_changed(&text);
            for milestone in 0_u64..3 {
                for item in 0_u64..18 {
                    let listed = lines.iter().flatten().flat_map(|clause| &clause.0).any(
                        |(of, first, on, _)| {
                            *of == milestone && *first <= item && item <= first + on
                        },
                    );
                    let row = format!("M{milestone}.{item}");
                    prop_assert_eq!(named.contains(&row), listed, "{} in\n{}", row, text);
                }
            }
        }
    }
}
