// SPDX-License-Identifier: Apache-2.0

//! The reader's tests: its rows, pages, shares, marks and the table of
//! what was dropped or changed, over pages of every form and over the
//! repository's own roadmap.

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;

use super::{
    Closed, DONE, DROPPED_OR_CHANGED, Files, Heading, Mark, Milestone, Part, Roadmap, Row, cells,
    columns, dated_marks, is_id, milestone_of, share,
};

/// A milestone's page's path.
const M0: &str = "docs/planning/roadmap/M0.md";

/// The roadmap of one milestone's page, `M0.md`, holding `text`.
fn page(text: &str) -> Roadmap<'_> {
    Roadmap::new([(M0, text)])
}

/// The roadmap whose table of what was dropped or changed is `text`.
fn table(text: &str) -> Roadmap<'_> {
    Roadmap::new([(DROPPED_OR_CHANGED, text)])
}

/// The rows of `roadmap`, each as its id, its line, its part and its Days.
fn said<'t>(roadmap: &Roadmap<'t>) -> Vec<(&'t str, usize, Part, Option<&'t str>)> {
    roadmap
        .rows()
        .into_iter()
        .map(|row| (row.id, row.line, row.part, row.days))
        .collect()
}

/// Verifies: C-LISTS-1, C-RECORDS-1. Technique: partition, boundary.
/// Oracle: specification -- the roadmap's table form, Days the third cell
/// from the end.
///
/// The lines of a milestone's table: a row read from its end past an
/// escaped bar and past an unescaped one in a code span, a row of two
/// cells, a row of the fewest cells that has its Days and one cell short
/// of it, a row whose last bar is escaped, an id written twice -- each
/// given, the first by its line -- an indented row; and the lines that
/// are no row: text before the first bar, an id not of the form, the
/// table's head and rule.
#[test]
fn a_row_says_its_id_its_line_and_its_days_counted_from_its_end() {
    let text = "# M0 -- Roadmap\n| ID | Item | Days | Source |\n\
                |----|------|------|--------|\n\
                | M0.7 | a machine measured, `a \\| b` | 1 | breaker |\n\
                | M0.9 | a machine measured, `a | b` unescaped | 2 | breaker |   \n\
                | M0.10 | short |\n\
                | M0.12 | a | 75 | b |\n\
                | M0.13 | 75 | b |\n\
                | M0.14 | a | 1 | x \\|\n\
                | M0.7 | a second row of the same id | 3 | x |\n  \
                | M0.15 | indented | 4 | x |\n\
                text | M0.16 | 1 | x |\n\
                | Mx.1 | 1 | 2 | x |\n";
    let roadmap = page(text);
    assert_eq!(
        said(&roadmap),
        [
            ("M0.7", 4, Part::Milestones, Some("1")),
            ("M0.9", 5, Part::Milestones, Some("2")),
            ("M0.10", 6, Part::Milestones, None),
            ("M0.12", 7, Part::Milestones, Some("75")),
            ("M0.13", 8, Part::Milestones, None),
            ("M0.14", 9, Part::Milestones, None),
            ("M0.7", 10, Part::Milestones, Some("3")),
            ("M0.15", 11, Part::Milestones, Some("4")),
        ]
    );
    let rows = roadmap.rows();
    assert_eq!(
        (rows[0].path, rows[0].text),
        (M0, "| M0.7 | a machine measured, `a \\| b` | 1 | breaker |"),
        "a row names its page and its line's text"
    );
}

/// Verifies: REQ-CI-6096, C-RECORDS-1. Technique: partition. Oracle:
/// specification -- the directory's pages by their names.
///
/// The paths that are a milestone's page, at one digit and many, and
/// those that are none: the opening page, the table, the ledger, a page
/// in a directory beneath, a milestone's name without its number, a
/// letter in the number, a lower-case `m`, another directory, another
/// ending.
#[test]
fn a_milestone_s_page_is_named_by_its_milestone() {
    for (path, milestone) in [
        ("docs/planning/roadmap/M0.md", "M0"),
        ("docs/planning/roadmap/M24.md", "M24"),
        ("docs/planning/roadmap/M007.md", "M007"),
    ] {
        assert_eq!(milestone_of(path), Some(milestone), "{path}");
    }
    for not in [
        "docs/planning/roadmap/README.md",
        "docs/planning/roadmap/dropped-or-changed.md",
        "docs/planning/roadmap/done.tsv",
        "docs/planning/roadmap/old/M1.md",
        "docs/planning/roadmap/M.md",
        "docs/planning/roadmap/M1a.md",
        "docs/planning/roadmap/m1.md",
        "docs/planning/M1.md",
        "docs/planning/roadmap/M1.markdown",
        "docs/planning/roadmap.md",
    ] {
        assert_eq!(milestone_of(not), None, "{not}");
    }
}

/// Verifies: REQ-CI-6096, C-RECORDS-1. Technique: state-transition.
/// Oracle: specification -- REQ-CI-506, a row's part is its page's.
///
/// Pages given out of order, a page of no part, and the table's and the
/// milestones' rows: the milestones' pages read in the order of their
/// numbers (`M2` before `M10`), each with its milestone, two pages of one
/// number (`M02`, `M2`) in the order of their paths, the table's rows last
/// and in its part, a heading of a milestone inside the table leaving its
/// part as it is, and the opening page read for nothing.
#[test]
fn each_row_stands_in_its_page_s_part_and_the_pages_in_their_numbers_order() {
    let roadmap = Roadmap::new([
        (
            DROPPED_OR_CHANGED,
            "# Dropped or changed\n| M2.1 | merged into M10.1 | why |\n# M3 -- After\n| M3.1 | a |\n",
        ),
        (
            "docs/planning/roadmap/M10.md",
            "# M10 -- Ten\n| M10.1 | a | 1 | x |\n",
        ),
        (
            "docs/planning/roadmap/README.md",
            "| M9.1 | a row of no page | 1 | x |\n",
        ),
        (
            "docs/planning/roadmap/M2.md",
            "# M2 -- Two\n| M2.1 | a | 1 | x |\n",
        ),
        (
            "docs/planning/roadmap/M02.md",
            "# M2 -- Two again\n| M2.2 | a | 1 | x |\n",
        ),
    ]);
    let parts: Vec<(&str, &str, Part)> = roadmap
        .rows()
        .into_iter()
        .map(|row| (row.id, row.path, row.part))
        .collect();
    assert_eq!(
        parts,
        [
            ("M2.2", "docs/planning/roadmap/M02.md", Part::Milestones),
            ("M2.1", "docs/planning/roadmap/M2.md", Part::Milestones),
            ("M10.1", "docs/planning/roadmap/M10.md", Part::Milestones),
            ("M2.1", DROPPED_OR_CHANGED, Part::DroppedOrChanged),
            ("M3.1", DROPPED_OR_CHANGED, Part::DroppedOrChanged),
        ]
    );
    let pages: Vec<(&str, &str)> = roadmap
        .pages()
        .iter()
        .map(|page| (page.milestone, page.page.path))
        .collect();
    assert_eq!(
        pages,
        [
            ("M02", "docs/planning/roadmap/M02.md"),
            ("M2", "docs/planning/roadmap/M2.md"),
            ("M10", "docs/planning/roadmap/M10.md")
        ]
    );
    assert_eq!(
        roadmap.table().map(|page| page.path),
        Some(DROPPED_OR_CHANGED)
    );
    assert_eq!(roadmap.ledger(), None);
}

/// Verifies: C-RECORDS-1. Technique: partition. Oracle: specification --
/// a milestone's heading is a line of level one whose first word is `M`
/// and its number.
///
/// Each page's headings with their lines -- a milestone's own, a second
/// one, another milestone's in its page -- and the lines that are none: a
/// heading of level two, a heading of no milestone, a word that only
/// begins with `M`.
#[test]
fn a_page_s_headings_are_its_lines_of_level_one_naming_a_milestone() {
    let roadmap = Roadmap::new([
        (
            "docs/planning/roadmap/M1.md",
            "# M1 -- One\n## M1 -- not level one\n# Milestone one\n# M1x -- no\n# M2 -- in M1's page\n",
        ),
        ("docs/planning/roadmap/M3.md", "text\n# M3 -- Three\n# M3\n"),
    ]);
    assert_eq!(
        roadmap.headings(),
        [
            Heading {
                milestone: "M1",
                path: "docs/planning/roadmap/M1.md",
                line: 1
            },
            Heading {
                milestone: "M2",
                path: "docs/planning/roadmap/M1.md",
                line: 5
            },
            Heading {
                milestone: "M3",
                path: "docs/planning/roadmap/M3.md",
                line: 2
            },
            Heading {
                milestone: "M3",
                path: "docs/planning/roadmap/M3.md",
                line: 3
            },
        ]
    );
}

/// Verifies: C-LISTS-1, REQ-CI-6096. Technique: partition. Oracle:
/// specification -- a row's share done is the ledger's, nought where it
/// names none.
///
/// A row the ledger names, one it does not, one it names twice (the first
/// share stands), one whose share is no per cent, and a row written twice
/// in the pages, the first row's Days and mark standing; the ledger's line
/// for no row of the pages gives no row; no ledger at all gives nought.
#[test]
fn a_row_s_share_is_the_ledger_s_and_nought_where_it_names_none() {
    let pages = "# M1 -- One\n| M1.1 | built | 2 | x |\n| M1.2 | planned | 3 | x |\n\
                 | M1.3 | twice | 1 | x |\n| M1.4 | **Dropped 2026-12-20**: gone | 0 | x |\n\
                 | M1.1 | again | 9 | x |\n";
    let roadmap = Roadmap::new([
        ("docs/planning/roadmap/M1.md", pages),
        (
            DONE,
            "# Shares.\nM1.1\t100\nM1.3\t40\nM1.3\t90\nM1.4\tsoon\nM9.9\t5\n",
        ),
    ]);
    let rows = roadmap.milestones();
    let shares: Vec<(&str, u8)> = rows
        .iter()
        .map(|(id, row)| (id.as_str(), row.share))
        .collect();
    assert_eq!(
        shares,
        [("M1.1", 100), ("M1.2", 0), ("M1.3", 40), ("M1.4", 0)]
    );
    assert_eq!(
        rows["M1.1"],
        Milestone {
            days: Some("2".to_owned()),
            share: 100,
            closed: None
        },
        "an id's first row stands"
    );
    assert_eq!(
        rows["M1.4"].closed.as_ref().map(|closed| closed.mark),
        Some(Mark::Dropped)
    );
    let without = Roadmap::new([("docs/planning/roadmap/M1.md", pages)]);
    assert!(without.milestones().values().all(|row| row.share == 0));
}

/// Verifies: C-LISTS-1, C-RECORDS-1, C-TEST-44, C-CODE-44.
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
        "M0", "M.8", "M0.", "0.8", "M0.8a", "m0.8", "M0.8.1", "M0171", "M0.17a", " M0.8", "M0.8 ",
        "M", "",
    ] {
        assert!(!is_id(not), "{not}");
    }
}

/// Verifies: REQ-CI-6096. Technique: partition, boundary. Oracle:
/// specification -- the forms the table of what was dropped or changed
/// names its rows in, in the module's documentation, each from the
/// repository's roadmap.
///
/// Each way a clause names its rows -- one id, a list by `and`, by commas
/// and by both, a run by a hyphen and by `to`, the possessive -- and each
/// place a clause begins: the cell, a comma, a colon, a semicolon, a
/// parenthesis; and each place an id is no row the cell names: further on
/// in a clause's words, in another column, in a milestone's page. The
/// table runs over its whole page, past a heading of a milestone.
#[test]
fn the_table_of_what_was_dropped_or_changed_names_the_rows_its_clauses_begin_with() {
    let text = "# Dropped or changed\n\n| Was | Now | Why |\n| --- | --- | --- |\n\n\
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
                # M1 -- After\n  | M1.7 and M1.8 | indented, after a milestone's heading |\n";
    let roadmap = Roadmap::new([
        (DROPPED_OR_CHANGED, text),
        (M0, "# M0 -- Rows\n| M9.1 | a row of a page | 1 | x |\n"),
    ]);
    let named = roadmap.dropped_or_changed();
    for row in [
        "M0.9", "M15.1", "M15.2", "M15.36", "M15.37", "M15.38", "M15.41", "M16.1", "M16.2",
        "M16.3", "M6.1", "M6.2", "M6.4", "M3.66", "M3.70", "M3.71", "M3.72", "M22.5", "M22.240",
        "M10.2", "M10.4", "M10.21", "M10.13", "M8.2", "M4.21", "M9.21", "M5.5", "M5.120", "M4.4",
        "M1.7", "M1.8",
    ] {
        assert!(named.contains(row), "{row}");
    }
    for not in [
        "M0.28", "M15.3", "M15.39", "M15.40", "M6.5", "M3.67", "M3.73", "M22.7", "M8.5", "M9.1",
        "M6.x", "M6", "Mx.1", "W8", "",
    ] {
        assert!(!named.contains(not), "{not}");
    }
    assert!(
        !page("| M0.1 | merged |\n")
            .dropped_or_changed()
            .contains("M0.1"),
        "a milestone's page is no table of what was dropped or changed"
    );
}

/// Verifies: REQ-CI-6096. Technique: boundary, partition. Oracle:
/// specification -- a run is of one milestone, from its first row to its
/// last, its items counted as numbers.
///
/// The runs that name nothing, each ending the clause it stands in: two
/// milestones', backwards by one, a hyphen with nothing after it, `to`
/// with no id after it, with a run of another milestone after it or with
/// nothing at all, `to` before any id, and `and` and `to` in the
/// possessive; the narrowest run, one row written as a run both ways; and
/// a run wider than 64 bits count, held by its bounds and asked at both
/// ends, just past them and with its digits led by zeros.
#[test]
fn a_run_that_names_nothing_ends_its_clause_and_any_run_is_held_by_its_bounds() {
    let named = |cell: &str| {
        let text = format!("# Dropped or changed\n| {cell} |\n");
        table(&text).dropped_or_changed()
    };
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
/// that are none: just past 100, past what a byte holds and past what any
/// number holds, a sign, a fraction, a word, a space, nothing.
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
/// A line cut at its bars: none, a leading and a closing one, an escaped
/// one, two backslashes before a bar (the bar still escaped, as GitHub
/// reads it), and characters of more than one byte beside a bar.
#[test]
fn a_line_is_cut_at_every_bar_no_backslash_escapes() {
    assert_eq!(cells("no bar"), ["no bar"]);
    assert_eq!(cells("| a | b |"), ["", " a ", " b ", ""]);
    assert_eq!(cells("| a \\| b |"), ["", " a \\| b ", ""]);
    assert_eq!(cells("|a\\\\|b|"), ["", "a\\\\|b", ""]);
    assert_eq!(cells("|\u{e9}|\u{2014}|"), ["", "\u{e9}", "\u{2014}", ""]);
}

/// Verifies: C-RECORDS-1. Technique: partition, boundary. Oracle:
/// specification -- a row says at most one dated line of state, a mark
/// in bold that writes a day (the roadmap's rule, roadmapsplit).
///
/// The marks a row holds, counted: none; the state's own; a closing
/// mark; a history paragraph's beside the state's -- two; a bold stretch
/// with no day, one with a day the calendar has not, one whose day is cut
/// by its end; a day in plain words; a `**` left open; the supersession
/// still to come, whose bold stretch holds its day; a `**` in a code
/// span, one of a single backtick and one of two around a lone one, which
/// is code and bounds no bold; and a run of two backticks no run of its
/// length closes, which opens no code span and leaves the runs after it
/// to open theirs: a `**` in the span of one backtick that follows is
/// code still.
#[test]
fn a_row_s_dated_marks_are_its_bold_stretches_that_write_a_day() {
    for (line, marks) in [
        ("| M1.1 | an item | 1 | x |", 0),
        ("| M1.1 | an item **State 2026-12-24:** built | 1 | x |", 1),
        ("| M1.1 | gone **Dropped 2026-12-20**: why | 0 | x |", 1),
        (
            "| M1.1 | item **Amended 2026-12-20** (Q-1): more **State 2026-12-24:** built | 1 | x |",
            2,
        ),
        ("| M1.1 | **an item in bold** | 1 | x |", 0),
        ("| M1.1 | **State 2026-02-30:** never a day | 1 | x |", 0),
        ("| M1.1 | **State 2026-12-2**4 cut | 1 | x |", 0),
        ("| M1.1 | (dropped 2026-12-23, M22.295) | 1 | x |", 0),
        ("| M1.1 | **State 2026-12-24 left open | 1 | x |", 0),
        (
            "| M1.1 | **Superseded at stage B5 (2026-12-23,** 0300**):** later | 3 | x |",
            1,
        ),
        ("| M1.1 | **\u{e9}2026-12-24\u{e9}** | 1 | x |", 1),
        (
            "| M1.1 | `usr/libexec/**` and **State 2026-12-24:** built | 1 | x |",
            1,
        ),
        (
            "| M1.1 | `xoshiro256**` **State 2026-12-24:** a **Amended 2026-12-26** | 1 | x |",
            2,
        ),
        ("| M1.1 | ``a ` ** b`` **Dropped 2026-12-20** | 0 | x |", 1),
        ("| M1.1 | a `` b `x**` **State 2026-12-24:** c | 1 | x |", 1),
    ] {
        assert_eq!(dated_marks(line), marks, "{line}");
    }
}

/// Verifies: C-RECORDS-1. Technique: partition, boundary. Oracle:
/// specification -- a row holds four columns, `| ID | Item | Days | Source
/// |`; a share is the landing's statement, in the ledger, never a column
/// of the row (CONTRIBUTING \u{a7}9).
///
/// A row of today's form; the old form with its Done in per cent, in
/// days, as `60 %` and as `60%`; a bar escaped in an item, and one left
/// bare; an escaped bar at the line's end; a row not closed; a line of
/// nothing and one of bars alone.
#[test]
fn a_row_s_columns_are_counted_between_its_outer_bars() {
    for (line, counted) in [
        ("| M1.1 | an item | 1 | x |", 4),
        ("| M1.1 | an item | 3 | 40 | x |", 5),
        ("| M1.1 | an item | 2.75 | 0.5 | the brief, 2026-12-20 |", 5),
        ("| M22.5 | an item | 12 | 60 % | src |", 5),
        ("| M22.5 | an item | 60% | 12 | src |", 5),
        ("| M1.1 | `a \\| 2` | 1 | x |", 4),
        ("| M1.1 | `a | 2` | 1 | x |", 5),
        ("| M1.1 | an item | 1 | x \\|", 4),
        ("| M1.1 | 3 | 1 | x", 4),
        ("  | M1.1 | an item | 1 | x |  ", 4),
        ("", 0),
        ("|", 0),
        ("||", 1),
    ] {
        assert_eq!(columns(line), counted, "{line}");
    }
}

/// The headings a generated table's page holds: a milestone's, which
/// leaves the part as it is, and other lines of level one and two.
const HEADINGS: [&str; 4] = [
    "# Dropped or changed",
    "# M1 -- A",
    "## Dropped or changed",
    "#### M2",
];

/// Lines of a generated page that hold bars and are no row: a table's
/// head and rule, text before the first bar, ids not of the form, a
/// leading bar a backslash escapes.
const NO_ROWS: [&str; 6] = [
    "| ID | Item | Days | Source |",
    "|----|------|------|--------|",
    "text | M0.1 | 1 | x |",
    "| Mx.1 | a | 1 | x |",
    "| M0.1x | a | 1 | x |",
    "\\| M0.1 | a | 1 | x |",
];

/// How a generated row ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// With its closing bar: the row has its Days where it was written.
    Closed,
    /// With no bar: the row has no Days.
    Open,
    /// With a bar a backslash escapes, which closes nothing: the row has
    /// no Days.
    Escaped,
}

/// A line of a generated page.
#[derive(Debug, Clone)]
enum Line {
    /// A heading of [`HEADINGS`].
    Heading(&'static str),
    /// A row: its id's milestone and item, its item's text, its Days where
    /// it is written with them, whether it is indented, and how it ends.
    Row(u32, u32, String, Option<String>, bool, End),
    /// A line that is no row and no heading.
    Other(String),
}

/// Lines of a page, of every kind.
fn line() -> impl Strategy<Value = Line> {
    prop_oneof![
        proptest::sample::select(HEADINGS.to_vec()).prop_map(Line::Heading),
        (
            0_u32..40,
            0_u32..400,
            "[a-z `|\\\\]{0,12}",
            proptest::option::of("[0-9a-z]{0,3}"),
            any::<bool>(),
            proptest::sample::select(vec![End::Closed, End::Open, End::Escaped]),
        )
            .prop_map(|(milestone, item, words, days, indented, end)| {
                Line::Row(milestone, item, words, days, indented, end)
            }),
        proptest::sample::select(NO_ROWS.to_vec()).prop_map(|line| Line::Other(line.to_owned())),
        "[a-z #M.0-9]{0,16}".prop_map(Line::Other),
    ]
}

/// The text of a generated row, given by the fields of its [`Line::Row`],
/// and the Days the reader is to give it.
fn written(
    (milestone, item, words, days, indented, end): (u32, u32, &str, Option<&str>, bool, End),
) -> (String, Option<String>) {
    let indent = if indented { "   " } else { "" };
    let Some(days) = days else {
        // A row without its Days has no bar in its item: counted from the
        // end, a bar there would make one of its words the Days.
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
    // The item's text runs up to the bar after it, so that a backslash it
    // ends with escapes that bar, and a cell of words follows it, which the
    // item takes in where it does: counted from the end, the Days stays
    // where it is.
    let close = match end {
        End::Closed => " |",
        End::Open => "",
        End::Escaped => " \\|",
    };
    (
        format!("{indent}| M{milestone}.{item} | {words}| more | {days} | x{close}"),
        (end == End::Closed).then(|| days.to_owned()),
    )
}

/// The text of the generated `lines` and the rows the reader is to read
/// from it in the part `part`: each row's id, line and Days.
fn generated(lines: &[Line]) -> (String, Vec<(String, usize, Option<String>)>) {
    let mut page = Vec::new();
    let mut expected = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        match line {
            Line::Heading(heading) => page.push((*heading).to_owned()),
            Line::Row(milestone, item, words, days, indented, end) => {
                let (text, days) =
                    written((*milestone, *item, words, days.as_deref(), *indented, *end));
                page.push(text);
                expected.push((format!("M{milestone}.{item}"), index + 1, days));
            }
            Line::Other(other) => page.push(other.clone()),
        }
    }
    let text = page.iter().flat_map(|line| [line.as_str(), "\n"]).collect();
    (text, expected)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: C-LISTS-1, C-RECORDS-1. Technique: property. Oracle:
    /// specification -- the roadmap's table form and its parts, each row's
    /// id, page, line, part and Days known from the form and the page it
    /// was written in.
    ///
    /// A milestone's page and the table's, each of headings, rows -- with
    /// and without their Days, indented or not, closed, open or ending in
    /// an escaped bar, their items holding bars, escaped or not, and
    /// backslashes -- lines with bars that are no row, and other lines, are
    /// read as the rows they were made of: every row of the milestone's
    /// page in the milestones' part, every row of the table's in its.
    #[test]
    fn the_pages_are_read_as_the_rows_they_were_made_of(
        milestone in proptest::collection::vec(line(), 0..30),
        dropped in proptest::collection::vec(line(), 0..30),
    ) {
        let (milestone_text, milestone_rows) = generated(&milestone);
        let (table_text, table_rows) = generated(&dropped);
        let roadmap = Roadmap::new([(M0, milestone_text.as_str()), (DROPPED_OR_CHANGED, table_text.as_str())]);
        let expected: Vec<(String, String, usize, Part, Option<String>)> = milestone_rows
            .into_iter()
            .map(|(id, line, days)| (id, M0.to_owned(), line, Part::Milestones, days))
            .chain(table_rows.into_iter().map(|(id, line, days)| {
                (id, DROPPED_OR_CHANGED.to_owned(), line, Part::DroppedOrChanged, days)
            }))
            .collect();
        let read: Vec<(String, String, usize, Part, Option<String>)> = roadmap
            .rows()
            .iter()
            .map(|row: &Row<'_>| {
                (row.id.to_owned(), row.path.to_owned(), row.line, row.part, row.days.map(ToOwned::to_owned))
            })
            .collect();
        prop_assert_eq!(read, expected);
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: C-RECORDS-1, REQ-CI-6096. Technique: property. Oracle:
    /// specification -- a row stands in its milestone's page, once (the
    /// roadmap kept one page a milestone, roadmapsplit).
    ///
    /// Rows of distinct ids over many milestones, each written into its
    /// milestone's page in any order of the pages: every id is read once,
    /// none lost and none doubled, from the page its milestone names.
    #[test]
    fn every_row_is_read_once_from_its_milestone_s_page(
        ids in proptest::collection::btree_set((0_u32..12, 0_u32..60), 0..80),
        reversed in any::<bool>(),
    ) {
        let mut pages: BTreeMap<u32, String> = BTreeMap::new();
        for (milestone, item) in &ids {
            let row = format!("| M{milestone}.{item} | an item | 1 | x |\n");
            pages
                .entry(*milestone)
                .or_insert_with(|| format!("# M{milestone} -- A\n"))
                .push_str(&row);
        }
        let paths: BTreeMap<u32, String> = pages
            .keys()
            .map(|milestone| (*milestone, format!("docs/planning/roadmap/M{milestone}.md")))
            .collect();
        let mut files: Vec<(&str, &str)> = pages
            .iter()
            .map(|(milestone, text)| (paths[milestone].as_str(), text.as_str()))
            .collect();
        if reversed {
            files.reverse();
        }
        let roadmap = Roadmap::new(files);
        let read: Vec<(String, String)> = roadmap
            .rows()
            .into_iter()
            .map(|row| (row.id.to_owned(), row.path.to_owned()))
            .collect();
        let once: BTreeSet<&String> = read.iter().map(|(id, _)| id).collect();
        prop_assert_eq!(once.len(), read.len(), "an id read twice");
        prop_assert_eq!(read.len(), ids.len(), "a row lost");
        for (id, path) in &read {
            let milestone = id.split('.').next().unwrap_or_default();
            prop_assert_eq!(milestone_of(path), Some(milestone));
        }
    }
}

/// A row or a run a generated clause names: its milestone, its first item,
/// how many items it runs on past it, and whether a run is written with a
/// hyphen or with `to`.
type Named = (u64, u64, u64, bool);

/// A generated clause: what it names, joined by `and` or `, and`, whether
/// its last is in the possessive, the prose after them, the row that prose
/// refers to, which the clause does not name, and the separator before the
/// next clause.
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
    /// Verifies: REQ-CI-6096. Technique: property. Oracle: specification
    /// -- the forms of the module's documentation: the rows a cell's
    /// clauses are made to begin with are the rows the reader names, and no
    /// other.
    ///
    /// Lines of the table of what was dropped or changed, each a first cell
    /// of clauses after commas, colons, semicolons and parentheses, each
    /// clause rows and runs written with a hyphen or with `to`, joined by
    /// `and`, its last in the possessive or not, then prose and a row it
    /// refers to, which it does not name: every row of the milestones and
    /// items the clauses draw from is named exactly where a clause holds
    /// it.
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
        let rows: Vec<String> = lines
            .iter()
            .map(|clauses| {
                let cell: Vec<String> = clauses.iter().map(clause).collect();
                format!("| {} | gone | why |\n", cell.concat())
            })
            .collect();
        let text = format!("# Dropped or changed\n| Was | Now | Why |\n{}", rows.concat());
        let named = Roadmap::new([
            (DROPPED_OR_CHANGED, text.as_str()),
            (M0, "| M0.0 | a milestone's row | 1 | x |\n"),
        ])
        .dropped_or_changed();
        for milestone in 0_u64..3 {
            for item in 0_u64..18 {
                let listed = lines.iter().flatten().flat_map(|clause| &clause.0).any(
                    |(of, first, on, _)| *of == milestone && *first <= item && item <= first + on,
                );
                let row = format!("M{milestone}.{item}");
                prop_assert_eq!(named.contains(&row), listed, "{} in\n{}", row, text);
            }
        }
    }
}

/// Partition over the marks a row is closed by, each with its boundaries:
/// every word of the marks, the rows named after `into` and after `by`,
/// into one row and into several, each reason form after the rows, a mark
/// that names no rows, the first mark of two; and what closes nothing --
/// another bold word, a word of the marks in lower case, a day the
/// calendar has not, a supersession still to come (`at stage B5`), the
/// mark's word without its day, an id's second line naming the row again.
/// The oracle is the roadmap's own marks, as its rule for dropped and
/// changed items writes them.
/// Verifies: C-LISTS-1
#[test]
fn a_roadmap_row_says_whether_the_plan_closed_it_unbuilt() {
    let text = "# M1 -- Marks\n| ID | Item | Days | Source |\n|----|------|------|--------|\n\
                | M1.1 | gone **Dropped 2026-12-20** (owner): the reason | 0 | x |\n\
                | M1.2 | moved **Merged 2026-12-22** into M4.39 (planreconcile): one block | 0 | x |\n\
                | M1.3 | split **Merged 2026-12-17** into M10.30 and M10.31: both | 0 | x |\n\
                | M1.4 | **Merged 2026-12-17** into M3.78-M3.100; accepted | 0 | x |\n\
                | M1.5 | **Merged 2026-12-17** into M9.6. | 0 | x |\n\
                | M1.6 | **Dropped 2026-12-01** first, **Merged 2026-12-02** into M0.1 | 0 | x |\n\
                | M1.7 | **a summary cuts no value**, planned | 1 | x |\n\
                | M1.8 | **Dropped 2026-02-30** never a day | 1 | x |\n\
                | M1.9 | **Merged 2026-12-17** into (nothing) | 0 | x |\n\
                | M1.10 | the **Dropped** mark explained | 1 | x |\n\
                | M1.11 | **Merged 2026-12-17**, then kept | 0 | x |\n\
                | M1.12 | the last **Dropped | 1 | x |\n\
                | M1.13 | planned | 1 | x |\n\
                | M1.13 | merged into M1.1 **Merged 2026-12-22** into M1.1 | x |\n\
                | M1.14 | **Superseded 2026-12-16** by M5.68 (Q-492): reflected | 0 | x |\n\
                | M1.15 | **Replaced 2026-12-12** by M18.10-M18.12: the CA | 0 | x |\n\
                | M1.16 | **Folded 2026-12-23** into M22.271 (the engine) | 0 | x |\n\
                | M1.17 | **Absorbed 2026-12-16** by M9.28: one store | 0 | x |\n\
                | M1.18 | **Superseded 2026-12-12** with the emulation (Q-375) | 2 | x |\n\
                | M1.19 | **Superseded at stage B5 (2026-12-23,** 0300**):** later | 3 | x |\n\
                | M1.20 | **dropped 2026-12-18** in lower case | 1 | x |\n\
                | M1.21 | **Dropped 2026-1x-18** no day's shape | 1 | x |\n";
    let rows = page(text).milestones();
    let closed = |mark: Mark, day: &str, to: Option<&str>| {
        Some(Closed {
            mark,
            day: day.to_owned(),
            to: to.map(str::to_owned),
        })
    };
    let said: Vec<(&str, Option<Closed>)> = rows
        .iter()
        .map(|(id, row)| (id.as_str(), row.closed.clone()))
        .collect();
    assert_eq!(
        said,
        [
            ("M1.1", closed(Mark::Dropped, "2026-12-20", None)),
            ("M1.10", None),
            ("M1.11", closed(Mark::Merged, "2026-12-17", None)),
            ("M1.12", None),
            ("M1.13", None),
            (
                "M1.14",
                closed(Mark::Superseded, "2026-12-16", Some("M5.68"))
            ),
            (
                "M1.15",
                closed(Mark::Replaced, "2026-12-12", Some("M18.10-M18.12"))
            ),
            ("M1.16", closed(Mark::Folded, "2026-12-23", Some("M22.271"))),
            ("M1.17", closed(Mark::Absorbed, "2026-12-16", Some("M9.28"))),
            ("M1.18", closed(Mark::Superseded, "2026-12-12", None)),
            ("M1.19", None),
            ("M1.2", closed(Mark::Merged, "2026-12-22", Some("M4.39"))),
            ("M1.20", None),
            ("M1.21", None),
            (
                "M1.3",
                closed(Mark::Merged, "2026-12-17", Some("M10.30 and M10.31"))
            ),
            (
                "M1.4",
                closed(Mark::Merged, "2026-12-17", Some("M3.78-M3.100"))
            ),
            ("M1.5", closed(Mark::Merged, "2026-12-17", Some("M9.6"))),
            ("M1.6", closed(Mark::Dropped, "2026-12-01", None)),
            ("M1.7", None),
            ("M1.8", None),
            ("M1.9", closed(Mark::Merged, "2026-12-17", None)),
        ]
    );
    assert_eq!(
        Mark::ALL.map(|mark| (mark.word(), mark.verb())),
        [
            ("Dropped", "dropped"),
            ("Merged", "merged"),
            ("Superseded", "superseded"),
            ("Replaced", "replaced"),
            ("Folded", "folded"),
            ("Absorbed", "absorbed"),
        ]
    );
}

/// The repository's roadmap, read from the workspace's pages.
fn repository() -> Files {
    Files::read(std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/planning/roadmap"
    )))
    .expect("the roadmap's pages")
}

/// The rows of `rows` the plan counts no days for -- Days 0 and no share
/// done -- that no mark closes, by their ids.
fn unmarked_without_days(rows: &BTreeMap<String, Milestone>) -> Vec<&str> {
    rows.iter()
        .filter(|(_, row)| {
            row.days.as_deref() == Some("0") && row.share == 0 && row.closed.is_none()
        })
        .map(|(id, _)| id.as_str())
        .collect()
}

/// The rows of the repository's roadmap with Days 0 and no share done whose
/// own work goes on, so that no mark closes them, each with why it counts
/// no days (the roadmap's rule, amended 2026-12-25).
const OPEN_WITHOUT_DAYS: [(&str, &str); 10] = [
    (
        "M0.527",
        "the standing row of upkeep, whose days are counted per year (decision 0412)",
    ),
    (
        "M2.25",
        "waits for the owner's answer J3, the release key's further roles",
    ),
    (
        "M22.133",
        "its estimate is within M22.8's days until the coordinator splits it",
    ),
    ("M22.338", AFTER_ONE_POINT_ZERO),
    ("M22.339", AFTER_ONE_POINT_ZERO),
    ("M22.34", "a standing row whose days are counted from 1.0"),
    ("M22.340", AFTER_ONE_POINT_ZERO),
    ("M22.341", AFTER_ONE_POINT_ZERO),
    (
        "M22.775",
        "REQ-LOGIN-171's anchor, its days not yet estimated: how a device is taken from a \
         person at the back is decided (the coordinator's ruling of 2026-12-31 05:00)",
    ),
    ("M6.38", AFTER_ONE_POINT_ZERO),
];

/// Why a row of a person's credentials after 1.0 counts no days: decision
/// 0316 (point 12) puts its work after 1.0, and its days are counted from
/// then.
const AFTER_ONE_POINT_ZERO: &str =
    "work after 1.0 by decision 0316, point 12, whose days are counted from 1.0";

/// Example over the repository's roadmap (the coordinator's rulings of
/// 2026-12-25 on the review of registerratchet): the rows the plan closed
/// are written in the roadmap rule's one form and read closed -- M15.35
/// dropped, M5.86 dropped for the pooler's rows, M4.84 replaced by the
/// peripheral rows that carry its work, M3.4 merged into the command-line
/// standard's row, M15.64 superseded at the exit from Debian. The oracle is
/// the rulings.
/// Verifies: REQ-CI-482. Technique: scenario. Oracle: the coordinator's
/// rulings.
#[test]
fn the_rows_the_plan_closed_are_read_closed_in_the_repository_s_roadmap() {
    let files = repository();
    let rows = files.roadmap().milestones();
    let closed = |id: &str| rows.get(id).and_then(|row| row.closed.clone());
    let mark = |mark, day: &str, to: Option<&str>| {
        Some(Closed {
            mark,
            day: day.to_owned(),
            to: to.map(str::to_owned),
        })
    };
    assert_eq!(closed("M15.35"), mark(Mark::Dropped, "2026-12-18", None));
    assert_eq!(closed("M5.86"), mark(Mark::Dropped, "2026-12-21", None));
    assert_eq!(
        closed("M4.84"),
        mark(
            Mark::Replaced,
            "2026-12-22",
            Some("M4.98, M22.163, M22.164, M21.40, M4.99, M22.169, M8.40 and M4.100")
        )
    );
    assert_eq!(
        closed("M3.4"),
        mark(Mark::Merged, "2026-12-13", Some("M3.44"))
    );
    assert_eq!(
        closed("M15.64"),
        mark(Mark::Superseded, "2026-12-23", Some("M24.4"))
    );
}

/// Partition over a row's Days, share and mark: Days 0 and no share with
/// no mark is named; with a mark, with days, with a share done, or with no
/// columns, it is not. The oracle is the roadmap's rule, amended
/// 2026-12-25: a row the plan counts nothing for is closed by its mark.
/// Verifies: REQ-CI-795. Technique: partition.
#[test]
fn a_row_the_plan_counts_no_days_for_and_no_mark_closes_is_named() {
    let roadmap = Roadmap::new([
        (
            M0,
            "| M0.1 | open, nothing counted | 0 | x |\n\
             | M0.2 | **Dropped 2026-12-20**: gone | 0 | x |\n\
             | M0.3 | **Merged 2026-12-20** into M0.5 | 0 | x |\n\
             | M0.4 | open | 3 | x |\n\
             | M0.5 | built | 0 | x |\n\
             | M0.6 | **Superseded at stage B5 (2026-12-23,** 0300**):** later | 0 | x |\n\
             | M0.7 | short |\n",
        ),
        (DONE, "M0.5\t100\n"),
    ]);
    assert_eq!(
        unmarked_without_days(&roadmap.milestones()),
        ["M0.1", "M0.6"]
    );
}

/// Example over the repository's roadmap: every row of Days 0 and no share
/// done that no mark closes is one whose own work goes on, named with why
/// ([`OPEN_WITHOUT_DAYS`]); a new one is named here, to be marked or named
/// (the coordinator's ruling of 2026-12-25, fix round 2).
/// Verifies: REQ-CI-795. Technique: scenario. Oracle: the roadmap's rule
/// for dropped and changed items.
#[test]
fn the_rows_the_plan_counts_no_days_for_are_closed_or_named() {
    let files = repository();
    let rows = files.roadmap().milestones();
    let named: Vec<&str> = OPEN_WITHOUT_DAYS.iter().map(|(id, _)| *id).collect();
    assert_eq!(
        unmarked_without_days(&rows),
        named,
        "a row of Days 0 and no share done without a mark is closed unbuilt: write its mark (the \
         roadmap's rule), or, where its own work goes on, name it in OPEN_WITHOUT_DAYS with why"
    );
}

/// Example over the repository's roadmap: every row stands once, in its
/// milestone's page, every page holds a row, and every row the ledger
/// gives a share is one of them (the roadmap kept one page a milestone,
/// roadmapsplit).
/// Verifies: C-RECORDS-1, REQ-CI-6096. Technique: scenario. Oracle:
/// specification -- one id, one row, found where its number says.
#[test]
fn every_row_of_the_repository_s_roadmap_stands_once_in_its_milestone_s_page() {
    let files = repository();
    let roadmap = files.roadmap();
    let rows: Vec<Row<'_>> = roadmap
        .rows()
        .into_iter()
        .filter(|row| row.part == Part::Milestones)
        .collect();
    let mut seen = BTreeSet::new();
    for row in &rows {
        assert!(seen.insert(row.id), "{} stands twice", row.id);
        assert_eq!(
            milestone_of(row.path),
            row.id.split('.').next(),
            "{} stands in {}",
            row.id,
            row.path
        );
    }
    assert!(
        roadmap
            .pages()
            .iter()
            .all(|page| rows.iter().any(|row| row.path == page.page.path)),
        "a milestone's page holds no row"
    );
    let ledger = roadmap.ledger().expect("the ledger of the shares done");
    for entry in super::done::entries(ledger.text) {
        let entry = entry.expect("every line of the ledger an entry");
        assert!(
            seen.contains(entry.row),
            "the ledger names {}, no row",
            entry.row
        );
        assert!(
            entry.share().is_some_and(|share| share > 0),
            "{}",
            entry.row
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Property (robustness, over the marks' reader): any page, its lines
    /// built of a row's id, the marks' words, days and cells' bars in any
    /// order, is read without a panic, and every mark read names a day the
    /// calendar has and, for a merge, rows.
    /// Verifies: C-LISTS-1
    #[test]
    fn any_roadmap_text_is_read_without_a_panic(
        lines in proptest::collection::vec(
            proptest::collection::vec(
                prop_oneof![
                    Just("| M0.1 |".to_owned()),
                    Just("**Dropped ".to_owned()),
                    Just("**Merged ".to_owned()),
                    Just("2026-12-20".to_owned()),
                    Just("**Replaced ".to_owned()),
                    Just("** into ".to_owned()),
                    Just("** by ".to_owned()),
                    Just(" | 0 | x |".to_owned()),
                    ".{0,12}",
                ],
                0..8,
            ),
            0..6,
        ),
    ) {
        let text = lines.iter().map(|line| line.concat()).collect::<Vec<_>>().join("\n");
        for row in page(&text).milestones().into_values() {
            if let Some(closed) = row.closed {
                prop_assert!(super::calendar_day(&closed.day), "{}", closed.day);
                prop_assert!(closed.to.is_none_or(|to| !to.is_empty()));
            }
        }
        for row in page(&text).rows() {
            prop_assert!(dated_marks(row.text) <= row.text.matches("**").count() / 2);
        }
    }
}
