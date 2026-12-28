// SPDX-License-Identifier: Apache-2.0

//! The register of technology choices, read: the table under the heading
//! `## Technology choices` of [`REGISTER`], its rows and the day each was
//! last looked at, and [`lapsed`], the rows whose look is more than
//! [`LOOK_DAYS`] days old, which the CI's scheduled job `technology-choices`
//! says. The one reader of the register: the rules C-TECHNOLOGY-1 and
//! C-TECHNOLOGY-2 read it by it too (`documents::technology`).
//!
//! The scheduled job's program counts this reader as its own code
//! ([`SOURCES`]): a program that cannot read a line's register fails that
//! line's job until it is renewed, and a machine renews it when the line
//! changed its own code. So the reader reaches no module of the crate but
//! the page's reader and the day's, and the day's reaches the reader of a
//! day as the repository writes one alone (`atomos_roadmap::day`), and a
//! change elsewhere renews no machine's program.

use pulldown_cmark::HeadingLevel;

use crate::day::Day;
use crate::markdown::{cells, read};

/// The files of this reader, each by its path in the workspace and as the
/// crate was built from it: this module, the page's reader and the day's,
/// and the reader of a day as the repository writes one, which the day's
/// reads by: together they reach no other module.
pub const SOURCES: [(&str, &[u8]); 4] = [
    (
        "crates/atomos-conformance/src/technology_register.rs",
        include_bytes!("technology_register.rs"),
    ),
    (
        "crates/atomos-conformance/src/markdown.rs",
        include_bytes!("markdown.rs"),
    ),
    (
        "crates/atomos-conformance/src/day.rs",
        include_bytes!("day.rs"),
    ),
    (
        "crates/atomos-roadmap/src/day.rs",
        atomos_roadmap::day::SOURCE,
    ),
];

/// The page that keeps the register, from the repository's root.
pub const REGISTER: &str = "docs/planning/performance.md";

/// The heading of its section.
const SECTION: &str = "Technology choices";

/// How many days a look lasts: seven rounds of the standing review, which
/// takes two layers a round, walk every layer within it (oldtechnology,
/// §7).
pub const LOOK_DAYS: i64 = 60;

/// The register's columns, in their order.
const COLUMNS: [&str; 6] = [
    "Layer",
    "Choice",
    "Chosen by",
    "Alternatives compared",
    "Open gap, carried by",
    "Looked at",
];

/// A row of the register, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Row<'a> {
    /// Its line, from one.
    pub(crate) line: usize,
    /// Its cells, in the order of [`COLUMNS`].
    pub(crate) cells: [&'a str; 6],
}

impl<'a> Row<'a> {
    /// The layer and the choice: what names the row.
    pub(crate) fn key(&self) -> (&'a str, &'a str) {
        (self.cells[0], self.cells[1])
    }

    /// The records that chose it.
    pub(crate) fn chosen_by(&self) -> &'a str {
        self.cells[2]
    }

    /// The alternatives compared, each attributed to its record.
    pub(crate) fn alternatives(&self) -> &'a str {
        self.cells[3]
    }

    /// The open gap, and the rows that carry it.
    pub(crate) fn carried_by(&self) -> &'a str {
        self.cells[4]
    }

    /// The day it was last looked at, as written.
    pub(crate) fn looked_at(&self) -> &'a str {
        self.cells[5]
    }
}

/// The register a page holds: its rows, and what is wrong with its form,
/// each by its line.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Register<'a> {
    /// The line of its columns' head; none where the page holds no table.
    pub(crate) head: Option<usize>,
    /// Its rows of the right number of cells.
    pub(crate) rows: Vec<Row<'a>>,
    /// What is wrong with its form: the line, from one, and what.
    pub(crate) wrong: Vec<(usize, String)>,
}

/// Whether `cell` is a cell of a table's delimiter row: hyphens, a colon
/// at either end where the column is aligned.
pub(crate) fn is_delimiter(cell: &str) -> bool {
    let dashes = cell.strip_prefix(':').unwrap_or(cell);
    let dashes = dashes.strip_suffix(':').unwrap_or(dashes);
    !dashes.is_empty() && dashes.bytes().all(|byte| byte == b'-')
}

/// The register `text` holds: the first table of its section `##
/// Technology choices`, its head, its delimiter row, and its rows to its
/// first line that is no row. A row of a table further down the section is
/// wrong: the section holds the one table, so that no row stands where
/// neither rule nor the scheduled job reads it.
pub(crate) fn register(text: &str) -> Register<'_> {
    let page = read(text);
    let sections: Vec<(usize, bool)> = page
        .headings
        .iter()
        .filter(|heading| heading.level == HeadingLevel::H2)
        .map(|heading| (heading.start, heading.text == SECTION))
        .chain(std::iter::once((text.len(), false)))
        .collect();
    let Some(section) = sections
        .windows(2)
        .find(|pair| pair[0].1)
        .map(|pair| pair[0].0..pair[1].0)
    else {
        return Register {
            wrong: vec![(
                0,
                format!("has no \"## {SECTION}\" section, the register of D-20261224-0545-5"),
            )],
            ..Register::default()
        };
    };
    let first = page.line(section.start);
    let mut lines = text[section]
        .lines()
        .enumerate()
        .map(|(index, line)| (first + index, line))
        .skip_while(|(_, line)| !line.trim_start().starts_with('|'));
    let Some((head, said)) = lines.next() else {
        return Register {
            wrong: vec![(first, format!("holds no table under \"## {SECTION}\""))],
            ..Register::default()
        };
    };
    let mut register = Register {
        head: Some(head),
        ..Register::default()
    };
    if cells(said) != COLUMNS {
        register.wrong.push((
            head,
            format!(
                "heads the register with other columns than {}, in this order",
                COLUMNS.join(", ")
            ),
        ));
        return register;
    }
    let delimited = lines.next().filter(|(_, said)| {
        let cells = cells(said);
        cells.len() == COLUMNS.len() && cells.iter().all(|cell| is_delimiter(cell))
    });
    if delimited.is_none() {
        register.wrong.push((
            head + 1,
            "is no delimiter row `| --- |` of the register's six columns, under its head"
                .to_owned(),
        ));
        return register;
    }
    let mut last = head + 1;
    for (line, said) in lines
        .by_ref()
        .take_while(|(_, line)| line.trim_start().starts_with('|'))
    {
        last = line;
        match <[&str; 6]>::try_from(cells(said)) {
            Ok(cells) => register.rows.push(Row { line, cells }),
            Err(cells) => register.wrong.push((
                line,
                format!(
                    "is a row of {} cells, and the register has {} columns",
                    cells.len(),
                    COLUMNS.len()
                ),
            )),
        }
    }
    register.wrong.extend(
        lines
            .filter(|(_, line)| line.trim_start().starts_with('|'))
            .map(|(line, _)| {
                (
                    line,
                    format!(
                        "is a row of a table after the register, which ends at line {last}: the \
                         section \"## {SECTION}\" holds its one table, and a row apart from it is \
                         read by no rule and no job"
                    ),
                )
            }),
    );
    register
}

/// Why the register could not be read for its looks: a gate refuses each
/// of these as C-TECHNOLOGY-1's, so that the scheduled job meets one only
/// where the commit it reads was never gated.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// The page is not there.
    #[error("{REGISTER} is not there (C-TECHNOLOGY-1)")]
    Absent,
    /// The register is out of its form.
    #[error("{REGISTER}:{line}: {said} (C-TECHNOLOGY-1)")]
    Unformed {
        /// The line, from one; nought for the page.
        line: usize,
        /// What is wrong there.
        said: String,
    },
    /// The register holds no row.
    #[error("{REGISTER} holds no row of its register of technology choices (C-TECHNOLOGY-1)")]
    Empty,
}

/// Each row of the register `page` holds -- the bytes of [`REGISTER`], none
/// where the tree has no such file -- last looked at more than
/// [`LOOK_DAYS`] days before `today`, as the scheduled job says it. A row
/// whose day is no day of the calendar is C-TECHNOLOGY-1's, which every
/// gate holds.
///
/// # Errors
///
/// The page is not there, its register is out of its form, or holds no
/// row: no look of it can be counted.
pub fn lapsed(page: Option<&[u8]>, today: Day) -> Result<Vec<String>, Unread> {
    let bytes = page.ok_or(Unread::Absent)?;
    let text = String::from_utf8_lossy(bytes);
    let register = register(&text);
    if register.rows.is_empty() {
        return Err(register
            .wrong
            .into_iter()
            .next()
            .map_or(Unread::Empty, |(line, said)| Unread::Unformed {
                line,
                said,
            }));
    }
    Ok(register
        .rows
        .iter()
        .filter_map(|row| {
            let day = Day::written(row.looked_at())?;
            let age = today.days_since(day);
            let (layer, choice) = row.key();
            (age > LOOK_DAYS).then(|| {
                format!(
                    "{REGISTER}:{}: {layer}, \"{choice}\": last looked at on {day}, {age} days ago, \
                     more than {LOOK_DAYS}: look at it again against the newest stable state of \
                     the art (D-20261224-0545-5)",
                    row.line
                )
            })
        })
        .collect())
}
