// SPDX-License-Identifier: Apache-2.0

//! The register of technology choices, read: the table under the heading
//! `## Technology choices` of [`REGISTER`], its rows and the day each was
//! last looked at, and [`looks`], each row's look with the day it lapses,
//! [`LOOK_DAYS`] days after it, which the CI's upstream watch makes a dated
//! work item of (decision 0412 point 3). The one reader of the register:
//! the rules C-TECHNOLOGY-1 and C-TECHNOLOGY-2 read it by it too
//! (`documents::technology`).

use pulldown_cmark::HeadingLevel;

use crate::day::Day;
use crate::markdown::{cells, read};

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

atomos_error::error! {
    /// Why the register could not be read for its looks: a gate refuses each
    /// of these as C-TECHNOLOGY-1's, so that the watch meets one only where the
    /// checkout it reads was never gated.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
}

/// A row's look: where the row stands, what it names, and the day it was
/// last looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Look {
    /// Its line, from one.
    pub line: usize,
    /// Its layer.
    pub layer: String,
    /// Its choice.
    pub choice: String,
    /// The day it was last looked at.
    pub looked: Day,
}

impl Look {
    /// The first day the look has lapsed: more than [`LOOK_DAYS`] days
    /// after it.
    #[must_use]
    pub fn lapses(&self) -> Day {
        self.looked.plus(LOOK_DAYS + 1)
    }
}

/// Each row of the register `page` holds -- the bytes of [`REGISTER`], none
/// where the tree has no such file -- with the day it was last looked at.
/// A row whose day is no day of the calendar is C-TECHNOLOGY-1's, which
/// every gate holds, and has no look.
///
/// # Errors
///
/// The page is not there, its register is out of its form, or holds no
/// row: no look of it can be read.
pub fn looks(page: Option<&[u8]>) -> Result<Vec<Look>, Unread> {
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
            let (layer, choice) = row.key();
            Some(Look {
                line: row.line,
                layer: layer.to_owned(),
                choice: choice.to_owned(),
                looked: Day::written(row.looked_at())?,
            })
        })
        .collect())
}
