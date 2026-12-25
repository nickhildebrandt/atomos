// SPDX-License-Identifier: Apache-2.0

//! §13, the register of technology choices (the owner, 2026-12-24 05:45,
//! D-20261224-0545-5: "everywhere and always, look for old technology in
//! use and for speed to gain"; rules C-TECHNOLOGY-1 and C-TECHNOLOGY-2).
//!
//! `docs/planning/performance.md` keeps, under its heading `## Technology
//! choices`, one table: a row for each choice of a layer of the system,
//! with the records that chose it, the alternatives they compared, the
//! roadmap row or the owner's open question that carries an open gap, and
//! the day the choice was last looked at against the newest stable state
//! of the art. A dated decision of the coordination's, `D-<date>-<n>`,
//! lives outside the repository: a row names it for its words, and no rule
//! reaches it.
//!
//! - **C-TECHNOLOGY-1** holds the register to what it says, in one tree:
//!   its columns and their delimiter row; every layer of the register with
//!   a row and no row of another; each choice named once in its layer;
//!   every decision and measurement a row links a record of
//!   `docs/decisions/` or `docs/measurements/`, every decision in force,
//!   every question that chose settled, and every record an alternative is
//!   attributed to, `(0050, 0139)`, one the row's "Chosen by" names; a
//!   choice no record made carried; every carrier a row of the roadmap's
//!   milestones or an open question of `docs/QUESTIONS.md`; and every look
//!   a day of the calendar.
//! - **C-TECHNOLOGY-2** holds what a change writes: a row it adds or
//!   changes says a look of at most [`LOOK_DAYS`] days before the day of
//!   the run, and none after it but the one day a time zone east of UTC is
//!   ahead. A record's file renamed or a carrier renumbered is no change
//!   of the row ([`compared`]).
//! - A row nobody touches grows old with the calendar, not with a change:
//!   that is no gate's to refuse (archreview-r48, R48-4: a check whose
//!   verdict a date turns red fails every lane at once). [`lapsed`] names
//!   each such row for the CI's scheduled job `technology-choices`, which
//!   the driver hands the day.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use pulldown_cmark::HeadingLevel;

use super::{missing, read, standards::cells};
use crate::change::{Change, ChangeRule, Compared, Pair};
use crate::day::Day;
use crate::lists::questions::{is_question, questions};
use crate::records::out_of_force;
use crate::roadmap::{self, PATH as ROADMAP};
use crate::{Case, Class, Finding, Reach, Rule, Set, Tree};

/// The id of the rule over the register in one tree.
const ID: &str = "C-TECHNOLOGY-1";

/// The id of the rule over the rows a change writes.
const LOOKED_ID: &str = "C-TECHNOLOGY-2";

/// The page that keeps the register, from the repository's root.
pub const REGISTER: &str = "docs/planning/performance.md";

/// The heading of its section.
const SECTION: &str = "Technology choices";

/// The decisions' records, from the repository's root.
const DECISIONS: &str = "docs/decisions/";

/// The measurements' records.
const MEASUREMENTS: &str = "docs/measurements/";

/// The owner's questions.
const QUESTIONS: &str = "docs/QUESTIONS.md";

/// What a finding of an absent place names as its reader.
const READER: &str = "the register of technology choices";

/// How many days a look lasts: seven rounds of the standing review, which
/// takes two layers a round, walk every layer within it (oldtechnology,
/// §7).
pub const LOOK_DAYS: i64 = 60;

/// How many days after the day of the run, UTC, a look may be dated: a
/// day is written where its writer is, and no time zone is more than a day
/// ahead of UTC (UTC+14).
const AHEAD_DAYS: i64 = 1;

/// The register's columns, in their order.
const COLUMNS: [&str; 6] = [
    "Layer",
    "Choice",
    "Chosen by",
    "Alternatives compared",
    "Open gap, carried by",
    "Looked at",
];

/// The layers of the system the register looks at, each at least once:
/// the list the standing review takes two of a round.
const LAYERS: [&str; 14] = [
    "Kernel interfaces",
    "Storage and compression",
    "TLS and HTTP",
    "Network",
    "Journal and logs",
    "Image format and updates",
    "Start of the machine",
    "Build",
    "Test",
    "Databases",
    "Rendering",
    "Input",
    "Codecs",
    "Power",
];

/// What a row's cell says where no record chose the choice, or no gap is
/// open.
const NONE: &str = "none";

/// A row of the register, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row<'a> {
    /// Its line, from one.
    line: usize,
    /// Its cells, in the order of [`COLUMNS`].
    cells: [&'a str; 6],
}

impl<'a> Row<'a> {
    /// The layer and the choice: what names the row.
    fn key(&self) -> (&'a str, &'a str) {
        (self.cells[0], self.cells[1])
    }

    /// The records that chose it.
    fn chosen_by(&self) -> &'a str {
        self.cells[2]
    }

    /// The alternatives compared, each attributed to its record.
    fn alternatives(&self) -> &'a str {
        self.cells[3]
    }

    /// The open gap, and the rows that carry it.
    fn carried_by(&self) -> &'a str {
        self.cells[4]
    }

    /// The day it was last looked at, as written.
    fn looked_at(&self) -> &'a str {
        self.cells[5]
    }
}

/// The register a page holds: its rows, and what is wrong with its form,
/// each by its line.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Register<'a> {
    /// The line of its columns' head; none where the page holds no table.
    head: Option<usize>,
    /// Its rows of the right number of cells.
    rows: Vec<Row<'a>>,
    /// What is wrong with its form: the line, from one, and what.
    wrong: Vec<(usize, String)>,
}

/// Whether `cell` is a cell of a table's delimiter row: hyphens, a colon
/// at either end where the column is aligned.
fn is_delimiter(cell: &str) -> bool {
    let dashes = cell.strip_prefix(':').unwrap_or(cell);
    let dashes = dashes.strip_suffix(':').unwrap_or(dashes);
    !dashes.is_empty() && dashes.bytes().all(|byte| byte == b'-')
}

/// The register `text` holds: the first table of its section `##
/// Technology choices`, its head, its delimiter row, and its rows to its
/// first line that is no row. A row of a table further down the section is
/// wrong: the section holds the one table, so that no row stands where
/// neither rule nor the scheduled job reads it.
fn register(text: &str) -> Register<'_> {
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

/// The words of `cell`: its runs of letters, digits and the characters
/// `keep` names, each without a point at its end.
fn words<'a>(cell: &'a str, keep: &'a str) -> impl Iterator<Item = &'a str> {
    cell.split(move |character: char| {
        !(character.is_ascii_alphanumeric() || keep.contains(character))
    })
    .map(|word| word.trim_end_matches('.'))
    .filter(|word| !word.is_empty())
}

/// The roadmap rows `cell` names: each word `M<milestone>.<row>`.
fn carriers(cell: &str) -> Vec<&str> {
    words(cell, ".")
        .filter(|word| {
            word.strip_prefix('M')
                .and_then(|rest| rest.split_once('.'))
                .is_some_and(|(milestone, row)| {
                    [milestone, row].iter().all(|part| {
                        !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
                    })
                })
        })
        .collect()
}

/// The questions `cell` names: each word `Q-<number>`.
fn named_questions(cell: &str) -> Vec<&str> {
    words(cell, "-").filter(|word| is_question(word)).collect()
}

/// Whether `text` is a record's number: four digits.
fn is_number(text: &str) -> bool {
    text.len() == 4 && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// The records `cell` attributes its alternatives to: in every
/// parenthesis, each item -- apart by commas, semicolons and `and` -- that
/// begins with a record's number or a question, `(0050, 0139)`, `(Q-341)`,
/// `(0092, the owner's F3)`, `(0125 point 3)`, `(0196: half a second)`, each in
/// its order. An item that begins otherwise, `(RFC 8767)`, `(2)`, is prose.
/// A number names the record of that number its "Chosen by" links, a
/// decision's or a measurement's.
fn attributed(cell: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = cell;
    while let Some(open) = rest.find('(') {
        let after = &rest[open + 1..];
        let Some(close) = after.find(')') else {
            break;
        };
        found.extend(
            after[..close]
                .split([',', ';'])
                .flat_map(|part| part.split(" and "))
                .filter_map(|item| {
                    item.split(|character: char| character.is_whitespace() || character == ':')
                        .find(|word| !word.is_empty())
                })
                .filter(|lead| is_number(lead) || is_question(lead)),
        );
        rest = &after[close + 1..];
    }
    found
}

/// The record a link of the page goes to, from the repository's root,
/// where it is a link to a decision's or a measurement's file, its anchor
/// left out; else none.
fn record(destination: &str) -> Option<String> {
    let file = destination
        .split_once('#')
        .map_or(destination, |(file, _)| file);
    let rest = file.strip_prefix("../")?;
    let (directory, name) = rest.split_once('/')?;
    let root = match directory {
        "decisions" => DECISIONS,
        "measurements" => MEASUREMENTS,
        _ => return None,
    };
    let number = name.get(..5)?;
    (number.get(..4).is_some_and(is_number)
        && number.ends_with('-')
        && name.strip_suffix(".md").is_some_and(|stem| stem.len() > 5)
        && !name.contains('/'))
    .then(|| format!("{root}{name}"))
}

/// What a row's "Chosen by" says wrong, against the records of `tree` and
/// the questions `asked`, each open or settled; and the records there and
/// the questions it names, by their numbers and ids.
fn chosen(
    row: &Row<'_>,
    tree: &Tree,
    asked: Option<&BTreeMap<String, bool>>,
) -> (Vec<String>, BTreeSet<String>) {
    let cell = row.chosen_by();
    let mut named = BTreeSet::new();
    if cell == NONE {
        let wrong = if row.carried_by() == NONE {
            vec![
                "names no record that chose it and no row that carries it: a choice nobody made \
                 is an open gap (decision 0100, no implicit choices), carried by a row of the \
                 roadmap"
                    .to_owned(),
            ]
        } else {
            Vec::new()
        };
        return (wrong, named);
    }
    let mut wrong = Vec::new();
    let links = read(cell).links;
    for link in &links {
        match record(&link.destination) {
            Some(path) if tree.file(&path).is_some() => {
                if let Some(state) = tree
                    .file(&path)
                    .and_then(|bytes| std::str::from_utf8(bytes).ok())
                    .and_then(out_of_force)
                {
                    wrong.push(format!(
                        "links {}, a decision {state}: what chose is a record in force",
                        link.destination
                    ));
                }
                named.extend(
                    path.rsplit('/')
                        .next()
                        .and_then(|name| name.get(..4))
                        .map(str::to_owned),
                );
            }
            Some(path) => wrong.push(format!(
                "links {}, and {path} is no record of the repository",
                link.destination
            )),
            None => wrong.push(format!(
                "links {}, which is no decision of {DECISIONS} and no measurement of \
                 {MEASUREMENTS}",
                link.destination
            )),
        }
    }
    let questions = named_questions(cell);
    for question in &questions {
        match asked.map(|asked| asked.get(*question).copied()) {
            Some(Some(false)) | None => {}
            Some(Some(true)) => wrong.push(format!(
                "names {question}, which waits for the owner's answer: an open question chose \
                 nothing"
            )),
            Some(None) => wrong.push(format!("names {question}, which is no row of {QUESTIONS}")),
        }
    }
    named.extend(questions.iter().map(|question| (*question).to_owned()));
    if links.is_empty() && questions.is_empty() {
        wrong.push(format!(
            "names no record that chose it: a link to a decision or a measurement, a settled \
             question `Q-<n>`, or `{NONE}` with the row that carries the gap"
        ));
    }
    (wrong, named)
}

/// What a row's "Alternatives compared" attributes wrong: every record or
/// question an alternative is attributed to that its "Chosen by" does not
/// name, `named`.
fn alternatives_wrong(row: &Row<'_>, named: &BTreeSet<String>) -> Vec<String> {
    attributed(row.alternatives())
        .into_iter()
        .filter(|record| !named.contains(*record))
        .map(|record| {
            format!(
                "attributes an alternative to {record}, which its \"Chosen by\" does not name: an \
                 alternative is one a record that chose compared"
            )
        })
        .collect()
}

/// What a row's "Open gap, carried by" says wrong, against the roadmap's
/// rows `rows` and the questions `asked`: a gap is carried by a row of the
/// roadmap that builds it, or by an open question that waits for the
/// owner's answer, never by a settled one.
fn carried_wrong(
    row: &Row<'_>,
    rows: Option<&BTreeSet<String>>,
    asked: Option<&BTreeMap<String, bool>>,
) -> Vec<String> {
    let cell = row.carried_by();
    if cell == NONE {
        return Vec::new();
    }
    let named = carriers(cell);
    let questions = named_questions(cell);
    if named.is_empty() && questions.is_empty() {
        return vec![format!(
            "says a gap and names no row of {ROADMAP} that carries it, `M<milestone>.<row>`, \
             no open question of {QUESTIONS} that waits for the owner, `Q-<n>`, and not `{NONE}`"
        )];
    }
    let mut wrong: Vec<String> = named
        .into_iter()
        .filter(|carrier| rows.is_some_and(|rows| !rows.contains(*carrier)))
        .map(|carrier| {
            format!("is carried by {carrier}, which is no row of {ROADMAP}'s milestones")
        })
        .collect();
    for question in questions {
        match asked.map(|asked| asked.get(question).copied()) {
            Some(Some(true)) | None => {}
            Some(Some(false)) => wrong.push(format!(
                "is carried by {question}, which is settled: a settled question carries no gap; \
                 name the row that builds its answer"
            )),
            Some(None) => wrong.push(format!(
                "is carried by {question}, which is no row of {QUESTIONS}"
            )),
        }
    }
    wrong
}

/// What `row` says wrong itself, against the records of `tree`, the
/// questions `asked` and the roadmap's rows `rows`.
fn row_wrong(
    row: &Row<'_>,
    tree: &Tree,
    asked: Option<&BTreeMap<String, bool>>,
    rows: Option<&BTreeSet<String>>,
) -> Vec<String> {
    let mut wrong = Vec::new();
    let (layer, choice) = row.key();
    if !LAYERS.contains(&layer) {
        wrong.push(format!(
            "is of the layer \"{layer}\", which is none of the register's: {}",
            LAYERS.join(", ")
        ));
    }
    if choice.is_empty() {
        wrong.push("names no choice".to_owned());
    }
    let (chosen, named) = chosen(row, tree, asked);
    wrong.extend(chosen);
    wrong.extend(alternatives_wrong(row, &named));
    wrong.extend(carried_wrong(row, rows, asked));
    if Day::written(row.looked_at()).is_none() {
        wrong.push(format!(
            "says it was looked at on \"{}\", which is no day of the calendar, `YYYY-MM-DD`",
            row.looked_at()
        ));
    }
    wrong
}

/// The rule's check.
fn check(tree: &Tree) -> Vec<Finding> {
    let Some(bytes) = tree.file(REGISTER) else {
        return vec![missing(REGISTER, READER, ID)];
    };
    let finding = |line: usize, message: String| Finding {
        path: REGISTER.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    };
    let mut findings = Vec::new();
    let roadmap = tree.file(ROADMAP).map(|bytes| {
        roadmap::done(&String::from_utf8_lossy(bytes))
            .into_keys()
            .collect::<BTreeSet<String>>()
    });
    if roadmap.is_none() {
        findings.push(missing(ROADMAP, READER, ID));
    }
    let asked: Option<BTreeMap<String, bool>> = tree.file(QUESTIONS).map(|bytes| {
        questions(&String::from_utf8_lossy(bytes))
            .into_iter()
            .map(|(id, question)| (id, question.open))
            .collect()
    });
    if asked.is_none() {
        findings.push(missing(QUESTIONS, READER, ID));
    }
    let text = String::from_utf8_lossy(bytes);
    let register = register(&text);
    findings.extend(
        register
            .wrong
            .iter()
            .map(|(line, message)| finding(*line, message.clone())),
    );
    let Some(head) = register
        .head
        .filter(|_| register.wrong.is_empty() || !register.rows.is_empty())
    else {
        return findings;
    };
    let mut seen: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for row in &register.rows {
        match seen.entry(row.key()) {
            Entry::Occupied(first) => findings.push(finding(
                row.line,
                format!(
                    "is the row of line {} again: a choice is named once in its layer",
                    first.get()
                ),
            )),
            Entry::Vacant(vacant) => {
                vacant.insert(row.line);
            }
        }
        findings.extend(
            row_wrong(row, tree, asked.as_ref(), roadmap.as_ref())
                .into_iter()
                .map(|message| finding(row.line, message)),
        );
    }
    let unlooked: Vec<&str> = LAYERS
        .iter()
        .copied()
        .filter(|layer| !register.rows.iter().any(|row| row.key().0 == *layer))
        .collect();
    if !unlooked.is_empty() {
        findings.push(finding(
            head,
            format!(
                "holds no choice of the layer(s) {}: every layer is looked at",
                unlooked.join(", ")
            ),
        ));
    }
    findings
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

/// Each row of the register in `tree` last looked at more than
/// [`LOOK_DAYS`] days before `today`, as the scheduled job says it. A row
/// whose day is no day of the calendar is C-TECHNOLOGY-1's, which every
/// gate holds.
///
/// # Errors
///
/// The page is not there, its register is out of its form, or holds no
/// row: no look of it can be counted.
pub fn lapsed(tree: &Tree, today: Day) -> Result<Vec<String>, Unread> {
    let bytes = tree.file(REGISTER).ok_or(Unread::Absent)?;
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

/// `cell` with each link to a decision's or a measurement's file reduced to
/// the record's number, `](0125)`: a record's file renamed is the same
/// record.
fn reduced(cell: &str) -> String {
    let mut said = String::new();
    let mut rest = cell;
    while let Some(open) = rest.find("](") {
        let after = &rest[open + 2..];
        let Some(close) = after.find(')') else {
            break;
        };
        let destination = &after[..close];
        said.push_str(&rest[..open + 2]);
        said.push_str(
            record(destination)
                .as_deref()
                .and_then(|path| path.rsplit('/').next())
                .and_then(|name| name.get(..4))
                .unwrap_or(destination),
        );
        said.push(')');
        rest = &after[close + 1..];
    }
    said.push_str(rest);
    said
}

/// `cell` with each roadmap row it names, `M<milestone>.<row>`, as `M`: a
/// carrier renumbered, or absorbed into another row, carries the same gap.
fn uncarried(cell: &str) -> String {
    let named: BTreeSet<&str> = carriers(cell).into_iter().collect();
    let mut said = String::new();
    let mut word = String::new();
    for character in cell.chars().chain(std::iter::once(' ')) {
        if character.is_ascii_alphanumeric() || character == '.' {
            word.push(character);
            continue;
        }
        let bare = word.trim_end_matches('.');
        if named.contains(bare) {
            said.push('M');
            said.push_str(&word[bare.len()..]);
        } else {
            said.push_str(&word);
        }
        word.clear();
        said.push(character);
    }
    said.pop();
    said
}

/// What a change compares of `row`: every cell, its links reduced to the
/// records' numbers and its carriers to `M` ([`reduced`], [`uncarried`]),
/// so that a mechanical rename -- a record's file, a roadmap row's number
/// -- changes no row a lane has not looked at.
fn compared(row: &Row<'_>) -> Vec<String> {
    row.cells
        .iter()
        .enumerate()
        .map(|(index, cell)| {
            let cell = reduced(cell);
            if index == 4 { uncarried(&cell) } else { cell }
        })
        .collect()
}

/// The commit that brought in the page of the register,
/// `docs/planning/performance.md`: before it, no tree holds the page, and
/// no row is compared.
const INTRODUCED: &str = "d21eb0461ecd06c9f8f81dfe5dc552d39f952c89";

/// Whether `tree` holds the page of the register: a step from a tree
/// without it has no rows to be compared with.
fn holds_the_page(tree: &Tree) -> bool {
    tree.file(REGISTER).is_some()
}

/// Whether `tree` holds the file at `path`: the register is read from
/// whatever the page holds, a page out of its form as one of no rows.
fn holds_the_file(tree: &Tree, path: &str) -> bool {
    tree.file(path).is_some()
}

/// The rule over each step of a change: each row the step adds or changes
/// -- its layer and choice new to the tree before it, or a cell of it
/// other than by a mechanical rename ([`compared`]) -- says a look of at
/// most [`LOOK_DAYS`] days before the day of the run, UTC, and of at most
/// [`AHEAD_DAYS`] after it. A row the step leaves as the tree before it
/// has it is no finding, however old: that lapse is [`lapsed`]'s to say.
fn looked(change: &Change<'_>) -> Vec<Finding> {
    let Some(bytes) = change.tree.file(REGISTER) else {
        return Vec::new();
    };
    let based = change
        .before
        .file(REGISTER)
        .map_or_else(String::new, |bytes| {
            String::from_utf8_lossy(bytes).into_owned()
        });
    let base: BTreeMap<(&str, &str), Vec<String>> = register(&based)
        .rows
        .iter()
        .map(|row| (row.key(), compared(row)))
        .collect();
    let text = String::from_utf8_lossy(bytes);
    let today = change.today;
    register(&text)
        .rows
        .iter()
        .filter(|row| base.get(&row.key()) != Some(&compared(row)))
        .filter_map(|row| {
            let day = Day::written(row.looked_at())?;
            let age = today.days_since(day);
            let message = if age < -AHEAD_DAYS {
                format!(
                    "says it was looked at on {day}, after the day of the run, {today} UTC, by \
                     more than the day a time zone east of UTC is ahead: a look is said on the \
                     day it was made"
                )
            } else if age > LOOK_DAYS {
                format!(
                    "is written by this change with a look of {day}, {age} days before the run on \
                     {today}: a row a change adds or changes has been looked at, at most \
                     {LOOK_DAYS} days back (D-20261224-0545-5); a row no change touches lapses \
                     into the scheduled job `technology-choices`, never a gate"
                )
            } else {
                return None;
            };
            Some(Finding {
                path: REGISTER.to_owned(),
                line: row.line,
                column: 0,
                rule: LOOKED_ID,
                message,
            })
        })
        .collect()
}

/// The register's head, which the cases share.
const HEAD: &str = "## Technology choices\n\n\
                    | Layer | Choice | Chosen by | Alternatives compared | Open gap, carried by | \
                    Looked at |\n| --- | --- | --- | --- | --- | --- |\n";

/// A register every layer of which has a row: the passer, and the base the
/// breakers change.
const WHOLE: &str = concat!(
    "# Performance\n\n## Technology choices\n\n",
    "| Layer | Choice | Chosen by | Alternatives compared | Open gap, carried by | Looked at |\n",
    "| :--- | --- | --- | --- | --- | ---: |\n",
    "| Kernel interfaces | epoll | [decision 0001](../decisions/0001-a.md) | io_uring (0001), `poll(2)` | none | 2026-12-24 |\n",
    "| Storage and compression | squashfs | [measurement 0002](../measurements/0002-b.md#answer), Q-3 | EROFS (0002 and Q-3) | M1.2 | 2026-12-24 |\n",
    "| TLS and HTTP | TLS 1.3 | Q-3 | TLS 1.2 (RFC 8446) | none | 2026-12-24 |\n",
    "| Network | cubic | none | BBR | M1.2, M1.3 | 2026-12-24 |\n",
    "| Journal and logs | journald | Q-3 | syslog | none | 2026-12-24 |\n",
    "| Image format and updates | slots | Q-3 | deltas | none | 2026-12-24 |\n",
    "| Start of the machine | UKI | Q-3 | GRUB | none | 2026-12-24 |\n",
    "| Build | rust-lld | Q-3 | GNU ld | none | 2026-12-24 |\n",
    "| Test | own runner | Q-3 | nextest | none | 2026-12-24 |\n",
    "| Databases | PostgreSQL | Q-3 | MySQL | none | 2026-12-24 |\n",
    "| Rendering | GLES | Q-3 | Vulkan | none | 2026-12-24 |\n",
    "| Input | libinput | Q-3 | an input thread | M1.3's thread | 2026-12-24 |\n",
    "| Codecs | dav1d | Q-3 | rav1d | the owner's: Q-4 | 2026-12-24 |\n",
    "| Power | own service | Q-3 | ppd | none | 2026-12-24 |\n",
    "\n## After\n\n| Not | the register |\n",
);

/// The records a register's rows name.
const RECORDS: [(&str, &str); 4] = [
    ("docs/decisions/0001-a.md", "# 0001\n"),
    ("docs/measurements/0002-b.md", "# 0002\n"),
    (
        "docs/planning/roadmap.md",
        "| ID | Item |\n| --- | --- |\n| M1.2 | a row | 1 | 0 | x |\n| M1.3 | a row | 1 | 0 | x |\n",
    ),
    (
        "docs/QUESTIONS.md",
        "| Q-3 | settled: TLS 1.3 |\n| Q-4 | **Open** |\n",
    ),
];

/// The rule over the register in one tree.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "\u{a7}13",
    holds: "the register of technology choices names every layer, each choice once, the records \
            that chose it -- decisions and measurements that exist, questions settled -- the \
            alternatives each compared, the rows of the roadmap or the owner's open questions that \
            carry an open gap, a choice nobody made among them, and the day each was looked at",
    class: Class::Positive,
    set: Set::Docs,
    reach: Reach::Tree,
    places: &[REGISTER, ROADMAP, QUESTIONS, DECISIONS, MEASUREMENTS],
    check,
    breakers: &[
        Case {
            name: "a register without its section",
            files: &[
                (REGISTER, "# Performance\n\n## Done\n"),
                RECORDS[0],
                RECORDS[1],
                RECORDS[2],
                RECORDS[3],
            ],
            links: &[],
        },
        Case {
            name: "a register of other columns",
            files: &[
                (
                    REGISTER,
                    "## Technology choices\n\n| Layer | Choice | Looked at |\n| --- | --- | --- |\n",
                ),
                RECORDS[2],
                RECORDS[3],
            ],
            links: &[],
        },
        Case {
            name: "rows whose records, alternatives, carriers, layer, choice and day do not resolve",
            files: &[
                (
                    REGISTER,
                    "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
                     Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
                     | Kernel interfaces | epoll | [decision 0009](../decisions/0009-gone.md), \
                     [a page](../planning/roadmap.md), Q-4, Q-8 | io_uring (0009, 0050) | M9.9 | \
                     2026-02-30 |\n\
                     | Network | cubic | none | BBR | none | 2026-12-24 |\n\
                     | Network | cubic | gut feeling | BBR (Q-3) | soon | 2026-12-24 |\n\
                     | Wishes | x | Q-3 | y | none | 2026-12-24 |\n\
                     | Build | | Q-3 | y | none | 2026-12-24 |\n| Test | five cells | Q-3 | y | none |\n",
                ),
                RECORDS[0],
                RECORDS[1],
                RECORDS[2],
                RECORDS[3],
            ],
            links: &[],
        },
        Case {
            name: "a register without its delimiter row",
            files: &[
                (
                    REGISTER,
                    "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
                     Open gap, carried by | Looked at |\n| Build | lld | Q-3 | ld | none | 2026-12-24 |\n",
                ),
                RECORDS[2],
                RECORDS[3],
            ],
            links: &[],
        },
        Case {
            name: "a row whose decision is superseded, and a row apart from the register",
            files: &[
                (
                    REGISTER,
                    "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
                     Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
                     | Kernel interfaces | epoll | [decision 0005](../decisions/0005-old.md) | \
                     io_uring (0005: refused) | none | 2026-12-24 |\n\n\
                     | Build | lld | Q-3 | ld | none | 2020-01-01 |\n",
                ),
                (
                    "docs/decisions/0005-old.md",
                    "# 0005 -- Old\n\n**Date:** 2026-01-01 \u{b7} **Status:** superseded by \
                     [0001](0001-a.md) \u{b7} **Superseded by:** [0001](0001-a.md)\n",
                ),
                RECORDS[0],
                RECORDS[2],
                RECORDS[3],
            ],
            links: &[],
        },
        Case {
            name: "a register whose page is not there",
            files: &[RECORDS[0], RECORDS[2], RECORDS[3]],
            links: &[],
        },
        Case {
            name: "a gap carried by a settled question and by one that is none",
            files: &[
                (
                    REGISTER,
                    "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
                     Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
                     | Kernel interfaces | epoll | Q-3 | poll | the owner's: Q-3, Q-9 | 2026-12-24 |\n",
                ),
                RECORDS[2],
                RECORDS[3],
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "a register of every layer, its records, attributions and carriers there",
        files: &[
            (REGISTER, WHOLE),
            RECORDS[0],
            RECORDS[1],
            RECORDS[2],
            RECORDS[3],
        ],
        links: &[],
    }],
};

/// The rule over the rows a change writes.
pub(crate) const LOOKED: ChangeRule = ChangeRule {
    id: LOOKED_ID,
    paragraph: "\u{a7}13",
    holds: "a row of the register of technology choices that a change adds or changes says a look \
            at most 60 days before the day of the run, UTC, and at most one after it; a row no \
            change touches lapses into the scheduled job, never a gate",
    class: Class::Budget,
    places: &[REGISTER],
    compared: Some(Compared {
        subject: REGISTER,
        places: &[REGISTER],
        present: holds_the_page,
        reads: holds_the_file,
        introduced: INTRODUCED,
        grown: looked,
    }),
    held: None,
    breakers: &[
        Pair {
            name: "a row added with a look 61 days old",
            says: "61 days before the run on 2026-12-24",
            base: &[(REGISTER, HEAD)],
            tree: &[(
                REGISTER,
                "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
                 Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
                 | Build | lld | Q-3 | ld | none | 2026-10-24 |\n",
            )],
            today: "2026-12-24",
        },
        Pair {
            name: "a row changed and its old look kept",
            says: "with a look of 2026-01-01",
            base: &[(
                REGISTER,
                "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
                 Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
                 | Build | lld | Q-3 | ld | none | 2026-01-01 |\n",
            )],
            tree: &[(
                REGISTER,
                "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
                 Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
                 | Build | lld | Q-3 | ld, mold | none | 2026-01-01 |\n",
            )],
            today: "2026-12-24",
        },
        Pair {
            name: "a choice changed and its old look kept",
            says: "with a look of 2026-01-01",
            base: &[(
                REGISTER,
                "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
                 Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
                 | Build | lld | [decision 0001](../decisions/0001-a.md) | ld | none | 2026-01-01 |\n",
            )],
            tree: &[(
                REGISTER,
                "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
                 Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
                 | Build | mold | [decision 0001](../decisions/0001-a.md) | ld | none | 2026-01-01 |\n",
            )],
            today: "2026-12-24",
        },
        Pair {
            name: "a row looked at two days after the run",
            says: "after the day of the run, 2026-12-24 UTC",
            base: &[(REGISTER, HEAD)],
            tree: &[(
                REGISTER,
                "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
                 Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
                 | Build | lld | Q-3 | ld | none | 2026-12-26 |\n",
            )],
            today: "2026-12-24",
        },
    ],
    passers: &[
        Pair {
            name: "a row added with a look of exactly 60 days",
            says: "",
            base: &[(REGISTER, HEAD)],
            tree: &[(
                REGISTER,
                "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
                 Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
                 | Build | lld | Q-3 | ld | none | 2026-10-25 |\n",
            )],
            today: "2026-12-24",
        },
        Pair {
            name: "a row added on the next day of a time zone east of UTC",
            says: "",
            base: &[(REGISTER, HEAD)],
            tree: &[(
                REGISTER,
                "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
                 Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
                 | Build | lld | Q-3 | ld | none | 2026-12-25 |\n",
            )],
            today: "2026-12-24",
        },
        Pair {
            name: "a lapsed row the change leaves as it was, moved below a new one",
            says: "",
            base: &[(
                REGISTER,
                "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
                 Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
                 | Build | lld | Q-3 | ld | none | 2026-01-01 |\n",
            )],
            tree: &[(
                REGISTER,
                "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
                 Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
                 | Test | runner | Q-3 | nextest | none | 2026-12-24 |\n\
                 | Build | lld | Q-3 | ld | none | 2026-01-01 |\n",
            )],
            today: "2026-12-24",
        },
        Pair {
            name: "a lapsed row whose decision's file is renamed and whose carrier is renumbered",
            says: "",
            base: &[(
                REGISTER,
                "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
                 Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
                 | Build | lld | [decision 0001](../decisions/0001-a.md#why) | ld (0001) | a gap: \
                 M5.18, (M9.9) | 2026-01-01 |\n",
            )],
            tree: &[(
                REGISTER,
                "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
                 Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
                 | Build | lld | [decision 0001](../decisions/0001-the-linker.md#why) | ld (0001) | \
                 a gap: M19.7, (M9.10) | 2026-01-01 |\n",
            )],
            today: "2026-12-24",
        },
        Pair {
            name: "a change without the page",
            says: "",
            base: &[(REGISTER, HEAD)],
            tree: &[],
            today: "2026-12-24",
        },
    ],
};

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        HEAD, LAYERS, LOOK_DAYS, LOOKED, RECORDS, REGISTER, RULE, Unread, WHOLE, attributed,
        carriers, is_delimiter, lapsed, looked, named_questions, record, register,
    };
    use crate::change::Change;
    use crate::day::Day;
    use crate::{Finding, Tree};

    /// What each finding says, as `<path>:<line> <message>`.
    fn said(findings: &[Finding]) -> Vec<String> {
        findings
            .iter()
            .map(|finding| format!("{}:{} {}", finding.path, finding.line, finding.message))
            .collect()
    }

    /// The day `text` is written as.
    fn day(text: &str) -> Day {
        Day::written(text).expect("a day")
    }

    /// The step from `before` to `tree` on the day `today`, `before` the
    /// change's base too.
    fn step<'a>(before: &'a Tree, tree: &'a Tree, today: &str) -> Change<'a> {
        Change {
            before,
            parent: before,
            tree,
            grants: before,
            earlier: &[],
            today: day(today),
        }
    }

    /// A tree of the records and the register `text`.
    fn tree(text: &str) -> Tree {
        let mut tree = Tree::new();
        tree.insert(REGISTER, text);
        for (path, text) in RECORDS {
            tree.insert(path, text);
        }
        tree
    }

    /// A finding of the register at `line`, as [`said`] writes it.
    fn at(line: usize, message: &str) -> String {
        format!("docs/planning/performance.md:{line} {message}")
    }

    /// What the rule finds in its breaker `index`, as [`said`] writes it.
    fn found(index: usize) -> Vec<String> {
        RULE.breakers
            .get(index)
            .map_or_else(Vec::new, |case| said(&(RULE.check)(&case.tree())))
    }

    /// Verifies: C-TECHNOLOGY-1. Technique: fault injection, a breaker for
    /// each clause of the register's form. Oracle: specification -- the
    /// clause's own words, each found at the line that breaks it and
    /// nowhere else.
    #[test]
    fn every_breaker_of_the_register_s_form_is_found_where_it_breaks() {
        assert_eq!(RULE.breakers.len(), 7);
        assert_eq!(
            found(0),
            [at(
                0,
                "has no \"## Technology choices\" section, the register of D-20261224-0545-5"
            )]
        );
        assert_eq!(
            found(1),
            [at(
                3,
                "heads the register with other columns than Layer, Choice, Chosen by, \
                 Alternatives compared, Open gap, carried by, Looked at, in this order"
            )]
        );
        assert_eq!(
            found(3),
            [at(
                4,
                "is no delimiter row `| --- |` of the register's six columns, under its head"
            )]
        );
        assert_eq!(
            found(4),
            [
                at(
                    7,
                    "is a row of a table after the register, which ends at line 5: the section \
                     \"## Technology choices\" holds its one table, and a row apart from it is \
                     read by no rule and no job"
                ),
                at(
                    5,
                    "links ../decisions/0005-old.md, a decision superseded: what chose is a \
                     record in force"
                ),
                at(
                    3,
                    &format!(
                        "holds no choice of the layer(s) {}: every layer is looked at",
                        LAYERS[1..].join(", ")
                    )
                ),
            ]
        );
        assert_eq!(
            found(5),
            [at(
                0,
                "is not there, and the register of technology choices reads it: a check with \
                 nothing to read holds nothing"
            )]
        );
    }

    /// Verifies: C-TECHNOLOGY-1. Technique: fault injection -- a gap
    /// carried by a settled question and by an id no question has; the
    /// passer's gap carried by an open one. Oracle: specification (the
    /// coordinator's ruling of 2026-12-24 on review item 1) -- an open
    /// question carries the owner's gap, a settled one carries nothing.
    #[test]
    fn a_gap_is_carried_by_a_row_or_by_an_open_question() {
        assert_eq!(
            found(6),
            [
                at(
                    5,
                    "is carried by Q-3, which is settled: a settled question carries no gap; name \
                     the row that builds its answer"
                ),
                at(5, "is carried by Q-9, which is no row of docs/QUESTIONS.md"),
                at(
                    3,
                    &format!(
                        "holds no choice of the layer(s) {}: every layer is looked at",
                        LAYERS[1..].join(", ")
                    )
                ),
            ]
        );
        assert!(WHOLE.contains("| the owner's: Q-4 |"));
        let passer = RULE.passers.first().map(crate::Case::tree);
        assert_eq!(passer.map(|tree| (RULE.check)(&tree)), Some(Vec::new()));
    }

    /// Verifies: C-TECHNOLOGY-1. Technique: fault injection, a breaker for
    /// each clause of a row. Oracle: specification -- the clause's own
    /// words, each found at the line that breaks it and nowhere else.
    #[test]
    fn every_breaker_of_a_row_is_found_at_the_line_that_breaks_it() {
        assert_eq!(
            found(2),
            [
                at(10, "is a row of 5 cells, and the register has 6 columns"),
                at(
                    5,
                    "links ../decisions/0009-gone.md, and docs/decisions/0009-gone.md is no record \
                     of the repository"
                ),
                at(
                    5,
                    "links ../planning/roadmap.md, which is no decision of docs/decisions/ and no \
                     measurement of docs/measurements/"
                ),
                at(
                    5,
                    "names Q-4, which waits for the owner's answer: an open question chose nothing"
                ),
                at(5, "names Q-8, which is no row of docs/QUESTIONS.md"),
                at(
                    5,
                    "attributes an alternative to 0009, which its \"Chosen by\" does not name: an \
                     alternative is one a record that chose compared"
                ),
                at(
                    5,
                    "attributes an alternative to 0050, which its \"Chosen by\" does not name: an \
                     alternative is one a record that chose compared"
                ),
                at(
                    5,
                    "is carried by M9.9, which is no row of docs/planning/roadmap.md's milestones"
                ),
                at(
                    5,
                    "says it was looked at on \"2026-02-30\", which is no day of the calendar, \
                     `YYYY-MM-DD`"
                ),
                at(
                    6,
                    "names no record that chose it and no row that carries it: a choice nobody \
                     made is an open gap (decision 0100, no implicit choices), carried by a row of \
                     the roadmap"
                ),
                at(
                    7,
                    "is the row of line 6 again: a choice is named once in its layer"
                ),
                at(
                    7,
                    "names no record that chose it: a link to a decision or a measurement, a \
                     settled question `Q-<n>`, or `none` with the row that carries the gap"
                ),
                at(
                    7,
                    "attributes an alternative to Q-3, which its \"Chosen by\" does not name: an \
                     alternative is one a record that chose compared"
                ),
                at(
                    7,
                    "says a gap and names no row of docs/planning/roadmap.md that carries it, \
                     `M<milestone>.<row>`, no open question of docs/QUESTIONS.md that waits for \
                     the owner, `Q-<n>`, and not `none`"
                ),
                at(
                    8,
                    &format!(
                        "is of the layer \"Wishes\", which is none of the register's: {}",
                        LAYERS.join(", ")
                    )
                ),
                at(9, "names no choice"),
                at(
                    3,
                    "holds no choice of the layer(s) Storage and compression, TLS and HTTP, \
                     Journal and logs, Image format and updates, Start of the machine, Test, \
                     Databases, Rendering, Input, Codecs, Power: every layer is looked at"
                ),
            ]
        );
    }

    /// Verifies: C-TECHNOLOGY-1. Technique: partition -- each record the
    /// register reads absent alone, a section without a table, a page that
    /// is no UTF-8. Oracle: specification -- an absent place said as absent
    /// and never as "nothing to check" (§10, D8); a page read as what its
    /// bytes hold.
    #[test]
    fn a_record_the_register_reads_that_is_not_there_is_said() {
        assert_eq!(said(&(RULE.check)(&tree(WHOLE))), Vec::<String>::new());
        let whole = tree(WHOLE);
        let without = |path: &str| {
            let kept = whole.under(&[""]).filter(|(file, _)| *file != path).fold(
                Tree::new(),
                |mut kept, (file, bytes)| {
                    kept.insert(file, bytes);
                    kept
                },
            );
            said(&(RULE.check)(&kept))
        };
        let absent = "is not there, and the register of technology choices reads it: a check \
                      with nothing to read holds nothing";
        assert_eq!(
            without("docs/planning/roadmap.md"),
            [format!("docs/planning/roadmap.md:0 {absent}")]
        );
        assert_eq!(
            without("docs/QUESTIONS.md"),
            [format!("docs/QUESTIONS.md:0 {absent}")]
        );
        // A record not there names nothing an alternative can be
        // attributed to.
        assert_eq!(
            without("docs/decisions/0001-a.md"),
            [
                at(
                    7,
                    "links ../decisions/0001-a.md, and docs/decisions/0001-a.md is no record of \
                     the repository"
                ),
                at(
                    7,
                    "attributes an alternative to 0001, which its \"Chosen by\" does not name: an \
                     alternative is one a record that chose compared"
                ),
            ]
        );
        assert_eq!(
            without("docs/measurements/0002-b.md"),
            [
                at(
                    8,
                    "links ../measurements/0002-b.md#answer, and docs/measurements/0002-b.md is \
                     no record of the repository"
                ),
                at(
                    8,
                    "attributes an alternative to 0002, which its \"Chosen by\" does not name: an \
                     alternative is one a record that chose compared"
                ),
            ]
        );
        let mut bare = tree("## Technology choices\n\nNothing yet.\n");
        assert_eq!(
            said(&(RULE.check)(&bare)),
            [at(1, "holds no table under \"## Technology choices\"")]
        );
        bare.insert(REGISTER, b"## Technology choices\n\n\xff\n".as_slice());
        assert_eq!(
            said(&(RULE.check)(&bare)),
            [at(1, "holds no table under \"## Technology choices\"")]
        );
    }

    /// What [`looked`] finds in `change`, as `<line> <message>`, each of
    /// C-TECHNOLOGY-2 and of the register.
    fn looked_lines(change: &Change) -> Vec<String> {
        looked(change)
            .iter()
            .inspect(|finding| {
                assert_eq!(
                    (finding.rule, finding.path.as_str()),
                    ("C-TECHNOLOGY-2", REGISTER)
                );
            })
            .map(|finding| format!("{} {}", finding.line, finding.message))
            .collect()
    }

    /// Verifies: C-TECHNOLOGY-2. Technique: boundary values with a set
    /// clock -- a look of 60 days and of 61, on the day of the run, one day
    /// after it and two. Oracle: specification -- the count of days itself.
    #[test]
    fn a_row_a_change_writes_is_looked_at_within_sixty_days() {
        let judged = |looked: &str, today: &str| {
            let mut base = Tree::new();
            base.insert(REGISTER, HEAD);
            let mut tree = Tree::new();
            tree.insert(
                REGISTER,
                format!("{HEAD}| Build | lld | Q-3 | ld | none | {looked} |\n"),
            );
            looked_lines(&step(&base, &tree, today))
        };
        assert_eq!(judged("2026-10-25", "2026-12-24"), Vec::<String>::new());
        assert_eq!(judged("2026-12-24", "2026-12-24"), Vec::<String>::new());
        assert_eq!(judged("2026-12-25", "2026-12-24"), Vec::<String>::new());
        assert_eq!(
            judged("2026-10-24", "2026-12-24"),
            [
                "5 is written by this change with a look of 2026-10-24, 61 days before the run on \
                 2026-12-24: a row a change adds or changes has been looked at, at most 60 days \
                 back (D-20261224-0545-5); a row no change touches lapses into the scheduled job \
                 `technology-choices`, never a gate"
            ]
        );
        assert_eq!(
            judged("2026-12-26", "2026-12-24"),
            [
                "5 says it was looked at on 2026-12-26, after the day of the run, 2026-12-24 UTC, \
                 by more than the day a time zone east of UTC is ahead: a look is said on the day \
                 it was made"
            ]
        );
        // A day that is none is C-TECHNOLOGY-1's alone.
        assert_eq!(judged("soon", "2026-12-24"), Vec::<String>::new());
        assert_eq!(LOOK_DAYS, 60);
        assert_eq!(LOOKED.id, "C-TECHNOLOGY-2");
    }

    /// Verifies: C-TECHNOLOGY-2. Technique: equivalence partitioning of a
    /// row's edits -- a decision's file renamed, a carrier renumbered or
    /// absorbed, a link to no record changed, the gap's words changed, the
    /// choice changed -- each against a base with a lapsed look. Oracle:
    /// specification (the coordinator's ruling of 2026-12-24 on review item
    /// 2) -- a mechanical rename is no change, a changed word is one.
    #[test]
    fn a_mechanical_rename_is_no_change_and_a_changed_word_is_one() {
        let judged = |base: &str, edited: &str| {
            let mut before = Tree::new();
            before.insert(REGISTER, format!("{HEAD}{base}\n"));
            let mut tree = Tree::new();
            tree.insert(REGISTER, format!("{HEAD}{edited}\n"));
            looked_lines(&step(&before, &tree, "2026-12-24"))
        };
        let lapsed = "5 is written by this change with a look of 2026-01-01, 357 days before the \
                      run on 2026-12-24: a row a change adds or changes has been looked at, at \
                      most 60 days back (D-20261224-0545-5); a row no change touches lapses into \
                      the scheduled job `technology-choices`, never a gate";
        let base = "| Build | lld | [decision 0001](../decisions/0001-a.md) | ld (0001) | a gap: \
                    M5.18 | 2026-01-01 |";
        // A decision's file renamed: the same record.
        assert_eq!(
            judged(base, &base.replace("0001-a.md", "0001-the-linker.md#why")),
            Vec::<String>::new()
        );
        // A carrier renumbered, or absorbed into a row of another number.
        assert_eq!(
            judged(base, &base.replace("M5.18", "M19.7")),
            Vec::<String>::new()
        );
        // Another record, a link to no record changed, the gap's words, and
        // the choice itself: each a change, which a look must follow.
        for edited in [
            base.replace("0001-a.md", "0002-b.md"),
            base.replace("[decision 0001](../decisions/0001-a.md)", "[a page](a.md)"),
            base.replace("a gap:", "a gap, measured:"),
            base.replace("| lld |", "| mold |"),
        ] {
            assert_eq!(judged(base, &edited), [lapsed], "{edited}");
        }
        let links = "| Build | lld | [a page](a.md), [b](../b.md) | ld | none | 2026-01-01 |";
        assert_eq!(judged(links, &links.replace("(a.md)", "(c.md)")), [lapsed]);
        assert_eq!(judged(links, links), Vec::<String>::new());
        assert_eq!(super::reduced("[x](a.md"), "[x](a.md");
        assert_eq!(
            super::reduced("[d](../decisions/0125-x.md) and [m](../measurements/0196-y.md#z)"),
            "[d](0125) and [m](0196)"
        );
        assert_eq!(
            super::uncarried("M22.9's thread, M1.2. M1.23 and xM1.2 (M7.72)"),
            "M's thread, M. M and xM1.2 (M)"
        );
    }

    /// Verifies: C-TECHNOLOGY-2. Technique: state transition with a set
    /// clock -- a register read on its 60th day and its 61st, by the job
    /// and by a gate that changes nothing of it; a register absent, out of
    /// its form and empty. Oracle: specification -- a lapse is the
    /// scheduled job's to say, never a gate's; a register no look can be
    /// counted in is said why.
    #[test]
    fn a_row_no_change_touches_lapses_into_the_scheduled_job() {
        let tree = tree(WHOLE);
        assert_eq!(lapsed(&tree, day("2027-02-22")), Ok(Vec::new()));
        let lapses = lapsed(&tree, day("2027-02-23")).expect("a register");
        assert_eq!(lapses.len(), LAYERS.len());
        assert_eq!(
            lapses[0],
            "docs/planning/performance.md:7: Kernel interfaces, \"epoll\": last looked at on \
             2026-12-24, 61 days ago, more than 60: look at it again against the newest stable \
             state of the art (D-20261224-0545-5)"
        );
        assert_eq!(
            looked_lines(&step(&tree, &tree, "2030-01-01")),
            Vec::<String>::new()
        );
        let counted = |text: &[u8]| {
            let mut tree = Tree::new();
            tree.insert(REGISTER, text);
            lapsed(&tree, day("2026-12-24")).map_err(|unread| atomos_error::said(&unread))
        };
        assert_eq!(lapsed(&Tree::new(), day("2026-12-24")), Err(Unread::Absent));
        assert_eq!(
            Unread::Absent.to_string(),
            "docs/planning/performance.md is not there (C-TECHNOLOGY-1)"
        );
        assert_eq!(
            counted(HEAD.as_bytes()),
            Err(
                "docs/planning/performance.md holds no row of its register of technology choices \
                 (C-TECHNOLOGY-1)"
                    .to_owned()
            )
        );
        assert_eq!(
            counted(b"# Performance\n".as_slice()),
            Err(
                "docs/planning/performance.md:0: has no \"## Technology choices\" section, the \
                 register of D-20261224-0545-5 (C-TECHNOLOGY-1)"
                    .to_owned()
            )
        );
        // A row whose day is none is not said lapsed: C-TECHNOLOGY-1 holds it.
        assert_eq!(
            counted(format!("{HEAD}| Build | lld | Q-3 | ld | none | soon |\n").as_bytes()),
            Ok(Vec::new())
        );
    }

    /// Verifies: C-TECHNOLOGY-1. Technique: partition of the words a cell
    /// names -- carriers, questions, records, attributions, delimiters --
    /// each whole and each cut short or run on. Oracle: specification --
    /// the forms `M<n>.<k>`, `Q-<n>`, `NNNN-<words>.md` and `| --- |`.
    #[test]
    fn a_cell_names_carriers_questions_records_and_attributions_only_whole() {
        assert_eq!(
            carriers("M22.9's thread, M15.119. M1, M.2, Mx.1, M3.x, M4.5.6 and (M7.72)"),
            ["M22.9", "M15.119", "M7.72"]
        );
        assert_eq!(
            named_questions("Q-024, Q-, Q-x, XQ-3, (Q-341)"),
            ["Q-024", "Q-341"]
        );
        assert_eq!(
            attributed("a (0050, 0139), b (0196 and Q-341), `poll(2)` (RFC 8767) (012) (x"),
            ["0050", "0139", "0196", "Q-341"]
        );
        assert_eq!(
            attributed("(0092, the owner's F3) (0125 point 3; 0196: half a second) ( Q-4 )"),
            ["0092", "0125", "0196", "Q-4"]
        );
        assert_eq!(attributed("(Linux 4.9, 4.13) () (, ;)"), Vec::<&str>::new());
        assert_eq!(
            record("../decisions/0125-atomos-syscall.md#alternatives").as_deref(),
            Some("docs/decisions/0125-atomos-syscall.md")
        );
        assert_eq!(
            record("../measurements/0196-x.md").as_deref(),
            Some("docs/measurements/0196-x.md")
        );
        for other in [
            "../decisions/125-x.md",
            "../decisions/01250-x.md",
            "../decisions/0125-x.txt",
            "../decisions/0125-x/y.md",
            "../measurements/0196-.md",
            "../planning/roadmap.md",
            "decisions/0125-x.md",
            "https://example.org/0125-x.md",
            "../decisions",
        ] {
            assert_eq!(record(other), None, "{other}");
        }
        for delimiter in ["---", ":---", "---:", ":-:", "-"] {
            assert!(is_delimiter(delimiter), "{delimiter}");
        }
        for other in ["", ":", "::", "- -", "--x", "Layer"] {
            assert!(!is_delimiter(other), "{other}");
        }
    }

    /// Verifies: C-TECHNOLOGY-1. Technique: partition of the page's tables
    /// -- the register, a table after a blank line, the next section's.
    /// Oracle: specification -- the first table of the section alone, its
    /// rows to the first line that is none; a row of the section after it
    /// wrong, the next section's table none of the register's.
    #[test]
    fn the_register_is_the_first_table_of_its_section() {
        let read = register(WHOLE);
        assert_eq!(read.head, Some(5));
        assert_eq!(read.rows.len(), LAYERS.len());
        assert_eq!(read.rows[0].line, 7);
        assert_eq!(read.wrong, []);
        let parted = format!(
            "{HEAD}| Build | lld | Q-3 | ld | none | 2026-12-24 |\n\ntext\n\
             | Test | x | Q-3 | y | none | 2026-12-24 |\n"
        );
        let parted = register(&parted);
        assert_eq!(parted.rows.len(), 1);
        assert_eq!(
            parted.wrong,
            [(
                8,
                "is a row of a table after the register, which ends at line 5: the section \
                 \"## Technology choices\" holds its one table, and a row apart from it is read \
                 by no rule and no job"
                    .to_owned()
            )]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: C-TECHNOLOGY-1, C-TECHNOLOGY-2. Technique: property
        /// over generated rows. Oracle: specification -- whatever a page
        /// holds, its reading ends; every finding of either rule and every
        /// lapse is of the page.
        #[test]
        fn any_page_is_read_to_findings_in_the_page(text in "(\\| [A-Za-z0-9 .,()\\[\\]/#-]{0,12} ){0,7}\\|?\n?.{0,40}") {
            let page = format!("{HEAD}{text}\n");
            let tree = tree(&page);
            for finding in (RULE.check)(&tree) {
                prop_assert_eq!(finding.path.as_str(), REGISTER);
            }
            let none = Tree::new();
            for finding in looked(&step(&none, &tree, "2026-12-24")) {
                prop_assert_eq!(finding.path.as_str(), REGISTER);
            }
            match lapsed(&tree, day("2027-12-24")) {
                Ok(lapses) => {
                    for lapse in lapses {
                        prop_assert!(lapse.starts_with("docs/planning/performance.md:"), "{}", lapse);
                    }
                }
                Err(unread) => {
                    let said = atomos_error::said(&unread);
                    prop_assert!(said.starts_with(REGISTER), "{}", said);
                }
            }
        }
    }
}
