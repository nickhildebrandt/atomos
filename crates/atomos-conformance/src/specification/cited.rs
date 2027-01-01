// SPDX-License-Identifier: Apache-2.0

//! §7a.2: every standard atomos cites is cited in the edition it follows,
//! and one table says which edition that is.
//!
//! Class P (positive, decision 0279): the rule states what a row of the
//! table is, and a row is that or a finding.
//!
//! The table is the section `## Cited standards` of the inventory of
//! sources, [`SOURCES`], whose one table has the columns
//! `Standard | Edition | State | Checked`:
//!
//! - **Standard**: the key every citation writes -- `RFC 9846`,
//!   `ISO/IEC 18004:2024`, `ISO 32000-2` -- given once;
//! - **Edition**: the date its publisher gives the edition the key stands
//!   for, `YYYY`, `YYYY-MM` or `YYYY-MM-DD`;
//! - **State**: `current`, the newest edition its publisher has on the day
//!   checked; `older, followed: <why>`, an older edition followed on
//!   purpose -- the one that defines the protocol version spoken, the test
//!   vectors only it prints; or `replaced by <standard>; moved by <row>`,
//!   a known replacement, the standard a row of the table that is not
//!   replaced itself and the row the roadmap's milestones hold, the work
//!   that moves the citations;
//! - **Checked**: the day the state was last checked at the publisher, at
//!   most the day after the run's (a day is written where its writer is,
//!   and no time zone is more than a day ahead of UTC).
//!
//! A requirement's Source cites a standard by its key (`cited`): a
//! requirement in force that cites a row `replaced by` is a finding, so
//! that a row's state and the book's citations move in one change, and
//! never by the calendar (archreview-r48 R48-4). A superseded requirement
//! keeps the citation it was written with.
//!
//! What the rule does not see: a citation in code, in the manual or in a
//! record's prose (decision 0279 section 2: no scan of prose; review holds
//! it, by the table's key); and a Source item naming a standard the table
//! has no row for, which cites no row and is not refused -- what a
//! standard's key looks like is not guessed. What a release should look at
//! again, [`lapsed`] names: it refuses nothing (detect and warn).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use super::{SOURCES, milestones, requirements, tables, text};
use crate::{Cases, ChangeRule, Class, Day, Expected, Finding, LastTree, Pair, PairBreaker};

/// The rule's id (decision 0279).
const ID: &str = "C-SPEC-6";

/// The section's heading.
const HEADING: &str = "## Cited standards";

/// The table's header.
const HEADER: [&str; 4] = ["Standard", "Edition", "State", "Checked"];

/// The state of a row whose edition is the newest its publisher has.
const CURRENT: &str = "current";

/// The beginning of the state of an older edition followed on purpose.
const FOLLOWED: &str = "older, followed:";

/// The beginning of the state of an edition replaced.
const REPLACED: &str = "replaced by ";

/// What separates the replacement from the row that moves the citations.
const MOVED: &str = "; moved by ";

/// How many days after the day of the run, UTC, a check may be dated: a
/// day is written where its writer is, and no time zone is more than a
/// day ahead of UTC (UTC+14).
const AHEAD_DAYS: i64 = 1;

/// How many days a check of a row lasts before [`lapsed`] names it -- the
/// look the register of technology choices gives its rows
/// ([`crate::technology_register::LOOK_DAYS`]). A release comes every 7 to
/// 14 days (D-20261229-2152-22), so a row is named from about the fourth
/// to the eighth release made without a look at its publisher; naming
/// every row not checked since the release before would name each row at
/// every release, and hide the rows replaced among them (the coordinator's
/// ruling of 2026-12-30 on normeditions2's review).
pub const CHECK_DAYS: i64 = crate::technology_register::LOOK_DAYS;

/// The places the rule reads: the book, its inventory among it, the
/// desktop's rulebook, whose rules are the desktop's requirements, and the
/// roadmap, whose rows move what a row replaced.
const PLACES: &[&str] = &[
    super::DIRECTORY,
    super::rulebook::BOOK,
    atomos_roadmap::PATH,
];

/// The state of a row, as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State<'t> {
    /// The newest edition its publisher has.
    Current,
    /// An older edition followed on purpose, and why.
    Followed(&'t str),
    /// An edition replaced: the row of the edition that replaced it, and
    /// the roadmap row that moves the citations.
    Replaced {
        /// The key of the edition that replaced it.
        by: &'t str,
        /// The roadmap row that moves its citations.
        carrier: &'t str,
    },
}

impl<'t> State<'t> {
    /// The state `text` writes, or none where it writes none of the three
    /// forms -- an older edition with no why, a replacement without its
    /// row, among them.
    fn read(text: &'t str) -> Option<Self> {
        if text == CURRENT {
            return Some(Self::Current);
        }
        if let Some(why) = text.strip_prefix(FOLLOWED) {
            let why = why.trim();
            return (!why.is_empty()).then_some(Self::Followed(why));
        }
        let (by, carrier) = text.strip_prefix(REPLACED)?.split_once(MOVED)?;
        let (by, carrier) = (by.trim(), carrier.trim());
        (!by.is_empty() && !carrier.is_empty()).then_some(Self::Replaced { by, carrier })
    }
}

/// A row of the table, as read: its line, from one, its key and edition
/// as written, and its state and day where they read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Standard<'t> {
    /// Its line, from one.
    pub(crate) line: usize,
    /// The key citations write.
    pub(crate) key: &'t str,
    /// The edition's date, as written.
    pub(crate) edition: &'t str,
    /// Its state, where it is one of the three forms.
    pub(crate) state: Option<State<'t>>,
    /// The day it was last checked, where it is a day of the calendar.
    pub(crate) checked: Option<Day>,
}

/// The table a text holds: its rows of four cells, and what is wrong with
/// its form, each by its line, column and what.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Table<'t> {
    /// Its rows of four cells, in order.
    pub(crate) rows: Vec<Standard<'t>>,
    /// What is wrong with its form.
    pub(crate) wrong: Vec<(usize, usize, String)>,
}

impl Table<'_> {
    /// Its keys, the longest first: what [`cited`] matches an item with,
    /// so that an item that begins with two keys cites the longer.
    pub(crate) fn keys(&self) -> Vec<&str> {
        let mut keys: Vec<&str> = self.rows.iter().map(|row| row.key).collect();
        keys.sort_by(|one, other| other.len().cmp(&one.len()).then(one.cmp(other)));
        keys.dedup();
        keys
    }
}

/// The lines of the section [`HEADING`] of `text`, from one: its heading's
/// to the line before the next heading of its level or above, or to the
/// end; none where the text holds no such heading.
pub(crate) fn section(text: &str) -> Option<Range<usize>> {
    let mut lines = text.lines().zip(1..);
    let (_, start) = lines
        .by_ref()
        .find(|(line, _)| line.trim_end() == HEADING)?;
    let end = lines
        .find(|(line, _)| line.starts_with("## ") || line.starts_with("# "))
        .map_or(usize::MAX, |(_, line)| line);
    Some(start..end)
}

/// Whether `text` is an edition's date: a year, a year and its month, or a
/// day of the calendar.
fn is_edition(text: &str) -> bool {
    let year = |year: &str| year.len() == 4 && year.bytes().all(|byte| byte.is_ascii_digit());
    match text.len() {
        4 => year(text),
        7 => Day::written(&format!("{text}-01")).is_some(),
        _ => Day::written(text).is_some(),
    }
}

/// The table `text` holds: the one table of its section [`HEADING`], its
/// header and its rows; and what is wrong with its form.
pub(crate) fn read(text: &str) -> Table<'_> {
    let mut table = Table::default();
    let Some(lines) = section(text) else {
        table.wrong.push((
            0,
            0,
            format!(
                "has no \"{HEADING}\" section: the table of the edition each cited standard is \
                 followed in, | {} | (CONTRIBUTING \u{a7}7a rule 2)",
                HEADER.join(" | ")
            ),
        ));
        return table;
    };
    let mut found = tables(text)
        .into_iter()
        .filter(|one| lines.contains(&one.header.line));
    let Some(first) = found.next() else {
        table.wrong.push((
            lines.start,
            1,
            format!(
                "holds no table under \"{HEADING}\": | {} |",
                HEADER.join(" | ")
            ),
        ));
        return table;
    };
    for apart in found {
        table.wrong.push((
            apart.header.line,
            1,
            format!(
                "is a second table under \"{HEADING}\", which holds its one table: a row apart \
                 from it is read by no rule"
            ),
        ));
    }
    if !first.is(&HEADER) {
        table.wrong.push((
            first.header.line,
            1,
            format!(
                "heads the table of cited standards otherwise than | {} | over its delimiter row",
                HEADER.join(" | ")
            ),
        ));
        return table;
    }
    read_rows(&first.rows, &mut table);
    table
}

/// The table's `rows` read into `table`: each a standard, and what is
/// wrong with its cells.
fn read_rows<'t>(rows: &[super::Row<'t>], table: &mut Table<'t>) {
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for row in rows {
        let [key, edition, state, checked] = row.cells[..] else {
            table.wrong.push((
                row.line,
                1,
                format!("has {} cells, not the table's four", row.cells.len()),
            ));
            continue;
        };
        let mut wrong = |column: usize, said: String| table.wrong.push((row.line, column, said));
        if key.text.is_empty() {
            wrong(key.column, "names no standard".to_owned());
        } else if let Some(earlier) = seen.insert(key.text, row.line) {
            wrong(
                key.column,
                format!(
                    "{} has a row on line {earlier} already: a standard is given once",
                    key.text
                ),
            );
        }
        if !is_edition(edition.text) {
            wrong(
                edition.column,
                format!(
                    "'{}' is no edition: the date its publisher gives it, `YYYY`, `YYYY-MM` or \
                     `YYYY-MM-DD`",
                    edition.text
                ),
            );
        }
        let read_state = State::read(state.text);
        if read_state.is_none() {
            wrong(
                state.column,
                format!(
                    "'{}' is no state: `{CURRENT}`, `{FOLLOWED} <why>` or `{REPLACED}<standard>{MOVED}\
                     <roadmap row>`",
                    state.text
                ),
            );
        }
        let day = Day::written(checked.text);
        if day.is_none() {
            wrong(
                checked.column,
                format!(
                    "'{}' is no day of the calendar, `YYYY-MM-DD`: the day the state was last \
                     checked at its publisher",
                    checked.text
                ),
            );
        }
        table.rows.push(Standard {
            line: row.line,
            key: key.text,
            edition: edition.text,
            state: read_state,
            checked: day,
        });
    }
}

/// Whether `character`, after a key, continues a word the key is only the
/// beginning of: a letter, a digit, `-`, `:`, `/` or `_`.
fn continues(character: char) -> bool {
    character.is_alphanumeric() || "-:/_".contains(character)
}

/// Whether `rest`, what follows a key in an item, ends the key there:
/// nothing, or a character that continues no key -- a `.` too, but before
/// one that does.
fn ends_a_key(rest: &str) -> bool {
    let mut characters = rest.chars();
    match characters.next() {
        None => true,
        Some('.') => !characters.next().is_some_and(continues),
        Some(character) => !continues(character),
    }
}

/// Every standard `cell` cites, by its key among `keys`, the longest first
/// ([`Table::keys`]), in order: each item of the cell -- its parts between
/// `;` and `,`, a link's opening bracket left out -- that begins with a
/// key, the first of `keys` it begins with, the key ending there
/// ([`ends_a_key`]: `RFC 900` is no key `RFC 9000` begins with). A finer
/// version is no key either: `OpenAPI 3.1.1` cites no row `OpenAPI 3.1`,
/// for its `.` goes on with a digit, so that a citation of a point
/// release is held to a row of its own.
pub(crate) fn cited<'k>(cell: &str, keys: &[&'k str]) -> Vec<&'k str> {
    cell.split([';', ','])
        .filter_map(|item| {
            let item = item.trim().trim_start_matches('[');
            keys.iter()
                .find(|key| item.strip_prefix(**key).is_some_and(ends_a_key))
                .copied()
        })
        .collect()
}

/// A finding of the rule at `line` and `column` of `path`.
fn finding(path: &str, line: usize, column: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message,
    }
}

/// What is wrong with the replacement of `row`, `by` and `carrier`, in
/// the table whose rows are `rows` by key and the roadmap whose milestones'
/// rows are `carriers`.
fn replacement(
    row: &Standard<'_>,
    (by, carrier): (&str, &str),
    rows: &BTreeMap<&str, &Standard<'_>>,
    carriers: &BTreeSet<String>,
) -> Vec<String> {
    let mut wrong = Vec::new();
    match rows.get(by).map(|other| other.state) {
        None => wrong.push(format!(
            "{} is replaced by {by}, which is no row of the table: the edition followed is a row \
             of its own",
            row.key
        )),
        Some(Some(State::Replaced { .. })) => wrong.push(format!(
            "{} is replaced by {by}, which the table says is replaced itself: name the edition \
             followed now",
            row.key
        )),
        Some(_) => {}
    }
    if !carriers.contains(carrier) {
        wrong.push(format!(
            "{} is moved by {carrier}, which is no row of the roadmap's milestones: the row that \
             moves its citations carries the move",
            row.key
        ));
    }
    wrong
}

/// Every place that breaks the rule in `tree` on the day `today`: the
/// table's form, each replacement, each day checked, and each requirement
/// in force that cites a row replaced.
fn held(last: &LastTree<'_>) -> Vec<Finding> {
    let (tree, today) = (last.tree, last.today);
    // An inventory that is not there is C-SPEC-2's to say.
    let Some(inventory) = text(tree, SOURCES) else {
        return Vec::new();
    };
    let table = read(&inventory);
    let mut findings: Vec<Finding> = table
        .wrong
        .iter()
        .map(|(line, column, message)| finding(SOURCES, *line, *column, message.clone()))
        .collect();
    let mut rows: BTreeMap<&str, &Standard<'_>> = BTreeMap::new();
    for row in &table.rows {
        rows.entry(row.key).or_insert(row);
    }
    let carriers = milestones(tree);
    for row in &table.rows {
        if let Some(State::Replaced { by, carrier }) = row.state {
            for message in replacement(row, (by, carrier), &rows, &carriers) {
                findings.push(finding(SOURCES, row.line, 0, message));
            }
        }
        if let Some(day) = row.checked.filter(|day| day.days_since(today) > AHEAD_DAYS) {
            findings.push(finding(
                SOURCES,
                row.line,
                0,
                format!(
                    "{} says it was checked on {day}, after the day of the run, {today} UTC, by \
                     more than the day a time zone east of UTC is ahead: a check is dated the day \
                     it was made",
                    row.key
                ),
            ));
        }
    }
    let keys = table.keys();
    for requirement in requirements(tree).iter().filter(|found| found.in_force) {
        for key in cited(&requirement.source, &keys) {
            let Some(Some(State::Replaced { by, carrier })) = rows.get(key).map(|row| row.state)
            else {
                continue;
            };
            findings.push(finding(
                &requirement.path,
                requirement.line,
                0,
                format!(
                    "{} cites {key}, which the table of cited standards says {by} replaced \
                     ({carrier} moves its citations): cite the edition followed, or mark the row \
                     `{FOLLOWED} <why>`",
                    requirement.id
                ),
            ));
        }
    }
    findings
}

/// Why the table could not be read for its lapses: a gate refuses each of
/// these as C-SPEC-2's or C-SPEC-6's, so that a release meets one only
/// where its commit was never gated.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// The inventory is not there.
    #[error("{SOURCES} is not there (C-SPEC-2)")]
    Absent,
    /// The table is out of its form.
    #[error("{SOURCES}:{line}: {said} (C-SPEC-6)")]
    Unformed {
        /// The line, from one; nought for the page.
        line: usize,
        /// What is wrong there.
        said: String,
    },
    /// The table holds no row.
    #[error("{SOURCES} holds no row of its table of cited standards (C-SPEC-6)")]
    Empty,
}

/// What a release should look at again among the rows of the table `page`
/// holds -- the bytes of [`SOURCES`], none where the commit has no such
/// file -- on the day `today`, a line each: every row `replaced by`, whose
/// citations its row moves, every row `older, followed` until a row of the
/// roadmap moves it (`mover`), and every other row last checked more than
/// [`CHECK_DAYS`] days before `today`, which may have been replaced since.
/// It names them, and refuses nothing (detect and warn; archreview-r48
/// R48-4). A row whose day is no day of the calendar is C-SPEC-6's, which
/// every gate holds.
///
/// # Errors
///
/// The inventory is not there, or its table is out of its form or holds
/// no row: no row of it can be named.
pub fn lapsed(page: Option<&[u8]>, today: Day) -> Result<Vec<String>, Unread> {
    let bytes = page.ok_or(Unread::Absent)?;
    let text = String::from_utf8_lossy(bytes);
    let table = read(&text);
    if table.rows.is_empty() {
        return Err(table
            .wrong
            .into_iter()
            .next()
            .map_or(Unread::Empty, |(line, _, said)| Unread::Unformed {
                line,
                said,
            }));
    }
    Ok(table
        .rows
        .iter()
        .filter_map(|row| {
            if let Some(State::Replaced { by, carrier }) = row.state {
                return Some(format!(
                    "{SOURCES}:{}: {} is replaced by {by}: {carrier} moves its citations",
                    row.line, row.key
                ));
            }
            if let Some(State::Followed(why)) = row.state
                && let Some(carrier) = mover(why)
            {
                return Some(format!(
                    "{SOURCES}:{}: {} ({}) is older than its newest edition, followed until \
                     {carrier} moves it",
                    row.line, row.key, row.edition
                ));
            }
            let day = row.checked?;
            let age = today.days_since(day);
            (age > CHECK_DAYS).then(|| {
                format!(
                    "{SOURCES}:{}: {} ({}) was last checked on {day}, {age} days ago, more than \
                     {CHECK_DAYS}: check it at its publisher again (CONTRIBUTING \u{a7}7a rule 2)",
                    row.line, row.key, row.edition
                )
            })
        })
        .collect())
}

/// The first row of the roadmap the reason `why` of a row `older,
/// followed` names, a word of it read as [`atomos_roadmap::is_id`] reads
/// one: the row that moves the standard to its newest edition. None where
/// the older edition is followed for good.
fn mover(why: &str) -> Option<&str> {
    why.split(|character: char| !continues(character) && character != '.')
        .map(|word| word.trim_end_matches('.'))
        .find(|word| atomos_roadmap::is_id(word))
}

/// The day of every case.
const TODAY: &str = "2026-12-30";

/// The roadmap of the cases: two rows of the milestones.
const ROADMAP: (&str, &str) = (
    atomos_roadmap::PATH,
    "| ID | Item |\n| --- | --- |\n| M4.12 | the vault | 1 | 0 | x |\n\
     | M4.13 | the move | 1 | 0 | x |\n",
);

/// A page of two requirements, one in force citing `RFC 9000` and one
/// superseded citing `RFC 8446`.
const PAGE: (&str, &str) = (
    "docs/specification/vault.md",
    "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
     | --- | --- | --- | --- | --- | --- | --- |\n\
     | REQ-VAULT-1 | The vault shall refuse a changed line. | M4.12; RFC 9000 section 12 | in force \
     | security | critical | test: partition |\n\
     | REQ-VAULT-2 | The vault shall speak TLS 1.3. | M4.12; [RFC 8446](https://example.org), \
     section 4 | superseded by M4.13 | security | critical | test: partition |\n",
);

/// The inventory of the cases: its tables of sources, and the section of
/// cited standards with `rows`.
macro_rules! inventory {
    ($rows:expr) => {
        (
            "docs/specification/sources.md",
            concat!(
                "# Sources\n\n## Roadmap rows\n\n| Source | Newest amendment | Status | Yields |\n",
                "| --- | --- | --- | --- |\n| M4.12 | - | in force | REQ-VAULT-1 |\n\n",
                "## Cited standards\n\n",
                $rows,
            ),
        )
    };
}

/// The head of the table of cited standards.
macro_rules! head {
    () => {
        "| Standard | Edition | State | Checked |\n| --- | --- | --- | --- |\n"
    };
}

/// Rows of each state, well formed: the passers' table, and the base the
/// breakers add to.
macro_rules! whole {
    () => {
        concat!(
            "| RFC 9000 | 2021-05 | current | 2026-12-30 |\n",
            "| RFC 900 | 1984 | replaced by RFC 9000; moved by M4.13 | 2026-12-29 |\n",
            "| RFC 8446 | 2018-08 | replaced by RFC 9846; moved by M4.13 | 2026-12-29 |\n",
            "| RFC 9846 | 2026-07 | current | 2026-12-31 |\n",
            "| RFC 5246 | 2008-08-01 | older, followed: TLS 1.2 is its version | 2026-12-30 |\n",
        )
    };
}

/// A breaker of the table: its name, what its finding says, and the rows
/// after the head and the well-formed rows.
macro_rules! breaker {
    ($name:expr, $line:expr, $says:expr, $rows:expr) => {
        PairBreaker {
            name: $name,
            base: &[],
            tree: &[ROADMAP, PAGE, inventory!(concat!(head!(), whole!(), $rows))],
            today: TODAY,
            expects: Cases::of(&[Expected {
                path: SOURCES,
                line: $line,
                says: $says,
            }]),
        }
    };
}

/// The rule.
pub(crate) const RULE: ChangeRule = ChangeRule {
    id: ID,
    statement: "the inventory of sources holds one table of cited standards in its form -- each \
            standard once, its edition a date, its state current, older and followed with why, or \
            replaced by a row not replaced itself and moved by a row of the roadmap's milestones, \
            its check a day at most one after the run's -- and no requirement in force cites a \
            standard the table says is replaced",
    verifies: &[],
    class: Class::Positive,
    places: PLACES,
    compared: None,
    held: Some(held),
    breakers: Cases::of(&[
        PairBreaker {
            name: "an inventory without the section",
            base: &[],
            tree: &[(
                "docs/specification/sources.md",
                "# Sources\n\n| Source | Newest amendment | Status | Yields |\n| --- | --- | --- | --- |\n",
            )],
            today: TODAY,
            expects: Cases::of(&[Expected {
                path: SOURCES,
                line: 0,
                says: "has no \"## Cited standards\" section",
            }]),
        },
        PairBreaker {
            name: "a section of no table",
            base: &[],
            tree: &[inventory!("The table is to come.\n")],
            today: TODAY,
            expects: Cases::of(&[Expected {
                path: SOURCES,
                line: 9,
                says: "holds no table under",
            }]),
        },
        PairBreaker {
            name: "a table of other columns",
            base: &[],
            tree: &[inventory!(
                "| Standard | Edition | Checked |\n| --- | --- | --- |\n| RFC 9000 | 2021 | 2026-12-30 |\n"
            )],
            today: TODAY,
            expects: Cases::of(&[Expected {
                path: SOURCES,
                line: 11,
                says: "heads the table of cited standards otherwise",
            }]),
        },
        PairBreaker {
            name: "a table without its delimiter row",
            base: &[],
            tree: &[inventory!(
                "| Standard | Edition | State | Checked |\n| RFC 9000 | 2021 | current | 2026-12-30 |\n"
            )],
            today: TODAY,
            expects: Cases::of(&[Expected {
                path: SOURCES,
                line: 11,
                says: "heads the table of cited standards otherwise",
            }]),
        },
        breaker!(
            "a second table in the section",
            21,
            "is a second table under",
            "\nAnd more:\n\n| Standard | Edition | State | Checked |\n| --- | --- | --- | --- |\n"
        ),
        breaker!(
            "a row of three cells",
            18,
            "has 3 cells, not the table's four",
            "| RFC 9001 | 2021-05 | current |\n"
        ),
        breaker!(
            "a row of no standard",
            18,
            "names no standard",
            "|  | 2021-05 | current | 2026-12-30 |\n"
        ),
        breaker!(
            "a standard given twice",
            18,
            "RFC 9000 has a row on line",
            "| RFC 9000 | 2021-05 | current | 2026-12-30 |\n"
        ),
        breaker!(
            "an edition that is no date",
            18,
            "'the second' is no edition",
            "| RFC 9001 | the second | current | 2026-12-30 |\n"
        ),
        breaker!(
            "an edition of a thirteenth month",
            18,
            "'2021-13' is no edition",
            "| RFC 9001 | 2021-13 | current | 2026-12-30 |\n"
        ),
        breaker!(
            "a state of none of the three forms",
            18,
            "'newest' is no state",
            "| RFC 9001 | 2021-05 | newest | 2026-12-30 |\n"
        ),
        breaker!(
            "an older edition followed without why",
            18,
            "'older, followed:' is no state",
            "| RFC 9001 | 2021-05 | older, followed: | 2026-12-30 |\n"
        ),
        breaker!(
            "a replacement without the row that moves it",
            18,
            "'replaced by RFC 9000' is no state",
            "| RFC 9001 | 2021-05 | replaced by RFC 9000 | 2026-12-30 |\n"
        ),
        breaker!(
            "a replacement by a standard the table has no row for",
            18,
            "RFC 9002 is replaced by RFC 9999, which is no row of the table",
            "| RFC 9002 | 2021-05 | replaced by RFC 9999; moved by M4.13 | 2026-12-30 |\n"
        ),
        breaker!(
            "a replacement by a standard replaced itself",
            18,
            "RFC 9002 is replaced by RFC 8446, which the table says is replaced itself",
            "| RFC 9002 | 2021-05 | replaced by RFC 8446; moved by M4.13 | 2026-12-30 |\n"
        ),
        breaker!(
            "a replacement moved by no row of the roadmap",
            18,
            "RFC 9002 is moved by M9.99, which is no row of the roadmap's milestones",
            "| RFC 9002 | 2021-05 | replaced by RFC 9000; moved by M9.99 | 2026-12-30 |\n"
        ),
        breaker!(
            "a check on no day of the calendar",
            18,
            "'2026-02-30' is no day of the calendar",
            "| RFC 9001 | 2021-05 | current | 2026-02-30 |\n"
        ),
        breaker!(
            "a check dated after tomorrow",
            18,
            "RFC 9001 says it was checked on 2027-01-01, after the day of the run",
            "| RFC 9001 | 2021-05 | current | 2027-01-01 |\n"
        ),
        PairBreaker {
            name: "a requirement in force that cites a standard replaced",
            base: &[],
            tree: &[
                ROADMAP,
                PAGE,
                inventory!(concat!(
                    head!(),
                    "| RFC 9000 | 2021-05 | replaced by RFC 9846; moved by M4.13 | 2026-12-30 |\n",
                    "| RFC 9846 | 2026-07 | current | 2026-12-30 |\n",
                )),
            ],
            today: TODAY,
            expects: Cases::of(&[Expected {
                path: "docs/specification/vault.md",
                line: 3,
                says: "REQ-VAULT-1 cites RFC 9000, which the table of cited standards says RFC 9846 \
                       replaced (M4.13 moves its citations)",
            }]),
        },
    ]),
    passers: Cases::of(&[Pair {
        name: "rows of each state, a check of tomorrow, a requirement in force citing a current \
               standard whose key begins with a replaced one's, and a superseded requirement \
               keeping a replaced one",
        base: &[],
        tree: &[ROADMAP, PAGE, inventory!(concat!(head!(), whole!()))],
        today: TODAY,
    }]),
};

#[cfg(test)]
mod tests {
    use super::{CHECK_DAYS, State, Unread, cited, lapsed, read, section};
    use crate::Day;

    /// The day `text` names.
    fn day(text: &str) -> Day {
        Day::written(text).expect("a day")
    }

    /// Verifies: REQ-CI-6200. Technique: partition -- each of the three
    /// states, and each way of writing none. Oracle: specification
    /// (CONTRIBUTING §7a rule 2's three forms).
    #[test]
    fn a_state_reads_only_in_one_of_its_three_forms() {
        assert_eq!(State::read("current"), Some(State::Current));
        assert_eq!(
            State::read("older, followed: TLS 1.2 is its version"),
            Some(State::Followed("TLS 1.2 is its version"))
        );
        assert_eq!(
            State::read("replaced by RFC 9846; moved by M0.665"),
            Some(State::Replaced {
                by: "RFC 9846",
                carrier: "M0.665"
            })
        );
        for none in [
            "",
            "Current",
            "older, followed:",
            "older, followed:   ",
            "older",
            "replaced by RFC 9846",
            "replaced by ; moved by M0.665",
            "replaced by RFC 9846; moved by ",
            "replaced RFC 9846; moved by M0.665",
        ] {
            assert_eq!(State::read(none), None, "{none:?}");
        }
    }

    /// Verifies: REQ-CI-6200. Technique: partition and boundary over the
    /// item that follows a key. Oracle: specification (the longest key an
    /// item begins with, ending there).
    #[test]
    fn an_item_cites_the_longest_key_it_begins_with_and_no_key_it_only_begins_like() {
        let keys = ["ISO/IEC 18004:2024", "RFC 9000", "RFC 900", "W3C"];
        let said = |cell: &str| cited(cell, &keys);
        assert_eq!(said("RFC 9000 sections 12 to 19"), ["RFC 9000"]);
        assert_eq!(said("RFC 900"), ["RFC 900"]);
        assert_eq!(said("RFC 900."), ["RFC 900"]);
        assert_eq!(
            said("M4.12; RFC 900's section 2, RFC 9000."),
            ["RFC 900", "RFC 9000"]
        );
        assert_eq!(
            said("[RFC 9000](https://example.org) section 2"),
            ["RFC 9000"]
        );
        assert_eq!(
            said("ISO/IEC 18004:2024 7.4, table 9"),
            ["ISO/IEC 18004:2024"]
        );
        // A key followed by more of a word, or of an edition, is not cited.
        for none in [
            "RFC 90001",
            "RFC 900.1",
            "RFC 900-bis",
            "ISO/IEC 18004:20245",
            "the RFC 9000",
            "W3Cx",
            "",
        ] {
            assert_eq!(said(none), Vec::<&str>::new(), "{none:?}");
        }
        assert_eq!(said("W3C Compositing; W3C's case"), ["W3C", "W3C"]);
    }

    /// Verifies: REQ-CI-6200. Technique: partition. Oracle: specification
    /// (the section runs to the next heading of its level or above).
    #[test]
    fn the_section_runs_from_its_heading_to_the_next_of_its_level() {
        assert_eq!(
            section("# A\n\n## Cited standards\n\n| x |\n"),
            Some(3..usize::MAX)
        );
        assert_eq!(
            section("## Cited standards\n### Kept\n| x |\n## Next\n| y |\n"),
            Some(1..4)
        );
        assert_eq!(section("## Cited standards  \n# Next\n"), Some(1..2));
        assert_eq!(section("## Cited standards of old\n"), None);
        let table = read(concat!(
            "## Cited standards\n\n| Standard | Edition | State | Checked |\n",
            "| :--- | --- | --- | ---: |\n| RFC 9000 | 2021-05 | current | 2026-12-30 |\n",
            "| RFC 900 | 1984 | replaced by RFC 9000; moved by M4.13 | 2026-12-29 |\n",
        ));
        assert_eq!(table.wrong, Vec::new());
        assert_eq!(table.keys(), ["RFC 9000", "RFC 900"]);
    }

    /// The inventory of `rows` under the table's head.
    fn page(rows: &str) -> String {
        format!(
            "# Sources\n\n## Cited standards\n\n| Standard | Edition | State | Checked |\n\
             | --- | --- | --- | --- |\n{rows}"
        )
    }

    /// Verifies: REQ-CI-6199. Technique: boundary values of the day of the
    /// last check against the day of the release, and partition of the
    /// states. Oracle: specification (a row replaced or followed until a
    /// roadmap row named always, another named once it was last checked
    /// more than `CHECK_DAYS` days before).
    #[test]
    fn a_release_names_rows_replaced_or_followed_until_a_row_and_rows_not_checked_in_time() {
        let today = day("2026-12-30");
        let last = today.plus(-CHECK_DAYS).to_string();
        let older = today.plus(-CHECK_DAYS - 1).to_string();
        let text = page(&format!(
            "| RFC 9000 | 2021-05 | current | {last} |\n\
             | RFC 5246 | 2008-08 | older, followed: TLS 1.2 | {older} |\n\
             | RFC 7807 | 2016-03 | older, followed: the problems, until M4.12. | 2026-12-30 |\n\
             | RFC 8446 | 2018-08 | replaced by RFC 9846; moved by M4.13 | 2026-12-30 |\n\
             | RFC 9846 | 2026-07 | current | 2026-13-01 |\n"
        ));
        let named = lapsed(Some(text.as_bytes()), today).expect("read");
        assert_eq!(
            named,
            [
                format!(
                    "docs/specification/sources.md:8: RFC 5246 (2008-08) was last checked on \
                     {older}, {} days ago, more than {CHECK_DAYS}: check it at its publisher \
                     again (CONTRIBUTING \u{a7}7a rule 2)",
                    CHECK_DAYS + 1
                ),
                "docs/specification/sources.md:9: RFC 7807 (2016-03) is older than its newest \
                 edition, followed until M4.12 moves it"
                    .to_owned(),
                "docs/specification/sources.md:10: RFC 8446 is replaced by RFC 9846: M4.13 moves \
                 its citations"
                    .to_owned(),
            ]
        );
        assert_eq!(lapsed(Some(page("").as_bytes()), today), Err(Unread::Empty));
        assert_eq!(lapsed(None, today), Err(Unread::Absent));
        let unformed = lapsed(Some(b"# Sources\n".as_slice()), today).expect_err("unformed");
        assert!(
            matches!(&unformed, Unread::Unformed { line: 0, said } if said.contains("has no")),
            "{unformed:?}"
        );
        assert_eq!(
            unformed.to_string(),
            "docs/specification/sources.md:0: has no \"## Cited standards\" section: the table of \
             the edition each cited standard is followed in, | Standard | Edition | State | \
             Checked | (CONTRIBUTING \u{a7}7a rule 2) (C-SPEC-6)"
        );
    }
}
