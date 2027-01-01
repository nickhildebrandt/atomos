// SPDX-License-Identifier: Apache-2.0

//! The watch's items and lag, published beside its state (decision 0412
//! point 3): the directory [`PUBLISHED`] of the job's state, four tables of
//! tab-separated values in one stable form each, which the coordination's
//! dashboard pulls and reads by [`read`] -- and `cargo xtask component
//! show` is to, once the block devaudit lands it (docs/upkeep). The
//! watch's host holds no credential of another host and pushes nothing:
//! whoever reads the tables fetches them.
//!
//! - [`ITEMS`]: every open item, one row each -- where it stands, what it
//!   is of, its kind of part and trigger, the day first found, due and its
//!   deadline, how urgent, whether it is unread past its day to be read
//!   or overdue, and the work, its evidence -- but an item of an advisory still embargoed, which stays
//!   out of every row until the advisory is public (`SECURITY.md`): a
//!   table is built from public items alone ([`Items::of`]);
//! - [`LAG`]: each part read for versions, how far it is behind its
//!   upstream ([`super::lag`]);
//! - [`KINDS`]: the lag summed per kind of part, for the release notes;
//! - [`READ`]: each source the run asked, the day it was last read and
//!   whether it was read this run, is unread within its lifetime, or stale
//!   past it (decision 0147): a table written after a run that could not
//!   read a source is fresh, its items of that source kept as they were,
//!   and this table names the source that stands behind them stale
//!   ([`stale`]).
//!
//! Each table carries its own time: the moment it was written and the
//! moment it goes stale, two of the job's periods later, from which the
//! release gate is to refuse a release -- and a source stale by its name
//! -- and the dashboard shows an alarm: a watch that stopped is said by its
//! own table, a source it cannot read by its row (decision 0412 point 3;
//! the coordinator's ruling of 2026-12-30 20:35 on watchall, 4 (a)).
//! The table is the world's state, not the code's: no copy of it is kept in
//! the tree.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use atomos_tsv::{Form, Unwritable};
use jiff::Timestamp;

use super::items::{Item, NONE, Part, Reading, Told, Trigger, Urgency};
use super::lag::{Lag, Summed};

/// The directory of the job's state the tables are published in.
pub const PUBLISHED: &str = "published";

/// The open items' table, in [`PUBLISHED`].
pub const ITEMS: &str = "items.tsv";

/// The lag of every part, in [`PUBLISHED`].
pub const LAG: &str = "lag.tsv";

/// The lag summed per kind of part, in [`PUBLISHED`].
pub const KINDS: &str = "kinds.tsv";

/// The sources asked and when each was last read, in [`PUBLISHED`].
pub const READ: &str = "read.tsv";

/// How many of the job's periods a table lasts before it is stale.
pub const PERIODS: i32 = 2;

/// The items' columns; the state one of [`ITEM_STATES`].
pub const ITEM_FORM: Form<11> = Form::new([
    "place", "subject", "release", "kind", "trigger", "opened", "due", "deadline", "urgency",
    "state", "evidence",
]);

/// The states of an item: open, an urgent one unread past its day to be
/// read ([`super::items::READ_DAYS`]), past its deadline.
pub const ITEM_STATES: [&str; 3] = ["open", "read-overdue", "overdue"];

/// The lag's columns: a part, what it follows and its newest release, how
/// many releases and days it is behind, its open public advisories, and the
/// day of its newest release; none where there is none.
pub const LAG_FORM: Form<10> = Form::new([
    "place",
    "subject",
    "kind",
    "follows",
    "newest",
    "behind",
    "days",
    "since",
    "last",
    "advisories",
])
.with_optional(&["newest", "since", "last"]);

/// The kinds' columns: how many parts were read for versions, how many of
/// them are behind, the releases and days they are behind together, the
/// most days one is, and their open public advisories.
pub const KIND_FORM: Form<7> = Form::new([
    "kind",
    "parts",
    "behind",
    "versions",
    "days",
    "oldest",
    "advisories",
]);

/// The sources' columns: a source, the day it was last read, none where
/// it never was, and its state -- [`READ_STATES`].
pub const READ_FORM: Form<3> = Form::new(["source", "last", "state"]).with_optional(&["last"]);

/// The states of a source: read this run, not read within its lifetime or
/// never, not read past it.
pub const READ_STATES: [&str; 3] = ["read", "unread", "stale"];

/// The head line of the moment a table was written.
const WRITTEN: &str = "# written: ";

/// The head line of the moment a table goes stale.
const STALE: &str = "# stale after: ";

/// The items a published table may name: every open item but those of an
/// advisory still embargoed. Made only by [`Items::of`], so that no table is
/// written of another set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Items<'a>(Vec<&'a Item>);

impl<'a> Items<'a> {
    /// The public items of `items`.
    #[must_use]
    pub fn of(items: &'a [Item]) -> Self {
        Self(
            items
                .iter()
                .filter(|item| item.trigger.is_public())
                .collect(),
        )
    }

    /// How many.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there is none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// When a table was written and until when it stands: `period` the job's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    /// The moment it was written.
    pub written: Timestamp,
    /// The moment it goes stale.
    pub stale_after: Timestamp,
}

impl Stamp {
    /// A table written at `now` by a job run every `period`: stale
    /// [`PERIODS`] of them later.
    #[must_use]
    pub fn new(now: Timestamp, period: jiff::SignedDuration) -> Self {
        let lasts = period
            .checked_mul(PERIODS)
            .unwrap_or(jiff::SignedDuration::MAX);
        Self {
            written: now,
            stale_after: now.checked_add(lasts).unwrap_or(Timestamp::MAX),
        }
    }

    /// Whether a table of this stamp is stale at `now`: a watch that
    /// stopped.
    #[must_use]
    pub fn is_stale(&self, now: Timestamp) -> bool {
        now > self.stale_after
    }

    /// Its head lines.
    fn head(&self) -> String {
        format!("{WRITTEN}{}\n{STALE}{}\n", self.written, self.stale_after)
    }
}

/// A record of the watch's that a published table could not hold in its
/// form: the record, by its names, and why -- refused, never mended into
/// another value (a name with a tab or a line's end in it is no name a
/// row can carry, and one changed would name another record).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{record:?} could not be written as a row")]
pub struct Unpublished {
    /// The record, by its names: an item's place, subject and release, a
    /// part's place and subject, a kind, a source, or the table's head.
    pub record: String,
    /// Why its row could not be written.
    #[source]
    pub error: Unwritable,
}

/// A table's head: what it is, its kind, its stamp and its columns, the
/// columns written by its form as a row is.
fn head<const N: usize>(what: &str, stamp: &Stamp, form: &Form<N>) -> Result<String, Unpublished> {
    let columns = form.write(*form.names()).map_err(|error| Unpublished {
        record: "the head".to_owned(),
        error,
    })?;
    Ok(format!(
        "{what}\n# kind: data\n{}# columns:\t{columns}\n",
        stamp.head(),
    ))
}

/// The items' table of `items`, stamped `stamp`.
///
/// # Errors
///
/// [`Unpublished`]: an item whose place, subject or release is white space
/// alone or holds a tab or a line's end.
pub fn items(items: &Items<'_>, stamp: &Stamp) -> Result<String, Unpublished> {
    let mut text = head(
        "# The upstream watch's open items (decision 0412 point 3), published beside its state\n\
         # for the coordination's dashboard to pull: one row an item; an item of an advisory\n\
         # still embargoed is in no row until the advisory is public.",
        stamp,
        &ITEM_FORM,
    )?;
    for item in &items.0 {
        let [open, read_overdue, overdue] = ITEM_STATES;
        let state = match item.told {
            Told::Opened => open,
            Told::ReadOverdue => read_overdue,
            Told::Overdue => overdue,
        };
        let values = [
            item.key.directory.clone(),
            item.key.upstream.clone(),
            item.key.release.clone(),
            item.part.word().to_owned(),
            item.trigger.word().to_owned(),
            item.found.to_string(),
            item.due.to_string(),
            item.deadline
                .map_or_else(|| NONE.to_owned(), |day| day.to_string()),
            item.urgency.word().to_owned(),
            state.to_owned(),
            // What an upstream wrote, quoted as every text of another is
            // (CONTRIBUTING §6b): it acts on no terminal that shows it.
            super::items::one_value(&item.what),
        ];
        row(&mut text, &ITEM_FORM, &values, || {
            format!(
                "{} {} {}",
                item.key.directory, item.key.upstream, item.key.release
            )
        })?;
    }
    Ok(text)
}

/// `values`, of the record `record` names, written as a row of `form`
/// into `text`.
///
/// # Errors
///
/// [`Unpublished`]: a column the form cannot hold -- empty where it holds
/// a value in every row, or with a tab or a line's end in it -- refused
/// with its record.
fn row<const N: usize>(
    text: &mut String,
    form: &Form<N>,
    values: &[String; N],
    record: impl FnOnce() -> String,
) -> Result<(), Unpublished> {
    let line = form
        .write(values.each_ref().map(String::as_str))
        .map_err(|error| Unpublished {
            record: record(),
            error,
        })?;
    let _ = writeln!(text, "{line}");
    Ok(())
}

/// The lag's table of `lags`, stamped `stamp`.
///
/// # Errors
///
/// [`Unpublished`]: a part whose place, subject or version followed is
/// white space alone or holds a tab or a line's end.
pub fn lag(lags: &[Lag], stamp: &Stamp) -> Result<String, Unpublished> {
    let mut text = head(
        "# How far each part the upstream watch reads for versions is behind its upstream\n\
         # (decision 0412 point 3): releases and days behind, since its first newer release,\n\
         # the day of its newest release, and its open public advisories.",
        stamp,
        &LAG_FORM,
    )?;
    for lag in lags {
        let day =
            |day: Option<jiff::civil::Date>| day.map_or_else(String::new, |day| day.to_string());
        let values = [
            lag.place.clone(),
            lag.subject.clone(),
            lag.kind.word().to_owned(),
            lag.follows.clone(),
            lag.newest.clone().unwrap_or_default(),
            lag.behind.to_string(),
            lag.days.to_string(),
            day(lag.since),
            day(lag.last),
            lag.advisories.to_string(),
        ];
        row(&mut text, &LAG_FORM, &values, || {
            format!("{} {}", lag.place, lag.subject)
        })?;
    }
    Ok(text)
}

/// The kinds' table of `summed`, stamped `stamp`: every kind, a row each.
///
/// # Errors
///
/// [`Unpublished`]: a row its form cannot hold, which a kind's word and
/// its numbers never make.
pub fn kinds(summed: &[Summed], stamp: &Stamp) -> Result<String, Unpublished> {
    let mut text = head(
        "# The upstream watch's lag summed per kind of part (decision 0412 point 3), for the\n\
         # release notes: every kind, a row each.",
        stamp,
        &KIND_FORM,
    )?;
    for sum in summed {
        let values = [
            sum.kind.word().to_owned(),
            sum.parts.to_string(),
            sum.behind.to_string(),
            sum.versions.to_string(),
            sum.days.to_string(),
            sum.oldest.to_string(),
            sum.advisories.to_string(),
        ];
        row(&mut text, &KIND_FORM, &values, || {
            sum.kind.word().to_owned()
        })?;
    }
    Ok(text)
}

/// The sources' table of a run on `today` that read `read` and said
/// `readings` of the sources it could not read, stamped `stamp`: every
/// source a row, by its name.
///
/// # Errors
///
/// [`Unpublished`]: a source whose name is white space alone or holds a
/// tab or a line's end.
pub fn sources(
    read: &BTreeSet<String>,
    readings: &[Reading],
    today: jiff::civil::Date,
    stamp: &Stamp,
) -> Result<String, Unpublished> {
    let [fresh, unread, stale] = READ_STATES;
    let mut rows: BTreeMap<&str, (Option<jiff::civil::Date>, &str)> = read
        .iter()
        .map(|source| (source.as_str(), (Some(today), fresh)))
        .collect();
    for reading in readings {
        match reading {
            Reading::Read => {}
            Reading::Unread { source, last, .. } => {
                rows.insert(source.as_str(), (*last, unread));
            }
            Reading::Stale { source, last, .. } => {
                rows.insert(source.as_str(), (Some(*last), stale));
            }
        }
    }
    let mut text = head(
        "# The sources the upstream watch asked (decision 0412 point 3; decision 0147): the day\n\
         # each was last read, none where it never was, and whether it was read by the run that\n\
         # wrote the tables, is unread within its lifetime, or stale past it.",
        stamp,
        &READ_FORM,
    )?;
    for (source, (last, state)) in rows {
        let values = [
            source.to_owned(),
            last.map_or_else(String::new, |day| day.to_string()),
            state.to_owned(),
        ];
        row(&mut text, &READ_FORM, &values, || source.to_owned())?;
    }
    Ok(text)
}

/// A published table, read: its stamp and its rows, each its line, from
/// one, and its form's columns as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table<const N: usize> {
    /// When it was written and until when it stands.
    pub stamp: Stamp,
    /// Its rows, in its order.
    pub rows: Vec<(usize, [String; N])>,
}

/// Why a published table could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// Its head is not its form's.
    #[error("its head is not the table's")]
    Head(#[from] atomos_tsv::Undeclared),
    /// Its head says no moment, or two, where it says when it was written
    /// or goes stale.
    #[error("its head says no moment, or two, after {0:?}")]
    Moment(&'static str),
    /// A line is no row of its form.
    #[error(transparent)]
    Row(#[from] atomos_tsv::Refused),
    /// A row of the items says a kind, a trigger, a day, an urgency or a
    /// state of none.
    #[error("line {line} says {what} of none")]
    Value {
        /// The line, from one.
        line: usize,
        /// The column.
        what: &'static str,
    },
}

/// The moment the head line after `marker` says in `text`, once.
fn moment(text: &str, marker: &'static str) -> Result<Timestamp, Unreadable> {
    let mut said = text
        .lines()
        .take_while(|line| line.is_empty() || line.starts_with('#'))
        .filter_map(|line| line.strip_prefix(marker));
    match (said.next(), said.next()) {
        (Some(moment), None) => moment.parse().map_err(|_| Unreadable::Moment(marker)),
        _ => Err(Unreadable::Moment(marker)),
    }
}

/// The table `text` holds, read by `form`: what the dashboard and the
/// release gate read a published table by.
///
/// # Errors
///
/// [`Unreadable`]: its head is not the form's, says no moment, or a line is
/// no row.
pub fn read<const N: usize>(text: &str, form: &Form<N>) -> Result<Table<N>, Unreadable> {
    form.declared(text)?;
    let stamp = Stamp {
        written: moment(text, WRITTEN)?,
        stale_after: moment(text, STALE)?,
    };
    let rows = form
        .rows(text)
        .map(|row| row.map(|row| (row.line, row.values.map(str::to_owned))))
        .collect::<Result<_, _>>()?;
    Ok(Table { stamp, rows })
}

/// The items' table `text` holds, each row's words held to the item's: its
/// kind, its trigger -- one a published table names, never an embargoed
/// advisory's -- its days, its urgency and its state.
///
/// # Errors
///
/// [`Unreadable`]: as [`read`], or a row says a word of none.
pub fn read_items(text: &str) -> Result<Table<11>, Unreadable> {
    let table = read(text, &ITEM_FORM)?;
    let published = [
        Trigger::Version.word(),
        Trigger::Weakness { embargoed: false }.word(),
        Trigger::Date {
            lapses: jiff::civil::Date::MIN,
        }
        .word(),
    ];
    let urgencies = [
        Urgency::Upkeep.word(),
        Urgency::Routine.word(),
        Urgency::Urgent.word(),
    ];
    for (line, row) in &table.rows {
        let wrong = |what| Unreadable::Value { line: *line, what };
        let [
            _,
            _,
            _,
            kind,
            trigger,
            opened,
            due,
            deadline,
            urgency,
            state,
            _,
        ] = row;
        if Part::of(kind).is_none() {
            return Err(wrong("a kind"));
        }
        if !published.contains(&trigger.as_str()) {
            return Err(wrong("a published trigger"));
        }
        // A deadline stands exactly where the urgency has one: upkeep's is
        // none (roadmap M22.34).
        let upkeep = urgency == Urgency::Upkeep.word();
        if [opened, due]
            .iter()
            .any(|day| day.parse::<jiff::civil::Date>().is_err())
            || (upkeep != (deadline == NONE))
            || (!upkeep && deadline.parse::<jiff::civil::Date>().is_err())
        {
            return Err(wrong("a day"));
        }
        if !urgencies.contains(&urgency.as_str()) {
            return Err(wrong("an urgency"));
        }
        if !ITEM_STATES.contains(&state.as_str()) {
            return Err(wrong("a state"));
        }
    }
    Ok(table)
}

/// The sources' table `text` holds, each row's day and state held to its
/// form.
///
/// # Errors
///
/// [`Unreadable`]: as [`read`], or a row says a day or a state of none.
pub fn read_sources(text: &str) -> Result<Table<3>, Unreadable> {
    let table = read(text, &READ_FORM)?;
    for (line, [_, last, state]) in &table.rows {
        let wrong = |what| Unreadable::Value { line: *line, what };
        if !last.is_empty() && last.parse::<jiff::civil::Date>().is_err() {
            return Err(wrong("a day"));
        }
        if !READ_STATES.contains(&state.as_str()) {
            return Err(wrong("a state"));
        }
    }
    Ok(table)
}

/// The sources of `table`, a sources' table read, that are stale: what the
/// release gate refuses a release by, each by its name.
#[must_use]
pub fn stale(table: &Table<3>) -> Vec<&str> {
    table
        .rows
        .iter()
        .filter(|(_, [_, _, state])| *state == READ_STATES[2])
        .map(|(_, [source, _, _])| source.as_str())
        .collect()
}

#[cfg(test)]
mod tests {
    //! The published tables as the dashboard and the release gate read
    //! them: their form held by a golden, read back as written, an
    //! embargoed advisory's item in no row, stale two periods after, and a
    //! source not read named stale past its lifetime.

    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use jiff::civil::date;
    use jiff::{SignedDuration, Timestamp};

    use super::{
        ITEM_FORM, Items, KIND_FORM, LAG_FORM, Stamp, Unreadable, items, kinds, lag, read,
        read_items, read_sources, sources, stale,
    };
    use crate::items::{Item, Key, Part, Reading, Told, Trigger, Urgency};
    use crate::lag::{Lag, summed};

    /// The moment the tables are written at.
    const NOW: Timestamp = Timestamp::constant(4_073_000_000, 0);

    /// The job's period: a day.
    const DAY: SignedDuration = SignedDuration::from_hours(24);

    /// An open item at `directory` of `upstream`'s `release`, `trigger`
    /// its trigger.
    fn item(directory: &str, release: &str, part: Part, trigger: Trigger) -> Item {
        Item {
            found: date(2099, 1, 2),
            due: date(2099, 1, 1),
            read_by: None,
            deadline: Some(date(2099, 1, 16)),
            urgency: Urgency::Routine,
            told: Told::Opened,
            read: None,
            part,
            trigger,
            key: Key::new(directory, "lib", release),
            what: format!("adopt {release}"),
        }
    }

    /// Every kind of item: a release, a public advisory, a date that lapses,
    /// overdue and urgent; and an embargoed advisory's.
    fn every() -> Vec<Item> {
        let mut overdue = item(
            "the register of technology choices",
            "2099-03-01",
            Part::Source,
            Trigger::Date {
                lapses: date(2099, 3, 1),
            },
        );
        overdue.told = Told::Overdue;
        overdue.urgency = Urgency::Urgent;
        vec![
            item("crates/atomos-a", "1.1.0", Part::Source, Trigger::Version),
            item(
                "Cargo.lock",
                "RUSTSEC-2099-0001",
                Part::Source,
                Trigger::Weakness { embargoed: false },
            ),
            item(
                "crates/atomos-a",
                "GHSA-embargoed",
                Part::Source,
                Trigger::Weakness { embargoed: true },
            ),
            overdue,
        ]
    }

    fn lags() -> Vec<Lag> {
        vec![
            Lag {
                place: "crates/atomos-a".to_owned(),
                subject: "lib".to_owned(),
                kind: Part::Source,
                follows: "1.0.0".to_owned(),
                newest: Some("1.1.0".to_owned()),
                behind: 1,
                days: 30,
                since: Some(date(2098, 12, 3)),
                last: Some(date(2098, 12, 3)),
                advisories: 1,
            },
            Lag {
                place: "Cargo.lock".to_owned(),
                subject: "dep".to_owned(),
                kind: Part::Source,
                follows: "0.2.0".to_owned(),
                newest: None,
                behind: 0,
                days: 0,
                since: None,
                last: None,
                advisories: 0,
            },
        ]
    }

    /// A run's sources: two read, one unread within its lifetime, one
    /// never read, one stale.
    fn asked() -> (BTreeSet<String>, Vec<Reading>) {
        let read = ["crates.io lib", "the register of technology choices"]
            .map(str::to_owned)
            .into();
        let readings = vec![
            Reading::Read,
            Reading::Unread {
                source: "crates.io dep".to_owned(),
                why: "not served".to_owned(),
                last: Some(date(2099, 1, 1)),
            },
            Reading::Unread {
                source: "git https://git.example/new".to_owned(),
                why: "not served".to_owned(),
                last: None,
            },
            Reading::Stale {
                source: "git https://git.example/protocols".to_owned(),
                why: "not served".to_owned(),
                last: date(2098, 12, 20),
            },
        ];
        (read, readings)
    }

    fn golden(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("tests/golden/watch/{name}"))
    }

    /// Verifies: REQ-DEP-292.
    /// Technique: golden -- the four tables of every kind of item, of a
    /// part behind and one not, and of a source of each state, in the one
    /// form the dashboard reads; each read back as written, its stamp two
    /// periods long.
    #[test]
    fn the_published_tables_keep_one_form() {
        let every = every();
        let stamp = Stamp::new(NOW, DAY);
        let written = items(&Items::of(&every), &stamp).expect("written");
        let lagged = lag(&lags(), &stamp).expect("written");
        let summed = kinds(&summed(&lags()), &stamp).expect("written");
        atomos_testkit::golden::held(golden("items.tsv"), &written);
        atomos_testkit::golden::held(golden("lag.tsv"), &lagged);
        atomos_testkit::golden::held(golden("kinds.tsv"), &summed);
        let (read_now, readings) = asked();
        let sourced = sources(&read_now, &readings, date(2099, 1, 2), &stamp).expect("written");
        atomos_testkit::golden::held(golden("read.tsv"), &sourced);
        assert_eq!(read_sources(&sourced).expect("read").rows.len(), 5);
        let table = read_items(&written).expect("read");
        assert_eq!(table.stamp, stamp);
        assert_eq!(
            table
                .rows
                .iter()
                .map(|(_, row)| [row[2].as_str(), row[4].as_str(), row[9].as_str()])
                .collect::<Vec<_>>(),
            [
                ["1.1.0", "version", "open"],
                ["RUSTSEC-2099-0001", "weakness", "open"],
                ["2099-03-01", "date", "overdue"]
            ]
        );
        // An urgent item unread past its day to be read is published so.
        let mut unread = every[0].clone();
        unread.urgency = Urgency::Urgent;
        unread.read_by = Some(date(2099, 1, 4));
        unread.told = Told::ReadOverdue;
        let unread = items(&Items::of(&[unread]), &stamp).expect("written");
        assert_eq!(
            read_items(&unread)
                .expect("read")
                .rows
                .iter()
                .map(|(_, row)| [row[8].as_str(), row[9].as_str()])
                .collect::<Vec<_>>(),
            [["urgent", "read-overdue"]]
        );
        assert_eq!(read(&lagged, &LAG_FORM).expect("read").rows.len(), 2);
        assert_eq!(
            read(&summed, &KIND_FORM).expect("read").rows.len(),
            Part::ALL.len()
        );
        assert_eq!(
            stamp.stale_after,
            NOW.checked_add(SignedDuration::from_hours(48))
                .expect("a moment")
        );
        assert!(!stamp.is_stale(stamp.stale_after));
        assert!(
            stamp.is_stale(
                stamp
                    .stale_after
                    .checked_add(SignedDuration::from_secs(1))
                    .expect("a moment")
            )
        );
    }

    /// Verifies: REQ-DEP-292.
    /// Technique: breaker -- an embargoed advisory's item is in no row of
    /// the published table; the same item made public is, and a table that
    /// names the embargoed trigger is refused as no published one.
    #[test]
    fn an_embargoed_advisory_is_in_no_published_row() {
        let every = every();
        let stamp = Stamp::new(NOW, DAY);
        let written = items(&Items::of(&every), &stamp).expect("written");
        assert!(!written.contains("GHSA-embargoed"), "{written}");
        assert!(
            written
                .lines()
                .filter(|line| !line.starts_with('#'))
                .all(|line| !line.contains("embargoed")),
            "{written}"
        );
        assert_eq!(Items::of(&every).len(), 3);
        assert_eq!(
            (
                Items::of(&every).is_empty(),
                Items::of(&every[2..3]).is_empty()
            ),
            (false, true)
        );
        // The breaker: the embargo lifted, the item is published.
        let mut lifted = every.clone();
        lifted[2].trigger = Trigger::Weakness { embargoed: false };
        let public = items(&Items::of(&lifted), &stamp).expect("written");
        assert!(
            public.contains("\tGHSA-embargoed\tsource\tweakness\t"),
            "{public}"
        );
        let forged = public.replace(
            "\tGHSA-embargoed\tsource\tweakness\t",
            "\tGHSA-embargoed\tsource\tembargoed\t",
        );
        assert!(matches!(
            read_items(&forged),
            Err(Unreadable::Value {
                what: "a published trigger",
                ..
            })
        ));
    }

    /// Verifies: REQ-DEP-292.
    /// Technique: partition -- each way a table cannot be read or written:
    /// its head not the form's, no moment or two, a row out of form, a
    /// word of none in each column held, an item whose place is white space.
    #[test]
    fn a_table_out_of_its_form_is_refused() {
        let every = every();
        let stamp = Stamp::new(NOW, DAY);
        let written = items(&Items::of(&every), &stamp).expect("written");
        assert!(matches!(
            read(&written, &LAG_FORM),
            Err(Unreadable::Head(_))
        ));
        let without = written
            .lines()
            .filter(|line| !line.starts_with("# written: "))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(matches!(read_items(&without), Err(Unreadable::Moment(_))));
        let twice = written.replacen("# kind: data\n", "# kind: data\n# stale after: 1\n", 1);
        assert!(matches!(read_items(&twice), Err(Unreadable::Moment(_))));
        assert!(matches!(
            read_items(&format!("{written}one\ttwo\n")),
            Err(Unreadable::Row(_))
        ));
        for (from, to, what) in [
            ("\tsource\tversion\t", "\tnone\tversion\t", "a kind"),
            ("\t2099-01-16\t", "\t2099-13-16\t", "a day"),
            ("\troutine\topen\t", "\tsoon\topen\t", "an urgency"),
            ("\troutine\topen\t", "\troutine\tclosed\t", "a state"),
        ] {
            let wrong = written.replacen(from, to, 1);
            assert!(
                matches!(
                    read_items(&wrong),
                    Err(Unreadable::Value { what: said, line }) if said == what && line > 5
                ),
                "{from} -> {to}"
            );
        }
        let mut blank = every.clone();
        blank[0].key.directory = " \t ".to_owned();
        assert!(items(&Items::of(&blank), &stamp).is_err());
        // A name with a tab in it is refused with its record, never
        // written changed.
        let mut tabbed = every;
        tabbed[0].key.release = "1.1\t.0".to_owned();
        assert_eq!(
            items(&Items::of(&tabbed), &stamp),
            Err(super::Unpublished {
                record: format!("{} lib 1.1\t.0", tabbed[0].key.directory),
                error: atomos_tsv::Unwritable::Separator("release"),
            })
        );
        assert!(ITEM_FORM.names().contains(&"evidence"));
    }

    /// Verifies: REQ-DEP-292.
    /// Technique: partition -- a source of each state: read, unread
    /// within its lifetime, never read, stale; the stale one named by the
    /// table the release gate reads, the others not; a day or a state of
    /// none refused.
    #[test]
    fn a_source_not_read_past_its_lifetime_is_named_stale() {
        let stamp = Stamp::new(NOW, DAY);
        let (read_now, readings) = asked();
        let written = sources(&read_now, &readings, date(2099, 1, 2), &stamp).expect("written");
        let table = read_sources(&written).expect("read");
        assert_eq!(table.stamp, stamp);
        assert_eq!(
            table
                .rows
                .iter()
                .map(|(_, row)| row.clone())
                .collect::<Vec<_>>(),
            [
                ["crates.io dep", "2099-01-01", "unread"],
                ["crates.io lib", "2099-01-02", "read"],
                ["git https://git.example/new", "", "unread"],
                ["git https://git.example/protocols", "2098-12-20", "stale"],
                ["the register of technology choices", "2099-01-02", "read"],
            ]
            .map(|row| row.map(str::to_owned))
        );
        assert_eq!(stale(&table), ["git https://git.example/protocols"]);
        // Read again by the next run, it is stale no more.
        let mut again = read_now.clone();
        again.insert("git https://git.example/protocols".to_owned());
        let fresh = sources(&again, &readings[..3], date(2099, 1, 3), &stamp).expect("written");
        assert_eq!(
            stale(&read_sources(&fresh).expect("read")),
            Vec::<&str>::new()
        );
        for (from, to, what) in [
            ("\t2098-12-20\t", "\t2098-13-20\t", "a day"),
            ("\tstale\n", "\tgone\n", "a state"),
        ] {
            assert!(
                matches!(
                    read_sources(&written.replacen(from, to, 1)),
                    Err(Unreadable::Value { what: said, .. }) if said == what
                ),
                "{from} -> {to}"
            );
        }
        assert!(matches!(
            read_sources(&items(&Items::of(&[]), &stamp).expect("written")),
            Err(Unreadable::Head(_))
        ));
        let blank = [Reading::Stale {
            source: " ".to_owned(),
            why: String::new(),
            last: date(2099, 1, 1),
        }];
        assert!(sources(&BTreeSet::new(), &blank, date(2099, 1, 2), &stamp).is_err());
    }
}
