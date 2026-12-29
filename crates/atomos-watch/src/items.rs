// SPDX-License-Identifier: Apache-2.0

//! The watch's work items, kept between runs in a file of its own, and the
//! sources it read, each with the day it last read it (decision 0125 §6,
//! changed 2026-12-22; decision 0147, a feed's freshness).
//!
//! An item is what an upstream's release or commits ask of the crate that
//! follows it, addressed by the crate's directory, the upstream and the
//! release -- the same release found again is the same item. It keeps the
//! day it was first found, the day the intake's rule makes it due and its
//! deadline, [`ROUTINE_DAYS`] or [`URGENT_DAYS`] after the later of the two
//! -- decision 0125 §6 counts it from the day first found, and a release
//! not yet past the intake's grace is not due before it is: an item of a
//! release long out is told before it is overdue. An urgent item keeps
//! a second day besides, the day by which a person has read it,
//! [`READ_DAYS`] after the day it was found urgent, and the day a person
//! said it read (`cargo xtask schedule read-item`): the owner's two days
//! are for reading, and a release a project's own word speaks of is taken
//! only when the rule makes it due (the coordinator's ruling attack-r23
//! D2 and its ruling of 2026-12-30 20:55 on the review of fastlane,
//! finding 2 (a)). What a port's upstream changed that speaks of no
//! security is upkeep, which roadmap M22.34 counts from 1.0: listed with no
//! deadline, never overdue. The items are kept the most urgent first, by
//! deadline within each urgency, so that a security fix stands at the head
//! of the list. Each change is
//! said once: an item opened, raised to urgent, unread past its day to be
//! read, past its deadline, closed
//! where the crate has reached its release, or withdrawn where upstream
//! took the release back; while its crate's source cannot be read, it is
//! kept as it was, and said overdue in its time all the same.
//!
//! One item for every trigger (decision 0412 point 3): each says the kind
//! of part it is of ([`Part`]) and what opened it ([`Trigger`]) -- a newer
//! version, timed as above; a known weakness, withheld from every published
//! row while its advisory is embargoed; or a dated fact, opened at its lead
//! and due by the day before the fact lapses ([`super::dates`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fmt::Write as _;

use atomos_terminal_text::{Foreign, unquoted};
use jiff::ToSpan as _;
use jiff::civil::Date;

/// Days from an item's due day, or the day it was first found where that
/// is later, to its deadline, where nothing in it speaks of security.
pub const ROUTINE_DAYS: i64 = 14;

/// Days from an urgent item's due day, or the day it was first found where
/// that is later, to its deadline.
pub const URGENT_DAYS: i64 = 2;

/// Days from the day an item is found urgent to the day by which a person
/// has read it: the owner's two days (decision 0125 §6, 2026-12-22), for
/// reading (the coordinator's ruling attack-r23 D2).
pub const READ_DAYS: i64 = 2;

/// The items file's word for a day there is none of.
pub(crate) const NONE: &str = "-";

/// Days a source may go unread before it is said stale: the watch runs
/// daily, and a second run that cannot read it leaves what is known of it
/// past its lifetime (decision 0147).
pub const LIFETIME_DAYS: i64 = 2;

/// The head of the items file.
const ITEMS_HEAD: &str = "\
# The upstream watch's open work items (decision 0125 §6, changed
# 2026-12-22; decision 0412 point 3; roadmap M24.9), kept by `cargo xtask
# schedule run upstream-watch` -- not a gate -- the most urgent first. Each
# line: the day first found, the day due, the day by which an urgent item
# is read (or -), the deadline (- for upkeep, roadmap M22.34), the urgency
# (urgent, routine or upkeep), what the job has said of it (opened,
# read-overdue, overdue), the day a person said it read (`cargo xtask
# schedule read-item`, or -), the kind of part (source, credential,
# departure, service), the trigger (version, weakness, embargoed, date),
# the crate, lock or page, the upstream or subject, the release, commit or
# day, and the work, tab-separated -- the work one quoted value, its
# controls escaped.
";

/// The head of the file of sources read.
const READ_HEAD: &str = "\
# The sources the upstream watch read, each with the day it last read it
# (decision 0147): one unread is said each run, and stale past its
# lifetime. Each line: the day, a tab, the source as one quoted value.
";

/// How soon an item is due, the least urgent first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Urgency {
    /// A port's upstream changed what the port follows, and nothing of it
    /// speaks of security: upkeep, counted from 1.0 (roadmap M22.34),
    /// listed with no deadline.
    Upkeep,
    /// Nothing in it speaks of security.
    Routine,
    /// A line it changes speaks of security, or what the crate follows
    /// was withdrawn or is not what was recorded.
    Urgent,
}

impl Urgency {
    /// Its word in the items file.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Upkeep => "upkeep",
            Self::Routine => "routine",
            Self::Urgent => "urgent",
        }
    }

    /// Days from its due day to its deadline; none for upkeep, which has
    /// no deadline.
    #[must_use]
    pub const fn days(self) -> Option<i64> {
        match self {
            Self::Upkeep => None,
            Self::Routine => Some(ROUTINE_DAYS),
            Self::Urgent => Some(URGENT_DAYS),
        }
    }
}

/// What the job has said of an item, in the order it says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Told {
    /// That it opened.
    Opened,
    /// That it is unread past its day to be read.
    ReadOverdue,
    /// That it is past its deadline.
    Overdue,
}

impl Told {
    const fn word(self) -> &'static str {
        match self {
            Self::Opened => "opened",
            Self::ReadOverdue => "read-overdue",
            Self::Overdue => "overdue",
        }
    }
}

/// The kind of part an item is of: the kinds of decision 0412 point 1 the
/// watch reads a part of (`docs/upkeep/README.md`, "The seven kinds").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Part {
    /// Everything taken from outside: adopted and generated code, the
    /// locks' crates, a technology chosen and how a module cuts it.
    Source,
    /// A key, certificate or trust anchor with a lifetime; the release
    /// index's expiry among them.
    Credential,
    /// A dated exception.
    Departure,
    /// What the project runs on or rents.
    Service,
}

impl Part {
    /// Every kind, in the order a table says them.
    pub const ALL: [Self; 4] = [
        Self::Source,
        Self::Credential,
        Self::Departure,
        Self::Service,
    ];

    /// Its word, in the items file and the published tables.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Credential => "credential",
            Self::Departure => "departure",
            Self::Service => "service",
        }
    }

    /// The kind `word` names.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|part| part.word() == word)
    }
}

/// What opened an item (decision 0412 point 3: three triggers, one item).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    /// A newer version, or commits after the one followed, due by the
    /// intake's rule; its deadline [`Urgency::days`] after.
    Version,
    /// A known weakness: an advisory that names the part. While the
    /// advisory is embargoed the item stays out of every published row
    /// (`SECURITY.md`; [`super::published`]).
    Weakness {
        /// Whether its advisory is not public yet.
        embargoed: bool,
    },
    /// A dated fact, due at its lead before the day it lapses, its
    /// deadline the day before that ([`super::dates`]).
    Date {
        /// The first day the fact has lapsed.
        lapses: Date,
    },
}

impl Trigger {
    /// Its word, in the items file and the published tables: a weakness
    /// still embargoed says so.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::Weakness { embargoed: false } => "weakness",
            Self::Weakness { embargoed: true } => "embargoed",
            Self::Date { .. } => "date",
        }
    }

    /// Whether every published row may name it.
    #[must_use]
    pub const fn is_public(self) -> bool {
        !matches!(self, Self::Weakness { embargoed: true })
    }
}

/// What an item is of: the crate's directory -- or the lock -- the
/// upstream, and the release.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    /// The adopting crate's directory, or the lock that pins a dependency.
    pub directory: String,
    /// The upstream.
    pub upstream: String,
    /// The release, the commit, where a moved upstream answers, or the
    /// file or point a port's record names wrongly.
    pub release: String,
}

impl Key {
    /// `directory`'s item of `upstream`'s `release`.
    #[must_use]
    pub fn new(directory: &str, upstream: &str, release: &str) -> Self {
        Self {
            directory: directory.to_owned(),
            upstream: upstream.to_owned(),
            release: release.to_owned(),
        }
    }

    /// The crate's directory and the upstream: whose source it is read
    /// from.
    #[must_use]
    pub fn crate_of(&self) -> (String, String) {
        (self.directory.clone(), self.upstream.clone())
    }
}

/// What a run found: an item's key, the kind of part and the trigger, how
/// urgent, the day it is due, and the work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// What it is of.
    pub key: Key,
    /// The kind of part.
    pub part: Part,
    /// What opened it.
    pub trigger: Trigger,
    /// How soon.
    pub urgency: Urgency,
    /// The day it is due.
    pub due: Date,
    /// The work, in a line.
    pub what: String,
}

impl Found {
    /// A source's newer version or commits, `key` of them, due on `due`
    /// by the intake's rule.
    #[must_use]
    pub const fn version(key: Key, urgency: Urgency, due: Date, what: String) -> Self {
        Self {
            key,
            part: Part::Source,
            trigger: Trigger::Version,
            urgency,
            due,
            what,
        }
    }
}

/// A work item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// The day first found.
    pub found: Date,
    /// The day due: by the intake's rule, or a dated fact's lead.
    pub due: Date,
    /// The day by which a person has read it, an urgent item's: [`READ_DAYS`]
    /// after the day it was found urgent.
    pub read_by: Option<Date>,
    /// The day by which the work is done; none for upkeep.
    pub deadline: Option<Date>,
    /// How soon.
    pub urgency: Urgency,
    /// What the job has said of it.
    pub told: Told,
    /// The day a person said it read, where one has.
    pub read: Option<Date>,
    /// The kind of part.
    pub part: Part,
    /// What opened it.
    pub trigger: Trigger,
    /// What it is of.
    pub key: Key,
    /// The work.
    pub what: String,
}

/// No item of the key a person said read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the upstream watch keeps no item of {} {} {}", .0.directory, .0.upstream, .0.release)]
pub struct NoItem(pub Key);

/// `items` with the one of `key` said read by a person on `today`: the day
/// it was first said so, if it was before.
///
/// # Errors
///
/// [`NoItem`], where none is of `key`.
pub fn marked_read(
    items: &mut BTreeMap<Key, Item>,
    key: &Key,
    today: Date,
) -> Result<Item, NoItem> {
    let item = items.get_mut(key).ok_or_else(|| NoItem(key.clone()))?;
    item.read = Some(item.read.map_or(today, |read| read.min(today)));
    Ok(item.clone())
}

/// A change of an item, said once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// Found for the first time.
    Opened,
    /// Found urgent where it was routine.
    Raised,
    /// Unread past its day to be read.
    ReadOverdue,
    /// Past its deadline.
    Overdue,
    /// The crate follows its release now.
    Closed,
    /// Upstream took its release back.
    Withdrawn,
}

impl Change {
    /// Its word, as the job says it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Opened => "OPENED",
            Self::Raised => "RAISED",
            Self::ReadOverdue => "READ-OVERDUE",
            Self::Overdue => "OVERDUE",
            Self::Closed => "CLOSED",
            Self::Withdrawn => "WITHDRAWN",
        }
    }
}

/// An item's change, as the job says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// The change.
    pub change: Change,
    /// The item, as it is after it.
    pub item: Item,
}

impl fmt::Display for Said {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let item = &self.item;
        let read_by = item
            .read_by
            .map_or_else(String::new, |day| format!("read by {day}, "));
        let deadline = item.deadline.map_or_else(
            || "no deadline (upkeep, M22.34)".to_owned(),
            |deadline| format!("deadline {deadline}"),
        );
        write!(
            formatter,
            "{}\t{}\tdue {}, {read_by}{deadline}\t{} {} {}: {}",
            self.change.word(),
            item.urgency.word(),
            item.due,
            item.key.directory,
            item.key.upstream,
            item.key.release,
            one_value(&item.what)
        )
    }
}

/// `day` and `days` after it, or the last day there is.
pub(crate) fn after(day: Date, days: i64) -> Date {
    day.checked_add(days.days()).unwrap_or(Date::MAX)
}

/// `day` and `days` before it, or the first day there is.
pub(crate) fn before(day: Date, days: i64) -> Date {
    day.checked_sub(days.days()).unwrap_or(Date::MIN)
}

/// `text` as one value on a line: quoted as every text of another is
/// (CONTRIBUTING.md §6b, `Foreign::quoted`), its controls and line feeds
/// escaped, so that what an upstream wrote acts on no terminal and ends no
/// line.
pub(crate) fn one_value(text: &str) -> String {
    Foreign::new(text.as_bytes()).quoted()
}

/// The text a value [`one_value`] was made of, where `value` is one.
fn of_one_value(value: &str) -> Option<String> {
    unquoted(value).and_then(|bytes| String::from_utf8(bytes).ok())
}

/// `current` with what was found of one key made one item, in the order
/// first found: the stricter urgency, the earlier due day, each work said
/// -- an upstream's records and its commits both ask of the commit followed.
fn folded(current: Vec<Found>) -> Vec<Found> {
    let mut at: BTreeMap<Key, usize> = BTreeMap::new();
    let mut folded: Vec<Found> = Vec::new();
    for found in current {
        if let Some(one) = at.get(&found.key).and_then(|index| folded.get_mut(*index)) {
            one.urgency = one.urgency.max(found.urgency);
            one.due = one.due.min(found.due);
            one.what = format!("{}; and {}", one.what, found.what);
        } else {
            at.insert(found.key.clone(), folded.len());
            folded.push(found);
        }
    }
    folded
}

/// Whether two keys are of one upstream followed by a crate or lock both
/// name.
fn of_one_lag(one: &Key, other: &Key) -> bool {
    one.upstream == other.upstream
        && one
            .directory
            .split(" and ")
            .any(|part| other.directory.split(" and ").any(|other| other == part))
}

/// The day by which an item found `urgency` on `day` is read: an urgent
/// one's [`READ_DAYS`] after; none of a routine one or of upkeep.
fn read_by(urgency: Urgency, day: Date) -> Option<Date> {
    (urgency == Urgency::Urgent).then(|| after(day, READ_DAYS))
}

/// The deadline of an item opened by `trigger`, due on `due`, first found
/// on `found`, as urgent as `urgency`: a dated fact's the day before it
/// lapses; any other's its days after the later of the two, none for
/// upkeep.
fn deadline_of(trigger: Trigger, due: Date, found: Date, urgency: Urgency) -> Option<Date> {
    match trigger {
        Trigger::Date { lapses } => Some(before(lapses, 1)),
        Trigger::Version | Trigger::Weakness { .. } => {
            urgency.days().map(|days| after(due.max(found), days))
        }
    }
}

/// The earlier of two deadlines, where none is later than any.
fn earlier(one: Option<Date>, other: Option<Date>) -> Option<Date> {
    match (one, other) {
        (Some(one), Some(other)) => Some(one.min(other)),
        (one, other) => one.or(other),
    }
}

/// The keys of the items `carried` whose own release is found again, in
/// `found`, under a key grouped anew.
fn regrouped<'a>(carried: &[&'a Item], found: &BTreeSet<&Key>) -> BTreeSet<&'a Key> {
    carried
        .iter()
        .filter(|old| {
            found
                .iter()
                .any(|key| key.release == old.key.release && of_one_lag(&old.key, key))
        })
        .map(|old| &old.key)
        .collect()
}

/// What a run makes of the items: `previous` those kept, by key; `current`
/// what it found; `unread` the crates whose source it could not read;
/// `reached` whether the crate follows an item's release now, asked of an
/// item no longer found; `today` the day. The items after it, by deadline,
/// and each change, said once.
///
/// An item of a version no longer found nor reached whose upstream has a
/// new item of a version of the same crate or lock -- the newest release
/// only asked, and a newer one out -- is carried into the new one: the lag
/// keeps the day first found, its due day and its deadline, the earlier of
/// each; an item of upkeep keeps none, and is carried into upkeep alone.
/// Where the crates are grouped anew and the release itself is found
/// again, it is carried into that release's item alone. An item of a
/// weakness or a date no longer found is closed: the advisory or the fact
/// is gone, or its day was written anew, and nothing of it is carried.
pub fn merge(
    previous: &BTreeMap<Key, Item>,
    current: Vec<Found>,
    unread: &BTreeSet<(String, String)>,
    reached: impl Fn(&Key) -> bool,
    today: Date,
) -> (Vec<Item>, Vec<Said>) {
    let current = folded(current);
    let found_keys: BTreeSet<&Key> = current.iter().map(|found| &found.key).collect();
    let carried: Vec<&Item> = previous
        .iter()
        .filter(|(key, _)| !found_keys.contains(key))
        .filter(|(key, item)| {
            item.trigger == Trigger::Version && !unread.contains(&key.crate_of()) && !reached(key)
        })
        .map(|(_, item)| item)
        .collect();
    let regrouped = regrouped(&carried, &found_keys);
    // Upkeep carries into upkeep alone: it has no day to lend a dated item.
    let carried_into = |old: &Item, key: &Key, urgency: Urgency| {
        (old.urgency == Urgency::Upkeep) == (urgency == Urgency::Upkeep)
            && of_one_lag(&old.key, key)
            && (old.key.release == key.release || !regrouped.contains(&old.key))
    };
    let mut superseded: BTreeSet<Key> = BTreeSet::new();
    let mut items = Vec::new();
    let mut said = Vec::new();
    let overdue = |mut item: Item, said: &mut Vec<Said>| {
        let unread = item.read.is_none() && item.read_by.is_some_and(|day| day < today);
        if unread && item.told < Told::ReadOverdue {
            item.told = Told::ReadOverdue;
            said.push(Said {
                change: Change::ReadOverdue,
                item: item.clone(),
            });
        }
        if item.deadline.is_some_and(|deadline| deadline < today) && item.told < Told::Overdue {
            item.told = Told::Overdue;
            said.push(Said {
                change: Change::Overdue,
                item: item.clone(),
            });
        }
        item
    };
    let mut seen = BTreeSet::new();
    for mut found in current {
        seen.insert(found.key.clone());
        let what = std::mem::take(&mut found.what);
        let item = match previous.get(&found.key) {
            None => {
                let lags: Vec<&Item> = carried
                    .iter()
                    .copied()
                    .filter(|old| carried_into(old, &found.key, found.urgency))
                    .collect();
                let item = opened(found, what, today, &lags, &mut superseded);
                said.push(Said {
                    change: Change::Opened,
                    item: item.clone(),
                });
                item
            }
            Some(old) if found.urgency > old.urgency => {
                let item = raised(old, &found, what, today);
                said.push(Said {
                    change: Change::Raised,
                    item: item.clone(),
                });
                item
            }
            // The stricter stays: evidence once found is not unfound by a
            // later reading, nor a due day moved later. An advisory made
            // public since is published from now on.
            Some(old) => Item {
                what,
                trigger: found.trigger,
                ..old.clone()
            },
        };
        items.push(overdue(item, &mut said));
    }
    for (key, item) in previous {
        if seen.contains(key) || superseded.contains(key) {
            continue;
        }
        if unread.contains(&key.crate_of()) {
            items.push(overdue(item.clone(), &mut said));
        } else {
            said.push(Said {
                change: if item.trigger != Trigger::Version || reached(key) {
                    Change::Closed
                } else {
                    Change::Withdrawn
                },
                item: item.clone(),
            });
        }
    }
    ordered(&mut items);
    (items, said)
}

/// `old` raised to `found`'s urgency `today`, its work now `what`: the
/// earlier of the two due days and deadlines.
fn raised(old: &Item, found: &Found, what: String, today: Date) -> Item {
    let due = old.due.min(found.due);
    Item {
        due,
        read_by: read_by(found.urgency, today),
        deadline: earlier(
            old.deadline,
            deadline_of(found.trigger, due, old.found, found.urgency),
        ),
        urgency: found.urgency,
        trigger: found.trigger,
        what,
        ..old.clone()
    }
}

/// `items` in the order the items file keeps them: the most urgent first,
/// by deadline within each urgency, then by key.
pub fn ordered(items: &mut [Item]) {
    items.sort_by(|one, other| {
        (std::cmp::Reverse(one.urgency), one.deadline, &one.key).cmp(&(
            std::cmp::Reverse(other.urgency),
            other.deadline,
            &other.key,
        ))
    });
}

/// The item `found` opens `today`, its work `what`: an item of a version
/// carries the lag of each of `carried`, the items of its crate or lock and
/// upstream it is carried into, which it supersedes.
fn opened(
    found: Found,
    what: String,
    today: Date,
    carried: &[&Item],
    superseded: &mut BTreeSet<Key>,
) -> Item {
    let mut item = Item {
        found: today,
        due: found.due,
        read_by: read_by(found.urgency, today),
        deadline: deadline_of(found.trigger, found.due, today, found.urgency),
        urgency: found.urgency,
        told: Told::Opened,
        read: None,
        part: found.part,
        trigger: found.trigger,
        key: found.key,
        what,
    };
    if item.trigger != Trigger::Version {
        return item;
    }
    for old in carried {
        item.found = item.found.min(old.found);
        item.due = item.due.min(old.due);
        if item.deadline.is_some() {
            item.deadline = earlier(item.deadline, old.deadline);
        }
        superseded.insert(old.key.clone());
    }
    item
}

/// The items file's text.
#[must_use]
pub fn written(items: &[Item]) -> String {
    let mut text = ITEMS_HEAD.to_owned();
    for item in items {
        let day_or_none =
            |day: Option<Date>| day.map_or_else(|| NONE.to_owned(), |day| day.to_string());
        let _ = writeln!(
            text,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            item.found,
            item.due,
            day_or_none(item.read_by),
            day_or_none(item.deadline),
            item.urgency.word(),
            item.told.word(),
            day_or_none(item.read),
            item.part.word(),
            item.trigger.word(),
            item.key.directory,
            item.key.upstream,
            item.key.release,
            one_value(&item.what)
        );
    }
    text
}

/// A line of a file the watch keeps that is out of its form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line} is not {what}")]
pub struct Malformed {
    /// The line, from one.
    pub line: usize,
    /// What it should be.
    pub what: &'static str,
}

/// What a line of the nine or eleven fields an earlier watch wrote is
/// said to be: the form it is of, and the act that lets the watch run
/// again (assurance-r12-7).
pub const EARLIER: &str = "an item of this watch's but one of an earlier watch's, of nine or \
                           eleven fields, never translated (decision 0082): move the file \
                           aside by its name, and its items are found anew, their deadlines \
                           counted from today";

/// The items of an items file's `text`, by key.
///
/// # Errors
///
/// [`Malformed`]: the first line, neither blank nor a comment, that is no
/// item of thirteen fields, or names one key a second time. A file of the
/// nine or eleven fields an earlier watch wrote is refused at its first
/// item as of that form ([`EARLIER`]), never translated (decision 0082):
/// its runs' items are opened again once it is moved away.
pub fn read(text: &str) -> Result<BTreeMap<Key, Item>, Malformed> {
    let mut items = BTreeMap::new();
    for (number, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let malformed = Malformed {
            line: number + 1,
            what: "an item: two days, a day or -, a day (- alone for upkeep), upkeep, routine \
                   or urgent, opened, read-overdue or overdue, a day or -, a kind of part, a \
                   trigger, and four fields",
        };
        if line
            .chars()
            .any(|character| character.is_control() && character != '\t')
        {
            return Err(malformed);
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if matches!(fields.len(), 9 | 11) {
            return Err(Malformed {
                what: EARLIER,
                ..malformed
            });
        }
        let [
            found,
            due,
            read_by,
            deadline,
            urgency,
            told,
            read,
            part,
            trigger,
            directory,
            upstream,
            release,
            what,
        ] = fields.as_slice()
        else {
            return Err(malformed);
        };
        let day = |text: &str| text.parse::<Date>().map_err(|_| malformed.clone());
        let day_or_none = |text: &str| match text {
            NONE => Ok(None),
            text => day(text).map(Some),
        };
        let urgency = match *urgency {
            "upkeep" => Urgency::Upkeep,
            "routine" => Urgency::Routine,
            "urgent" => Urgency::Urgent,
            _ => return Err(malformed),
        };
        // A deadline is there exactly where the urgency has one.
        let deadline = match (*deadline, urgency.days()) {
            (NONE, None) => None,
            (deadline, Some(_)) => Some(day(deadline)?),
            (_, None) => return Err(malformed),
        };
        let told = match (*told, deadline) {
            ("opened", _) => Told::Opened,
            ("read-overdue", _) => Told::ReadOverdue,
            // Only an item with a deadline can be past it.
            ("overdue", Some(_)) => Told::Overdue,
            _ => return Err(malformed),
        };
        let part = Part::of(part).ok_or_else(|| malformed.clone())?;
        let trigger = trigger_of(trigger, deadline).ok_or_else(|| malformed.clone())?;
        if [directory, upstream, release]
            .iter()
            .any(|field| field.is_empty())
        {
            return Err(malformed);
        }
        let key = Key::new(directory, upstream, release);
        let item = Item {
            found: day(found)?,
            due: day(due)?,
            read_by: day_or_none(read_by)?,
            deadline,
            urgency,
            told,
            read: day_or_none(read)?,
            part,
            trigger,
            key: key.clone(),
            what: of_one_value(what).ok_or_else(|| malformed.clone())?,
        };
        if items.insert(key, item).is_some() {
            return Err(Malformed {
                line: number + 1,
                what: "an item of a key no line before it names",
            });
        }
    }
    Ok(items)
}

/// The trigger an items file's `word` names, of an item whose deadline is
/// `deadline`: none where it names none, or a dated fact without a day.
fn trigger_of(word: &str, deadline: Option<Date>) -> Option<Trigger> {
    match (word, deadline) {
        ("version", _) => Some(Trigger::Version),
        ("weakness", _) => Some(Trigger::Weakness { embargoed: false }),
        ("embargoed", _) => Some(Trigger::Weakness { embargoed: true }),
        // A dated fact lapses the day after its deadline.
        ("date", Some(deadline)) => Some(Trigger::Date {
            lapses: after(deadline, 1),
        }),
        _ => None,
    }
}

/// What a run says of its sources, against the days each was last read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reading {
    /// A source read this run: none to say.
    Read,
    /// A source not read this run, last read on a day within its lifetime,
    /// or never.
    Unread {
        /// The source.
        source: String,
        /// Why it was not read.
        why: String,
        /// The day it was last read.
        last: Option<Date>,
    },
    /// A source not read past its lifetime.
    Stale {
        /// The source.
        source: String,
        /// Why it was not read.
        why: String,
        /// The day it was last read.
        last: Date,
    },
}

impl fmt::Display for Reading {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read => Ok(()),
            Self::Unread {
                source,
                why,
                last: None,
            } => write!(
                formatter,
                "UNREAD\t{source}: never read; {}",
                one_value(why)
            ),
            Self::Unread {
                source,
                why,
                last: Some(last),
            } => write!(
                formatter,
                "UNREAD\t{source}: last read {last}; {}",
                one_value(why)
            ),
            Self::Stale { source, why, last } => write!(
                formatter,
                "STALE\t{source}: last read {last}, past its lifetime of {LIFETIME_DAYS} days; {}",
                one_value(why)
            ),
        }
    }
}

/// The days the sources were last read, after a run on `today` that read
/// `read` and could not read `unread`, each with why, against `last`, those
/// kept: the days kept after it, and what is said of each source not read.
#[must_use]
pub fn readings(
    last: &BTreeMap<String, Date>,
    read: &BTreeSet<String>,
    unread: &BTreeMap<String, String>,
    today: Date,
) -> (BTreeMap<String, Date>, Vec<Reading>) {
    let mut kept = last.clone();
    for source in read {
        kept.insert(source.clone(), today);
    }
    let said = unread
        .iter()
        .map(|(source, why)| match last.get(source) {
            Some(day) if after(*day, LIFETIME_DAYS) < today => Reading::Stale {
                source: source.clone(),
                why: why.clone(),
                last: *day,
            },
            day => Reading::Unread {
                source: source.clone(),
                why: why.clone(),
                last: day.copied(),
            },
        })
        .collect();
    (kept, said)
}

/// The file of sources read's text.
#[must_use]
pub fn written_readings(last: &BTreeMap<String, Date>) -> String {
    let mut text = READ_HEAD.to_owned();
    for (source, day) in last {
        let _ = writeln!(text, "{day}\t{}", one_value(source));
    }
    text
}

/// The days of a file of sources read's `text`, by source.
///
/// # Errors
///
/// [`Malformed`]: the first line, neither blank nor a comment, that is no
/// day and a source.
pub fn read_readings(text: &str) -> Result<BTreeMap<String, Date>, Malformed> {
    let mut last = BTreeMap::new();
    for (number, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let malformed = Malformed {
            line: number + 1,
            what: "a day, a tab and a source",
        };
        let (day, source) = line.split_once('\t').ok_or_else(|| malformed.clone())?;
        let day: Date = day.parse().map_err(|_| malformed.clone())?;
        if source.chars().any(char::is_control) {
            return Err(malformed);
        }
        let source = of_one_value(source).filter(|source| !source.is_empty());
        last.insert(source.ok_or(malformed)?, day);
    }
    Ok(last)
}

#[cfg(test)]
mod tests {
    //! The items' life, each change a case: the oracle is decision 0125
    //! §6's words, the deadlines counted from the intake's due day.

    use std::collections::{BTreeMap, BTreeSet};

    use jiff::civil::{Date, date};
    use proptest::prelude::*;

    use super::{
        Change, EARLIER, Found, Item, Key, LIFETIME_DAYS, Malformed, NoItem, Part, READ_DAYS,
        Reading, Told, Trigger, Urgency, marked_read, merge, read, read_readings, readings,
        written, written_readings,
    };

    const TODAY: Date = date(2099, 1, 10);

    fn key(release: &str) -> Key {
        Key::new("crates/atomos-a", "upstream", release)
    }

    fn found(release: &str, urgency: Urgency, due: Date) -> Found {
        Found::version(key(release), urgency, due, "w".to_owned())
    }

    fn item(release: &str, due: Date, deadline: Date) -> Item {
        Item {
            found: date(2099, 1, 1),
            due,
            read_by: None,
            deadline: Some(deadline),
            urgency: Urgency::Routine,
            told: Told::Opened,
            read: None,
            part: Part::Source,
            trigger: Trigger::Version,
            key: key(release),
            what: "w".to_owned(),
        }
    }

    fn kept(items: &[Item]) -> BTreeMap<Key, Item> {
        items
            .iter()
            .map(|item| (item.key.clone(), item.clone()))
            .collect()
    }

    fn words(said: &[super::Said]) -> Vec<Change> {
        said.iter().map(|said| said.change).collect()
    }

    /// Verifies: REQ-DEP-275.
    /// Technique: partition -- two findings of one key (an upstream's
    /// records and its commits, both of the commit followed): one item, the
    /// stricter urgency, the earlier due day, both works; written, it reads
    /// back.
    #[test]
    fn what_is_found_of_one_key_is_one_item() {
        let (kept_items, said) = merge(
            &BTreeMap::new(),
            vec![
                found("1.1.0", Urgency::Routine, date(2099, 1, 9)),
                Found {
                    what: "records".to_owned(),
                    ..found("1.1.0", Urgency::Urgent, TODAY)
                },
            ],
            &BTreeSet::new(),
            |_| false,
            TODAY,
        );
        assert_eq!(kept_items.len(), 1);
        assert_eq!(kept_items[0].urgency, Urgency::Urgent);
        assert_eq!(kept_items[0].due, date(2099, 1, 9));
        assert_eq!(kept_items[0].what, "w; and records");
        assert_eq!(words(&said), [Change::Opened]);
        assert_eq!(read(&written(&kept_items)), Ok(kept(&kept_items)));
    }

    /// Verifies: REQ-DEP-275.
    /// Technique: scenario -- the newest release only asked (a lock's
    /// crate): 1.1.0's item overdue, 1.2.0 out, 1.1.0 no longer found nor
    /// reached; the new item keeps the lag's first day, due day and
    /// deadline, overdue at once, and the old one goes unsaid; one of
    /// another upstream, or reached, is not carried.
    #[test]
    fn a_lag_is_carried_into_the_item_of_the_newer_release() {
        let old = Item {
            told: Told::Overdue,
            ..item("1.1.0", date(2098, 12, 1), date(2098, 12, 15))
        };
        let other = Item {
            key: Key::new("crates/atomos-a", "another", "1.1.0"),
            ..item("1.1.0", date(2098, 12, 1), date(2098, 12, 15))
        };
        let (kept_items, said) = merge(
            &kept(&[old, other]),
            vec![
                found("1.2.0", Urgency::Routine, TODAY),
                Found {
                    key: Key::new("crates/atomos-a", "another", "1.2.0"),
                    ..found("1.2.0", Urgency::Routine, TODAY)
                },
            ],
            &BTreeSet::new(),
            |key| key.upstream == "another",
            TODAY,
        );
        let carried = kept_items
            .iter()
            .find(|item| item.key == key("1.2.0"))
            .expect("kept");
        assert_eq!(
            (carried.found, carried.due, carried.deadline, carried.told),
            (
                date(2099, 1, 1),
                date(2098, 12, 1),
                Some(date(2098, 12, 15)),
                Told::Overdue
            )
        );
        let fresh = kept_items
            .iter()
            .find(|item| item.key.upstream == "another")
            .expect("kept");
        assert_eq!((fresh.found, fresh.due), (TODAY, TODAY));
        let changes: Vec<(Change, String, String)> = said
            .iter()
            .map(|said| {
                (
                    said.change,
                    said.item.key.upstream.clone(),
                    said.item.key.release.clone(),
                )
            })
            .collect();
        assert_eq!(
            changes,
            [
                (Change::Opened, "upstream".to_owned(), "1.2.0".to_owned()),
                (Change::Overdue, "upstream".to_owned(), "1.2.0".to_owned()),
                (Change::Opened, "another".to_owned(), "1.2.0".to_owned()),
                (Change::Closed, "another".to_owned(), "1.1.0".to_owned()),
            ]
        );
    }

    /// Verifies: REQ-DEP-280.
    /// Technique: scenario -- a port's crates grouped anew (a second crate
    /// follows the app's upstream): the security fix found again keeps its
    /// first day and deadline, a new fix of the same upstream opens with its
    /// own, and the item of upkeep keeps no deadline, so the items file
    /// reads back.
    #[test]
    fn a_port_grouped_anew_carries_each_item_into_its_own_alone() {
        let one = |release: &str| Key::new("crates/atomos-a", "upstream", release);
        let both =
            |release: &str| Key::new("crates/atomos-a and crates/atomos-b", "upstream", release);
        let fix = Item {
            key: one("fix"),
            found: date(2098, 12, 30),
            urgency: Urgency::Urgent,
            ..item("fix", date(2098, 12, 30), date(2099, 1, 1))
        };
        let upkeep = Item {
            key: one("50.0"),
            found: date(2098, 12, 30),
            urgency: Urgency::Upkeep,
            deadline: None,
            ..item("50.0", date(2098, 12, 30), date(2099, 1, 1))
        };
        let (kept_items, said) = merge(
            &kept(&[fix, upkeep]),
            vec![
                Found {
                    key: both("fix"),
                    ..found("fix", Urgency::Urgent, date(2098, 12, 30))
                },
                Found {
                    key: both("another"),
                    ..found("another", Urgency::Urgent, TODAY)
                },
                Found {
                    key: both("50.0"),
                    ..found("50.0", Urgency::Upkeep, TODAY)
                },
            ],
            &BTreeSet::new(),
            |_| false,
            TODAY,
        );
        let dates: Vec<(&str, Date, Option<Date>)> = kept_items
            .iter()
            .map(|item| (item.key.release.as_str(), item.found, item.deadline))
            .collect();
        assert_eq!(
            dates,
            [
                ("fix", date(2098, 12, 30), Some(date(2099, 1, 1))),
                ("another", TODAY, Some(date(2099, 1, 12))),
                ("50.0", date(2098, 12, 30), None),
            ]
        );
        assert_eq!(
            words(&said),
            [
                Change::Opened,
                Change::Overdue,
                Change::Opened,
                Change::Opened
            ]
        );
        assert_eq!(read(&written(&kept_items)), Ok(kept(&kept_items)));
    }

    fn merged(
        previous: &[Item],
        current: Vec<Found>,
        unread: bool,
        reached: bool,
        today: Date,
    ) -> (Vec<Item>, Vec<Change>) {
        let unread: BTreeSet<(String, String)> = if unread {
            [key("-").crate_of()].into()
        } else {
            BTreeSet::new()
        };
        let (items, said) = merge(&kept(previous), current, &unread, |_| reached, today);
        (items, words(&said))
    }

    /// Verifies: REQ-DEP-275.
    /// Technique: partition -- an item new and routine, new and urgent, of
    /// a release long out; boundary -- its deadline 14 or 2 days after the
    /// later of its due day and the day first found.
    #[test]
    fn a_new_item_opens_with_its_deadline_after_its_due_day() {
        let (items, said) = merged(
            &[],
            vec![found("1.1.0", Urgency::Routine, TODAY)],
            false,
            false,
            TODAY,
        );
        assert_eq!(said, [Change::Opened]);
        assert_eq!(items[0].deadline, Some(date(2099, 1, 24)));
        assert_eq!(items[0].found, TODAY);
        let held = date(2099, 1, 15);
        let (items, said) = merged(
            &[],
            vec![found("1.1.0", Urgency::Urgent, held)],
            false,
            false,
            TODAY,
        );
        assert_eq!(said, [Change::Opened]);
        assert_eq!(
            (items[0].due, items[0].deadline),
            (held, Some(date(2099, 1, 17)))
        );
        // A release long out, found for the first time: due long ago, its
        // deadline counted from today, so it is told before it is overdue.
        let long_ago = date(2098, 6, 1);
        let (items, said) = merged(
            &[],
            vec![
                found("1.1.0", Urgency::Routine, long_ago),
                found("1.2.0", Urgency::Urgent, long_ago),
            ],
            false,
            false,
            TODAY,
        );
        assert_eq!(said, [Change::Opened, Change::Opened]);
        assert_eq!(
            items
                .iter()
                .map(|item| (item.due, item.deadline))
                .collect::<Vec<_>>(),
            [
                (long_ago, Some(date(2099, 1, 12))),
                (long_ago, Some(date(2099, 1, 24)))
            ]
        );
    }

    /// Verifies: REQ-DEP-275.
    /// Technique: scenario -- an item kept keeps its days and takes the
    /// work said anew; raised, it is due by the earlier day; routine again,
    /// it stays urgent.
    #[test]
    fn a_kept_item_keeps_its_days_and_a_raised_one_is_due_sooner() {
        let old = item("1.1.0", date(2099, 1, 5), date(2099, 1, 19));
        let mut anew = found("1.1.0", Urgency::Routine, date(2099, 1, 9));
        anew.what = "a\tb\nc\u{1b}".to_owned();
        let (items, said) = merged(std::slice::from_ref(&old), vec![anew], false, false, TODAY);
        assert_eq!(said, []);
        assert_eq!(
            items,
            [Item {
                what: "a\tb\nc\u{1b}".to_owned(),
                ..old.clone()
            }]
        );
        // Written, its work is one quoted value on its line -- each control
        // escaped as §6b's one form says it -- and it reads back whole.
        let text = written(&items);
        assert!(text.ends_with("\t\"a\\tb\\nc\\x1b\"\n"), "{text}");
        assert_eq!(read(&text), Ok(kept(&items)));
        let (items, said) = merged(
            std::slice::from_ref(&old),
            vec![found("1.1.0", Urgency::Urgent, date(2099, 1, 9))],
            false,
            false,
            TODAY,
        );
        assert_eq!(said, [Change::Raised, Change::Overdue]);
        assert_eq!(
            (items[0].urgency, items[0].due, items[0].deadline),
            (Urgency::Urgent, date(2099, 1, 5), Some(date(2099, 1, 7)))
        );
        let urgent = Item {
            urgency: Urgency::Urgent,
            ..old
        };
        let (items, said) = merged(
            std::slice::from_ref(&urgent),
            vec![found("1.1.0", Urgency::Routine, TODAY)],
            false,
            false,
            TODAY,
        );
        assert_eq!(said, []);
        assert_eq!(items[0].urgency, Urgency::Urgent);
    }

    /// Verifies: REQ-DEP-275.
    /// Technique: boundary -- due on its deadline not overdue, the day
    /// after overdue, said once, kept so while its source is unread.
    #[test]
    fn an_item_past_its_deadline_is_said_overdue_once() {
        let late = item("1.0.1", date(2099, 1, 2), date(2099, 1, 9));
        let on_time = item("1.0.1", date(2099, 1, 2), TODAY);
        let (_, said) = merged(
            &[on_time],
            vec![found("1.0.1", Urgency::Routine, TODAY)],
            false,
            false,
            TODAY,
        );
        assert_eq!(said, []);
        let (items, said) = merged(
            std::slice::from_ref(&late),
            vec![found("1.0.1", Urgency::Routine, TODAY)],
            false,
            false,
            TODAY,
        );
        assert_eq!(said, [Change::Overdue]);
        assert_eq!(items[0].told, Told::Overdue);
        let (_, said) = merged(
            &items,
            vec![found("1.0.1", Urgency::Routine, TODAY)],
            false,
            false,
            TODAY,
        );
        assert_eq!(said, []);
        let (items, said) = merged(&[late], Vec::new(), true, false, TODAY);
        assert_eq!(said, [Change::Overdue]);
        assert_eq!(items.len(), 1);
    }

    /// Verifies: REQ-DEP-275.
    /// Technique: partition -- an item no longer found: closed where the
    /// crate reached it, withdrawn where it did not, kept where its source
    /// was not read.
    #[test]
    fn an_item_no_longer_found_is_closed_withdrawn_or_kept() {
        let open = item("1.1.0", TODAY, date(2099, 1, 24));
        let (items, said) = merged(std::slice::from_ref(&open), Vec::new(), false, true, TODAY);
        assert_eq!((items.len(), said), (0, vec![Change::Closed]));
        let (items, said) = merged(std::slice::from_ref(&open), Vec::new(), false, false, TODAY);
        assert_eq!((items.len(), said), (0, vec![Change::Withdrawn]));
        let (items, said) = merged(std::slice::from_ref(&open), Vec::new(), true, false, TODAY);
        assert_eq!((items, said), (vec![open], Vec::new()));
    }

    /// Verifies: REQ-DEP-275.
    /// Technique: syntax -- the file read back as written; each refusal:
    /// fields too few, a word of none, a day of none, an empty key field,
    /// a key twice.
    #[test]
    fn the_items_file_reads_back_as_written_and_a_line_out_of_form_is_refused() {
        let items = vec![
            item("1.1.0", TODAY, date(2099, 1, 24)),
            Item {
                urgency: Urgency::Urgent,
                read_by: Some(date(2099, 1, 3)),
                told: Told::Overdue,
                ..item("1.2.0", TODAY, TODAY)
            },
            Item {
                urgency: Urgency::Urgent,
                read_by: Some(date(2099, 1, 3)),
                told: Told::ReadOverdue,
                read: Some(date(2099, 1, 2)),
                ..item("1.3.0", TODAY, TODAY)
            },
        ];
        let text = written(&items);
        assert!(text.starts_with("# The upstream watch's open work items"));
        assert_eq!(read(&text), Ok(kept(&items)));
        let line = "2099-01-01\t2099-01-01\t-\t2099-01-15\troutine\topened\t-\tsource\tversion\t\
                    d\tu\t1.0\t\"w\"";
        assert_eq!(read(&format!("\n{line}\n")).map(|items| items.len()), Ok(1));
        for (broken, line_number) in [
            (line.replacen("\t\"w\"", "", 1), 1),
            (line.replacen("\"w\"", "w", 1), 1),
            (line.replace("routine", "soon"), 1),
            (line.replace("opened", "said"), 1),
            (line.replacen("2099-01-15", "2099-02-30", 1), 1),
            (line.replacen("\t-\t", "\tsoon\t", 1), 1),
            (line.replacen("opened\t-", "opened\tsoon", 1), 1),
            (line.replace("\td\t", "\t\t"), 1),
        ] {
            assert!(
                matches!(read(&broken), Err(Malformed { line, .. }) if line == line_number),
                "{broken}"
            );
        }
        assert_eq!(
            read(&format!("{line}\n{line}\n")),
            Err(Malformed {
                line: 2,
                what: "an item of a key no line before it names"
            })
        );
    }

    /// Verifies: REQ-DEP-275.
    /// Technique: syntax -- one line of each file the watch keeps, in the
    /// quoted form the router's state holds since 2026-12-31 01:35 (the
    /// job green on d2e9486d5de), read as the moved readers read it: the
    /// program of its own reads the state the driver's watch wrote, an
    /// item's line with its read-by day, the day said read, its kind of part
    /// and its trigger; the line of nine fields the router wrote before them
    /// is refused as an earlier watch's ([`EARLIER`]; decision 0082: no
    /// compatibility before 1.0).
    #[test]
    fn the_state_the_router_keeps_reads_in_its_quoted_form() {
        assert_eq!(
            read(
                "2026-12-30\t2027-01-06\t2027-01-20\troutine\topened\tcrates/atomos-json\t\
                 crates.io serde\t1.0.229\t\"serde 1.0.229 is out; serde follows 1.0.228\"\n",
            )
            .map_err(|malformed| (malformed.line, malformed.what)),
            Err((1, EARLIER))
        );
        let items = read(
            "2026-12-30\t2027-01-06\t-\t2027-01-20\troutine\topened\t-\tsource\tversion\t\
             crates/atomos-json\tcrates.io serde\t1.0.229\t\
             \"serde 1.0.229 is out; serde follows 1.0.228\"\n",
        )
        .expect("an item");
        let (key, item) = items.first_key_value().expect("one item");
        assert_eq!(
            (
                key.directory.as_str(),
                key.upstream.as_str(),
                key.release.as_str()
            ),
            ("crates/atomos-json", "crates.io serde", "1.0.229")
        );
        assert_eq!(item.what, "serde 1.0.229 is out; serde follows 1.0.228");
        assert_eq!(
            read_readings("2026-12-31\t\"crates.io serde\"\n"),
            Ok([("crates.io serde".to_owned(), date(2026, 12, 31))]
                .into_iter()
                .collect())
        );
    }

    /// Verifies: REQ-DEP-274.
    /// Technique: boundary -- a source read today; one unread within its
    /// lifetime, at its end, past it; one never read; the days kept.
    #[test]
    fn a_source_not_read_is_said_and_stale_past_its_lifetime() {
        let last: BTreeMap<String, Date> = [
            ("a".to_owned(), date(2099, 1, 8)),
            ("b".to_owned(), date(2099, 1, 7)),
            ("c".to_owned(), date(2099, 1, 1)),
        ]
        .into();
        let (kept, said) = readings(
            &last,
            &["c".to_owned()].into(),
            &[
                ("a".to_owned(), "timed out".to_owned()),
                ("b".to_owned(), "404".to_owned()),
                ("d".to_owned(), "no such\nhost".to_owned()),
            ]
            .into(),
            TODAY,
        );
        assert_eq!(kept.get("c"), Some(&TODAY));
        assert_eq!(kept.get("a"), Some(&date(2099, 1, 8)));
        let said: Vec<String> = said.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "UNREAD\ta: last read 2099-01-08; \"timed out\"".to_owned(),
                format!(
                    "STALE\tb: last read 2099-01-07, past its lifetime of {LIFETIME_DAYS} days; \"404\""
                ),
                "UNREAD\td: never read; \"no such\\nhost\"".to_owned(),
            ]
        );
        assert_eq!(Reading::Read.to_string(), "");
        assert_eq!(read_readings(&written_readings(&kept)), Ok(kept));
        assert_eq!(
            read_readings("2099-01-01 a"),
            Err(Malformed {
                line: 1,
                what: "a day, a tab and a source"
            })
        );
        assert!(read_readings("someday\ta").is_err());
        // A control character is no part of a line the watch writes.
        assert!(read_readings("2099-01-01\ta\tb").is_err());
        assert!(
            read(
                "2099-01-01\t2099-01-01\t-\t2099-01-01\troutine\topened\t-\tsource\tversion\t\
                 d\tu\tr\tw\u{b}"
            )
            .is_err()
        );
        assert!(read_readings("2099-01-01\t").is_err());
        assert!(read_readings("2099-01-01\t\"\"").is_err());
        assert!(read_readings("2099-01-01\ta").is_err());
    }

    /// Verifies: REQ-DEP-275.
    /// Technique: the said line names its change, urgency, days, item and
    /// work.
    #[test]
    fn a_change_is_said_with_its_item_on_one_line() {
        let (_, said) = merge(
            &BTreeMap::new(),
            vec![found("1.1.0", Urgency::Routine, TODAY)],
            &BTreeSet::new(),
            |_| false,
            TODAY,
        );
        assert_eq!(
            said[0].to_string(),
            "OPENED\troutine\tdue 2099-01-10, deadline 2099-01-24\tcrates/atomos-a upstream 1.1.0: \"w\""
        );
        assert_eq!(Change::Withdrawn.word(), "WITHDRAWN");
        assert_eq!(Change::Raised.word(), "RAISED");
        assert_eq!(Change::ReadOverdue.word(), "READ-OVERDUE");
        assert_eq!(Change::Overdue.word(), "OVERDUE");
        // An urgent item says the day by which it is read.
        let (_, said) = merge(
            &BTreeMap::new(),
            vec![found("1.1.0", Urgency::Urgent, date(2099, 1, 17))],
            &BTreeSet::new(),
            |_| false,
            TODAY,
        );
        assert_eq!(
            said[0].to_string(),
            "OPENED\turgent\tdue 2099-01-17, read by 2099-01-12, deadline 2099-01-19\t\
             crates/atomos-a upstream 1.1.0: \"w\""
        );
    }

    /// Verifies: REQ-DEP-271, REQ-DEP-275.
    /// Technique: boundary -- an urgent item read by its day, unread on
    /// it, unread the day after: said read-overdue once, and overdue
    /// besides once its deadline passes; one a person said read is never
    /// read-overdue, and the mark keeps the first day said; a routine item
    /// has no day to be read; a key no item is of is refused. Oracle: the
    /// coordinator's ruling attack-r23 D2 ("the owner's two days are for
    /// reading") and its ruling of 2026-12-30 20:55 on the review of
    /// fastlane, finding 2 (a).
    #[test]
    fn an_urgent_item_unread_past_its_two_days_is_said_once() {
        let held = date(2099, 1, 17);
        let (opened, _) = merged(
            &[],
            vec![found("1.1.0", Urgency::Urgent, held)],
            false,
            false,
            TODAY,
        );
        let read_by = date(2099, 1, 12);
        assert_eq!(
            opened[0].read_by,
            TODAY.checked_add(jiff::Span::new().days(READ_DAYS)).ok()
        );
        assert_eq!((opened[0].read_by, opened[0].read), (Some(read_by), None));
        let again = |previous: &[Item], today| {
            merged(
                previous,
                vec![found("1.1.0", Urgency::Urgent, held)],
                false,
                false,
                today,
            )
        };
        let (on_the_day, said) = again(&opened, read_by);
        assert_eq!(said, []);
        let (late, said) = again(&on_the_day, date(2099, 1, 13));
        assert_eq!(said, [Change::ReadOverdue]);
        assert_eq!(late[0].told, Told::ReadOverdue);
        let (_, said) = again(&late, date(2099, 1, 14));
        assert_eq!(said, []);
        let (_, said) = again(&late, date(2099, 1, 20));
        assert_eq!(said, [Change::Overdue]);
        // Said read on time: never read-overdue.
        let mut kept_items = kept(&opened);
        let marked =
            marked_read(&mut kept_items, &key("1.1.0"), date(2099, 1, 11)).expect("an item");
        assert_eq!(marked.read, Some(date(2099, 1, 11)));
        let marked =
            marked_read(&mut kept_items, &key("1.1.0"), date(2099, 1, 13)).expect("an item");
        assert_eq!(marked.read, Some(date(2099, 1, 11)));
        let read: Vec<Item> = kept_items.into_values().collect();
        let (_, said) = again(&read, date(2099, 1, 13));
        assert_eq!(said, []);
        // A routine item has no day to be read.
        let (routine, _) = merged(
            &[],
            vec![found("1.2.0", Urgency::Routine, held)],
            false,
            false,
            TODAY,
        );
        assert_eq!(routine[0].read_by, None);
        // Raised to urgent: read within two days of the day raised.
        let (raised, said) = merged(
            &routine,
            vec![found("1.2.0", Urgency::Urgent, held)],
            false,
            false,
            date(2099, 1, 15),
        );
        assert_eq!(said, [Change::Raised]);
        assert_eq!(raised[0].read_by, Some(date(2099, 1, 17)));
        let refused = marked_read(&mut BTreeMap::new(), &key("9.9.9"), TODAY).expect_err("no item");
        assert_eq!(refused, NoItem(key("9.9.9")));
        assert_eq!(
            atomos_error::said(&refused),
            "the upstream watch keeps no item of crates/atomos-a upstream 9.9.9"
        );
    }

    /// Verifies: REQ-DEP-291.
    /// Technique: partition over the triggers -- a dated fact's deadline is
    /// the day before it lapses, whatever its urgency and its due day; a
    /// version's its days after; a weakness embargoed when first found is
    /// public once its advisory is, the item kept with its days. Each kind
    /// and trigger is written and read back as it was; a kind or a trigger
    /// of none is refused.
    #[test]
    fn each_trigger_times_its_item_and_reads_back_as_written() {
        let lapses = date(2099, 3, 1);
        let dated = Found {
            part: Part::Credential,
            trigger: Trigger::Date { lapses },
            ..found("2099-03-01", Urgency::Urgent, date(2099, 1, 1))
        };
        let (items, said) = merge(
            &BTreeMap::new(),
            vec![dated.clone()],
            &BTreeSet::new(),
            |_| false,
            TODAY,
        );
        assert_eq!(said.len(), 1);
        assert_eq!(items[0].deadline, Some(date(2099, 2, 28)));
        assert_eq!(items[0].part, Part::Credential);
        // Raised, a dated fact keeps its own deadline.
        let routine = Item {
            urgency: Urgency::Routine,
            ..items[0].clone()
        };
        let (raised, said) = merge(
            &kept(&[routine]),
            vec![dated],
            &BTreeSet::new(),
            |_| false,
            TODAY,
        );
        assert_eq!(words(&said), [Change::Raised]);
        assert_eq!(raised[0].deadline, Some(date(2099, 2, 28)));
        let weakness = |embargoed| Found {
            trigger: Trigger::Weakness { embargoed },
            ..found("RUSTSEC-2099-0001", Urgency::Urgent, TODAY)
        };
        let (embargoed, _) = merge(
            &BTreeMap::new(),
            vec![weakness(true)],
            &BTreeSet::new(),
            |_| false,
            TODAY,
        );
        assert!(!embargoed[0].trigger.is_public());
        let (public, said) = merge(
            &kept(&embargoed),
            vec![weakness(false)],
            &BTreeSet::new(),
            |_| false,
            TODAY,
        );
        assert_eq!(said, []);
        assert!(public[0].trigger.is_public());
        assert_eq!(public[0].found, embargoed[0].found);
        let every: Vec<Item> = Part::ALL
            .into_iter()
            .zip([
                Trigger::Version,
                Trigger::Weakness { embargoed: false },
                Trigger::Weakness { embargoed: true },
                Trigger::Date { lapses },
            ])
            .enumerate()
            .map(|(at, (part, trigger))| Item {
                part,
                trigger,
                deadline: Some(if matches!(trigger, Trigger::Date { .. }) {
                    date(2099, 2, 28)
                } else {
                    date(2099, 1, 24)
                }),
                ..item(&format!("1.{at}.0"), TODAY, TODAY)
            })
            .collect();
        let text = written(&every);
        assert_eq!(read(&text), Ok(kept(&every)), "{text}");
        for (word, part) in ["source", "credential", "departure", "service"]
            .into_iter()
            .zip(Part::ALL)
        {
            assert_eq!(Part::of(word), Some(part));
        }
        let line = "2099-01-01\t2099-01-01\t-\t2099-01-15\troutine\topened\t-\tsource\tversion\t\
                    d\tu\t1.0\t\"w\"";
        assert_eq!(read(line).map(|items| items.len()), Ok(1));
        for broken in [
            line.replace("\tsource\t", "\tinterface\t"),
            line.replace("\tversion\t", "\tnews\t"),
        ] {
            let refused = read(&broken).expect_err(&broken);
            assert_ne!(refused.what, EARLIER, "{broken}");
        }
    }

    /// Verifies: REQ-DEP-275.
    /// Technique: partition over the forms an earlier watch wrote -- nine
    /// fields, and either form of eleven -- each refused as of that form
    /// with the act that lets the watch run again, never "is not an item"
    /// alone (assurance-r12-7). Oracle: the refusal's words, [`EARLIER`].
    #[test]
    fn an_earlier_watch_s_line_is_refused_with_its_form_and_the_act() {
        for earlier in [
            "2099-01-01\t2099-01-01\t2099-01-15\troutine\topened\td\tu\t1.0\t\"w\"",
            "2099-01-01\t2099-01-01\t-\t2099-01-15\troutine\topened\t-\td\tu\t1.0\t\"w\"",
            "2099-01-01\t2099-01-01\t2099-01-15\troutine\topened\tsource\tversion\td\tu\t\
             1.0\t\"w\"",
        ] {
            let refused = read(&format!("# kept\n{earlier}")).expect_err(earlier);
            assert_eq!(
                refused.to_string(),
                format!("line 2 is not {EARLIER}"),
                "{earlier}"
            );
            assert!(
                refused
                    .to_string()
                    .contains("move the file aside by its name")
            );
        }
    }

    /// Verifies: REQ-DEP-291, REQ-DEP-293.
    /// Technique: state transition -- gone, an advisory's item and a date's
    /// close, never withdrawn, never carried into a new release's item of
    /// the same upstream.
    #[test]
    fn a_gone_advisory_or_date_closes_and_carries_nothing() {
        let lapses = date(2099, 3, 1);
        let dated = Item {
            trigger: Trigger::Date { lapses },
            deadline: Some(date(2099, 2, 28)),
            ..item("2099-03-01", TODAY, TODAY)
        };
        let advised = Item {
            trigger: Trigger::Weakness { embargoed: false },
            deadline: Some(date(2099, 1, 12)),
            ..item("RUSTSEC-2099-0001", TODAY, TODAY)
        };
        let (closed, said) = merge(
            &kept(&[dated, advised]),
            vec![found("1.1.0", Urgency::Routine, TODAY)],
            &BTreeSet::new(),
            |_| false,
            TODAY,
        );
        assert_eq!(
            words(&said),
            [Change::Opened, Change::Closed, Change::Closed]
        );
        assert_eq!(
            (closed.len(), closed[0].found, closed[0].deadline),
            (1, TODAY, Some(date(2099, 1, 24)))
        );
    }

    /// Verifies: REQ-DEP-280.
    /// Technique: state transition -- upkeep opened with no deadline,
    /// never overdue however late; raised to urgent, dated two days after
    /// the day first found; kept the most urgent first whatever the
    /// deadlines. Oracle: desktop rule R19.3 as roadmap M22.34 bounds it --
    /// a port's security fix a dated item, its other upkeep listed with no
    /// date -- and the brief's "shown first".
    #[test]
    fn upkeep_has_no_deadline_and_a_security_fix_stands_first() {
        let late = date(2100, 1, 1);
        let (items, said) = merged(
            &[],
            vec![found("1.1.0", Urgency::Upkeep, TODAY)],
            false,
            false,
            TODAY,
        );
        assert_eq!(said, [Change::Opened]);
        assert_eq!(items[0].deadline, None);
        let (_, said) = merged(
            &items,
            vec![found("1.1.0", Urgency::Upkeep, TODAY)],
            false,
            false,
            late,
        );
        assert_eq!(said, []);
        let (raised, said) = merged(
            &items,
            vec![found("1.1.0", Urgency::Urgent, TODAY)],
            false,
            false,
            TODAY,
        );
        assert_eq!(said, [Change::Raised]);
        assert_eq!(raised[0].deadline, Some(date(2099, 1, 12)));
        // A routine item due sooner, an urgent one due later and upkeep:
        // the urgent one first.
        let (items, _) = merged(
            &[],
            vec![
                found("1.0.0", Urgency::Upkeep, date(2099, 1, 1)),
                found("1.1.0", Urgency::Routine, date(2098, 1, 1)),
                found("1.2.0", Urgency::Urgent, TODAY),
            ],
            false,
            false,
            TODAY,
        );
        let order: Vec<Urgency> = items.iter().map(|item| item.urgency).collect();
        assert_eq!(order, [Urgency::Urgent, Urgency::Routine, Urgency::Upkeep]);
        let text = written(&items);
        assert!(text.contains("\t-\tupkeep\topened\t"), "{text}");
        assert_eq!(read(&text), Ok(kept(&items)));
        // A deadline stands exactly where the urgency has one; upkeep is
        // never overdue.
        for broken in [
            "2099-01-01\t2099-01-01\t-\t-\troutine\topened\t-\tsource\tversion\td\tu\t1.0\t\"w\"",
            "2099-01-01\t2099-01-01\t-\t2099-01-03\tupkeep\topened\t-\tsource\tversion\td\tu\t1.0\t\
             \"w\"",
            "2099-01-01\t2099-01-01\t-\t-\tupkeep\toverdue\t-\tsource\tversion\td\tu\t1.0\t\"w\"",
        ] {
            let refused = read(broken).expect_err(broken);
            assert_ne!(refused.what, EARLIER, "{broken}");
        }
        assert_eq!(
            merge(
                &BTreeMap::new(),
                vec![found("1.1.0", Urgency::Upkeep, TODAY)],
                &BTreeSet::new(),
                |_| false,
                TODAY,
            )
            .1[0]
                .to_string(),
            "OPENED\tupkeep\tdue 2099-01-10, no deadline (upkeep, M22.34)\tcrates/atomos-a upstream \
             1.1.0: \"w\""
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DEP-275.
        /// Technique: property -- a run that finds the same again changes
        /// nothing it said, and each deadline is its days after the later
        /// of the due day and the day first found.
        #[test]
        fn a_second_run_on_the_same_findings_says_nothing_new(
            offsets in proptest::collection::vec((0_i64..40, any::<bool>()), 0..8),
        ) {
            let current: Vec<Found> = offsets
                .iter()
                .enumerate()
                .map(|(index, (offset, urgent))| found(
                    &format!("1.{index}.0"),
                    if *urgent { Urgency::Urgent } else { Urgency::Routine },
                    date(2099, 1, 1).checked_add(jiff::Span::new().days(*offset)).expect("a day"),
                ))
                .collect();
            let (items, _) = merge(&BTreeMap::new(), current.clone(), &BTreeSet::new(), |_| false, TODAY);
            for item in &items {
                let from = item.due.max(item.found);
                let days = item.urgency.days().expect("a dated urgency");
                prop_assert_eq!(item.deadline, Some(from.checked_add(jiff::Span::new().days(days)).expect("a day")));
            }
            let (again, said) = merge(&kept(&items), current, &BTreeSet::new(), |_| false, TODAY);
            prop_assert_eq!(said, []);
            prop_assert_eq!(again, items);
        }
    }
}
