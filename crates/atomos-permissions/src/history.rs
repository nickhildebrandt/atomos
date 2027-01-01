// SPDX-License-Identifier: Apache-2.0

//! The access history: who had which resource, and when -- the privacy
//! page's last seven days, as Android 15's privacy dashboard and iOS's App
//! Privacy Report show them (decision 0274, point 7).
//!
//! Each person has one, kept by the permission service beside the person's
//! table ([`crate::STATE`]) and written by it alone. A use is recorded
//! when a granted use begins, never for a denial, and never says more than
//! who, what, how much and when: no position, no picture, nothing the
//! resource gave.
//!
//! **Uses are counted per minute.** The uses of one key -- a subject, a
//! resource and its object -- given as much in one minute are one record
//! with a count, so that a program that starts and stops its stream
//! thousands of times an hour fills a few dozen records, not thousands.
//!
//! **One key never pushes another off the page.** A key keeps its newest
//! [`PER_KEY`] records, and the history the [`KEYS`] keys used last: a key
//! used again and again drops only its own oldest minutes, never another
//! key's; and a key drops out whole only when [`KEYS`] others were used
//! after it. The total is bounded by the keys, [`RECORDS`].
//!
//! **The format.** One record a line, its fields apart by one space:
//!
//! ```text
//! 1766400000 1 app:org.gnome.Maps location approximate
//! 1766400060 3 app:org.example.Mail secrets allowed app:org.example.Wallet
//! ```
//!
//! - the second its minute began, since the Unix epoch, a multiple of 60;
//! - how many uses began in that minute;
//! - the subject, the resource and, for a resource per object, the object,
//!   as in [`crate::table`];
//! - what was given, as a table's answer writes it: `precise`,
//!   `approximate` or `allowed`.
//!
//! Each line ends in a line feed, the records oldest first, no key given as
//! much twice in one minute, and no key beyond its bounds: a history has
//! one text. A history holds the last [`WINDOW`] seconds before the
//! present; a record dated after the present -- written before the clock
//! was set back -- is forgotten, so that a clock once wrong forward never
//! freezes the history.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::str::FromStr;

use crate::resource::{Access, Resource};
use crate::subject::Subject;
use crate::table::{Answer, Key};

/// Seconds a record is kept: seven days.
pub const WINDOW: u64 = 7 * 24 * 60 * 60;

/// Seconds of the minute a record counts the uses of.
pub const MINUTE: u64 = 60;

/// Records of one key a history holds at most: its newest.
pub const PER_KEY: usize = 128;

/// Keys a history holds at most: those used last.
pub const KEYS: usize = 128;

/// Records a history holds at most.
pub const RECORDS: usize = PER_KEY * KEYS;

/// Bytes of a line at most: its numbers, the longest subject and object --
/// a kind's word and a unit's name of [`crate::subject::NAME`] bytes each
/// -- and the words between them. With [`RECORDS`], what bounds a reader's
/// work.
pub const LINE: usize = 1 << 10;

/// The uses of one key in one minute, given as much.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    at: u64,
    count: u32,
    key: Key,
    access: Access,
}

atomos_error::error! {
    /// A history that does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Not UTF-8.
        #[error("the history is not UTF-8")]
        Encoding,
        /// The last line without its line feed.
        #[error("the last line ends without a line feed")]
        Unterminated,
        /// A key beyond its [`PER_KEY`] records, or beyond [`KEYS`] keys.
        #[error(
            "line {line}: beyond the {PER_KEY} records a key keeps, or the {KEYS} keys a history \
             keeps"
        )]
        Bounds {
            /// The line, from 1.
            line: usize,
        },
        /// A record that does not read.
        #[error(
            "line {line}: no record: a minute's second, a count, a subject, a resource, what was \
             given and, for a resource per object, the object"
        )]
        Record {
            /// The line, from 1.
            line: usize,
        },
        /// A record older than the one before it.
        #[error("line {line}: older than the record before it")]
        Order {
            /// The line, from 1.
            line: usize,
        },
        /// A key given as much twice in one minute, which is one record.
        #[error("line {line}: the same minute, key and access as a record before it")]
        Twice {
            /// The line, from 1.
            line: usize,
        },
    }
}

/// The uses of the last seven days, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct History {
    records: Vec<Record>,
}

impl Record {
    /// A use of `key` that began at `at`, in seconds since the Unix epoch,
    /// given `access` -- for a resource that does not coarsen, whole --,
    /// counted in its minute. The subject is recorded as its text names it
    /// ([`crate::subject::Subject::as_named`]): an app told by a transient
    /// scope of its name is counted as the app's use, as the history's
    /// text says it and reads it back.
    #[must_use]
    pub fn new(at: u64, key: Key, access: Access) -> Self {
        let access = key.resource().given(access);
        Self {
            at: at - at % MINUTE,
            count: 1,
            key: key.into_named(),
            access,
        }
    }

    /// The second its minute began, since the Unix epoch.
    #[must_use]
    pub fn at(&self) -> u64 {
        self.at
    }

    /// How many uses began in that minute.
    #[must_use]
    pub fn count(&self) -> u32 {
        self.count
    }

    /// Who had what.
    #[must_use]
    pub fn key(&self) -> &Key {
        &self.key
    }

    /// How much.
    #[must_use]
    pub fn access(&self) -> Access {
        self.access
    }

    /// Whether `other` counts in this record: the same minute, key and
    /// access.
    fn merges(&self, other: &Self) -> bool {
        self.at == other.at && self.access == other.access && self.key == other.key
    }
}

impl History {
    /// No use at all.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads `input` as a history.
    ///
    /// # Errors
    ///
    /// [`Error`] for anything but a history in its one form.
    pub fn read(input: &[u8]) -> Result<Self, Error> {
        let text = std::str::from_utf8(input).map_err(|_| Error::Encoding)?;
        let body = match text.strip_suffix('\n') {
            Some(body) => body,
            None if text.is_empty() => return Ok(Self::new()),
            None => return Err(Error::Unterminated),
        };
        let mut records: Vec<Record> = Vec::new();
        let mut minute: BTreeSet<(Key, Access)> = BTreeSet::new();
        for (index, text) in body.split('\n').enumerate() {
            let line = index + 1;
            if records.len() == RECORDS {
                return Err(Error::Bounds { line });
            }
            let record = record(text).ok_or(Error::Record { line })?;
            if records.last().is_some_and(|last| last.at > record.at) {
                return Err(Error::Order { line });
            }
            if records.last().is_some_and(|last| last.at < record.at) {
                minute.clear();
            }
            if !minute.insert((record.key.clone(), record.access)) {
                return Err(Error::Twice { line });
            }
            records.push(record);
        }
        let history = Self { records };
        match history.kept().iter().position(|kept| !kept) {
            Some(index) => Err(Error::Bounds { line: index + 1 }),
            None => Ok(history),
        }
    }

    /// Its one text, which [`History::read`] reads back as itself.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = String::new();
        for record in &self.records {
            let _ = writeln!(text, "{record}");
        }
        text
    }

    /// Counts `record` in the record of its minute, key and access, or adds
    /// it in its place by time, after any of the same minute; and prunes
    /// the history to `now`, the present in seconds since the Unix epoch.
    pub fn push(&mut self, record: Record, now: u64) {
        let minute = self.records.partition_point(|held| held.at < record.at);
        let place = self.records.partition_point(|held| held.at <= record.at);
        match self.records[minute..place]
            .iter_mut()
            .find(|held| held.merges(&record))
        {
            Some(held) => held.count = held.count.saturating_add(record.count),
            None => self.records.insert(place, record),
        }
        self.prune(now);
    }

    /// Forgets every record dated after `now` or older than [`WINDOW`]
    /// before it, every record of a key beyond its newest [`PER_KEY`], and
    /// every key but the [`KEYS`] used last.
    pub fn prune(&mut self, now: u64) {
        let future = self.records.partition_point(|record| record.at <= now);
        self.records.truncate(future);
        let oldest = now.saturating_sub(WINDOW);
        let old = self.records.partition_point(|record| record.at < oldest);
        self.records.drain(..old);
        let mut kept = self.kept().into_iter();
        self.records.retain(|_| kept.next().unwrap_or(false));
    }

    /// Forgets every record of `subject`, as its text names it: an app
    /// taken off the machine, or the person clearing it.
    pub fn forget(&mut self, subject: &Subject) -> usize {
        let named = subject.as_named();
        let before = self.records.len();
        self.records.retain(|record| record.key.subject() != &named);
        before - self.records.len()
    }

    /// The records, oldest first.
    #[must_use]
    pub fn records(&self) -> &[Record] {
        &self.records
    }

    /// Whether each record is within the bounds, newest first counted: its
    /// key's newest [`PER_KEY`], of the [`KEYS`] keys used last.
    fn kept(&self) -> Vec<bool> {
        let mut per_key: BTreeMap<&Key, usize> = BTreeMap::new();
        let mut kept = vec![false; self.records.len()];
        for (index, record) in self.records.iter().enumerate().rev() {
            let keys = per_key.len();
            match per_key.get_mut(&record.key) {
                Some(held) if *held < PER_KEY => {
                    *held += 1;
                    kept[index] = true;
                }
                None if keys < KEYS => {
                    per_key.insert(&record.key, 1);
                    kept[index] = true;
                }
                Some(_) | None => {}
            }
        }
        kept
    }
}

impl fmt::Display for Record {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (at, count, subject) = (self.at, self.count, self.key.subject());
        let resource = self.key.resource();
        let given = Answer::giving(resource, self.access);
        match self.key.object() {
            Some(object) => write!(
                formatter,
                "{at} {count} {subject} {resource} {given} {object}"
            ),
            None => write!(formatter, "{at} {count} {subject} {resource} {given}"),
        }
    }
}

/// Reads one line as a record, `None` where it is none.
fn record(text: &str) -> Option<Record> {
    if text.len() > LINE {
        return None;
    }
    let fields: Vec<&str> = text.split(' ').collect();
    let (at, count, subject, resource, given, object) = match fields[..] {
        [at, count, subject, resource, given] => (at, count, subject, resource, given, None),
        [at, count, subject, resource, given, object] => {
            (at, count, subject, resource, given, Some(object))
        }
        _ => return None,
    };
    let at = digits(at).filter(|at| at % MINUTE == 0)?;
    let count = digits(count)
        .and_then(|count| u32::try_from(count).ok())
        .filter(|count| *count > 0)?;
    let subject = Subject::read(subject).ok()?;
    let resource = Resource::from_str(resource).ok()?;
    let answer = Answer::ALL
        .into_iter()
        .find(|answer| answer.word() == given)
        .filter(|answer| answer.fits(resource))?;
    let access = answer.access()?;
    let key = Key::new(subject, resource, object.map(str::to_owned)).ok()?;
    Some(Record {
        count,
        ..Record::new(at, key, access)
    })
}

/// Reads `text` as a number of decimal digits alone, written without a
/// leading zero, as [`Record`]'s `Display` writes one.
fn digits(text: &str) -> Option<u64> {
    let plain = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    plain.then(|| text.parse().ok()).flatten()
}

#[cfg(test)]
mod tests {

    use super::{Error, History, KEYS, LINE, MINUTE, PER_KEY, RECORDS, Record, WINDOW};
    use crate::resource::{Access, Resource};
    use crate::subject::{NAME, Subject};
    use crate::table::Key;

    fn record(at: u64, subject: &str, resource: Resource, access: Access) -> Record {
        Record::new(
            at,
            Key::new(Subject::read(subject).unwrap(), resource, None).unwrap(),
            access,
        )
    }

    /// A camera's use of `subject` at `at`.
    fn camera(at: u64, subject: &str) -> Record {
        record(at, subject, Resource::Camera, Access::Whole)
    }

    /// The subjects' names of `history`'s records, oldest first.
    fn names(history: &History) -> Vec<&str> {
        history
            .records()
            .iter()
            .map(|record| record.key().subject().name())
            .collect()
    }

    const TEXT: &str = "1766400000 1 app:org.gnome.Maps location approximate\n\
                        1766400000 2 terminal:0123456789abcdef0123456789abcdef microphone allowed\n\
                        1766400060 3 app:org.example.Mail secrets allowed app:org.example.Wallet\n";

    #[test]
    fn a_history_reads_and_is_written_again_byte_for_byte() {
        let history = History::read(TEXT.as_bytes()).unwrap();
        assert_eq!(history.records().len(), 3);
        assert_eq!(history.written(), TEXT);
        let mail = &history.records()[2];
        assert_eq!(mail.key().object(), Some("app:org.example.Wallet"));
        assert_eq!(mail.count(), 3);
        assert_eq!(history.records()[0].access(), Access::Approximate);
        assert_eq!(History::read(b"").unwrap(), History::new());
    }

    #[test]
    fn a_history_s_form_is_its_one_form() {
        for (input, expected) in [
            (&b"\xff\n"[..], Error::Encoding),
            (b"60 1 app:a.b camera allowed", Error::Unterminated),
            (b"\n", Error::Record { line: 1 }),
            (b"060 1 app:a.b camera allowed\n", Error::Record { line: 1 }),
            (b"+60 1 app:a.b camera allowed\n", Error::Record { line: 1 }),
            (b"61 1 app:a.b camera allowed\n", Error::Record { line: 1 }),
            (
                b"18446744073709551616 1 app:a.b camera allowed\n",
                Error::Record { line: 1 },
            ),
            (b"60 0 app:a.b camera allowed\n", Error::Record { line: 1 }),
            (b"60 01 app:a.b camera allowed\n", Error::Record { line: 1 }),
            (
                b"60 4294967296 app:a.b camera allowed\n",
                Error::Record { line: 1 },
            ),
            (b"60 app:a.b camera allowed\n", Error::Record { line: 1 }),
            (b"60 1 app:a camera allowed\n", Error::Record { line: 1 }),
            (
                b"60 1 app:a.b contacts allowed\n",
                Error::Record { line: 1 },
            ),
            (b"60 1 app:a.b camera denied\n", Error::Record { line: 1 }),
            (b"60 1 app:a.b camera precise\n", Error::Record { line: 1 }),
            (b"60 1 app:a.b secrets allowed\n", Error::Record { line: 1 }),
            (
                b"60 1 app:a.b camera allowed x y\n",
                Error::Record { line: 1 },
            ),
            (
                b"120 1 app:a.b camera allowed\n60 1 app:a.b camera allowed\n",
                Error::Order { line: 2 },
            ),
            (
                b"60 1 app:a.b camera allowed\n60 1 app:c.d camera allowed\n\
                  60 4 app:a.b camera allowed\n",
                Error::Twice { line: 3 },
            ),
        ] {
            assert_eq!(History::read(input), Err(expected), "{input:?}");
        }
        assert!(History::read(b"0 4294967295 app:a.b camera allowed\n").is_ok());
        assert!(
            History::read(b"60 1 app:a.b location precise\n60 1 app:a.b location approximate\n")
                .is_ok()
        );
    }

    #[test]
    fn a_history_too_large_or_beyond_its_bounds_is_refused() {
        let full = (0..=RECORDS)
            .map(|line| format!("60 1 app:a.k{line} camera allowed\n"))
            .collect::<Vec<String>>()
            .concat();
        assert_eq!(
            History::read(full.as_bytes()),
            Err(Error::Bounds { line: RECORDS + 1 })
        );
        let over = PER_KEY + 1;
        let per_key = (0..over)
            .map(|minute| format!("{} 1 app:a.b camera allowed\n", minute * 60))
            .collect::<Vec<String>>()
            .concat();
        assert_eq!(
            History::read(per_key.as_bytes()),
            Err(Error::Bounds { line: 1 })
        );
        let keys = (0..=KEYS)
            .map(|key| format!("60 1 app:a.k{key} camera allowed\n"))
            .collect::<Vec<String>>()
            .concat();
        assert_eq!(
            History::read(keys.as_bytes()),
            Err(Error::Bounds { line: 1 })
        );
        let longest = format!("{}.service", "u".repeat(NAME - ".service".len()));
        let line = format!(
            "{} {} transient:{longest} notifications allowed\n{} {} transient:{longest} secrets \
             allowed unit:{longest}",
            u64::MAX - u64::MAX % MINUTE,
            u32::MAX,
            u64::MAX - u64::MAX % MINUTE,
            u32::MAX,
        );
        assert!(line.lines().all(|line| line.len() <= LINE), "{line}");
        assert!(History::read(format!("{line}\n").as_bytes()).is_ok());
        let too_long = format!("60 1 app:a.b camera allowed{}", " ".repeat(LINE));
        assert_eq!(
            History::read(format!("{too_long}\n").as_bytes()),
            Err(Error::Record { line: 1 })
        );
    }

    #[test]
    fn uses_of_one_key_in_one_minute_are_one_record_with_a_count() {
        let mut history = History::new();
        for second in [600, 610, 659] {
            history.push(camera(second, "app:a.b"), 700);
        }
        history.push(camera(660, "app:a.b"), 700);
        history.push(camera(630, "app:c.d"), 700);
        let counted: Vec<(u64, u32, &str)> = history
            .records()
            .iter()
            .map(|record| (record.at(), record.count(), record.key().subject().name()))
            .collect();
        assert_eq!(counted, [(600, 3, "a.b"), (600, 1, "c.d"), (660, 1, "a.b")]);
        assert_eq!(History::read(history.written().as_bytes()), Ok(history));
    }

    /// Verifies: REQ-PERM-284. Technique: an app's use told by its
    /// installed unit and by a transient scope of its name, in one minute.
    /// Oracle: the history's one form -- one record of a key in a minute.
    ///
    /// A use is recorded as the subject's text names it: the app's uses in
    /// one minute, whatever told the app, are one record, which reads back
    /// as itself.
    #[test]
    fn an_app_told_by_a_transient_scope_is_counted_as_the_app() {
        use atomos_systemd_client::unit::{ActiveState, LoadState, Unit};

        let scope = Unit {
            id: "app-a.b-7.scope".to_owned(),
            load_state: LoadState::Loaded,
            active_state: ActiveState::Active,
            sub_state: "running".to_owned(),
            transient: true,
            fragment: String::new(),
            drop_ins: Vec::new(),
        };
        let fleeting = Subject::app(&scope).unwrap();
        assert!(!fleeting.remembered());
        assert_eq!(fleeting.as_named(), Subject::read("app:a.b").unwrap());
        let mut history = History::new();
        history.push(camera(600, "app:a.b"), 700);
        history.push(
            Record::new(
                610,
                Key::new(fleeting, Resource::Camera, None).unwrap(),
                Access::Whole,
            ),
            700,
        );
        let counted: Vec<(u64, u32)> = history
            .records()
            .iter()
            .map(|record| (record.at(), record.count()))
            .collect();
        assert_eq!(counted, [(600, 2)]);
        assert_eq!(History::read(history.written().as_bytes()), Ok(history));
    }

    #[test]
    fn a_location_given_differently_in_one_minute_is_two_records() {
        let mut history = History::new();
        history.push(record(60, "app:a.b", Resource::Location, Access::Whole), 60);
        history.push(
            record(70, "app:a.b", Resource::Location, Access::Approximate),
            70,
        );
        assert_eq!(history.records().len(), 2);
    }

    #[test]
    fn a_stream_started_four_thousand_times_keeps_another_app_s_morning_use() {
        let morning = 1_766_386_800;
        let mut history = History::new();
        history.push(
            record(
                morning,
                "app:org.example.Chat",
                Resource::Microphone,
                Access::Whole,
            ),
            morning,
        );
        let afternoon = morning + 6 * 60 * 60;
        for start in 0..4096 {
            let at = afternoon + start * 60 * 60 / 4096;
            history.push(camera(at, "app:org.example.Flood"), at);
        }
        let chat = history
            .records()
            .iter()
            .find(|record| record.key().subject().name() == "org.example.Chat");
        assert_eq!(chat.map(Record::at), Some(morning));
        let flood: u32 = history
            .records()
            .iter()
            .filter(|record| record.key().subject().name() == "org.example.Flood")
            .map(Record::count)
            .sum();
        assert_eq!(flood, 4096);
        assert!(history.records().len() <= 1 + 60);
    }

    #[test]
    fn a_key_used_in_many_minutes_drops_only_its_own_oldest() {
        let mut history = History::new();
        history.push(camera(0, "app:c.d"), 0);
        let minutes = u64::try_from(PER_KEY).unwrap() + 10;
        for minute in 1..=minutes {
            history.push(camera(minute * MINUTE, "app:a.b"), minute * MINUTE);
        }
        assert_eq!(names(&history)[0], "c.d");
        assert_eq!(history.records().len(), PER_KEY + 1);
        assert_eq!(history.records()[1].at(), 11 * MINUTE);
    }

    #[test]
    fn the_keys_used_last_are_kept() {
        let mut history = History::new();
        let keys = u64::try_from(KEYS).unwrap();
        for key in 0..=keys {
            let at = key * MINUTE;
            history.push(camera(at, &format!("app:a.k{key}")), at);
        }
        assert_eq!(history.records().len(), KEYS);
        assert_eq!(names(&history)[0], "a.k1");
        history.push(camera(0, "app:a.k1"), keys * MINUTE);
        assert_eq!(names(&history)[..2], ["a.k1", "a.k1"]);
    }

    #[test]
    fn seven_days_are_kept_and_no_more() {
        let mut history = History::new();
        history.push(camera(960, "app:a.b"), 960);
        history.push(camera(960 + WINDOW, "app:c.d"), 960 + WINDOW);
        assert_eq!(history.records().len(), 2);
        history.push(camera(1_020 + WINDOW, "app:e.f"), 1_020 + WINDOW);
        assert_eq!(names(&history), ["c.d", "e.f"]);
        history.prune(10 * WINDOW);
        assert_eq!(history.records().len(), 0);
    }

    #[test]
    fn a_record_older_than_the_window_is_not_kept() {
        let mut history = History::new();
        history.push(camera(5 * WINDOW, "app:a.b"), 5 * WINDOW);
        history.push(camera(WINDOW, "app:c.d"), 5 * WINDOW);
        assert_eq!(history.records().len(), 1);
    }

    #[test]
    fn a_clock_once_wrong_forward_never_freezes_the_history() {
        let mut history = History::new();
        let late = 2_208_988_800;
        history.push(camera(late, "app:a.b"), late);
        history.push(camera(1_766_400_000, "app:c.d"), 1_766_400_000);
        let held: Vec<u64> = history.records().iter().map(Record::at).collect();
        assert_eq!(held, [1_766_400_000]);
    }

    #[test]
    fn a_resource_that_does_not_coarsen_is_recorded_whole() {
        let used = record(60, "app:a.b", Resource::Camera, Access::Approximate);
        assert_eq!(used.access(), Access::Whole);
        let located = record(60, "app:a.b", Resource::Location, Access::Approximate);
        assert_eq!(located.access(), Access::Approximate);
        let mut history = History::new();
        history.push(used, 60);
        history.push(located, 60);
        assert_eq!(History::read(history.written().as_bytes()), Ok(history));
    }

    #[test]
    fn an_app_s_records_are_forgotten_whole() {
        let mut history = History::read(TEXT.as_bytes()).unwrap();
        let maps = Subject::read("app:org.gnome.Maps").unwrap();
        assert_eq!(history.forget(&maps), 1);
        assert_eq!(history.forget(&maps), 0);
        assert_eq!(history.records().len(), 2);
    }

    #[test]
    fn an_error_names_its_line() {
        assert_eq!(
            Error::Order { line: 3 }.to_string(),
            "line 3: older than the record before it"
        );
        assert!(
            Error::Record { line: 2 }
                .to_string()
                .starts_with("line 2: no record: a minute's second")
        );
        assert!(
            Error::Twice { line: 4 }
                .to_string()
                .starts_with("line 4: the same minute")
        );
        assert!(
            Error::Bounds { line: 5 }
                .to_string()
                .starts_with("line 5: beyond")
        );
    }
}
