// SPDX-License-Identifier: Apache-2.0

//! What a window test's process says to its journal: an app runs in the
//! test's own process and says its entries through the process's journal
//! (`atomos_desktop_kit::journal`, decision 0256), which the harness gives
//! this place before anything is said ([`atomos_journal::say_to`]). Every
//! entry is recorded with its fields as the journal would hold them, and
//! written on standard error as its text, as it was before, so that a run's
//! log still reads it. A test waits for the entry it names ([`awaited`]): by
//! the catalogue's message it is an instance of, or by one of its fields;
//! where it is not said in time, the test fails with everything recorded
//! since it began. Each entry is found once: a second wait for the same
//! entry waits for the next one said, as a failure said again is, and what
//! was said before a step can be [`passed_over`]; how often one was said is
//! [`count`]ed. An app's work for one test may say an entry once the next
//! test has begun -- a destroyed window's feed told that its server ended
//! -- so that a test seeks its entry by what tells it apart: its cause in
//! the app's own words, not only the subject other tests share.
//!
//! An entry said on another thread -- an app's worker -- wakes the main
//! loop the test waits on (`g_main_context_wakeup`), so that the wait sees
//! it as it is said, never only when its bound ends ([`crate::main_loop`]).
//! The harness begins each test with nothing recorded, so that what one
//! test said is not found by the next.

use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};

use atomos_journal::entry::Entry;
use atomos_journal::message::Message;
use atomos_journal::{Journal, Priority, Stream, identity};
use atomos_testkit::timeout::Timeout;
use gtk::glib;

use crate::main_loop::{self, Missed};

/// Every entry said since the running test began, in the order said, and
/// whether a wait has found it.
static RECORDED: Mutex<Vec<Held>> = Mutex::new(Vec::new());

/// An entry recorded, held with whether a wait has found it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    entry: Recorded,
    found: bool,
}

/// One entry the process said: its priority, and every field it is said
/// with, as the journal holds them ([`Entry::journal_fields`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    priority: Priority,
    fields: Vec<(String, String)>,
}

impl Recorded {
    /// `entry`, recorded.
    fn of(entry: &Entry<'_>) -> Self {
        Self {
            priority: entry.priority,
            fields: entry
                .journal_fields()
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value.into_owned()))
                .collect(),
        }
    }

    /// How much it matters.
    #[must_use]
    pub fn priority(&self) -> Priority {
        self.priority
    }

    /// The value of its field `name`, where it has one.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    }

    /// What it says, for a person: `MESSAGE`.
    #[must_use]
    pub fn message(&self) -> &str {
        self.field("MESSAGE").unwrap_or_default()
    }
}

impl fmt::Display for Recorded {
    /// Its priority's word and its message, then every other field but the
    /// priority's number: `warning: the cache could not be written: ...
    /// [CODE_FILE=... CODE_LINE=...]`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {} [", self.priority.word(), self.message())?;
        let others = self
            .fields
            .iter()
            .filter(|(name, _)| name != "PRIORITY" && name != "MESSAGE");
        for (at, (name, value)) in others.enumerate() {
            let space = if at == 0 { "" } else { " " };
            write!(formatter, "{space}{name}={value}")?;
        }
        formatter.write_str("]")
    }
}

/// The entry a test waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sought<'a> {
    /// An instance of the catalogue's message, as the journal's one judge
    /// of an entry's identity finds it (`atomos_journal::identity`).
    Message(&'static Message),
    /// An entry whose field of this name holds this value whole: `MESSAGE`,
    /// `CODE_FILE`, a field of the program's own.
    Field(&'a str, &'a str),
    /// A failure the desktop's kit said (`atomos_desktop_kit::journal::failed`):
    /// a message that begins with this -- what failed, and as much of its
    /// cause as tells the entry apart -- and goes on with `: ` and the rest
    /// of its cause.
    Failure(&'a str),
}

impl Sought<'_> {
    /// Whether `entry` is the entry sought.
    fn finds(&self, entry: &Recorded) -> bool {
        match *self {
            Self::Message(message) => identity::is(
                &identity::Read {
                    id: entry.field("MESSAGE_ID"),
                    identifier: entry.field("SYSLOG_IDENTIFIER"),
                    text: entry.message(),
                },
                message,
            ),
            Self::Field(name, value) => entry.field(name) == Some(value),
            Self::Failure(what) => entry
                .message()
                .strip_prefix(what)
                .is_some_and(|cause| cause.starts_with(": ")),
        }
    }
}

impl fmt::Display for Sought<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message(message) => write!(
                formatter,
                "an entry of the message {} ({})",
                message.name,
                message.id()
            ),
            Self::Field(name, value) => write!(formatter, "an entry of {name}={value:?}"),
            Self::Failure(what) => write!(formatter, "the failure {what:?}"),
        }
    }
}

/// The place the harness gives the process's journal: each entry recorded,
/// written as text to `echo` -- standard error -- and the main loop woken.
struct Keeping<E> {
    echo: E,
}

impl<E: Journal> Journal for Keeping<E> {
    fn record(&mut self, entry: &Entry<'_>) {
        recorded_now().push(Held {
            entry: Recorded::of(entry),
            found: false,
        });
        self.echo.record(entry);
        glib::MainContext::default().wakeup();
    }
}

/// What is recorded, the lock taken back where a panicking test poisoned
/// it.
fn recorded_now() -> MutexGuard<'static, Vec<Held>> {
    RECORDED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Gives the process's journal this place. The harness calls it first in
/// the tests' process, before anything can say an entry.
///
/// # Panics
///
/// Where the process's journal was made before: its entries would go where
/// no test reads them.
pub(crate) fn kept() {
    assert!(
        atomos_journal::say_to(Keeping { echo: Stream }),
        "the process's journal was made before the harness gave it its place"
    );
}

/// Begins a test with nothing recorded.
pub(crate) fn began() {
    recorded_now().clear();
}

/// Every entry said since the running test began, in the order said.
#[must_use]
pub fn recorded() -> Vec<Recorded> {
    entries(&recorded_now())
}

/// How many entries `sought` were said since the running test began,
/// whether a wait found them or not: for a test of how often a program
/// says a thing.
#[must_use]
pub fn count(sought: Sought<'_>) -> usize {
    recorded_now()
        .iter()
        .filter(|kept| sought.finds(&kept.entry))
        .count()
}

/// Marks every entry recorded so far as found, so that the next wait finds
/// only one said after now: for a step that says again what an earlier
/// step of the test said, as a program that went and came back is said
/// gone again.
pub fn passed_over() {
    for kept in recorded_now().iter_mut() {
        kept.found = true;
    }
}

/// The first entry `sought` said since the running test began that no
/// wait of the test has found yet, waited for on the main loop within an
/// answer's bound ([`Timeout::Answer`]), and then the loop run until
/// nothing is pending, as [`main_loop::until`] runs it.
///
/// # Panics
///
/// Where no such entry is said in time, saying what was sought, how the
/// wait missed it, and every entry recorded since the test began.
#[track_caller]
#[must_use]
pub fn awaited(sought: Sought<'_>) -> Recorded {
    let waited = main_loop::waited(Timeout::Answer, || first(&recorded_now(), sought).is_some());
    // The record's lock let go before a test fails, so that no later test
    // finds it poisoned.
    let found = found(sought, waited, &mut recorded_now());
    let entry = required(sought, waited, found);
    main_loop::settled();
    entry
}

/// The entry `found`, which the wait for `sought` that ended `waited` took,
/// or the test's failure where it took none: what was sought, how the wait
/// missed it, and every entry recorded since the test began.
#[track_caller]
fn required(sought: Sought<'_>, waited: Result<(), Missed>, found: Option<Recorded>) -> Recorded {
    let Some(entry) = found else {
        panic!("{}", missed(sought, waited.err(), &recorded()));
    };
    entry
}

/// The entries of `kept`.
fn entries(kept: &[Held]) -> Vec<Recorded> {
    kept.iter().map(|kept| kept.entry.clone()).collect()
}

/// Where in `kept` the first entry `sought` is that no wait has found.
fn first(kept: &[Held], sought: Sought<'_>) -> Option<usize> {
    kept.iter()
        .position(|kept| !kept.found && sought.finds(&kept.entry))
}

/// The entry `sought`, where the wait `waited` saw it in `kept`, found
/// now; none where the wait missed.
fn found(sought: Sought<'_>, waited: Result<(), Missed>, kept: &mut [Held]) -> Option<Recorded> {
    if waited.is_err() {
        return None;
    }
    let at = first(kept, sought)?;
    let found = kept.get_mut(at)?;
    found.found = true;
    Some(found.entry.clone())
}

/// What a test that waited for `sought` and missed it says: how the `wait`
/// missed it, and every entry `recorded`, a line each.
fn missed(sought: Sought<'_>, wait: Option<Missed>, recorded: &[Recorded]) -> String {
    let how = wait.map_or_else(
        || "was not found".to_owned(),
        |missed| atomos_error::said(&missed),
    );
    let mut text = format!("{sought} was not said to the journal: it {how}; ");
    if recorded.is_empty() {
        text.push_str("nothing was said since the test began");
    } else {
        text.push_str("said since the test began:");
        for entry in recorded {
            text.push_str("\n  ");
            text.push_str(&entry.to_string());
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use atomos_journal::entry::{Entry, FieldName, LibraryPlace};
    use atomos_journal::message::hardware_harness::HARDWARE_CLAIM;
    use atomos_journal::message::journal::ENTRIES_LEFT_OUT;
    use atomos_journal::{Journal as _, Priority};
    use atomos_testkit::timeout::Timeout;

    use super::{
        Held, Keeping, Recorded, Sought, began, count, first, found, missed, passed_over, recorded,
        recorded_now, required,
    };
    use crate::main_loop::Missed;

    const UNIT: FieldName = FieldName::new("UNIT");

    /// Two entries: a failure the kit said, an entry of no message placed
    /// at this file, and an identified one with a field of its own.
    fn two() -> (Recorded, Recorded) {
        let own = [(UNIT, "a.service")];
        let failure = Recorded::of(&Entry::library(
            Priority::Warning,
            "the cache could not be written: Permission denied (os error 13)",
            here(),
        ));
        let identified =
            Recorded::of(&Entry::new(Priority::Notice, &ENTRIES_LEFT_OUT, "3 left out").with(&own));
        (failure, identified)
    }

    /// This file's place, for an entry of no message: what an entry the
    /// process says through no catalogue's message carries.
    fn here() -> LibraryPlace<'static> {
        LibraryPlace {
            file: Some(file!()),
            line: Some(line!()),
            function: None,
        }
    }

    /// What is kept of `entries`, none of them found yet.
    fn kept(entries: &[&Recorded]) -> Vec<Held> {
        entries
            .iter()
            .map(|entry| Held {
                entry: (*entry).clone(),
                found: false,
            })
            .collect()
    }

    /// Equivalence classes of a search, oracle the entries' own fields: by
    /// the catalogue's message, by a field whole, by a failure's subject;
    /// each finds its entry and not the other, and a subject that only
    /// begins the failure's, or one without its cause, finds none.
    #[test]
    fn an_entry_is_found_by_its_message_by_a_field_and_by_what_failed() {
        let (failure, identified) = two();
        let kept = kept(&[&failure, &identified]);
        for (sought, at) in [
            (Sought::Message(&ENTRIES_LEFT_OUT), 1),
            (Sought::Field("UNIT", "a.service"), 1),
            (Sought::Field("MESSAGE", "3 left out"), 1),
            (Sought::Failure("the cache could not be written"), 0),
            (Sought::Field("PRIORITY", "4"), 0),
        ] {
            assert_eq!(first(&kept, sought), Some(at), "{sought}");
        }
        for sought in [
            Sought::Message(&HARDWARE_CLAIM),
            Sought::Field("UNIT", "a"),
            Sought::Failure("the cache"),
            Sought::Failure("3 left out"),
            Sought::Field("SYSLOG_IDENTIFIER", "atomos"),
        ] {
            assert_eq!(first(&kept, sought), None, "{sought}");
        }
    }

    /// State transition of an entry, recorded then found: each wait finds
    /// the first entry no wait found before it, so that a failure said twice
    /// is found twice, and a third wait finds none.
    #[test]
    fn each_wait_finds_the_next_entry_no_wait_has_found() {
        let (failure, identified) = two();
        let mut kept = kept(&[&failure, &identified, &failure]);
        let sought = Sought::Failure("the cache could not be written");
        assert_eq!(found(sought, Ok(()), &mut kept), Some(failure.clone()));
        assert_eq!(first(&kept, sought), Some(2));
        assert_eq!(found(sought, Ok(()), &mut kept), Some(failure));
        assert_eq!(first(&kept, sought), None);
        let found: Vec<bool> = kept.iter().map(|kept| kept.found).collect();
        assert_eq!(found, [true, false, true]);
    }

    /// State transition of the process's record, oracle the entries said:
    /// the harness's place records an entry with its fields, writes its
    /// text to the echo, and counts it; passed over, every entry is found;
    /// a test's beginning leaves nothing recorded. The one test of this
    /// binary that records.
    #[test]
    fn the_harness_s_place_records_each_entry_echoes_it_and_a_test_begins_with_none() {
        let mut keeping = Keeping { echo: Vec::new() };
        began();
        keeping.record(&Entry::library(
            Priority::Error,
            "the disk is full: no space",
            here(),
        ));
        keeping.record(&Entry::library(
            Priority::Error,
            "the disk is full: still",
            here(),
        ));
        assert_eq!(
            keeping.echo,
            b"<3>the disk is full: no space\n<3>the disk is full: still\n"
        );
        let entries = recorded();
        let messages: Vec<&str> = entries.iter().map(Recorded::message).collect();
        assert_eq!(
            messages,
            ["the disk is full: no space", "the disk is full: still"]
        );
        assert_eq!(count(Sought::Failure("the disk is full")), 2);
        assert_eq!(count(Sought::Failure("the disk")), 0);
        passed_over();
        let entered = recorded_now();
        let found: Vec<bool> = entered.iter().map(|kept| kept.found).collect();
        drop(entered);
        assert_eq!(found, [true, true]);
        began();
        assert_eq!(recorded(), []);
        assert_eq!(count(Sought::Failure("the disk is full")), 0);
    }

    /// An entry recorded reads as it was said: its priority, its message,
    /// the caller's place and its own fields, and as one line for a person.
    #[test]
    fn an_entry_recorded_reads_as_it_was_said() {
        let (failure, identified) = two();
        assert_eq!(failure.priority(), Priority::Warning);
        assert_eq!(
            failure.message(),
            "the cache could not be written: Permission denied (os error 13)"
        );
        assert_eq!(failure.field("CODE_FILE"), Some(file!()));
        assert_eq!(failure.field("MESSAGE_ID"), None);
        assert_eq!(
            identified.to_string(),
            format!(
                "notice: 3 left out [MESSAGE_ID={} CODE_FILE={} CODE_LINE={} UNIT=a.service]",
                ENTRIES_LEFT_OUT.id(),
                file!(),
                identified.field("CODE_LINE").unwrap_or_default()
            )
        );
    }

    /// Error guessing, oracle the panic's words: a wait that took no entry
    /// fails the test where it waited, saying what it sought and how the
    /// wait missed it; one that took its entry hands it on.
    #[test]
    #[should_panic(
        expected = "the failure \"the cache could not be written\" was not said to the journal: \
                    it did not happen within 30s, Answer's bound"
    )]
    fn a_wait_that_took_no_entry_fails_the_test() {
        let (failure, _) = two();
        let sought = Sought::Failure("the cache could not be written");
        assert_eq!(required(sought, Ok(()), Some(failure.clone())), failure);
        let _ = required(sought, Err(Missed::Out(Timeout::Answer)), None);
    }

    /// State transition of a wait's end: one that missed -- out of time, or
    /// late, its entry there only when the bound woke it -- fails with how,
    /// and with everything recorded, an entry a line, or that nothing was.
    #[test]
    fn a_wait_that_missed_fails_with_everything_recorded() {
        let (failure, identified) = two();
        let recorded = [failure.clone(), identified];
        let told = missed(
            Sought::Message(&HARDWARE_CLAIM),
            Some(Missed::Out(Timeout::Answer)),
            &recorded,
        );
        assert!(
            told.starts_with(&format!(
                "an entry of the message hardware-claim ({}) was not said to the journal: it did not happen within 30s",
                HARDWARE_CLAIM.id()
            )),
            "{told}"
        );
        assert!(
            told.contains(
                "said since the test began:\n  warning: the cache could not be written: \
                 Permission denied (os error 13) [CODE_FILE="
            ),
            "{told}"
        );
        assert!(
            told.contains("\n  notice: 3 left out [MESSAGE_ID="),
            "{told}"
        );
        assert_eq!(
            missed(Sought::Field("UNIT", "b"), None, &[]),
            "an entry of UNIT=\"b\" was not said to the journal: it was not found; nothing was said since the test began"
        );
        // Found only at the bound: a failure, though the entry is there, and
        // left unfound for a later wait.
        let mut late = kept(&[&failure]);
        let sought = Sought::Failure("the cache could not be written");
        assert_eq!(
            found(sought, Err(Missed::Late(Timeout::Answer)), &mut late),
            None
        );
        assert_eq!(first(&late, sought), Some(0));
        let message = missed(sought, Some(Missed::Late(Timeout::Answer)), &[failure]);
        assert!(
            message.starts_with(
                "the failure \"the cache could not be written\" was not said to the journal: \
                 it was found only when the wait's bound woke it"
            ),
            "{message}"
        );
    }
}
