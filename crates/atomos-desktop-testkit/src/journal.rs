// SPDX-License-Identifier: Apache-2.0

//! What a window test's process says to its journal: an app runs in the
//! test's own process and says its entries through the process's journal
//! (`atomos_desktop_kit::journal`, decision 0256), which the harness gives
//! this place before anything is said ([`atomos_journal::say_to`]). Every
//! entry is kept in a [`Recording`], the journal's own, and written on
//! standard error as its text, as it was before, so that a run's log still
//! reads it. A test waits for the entry it names ([`awaited`]): by the
//! catalogue's message it is an instance of, its text, its priority or one
//! of its own fields; where it is not said in time, the test fails with
//! everything recorded since it began. Each entry is found once: a second
//! wait for the same entry waits for the next one said, as a failure said
//! again is, and what was said before a step can be [`passed_over`]; how
//! often one was said is [`count`]ed. An app's work for one test may say
//! an entry once the next test has begun -- a destroyed window's feed told
//! that its server ended -- so that a test seeks its entry by what tells it
//! apart: its cause in the app's own words, not only the subject other
//! tests share.
//!
//! An entry said on another thread -- an app's worker -- wakes the main
//! loop the test waits on (`g_main_context_wakeup`), so that the wait sees
//! it as it is said, never only when its bound ends ([`crate::wait`]).
//! The harness begins each test with nothing recorded, so that what one
//! test said is not found by the next.

use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};

use atomos_journal::entry::Entry;
use atomos_journal::{Journal, Priority, Recorded, Recording, Stream};
use atomos_testkit::timeout::Timeout;
use gtk::glib;

use crate::wait::{self, Missed};

/// Every entry said since the running test began, and which a wait has
/// found.
static KEPT: Mutex<Kept> = Mutex::new(Kept {
    said: Recording {
        entries: Vec::new(),
    },
    found: Vec::new(),
});

/// The entries said, in the order said, and for each whether a wait has
/// found it.
#[derive(Debug, Default)]
struct Kept {
    said: Recording,
    found: Vec<bool>,
}

impl Kept {
    /// Where the first entry `sought` is that no wait has found.
    fn first(&self, sought: Sought<'_>) -> Option<usize> {
        self.said
            .entries
            .iter()
            .zip(&self.found)
            .position(|(entry, found)| !found && sought.finds(entry))
    }

    /// Keeps `entry` in the recording, found by no wait yet.
    fn keep(&mut self, entry: &Entry<'_>) {
        self.said.record(entry);
        self.found.push(false);
    }
}

/// The entry a test waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sought<'a> {
    /// An instance of the catalogue's message: the one it was said as.
    Message(&'static atomos_catalogue::Entry),
    /// An entry whose text, `MESSAGE`, is this whole.
    Text(&'a str),
    /// An entry said at this priority.
    Priority(Priority),
    /// An entry whose field of its own -- one the program gave it
    /// (`Entry::with`), never the journal's `MESSAGE`, `PRIORITY` or
    /// `CODE_*`, which [`Self::Text`], [`Self::Priority`] and the entry's
    /// line say -- of this name holds this value whole.
    Field(&'a str, &'a str),
    /// A failure said as what failed and its cause: a message that begins
    /// with this -- what failed, and as much of its cause as tells the
    /// entry apart -- and goes on with `: ` and the rest of its cause.
    Failure(&'a str),
}

impl Sought<'_> {
    /// Whether `entry` is the entry sought.
    fn finds(&self, entry: &Recorded) -> bool {
        match *self {
            Self::Message(message) => entry.message.is_some_and(|said| said.id == message.id),
            Self::Text(text) => entry.text == text,
            Self::Priority(priority) => entry.priority == priority,
            Self::Field(name, value) => entry
                .fields
                .iter()
                .any(|(field, held)| field == name && held == value),
            Self::Failure(what) => entry
                .text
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
                message.id,
                atomos_journal::message::id(message)
            ),
            Self::Text(text) => write!(formatter, "an entry of the text {text:?}"),
            Self::Priority(priority) => write!(formatter, "an entry at {}", priority.word()),
            Self::Field(name, value) => write!(formatter, "an entry of {name}={value:?}"),
            Self::Failure(what) => write!(formatter, "the failure {what:?}"),
        }
    }
}

/// `entry` said as one line for a person: its priority's word and its
/// text, then what more it holds -- its message's name, its line and its
/// own fields: `notice: 3 left out [entries-left-out, line 40,
/// UNIT=a.service]`.
#[must_use]
pub fn said(entry: &Recorded) -> String {
    let mut parts = Vec::new();
    if let Some(message) = entry.message {
        parts.push(message.id.to_owned());
    }
    if let Some(at) = entry.line {
        parts.push(format!("line {at}"));
    }
    for (name, value) in &entry.fields {
        parts.push(format!("{name}={value}"));
    }
    let line = format!("{}: {}", entry.priority.word(), entry.text);
    if parts.is_empty() {
        line
    } else {
        format!("{line} [{}]", parts.join(", "))
    }
}

/// The place the harness gives the process's journal: each entry kept,
/// written as text to `echo` -- standard error -- and the main loop woken.
struct Keeping<E> {
    echo: E,
}

impl<E: Journal> Journal for Keeping<E> {
    fn record(&mut self, entry: &Entry<'_>) {
        kept_now().keep(entry);
        self.echo.record(entry);
        glib::MainContext::default().wakeup();
    }
}

/// What is kept, the lock taken back where a panicking test poisoned it.
fn kept_now() -> MutexGuard<'static, Kept> {
    KEPT.lock().unwrap_or_else(PoisonError::into_inner)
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
    *kept_now() = Kept::default();
}

/// Every entry said since the running test began, in the order said.
#[must_use]
pub fn recorded() -> Recording {
    kept_now().said.clone()
}

/// How many entries `sought` were said since the running test began,
/// whether a wait found them or not: for a test of how often a program
/// says a thing.
#[must_use]
pub fn count(sought: Sought<'_>) -> usize {
    kept_now()
        .said
        .entries
        .iter()
        .filter(|entry| sought.finds(entry))
        .count()
}

/// Marks every entry recorded so far as found, so that the next wait finds
/// only one said after now: for a step that says again what an earlier
/// step of the test said, as a program that went and came back is said
/// gone again.
pub fn passed_over() {
    kept_now().found.fill(true);
}

/// The first entry `sought` said since the running test began that no
/// wait of the test has found yet, waited for on the main loop within an
/// answer's bound ([`Timeout::Answer`]), and then the loop run until
/// nothing is pending, as [`wait::until`] runs it.
///
/// # Panics
///
/// Where no such entry is said in time, saying what was sought, how the
/// wait missed it, and every entry recorded since the test began.
#[track_caller]
#[must_use]
pub fn awaited(sought: Sought<'_>) -> Recorded {
    let waited = wait::waited(Timeout::Answer, || kept_now().first(sought).is_some());
    // The record's lock let go before a test fails, so that no later test
    // finds it poisoned.
    let found = found(sought, waited, &mut kept_now());
    let entry = required(sought, waited, found);
    wait::drained();
    entry
}

/// The entry `found`, which the wait for `sought` that ended `waited` took,
/// or the test's failure where it took none: what was sought, how the wait
/// missed it, and every entry recorded since the test began.
#[track_caller]
fn required(sought: Sought<'_>, waited: Result<(), Missed>, found: Option<Recorded>) -> Recorded {
    let Some(entry) = found else {
        panic!("{}", missed(sought, waited.err(), &recorded().entries));
    };
    entry
}

/// The entry `sought`, where the wait `waited` saw it in `kept`, found
/// now; none where the wait missed.
fn found(sought: Sought<'_>, waited: Result<(), Missed>, kept: &mut Kept) -> Option<Recorded> {
    if waited.is_err() {
        return None;
    }
    let at = kept.first(sought)?;
    *kept.found.get_mut(at)? = true;
    kept.said.entries.get(at).cloned()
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
            text.push_str(&said(entry));
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use atomos_journal::entry::{Entry, FieldName, LibraryPlace};
    use atomos_journal::field::{Field, Technical};
    use atomos_journal::message::hardware_harness::HARDWARE_CLAIM;
    use atomos_journal::message::journal::ENTRIES_LEFT_OUT;
    use atomos_journal::{Journal as _, Priority, Recorded};
    use atomos_testkit::timeout::Timeout;

    use super::{
        Keeping, Kept, Sought, began, count, found, kept_now, missed, passed_over, recorded,
        required, said,
    };
    use crate::wait::Missed;

    const UNIT: FieldName = FieldName::new("UNIT");

    /// Two entries: a failure the kit said, an entry of no message placed
    /// at this file, and an identified one with a field of its own, said
    /// from the line that calls this.
    #[track_caller]
    fn two() -> (Recorded, Recorded) {
        let own = [Field::new(UNIT, &Technical("a.service"))];
        let failure = Recorded::from(&Entry::library(
            Priority::Warning,
            "the cache could not be written: Permission denied (os error 13)",
            here(),
        ));
        let identified = Recorded::from(
            &Entry::new(Priority::Notice, &ENTRIES_LEFT_OUT, "3 left out").with(&own),
        );
        (failure, identified)
    }

    /// This file's place at the line that calls this, for an entry of no
    /// message: what an entry the process says through no catalogue's
    /// message carries.
    #[track_caller]
    fn here() -> LibraryPlace<'static> {
        LibraryPlace {
            file: Some(file!()),
            line: Some(std::panic::Location::caller().line()),
            function: None,
        }
    }

    /// What is kept of `entries`, none of them found yet.
    fn kept(entries: &[&Recorded]) -> Kept {
        Kept {
            said: atomos_journal::Recording {
                entries: entries.iter().map(|entry| (*entry).clone()).collect(),
            },
            found: vec![false; entries.len()],
        }
    }

    /// Equivalence classes of a search, oracle the entries as kept: by the
    /// catalogue's message, by a field of its own, by its whole text, by
    /// its priority, by a failure's subject; each finds its entry and not
    /// the other, and a subject that only begins the failure's, or one
    /// without its cause, finds none.
    #[test]
    fn an_entry_is_found_by_its_message_its_text_its_priority_a_field_and_what_failed() {
        let (failure, identified) = two();
        let kept = kept(&[&failure, &identified]);
        for (sought, at) in [
            (Sought::Message(&ENTRIES_LEFT_OUT), 1),
            (Sought::Field("UNIT", "a.service"), 1),
            (Sought::Text("3 left out"), 1),
            (Sought::Priority(Priority::Notice), 1),
            (Sought::Failure("the cache could not be written"), 0),
            (Sought::Priority(Priority::Warning), 0),
        ] {
            assert_eq!(kept.first(sought), Some(at), "{sought}");
        }
        for sought in [
            Sought::Message(&HARDWARE_CLAIM),
            Sought::Field("UNIT", "a"),
            Sought::Field("MESSAGE", "3 left out"),
            Sought::Text("3 left"),
            Sought::Priority(Priority::Error),
            Sought::Failure("the cache"),
            Sought::Failure("3 left out"),
        ] {
            assert_eq!(kept.first(sought), None, "{sought}");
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
        assert_eq!(kept.first(sought), Some(2));
        assert_eq!(found(sought, Ok(()), &mut kept), Some(failure));
        assert_eq!(kept.first(sought), None);
        assert_eq!(kept.found, [true, false, true]);
    }

    /// State transition of the process's record, oracle the entries said:
    /// the harness's place keeps an entry in its recording, writes its text
    /// to the echo, and counts it; passed over, every entry is found; a
    /// test's beginning leaves nothing recorded. The one test of this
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
        let texts: Vec<String> = recorded()
            .entries
            .into_iter()
            .map(|entry| entry.text)
            .collect();
        assert_eq!(
            texts,
            ["the disk is full: no space", "the disk is full: still"]
        );
        assert_eq!(recorded().said(), ["-", "-"]);
        assert_eq!(count(Sought::Failure("the disk is full")), 2);
        assert_eq!(count(Sought::Failure("the disk")), 0);
        passed_over();
        let found = kept_now().found.clone();
        assert_eq!(found, [true, true]);
        began();
        assert_eq!(recorded().entries, []);
        assert_eq!(count(Sought::Failure("the disk is full")), 0);
    }

    /// An entry recorded reads, for a person, as it was said: its
    /// priority, its text, its message, the line that said it and its own
    /// fields.
    #[test]
    fn an_entry_recorded_reads_as_it_was_said() {
        let ((failure, identified), at) = (two(), line!());
        assert_eq!((failure.line, identified.line), (Some(at), Some(at)));
        assert_eq!(
            said(&failure),
            format!(
                "warning: the cache could not be written: Permission denied (os error 13) \
                 [line {at}]"
            )
        );
        assert_eq!(
            said(&identified),
            format!("notice: 3 left out [entries-left-out, line {at}, UNIT=a.service]")
        );
        let bare = Recorded {
            line: None,
            ..failure
        };
        assert_eq!(
            said(&bare),
            "warning: the cache could not be written: Permission denied (os error 13)"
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
                atomos_journal::message::id(&HARDWARE_CLAIM)
            )),
            "{told}"
        );
        assert!(
            told.contains(
                "said since the test began:\n  warning: the cache could not be written: \
                 Permission denied (os error 13) [line "
            ),
            "{told}"
        );
        assert!(
            told.contains("\n  notice: 3 left out [entries-left-out, line "),
            "{told}"
        );
        assert_eq!(
            missed(Sought::Field("UNIT", "b"), None, &[]),
            "an entry of UNIT=\"b\" was not said to the journal: it was not found; nothing was said since the test began"
        );
        assert_eq!(
            missed(Sought::Text("3 left"), None, &[]),
            "an entry of the text \"3 left\" was not said to the journal: it was not found; nothing was said since the test began"
        );
        assert_eq!(
            missed(Sought::Priority(Priority::Error), None, &[]),
            "an entry at err was not said to the journal: it was not found; nothing was said since the test began"
        );
        // Found only at the bound: a failure, though the entry is there, and
        // left unfound for a later wait.
        let mut late = kept(&[&failure]);
        let sought = Sought::Failure("the cache could not be written");
        assert_eq!(
            found(sought, Err(Missed::Late(Timeout::Answer)), &mut late),
            None
        );
        assert_eq!(late.first(sought), Some(0));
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
