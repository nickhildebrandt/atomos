// SPDX-License-Identifier: Apache-2.0

//! A journal that keeps what it is told, for a test to read: each entry's
//! priority, its message of the catalogue, its text, its fields, the line
//! that said it and whether it is an audit record. A test matches an entry
//! by the message it is an instance of, never by its prose (decision 0256
//! §2): `recording.said()` is the names of the messages said, in order. A
//! program a test runs on another thread says its entries to a [`Sending`],
//! which hands each, kept as a [`Recording`] keeps it, to the test as it is
//! said.

use std::sync::{Arc, Mutex, PoisonError, mpsc};

use crate::Priority;
use crate::entry::Entry;
use crate::message::Message;
use crate::system::Journal;

/// One entry a [`Recording`] kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    /// Its priority.
    pub priority: Priority,
    /// The catalogue's message it is an instance of, where it is one.
    pub message: Option<&'static Message>,
    /// Its text, `MESSAGE`.
    pub text: String,
    /// Its fields of its own, each a name and its value.
    pub fields: Vec<(String, String)>,
    /// The line of the source that said it, where its place names one: a
    /// library's may not ([`crate::entry::Place`]).
    pub line: Option<u32>,
    /// Whether it is an audit record ([`Entry::audited`]), which no limit
    /// leaves out.
    pub audit: bool,
}

impl From<&Entry<'_>> for Recorded {
    /// `entry`, as a recording keeps it: its priority, its message, its
    /// text, its fields of its own, its line and whether it is an audit
    /// record -- not its file.
    fn from(entry: &Entry<'_>) -> Self {
        Self {
            priority: entry.priority,
            message: entry.identity,
            text: entry.message.to_owned(),
            fields: entry
                .fields
                .iter()
                .map(|(name, value)| (name.word().to_owned(), (*value).to_owned()))
                .collect(),
            line: entry.place.line(),
            audit: entry.audit,
        }
    }
}

/// A journal that keeps every entry it is told, whole and in order: no
/// limit, no transport.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Recording {
    /// The entries, in the order they were said.
    pub entries: Vec<Recorded>,
}

impl Recording {
    /// The names of the messages said, in order; an entry of no message
    /// as `-`.
    #[must_use]
    pub fn said(&self) -> Vec<&'static str> {
        self.entries
            .iter()
            .map(|entry| entry.message.map_or("-", |message| message.name))
            .collect()
    }

    /// The entries that are instances of `message`, in order.
    #[must_use]
    pub fn of(&self, message: &Message) -> Vec<&Recorded> {
        self.entries
            .iter()
            .filter(|entry| entry.message.is_some_and(|said| said.id == message.id))
            .collect()
    }
}

impl Journal for Recording {
    fn record(&mut self, entry: &Entry<'_>) {
        self.entries.push(Recorded::from(entry));
    }
}

/// The journal of a program a test runs on another thread: each entry it
/// is told sent, kept as a [`Recording`] keeps it, to the channel's
/// receiver, the test, as it is said. What the channel carries is anything
/// made of a [`Recorded`], so that a test hears a program's entries in one
/// order with its other events.
#[derive(Debug)]
pub struct Sending<T = Recorded>(pub mpsc::Sender<T>);

impl<T: From<Recorded>> Journal for Sending<T> {
    fn record(&mut self, entry: &Entry<'_>) {
        // The receiver gone, the test has ended: nobody is there to tell.
        let _ = self.0.send(T::from(Recorded::from(entry)));
    }
}

/// A [`Recording`] that threads share: each clone says into the one
/// recording, under its lock, so that a test reads what a program's
/// threads said -- a serving loop's, a connection's -- while they run.
#[derive(Debug, Clone, Default)]
pub struct SharedRecording(Arc<Mutex<Recording>>);

impl SharedRecording {
    /// What was said so far, as it was said.
    #[must_use]
    pub fn recording(&self) -> Recording {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Journal for SharedRecording {
    fn record(&mut self, entry: &Entry<'_>) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record(entry);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::{Recorded, Recording, Sending, SharedRecording};
    use crate::Priority;
    use crate::entry::{Entry, FieldName};
    use crate::message::hardware_harness::HARDWARE_CLAIM;
    use crate::message::journal::ENTRIES_LEFT_OUT;
    use crate::system::Journal;

    /// Requirement: a test reads what a program said by the messages'
    /// identities, in order, with each entry's priority, text, fields, line
    /// and audit kept whole. Technique: equivalence -- an entry of a
    /// message, one of another, one of none, and an audit record.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "an entry of no message, as a program not yet converted says one (ci/journal-unidentified.tsv)"
    )]
    fn a_recording_keeps_each_entry_and_names_its_message() {
        const UNIT: FieldName = FieldName::new("UNIT");
        let mut recording = Recording::default();
        let own = [(UNIT, "a.service")];
        recording.record(&Entry::new(Priority::Warning, &ENTRIES_LEFT_OUT, "3").with(&own));
        let first = line!() - 1;
        recording.record(&Entry::new(Priority::Info, &HARDWARE_CLAIM, "held"));
        recording.record(&Entry::unidentified(Priority::Error, "free"));
        recording.record(&Entry::new(Priority::Notice, &ENTRIES_LEFT_OUT, "4").audited());
        assert_eq!(
            recording.said(),
            [
                "entries-left-out",
                "hardware-claim",
                "-",
                "entries-left-out"
            ]
        );
        let left_out = recording.of(&ENTRIES_LEFT_OUT);
        assert_eq!(left_out.len(), 2);
        assert_eq!(
            left_out[0],
            &Recorded {
                priority: Priority::Warning,
                message: Some(&ENTRIES_LEFT_OUT),
                text: "3".to_owned(),
                fields: vec![("UNIT".to_owned(), "a.service".to_owned())],
                line: Some(first),
                audit: false,
            }
        );
        assert_eq!(left_out[1].text, "4");
        assert!(left_out[1].audit, "an audit record is kept as one");
        assert_eq!(
            recording.of(&HARDWARE_CLAIM)[0].fields,
            Vec::<(String, String)>::new()
        );
    }

    /// What a test's channel carries: here a program's entries alone.
    #[derive(Debug, PartialEq, Eq)]
    struct Heard(Recorded);

    impl From<Recorded> for Heard {
        fn from(entry: Recorded) -> Self {
            Self(entry)
        }
    }

    /// Requirement: a test hears the entries a program says on another
    /// thread as they are said, each kept as a recording keeps it, in the
    /// type of the test's channel -- its own, or the entries themselves;
    /// a journal whose test has gone on says on, unheard. Technique: state
    /// transition -- the receiver there, then gone.
    #[test]
    fn a_sending_journal_hands_each_entry_on_as_it_is_said() {
        let (sender, heard) = mpsc::channel::<Heard>();
        let mut journal = Sending(sender);
        let (mut journal, line) = std::thread::spawn(move || {
            journal.record(&Entry::new(Priority::Notice, &ENTRIES_LEFT_OUT, "5"));
            (journal, line!() - 1)
        })
        .join()
        .unwrap_or_else(|_| panic!("the thread that said ended by a panic"));
        assert_eq!(
            heard.try_recv(),
            Ok(Heard(Recorded {
                priority: Priority::Notice,
                message: Some(&ENTRIES_LEFT_OUT),
                text: "5".to_owned(),
                fields: Vec::new(),
                line: Some(line),
                audit: false,
            }))
        );
        drop(heard);
        // Said with nobody to hear it: the program goes on.
        journal.record(&Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "unheard"));
        let (sender, entries) = mpsc::channel::<Recorded>();
        Sending(sender).record(&Entry::new(Priority::Info, &HARDWARE_CLAIM, "plain"));
        assert_eq!(
            entries.try_recv().map(|entry| entry.text).as_deref(),
            Ok("plain")
        );
    }

    /// Requirement: what any clone of a shared recording is told, from
    /// any thread, is read whole and in order through every other.
    /// Technique: two threads' clones and the test's own.
    #[test]
    fn a_shared_recording_keeps_what_every_clone_was_told() {
        let shared = SharedRecording::default();
        assert_eq!(shared.recording(), Recording::default());
        let mut first = shared.clone();
        std::thread::spawn(move || {
            first.record(&Entry::new(Priority::Info, &HARDWARE_CLAIM, "one"));
        })
        .join()
        .unwrap_or_else(|_| panic!("the thread ran"));
        let mut second = shared.clone();
        second.record(&Entry::new(Priority::Warning, &ENTRIES_LEFT_OUT, "two").audited());
        let said = shared.recording();
        assert_eq!(said.said(), ["hardware-claim", "entries-left-out"]);
        assert_eq!(said.entries[1].text, "two");
        assert!(said.entries[1].audit && !said.entries[0].audit);
    }
}
