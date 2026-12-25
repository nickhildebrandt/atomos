// SPDX-License-Identifier: Apache-2.0

//! A journal that keeps what it is told, for a test to read: each entry's
//! priority, its message of the catalogue, its text, its fields and the line
//! that said it. A test matches an entry by the message it is an instance
//! of, never by its prose (decision 0256 §2): `recording.said()` is the
//! names of the messages said, in order.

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
        self.entries.push(Recorded {
            priority: entry.priority,
            message: entry.identity,
            text: entry.message.to_owned(),
            fields: entry
                .fields
                .iter()
                .map(|(name, value)| (name.word().to_owned(), (*value).to_owned()))
                .collect(),
            line: entry.place.line(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{Recorded, Recording};
    use crate::Priority;
    use crate::entry::{Entry, FieldName};
    use crate::message::hardware_harness::HARDWARE_CLAIM;
    use crate::message::journal::ENTRIES_LEFT_OUT;
    use crate::system::Journal;

    /// Requirement: a test reads what a program said by the messages'
    /// identities, in order, with each entry's priority, text, fields and
    /// line kept whole. Technique: equivalence -- an entry of a message,
    /// one of another and one of none.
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
        recording.record(&Entry::new(Priority::Notice, &ENTRIES_LEFT_OUT, "4"));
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
            }
        );
        assert_eq!(left_out[1].text, "4");
        assert_eq!(
            recording.of(&HARDWARE_CLAIM)[0].fields,
            Vec::<(String, String)>::new()
        );
    }
}
