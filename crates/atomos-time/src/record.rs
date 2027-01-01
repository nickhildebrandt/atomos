// SPDX-License-Identifier: Apache-2.0

//! What the steerer records of the clock in the journal (decisions 0207 and
//! 0295): each step it makes, and each status of the clock it is told --
//! one entry each, an instance of the catalogue's [`CLOCK_STEPPED`] or
//! [`CLOCK_STATUS_SET`] with its datum in a field of its own, said by the
//! steerer ([`crate::program`]) and read back by the journal's retention
//! ([`crate::retention`]), which finds the entries by their `MESSAGE_ID`,
//! judged by `atomos_journal::identity` as every reader of an entry's
//! identity judges it, and reads the field -- never the prose, which may be reworded. The
//! fields and their words are here alone, so that what is read is what was
//! said.
//!
//! The records are what the journal itself says of its own stamps: an entry
//! journald received before the boot's step was stamped by the clock as it
//! was, off by the step; one received after it, by the clock as it was set.

use atomos_journal::Priority;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::time::{CLOCK_STATUS_SET, CLOCK_STEPPED};

use crate::steering::{Leap, Request};

/// The field a step's record carries the step in: nanoseconds, forward
/// where positive, as `i64`'s `Display` writes them.
pub const STEP: FieldName = FieldName::new("ATOMOS_STEP_NANOSECONDS");

/// The field a status's record carries the clock's status in: one of
/// [`Record::status_word`]'s words.
pub const STATUS: FieldName = FieldName::new("ATOMOS_CLOCK_STATUS");

/// Every status of the clock a record may say.
pub const STATUSES: [Leap; 4] = [Leap::None, Leap::Insert, Leap::Delete, Leap::Unsynchronised];

/// Each kind of record: the catalogue's message it is an instance of, and
/// the field its datum is in -- what the retention looks an entry up by and
/// reads; the one place each message is named (C-WARNINGS-2), a step
/// first, then a status.
pub const KINDS: [(&atomos_catalogue::Entry, FieldName); 2] =
    [(&CLOCK_STEPPED, STEP), (&CLOCK_STATUS_SET, STATUS)];

/// One record of the clock: what one of the steerer's entries says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Record {
    /// The clock was stepped by this many nanoseconds, forward where
    /// positive.
    Stepped(i64),
    /// The kernel was told the clock's status is this.
    Now(Leap),
}

atomos_error::error! {
    /// A field that holds no datum of the record its message names: a value
    /// the steerer never writes, or a message that is no record's.
    #[error("no record of the clock's, which says a step or the clock's status")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unrecorded;
}

impl Record {
    /// The record an entry of `message` holds, `value` the field
    /// [`KINDS`] names for it, as the journal keeps it.
    ///
    /// # Errors
    ///
    /// [`Unrecorded`] for a value the steerer never writes, in any other
    /// spelling than its own, or a message that is no record's.
    pub fn read(message: &atomos_catalogue::Entry, value: &[u8]) -> Result<Self, Unrecorded> {
        let text = std::str::from_utf8(value).map_err(|_| Unrecorded)?;
        let [(stepped, _), (status, _)] = KINDS;
        if message.id == stepped.id {
            let nanoseconds: i64 = text.parse().map_err(|_| Unrecorded)?;
            // As `i64`'s Display writes it and in no other spelling -- a
            // sign only where negative, no nought before the digits -- so
            // that a record read is the very field the steerer wrote.
            return if nanoseconds.to_string() == text {
                Ok(Self::Stepped(nanoseconds))
            } else {
                Err(Unrecorded)
            };
        }
        if message.id == status.id {
            return STATUSES
                .into_iter()
                .find(|leap| Self::status_word(*leap) == text)
                .map(Self::Now)
                .ok_or(Unrecorded);
        }
        Err(Unrecorded)
    }

    /// The word [`STATUS`] says `leap` by.
    #[must_use]
    pub const fn status_word(leap: Leap) -> &'static str {
        match leap {
            Leap::None => "synchronised",
            Leap::Insert => "synchronised-leap-insert",
            Leap::Delete => "synchronised-leap-delete",
            Leap::Unsynchronised => "unsynchronised",
        }
    }

    /// The catalogue's message it is an instance of.
    #[must_use]
    pub fn message(self) -> &'static atomos_catalogue::Entry {
        let [(stepped, _), (status, _)] = KINDS;
        match self {
            Self::Stepped(_) => stepped,
            Self::Now(_) => status,
        }
    }

    /// Its datum as its field holds it.
    #[must_use]
    pub fn value(self) -> String {
        match self {
            Self::Stepped(nanoseconds) => nanoseconds.to_string(),
            Self::Now(leap) => Self::status_word(leap).to_owned(),
        }
    }

    /// The priority the steerer says it at: a step is the steerer's own
    /// act worth knowing, a status what it was told.
    #[must_use]
    pub const fn priority(self) -> Priority {
        match self {
            Self::Stepped(_) => Priority::Notice,
            Self::Now(_) => Priority::Info,
        }
    }

    /// It said in `journal`, from the line that calls this: its message,
    /// its datum in its field, and the words a person reads.
    #[track_caller]
    pub fn said(self, journal: &mut dyn atomos_journal::Journal) {
        let (field, text) = match self {
            Self::Stepped(nanoseconds) => (
                STEP,
                format!("the clock stepped by {nanoseconds} nanoseconds"),
            ),
            Self::Now(leap) => (STATUS, format!("the clock is now {}", Request::Leap(leap))),
        };
        let value = self.value();
        let fields = [Field::new(field, &Technical(&value))];
        journal.record(&Entry::new(self.priority(), self.message(), &text).with(&fields));
    }

    /// Whether it says the clock was set: stepped -- which the steerer
    /// grants only until the clock is first set, and which sets it -- or
    /// told it is synchronised.
    #[must_use]
    pub fn sets(self) -> bool {
        !matches!(self, Self::Now(Leap::Unsynchronised))
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::Recording;
    use atomos_journal::message::journal::ENTRIES_LEFT_OUT;
    use atomos_journal::message::time::{CLOCK_STATUS_SET, CLOCK_STEPPED};
    use proptest::prelude::*;

    use super::{KINDS, Record, STATUSES, Unrecorded};
    use crate::steering::Leap;

    /// `record` said, as a recording keeps it: its message and its one
    /// field's name and value.
    fn kept(record: Record) -> (&'static str, String, String) {
        let mut recording = Recording::default();
        record.said(&mut recording);
        let [entry] = recording.entries.as_slice() else {
            panic!("one entry: {recording:?}");
        };
        let [(name, value)] = entry.fields.as_slice() else {
            panic!("one field: {entry:?}");
        };
        assert_eq!(entry.priority, record.priority());
        (
            entry.message.map_or("-", |message| message.id),
            name.clone(),
            value.clone(),
        )
    }

    /// Verifies: REQ-TIME-178. Technique: partition. Oracle: specification.
    #[test]
    fn a_step_and_each_status_are_read_back_as_the_steerer_says_them() {
        // Judged by the year-behind boot of 2026-12-22, its step and its
        // status as decision 0295 records them.
        assert_eq!(
            kept(Record::Stepped(21_869_450_160_035_716)),
            (
                "clock-stepped",
                "ATOMOS_STEP_NANOSECONDS".to_owned(),
                "21869450160035716".to_owned()
            )
        );
        assert_eq!(
            Record::read(&CLOCK_STEPPED, b"-259126000000000"),
            Ok(Record::Stepped(-259_126_000_000_000))
        );
        assert_eq!(
            kept(Record::Now(Leap::None)),
            (
                "clock-status-set",
                "ATOMOS_CLOCK_STATUS".to_owned(),
                "synchronised".to_owned()
            )
        );
        for leap in STATUSES {
            let (_, _, value) = kept(Record::Now(leap));
            assert_eq!(
                Record::read(&CLOCK_STATUS_SET, value.as_bytes()),
                Ok(Record::Now(leap))
            );
        }
        // Each kind's message and field are the ones its record is said by.
        for (record, (message, field)) in [Record::Stepped(1), Record::Now(Leap::Insert)]
            .into_iter()
            .zip(KINDS)
        {
            let (name, said_field, _) = kept(record);
            assert_eq!((name, said_field.as_str()), (message.id, field.word()));
        }
    }

    /// Verifies: REQ-TIME-178. Technique: partition, syntax. Oracle: specification.
    #[test]
    fn every_other_value_is_no_record() {
        // Partition: values the steerer never writes -- a word that is no
        // number, spellings `i64` never writes (a sign before a positive
        // number, noughts before the digits, a negative nought), a number
        // past `i64`, a status of another spelling, text that is not UTF-8
        // -- and a message that is no record's.
        for value in [
            &b"5 seconds"[..],
            b"many",
            b"+5",
            b"005",
            b"-0",
            b"99999999999999999999",
            b"",
            b"\xff5",
        ] {
            assert_eq!(
                Record::read(&CLOCK_STEPPED, value),
                Err(Unrecorded),
                "{value:?}"
            );
        }
        for value in [
            &b"right"[..],
            b"Synchronised",
            b"synchronised ",
            b"",
            b"\xff",
        ] {
            assert_eq!(
                Record::read(&CLOCK_STATUS_SET, value),
                Err(Unrecorded),
                "{value:?}"
            );
        }
        assert_eq!(Record::read(&ENTRIES_LEFT_OUT, b"5"), Err(Unrecorded));
    }

    /// Verifies: REQ-TIME-83, REQ-TIME-94. Technique: partition. Oracle: specification.
    #[test]
    fn a_step_and_a_synchronised_status_set_the_clock_and_unsynchronised_does_not() {
        // Judged by decision 0207 -- the clock is set by its step, or by the
        // steerer marking it synchronised.
        assert!(Record::Stepped(1_000_000_000).sets());
        assert!(Record::Stepped(-1_000_000_000).sets());
        for leap in [Leap::None, Leap::Insert, Leap::Delete] {
            assert!(Record::Now(leap).sets());
        }
        assert!(!Record::Now(Leap::Unsynchronised).sets());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-178. Technique: property, syntax. Oracle: relation.
        ///
        /// Property: every record the steerer says is read back as itself
        /// from its field (round trip); a step spelled any way is read
        /// where `i64` writes it so, as the very value it was read from,
        /// and is no record otherwise; and no input makes the reader panic.
        #[test]
        fn every_said_record_reads_back_as_itself(
            nanoseconds in any::<i64>(),
            leap in 0usize..4,
            spelled in "[-+0]?[0-9]{1,20}",
            noise in proptest::collection::vec(any::<u8>(), 0..96),
        ) {
            for record in [Record::Stepped(nanoseconds), Record::Now(STATUSES[leap])] {
                let (_, _, value) = kept(record);
                prop_assert_eq!(Record::read(record.message(), value.as_bytes()), Ok(record));
            }
            let canonical = spelled
                .parse::<i64>()
                .is_ok_and(|number| number.to_string() == spelled);
            match Record::read(&CLOCK_STEPPED, spelled.as_bytes()) {
                Ok(record) => prop_assert_eq!(record.value(), spelled),
                Err(Unrecorded) => prop_assert!(!canonical, "{spelled}"),
            }
            for (message, _) in KINDS {
                let _ = Record::read(message, &noise);
            }
        }
    }
}
