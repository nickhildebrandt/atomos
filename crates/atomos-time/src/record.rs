// SPDX-License-Identifier: Apache-2.0

//! What the steerer records of the clock in the journal (decisions 0207 and
//! 0295): each step it makes, and each state of the clock it is told -- one
//! line each, written by the steerer ([`crate::program`]) and read back by
//! the journal's retention ([`crate::retention`]). The words are here
//! alone, so that what is read is what was written.
//!
//! The records are what the journal itself says of its own stamps: an entry
//! journald received before the boot's step was stamped by the clock as it
//! was, off by the step; one received after it, by the clock as it was set.

use crate::steering::{Leap, Request};

/// What the program puts before every line it says (`program::say`), which
/// journald keeps in the line's `MESSAGE` once it has taken the priority's
/// prefix off.
pub const SAID_AS: &str = "atomos-time: ";

/// What a step's line says before the nanoseconds.
const STEPPED: &str = "the clock stepped by ";

/// And after them.
const NANOSECONDS: &str = " nanoseconds";

/// What a state's line says before the state.
const NOW: &str = "the clock is now ";

/// Every state of the clock a line may say.
const STATES: [Leap; 4] = [Leap::None, Leap::Insert, Leap::Delete, Leap::Unsynchronised];

/// One record of the clock: what one of the steerer's lines says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Record {
    /// The clock was stepped by this many nanoseconds, forward where
    /// positive.
    Stepped(i64),
    /// The kernel was told the clock's state is this.
    Now(Leap),
}

/// A line that is no record of the clock's: another of the steerer's
/// lines -- a refusal, a warning -- or none of its at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no record of the clock's, which says a step or the clock's state")]
pub struct Unrecorded;

impl Record {
    /// The record a line of the steerer's holds: its `MESSAGE` as the
    /// journal keeps it, [`SAID_AS`] before the words.
    ///
    /// # Errors
    ///
    /// [`Unrecorded`] for any other line.
    pub fn read(message: &[u8]) -> Result<Self, Unrecorded> {
        let text = std::str::from_utf8(message).map_err(|_| Unrecorded)?;
        let words = text.strip_prefix(SAID_AS).ok_or(Unrecorded)?;
        if let Some(number) = words
            .strip_prefix(STEPPED)
            .and_then(|rest| rest.strip_suffix(NANOSECONDS))
        {
            let nanoseconds: i64 = number.parse().map_err(|_| Unrecorded)?;
            // As `i64`'s Display writes it and in no other spelling -- a
            // sign only where negative, no nought before the digits -- so
            // that a record read is the very line the steerer wrote.
            return if nanoseconds.to_string() == number {
                Ok(Self::Stepped(nanoseconds))
            } else {
                Err(Unrecorded)
            };
        }
        let state = words.strip_prefix(NOW).ok_or(Unrecorded)?;
        STATES
            .into_iter()
            .find(|leap| Request::Leap(*leap).to_string() == state)
            .map(Self::Now)
            .ok_or(Unrecorded)
    }

    /// Whether it says the clock was set: stepped -- which the steerer
    /// grants only until the clock is first set, and which sets it -- or
    /// told it is synchronised.
    #[must_use]
    pub fn sets(self) -> bool {
        !matches!(self, Self::Now(Leap::Unsynchronised))
    }
}

impl std::fmt::Display for Record {
    /// The words the steerer says, [`SAID_AS`] left to the line's writer.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stepped(nanoseconds) => write!(formatter, "{STEPPED}{nanoseconds}{NANOSECONDS}"),
            Self::Now(leap) => write!(formatter, "{NOW}{}", Request::Leap(*leap)),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Record, SAID_AS, STATES, Unrecorded};
    use crate::steering::Leap;

    /// `record` as journald keeps the steerer's line of it.
    fn kept(record: Record) -> Vec<u8> {
        format!("{SAID_AS}{record}").into_bytes()
    }

    /// Verifies: REQ-TIME-178. Technique: partition. Oracle: specification.
    #[test]
    fn a_step_and_each_state_are_read_back_as_the_steerer_says_them() {
        // Judged by the steerer's own words (decision 0207's journal lines),
        // as the year-behind boot of 2026-12-22 left them.
        assert_eq!(
            Record::read(b"atomos-time: the clock stepped by 21869450160035716 nanoseconds"),
            Ok(Record::Stepped(21_869_450_160_035_716))
        );
        assert_eq!(
            Record::read(b"atomos-time: the clock stepped by -259126000000000 nanoseconds"),
            Ok(Record::Stepped(-259_126_000_000_000))
        );
        assert_eq!(
            Record::read(b"atomos-time: the clock is now synchronised, no leap second ahead"),
            Ok(Record::Now(Leap::None))
        );
        for leap in STATES {
            assert_eq!(
                Record::read(&kept(Record::Now(leap))),
                Ok(Record::Now(leap))
            );
        }
    }

    /// Verifies: REQ-TIME-178. Technique: partition, syntax. Oracle: specification.
    #[test]
    fn every_other_line_is_no_record() {
        // Partition: the steerer's other lines, another program's, a
        // number that is none, spellings `i64` never writes (a sign before
        // a positive number, noughts before the digits, a negative nought),
        // text that is not UTF-8.
        for line in [
            &b"atomos-time: refused a step of 5 ns: the clock is already set"[..],
            b"atomos-time: the clock stepped by 5 seconds",
            b"atomos-time: the clock stepped by many nanoseconds",
            b"atomos-time: the clock stepped by +5 nanoseconds",
            b"atomos-time: the clock stepped by 005 nanoseconds",
            b"atomos-time: the clock stepped by -0 nanoseconds",
            b"atomos-time: the clock is now right",
            b"the clock stepped by 5 nanoseconds",
            b"chronyd: the clock stepped by 5 nanoseconds",
            b"atomos-time: the clock stepped by 99999999999999999999 nanoseconds",
            b"\xffatomos-time: the clock is now unsynchronised",
        ] {
            assert_eq!(Record::read(line), Err(Unrecorded), "{line:?}");
        }
    }

    /// Verifies: REQ-TIME-83, REQ-TIME-94. Technique: partition. Oracle: specification.
    #[test]
    fn a_step_and_a_synchronised_state_set_the_clock_and_unsynchronised_does_not() {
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
        /// Property: every record the steerer writes is read back as
        /// itself (round trip); a step spelled any way is read where `i64`
        /// writes it so, as the very line it was read from, and is no
        /// record otherwise; and no input makes the reader panic.
        #[test]
        fn every_written_record_reads_back_as_itself(
            nanoseconds in any::<i64>(),
            leap in 0usize..4,
            spelled in "[-+0]?[0-9]{1,20}",
            noise in proptest::collection::vec(any::<u8>(), 0..96),
        ) {
            prop_assert_eq!(
                Record::read(&kept(Record::Stepped(nanoseconds))),
                Ok(Record::Stepped(nanoseconds))
            );
            prop_assert_eq!(
                Record::read(&kept(Record::Now(STATES[leap]))),
                Ok(Record::Now(STATES[leap]))
            );
            let line = format!("{SAID_AS}the clock stepped by {spelled} nanoseconds").into_bytes();
            let canonical = spelled
                .parse::<i64>()
                .is_ok_and(|number| number.to_string() == spelled);
            match Record::read(&line) {
                Ok(record) => prop_assert_eq!(kept(record), line),
                Err(Unrecorded) => prop_assert!(!canonical, "{spelled}"),
            }
            let _ = Record::read(&noise);
        }
    }
}
