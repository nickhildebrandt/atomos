// SPDX-License-Identifier: Apache-2.0

//! A moment of the backup's ([Q-454]), written one way: the name every
//! snapshot and bookmark of the backup's has -- [`SNAPSHOT_PREFIX`] and the moment,
//! `YYYYMMDDTHHMMSSZ` in UTC, as `date -u +%Y%m%dT%H%M%SZ` writes it -- and
//! the second of the Unix clock that moment is.
//!
//! ## Why it is a crate of its own
//!
//! Both sides of §5 read the name: the configuration, on the build side,
//! names a restore order's moments and reads a backup's list by it; Files,
//! inside the image, reads an earlier version's moment from the snapshot it
//! lies in. No crate both may reach holds it (§5d rule 28), and a second
//! reader of the same grammar would let the two disagree about which
//! snapshots are the backup's. So the grammar is here, once, and depends on
//! nothing of this project.
//!
//! So is what the backup keeps of a machine's datasets ([`keeping`]): the
//! files its programs read, which the build side writes and Files reads to
//! say how often a dataset's versions are taken and how long each stays,
//! [`keeping::LOCAL_KEEP_DAYS`] among them -- and, for the same reason, the
//! backup's other names both sides read, its files, its user properties
//! and its staging: the program on the machine that reads them links no
//! configuration.
//!
//! ```
//! use atomos_backup_moment::Moment;
//!
//! let moment: Moment = "20261215T020000Z".parse()?;
//! assert_eq!(moment.snapshot(), "atomos-20261215T020000Z");
//! assert_eq!(Moment::of_snapshot("atomos-20261215T020000Z"), Some(moment.clone()));
//! assert_eq!(moment.seconds(), 1_797_300_000);
//! // The 30th of February is no moment of the calendar.
//! assert!("20260230T020000Z".parse::<Moment>().is_err());
//! # Ok::<(), atomos_backup_moment::Malformed>(())
//! ```
//!
//! [Q-454]: ../../../docs/QUESTIONS.md

#![forbid(unsafe_code)]

pub mod keeping;

use std::fmt;
use std::str::FromStr;

use jiff::civil::Date;

/// What every snapshot and bookmark of the backup's begins with, before the
/// moment it was taken, `YYYYMMDDTHHMMSSZ`: atomos's own spelling, which no
/// name the operator gives begins with.
pub const SNAPSHOT_PREFIX: &str = "atomos-";

/// The first year a moment may name: the Unix clock's, which counts from
/// 1970 -- no snapshot, import or order is older.
pub const FIRST_YEAR: u32 = 1970;

/// What a moment is, as a refusal of a text that is none says it.
pub const EXPECTED: &str = "a moment of the calendar from 1970, YYYYMMDDTHHMMSSZ, in UTC";

/// A moment of the backup's, as a snapshot's name says it after [`SNAPSHOT_PREFIX`]
/// and a restore order names itself: `YYYYMMDDTHHMMSSZ`, in UTC, as `date -u
/// +%Y%m%dT%H%M%SZ` writes it. Its text is of one width, so that moments
/// sort as they follow each other.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Moment {
    /// `YYYYMMDDTHHMMSSZ`.
    text: String,
    /// The second of the Unix clock it is ([`Moment::seconds`]).
    seconds: i64,
}

atomos_error::error! {
    /// A text that is no moment of the calendar in the backup's form.
    #[error("expected {EXPECTED}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Malformed;
}

impl Moment {
    /// The name of the backup's snapshot, or of its bookmark, taken at it:
    /// [`SNAPSHOT_PREFIX`] and the moment.
    #[must_use]
    pub fn snapshot(&self) -> String {
        format!("{SNAPSHOT_PREFIX}{}", self.text)
    }

    /// The moment the name of a snapshot or bookmark of the backup's says:
    /// none where the name is not the backup's.
    #[must_use]
    pub fn of_snapshot(name: &str) -> Option<Self> {
        name.strip_prefix(SNAPSHOT_PREFIX)?.parse().ok()
    }

    /// The second of the Unix clock the moment is: the seconds since
    /// 1970-01-01T00:00:00Z, leap seconds not counted, as the clock counts.
    #[must_use]
    pub fn seconds(&self) -> i64 {
        self.seconds
    }
}

impl FromStr for Moment {
    type Err = Malformed;

    /// Eight digits, `T`, six digits and `Z`, of a second the calendar
    /// has: the 30th of February, the 13th month or the 24th hour is none.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        let bytes = text.as_bytes();
        let shaped = bytes.len() == 16
            && bytes[8] == b'T'
            && bytes[15] == b'Z'
            && bytes[..8]
                .iter()
                .chain(&bytes[9..15])
                .all(u8::is_ascii_digit);
        let seconds = if shaped { counted(bytes) } else { None };
        seconds
            .map(|seconds| Self {
                text: text.to_owned(),
                seconds,
            })
            .ok_or(Malformed)
    }
}

impl fmt::Display for Moment {
    /// `20261215T020000Z`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

/// The number the ASCII digits `digits` write.
fn number(digits: &[u8]) -> u32 {
    digits
        .iter()
        .fold(0_u32, |number, digit| number * 10 + u32::from(digit - b'0'))
}

/// The first day the Unix clock counts.
const EPOCH: Date = jiff::civil::date(1970, 1, 1);

/// The second of the Unix clock the digits of a moment `YYYYMMDDTHHMMSSZ`
/// name, where they name a second of the Gregorian calendar in UTC as `date
/// -u` writes one: a year from [`FIRST_YEAR`], a month from 1 to 12, a day
/// of that month -- the 29th of February in a leap year alone -- an hour
/// below 24 and a minute and a second below 60. The days since 1970 are the
/// one calendar's (decision 0107), jiff's, not a month table or a count of
/// this file's; leap seconds are not counted, as the clock counts.
fn counted(bytes: &[u8]) -> Option<i64> {
    let field = |at: usize| number(&bytes[at..at + 2]);
    let year = number(&bytes[..4]);
    let (hour, minute, second) = (field(9), field(11), field(13));
    if year < FIRST_YEAR || hour >= 24 || minute >= 60 || second >= 60 {
        return None;
    }
    let date = Date::new(
        i16::try_from(year).ok()?,
        i8::try_from(field(4)).ok()?,
        i8::try_from(field(6)).ok()?,
    )
    .ok()?;
    let days = date.since(EPOCH).ok()?.get_days();
    Some(i64::from(days) * 86_400 + i64::from(hour * 3600 + minute * 60 + second))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Moment, SNAPSHOT_PREFIX};

    /// Verifies: REQ-BACKUP-9. Technique: boundary, partition. Oracle:
    /// specification -- the Gregorian calendar's months, their days and the
    /// leap rule, the Unix clock's first year, the day's hours, minutes and
    /// seconds, and the width and letters of `date -u +%Y%m%dT%H%M%SZ`.
    #[test]
    fn a_moment_is_a_second_of_the_calendar_as_a_snapshot_s_name_says_it() {
        let moment: Moment = "20261215T020000Z".parse().expect("a moment");
        assert_eq!(moment.to_string(), "20261215T020000Z");
        assert_eq!(moment.snapshot(), "atomos-20261215T020000Z");
        for dated in [
            "20260101T000000Z",
            "20261231T235959Z",
            "20260430T120000Z",
            "20260228T120000Z",
            "20240229T120000Z",
            "20000229T120000Z",
            "19700101T000000Z",
            "19700102T000000Z",
            "99991231T235959Z",
        ] {
            assert_eq!(
                dated.parse::<Moment>().map(|moment| moment.to_string()),
                Ok(dated.to_owned())
            );
        }
        for not in [
            "",
            "20261215T020000",
            "20261215T020000Z0",
            "20261215 020000Z",
            "20261215T020000z",
            "2026121/T020000Z",
            "2026121:T020000Z",
            "20261215T02000/Z",
            "20261215T02000:Z",
            "20260001T000000Z",
            "20261301T000000Z",
            "20260100T000000Z",
            "20261232T000000Z",
            "20260431T000000Z",
            "20260229T000000Z",
            "21000229T000000Z",
            "19691231T235959Z",
            "20261215T240000Z",
            "20261215T026000Z",
            "20261215T020060Z",
        ] {
            let refused = not.parse::<Moment>().expect_err(not);
            assert_eq!(
                refused.to_string(),
                "expected a moment of the calendar from 1970, YYYYMMDDTHHMMSSZ, in UTC"
            );
        }
    }

    /// Verifies: REQ-BACKUP-9. Technique: partition. Oracle: specification
    /// -- a snapshot of the backup's is [`SNAPSHOT_PREFIX`] and a moment, and nothing
    /// else is one: an operator's own name, another prefix, a moment alone.
    #[test]
    fn only_a_name_of_the_backup_s_says_a_moment() {
        assert_eq!(
            Moment::of_snapshot("atomos-20261215T020000Z").map(|moment| moment.to_string()),
            Some("20261215T020000Z".to_owned())
        );
        for not in [
            "20261215T020000Z",
            "atomos-",
            "atomos-20261215T020000",
            "atomos20261215T020000Z",
            "before-upgrade",
            "Atomos-20261215T020000Z",
            "atomos-20261215T020000Z-1",
        ] {
            assert_eq!(Moment::of_snapshot(not), None, "{not}");
        }
    }

    /// Verifies: REQ-BACKUP-9. Technique: boundary. Oracle: specification
    /// -- the Unix clock's epoch, and its seconds of the days `date -u -d
    /// @<seconds>` names.
    #[test]
    fn a_moment_is_the_second_of_the_unix_clock_its_text_names() {
        for (text, seconds) in [
            ("19700101T000000Z", 0),
            ("19700101T000001Z", 1),
            ("19700102T000000Z", 86_400),
            ("20000229T235959Z", 951_868_799),
            ("20261215T020000Z", 1_797_300_000),
            ("99991231T235959Z", 253_402_300_799),
        ] {
            let moment: Moment = text.parse().expect("a moment");
            assert_eq!(moment.seconds(), seconds, "{text}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BACKUP-9. Technique: property, differential.
        /// Oracle: jiff's civil calendar -- every second a moment can
        /// name, its text read back as written and its second of the Unix
        /// clock the one jiff counts for the same date and time in UTC.
        #[test]
        fn every_second_of_the_calendar_is_read_back_and_counted_as_jiff_counts_it(
            year in 1970_i16..=9998,
            month in 1_i8..=12,
            day in 1_i8..=31,
            (hour, minute, second) in (0_i8..24, 0_i8..60, 0_i8..60),
        ) {
            let Ok(date) = jiff::civil::Date::new(year, month, day) else {
                return Ok(());
            };
            let civil = date.at(hour, minute, second, 0);
            let text = format!(
                "{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z"
            );
            let moment: Moment = text.parse().expect("a date jiff has is a moment");
            prop_assert_eq!(moment.to_string(), text.clone());
            prop_assert_eq!(Moment::of_snapshot(&format!("{SNAPSHOT_PREFIX}{text}")), Some(moment.clone()));
            let counted = jiff::tz::TimeZone::UTC
                .to_timestamp(civil)
                .expect("a moment of jiff's range")
                .as_second();
            prop_assert_eq!(moment.seconds(), counted);
        }
    }
}
