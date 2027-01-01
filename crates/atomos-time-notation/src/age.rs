// SPDX-License-Identifier: Apache-2.0

//! A moment written relative to now: the one scheme of the desktop, by
//! which Files, the Sound Recorder, the Text Editor, the System Monitor and
//! the Archive Manager date what they list.
//!
//! It is the scheme gnome-shell dates its notifications by
//! (`js/misc/dateUtils.js`, `formatTime`), in its words: a moment of today
//! is its time of day; of yesterday, "Yesterday"; of the six days before,
//! its weekday; of this year, its month and day; of an earlier year, its
//! month, day and year. A moment still to come is dated, today's by its
//! time. Its two forms are gnome-shell's too: the day alone ([`Detail::Day`]),
//! what a list's column shows, and the day with its time of day
//! ([`Detail::Time`]), what a detail and a row's subtitle show. The days
//! are counted between the two moments' civil dates, in the zone both are
//! given in.

use atomos_gettext::{Message, Translation, filled};
use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;

use crate::Words;
use crate::clock::{self, Format};

/// A moment of yesterday, alone (gnome-shell's).
const YESTERDAY: Message = Message::new("Yesterday");

/// A moment of this year beyond the week, alone: its month and day
/// (gnome-shell's calendar heading, whose context names its first use).
const THIS_YEAR: Message = Message::in_context("calendar heading", "%B %-d");

/// A moment of an earlier year, alone.
const EARLIER: Message = Message::new("%B %-d %Y");

/// A moment with its time of day, by how far back it is and the person's
/// clock: 24 hours, then 12 (gnome-shell's `formatTime`).
const WITH_TIME: [[Message; 2]; 5] = [
    [
        Message::new("%H\u{2236}%M"),
        Message::new("%l\u{2236}%M %p"),
    ],
    [
        Message::new("Yesterday, %H\u{2236}%M"),
        Message::new("Yesterday, %l\u{2236}%M %p"),
    ],
    [
        Message::new("%A, %H\u{2236}%M"),
        Message::new("%A, %l\u{2236}%M %p"),
    ],
    [
        Message::new("%B %-d, %H\u{2236}%M"),
        Message::new("%B %-d, %l\u{2236}%M %p"),
    ],
    [
        Message::new("%B %-d %Y, %H\u{2236}%M"),
        Message::new("%B %-d %Y, %l\u{2236}%M %p"),
    ],
];

/// A moment a person keeps, by both its names: its date and time of day
/// in the machine's zone, then the moment as the command line names it.
pub(crate) const KEPT: Message = Message::new("%1$s (%2$s)");

/// The notes to translators of the forms with a time, one per row of
/// [`WITH_TIME`]: what the row writes, on either clock.
const WITH_TIME_NOTES: [&str; 5] = [
    "A moment of today: its time of day, \"14:30\" or \"2:30 PM\".",
    "A moment of yesterday with its time of day: \"Yesterday, 14:30\".",
    "A moment of the week before yesterday: its weekday and time of day, \"Monday, 14:30\".",
    "A moment of this year: its month, day and time of day, \"May 25, 14:30\".",
    "A moment of another year, or one a person keeps: its month, day, year and time of day, \
     \"May 25 2012, 14:30\".",
];

/// How far back a moment is, from now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Age {
    /// Today's, or a moment later today.
    Today,
    /// Yesterday's.
    Yesterday,
    /// Of the six days before yesterday.
    ThisWeek,
    /// Of this year, before the week or still to come.
    ThisYear,
    /// Of another year.
    OtherYear,
}

impl Age {
    /// How far back `then` is from `now`, both in one zone.
    #[must_use]
    pub fn of(then: DateTime, now: DateTime) -> Self {
        // A civil day is 86,400 seconds long: the days between the dates
        // are whole.
        let days = then.date().duration_until(now.date()).as_secs() / 86_400;
        match days {
            0 => Self::Today,
            1 => Self::Yesterday,
            2..=6 => Self::ThisWeek,
            _ if then.year() == now.year() => Self::ThisYear,
            _ => Self::OtherYear,
        }
    }

    /// The row of [`WITH_TIME`] that writes it.
    const fn row(self) -> usize {
        match self {
            Self::Today => 0,
            Self::Yesterday => 1,
            Self::ThisWeek => 2,
            Self::ThisYear => 3,
            Self::OtherYear => 4,
        }
    }
}

/// How much of a moment is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detail {
    /// The day alone; today's moment by its time of day.
    Day,
    /// The day and the time of day.
    Time,
}

/// `then` written relative to `now`, both civil times of one zone, on the
/// person's clock (`twelve_hours`), its messages said by `translation` in
/// `words`.
#[must_use]
pub fn written(
    then: DateTime,
    now: DateTime,
    detail: Detail,
    twelve_hours: bool,
    translation: &dyn Translation,
    words: &Words,
) -> String {
    let age = Age::of(then, now);
    let message = match (detail, age) {
        (Detail::Day, Age::Today) => {
            return clock::written(Format::time_of_day(twelve_hours), then, translation, words);
        }
        (Detail::Day, Age::Yesterday) => return translation.text(&YESTERDAY),
        (Detail::Day, Age::ThisWeek) => return words.weekday_name(then.weekday()).to_owned(),
        (Detail::Day, Age::ThisYear) => THIS_YEAR,
        (Detail::Day, Age::OtherYear) => EARLIER,
        (Detail::Time, age) => WITH_TIME[age.row()][usize::from(twelve_hours)],
    };
    clock::finished(&translation.text(&message), then, words)
}

/// `at` as a date with its time of day, whatever now is: a moment a person
/// keeps -- a version, a backup -- named by itself (gnome-shell's form of
/// an earlier year's moment).
#[must_use]
pub fn dated(
    at: DateTime,
    twelve_hours: bool,
    translation: &dyn Translation,
    words: &Words,
) -> String {
    let message = WITH_TIME[Age::OtherYear.row()][usize::from(twelve_hours)];
    clock::finished(&translation.text(&message), at, words)
}

/// `at`'s day alone, whatever now is: the day moments a person keeps fall
/// on -- a day's versions of a file -- named by itself, its month, day and
/// year, as [`dated`] names each moment.
#[must_use]
pub fn kept_day(at: DateTime, translation: &dyn Translation, words: &Words) -> String {
    clock::finished(&translation.text(&EARLIER), at, words)
}

/// `at` as a person keeps it -- a version of a file, a backup -- by both
/// its names in one text: its date and time of day in `zone` on the
/// person's clock ([`dated`]), and beside it `named`, the moment as the
/// command line names it -- the snapshot's own text, its engine's one
/// writer of the stamp (coretech-r9, R9-6) --, so that what a window shows
/// is what `atomos restore --at` takes: "December 15 2026, 03:00
/// (20261215T020000Z)".
#[must_use]
pub fn kept(
    at: Timestamp,
    named: &str,
    zone: &TimeZone,
    twelve_hours: bool,
    translation: &dyn Translation,
    words: &Words,
) -> String {
    let local = dated(
        at.to_zoned_datetime(zone.clone()).datetime(),
        twelve_hours,
        translation,
        words,
    );
    filled(&translation.text(&KEPT), &[local.as_str(), named])
}

/// Every message of the scheme, in the order a template lists them.
pub(crate) fn messages() -> Vec<Message> {
    let mut all = vec![YESTERDAY, THIS_YEAR, EARLIER];
    all.extend(WITH_TIME.into_iter().flatten());
    all.push(KEPT);
    all
}

/// The note of a message of the scheme.
pub(crate) fn note(message: &Message) -> Option<&'static str> {
    if let Some(row) = WITH_TIME.iter().position(|row| row.contains(message)) {
        return Some(WITH_TIME_NOTES[row]);
    }
    let note = if *message == YESTERDAY {
        "A moment of yesterday, where its time of day is not shown."
    } else if *message == THIS_YEAR {
        "A moment of this year before the week, where its time of day is not shown: its month \
         and day, \"May 25\"."
    } else if *message == EARLIER {
        "A moment of another year, where its time of day is not shown: its month, day and year, \
         \"May 25 2012\"."
    } else if *message == KEPT {
        "A moment a person keeps, a version of a file or a backup: %1$s is its date and time in \
         local time, %2$s its name on the command line, \"20261215T020000Z\", which is never \
         translated."
    } else {
        return None;
    };
    Some(note)
}

#[cfg(test)]
mod tests {
    use atomos_gettext::{English, Message};
    use jiff::civil::{DateTime, date};
    use proptest::prelude::*;

    use super::{Age, Detail, dated, kept, kept_day, messages, note, written};
    use crate::Words;

    /// `then` written from `now` in English, on the 24-hour clock.
    fn day(then: DateTime, now: DateTime) -> String {
        written(
            then,
            now,
            Detail::Day,
            false,
            &English,
            &Words::of(&English),
        )
    }

    /// `then` with its time from `now` in English, on the 12-hour clock.
    fn with_time(then: DateTime, now: DateTime) -> String {
        written(
            then,
            now,
            Detail::Time,
            true,
            &English,
            &Words::of(&English),
        )
    }

    #[test]
    fn the_day_s_bounds_are_midnight_a_day_a_week_and_the_year_s_end() {
        // Thursday 2 January 2025, 00:00; then the moments before it.
        let now = date(2025, 1, 2).at(0, 0, 0, 0);
        let cases = [
            (date(2025, 1, 2).at(0, 0, 0, 0), "00\u{2236}00"),
            (date(2025, 1, 1).at(23, 59, 59, 0), "Yesterday"),
            (date(2025, 1, 1).at(0, 0, 0, 0), "Yesterday"),
            (date(2024, 12, 31).at(23, 59, 0, 0), "Tuesday"),
            (date(2024, 12, 27).at(0, 0, 0, 0), "Friday"),
            (date(2024, 12, 26).at(23, 59, 0, 0), "December 26 2024"),
            (date(2025, 3, 5).at(9, 0, 0, 0), "March 5"),
            (date(2026, 1, 1).at(9, 0, 0, 0), "January 1 2026"),
        ];
        for (then, expected) in cases {
            assert_eq!(day(then, now), expected, "{then}");
        }
        // Within this year, beyond the week.
        let summer = date(2025, 7, 20).at(12, 0, 0, 0);
        assert_eq!(day(date(2025, 7, 13).at(12, 0, 0, 0), summer), "July 13");
        assert_eq!(
            day(date(2025, 7, 20).at(23, 0, 0, 0), summer),
            "23\u{2236}00"
        );
    }

    #[test]
    fn each_age_has_gnome_shell_s_form_with_its_time() {
        let now = date(2025, 7, 20).at(12, 0, 0, 0);
        let cases = [
            (date(2025, 7, 20).at(9, 5, 0, 0), "9\u{2236}05 AM"),
            (
                date(2025, 7, 19).at(14, 30, 0, 0),
                "Yesterday, 2\u{2236}30 PM",
            ),
            (date(2025, 7, 14).at(14, 30, 0, 0), "Monday, 2\u{2236}30 PM"),
            (date(2025, 5, 25).at(14, 30, 0, 0), "May 25, 2\u{2236}30 PM"),
            (
                date(2012, 5, 25).at(14, 30, 0, 0),
                "May 25 2012, 2\u{2236}30 PM",
            ),
        ];
        for (then, expected) in cases {
            assert_eq!(with_time(then, now), expected, "{then}");
        }
        let words = Words::of(&English);
        let then = date(2025, 7, 19).at(14, 30, 0, 0);
        assert_eq!(
            written(then, now, Detail::Time, false, &English, &words),
            "Yesterday, 14\u{2236}30"
        );
    }

    #[test]
    fn a_kept_moment_is_dated_by_itself() {
        let words = Words::of(&English);
        let at = date(2026, 12, 15).at(3, 0, 0, 0);
        assert_eq!(
            dated(at, false, &English, &words),
            "December 15 2026, 03\u{2236}00"
        );
        assert_eq!(
            dated(at, true, &English, &words),
            "December 15 2026, 3\u{2236}00 AM"
        );
    }

    #[test]
    fn a_kept_moment_s_day_is_named_by_itself_whatever_now_is() {
        // Requirement: a day of kept moments -- a group of a file's
        // versions -- is named by its date whole, never relative to now
        // (roadmap M22.352, Files' versions dialog). Technique: a day of
        // this year, the first of a month and an earlier year's. Oracle:
        // the scheme's own form of an earlier year's day.
        let words = Words::of(&English);
        for (at, expected) in [
            (date(2026, 12, 15).at(3, 0, 0, 0), "December 15 2026"),
            (date(2026, 1, 1).at(23, 59, 0, 0), "January 1 2026"),
            (date(1999, 7, 9).at(0, 0, 0, 0), "July 9 1999"),
        ] {
            assert_eq!(kept_day(at, &English, &words), expected, "{at}");
        }
    }

    #[test]
    fn a_kept_moment_says_its_local_time_and_its_command_line_name() {
        let words = Words::of(&English);
        let at: jiff::Timestamp = "2026-12-15T02:00:00Z"
            .parse()
            .unwrap_or(jiff::Timestamp::UNIX_EPOCH);
        let named = "20261215T020000Z";
        let berlin = jiff::tz::TimeZone::fixed(jiff::tz::offset(1));
        assert_eq!(
            kept(at, named, &berlin, false, &English, &words),
            "December 15 2026, 03\u{2236}00 (20261215T020000Z)"
        );
        assert_eq!(
            kept(at, named, &jiff::tz::TimeZone::UTC, true, &English, &words),
            "December 15 2026, 2\u{2236}00 AM (20261215T020000Z)"
        );
    }

    #[test]
    fn a_moment_of_another_era_is_of_another_year() {
        let now = date(9999, 12, 31).at(0, 0, 0, 0);
        let then = date(-9999, 1, 1).at(0, 0, 0, 0);
        assert_eq!(Age::of(then, now), Age::OtherYear);
    }

    #[test]
    fn every_message_of_the_scheme_has_its_note() {
        assert!(messages().iter().all(|message| note(message).is_some()));
        assert_eq!(note(&Message::new("Today")), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// As time goes on, a moment's age never goes from older to newer.
        #[test]
        fn an_age_never_grows_younger(
            then in 0_i64..400 * 86_400,
            first in 0_i64..800 * 86_400,
            later in 0_i64..800 * 86_400,
        ) {
            let base = date(2024, 1, 1).at(0, 0, 0, 0);
            let at = |seconds: i64| base.checked_add(jiff::SignedDuration::from_secs(seconds));
            let (first, later) = (first.min(later), first.max(later));
            prop_assume!(then <= first);
            let (Ok(then), Ok(first), Ok(later)) = (at(then), at(first), at(later)) else {
                return Err(TestCaseError::fail("in jiff's range"));
            };
            prop_assert!(Age::of(then, first) <= Age::of(then, later));
        }
    }
}
