// SPDX-License-Identifier: Apache-2.0

//! When a machine may be started again: its maintenance windows (M9.63;
//! fleet-management-complete §4.2.1, the owner's fleet question 5 of
//! 2026-12-18).
//!
//! A machine that takes updates and has no desktop writes `maintenance:`,
//! a choice (decision 0100, Q-518): `any`, where it may restart the moment
//! a version is written, or its windows, each a set of days and the hours
//! between two clock times in the civil time of the machine's zone --
//! `weekdays 02:00-04:00`, `sat 22:00-02:00, sun 10:00-12:00`. This crate is
//! its one spelling, read and written ([`Maintenance`]'s `FromStr` and
//! `Display`, one way of writing each, so that what is written reads back
//! as itself), and its one arithmetic: the first moment at or after a given
//! one that lies in a window ([`Maintenance::opening`]).
//!
//! ## The windows in civil time
//!
//! A window is said in the clock the machine's site keeps, so it follows
//! the zone's daylight-saving changes. Each day the window's days name
//! opens one occurrence of it, from the instant the zone's clock first
//! shows the opening time that day to the instant it first shows the
//! closing time -- on the next day where the closing time is not later than
//! the opening one, so that a window across midnight is one interval.
//! "First shows" settles both kinds of change, each taken once:
//!
//! - **a gap** (the clocks jump forward): a time the clocks skip is first
//!   shown, or passed, at the jump itself, so an occurrence opening in the
//!   gap opens there; an occurrence the jump swallows whole is the minute
//!   the clocks jump at ([`SWALLOWED`]), never lost;
//! - **a fold** (the clocks go back): a time the clocks show twice is first
//!   shown before they go back, so an occurrence runs from its first
//!   opening to its first closing, once -- what the clocks show again
//!   inside the window stays open, and where they go back to before its
//!   opening time it is closed only until they show that time again.
//!
//! ## Why it is a crate of its own
//!
//! The build reads and refuses what a project writes (`atomos-config`),
//! the updater on the machine restarts by it (`atomos-update`), and the
//! presence tracker's expected availability is to use the same spelling
//! (fleet-management §3.2, M17.18): §5 lets the build side and the target
//! side reach no crate of the other, so the spelling and its arithmetic are
//! a leaf both reach (§5d rule 28), as decision 0099 made the hardware's. It
//! depends on nothing of this project; it reads no clock, and no file but
//! the tz database a zone is asked of.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fmt;
use std::str::FromStr;

use jiff::Timestamp;
use jiff::civil::{Date, DateTime, Time, Weekday};
use jiff::tz::{AmbiguousOffset, Offset, TimeZone};

/// What a maintenance is: the words a refusal names.
pub const EXPECTED: &str = "`any`, or windows separated by \", \", each days and two clock times \
                            -- `weekdays 02:00-04:00`, `sat 22:00-02:00`; days are daily, \
                            weekdays, weekends, a day (mon to sun) or a range of days (fri-mon)";

/// How long an occurrence of a window the clocks jump over whole is open:
/// the minute they jump at, so that the window is taken once that day,
/// never lost.
pub const SWALLOWED: i64 = 60;

/// When a machine may be started again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Maintenance {
    /// At any moment: the moment a version is written.
    Any,
    /// In its windows alone: one at least.
    Windows(Vec<Window>),
}

/// One window: the days it opens on and the clock times between which it
/// is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    /// The days an occurrence opens on.
    pub days: Days,
    /// The clock time it opens at.
    pub opens: Clock,
    /// The clock time it closes at: on the next day where it is not later
    /// than [`Window::opens`].
    pub closes: Clock,
}

/// The days a window opens on, each spelled one way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Days {
    /// Every day: `daily`.
    Daily,
    /// Monday to Friday: `weekdays`.
    Weekdays,
    /// Saturday and Sunday: `weekends`.
    Weekends,
    /// From the first to the second, each named once and in their week's
    /// order around its end -- `fri-mon` is Friday to Monday: `mon` for one
    /// day, `tue-thu` for several. A range that is one of the three words
    /// above is spelled as that word.
    Range(Weekday, Weekday),
}

/// A clock time of a day, to the minute: `00:00` to `23:59`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Clock {
    /// The hour, 0 to 23.
    hour: u8,
    /// The minute, 0 to 59.
    minute: u8,
}

impl Clock {
    /// The clock time `hour`:`minute`, where it is one.
    #[must_use]
    pub fn new(hour: u8, minute: u8) -> Option<Self> {
        (hour < 24 && minute < 60).then_some(Self { hour, minute })
    }

    /// Its hour.
    #[must_use]
    pub fn hour(self) -> u8 {
        self.hour
    }

    /// Its minute.
    #[must_use]
    pub fn minute(self) -> u8 {
        self.minute
    }

    /// The civil time it is.
    fn time(self) -> Time {
        Time::constant(
            i8::try_from(self.hour).unwrap_or_default(),
            i8::try_from(self.minute).unwrap_or_default(),
            0,
            0,
        )
    }
}

impl fmt::Display for Clock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:02}:{:02}", self.hour, self.minute)
    }
}

/// The days of the week by their words, Monday first.
const DAYS: [(&str, Weekday); 7] = [
    ("mon", Weekday::Monday),
    ("tue", Weekday::Tuesday),
    ("wed", Weekday::Wednesday),
    ("thu", Weekday::Thursday),
    ("fri", Weekday::Friday),
    ("sat", Weekday::Saturday),
    ("sun", Weekday::Sunday),
];

/// The word of `day`.
fn word(day: Weekday) -> &'static str {
    DAYS.iter()
        .find(|(_, named)| *named == day)
        .map_or("mon", |(word, _)| word)
}

impl Days {
    /// Whether an occurrence opens on `day`.
    #[must_use]
    pub fn contains(self, day: Weekday) -> bool {
        let (first, last) = self.bounds();
        let at = |day: Weekday| i16::from(day.to_monday_zero_offset());
        (at(day) - at(first)).rem_euclid(7) <= (at(last) - at(first)).rem_euclid(7)
    }

    /// Its first and its last day, in the week's order around its end.
    fn bounds(self) -> (Weekday, Weekday) {
        match self {
            Self::Daily => (Weekday::Monday, Weekday::Sunday),
            Self::Weekdays => (Weekday::Monday, Weekday::Friday),
            Self::Weekends => (Weekday::Saturday, Weekday::Sunday),
            Self::Range(first, last) => (first, last),
        }
    }

    /// The days `first` to `last`, spelled the one way they are: one of the
    /// three words where the range is one of them.
    fn spelled(first: Weekday, last: Weekday) -> Self {
        [Self::Daily, Self::Weekdays, Self::Weekends]
            .into_iter()
            .find(|days| days.bounds() == (first, last) || every_day(*days, first, last))
            .unwrap_or(Self::Range(first, last))
    }
}

/// Whether `days` is every day and so is the range `first` to `last`: a
/// range of seven days, which starts anywhere.
fn every_day(days: Days, first: Weekday, last: Weekday) -> bool {
    days == Days::Daily
        && (i16::from(last.to_monday_zero_offset()) + 1).rem_euclid(7)
            == i16::from(first.to_monday_zero_offset())
}

impl fmt::Display for Days {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Daily => formatter.write_str("daily"),
            Self::Weekdays => formatter.write_str("weekdays"),
            Self::Weekends => formatter.write_str("weekends"),
            Self::Range(first, last) if first == last => formatter.write_str(word(*first)),
            Self::Range(first, last) => write!(formatter, "{}-{}", word(*first), word(*last)),
        }
    }
}

impl fmt::Display for Window {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}-{}", self.days, self.opens, self.closes)
    }
}

impl fmt::Display for Maintenance {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => formatter.write_str("any"),
            Self::Windows(windows) => {
                for (index, window) in windows.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(", ")?;
                    }
                    write!(formatter, "{window}")?;
                }
                Ok(())
            }
        }
    }
}

/// Why a maintenance does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("window {window}, {written:?}, {why}")]
pub struct Malformed {
    /// The window's number, from one.
    pub window: usize,
    /// What it says.
    pub written: String,
    /// What about it.
    pub why: Why,
}

/// What about a window is not its one spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Why {
    /// No space between its days and its clock times.
    #[error("not days, a space and two clock times")]
    Unspaced,
    /// No dash between its clock times.
    #[error("not two clock times, `hh:mm-hh:mm`")]
    Undashed,
    /// A clock time out of its range or its form.
    #[error("not a clock time of two digits each, `00:00` to `23:59`")]
    Clock,
    /// Both clock times one.
    #[error("open no time, or every hour: its two clock times are one")]
    Empty,
    /// A day no name of.
    #[error("not days: daily, weekdays, weekends, a day (mon to sun) or a range (fri-mon)")]
    Days,
    /// A range of one day.
    #[error("a range of one day, which is written as the day alone")]
    OneDay,
    /// A range that has a word of its own.
    #[error("a range written as a word: daily, weekdays or weekends")]
    Word,
}

impl FromStr for Maintenance {
    type Err = Malformed;

    /// As [`Maintenance::read`].
    fn from_str(text: &str) -> Result<Self, Malformed> {
        Self::read(text)
    }
}

impl Maintenance {
    /// Read it from its one spelling: `any`, or windows separated by `, `.
    ///
    /// # Errors
    ///
    /// [`Malformed`], naming the first window not written the one way it
    /// is, and why.
    pub fn read(text: &str) -> Result<Self, Malformed> {
        if text == "any" {
            return Ok(Self::Any);
        }
        text.split(", ")
            .enumerate()
            .map(|(index, written)| {
                window(written).map_err(|why| Malformed {
                    window: index + 1,
                    written: written.to_owned(),
                    why,
                })
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Self::Windows)
    }
}

/// One window, `<days> <opens>-<closes>`, or why it is not one.
fn window(written: &str) -> Result<Window, Why> {
    let (days, hours) = written.split_once(' ').ok_or(Why::Unspaced)?;
    let (opens, closes) = hours.split_once('-').ok_or(Why::Undashed)?;
    let (opens, closes) = (clock(opens)?, clock(closes)?);
    if opens == closes {
        return Err(Why::Empty);
    }
    Ok(Window {
        days: days_of(days)?,
        opens,
        closes,
    })
}

/// A clock time, `hh:mm`, two digits each.
fn clock(written: &str) -> Result<Clock, Why> {
    let bytes = written.as_bytes();
    let digits = |pair: &[u8]| -> Option<u8> {
        pair.iter().all(u8::is_ascii_digit).then(|| {
            pair.iter()
                .fold(0, |value, digit| value * 10 + (digit - b'0'))
        })
    };
    match bytes {
        [h1, h2, b':', m1, m2] => digits(&[*h1, *h2])
            .zip(digits(&[*m1, *m2]))
            .and_then(|(hour, minute)| Clock::new(hour, minute))
            .ok_or(Why::Clock),
        _ => Err(Why::Clock),
    }
}

/// The days a window opens on, each spelled the one way it is.
fn days_of(written: &str) -> Result<Days, Why> {
    let named = |word: &str| {
        DAYS.iter()
            .find(|(named, _)| *named == word)
            .map(|(_, day)| *day)
            .ok_or(Why::Days)
    };
    match written {
        "daily" => Ok(Days::Daily),
        "weekdays" => Ok(Days::Weekdays),
        "weekends" => Ok(Days::Weekends),
        _ => {
            let (first, last) = if let Some((first, last)) = written.split_once('-') {
                let (first, last) = (named(first)?, named(last)?);
                if first == last {
                    return Err(Why::OneDay);
                }
                (first, last)
            } else {
                let day = named(written)?;
                (day, day)
            };
            match Days::spelled(first, last) {
                Days::Range(..) => Ok(Days::Range(first, last)),
                _ => Err(Why::Word),
            }
        }
    }
}

impl<'de> serde::Deserialize<'de> for Maintenance {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// The text of a `maintenance`.
        struct Text;

        impl serde::de::Visitor<'_> for Text {
            type Value = Maintenance;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(EXPECTED)
            }

            fn visit_str<E: serde::de::Error>(self, written: &str) -> Result<Maintenance, E> {
                written.parse().map_err(|malformed: Malformed| {
                    E::custom(format!(
                        "expected {EXPECTED}; {}",
                        atomos_error::said(&malformed)
                    ))
                })
            }
        }

        deserializer.deserialize_str(Text)
    }
}

impl Maintenance {
    /// The first moment at or after `after`, to the second, that lies in a
    /// window, in the civil time of `zone`: `after` itself where it already
    /// does, or for [`Maintenance::Any`].
    #[must_use]
    pub fn opening(&self, after: Timestamp, zone: &TimeZone) -> Timestamp {
        let Self::Windows(windows) = self else {
            return after;
        };
        let today = zone.to_datetime(after).date();
        // An occurrence that opened yesterday may still be open; each window
        // opens within a week of today, so eight days hold every first one.
        let mut first: Option<Timestamp> = None;
        for window in windows {
            let mut day = today.yesterday().unwrap_or(today);
            for _ in 0..9 {
                if let Some(&(opens, _)) = window
                    .occurrence(day, zone)
                    .iter()
                    .find(|(_, closes)| *closes > after)
                {
                    let moment = opens.max(after);
                    first = Some(first.map_or(moment, |earlier| earlier.min(moment)));
                    break;
                }
                day = day.tomorrow().unwrap_or(day);
            }
        }
        first.unwrap_or(after)
    }
}

impl Window {
    /// Its occurrence opening on `day`, as the spans it is open in, in
    /// order: from the instant `zone`'s clock first shows its opening time
    /// to the instant it first shows its closing time, but where the clocks
    /// go back to before the opening time meanwhile, until they show it
    /// again ([`SWALLOWED`] where a jump of the clocks swallows it whole);
    /// none where it does not open on that day.
    #[must_use]
    pub fn occurrence(&self, day: Date, zone: &TimeZone) -> Vec<(Timestamp, Timestamp)> {
        self.spans(day, zone).unwrap_or_default()
    }

    /// [`Window::occurrence`], none where a moment is past the range of
    /// time.
    fn spans(self, day: Date, zone: &TimeZone) -> Option<Vec<(Timestamp, Timestamp)>> {
        if !self.days.contains(day.weekday()) {
            return None;
        }
        let closing_day = if self.closes > self.opens {
            day
        } else {
            day.tomorrow().ok()?
        };
        let opening = day.to_datetime(self.opens.time());
        let opens = first_shown(opening, zone)?;
        let closes = first_shown(closing_day.to_datetime(self.closes.time()), zone)?;
        if closes <= opens {
            let swallowed = opens
                .checked_add(jiff::SignedDuration::from_secs(SWALLOWED))
                .ok()?;
            return Some(vec![(opens, swallowed)]);
        }
        // Between two changes of the clocks the offset is one, and what the
        // clock shows rises: each stretch from the opening to the first
        // closing is open from where its offset shows the opening time, or
        // from its start where it shows a later one -- so that a change back
        // to before the opening time closes it until the clock shows that
        // time again. Stretches that meet are one span.
        let mut stretches = vec![(opens, zone.to_offset(opens))];
        stretches.extend(
            zone.following(opens)
                .take_while(|change| change.timestamp() < closes)
                .map(|change| (change.timestamp(), change.offset())),
        );
        let mut spans: Vec<(Timestamp, Timestamp)> = Vec::new();
        for (index, &(from, offset)) in stretches.iter().enumerate() {
            let until = stretches.get(index + 1).map_or(closes, |&(next, _)| next);
            let since = offset
                .to_timestamp(opening)
                .map_or(from, |shown| shown.max(from));
            if since >= until {
                continue;
            }
            match spans.last_mut() {
                Some(last) if last.1 == since => last.1 = until,
                _ => spans.push((since, until)),
            }
        }
        Some(spans)
    }
}

/// The first instant at which `zone`'s clock shows `civil` or a later time
/// of its day: where the clocks jump over it, the jump; where they show it
/// twice, the first time.
fn first_shown(civil: DateTime, zone: &TimeZone) -> Option<Timestamp> {
    let at = |offset: Offset| offset.to_timestamp(civil).ok();
    match zone.to_ambiguous_timestamp(civil).offset() {
        AmbiguousOffset::Unambiguous { offset } => at(offset),
        // The earlier reading of a time shown twice is under the offset
        // before the clocks go back.
        AmbiguousOffset::Fold { before, .. } => at(before),
        // Read under the offset after the jump, it is an instant before the
        // jump; the jump is the first transition after it.
        AmbiguousOffset::Gap { after, .. } => {
            let before_the_jump = at(after)?;
            zone.following(before_the_jump)
                .next()
                .map(|transition| transition.timestamp())
        }
    }
}

#[cfg(test)]
mod tests;
