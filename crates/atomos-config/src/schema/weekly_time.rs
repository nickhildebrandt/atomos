// SPDX-License-Identifier: Apache-2.0

//! A weekly time: the hours of a week something holds in, `monday-friday
//! 07:00-19:00`, or the reserved word `always` -- a site's `hours`, when
//! its people work (decision 0084; research `continuity-model.md` §2.2).
//!
//! ```text
//! weekly-time = "always" / window *( ", " window )
//! window      = days " " span
//! days        = day / day "-" day        ; a range runs forward, past sunday too
//! day         = "monday" / "tuesday" / "wednesday" / "thursday" / "friday"
//!             / "saturday" / "sunday"
//! span        = time "-" ( time / "24:00" )
//! time        = HH ":" MM                ; a time of day, 00:00 to 23:59
//! ```
//!
//! The shape is OpenStreetMap's `opening_hours` (`Mo-Fr 07:00-19:00, Sa
//! 08:00-12:00`, its rules joined by `, `, its `24/7` the whole week), in
//! its meaning a subset of it: day ranges and time spans, nothing of
//! holidays, months, weeks of the year or comments. The days are whole
//! English words, as every value of the language is (rules.md, S-WORD-1),
//! so OSM's own tools do not read it; what it refuses is held by its
//! tests. A span that ends before it begins runs past midnight into the
//! next day, as OSM reads `22:00-06:00`.
//!
//! **One value, one form** (S-VALUE-1), as far as a reader can hold it: a
//! window of no length, a day range of one day, windows that share a
//! minute and windows that cover the whole week -- which is `always` -- are
//! refused, each naming what to write. A week may still be cut into
//! windows more than one way (`monday-tuesday 09:00-17:00` or `monday
//! 09:00-17:00, tuesday 09:00-17:00`; `22:00-00:00` or `22:00-24:00`); what
//! is meant is the same, and the text is kept as written.

use std::cmp::Ordering;
use std::fmt;
use std::num::NonZeroU32;

use serde::de::{self, Deserialize, Deserializer, Visitor};

/// The minutes of a day.
const DAY: u32 = 24 * 60;

/// The minutes of a week.
pub const WEEK: u32 = 7 * DAY;

/// The minutes of a week, which `always` holds in.
const WHOLE_WEEK: NonZeroU32 = match NonZeroU32::new(WEEK) {
    Some(minutes) => minutes,
    None => panic!("a week has minutes"),
};

/// The days of the week, Monday first (ISO 8601).
const DAYS: [Weekday; 7] = [
    Weekday::Monday,
    Weekday::Tuesday,
    Weekday::Wednesday,
    Weekday::Thursday,
    Weekday::Friday,
    Weekday::Saturday,
    Weekday::Sunday,
];

/// A day of the week.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Weekday {
    /// Monday, the first day of the week (ISO 8601).
    Monday,
    /// Tuesday.
    Tuesday,
    /// Wednesday.
    Wednesday,
    /// Thursday.
    Thursday,
    /// Friday.
    Friday,
    /// Saturday.
    Saturday,
    /// Sunday, the last.
    Sunday,
}

impl Weekday {
    /// As a weekly time writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Monday => "monday",
            Self::Tuesday => "tuesday",
            Self::Wednesday => "wednesday",
            Self::Thursday => "thursday",
            Self::Friday => "friday",
            Self::Saturday => "saturday",
            Self::Sunday => "sunday",
        }
    }

    /// Its place in the week, Monday 0.
    fn index(self) -> u32 {
        match self {
            Self::Monday => 0,
            Self::Tuesday => 1,
            Self::Wednesday => 2,
            Self::Thursday => 3,
            Self::Friday => 4,
            Self::Saturday => 5,
            Self::Sunday => 6,
        }
    }

    /// The day `word` names.
    fn of(word: &str) -> Option<Self> {
        DAYS.into_iter().find(|day| day.word() == word)
    }
}

/// Text that is not a weekly time, and why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("expected {}; {why}", WeeklyTime::EXPECTED)]
pub struct Error {
    /// What is wrong with it.
    pub why: String,
}

/// A refusal saying `why`.
fn refused(why: impl Into<String>) -> Error {
    Error { why: why.into() }
}

/// One window: the days it holds on, and from when to when on each.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Window {
    /// Its first day.
    first: Weekday,
    /// Its last day, the first where it names one day.
    last: Weekday,
    /// When it begins, in minutes after midnight.
    begins: u32,
    /// When it ends, in minutes after midnight: up to a whole day, and
    /// earlier than `begins` where it runs into the next day.
    ends: u32,
    /// How long it holds on each of its days, in minutes: never none, as
    /// a window that begins where it ends is refused.
    length: NonZeroU32,
}

impl Window {
    /// The spans of the week it holds, each from Monday 00:00 in minutes,
    /// none across the week's end.
    fn spans(&self) -> Vec<(u32, u32)> {
        let length = self.length.get();
        let count = self.days().get();
        let mut spans = Vec::new();
        for offset in 0..count {
            let begins = ((self.first.index() + offset) % 7) * DAY + self.begins;
            let ends = begins + length;
            if ends > WEEK {
                spans.push((begins, WEEK));
                spans.push((0, ends - WEEK));
            } else {
                spans.push((begins, ends));
            }
        }
        spans
    }

    /// How many days it holds on: its first, and those after up to its
    /// last.
    fn days(&self) -> NonZeroU32 {
        NonZeroU32::MIN.saturating_add((self.last.index() + 7 - self.first.index()) % 7)
    }

    /// How many minutes of the week it holds in.
    fn minutes(&self) -> NonZeroU32 {
        self.length.saturating_mul(self.days())
    }
}

/// A weekly time: `always`, or the windows of a week something holds in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeeklyTime {
    /// The minutes of the week it holds in, as spans from Monday 00:00, in
    /// order, none touching another; none where it is `always`.
    open: Option<Vec<(u32, u32)>>,
    /// How many minutes of the week it holds in.
    minutes: NonZeroU32,
    /// As it was written.
    written: String,
}

impl WeeklyTime {
    /// What a weekly time is.
    pub const EXPECTED: &'static str = "a weekly time: `always`, or windows joined by \", \", \
                                        each days and a span -- monday-friday 07:00-19:00, \
                                        saturday 08:00-12:00";

    /// The whole week, `always`.
    #[must_use]
    pub fn always() -> Self {
        Self {
            open: None,
            minutes: WHOLE_WEEK,
            written: "always".to_owned(),
        }
    }

    /// Whether it is the whole week.
    #[must_use]
    pub fn is_always(&self) -> bool {
        self.open.is_none()
    }

    /// How many minutes of a week it holds in: all of them, [`WEEK`], where
    /// it is `always`, and fewer otherwise.
    #[must_use]
    pub fn minutes(&self) -> NonZeroU32 {
        self.minutes
    }
}

impl fmt::Display for WeeklyTime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.written)
    }
}

/// Read a weekly time from its text.
///
/// # Errors
///
/// [`Error`], saying why, where `text` is not one: a malformed window, a
/// day by another name, a time outside the day, a window of no length or
/// a range of one day, two windows that share a minute, or windows that
/// cover the whole week, which is `always`.
pub fn read(text: &str) -> Result<WeeklyTime, Error> {
    if text == "always" {
        return Ok(WeeklyTime::always());
    }
    // The first window, then each after it: a weekly time holds in one
    // window at least, so in some minutes.
    let (opening, mut tail) = next_window(text);
    let first = window(opening)?;
    let mut minutes = first.minutes();
    let mut windows = vec![(first, opening)];
    while let Some(rest) = tail {
        let (part, after) = next_window(rest);
        let read = window(part)?;
        minutes = minutes.saturating_add(read.minutes().get());
        windows.push((read, part));
        tail = after;
    }
    // Every minute a window holds, with the window that holds it, in order:
    // two that share a minute are a minute said twice. A window's own
    // spans never meet, as each lasts a day at most and begins on a day of
    // its own.
    let mut held: Vec<(u32, u32, usize)> = windows
        .iter()
        .enumerate()
        .flat_map(|(which, (window, _))| {
            window
                .spans()
                .into_iter()
                .map(move |(begins, ends)| (begins, ends, which))
        })
        .collect();
    held.sort_unstable();
    let mut open: Vec<(u32, u32)> = Vec::new();
    let mut last: Option<(u32, usize)> = None;
    for (begins, ends, which) in held {
        if let Some((until, other)) = last
            && begins < until
        {
            let (first, second) = (other.min(which), other.max(which));
            return Err(refused(format!(
                "the windows {:?} and {:?} share some minutes; say each minute once",
                windows[first].1, windows[second].1
            )));
        }
        last = Some((ends, which));
        match open.last_mut() {
            Some(previous) if previous.1 == begins => previous.1 = ends,
            _ => open.push((begins, ends)),
        }
    }
    if open == [(0, WEEK)] {
        return Err(refused(
            "the windows cover the whole week; write `always`, its one form",
        ));
    }
    // The windows share no minute, so their minutes are the week's.
    Ok(WeeklyTime {
        open: Some(open),
        minutes,
        written: text.to_owned(),
    })
}

/// The first window of `text`, and what follows its `, `.
fn next_window(text: &str) -> (&str, Option<&str>) {
    text.split_once(", ")
        .map_or((text, None), |(window, rest)| (window, Some(rest)))
}

/// One window, `days span`.
fn window(text: &str) -> Result<Window, Error> {
    let Some((days, span)) = text.split_once(' ') else {
        return Err(refused(format!(
            "{text:?} is no window: days, one space, and a span, monday-friday 07:00-19:00"
        )));
    };
    let (first, last) = if let Some((first, last)) = days.split_once('-') {
        (day(first)?, day(last)?)
    } else {
        let alone = day(days)?;
        (alone, alone)
    };
    if days.contains('-') && first == last {
        return Err(refused(format!(
            "{days:?} is a range of one day; write the day alone, {:?}",
            first.word()
        )));
    }
    let Some((begins, ends)) = span.split_once('-') else {
        return Err(refused(format!(
            "{span:?} is no span: a time, `-` and a time, 07:00-19:00"
        )));
    };
    let begins = time(begins, false)?;
    let ends = time(ends, true)?;
    // A span that ends before it begins runs past midnight.
    let length = match ends.cmp(&begins) {
        Ordering::Greater => ends - begins,
        Ordering::Less => DAY - begins + ends,
        Ordering::Equal => 0,
    };
    let Some(length) = NonZeroU32::new(length) else {
        return Err(refused(format!(
            "{span:?} begins where it ends; a whole day is 00:00-24:00"
        )));
    };
    Ok(Window {
        first,
        last,
        begins,
        ends,
        length,
    })
}

/// A day, by its whole English name.
fn day(word: &str) -> Result<Weekday, Error> {
    Weekday::of(word).ok_or_else(|| {
        refused(format!(
            "{word:?} is no day; the days are monday, tuesday, wednesday, thursday, friday, \
             saturday and sunday"
        ))
    })
}

/// A time of day in minutes after midnight, `HH:MM`; `24:00`, the day's
/// end, where it `ends` a span.
fn time(text: &str, ends: bool) -> Result<u32, Error> {
    if ends && text == "24:00" {
        return Ok(DAY);
    }
    text.parse::<super::units::TimeOfDay>()
        .map(|time| u32::from(time.hour()) * 60 + u32::from(time.minute()))
        .map_err(|_| {
            refused(format!(
                "{text:?} is no time of day: HH:MM on 24 hours{}",
                if ends {
                    ", or 24:00 for the day's end"
                } else {
                    ""
                }
            ))
        })
}

/// A weekly time is a value of its own kind: its reader refuses any text
/// that is no weekly time as it reads the file.
impl crate::schema::registry::Shaped for WeeklyTime {
    const SHAPE: crate::schema::registry::Shape =
        crate::schema::registry::Shape::Value(crate::schema::registry::Value::WeeklyTime);
}

impl<'de> Deserialize<'de> for WeeklyTime {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// What a weekly time is read from: its text.
        struct Text;

        impl Visitor<'_> for Text {
            type Value = WeeklyTime;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(WeeklyTime::EXPECTED)
            }

            fn visit_str<E: de::Error>(self, written: &str) -> Result<WeeklyTime, E> {
                read(written).map_err(|error| {
                    E::custom(format!(
                        "expected {}, and found {written:?}: {}",
                        WeeklyTime::EXPECTED,
                        error.why
                    ))
                })
            }
        }

        deserializer.deserialize_str(Text)
    }
}
