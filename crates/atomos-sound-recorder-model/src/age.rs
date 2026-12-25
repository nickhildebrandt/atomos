// SPDX-License-Identifier: GPL-3.0-or-later

//! How long ago a recording was made, as its row says it (upstream's
//! `displayDateTime`, `src/utils.ts`): the time of day for today, then
//! "Yesterday", days, "Last week", weeks, "Last month", months, "Last
//! year" and years, with upstream's bounds -- a week of 7 days, a month of
//! 30, a year of 365, and the switches at 2, 7, 14, 28, 60, 360 and 730
//! days.
//!
//! Upstream counted the days in spans of 24 hours, so that a recording of
//! 23:00 yesterday read as made today, at 23:00, until 23:00 today (the
//! port's D5). Here an age is counted in calendar days of the person's
//! time zone: the days between the recording's date and today's, the
//! difference of their [`day_number`]s, which the program reads off its
//! clock.
//!
//! The time of day is the locale's (`%X`), which the program formats; the
//! rest is a [`Text`] the program translates.

use atomos_gettext::Message;

use crate::text::Text;

/// One to two days ago.
pub(crate) const YESTERDAY: Message = Message::new("Yesterday");
/// Two to seven days ago, `%d` the days.
pub const DAYS: Message = Message::counted("%d day ago", "%d days ago");
/// Seven to fourteen days ago.
pub(crate) const LAST_WEEK: Message = Message::new("Last week");
/// Two to four weeks ago, `%d` the weeks.
pub const WEEKS: Message = Message::counted("%d week ago", "%d weeks ago");
/// Four weeks to two months ago.
pub(crate) const LAST_MONTH: Message = Message::new("Last month");
/// Two to twelve months ago, `%d` the months.
pub const MONTHS: Message = Message::counted("%d month ago", "%d months ago");
/// Twelve months to two years ago.
pub(crate) const LAST_YEAR: Message = Message::new("Last year");
/// Two years ago and more, `%d` the years.
pub const YEARS: Message = Message::counted("%d year ago", "%d years ago");

/// How long ago something was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Age {
    /// Today, or a day to come: shown as the time of day.
    Today,
    /// The day before today.
    Yesterday,
    /// Two to six days.
    Days(u64),
    /// Seven to fourteen days.
    LastWeek,
    /// Fourteen to 28 days, the whole weeks.
    Weeks(u64),
    /// 28 to 60 days.
    LastMonth,
    /// 60 to 360 days, the whole months of 30 days.
    Months(u64),
    /// 360 to 730 days.
    LastYear,
    /// 730 days and more, the whole years of 365 days.
    Years(u64),
}

impl Age {
    /// The age of something made `days` calendar days before today:
    /// negative where its date is after today's, a clock set back.
    #[must_use]
    pub fn of(days: i64) -> Self {
        // Every branch below 1 is today, the future included; above it the
        // count is positive, and its size is the count.
        let whole = |span: i64| days.unsigned_abs() / span.unsigned_abs();
        match days {
            days if days < 1 => Self::Today,
            1 => Self::Yesterday,
            days if days < 7 => Self::Days(whole(1)),
            days if days < 14 => Self::LastWeek,
            days if days < 28 => Self::Weeks(whole(7)),
            days if days < 60 => Self::LastMonth,
            days if days < 360 => Self::Months(whole(30)),
            days if days < 730 => Self::LastYear,
            _ => Self::Years(whole(365)),
        }
    }

    /// The age's message; none for [`Age::Today`], which a row shows as
    /// the time of day, as GNOME Sound Recorder 43.beta did (its main
    /// branch's fallback, "Less than a day ago", where no time of day can
    /// be written, is not ported: 41 of its 63 catalogues lack it).
    #[must_use]
    pub fn text(self) -> Option<Text> {
        Some(match self {
            Self::Today => return None,
            Self::Yesterday => Text::of(YESTERDAY),
            Self::Days(days) => Text::counting(DAYS, days),
            Self::LastWeek => Text::of(LAST_WEEK),
            Self::Weeks(weeks) => Text::counting(WEEKS, weeks),
            Self::LastMonth => Text::of(LAST_MONTH),
            Self::Months(months) => Text::counting(MONTHS, months),
            Self::LastYear => Text::of(LAST_YEAR),
            Self::Years(years) => Text::counting(YEARS, years),
        })
    }
}

/// The number of the proleptic Gregorian date `year`-`month`-`day`
/// counted in days from 1970-01-01, which is day 0: two dates' numbers
/// differ by the calendar days between them, whatever a day's length in
/// hours (Howard Hinnant's `days_from_civil`, "chrono-Compatible Low-Level
/// Date Algorithms", 2013). `month` is 1 to 12 and `day` 1 to 31.
#[must_use]
pub fn day_number(year: i32, month: u32, day: u32) -> i64 {
    // The year counted from March, so that the leap day ends it.
    let year = i64::from(year) - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let from_march = i64::from(if month > 2 { month - 3 } else { month + 9 });
    let of_year = (153 * from_march + 2) / 5 + i64::from(day) - 1;
    let of_cycle = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    era * 146_097 + of_cycle - 719_468
}

/// Every message an age is said in.
#[must_use]
pub fn messages() -> Vec<Message> {
    vec![
        YESTERDAY, DAYS, LAST_WEEK, WEEKS, LAST_MONTH, MONTHS, LAST_YEAR, YEARS,
    ]
}
