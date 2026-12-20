// SPDX-License-Identifier: GPL-3.0-or-later

//! How long ago a recording was made, as its row says it (upstream's
//! `displayDateTime`, `src/utils.ts`): the time of day under a day, then
//! "Yesterday", days, "Last week", weeks, "Last month", months, "Last
//! year" and years, with upstream's bounds -- a week of 7 days, a month of
//! 30, a year of 365, and the switches at 2, 7, 14, 28, 60, 360 and 730
//! days.
//!
//! The time of day is the locale's (`%X`), which the program formats; the
//! rest is a [`Text`] the program translates.

use atomos_gettext::Message;

use crate::text::Text;

/// A day in microseconds, GLib's unit of a time span.
pub const DAY: i64 = 86_400_000_000;

/// One to two days ago.
pub const YESTERDAY: Message = Message::new("Yesterday");
/// Two to seven days ago, `%d` the days.
pub const DAYS: Message = Message::counted("%d day ago", "%d days ago");
/// Seven to fourteen days ago.
pub const LAST_WEEK: Message = Message::new("Last week");
/// Two to four weeks ago, `%d` the weeks.
pub const WEEKS: Message = Message::counted("%d week ago", "%d weeks ago");
/// Four weeks to two months ago.
pub const LAST_MONTH: Message = Message::new("Last month");
/// Two to twelve months ago, `%d` the months.
pub const MONTHS: Message = Message::counted("%d month ago", "%d months ago");
/// Twelve months to two years ago.
pub const LAST_YEAR: Message = Message::new("Last year");
/// Two years ago and more, `%d` the years.
pub const YEARS: Message = Message::counted("%d year ago", "%d years ago");

/// How long ago something was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Age {
    /// Under a day, or in the future: shown as the time of day.
    Today,
    /// One to two days.
    Yesterday,
    /// Two to seven days, the whole days.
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
    /// The age of something made `microseconds` before now: negative where
    /// its time is after now, a clock set back.
    #[must_use]
    pub fn of(microseconds: i64) -> Self {
        // Every branch below `DAY` is under a day, the future included;
        // above it the difference is positive, and its size is the count.
        let whole = |span: i64| microseconds.unsigned_abs() / span.unsigned_abs();
        match microseconds {
            span if span < DAY => Self::Today,
            span if span < 2 * DAY => Self::Yesterday,
            span if span < 7 * DAY => Self::Days(whole(DAY)),
            span if span < 14 * DAY => Self::LastWeek,
            span if span < 28 * DAY => Self::Weeks(whole(7 * DAY)),
            span if span < 60 * DAY => Self::LastMonth,
            span if span < 360 * DAY => Self::Months(whole(30 * DAY)),
            span if span < 730 * DAY => Self::LastYear,
            _ => Self::Years(whole(365 * DAY)),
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

/// Every message an age is said in.
#[must_use]
pub fn messages() -> Vec<Message> {
    vec![
        YESTERDAY, DAYS, LAST_WEEK, WEEKS, LAST_MONTH, MONTHS, LAST_YEAR, YEARS,
    ]
}
