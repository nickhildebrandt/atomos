// SPDX-License-Identifier: GPL-3.0-or-later

//! How a time is written in a view's column and cell, and when a version
//! of a file was kept.
//!
//! GNOME Files 52.alpha writes dates through ICU's relative formatter
//! (`src/nautilus-date-utilities.c`, `date_to_str`): "Today 10:30",
//! "Yesterday", the month and day, the year where it differs. atomos links
//! no ICU; the port writes them by the desktop's one scheme of ages
//! (`atomos_time_notation::age`, roadmap M22.352) -- today's moment by its
//! time of day, "Yesterday", the weekday within the week, the month and day
//! this year, the year too before it -- read in the machine's zone as
//! Files's clock holds it when a folder is listed. That a window open
//! writes its dates again at once when the zone or the time changes is the
//! UI library's requirement (roadmap M22.352).

use atomos_desktop_kit::calendar;
use atomos_system_clock::SystemClock;
use atomos_time_notation::age::Detail;
use jiff::Timestamp;

/// The moment `seconds` since the epoch, written as a view's column shows
/// it, relative to `clock`'s now in its zone; empty where it is no instant.
#[must_use]
pub fn date(seconds: i64, clock: &SystemClock) -> String {
    Timestamp::from_second(seconds).map_or_default(|then| {
        calendar::aged(
            then,
            clock.now(),
            &clock.zone(),
            Detail::Day,
            calendar::TWELVE_HOURS_BY_DEFAULT,
        )
    })
}

/// The moment `seconds` since the epoch at which a version was kept, as a
/// person keeps it: its date and time of day in `clock`'s zone beside
/// `named`, its name on the command line -- "December 15 2026, 03:00
/// (20261215T020000Z)", what `atomos restore --at` takes -- as the versions
/// dialog and the banner of a version browsed say it; empty where it is no
/// instant.
#[must_use]
pub fn kept(seconds: i64, named: &str, clock: &SystemClock) -> String {
    Timestamp::from_second(seconds).map_or_default(|at| {
        calendar::kept(at, named, &clock.zone(), calendar::TWELVE_HOURS_BY_DEFAULT)
    })
}

/// The day of the moment `seconds` since the epoch in `clock`'s zone,
/// named by itself: the title of a day's versions; empty where it is no
/// instant.
#[must_use]
pub fn kept_day(seconds: i64, clock: &SystemClock) -> String {
    Timestamp::from_second(seconds).map_or_default(|at| calendar::kept_day(at, &clock.zone()))
}

/// The time of day of the moment `seconds` since the epoch in `clock`'s
/// zone: a version's row within its day; empty where it is no instant.
#[must_use]
pub fn time_of_day(seconds: i64, clock: &SystemClock) -> String {
    Timestamp::from_second(seconds).map_or_default(|at| {
        calendar::time_of_day(at, &clock.zone(), calendar::TWELVE_HOURS_BY_DEFAULT)
    })
}
