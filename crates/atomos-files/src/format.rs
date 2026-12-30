// SPDX-License-Identifier: GPL-3.0-or-later

//! How a time is written in a view's column and cell, and when an earlier
//! version was kept: Files's one writer of times.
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

use atomos_backup_moment::Moment;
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

/// The `moment` a version was kept at, as a person keeps it: its date and
/// time of day in `clock`'s zone beside its name on the command line --
/// "December 15 2026, 03:00 (20261215T020000Z)", what `atomos restore
/// --at` takes -- as the versions dialog, the banner of a version browsed
/// and the work on a version say it; empty where it is no instant.
#[must_use]
pub fn kept(moment: &Moment, clock: &SystemClock) -> String {
    Timestamp::from_second(moment.seconds()).map_or_default(|at| {
        calendar::kept(
            at,
            &moment.to_string(),
            &clock.zone(),
            calendar::TWELVE_HOURS_BY_DEFAULT,
        )
    })
}

/// The day of the moment `seconds` since the epoch in `clock`'s zone,
/// named by itself: the title of a day's versions; empty where it is no
/// instant.
#[must_use]
pub fn kept_day(seconds: i64, clock: &SystemClock) -> String {
    Timestamp::from_second(seconds).map_or_default(|at| calendar::kept_day(at, &clock.zone()))
}

/// The day before the one the moment `seconds` since the epoch falls on in
/// `clock`'s zone, named as [`kept_day`] names a day: the last whole day a
/// version stays in its folder's versions where the backup may remove it
/// at `seconds` -- which it does at about the hour the snapshot was taken,
/// so that "at least until" the day named holds at every hour of it; empty
/// where it is no instant.
#[must_use]
pub fn day_before(seconds: i64, clock: &SystemClock) -> String {
    let zone = clock.zone();
    Timestamp::from_second(seconds)
        .ok()
        .and_then(|at| at.to_zoned_datetime(zone.clone()).yesterday().ok())
        .map_or_default(|day| calendar::kept_day(day.timestamp(), &zone))
}

/// The time of day of the moment `seconds` since the epoch in `clock`'s
/// zone: a version's row within its day; empty where it is no instant.
#[must_use]
pub fn time_of_day(seconds: i64, clock: &SystemClock) -> String {
    Timestamp::from_second(seconds).map_or_default(|at| {
        calendar::time_of_day(at, &clock.zone(), calendar::TWELVE_HOURS_BY_DEFAULT)
    })
}

/// The moment `seconds` since the epoch in `clock`'s zone as a copy of an
/// earlier version is named by it: `2026-12-15 02-00`, in digits in every
/// language and without a colon, which the file systems of other systems
/// and sticks refuse in a name -- as GNOME's screenshots and the Camera
/// name theirs (`atomos_camera_model::naming`); empty where it is no
/// instant.
#[must_use]
pub fn stamp(seconds: i64, clock: &SystemClock) -> String {
    Timestamp::from_second(seconds).map_or_default(|at| {
        at.to_zoned_datetime(clock.zone())
            .strftime("%Y-%m-%d %H-%M")
            .to_string()
    })
}

#[cfg(test)]
mod tests {
    use atomos_backup_moment::Moment;
    use atomos_system_clock::SystemClock;
    use jiff::tz::TimeZone;

    use super::{date, day_before, kept, kept_day, stamp, time_of_day};

    /// A clock at the epoch in `zone` that tells no one.
    fn clock(zone: TimeZone) -> SystemClock {
        SystemClock::fixed(
            jiff::Timestamp::UNIX_EPOCH,
            std::time::Duration::ZERO,
            zone,
            drop,
        )
    }

    /// A moment that is no instant is said as nothing; the epoch by each
    /// form, in the clock's zone.
    #[test]
    fn each_form_writes_a_moment_in_the_clock_s_zone_and_no_instant_as_nothing() {
        let utc = clock(TimeZone::UTC);
        for written in [date, kept_day, day_before, time_of_day, stamp] {
            assert_eq!(written(i64::MAX, &utc), "");
        }
        let epoch: Moment = "19700101T000000Z".parse().expect("a moment");
        assert_eq!(
            kept(&epoch, &utc),
            "January 1 1970, 00\u{2236}00 (19700101T000000Z)"
        );
        assert_eq!(kept_day(0, &utc), "January 1 1970");
        assert_eq!(time_of_day(0, &utc), "00\u{2236}00");
        assert_eq!(stamp(0, &utc), "1970-01-01 00-00");
        let ahead = clock(TimeZone::fixed(jiff::tz::offset(2)));
        assert_eq!(stamp(0, &ahead), "1970-01-01 02-00");
        assert_eq!(time_of_day(0, &ahead), "02\u{2236}00");
    }

    /// The day before a moment is the calendar day before its own, in the
    /// clock's zone: at noon of a December day, a day of the clock earlier.
    #[test]
    fn the_day_before_a_moment_is_the_day_before_its_own() {
        let utc = clock(TimeZone::UTC);
        // 25 December 2025, 12:00 UTC.
        let noon = 1_766_664_000;
        assert_eq!(day_before(noon, &utc), kept_day(noon - 86_400, &utc));
        assert_eq!(day_before(noon, &utc), "December 24 2025");
    }
}
