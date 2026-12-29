// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-date-utilities.c`; the dates' shape
//! written through GLib's locale formats rather than ICU.
//!
//! How a time is written in a view's column and cell, and when an earlier
//! version was kept: Files's one writer of times.
//!
//! GNOME Files writes dates through ICU's relative formatter
//! (`src/nautilus-date-utilities.c`, `date_to_str`): "Today 10:30",
//! "Yesterday", the month and day, the year where it differs. atomos links
//! no ICU; the port writes the same shape through GLib's locale formats --
//! the time alone for today, the day and month this year, the day, month
//! and year before -- and leaves the relative words to a later row
//! (roadmap M22.23).

/// The local time of `seconds` since the epoch, written as a view's column
/// shows it, relative to now; empty where GLib cannot place it.
#[must_use]
pub fn date(seconds: i64) -> String {
    let (Ok(then), Ok(now)) = (
        glib::DateTime::from_unix_local(seconds),
        glib::DateTime::now_local(),
    ) else {
        return String::new();
    };
    written(&then, &now)
}

/// `then` written relative to `now`.
#[must_use]
pub fn written(then: &glib::DateTime, now: &glib::DateTime) -> String {
    let format = if then.year() != now.year() {
        "%-e %b %Y"
    } else if then.day_of_year() != now.day_of_year() {
        "%-e %b"
    } else {
        "%R"
    };
    then.format(format).map_or_default(String::from)
}

/// The moment `seconds` of the Unix clock at which a version was kept, in
/// the local time: its weekday, day, month and year, and its time of day,
/// as the versions dialog and the banner of a version browsed say it.
#[must_use]
pub fn kept(seconds: i64) -> String {
    local(seconds, "%A, %-e %B %Y, %R")
}

/// The day of the moment `seconds` of the Unix clock in the local time,
/// named by itself: the title of a day's versions, and the day until which
/// a deleted file stays in its folder's versions.
#[must_use]
pub fn kept_day(seconds: i64) -> String {
    local(seconds, "%A, %-e %B %Y")
}

/// The day before the one the moment `seconds` of the Unix clock falls on
/// in the local time, named as [`kept_day`] names a day: the last whole day
/// a version stays in its folder's versions where the backup may remove it
/// at `seconds` -- which it does at about the hour the snapshot was taken,
/// so that "at least until" the day named holds at every hour of it.
#[must_use]
pub fn day_before(seconds: i64) -> String {
    glib::DateTime::from_unix_local(seconds)
        .ok()
        .and_then(|time| time.add_days(-1).ok())
        .and_then(|time| time.format("%A, %-e %B %Y").ok())
        .map_or_default(String::from)
}

/// The time of day of the moment `seconds` of the Unix clock in the local
/// time: a version's row within its day.
#[must_use]
pub fn time_of_day(seconds: i64) -> String {
    local(seconds, "%R")
}

/// The moment `seconds` of the Unix clock in the local time as a copy of
/// an earlier version is named by it: `2026-12-15 02-00`, in digits in
/// every language and without a colon, which the file systems of other
/// systems and sticks refuse in a name -- as GNOME's screenshots and the
/// Camera name theirs (`atomos_camera_model::naming`).
#[must_use]
pub fn stamp(seconds: i64) -> String {
    local(seconds, "%Y-%m-%d %H-%M")
}

/// The local time of `seconds` of the Unix clock in GLib's `format`; empty
/// where GLib cannot place it.
fn local(seconds: i64, format: &str) -> String {
    glib::DateTime::from_unix_local(seconds)
        .ok()
        .and_then(|time| time.format(format).ok())
        .map_or_default(String::from)
}

#[cfg(test)]
mod tests {
    use super::{day_before, kept, kept_day, local, stamp, time_of_day};

    /// A time GLib cannot place is said as nothing.
    #[test]
    fn a_time_glib_cannot_place_is_said_as_nothing() {
        assert_eq!(local(i64::MAX, "%R"), "");
        for written in [kept, kept_day, time_of_day, stamp, day_before] {
            assert_eq!(written(i64::MAX), "");
            assert_ne!(written(0), "");
        }
    }

    /// The day before a moment is the calendar day before its own, in the
    /// local time: at noon of a December day, a day of the clock earlier.
    #[test]
    fn the_day_before_a_moment_is_the_day_before_its_own() {
        // 25 December 2025, 12:00 UTC.
        let noon = 1_766_664_000;
        assert_eq!(day_before(noon), kept_day(noon - 86_400));
        assert_ne!(day_before(noon), kept_day(noon));
    }
}
