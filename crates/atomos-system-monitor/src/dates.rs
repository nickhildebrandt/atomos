// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/legacy/e_date.c`; ported to Rust, the formats filled
//! by GLib's `g_date_time_format`.
//!
//! When a process started, as the Started column and the process's
//! properties write it (upstream's `procman_format_date_for_display`,
//! `src/legacy/e_date.c`): today's and yesterday's by the time alone, the
//! week's by the day's name, the year's by its day and month, an older one
//! by its date -- each in the person's language through upstream's
//! translated `strftime` formats, filled by GLib's `g_date_time_format`.
//!
//! As upstream's `e_utf8_strftime_fix_am_pm`, a locale that writes no
//! "AM" or "PM" (`%p` empty: most of Europe) has the hour of the 24-hour
//! clock (`%H`) in place of the 12-hour clock's (`%l`), and no `%p`.

use atomos_gettext::Message;
use atomos_quantity_notation::NOT_KNOWN;

use crate::messages;

/// The time of a process that started today, `strftime`'s format.
pub const TODAY: Message = Message::new("Today %l\u{2236}%M %p");
/// Of one that started yesterday.
pub const YESTERDAY: Message = Message::new("Yesterday %l\u{2236}%M %p");
/// Of one that started in the six days before.
pub const THIS_WEEK: Message = Message::new("%a %l\u{2236}%M %p");
/// Of one that started earlier this year.
pub const THIS_YEAR: Message = Message::new("%b %d %l\u{2236}%M %p");
/// Of one that started in an earlier year.
pub const EARLIER: Message = Message::new("%b %d %Y");

/// Every message of this module.
#[must_use]
pub fn all() -> Vec<Message> {
    vec![TODAY, YESTERDAY, THIS_WEEK, THIS_YEAR, EARLIER]
}

/// When a process that started `seconds` after the epoch did, written as
/// it is seen at `now`, in `now`'s time zone; the dash where GLib cannot
/// make a date of it.
#[must_use]
pub fn started(seconds: u64, now: &glib::DateTime) -> String {
    let then = i64::try_from(seconds)
        .ok()
        .and_then(|seconds| glib::DateTime::from_unix_utc(seconds).ok())
        .and_then(|then| then.to_timezone(&now.timezone()).ok());
    let Some(then) = then else {
        return NOT_KNOWN.to_owned();
    };
    let day = |date: &glib::DateTime| date.ymd();
    let back = (0..7).find(|back| {
        now.add_days(-back)
            .is_ok_and(|past| day(&past) == day(&then))
    });
    let format = match back {
        Some(0) => TODAY,
        Some(1) => YESTERDAY,
        Some(_) => THIS_WEEK,
        None if then.year() == now.year() => THIS_YEAR,
        None => EARLIER,
    };
    let meridiem = then
        .format("%p")
        .map_or_else(|_| String::new(), String::from);
    let written = clock(&messages::translated(format), &meridiem);
    // A translation whose format GLib cannot read shows nothing.
    then.format(&written)
        .map_or_else(|_| String::new(), String::from)
}

/// `format` with the 24-hour clock where the locale writes no AM or PM,
/// its `meridiem` empty.
fn clock(format: &str, meridiem: &str) -> String {
    if meridiem.is_empty() {
        format
            .replace("%l", "%H")
            .replace(" %p", "")
            .replace("%p", "")
    } else {
        format.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use atomos_quantity_notation::NOT_KNOWN;

    use super::{EARLIER, THIS_WEEK, THIS_YEAR, TODAY, YESTERDAY, all, clock, started};

    /// A moment of 2026-12-21, a Monday, at 15:30 UTC.
    fn now() -> glib::DateTime {
        glib::DateTime::from_utc(2026, 12, 21, 15, 30, 0.0)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The seconds since the epoch of `date`.
    fn seconds(date: &glib::DateTime) -> u64 {
        u64::try_from(date.to_unix())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    #[test]
    fn a_start_is_written_by_how_long_ago_it_was() {
        let now = now();
        let at = |days: i32| {
            seconds(
                &now.add_days(-days)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            )
        };
        assert_eq!(started(at(0), &now), "Today \u{2007}3\u{2236}30 PM");
        assert_eq!(started(at(1), &now), "Yesterday \u{2007}3\u{2236}30 PM");
        assert_eq!(started(at(3), &now), "Fri \u{2007}3\u{2236}30 PM");
        assert_eq!(started(at(30), &now), "Nov 21 \u{2007}3\u{2236}30 PM");
        assert_eq!(started(at(400), &now), "Nov 16 2025");
        assert_eq!(started(u64::MAX, &now), NOT_KNOWN);
        assert_eq!(all(), [TODAY, YESTERDAY, THIS_WEEK, THIS_YEAR, EARLIER]);
    }

    #[test]
    fn a_locale_without_am_or_pm_has_the_24_hour_clock() {
        assert_eq!(clock("Today %l:%M %p", ""), "Today %H:%M");
        assert_eq!(clock("%p %l:%M", ""), " %H:%M");
        assert_eq!(clock("Today %l:%M %p", "PM"), "Today %l:%M %p");
    }
}
