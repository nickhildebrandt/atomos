// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-date-utilities.c`; the dates' shape
//! written through GLib's locale formats rather than ICU.
//!
//! How a time is written in a view's column and cell.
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
