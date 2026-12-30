// SPDX-License-Identifier: GPL-3.0-or-later

//! The person's clock: the engine's [`Clock`] in the local time zone, as
//! GLib knows it, for the times a ZIP archive keeps in MS-DOS's local form.

use atomos_archive_manager_model::time::{Civil, Clock};
use atomos_desktop_kit::calendar;
use atomos_time_notation::age::Detail;

/// The local time zone, read by GLib from `TZ` and `/etc/localtime`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Local;

impl Clock for Local {
    fn unix(&self, civil: &Civil) -> Option<i64> {
        glib::DateTime::new(
            &glib::TimeZone::local(),
            i32::from(civil.year),
            i32::from(civil.month),
            i32::from(civil.day),
            i32::from(civil.hour),
            i32::from(civil.minute),
            f64::from(civil.second),
        )
        .ok()
        .map(|time| time.to_unix())
    }

    fn civil(&self, unix: i64) -> Option<Civil> {
        let time = glib::DateTime::from_unix_local(unix).ok()?;
        Some(Civil {
            year: u16::try_from(time.year()).ok()?,
            month: u8::try_from(time.month()).ok()?,
            day: u8::try_from(time.day_of_month()).ok()?,
            hour: u8::try_from(time.hour()).ok()?,
            minute: u8::try_from(time.minute()).ok()?,
            second: u8::try_from(time.second()).ok()?,
        })
    }
}

/// How the list and the properties write a time: by the desktop's one
/// scheme of ages with the time of day (`atomos_time_notation::age`,
/// roadmap M22.352), in the machine's zone, on the 24-hour clock
/// (`calendar::TWELVE_HOURS_BY_DEFAULT`) --
/// "14:30", "Yesterday, 14:30", "Monday, 14:30", "May 25, 14:30",
/// "May 25 2012, 14:30" --, where the port wrote GLib's `%x %X`; empty for
/// a moment that is no instant.
#[must_use]
pub fn written(unix: i64) -> String {
    jiff::Timestamp::from_second(unix).map_or_default(|then| {
        calendar::aged(
            then,
            jiff::Timestamp::now(),
            &jiff::tz::TimeZone::system(),
            Detail::Time,
            calendar::TWELVE_HOURS_BY_DEFAULT,
        )
    })
}

#[cfg(test)]
mod tests {
    use atomos_archive_manager_model::time::{Civil, Clock};

    use super::{Local, written};

    #[test]
    fn a_local_time_is_the_zone_s_and_is_written() {
        let civil = Civil {
            year: 2024,
            month: 3,
            day: 1,
            hour: 12,
            minute: 0,
            second: 0,
        };
        let expected = glib::DateTime::new(&glib::TimeZone::local(), 2024, 3, 1, 12, 0, 0.0)
            .map(|time| time.to_unix())
            .ok();
        assert_eq!(Local.unix(&civil), expected);
        let impossible = Civil { month: 13, ..civil };
        assert_eq!(Local.unix(&impossible), None);
        // Of another year, by its date and time, in whichever zone.
        assert!(written(1_709_294_400).contains(" 2024, "));
        assert_eq!(written(i64::MAX), "");
    }
}
