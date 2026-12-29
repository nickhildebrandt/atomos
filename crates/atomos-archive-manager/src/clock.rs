// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The person's clock: the engine's [`Clock`] in the local time zone, as
//! GLib knows it, for the times a ZIP archive keeps in MS-DOS's local form.

use atomos_archive_manager_model::time::{Civil, Clock};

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

/// How the list writes a time: the locale's date and time.
#[must_use]
pub fn written(unix: i64) -> String {
    glib::DateTime::from_unix_local(unix)
        .and_then(|time| time.format("%x %X"))
        .map_or_default(Into::into)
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
        assert_ne!(written(1_709_294_400), "");
    }
}
