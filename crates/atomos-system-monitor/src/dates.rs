// SPDX-License-Identifier: GPL-3.0-or-later

//! When a process started, as the Started column and the process's
//! properties write it: by the desktop's one scheme of ages with the time
//! of day (`atomos_time_notation::age`, roadmap M22.352) -- today's by its
//! time, then "Yesterday", the week's by the day's name, the year's by its
//! month and day, an older one with its year, each with its time -- on the
//! 24-hour clock (`calendar::TWELVE_HOURS_BY_DEFAULT`). Upstream wrote its own translated
//! `strftime` formats (`procman_format_date_for_display`,
//! `src/legacy/e_date.c`), its hour space-padded and its 24-hour clock
//! guessed from an empty `%p`.

use atomos_desktop_kit::calendar;
use atomos_quantity_notation::NOT_KNOWN;
use atomos_time_notation::age::Detail;
use jiff::{Timestamp, ZonedDateTime};

/// When a process that started `seconds` after the epoch did, written as
/// it is seen at `now`, in `now`'s zone; the dash where it is no instant.
#[must_use]
pub fn started(seconds: u64, now: &ZonedDateTime) -> String {
    i64::try_from(seconds)
        .ok()
        .and_then(|seconds| Timestamp::from_second(seconds).ok())
        .map_or_else(
            || NOT_KNOWN.to_owned(),
            |then| {
                calendar::aged(
                    then,
                    now.timestamp(),
                    now.time_zone(),
                    Detail::Time,
                    calendar::TWELVE_HOURS_BY_DEFAULT,
                )
            },
        )
}

#[cfg(test)]
mod tests {
    use atomos_quantity_notation::NOT_KNOWN;
    use jiff::{SignedDuration, ZonedDateTime};

    use super::started;

    /// A moment of 2026-12-21, a Monday, at 15:30 UTC.
    fn now() -> ZonedDateTime {
        "2026-12-21T15:30:00Z[UTC]"
            .parse()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    #[test]
    fn a_start_is_written_by_how_long_ago_it_was() {
        let now = now();
        let at = |days: i64| {
            let then = now.timestamp() - SignedDuration::from_hours(24 * days);
            // Every moment here is after the epoch.
            then.as_second().unsigned_abs()
        };
        assert_eq!(started(at(0), &now), "15\u{2236}30");
        assert_eq!(started(at(1), &now), "Yesterday, 15\u{2236}30");
        assert_eq!(started(at(3), &now), "Friday, 15\u{2236}30");
        assert_eq!(started(at(30), &now), "November 21, 15\u{2236}30");
        assert_eq!(started(at(400), &now), "November 16 2025, 15\u{2236}30");
        assert_eq!(started(u64::MAX, &now), NOT_KNOWN);
    }
}
