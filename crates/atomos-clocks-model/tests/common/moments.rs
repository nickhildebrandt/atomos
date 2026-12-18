// SPDX-License-Identifier: GPL-3.0-or-later

//! Moments and zones as the tests write them: an instant in RFC 3339, a
//! zone of the system's tz database by its name, a wall-clock time in a
//! zone, a moment since boot.

use std::time::Duration;

use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp, ZonedDateTime};

/// An instant from its RFC 3339 text.
pub(crate) fn instant(text: &str) -> Timestamp {
    text.parse()
        .unwrap_or_else(|error| panic!("{text}: {}", atomos_journal::said(&error)))
}

/// A zone of the system's tz database.
pub(crate) fn zone(name: &str) -> TimeZone {
    TimeZone::get(name).unwrap_or_else(|error| panic!("{name}: {}", atomos_journal::said(&error)))
}

/// A wall-clock time (`2026-03-29T01:30`) in a zone, a time in a gap or a
/// fold resolved as `Compatible`.
pub(crate) fn local(zone_name: &str, wall: &str) -> ZonedDateTime {
    let datetime: DateTime = wall
        .parse()
        .unwrap_or_else(|error| panic!("{wall}: {}", atomos_journal::said(&error)));
    zone(zone_name)
        .to_ambiguous_zoned_datetime(datetime)
        .compatible()
        .unwrap_or_else(|error| panic!("{wall} in {zone_name}: {}", atomos_journal::said(&error)))
}

/// A moment since boot, in milliseconds.
pub(crate) fn boot(milliseconds: u64) -> Duration {
    Duration::from_millis(milliseconds)
}

/// A span of seconds, signed.
pub(crate) fn span(seconds: i64) -> SignedDuration {
    SignedDuration::from_secs(seconds)
}
