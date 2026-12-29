// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/world-item.vala`; ported to Rust as one function of the
//! instant and the zones, the sun `atomos-places`'.
//!
//! What a world clock shows: `World.Item`'s time, day, offset and sun of
//! `src/world-item.vala:157-228` and `:383-411`.
//!
//! Upstream ticked every clock each minute, made a new `GWeather.Info` for
//! each to ask the sun (F4), and told the day by the day of the year with a
//! guess at the turn of the year. Here a reading is one function of the
//! instant, the place's zone and the local one: the time there, whether its
//! date is the local date's, the offset in words, and the light
//! ([`atomos_places::sun`]).

use atomos_places::Place;
use atomos_places::sun::{self, SunState};
use jiff::Timestamp;
use jiff::civil::{Date, Time};
use jiff::tz::TimeZone;

use crate::difference::time_difference;
use crate::text::{TOMORROW, Text, YESTERDAY};

/// The local zone's offset from UTC minus the place's, in seconds, at an
/// instant: positive for a place behind.
#[must_use]
pub fn offset(local: &TimeZone, there: &TimeZone, at: Timestamp) -> i64 {
    i64::from(local.to_offset(at).seconds()) - i64::from(there.to_offset(at).seconds())
}

/// The word for a place's date against the local one: "Tomorrow" for a
/// date after it, "Yesterday" for one before, nothing for the same date.
/// The two may be two days apart (UTC-12 against UTC+14), which upstream
/// called tomorrow and yesterday too.
#[must_use]
pub fn day_label(here: Date, there: Date) -> Option<Text> {
    match there.cmp(&here) {
        std::cmp::Ordering::Greater => Some(Text::of(TOMORROW)),
        std::cmp::Ordering::Less => Some(Text::of(YESTERDAY)),
        std::cmp::Ordering::Equal => None,
    }
}

/// A world clock at an instant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    /// The wall-clock time there.
    pub time: Time,
    /// Its date against the local date ([`day_label`]).
    pub day: Option<Text>,
    /// Its offset from the local clock in words.
    pub difference: Text,
    /// The light there.
    pub sun: SunState,
}

/// A place's clock at `now`: `there` is the place's zone, read once by the
/// program ([`Place::time_zone`]), `local` the local one, `radix` the
/// locale's.
#[must_use]
pub fn read(
    place: &Place,
    there: &TimeZone,
    local: &TimeZone,
    now: Timestamp,
    radix: char,
) -> Reading {
    let there_now = now.to_zoned_datetime(there.clone());
    let here_now = now.to_zoned_datetime(local.clone());
    Reading {
        time: there_now.time(),
        day: day_label(here_now.date(), there_now.date()),
        difference: time_difference(offset(local, there, now), radix),
        sun: sun::state(now, place.coordinates),
    }
}

#[cfg(test)]
mod tests {
    use atomos_places::sun::SunState;
    use atomos_places::{Coordinates, Kind, Name, Place};
    use jiff::Timestamp;
    use jiff::civil::{date, time};
    use jiff::tz::{TimeZone, offset};

    use super::{day_label, offset as difference, read};

    #[test]
    fn the_day_is_told_by_the_dates() {
        let today = date(2026, 12, 31);
        let label = |there| day_label(today, there).map(|text| text.to_string());
        assert_eq!(label(date(2027, 1, 1)).as_deref(), Some("Tomorrow"));
        assert_eq!(label(date(2026, 12, 30)).as_deref(), Some("Yesterday"));
        assert_eq!(label(today), None);
    }

    #[test]
    fn a_reading_has_the_time_day_offset_and_sun() {
        let place = Place {
            identifier: "NZ/Auckland",
            kind: Kind::City,
            name: Name {
                english: "Auckland",
                context: None,
            },
            state: None,
            country: None,
            country_code: None,
            zone: "Pacific/Auckland",
            coordinates: Some(Coordinates {
                latitude: -36.85,
                longitude: 174.76,
            }),
        };
        let there = TimeZone::fixed(offset(13));
        let local = TimeZone::fixed(offset(1));
        let now: Timestamp = "2026-12-18T12:00:00Z"
            .parse()
            .unwrap_or(Timestamp::UNIX_EPOCH);
        assert_eq!(difference(&local, &there, now), -12 * 3600);
        let reading = read(&place, &there, &local, now, '.');
        assert_eq!(reading.time, time(1, 0, 0, 0));
        assert_eq!(
            reading.day.map(|text| text.to_string()).as_deref(),
            Some("Tomorrow")
        );
        assert_eq!(reading.difference.to_string(), "12 hours ahead");
        assert_eq!(reading.sun, SunState::Night);
    }
}
