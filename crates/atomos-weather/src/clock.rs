// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/hourlyForecast.ts`; the clock format's reading ported to Rust,
//! a test's fixed time and zone beside it atomos's own.
//!
//! The time the window reads: the system's, or a test's, fixed until the
//! test moves it -- so that a picture of a forecast shows the same hours
//! every run --; the system's zone, or a test's; and the desktop's clock
//! format, which the hours are written in (`org.gnome.desktop.interface`'s
//! `clock-format`, which upstream read, `src/app/hourlyForecast.ts:141-149`).

use std::cell::Cell;
use std::rc::Rc;

use atomos_desktop_kit::settings;
use atomos_weather_model::text;
use gio::prelude::*;
use jiff::Timestamp;
use jiff::tz::TimeZone;

/// The desktop's interface settings, whose clock format every clock of the
/// desktop follows.
pub const DESKTOP_INTERFACE: atomos_namespace::ReverseDomainName =
    atomos_namespace::ReverseDomainName::standard(
        atomos_namespace::Standard::Gnome,
        "org.gnome.desktop.interface",
    );

/// The desktop's clock format key, `12h` or `24h`.
pub const CLOCK_FORMAT: &str = "clock-format";

/// The time the window reads, and the zone of the system.
#[derive(Debug, Clone, Default)]
pub struct Clock {
    /// A test's time; none for the system's.
    fixed: Option<Rc<Cell<Timestamp>>>,
    /// A test's zone; none for the system's.
    zone: Option<TimeZone>,
}

impl Clock {
    /// The system's time.
    #[must_use]
    pub fn system() -> Self {
        Self::default()
    }

    /// A time fixed at `at`, until [`Clock::set`] moves it.
    #[must_use]
    pub fn fixed(at: Timestamp) -> Self {
        Self {
            fixed: Some(Rc::new(Cell::new(at))),
            zone: None,
        }
    }

    /// The clock, its system's zone a test's: `zone`.
    #[must_use]
    pub fn in_zone(self, zone: TimeZone) -> Self {
        Self {
            zone: Some(zone),
            ..self
        }
    }

    /// The zone a test fixed; none for the system's, which is read from the
    /// system off the main thread.
    #[must_use]
    pub fn fixed_zone(&self) -> Option<TimeZone> {
        self.zone.clone()
    }

    /// The time now.
    #[must_use]
    pub fn now(&self) -> Timestamp {
        self.fixed
            .as_ref()
            .map_or_else(Timestamp::now, |fixed| fixed.get())
    }

    /// Moves a fixed time to `at`, for every copy of the clock; the
    /// system's time is not moved.
    pub fn set(&self, at: Timestamp) {
        if let Some(fixed) = &self.fixed {
            fixed.set(at);
        }
    }
}

/// The desktop's settings of its clock, where the schema is installed.
#[must_use]
pub fn desktop_interface() -> Option<gio::Settings> {
    settings::open(DESKTOP_INTERFACE).ok()
}

/// The clock format `interface` names, as the engine writes a time in:
/// the 24-hour clock without it, as GNOME's default is; the 12-hour clock
/// with the locale's words for the two halves of the day, as GLib writes
/// them (`%p`).
#[must_use]
pub fn format(interface: Option<&gio::Settings>) -> text::Clock {
    match interface.map(|settings| settings.string(CLOCK_FORMAT)) {
        Some(format) if format == "12h" => text::Clock::TwelveHour {
            am: period(1),
            pm: period(13),
        },
        _ => text::Clock::TwentyFourHour,
    }
}

/// The locale's word for the half of the day `hour` is in.
fn period(hour: i32) -> String {
    glib::DateTime::from_utc(2000, 1, 1, hour, 0, 0.0)
        .and_then(|time| time.format("%p"))
        .map_or_default(|word| word.to_string())
}

#[cfg(test)]
mod tests {
    use atomos_weather_model::text;
    use jiff::Timestamp;

    use super::{Clock, format};

    #[test]
    fn a_fixed_clock_stays_until_it_is_moved() {
        let start = Timestamp::from_second(1_766_300_000).expect("a time");
        let clock = Clock::fixed(start);
        let copy = clock.clone();
        assert_eq!(copy.now(), start);
        let later = Timestamp::from_second(1_766_303_600).expect("a time");
        clock.set(later);
        assert_eq!(copy.now(), later);
        let system = Clock::system();
        system.set(start);
        assert!(system.now() > start);
    }

    #[test]
    fn without_the_desktop_s_settings_the_clock_has_24_hours() {
        assert_eq!(format(None), text::Clock::TwentyFourHour);
    }
}
