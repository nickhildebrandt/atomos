// SPDX-License-Identifier: GPL-3.0-or-later

//! The top bar's clock: the time in the machine's zone, written in the
//! format the desktop's settings choose (gnome-desktop's `GnomeWallClock`,
//! which gnome-shell's `DateMenuButton` shows), changed on the minute -- on
//! the second where it shows seconds -- and at once where the time or the
//! zone is set (the rulebook, R21.1).
//!
//! A test makes a fixed clock and sets it ([`WallClock::fixed`],
//! [`WallClock::set_time`]), so that a reference picture shows the same
//! time on every run.

mod imp;
mod system;

use atomos_desktop_kit::translation;
use atomos_shell_model::clock::{self, Format};
use glib::subclass::prelude::*;
use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;

use crate::messages::DOMAIN;

pub use system::Error;

glib::wrapper! {
    /// The top bar's clock.
    pub struct WallClock(ObjectSubclass<imp::WallClock>);
}

impl Default for WallClock {
    /// What a template holds before its owner sets one.
    fn default() -> Self {
        glib::Object::new()
    }
}

impl WallClock {
    /// The system's clock, in `format`: the wall clock watched by a timer,
    /// the zone by its file, read off the main thread -- until it is, the
    /// clock is in UTC.
    ///
    /// # Errors
    ///
    /// [`Error::Timer`] where the kernel refuses the timer.
    pub fn system(format: Format) -> Result<Self, Error> {
        let clock: Self = glib::Object::new();
        clock.imp().format.set(format);
        let watch = system::Watch::start(&clock)?;
        let _ = clock.imp().source.set(imp::Source::System(watch));
        clock.tick();
        system::reread_zone(&clock);
        Ok(clock)
    }

    /// A clock that stands at `wall` in `zone`, in `format`.
    #[must_use]
    pub fn fixed(wall: Timestamp, zone: TimeZone, format: Format) -> Self {
        let clock: Self = glib::Object::new();
        clock.imp().format.set(format);
        clock.imp().zone.replace(zone);
        let _ = clock
            .imp()
            .source
            .set(imp::Source::Fixed(std::cell::Cell::new(wall)));
        clock.tick();
        clock
    }

    /// Moves a fixed clock to `wall`; a system clock keeps the system's
    /// time.
    pub fn set_time(&self, wall: Timestamp) {
        if let Some(imp::Source::Fixed(fixed)) = self.imp().source.get() {
            fixed.set(wall);
            self.tick();
        }
    }

    /// The clock's source of time.
    fn imp_source(&self) -> Option<&imp::Source> {
        self.imp().source.get()
    }

    /// The instant now.
    #[must_use]
    pub fn timestamp(&self) -> Timestamp {
        match self.imp().source.get() {
            Some(imp::Source::Fixed(fixed)) => fixed.get(),
            _ => Timestamp::now(),
        }
    }

    /// The machine's zone.
    #[must_use]
    pub fn zone(&self) -> TimeZone {
        self.imp().zone.borrow().clone()
    }

    /// Today's date in the machine's zone.
    #[must_use]
    pub fn date(&self) -> Date {
        self.timestamp().to_zoned_datetime(self.zone()).date()
    }

    /// The format shown.
    #[must_use]
    pub fn format(&self) -> Format {
        self.imp().format.get()
    }

    /// Shows `format` from now on, the timer set to its period.
    pub fn set_format(&self, format: Format) {
        self.imp().format.set(format);
        if let Some(imp::Source::System(watch)) = self.imp().source.get() {
            watch.arm(format.period(), &mut atomos_journal::Process);
        }
        self.tick();
    }

    /// Keeps `settings`, whose handler moves the clock, while it lives.
    pub fn keep_settings(&self, settings: gio::Settings) {
        self.imp().settings.replace(Some(settings));
    }

    /// The machine's zone from now on.
    pub fn set_zone(&self, zone: TimeZone) {
        self.imp().zone.replace(zone);
        self.tick();
    }

    /// The time written again, and today's date; each notified where it
    /// changed.
    pub(crate) fn tick(&self) {
        let imp = self.imp();
        let message = imp.format.get().message();
        let translated = translation::message(DOMAIN, &message);
        let text = local(self.timestamp(), &self.zone())
            .and_then(|now| now.format(&clock::prepared(&translated)).ok())
            .map_or_default(|formatted| clock::finished(&formatted));
        if imp.text.replace(text.clone()) != text {
            self.notify_text();
        }
        let today = self.date().to_string();
        if imp.today.replace(today.clone()) != today {
            self.notify_today();
        }
    }
}

/// `instant` in `zone` as GLib's date and time, which formats in the
/// locale's words; none where GLib's range ends before it.
#[must_use]
pub fn local(instant: Timestamp, zone: &TimeZone) -> Option<glib::DateTime> {
    let offset = zone.to_offset(instant).seconds();
    let glib_zone = glib::TimeZone::from_offset(offset);
    glib::DateTime::from_unix_utc(instant.as_second())
        .ok()?
        .to_timezone(&glib_zone)
        .ok()
}

/// The time format of `org.gnome.desktop.interface`, as `settings` hold it;
/// gnome-desktop's defaults without them: the 24-hour clock with the date.
#[must_use]
pub fn format_of(settings: Option<&gio::Settings>) -> Format {
    use gio::prelude::*;
    settings.map_or(
        Format {
            date: true,
            ..Format::default()
        },
        |settings| Format {
            twelve_hours: settings.string("clock-format") == "12h",
            weekday: settings.boolean("clock-show-weekday"),
            date: settings.boolean("clock-show-date"),
            seconds: settings.boolean("clock-show-seconds"),
        },
    )
}
