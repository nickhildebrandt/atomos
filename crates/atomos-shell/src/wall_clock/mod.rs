// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-desktop`: `libgnome-desktop/gnome-wall-clock.c`; ported to Rust, woken by the
//! desktop's one system clock.
//!
//! The top bar's clock: the time in the machine's zone, written in the
//! format the desktop's settings choose (gnome-desktop's `GnomeWallClock`,
//! which gnome-shell's `DateMenuButton` shows), changed on the minute -- on
//! the second where it shows seconds -- and at once where the time or the
//! zone is set (the rulebook, R21.1): the desktop's one system clock
//! (`atomos-system-clock`, decision 0331), which the Clocks and the alarm
//! service watch the machine by too.
//!
//! A test makes a fixed clock and sets it ([`WallClock::fixed`],
//! [`WallClock::set_time`]), so that a reference picture shows the same
//! time on every run.

mod imp;

use std::time::Duration;

use atomos_desktop_kit::translation;
use atomos_journal::message::shell::{SHELL_CLOCK_TIMER_FAILED, SHELL_ZONE_NOT_FOLLOWED};
use atomos_journal::{Journal, Priority};
use atomos_shell_model::clock::{self, Format};
use atomos_system_clock::{Event, Fault, Period, SystemClock, Wall};
use glib::prelude::*;
use glib::subclass::prelude::*;
use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;

use crate::messages::DOMAIN;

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
    /// [`atomos_system_clock::Error::Timer`] where the kernel refuses the
    /// timer.
    pub fn system(format: Format) -> Result<Self, atomos_system_clock::Error> {
        let clock: Self = glib::Object::new();
        clock.imp().format.set(format);
        let system = SystemClock::system(TimeZone::UTC, clock.listener())?;
        drop(system.reread_zone());
        clock.held(system);
        Ok(clock)
    }

    /// A clock that stands at `wall` in `zone`, in `format`.
    #[must_use]
    pub fn fixed(wall: Timestamp, zone: TimeZone, format: Format) -> Self {
        let clock: Self = glib::Object::new();
        clock.imp().format.set(format);
        clock.held(SystemClock::fixed(
            wall,
            Duration::ZERO,
            zone,
            clock.listener(),
        ));
        clock
    }

    /// What the clock's system clock tells it: every change of the time or
    /// the zone writes the time again, and a fault is said to the journal;
    /// once the clock is gone, nothing is.
    fn listener(&self) -> impl Fn(Event) + 'static {
        let weak = self.downgrade();
        move |event| {
            let Some(clock) = weak.upgrade() else {
                return;
            };
            match event {
                Event::Fault(fault) => fault_said(&mut atomos_journal::Process, &fault),
                Event::Wall | Event::WallSet | Event::Zone => clock.tick(),
            }
        }
    }

    /// Takes `system` as the clock's source of time, ticking on the
    /// format's period, and writes the time.
    fn held(&self, system: SystemClock) {
        system.set_wall(Wall::Every(Period::showing(self.format().seconds)));
        self.imp().system.replace(system);
        self.tick();
    }

    /// The clock's source of time.
    fn system_clock(&self) -> SystemClock {
        self.imp().system.borrow().clone()
    }

    /// Moves a fixed clock to `wall`, as a setting of the time; a system
    /// clock keeps the system's time.
    pub fn set_time(&self, wall: Timestamp) {
        self.system_clock().set(wall);
    }

    /// The instant now.
    #[must_use]
    pub fn timestamp(&self) -> Timestamp {
        self.system_clock().now()
    }

    /// The machine's zone.
    #[must_use]
    pub fn zone(&self) -> TimeZone {
        self.system_clock().zone()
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
        self.system_clock()
            .set_wall(Wall::Every(Period::showing(format.seconds)));
        self.tick();
    }

    /// Keeps `settings`, whose handler moves the clock, while it lives.
    pub fn keep_settings(&self, settings: gio::Settings) {
        self.imp().settings.replace(Some(settings));
    }

    /// The machine's zone from now on, until the zone's file says another.
    pub fn set_zone(&self, zone: TimeZone) {
        self.system_clock().set_zone(zone);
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

/// Says the system clock's `fault` to `journal`, as the message of what
/// failed: a timer the kernel refused, the zone not followed, or the zone's
/// reader's panic, as every app's work's.
fn fault_said(journal: &mut dyn Journal, fault: &Fault) {
    let message = match fault {
        Fault::Arm(_) | Fault::Read(_) => &SHELL_CLOCK_TIMER_FAILED,
        Fault::Unwatched(_) | Fault::Zone(_) => &SHELL_ZONE_NOT_FOLLOWED,
        Fault::Panicked => {
            atomos_journal::desktop::work_panicked(
                journal,
                atomos_desktop_kit::journal::said(fault),
            );
            return;
        }
    };
    journal.say(
        Priority::Warning,
        message,
        atomos_desktop_kit::journal::said(fault),
    );
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use atomos_journal::message::desktop::APP_WORK_PANICKED;
    use atomos_journal::message::shell::{SHELL_CLOCK_TIMER_FAILED, SHELL_ZONE_NOT_FOLLOWED};
    use atomos_journal::{Priority, Recording};
    use atomos_shell_model::clock::Format;
    use atomos_system_clock::{Event, Fault};
    use glib::prelude::*;
    use glib::subclass::prelude::*;
    use jiff::Timestamp;
    use jiff::tz::TimeZone;

    use super::{WallClock, fault_said};

    #[test]
    fn the_system_clock_s_events_write_the_time_its_faults_are_said_and_a_gone_clock_hears_none() {
        let clock = WallClock::fixed(Timestamp::UNIX_EPOCH, TimeZone::UTC, Format::default());
        let written = Rc::new(Cell::new(0));
        let counted = Rc::clone(&written);
        clock.connect_notify_local(Some("text"), move |_, _| counted.set(counted.get() + 1));
        let listener = clock.listener();
        let minutes = clock.text();
        // A format the clock has not written yet: only a tick writes it.
        clock.imp().format.set(Format {
            seconds: true,
            ..Format::default()
        });
        listener(Event::Fault(Fault::Panicked));
        assert_eq!(written.get(), 0, "a fault writes nothing");
        listener(Event::Wall);
        assert_eq!(written.get(), 1);
        assert!(
            clock.text().len() > minutes.len() && clock.text().starts_with(&minutes),
            "{minutes} then {}",
            clock.text()
        );
        drop(clock);
        listener(Event::Wall);
    }

    /// Requirement: each fault of the system clock is said as the message
    /// of what failed, with its cause: a timer refused at a warning, the
    /// zone not followed at a warning, the zone's reader's panic as every
    /// app's work's, at an error. Technique: one fault of each kind said to
    /// a recording. Oracle: the shell's catalogue.
    #[test]
    fn each_fault_of_the_clock_is_said_as_the_message_of_what_failed() {
        let refused = || std::io::Error::from_raw_os_error(22);
        let unread = || {
            "no zone"
                .parse::<jiff::Timestamp>()
                .expect_err("no instant")
        };
        let mut journal = Recording::default();
        for fault in [
            Fault::Arm(refused()),
            Fault::Read(refused()),
            Fault::Zone(unread()),
            Fault::Panicked,
        ] {
            fault_said(&mut journal, &fault);
        }
        assert_eq!(
            journal.said(),
            [
                SHELL_CLOCK_TIMER_FAILED.id,
                SHELL_CLOCK_TIMER_FAILED.id,
                SHELL_ZONE_NOT_FOLLOWED.id,
                APP_WORK_PANICKED.id
            ]
        );
        let cause = refused().to_string();
        for entry in journal.of(&SHELL_CLOCK_TIMER_FAILED) {
            assert_eq!(entry.priority, Priority::Warning);
            assert!(entry.text.contains(&cause), "{}", entry.text);
        }
        let zone = &journal.of(&SHELL_ZONE_NOT_FOLLOWED)[0];
        assert_eq!(zone.priority, Priority::Warning);
        let cause = unread().to_string();
        assert!(zone.text.contains(&cause), "{}", zone.text);
        assert_eq!(journal.of(&APP_WORK_PANICKED)[0].priority, Priority::Error);
    }
}
