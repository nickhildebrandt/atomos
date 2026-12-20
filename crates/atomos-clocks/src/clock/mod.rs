// SPDX-License-Identifier: GPL-3.0-or-later

//! The clock every face reads the time from (GNOME Clocks 51.0's
//! `Utils.WallClock`, `src/utils.vala`): the wall-clock time in the
//! machine's zone, the time since boot the stopwatch and the timers count,
//! the desktop's clock format, the locale's words, and a tick every minute
//! -- every second while a page shows seconds -- and whenever the time or
//! the zone is set.
//!
//! Upstream's was a singleton over `GnomeWallClock`; here the application
//! makes one and hands it to its window, and a test makes a fixed one,
//! which it moves itself ([`Clock::advance`]), so that a reference picture
//! shows the same time on every run.
//!
//! A deadline -- a timer's end, the next change of its countdown -- is a
//! [`Schedule`]: a `timerfd` on the time since boot for the system's clock,
//! a moment met by [`Clock::advance`] for a fixed one. Dropping it cancels
//! it (R12.3).

mod imp;
mod system;

use std::time::Duration;

use atomos_clocks_model::clock_face::Format;
use atomos_clocks_model::locale::Words;
use glib::prelude::*;
use glib::subclass::prelude::*;
use jiff::tz::TimeZone;
use jiff::{Timestamp, ZonedDateTime};

pub use system::Error;

glib::wrapper! {
    /// The clock the faces read.
    pub struct Clock(ObjectSubclass<imp::Clock>);
}

impl Clock {
    /// The system's clock: the machine's wall clock and zone, watched.
    ///
    /// The zone is a file, read off the main thread (R12.4): the clock
    /// starts in UTC and moves to the machine's zone once it is read --
    /// before the first frame, as a rule -- and where it cannot be read, it
    /// keeps UTC and the journal says why. The move is a change of zone
    /// like any other, which reschedules every alarm in it (F6), also one
    /// kept while Clocks was closed and the machine moved.
    ///
    /// # Errors
    ///
    /// [`Error::Timer`] where the kernel refuses the wall clock's timer.
    pub fn system(words: Words) -> Result<Self, Error> {
        let clock: Self = glib::Object::new();
        let _ = clock.imp().words.set(words);
        let watch = system::Watch::start(&clock)?;
        let _ = clock.imp().source.set(imp::Source::System(watch));
        clock.reread_zone();
        Ok(clock)
    }

    /// A clock that stands at `wall` in `zone`, `boot` after the machine
    /// started, until it is moved.
    #[must_use]
    pub fn fixed(wall: Timestamp, zone: TimeZone, boot: Duration, words: Words) -> Self {
        let clock: Self = glib::Object::new();
        clock.imp().zone.replace(zone);
        let _ = clock.imp().words.set(words);
        let _ = clock.imp().source.set(imp::Source::Fixed {
            wall: std::cell::Cell::new(wall),
            boot: std::cell::Cell::new(boot),
            withheld: std::cell::Cell::new(false),
        });
        clock
    }

    /// Withholds a fixed clock's time since boot while `withheld`, as a
    /// kernel that would not say it does: [`Clock::boot`] is then none. A
    /// system clock is not changed.
    pub fn withhold_boot(&self, withheld: bool) {
        if let Some(imp::Source::Fixed { withheld: kept, .. }) = self.imp_source() {
            kept.set(withheld);
        }
    }

    /// The clock's source of time.
    fn imp_source(&self) -> Option<&imp::Source> {
        self.imp().source.get()
    }

    /// The wall-clock instant.
    #[must_use]
    pub fn timestamp(&self) -> Timestamp {
        match self.imp_source() {
            Some(imp::Source::Fixed { wall, .. }) => wall.get(),
            _ => Timestamp::now(),
        }
    }

    /// The time since the machine booted, sleep included; none where the
    /// kernel would not say it, which is said to the journal.
    #[must_use]
    pub fn boot(&self) -> Option<Duration> {
        match self.imp_source() {
            Some(imp::Source::Fixed { boot, withheld, .. }) => {
                (!withheld.get()).then(|| boot.get())
            }
            _ => system::since_boot(),
        }
    }

    /// The machine's zone.
    #[must_use]
    pub fn zone(&self) -> TimeZone {
        self.imp().zone.borrow().clone()
    }

    /// The wall-clock time in the machine's zone.
    #[must_use]
    pub fn now(&self) -> ZonedDateTime {
        self.timestamp().to_zoned_datetime(self.zone())
    }

    /// The format times are written in.
    #[must_use]
    pub fn format(&self) -> Format {
        if self.twelve_hour() {
            Format::Twelve
        } else {
            Format::TwentyFour
        }
    }

    /// The locale's words.
    #[must_use]
    pub fn words(&self) -> Words {
        self.imp()
            .words
            .get()
            .cloned()
            .unwrap_or_else(Words::english)
    }

    /// Moves the machine to `zone`: every time shown is in it from now on,
    /// and alarms are rescheduled in it (F6).
    pub fn set_zone(&self, zone: TimeZone) {
        if *self.imp().zone.borrow() == zone {
            return;
        }
        self.imp().zone.replace(zone);
        self.emit_by_name::<()>("zone-changed", &[]);
        self.tick();
    }

    /// Reads the machine's zone again, off the main thread; where it
    /// changed, the clock moves to it ([`Clock::set_zone`]). The system's
    /// clock does this whenever `/etc/localtime` changes.
    pub fn reread_zone(&self) {
        // The task goes on without its handle.
        drop(system::reread_zone(self));
    }

    /// Says that the time moved on.
    pub(crate) fn tick(&self) {
        self.emit_by_name::<()>("tick", &[]);
    }

    /// Calls `then` every time the clock ticks.
    pub fn connect_tick<F: Fn(&Self) + 'static>(&self, then: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "tick",
            false,
            glib::closure_local!(move |clock: &Self| then(clock)),
        )
    }

    /// Calls `then` every time the machine's zone changes.
    pub fn connect_zone_changed<F: Fn(&Self) + 'static>(&self, then: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "zone-changed",
            false,
            glib::closure_local!(move |clock: &Self| then(clock)),
        )
    }

    /// Calls `then` once `at`, the time since boot, has come; the returned
    /// schedule cancels it when dropped.
    ///
    /// # Errors
    ///
    /// [`Error::Timer`] where the kernel refuses the system clock's timer.
    pub fn schedule(&self, at: Duration, then: Box<dyn Fn()>) -> Result<Schedule, Error> {
        match self.imp_source() {
            Some(imp::Source::Fixed { .. }) => {
                let imp = self.imp();
                let identifier = imp.next_identifier.get();
                imp.next_identifier.set(identifier + 1);
                imp.pending.borrow_mut().push(imp::Pending {
                    identifier,
                    at,
                    then,
                });
                Ok(Schedule {
                    _kind: Kind::Pending {
                        identifier,
                        clock: self.downgrade(),
                    },
                })
            }
            _ => Ok(Schedule {
                _kind: Kind::Watched {
                    _deadline: system::Deadline::new(at, then)?,
                },
            }),
        }
    }

    /// Moves a fixed clock on by `by`: its wall clock and its time since
    /// boot. Every deadline met on the way is called, the earliest first,
    /// then the clock ticks. A system clock does not move.
    pub fn advance(&self, by: Duration) {
        let Some(imp::Source::Fixed { wall, boot, .. }) = self.imp_source() else {
            return;
        };
        let signed = jiff::SignedDuration::try_from(by).unwrap_or(jiff::SignedDuration::MAX);
        wall.set(wall.get().saturating_add(signed).unwrap_or(wall.get()));
        boot.set(boot.get().saturating_add(by));
        let now = boot.get();
        loop {
            let due = {
                let mut pending = self.imp().pending.borrow_mut();
                let earliest = pending
                    .iter()
                    .enumerate()
                    .filter(|(_, deadline)| deadline.at <= now)
                    .min_by_key(|(_, deadline)| deadline.at)
                    .map(|(index, _)| index);
                earliest.map(|index| pending.remove(index))
            };
            match due {
                Some(deadline) => (deadline.then)(),
                None => break,
            }
        }
        self.tick();
    }

    /// Takes back a fixed clock's deadline.
    fn cancel(&self, identifier: u64) {
        self.imp()
            .pending
            .borrow_mut()
            .retain(|deadline| deadline.identifier != identifier);
    }
}

/// A deadline waiting to be met; dropped, it is cancelled.
#[derive(Debug)]
pub struct Schedule {
    /// The deadline, cancelled when it is dropped.
    _kind: Kind,
}

/// Whose deadline a schedule is.
#[derive(Debug)]
enum Kind {
    /// The system clock's: a timer the main loop watches.
    Watched {
        /// The timer, its source removed when it is dropped.
        _deadline: system::Deadline,
    },
    /// A fixed clock's: a moment it meets when it is moved.
    Pending {
        /// Which of the clock's deadlines it is.
        identifier: u64,
        /// The clock.
        clock: glib::WeakRef<Clock>,
    },
}

impl Drop for Kind {
    fn drop(&mut self) {
        if let Self::Pending { identifier, clock } = self
            && let Some(clock) = clock.upgrade()
        {
            clock.cancel(*identifier);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_clocks_model::locale::Words;
    use glib::subclass::prelude::*;
    use jiff::Timestamp;
    use jiff::tz::TimeZone;

    use super::Clock;

    #[test]
    fn a_fixed_clock_says_its_waiting_deadlines() {
        let clock = Clock::fixed(
            Timestamp::UNIX_EPOCH,
            TimeZone::UTC,
            Duration::from_secs(5),
            Words::english(),
        );
        let _schedule = clock
            .schedule(Duration::from_secs(7), Box::new(|| ()))
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        let said = format!("{:?}", clock.imp());
        assert!(
            said.contains("Pending { identifier: 0, at: 7s, .. }"),
            "{said}"
        );
    }

    #[test]
    fn a_fixed_clock_s_time_since_boot_is_none_while_withheld() {
        let clock = Clock::fixed(
            Timestamp::UNIX_EPOCH,
            TimeZone::UTC,
            Duration::from_secs(5),
            Words::english(),
        );
        clock.withhold_boot(true);
        assert_eq!(clock.boot(), None);
        clock.advance(Duration::from_secs(1));
        clock.withhold_boot(false);
        assert_eq!(clock.boot(), Some(Duration::from_secs(6)));
    }
}
