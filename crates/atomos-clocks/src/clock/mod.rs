// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/utils.vala`; ported to Rust, no singleton and no
//! `GnomeWallClock`, a fixed clock for the tests.
//!
//! The clock every face reads the time from (GNOME Clocks'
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
//! [`Schedule`]: the desktop's one system clock's deadline
//! (`atomos-system-clock`, decision 0331), a `timerfd` on the time since
//! boot for the system's clock, a moment met by [`Clock::advance`] for a
//! fixed one. Dropping it cancels it (R12.3).

mod imp;

use std::time::Duration;

use atomos_clocks_model::alarm::{self, Identifiers};
use atomos_clocks_model::clock_face::Format;
use atomos_clocks_model::locale::Words;
use atomos_journal::message::clocks::{
    CLOCKS_KERNEL_CLOCK_REFUSED, CLOCKS_ZONE_CHANGED, CLOCKS_ZONE_NOT_FOLLOWED,
};
use atomos_journal::message::desktop::APP_WORK_PANICKED;
use atomos_journal::{Journal, Priority};
use atomos_system_clock::{Deadline, Error, Event, Fault, Period, SystemClock, Wall};
use glib::prelude::*;
use glib::subclass::prelude::*;
use jiff::tz::TimeZone;
use jiff::{Timestamp, ZonedDateTime};

glib::wrapper! {
    /// The clock the faces read.
    pub struct Clock(ObjectSubclass<imp::Clock>);
}

/// Why the system's clock could not be started.
#[derive(Debug, thiserror::Error)]
pub enum Unstarted {
    /// The kernel refused the wall clock's timer.
    #[error(transparent)]
    Timer(#[from] Error),
    /// The key of the identifiers of what is made on it could not be
    /// drawn.
    #[error(transparent)]
    Identifiers(#[from] alarm::Error),
}

impl Clock {
    /// The system's clock: the machine's wall clock and zone, watched.
    ///
    /// The zone is a file, read off the main thread (R12.4): the clock
    /// starts in UTC and moves to the machine's zone once it is read --
    /// before the first frame, as a rule -- and where it cannot be read, it
    /// keeps UTC and the journal says why. The move is a change of zone
    /// like any other, which reschedules every alarm in it (F6), also one
    /// kept while Clocks was closed and the machine moved. What is made on
    /// it is identified by a key drawn from the kernel's randomness.
    ///
    /// # Errors
    ///
    /// [`Unstarted::Timer`] where the kernel refuses the wall clock's
    /// timer, [`Unstarted::Identifiers`] where its randomness.
    pub fn system(words: Words) -> Result<Self, Unstarted> {
        let clock: Self = glib::Object::new();
        let _ = clock.imp().words.set(words);
        let system = SystemClock::system(TimeZone::UTC, clock.listener())?;
        let _ = clock.imp().identifiers.set(Identifiers::drawn()?);
        system.set_wall(Wall::Every(Period::Minute));
        clock.imp().system.replace(system);
        clock.reread_zone();
        Ok(clock)
    }

    /// A clock that stands at `wall` in `zone`, `boot` after the machine
    /// started, until it is moved, what is made on it identified by
    /// `identifiers`.
    #[must_use]
    pub fn fixed(
        wall: Timestamp,
        zone: TimeZone,
        boot: Duration,
        words: Words,
        identifiers: Identifiers,
    ) -> Self {
        let clock: Self = glib::Object::new();
        let _ = clock.imp().words.set(words);
        let _ = clock.imp().identifiers.set(identifiers);
        clock
            .imp()
            .system
            .replace(SystemClock::fixed(wall, boot, zone, clock.listener()));
        clock
    }

    /// What the system clock tells the clock: a tick, a setting of the time
    /// and a change of zone each make every face read the time anew, the
    /// last rescheduling every alarm too; a fault is said to the journal.
    fn listener(&self) -> impl Fn(Event) + 'static {
        let weak = self.downgrade();
        move |event| {
            let Some(clock) = weak.upgrade() else {
                return;
            };
            match event {
                Event::Wall | Event::WallSet => clock.tick(),
                Event::Zone => {
                    atomos_journal::say(
                        Priority::Info,
                        &CLOCKS_ZONE_CHANGED,
                        atomos_system_clock::zone_change_said(&clock.zone()),
                    );
                    clock.emit_by_name::<()>("zone-changed", &[]);
                    clock.tick();
                }
                Event::Fault(fault) => fault_said(&mut atomos_journal::Process, &fault),
            }
        }
    }

    /// The clock's system clock.
    fn system_clock(&self) -> SystemClock {
        self.imp().system.borrow().clone()
    }

    /// Withholds a fixed clock's time since boot while `withheld`, as a
    /// kernel that would not say it does: [`Clock::boot`] is then none. A
    /// system clock is not changed.
    pub fn withhold_boot(&self, withheld: bool) {
        self.system_clock().refuse(withheld);
    }

    /// The wall-clock instant.
    #[must_use]
    pub fn timestamp(&self) -> Timestamp {
        self.system_clock().now()
    }

    /// The time since the machine booted, sleep included; none where the
    /// kernel would not say it, which is said to the journal.
    #[must_use]
    pub fn boot(&self) -> Option<Duration> {
        self.system_clock()
            .since_boot()
            .inspect_err(|error| {
                atomos_journal::say(
                    Priority::Warning,
                    &CLOCKS_KERNEL_CLOCK_REFUSED,
                    atomos_error::said(error),
                );
            })
            .ok()
    }

    /// The machine's zone.
    #[must_use]
    pub fn zone(&self) -> TimeZone {
        self.system_clock().zone()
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

    /// A new identifier, of an alarm, a timer or a stopwatch made on the
    /// clock.
    ///
    /// # Panics
    ///
    /// On a clock neither constructor made: both give it its identifiers,
    /// so one without them is a defect of the code. An item identified by
    /// nothing would be refused by every reader of a record
    /// (`atomos_clocks_model::record`) and lost unsaid at the next read.
    #[must_use]
    pub fn new_id(&self) -> String {
        self.imp().identifiers.get().map_or_else(
            || unreachable!("Clock::system and Clock::fixed both give the clock its identifiers"),
            Identifiers::new_id,
        )
    }

    /// Moves the machine to `zone`: every time shown is in it from now on,
    /// and alarms are rescheduled in it (F6).
    pub fn set_zone(&self, zone: TimeZone) {
        self.system_clock().set_zone(zone);
    }

    /// Reads the machine's zone again, off the main thread; where it
    /// changed, the clock moves to it ([`Clock::set_zone`]). The system's
    /// clock does this whenever `/etc/localtime` changes.
    pub fn reread_zone(&self) {
        // The task goes on without its handle.
        drop(self.system_clock().reread_zone());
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
        Ok(Schedule {
            _deadline: self.system_clock().deadline(Some(at), then)?,
        })
    }

    /// Moves a fixed clock on by `by`: its wall clock and its time since
    /// boot. Every deadline met on the way is called, the earliest first,
    /// then the clock ticks. A system clock does not move.
    pub fn advance(&self, by: Duration) {
        let system = self.system_clock();
        if system.is_fixed() {
            system.pass(by);
            self.tick();
        }
    }
}

/// A deadline waiting to be met; dropped, it is cancelled.
#[derive(Debug)]
pub struct Schedule {
    /// The system clock's deadline, cancelled when it is dropped.
    _deadline: Deadline,
}

/// Says the system clock's `fault` to `journal`, as the message of what
/// failed: a timer the kernel refused, the zone not followed, or the zone's
/// reader's panic, as every app's work's.
fn fault_said(journal: &mut dyn Journal, fault: &Fault) {
    let (priority, message) = match fault {
        Fault::Arm(_) | Fault::Read(_) => (Priority::Warning, &CLOCKS_KERNEL_CLOCK_REFUSED),
        Fault::Unwatched(_) | Fault::Zone(_) => (Priority::Warning, &CLOCKS_ZONE_NOT_FOLLOWED),
        Fault::Panicked => (Priority::Error, &APP_WORK_PANICKED),
    };
    journal.say(priority, message, atomos_error::said(fault));
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_clocks_model::alarm::Identifiers;
    use atomos_clocks_model::locale::Words;
    use atomos_journal::message::clocks::{CLOCKS_KERNEL_CLOCK_REFUSED, CLOCKS_ZONE_NOT_FOLLOWED};
    use atomos_journal::message::desktop::APP_WORK_PANICKED;
    use atomos_journal::{Priority, Recording};
    use atomos_system_clock::{Event, Fault};
    use jiff::Timestamp;
    use jiff::tz::TimeZone;

    use super::{Clock, fault_said};

    /// Requirement: each fault of the system clock is said as the message
    /// of what failed, with its cause: a timer refused and the zone not
    /// followed at a warning, the zone's reader's panic as every app's
    /// work's, at an error. Technique: one fault of each kind said to a
    /// recording. Oracle: the Clocks' catalogue.
    #[test]
    fn each_fault_of_the_clock_is_said_as_the_message_of_what_failed() {
        let refused = || std::io::Error::from_raw_os_error(22);
        let unread = || "no zone".parse::<Timestamp>().expect_err("no instant");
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
                CLOCKS_KERNEL_CLOCK_REFUSED.name,
                CLOCKS_KERNEL_CLOCK_REFUSED.name,
                CLOCKS_ZONE_NOT_FOLLOWED.name,
                APP_WORK_PANICKED.name
            ]
        );
        let cause = refused().to_string();
        for entry in journal.of(&CLOCKS_KERNEL_CLOCK_REFUSED) {
            assert_eq!(entry.priority, Priority::Warning);
            assert!(entry.text.contains(&cause), "{}", entry.text);
        }
        let zone = &journal.of(&CLOCKS_ZONE_NOT_FOLLOWED)[0];
        assert_eq!(zone.priority, Priority::Warning);
        assert!(zone.text.contains(&unread().to_string()), "{}", zone.text);
        assert_eq!(journal.of(&APP_WORK_PANICKED)[0].priority, Priority::Error);
    }

    #[test]
    fn the_system_clock_s_events_tick_its_faults_are_said_and_a_gone_clock_hears_none() {
        let clock = Clock::fixed(
            Timestamp::UNIX_EPOCH,
            TimeZone::UTC,
            Duration::from_secs(5),
            Words::english(),
            Identifiers::drawn().expect("the kernel's randomness"),
        );
        let ticks = Rc::new(Cell::new(0));
        let counted = Rc::clone(&ticks);
        clock.connect_tick(move |_| counted.set(counted.get() + 1));
        let rezoned = Rc::new(Cell::new(0));
        let noted = Rc::clone(&rezoned);
        clock.connect_zone_changed(move |_| noted.set(noted.get() + 1));
        let listener = clock.listener();
        listener(Event::Fault(Fault::Panicked));
        assert_eq!(ticks.get(), 0, "a fault does not tick");
        listener(Event::WallSet);
        listener(Event::Zone);
        assert_eq!((ticks.get(), rezoned.get()), (2, 1));
        drop(clock);
        listener(Event::Wall);
    }

    #[test]
    fn a_fixed_clock_meets_its_deadline_as_it_is_advanced_and_ticks() {
        let clock = Clock::fixed(
            Timestamp::UNIX_EPOCH,
            TimeZone::UTC,
            Duration::from_secs(5),
            Words::english(),
            Identifiers::drawn().expect("the kernel's randomness"),
        );
        let met = Rc::new(Cell::new(false));
        let noted = Rc::clone(&met);
        let _schedule = clock
            .schedule(Duration::from_secs(7), Box::new(move || noted.set(true)))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let ticks = Rc::new(Cell::new(0));
        let counted = Rc::clone(&ticks);
        clock.connect_tick(move |_| counted.set(counted.get() + 1));
        clock.advance(Duration::from_secs(1));
        assert!(!met.get());
        clock.advance(Duration::from_secs(1));
        assert!(met.get());
        assert_eq!(ticks.get(), 2);
        assert_eq!(clock.timestamp().as_second(), 2);
    }

    #[test]
    fn a_fixed_clock_s_time_since_boot_is_none_while_withheld() {
        let clock = Clock::fixed(
            Timestamp::UNIX_EPOCH,
            TimeZone::UTC,
            Duration::from_secs(5),
            Words::english(),
            Identifiers::drawn().expect("the kernel's randomness"),
        );
        clock.withhold_boot(true);
        assert_eq!(clock.boot(), None);
        clock.advance(Duration::from_secs(1));
        clock.withhold_boot(false);
        assert_eq!(clock.boot(), Some(Duration::from_secs(6)));
    }

    /// What is made on a clock is identified anew each time.
    #[test]
    fn what_is_made_on_a_clock_is_identified_anew_each_time() {
        let clock = Clock::fixed(
            Timestamp::UNIX_EPOCH,
            TimeZone::UTC,
            Duration::ZERO,
            Words::english(),
            Identifiers::drawn().expect("the kernel's randomness"),
        );
        let (first, second) = (clock.new_id(), clock.new_id());
        assert_eq!(first.len(), 32);
        assert_ne!(first, second);
    }

    /// A clock neither constructor made identifies nothing: asked for an
    /// identifier, it stops at the defect rather than answer one every
    /// reader of a record refuses.
    #[test]
    #[should_panic(expected = "both give the clock its identifiers")]
    fn a_clock_no_constructor_made_identifies_nothing() {
        let _ = glib::Object::new::<Clock>().new_id();
    }
}
