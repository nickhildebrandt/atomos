// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/utils.vala`; ported to Rust as gtk-rs's subclass, its sources
//! of time the desktop's one system clock.
//!
//! The clock's subclass: its properties, its signals and its sources of
//! time.

use std::cell::{Cell, OnceCell, RefCell};
use std::sync::LazyLock;
use std::time::Duration;

use atomos_clocks_model::alarm::Identifiers;
use atomos_clocks_model::locale::Words;
use atomos_system_clock::{Period, SystemClock, Wall};
use glib::prelude::*;
use glib::subclass::Signal;
use glib::subclass::prelude::*;
use jiff::Timestamp;
use jiff::tz::TimeZone;

/// The clock's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::Clock)]
pub struct Clock {
    /// Whether times are written on the 12-hour clock: the desktop's clock
    /// format.
    #[property(get, set = Self::set_twelve_hour, explicit_notify)]
    pub(super) twelve_hour: Cell<bool>,
    /// Whether the clock ticks every second rather than every minute: while
    /// a page shows seconds.
    #[property(get, set = Self::set_seconds, explicit_notify)]
    pub(super) seconds: Cell<bool>,
    /// Where the time, the zone and the deadlines come from: the system's
    /// clock, or a test's fixed one.
    pub(super) system: RefCell<SystemClock>,
    /// The locale's words.
    pub(super) words: OnceCell<Words>,
    /// The identifiers of what is made on the clock: alarms, timers and
    /// stopwatches.
    pub(super) identifiers: OnceCell<Identifiers>,
}

impl Default for Clock {
    fn default() -> Self {
        Self {
            twelve_hour: Cell::default(),
            seconds: Cell::default(),
            // What the clock holds before its constructor gives it its
            // source: a fixed clock at the epoch, which tells nobody.
            system: RefCell::new(SystemClock::fixed(
                Timestamp::UNIX_EPOCH,
                Duration::ZERO,
                TimeZone::UTC,
                drop,
            )),
            words: OnceCell::new(),
            identifiers: OnceCell::new(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Clock {
    const NAME: &'static str = "AtomosClocksClock";
    type Type = super::Clock;
}

impl Clock {
    /// Switches the 12-hour clock on or off, and ticks so that every time
    /// shown is written anew.
    fn set_twelve_hour(&self, twelve_hour: bool) {
        if self.twelve_hour.replace(twelve_hour) != twelve_hour {
            self.obj().notify_twelve_hour();
            self.obj().emit_by_name::<()>("tick", &[]);
        }
    }

    /// Switches ticking every second on or off.
    fn set_seconds(&self, seconds: bool) {
        if self.seconds.replace(seconds) != seconds {
            self.system
                .borrow()
                .set_wall(Wall::Every(Period::showing(seconds)));
            self.obj().notify_seconds();
        }
    }
}

#[glib::derived_properties]
impl ObjectImpl for Clock {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> = LazyLock::new(|| {
            vec![
                // The minute (or the second) changed, or the time or the
                // zone was set: whatever shows the time reads it anew.
                Signal::builder("tick").build(),
                // The machine's zone changed.
                Signal::builder("zone-changed").build(),
            ]
        });
        SIGNALS.as_ref()
    }

    fn dispose(&self) {
        self.system.borrow().stop();
    }
}
