// SPDX-License-Identifier: GPL-3.0-or-later

//! The clock's subclass: its properties, its signals and its sources of
//! time.

use std::cell::{Cell, OnceCell, RefCell};
use std::sync::LazyLock;
use std::time::Duration;

use atomos_clocks_model::locale::Words;
use glib::prelude::*;
use glib::subclass::Signal;
use glib::subclass::prelude::*;
use jiff::Timestamp;
use jiff::tz::TimeZone;

/// Where a clock's time comes from.
#[derive(Debug)]
pub(crate) enum Source {
    /// The system's clocks: the wall clock and the zone of the machine,
    /// and the time since it booted.
    System(super::system::Watch),
    /// A time a test sets and moves.
    Fixed {
        /// The wall-clock instant.
        wall: Cell<Timestamp>,
        /// The time since boot.
        boot: Cell<Duration>,
        /// Whether the time since boot is withheld, as a kernel that
        /// would not say it withholds it.
        withheld: Cell<bool>,
    },
}

/// A deadline of a fixed clock's, waiting to be met.
pub(crate) struct Pending {
    /// Which schedule it is, so that the schedule can take it back.
    pub(crate) identifier: u64,
    /// The time since boot it is due at.
    pub(crate) at: Duration,
    /// What it does when it is.
    pub(crate) then: Box<dyn Fn()>,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Pending")
            .field("identifier", &self.identifier)
            .field("at", &self.at)
            .finish_non_exhaustive()
    }
}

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
    /// Where the time comes from.
    pub(super) source: OnceCell<Source>,
    /// The zone the machine is in.
    pub(super) zone: RefCell<TimeZone>,
    /// The locale's words.
    pub(super) words: OnceCell<Words>,
    /// A fixed clock's deadlines, in the order they were made.
    pub(super) pending: RefCell<Vec<Pending>>,
    /// The identifier of the next deadline.
    pub(super) next_identifier: Cell<u64>,
}

impl Default for Clock {
    fn default() -> Self {
        Self {
            twelve_hour: Cell::default(),
            seconds: Cell::default(),
            source: OnceCell::new(),
            zone: RefCell::new(TimeZone::UTC),
            words: OnceCell::new(),
            pending: RefCell::default(),
            next_identifier: Cell::default(),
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
            if let Some(Source::System(watch)) = self.source.get() {
                watch.arm(seconds);
            }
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
        if let Some(Source::System(watch)) = self.source.get() {
            watch.stop();
        }
        self.pending.borrow_mut().clear();
    }
}
