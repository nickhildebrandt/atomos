// SPDX-License-Identifier: GPL-3.0-or-later

//! The wall clock's subclass.

use std::cell::{Cell, OnceCell, RefCell};

use atomos_shell_model::clock::Format;
use glib::prelude::*;
use glib::subclass::prelude::*;
use jiff::Timestamp;
use jiff::tz::TimeZone;

/// Where the clock's time comes from.
#[derive(Debug)]
pub(crate) enum Source {
    /// The system's wall clock and zone, watched.
    System(super::system::Watch),
    /// A time a test sets.
    Fixed(Cell<Timestamp>),
}

/// The wall clock's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::WallClock)]
pub struct WallClock {
    /// The time as the top bar shows it.
    #[property(get)]
    pub(super) text: RefCell<String>,
    /// Today's date, `YYYY-MM-DD`: notified when the day changes.
    #[property(get)]
    pub(super) today: RefCell<String>,
    /// What the clock shows: the desktop's settings.
    pub(super) format: Cell<Format>,
    /// Where the time comes from.
    pub(super) source: OnceCell<Source>,
    /// The machine's zone.
    pub(super) zone: RefCell<TimeZone>,
    /// The desktop's settings it follows, kept while it lives.
    pub(super) settings: RefCell<Option<gio::Settings>>,
}

impl Default for WallClock {
    fn default() -> Self {
        Self {
            text: RefCell::default(),
            today: RefCell::default(),
            format: Cell::default(),
            source: OnceCell::new(),
            zone: RefCell::new(TimeZone::UTC),
            settings: RefCell::default(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for WallClock {
    const NAME: &'static str = "AtomosShellWallClock";
    type Type = super::WallClock;
}

#[glib::derived_properties]
impl ObjectImpl for WallClock {}
