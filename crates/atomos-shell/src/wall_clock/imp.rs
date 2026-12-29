// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The wall clock's subclass.

use std::cell::{Cell, RefCell};
use std::time::Duration;

use atomos_shell_model::clock::Format;
use atomos_system_clock::SystemClock;
use glib::prelude::*;
use glib::subclass::prelude::*;
use jiff::Timestamp;
use jiff::tz::TimeZone;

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
    /// Where the time and the zone come from: the system's clock, or a
    /// test's fixed one.
    pub(super) system: RefCell<SystemClock>,
    /// The desktop's settings it follows, kept while it lives.
    pub(super) settings: RefCell<Option<gio::Settings>>,
}

impl Default for WallClock {
    fn default() -> Self {
        Self {
            text: RefCell::default(),
            today: RefCell::default(),
            format: Cell::default(),
            // What a clock holds before its constructor gives it its
            // source, and a template's clock before its owner sets one: a
            // fixed clock at the epoch, which tells nobody.
            system: RefCell::new(SystemClock::fixed(
                Timestamp::UNIX_EPOCH,
                Duration::ZERO,
                TimeZone::UTC,
                drop,
            )),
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
