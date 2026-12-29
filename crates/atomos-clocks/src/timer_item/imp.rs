// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/timer-item.vala`; ported to Rust as gtk-rs's subclass, the
//! state machine the model's.
//!
//! The timer item's subclass.

use std::cell::{Cell, OnceCell, RefCell};

use atomos_clocks_model::timer::Timer;
use glib::prelude::*;
use glib::subclass::prelude::*;

use crate::alarm_service::AlarmService;
use crate::clock::{Clock, Schedule};

/// The timer item's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::TimerItem)]
pub struct TimerItem {
    /// The timer.
    pub(super) timer: RefCell<Timer>,
    /// The clock it counts by.
    #[property(get, set, construct_only)]
    pub(super) clock: OnceCell<Clock>,
    /// The identifier that tells it from every other timer.
    #[property(get)]
    pub(super) identifier: RefCell<String>,
    /// Its title, possibly empty.
    #[property(get)]
    pub(super) name: RefCell<String>,
    /// Its colour's word, empty for none ([`atomos_palette::Accent`]).
    #[property(get)]
    pub(super) colour: RefCell<String>,
    /// Whether it is selected, while its face selects.
    #[property(get, set)]
    pub(super) selected: Cell<bool>,
    /// What remains, as its row writes it.
    #[property(get)]
    pub(super) countdown: RefCell<String>,
    /// Its whole duration, as its row writes it under the countdown.
    #[property(get)]
    pub(super) duration_label: RefCell<String>,
    /// Whether it counts down.
    #[property(get)]
    pub(super) running: Cell<bool>,
    /// Whether it is paused part way.
    #[property(get)]
    pub(super) paused: Cell<bool>,
    /// Whether it is stopped, set to its whole duration.
    #[property(get)]
    pub(super) stopped: Cell<bool>,
    /// Whether its countdown is shown, so that it is redrawn every second.
    #[property(get, set = Self::set_visible)]
    pub(super) visible: Cell<bool>,
    /// The wake-up at its end, while it runs.
    pub(super) end: RefCell<Option<Schedule>>,
    /// The wake-up at the next change of its countdown, while it runs and
    /// is shown.
    pub(super) change: RefCell<Option<Schedule>>,
    /// The service it is the service's timer of, which every change is
    /// asked of.
    pub(super) service: RefCell<Option<AlarmService>>,
}

impl Default for TimerItem {
    fn default() -> Self {
        Self {
            // What the item holds before its constructor gives it its
            // timer: one of no identifier, which tells nobody.
            timer: RefCell::new(Timer::new(String::new(), 1, String::new())),
            clock: OnceCell::new(),
            identifier: RefCell::default(),
            name: RefCell::default(),
            colour: RefCell::default(),
            selected: Cell::default(),
            countdown: RefCell::default(),
            duration_label: RefCell::default(),
            running: Cell::default(),
            paused: Cell::default(),
            stopped: Cell::new(true),
            visible: Cell::default(),
            end: RefCell::default(),
            change: RefCell::default(),
            service: RefCell::default(),
        }
    }
}

impl TimerItem {
    /// Shows or hides its countdown, from its row.
    fn set_visible(&self, visible: bool) {
        if self.visible.replace(visible) != visible {
            let item = self.obj();
            item.notify_visible();
            item.refresh();
            item.wake();
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for TimerItem {
    const NAME: &'static str = "AtomosClocksTimerItem";
    type Type = super::TimerItem;
}

#[glib::derived_properties]
impl ObjectImpl for TimerItem {
    fn dispose(&self) {
        self.end.take();
        self.change.take();
    }
}
