// SPDX-License-Identifier: GPL-3.0-or-later

//! The timer item's subclass.

use std::cell::{Cell, OnceCell, RefCell};
use std::sync::LazyLock;

use atomos_clocks_model::timer::Timer;
use glib::prelude::*;
use glib::subclass::Signal;
use glib::subclass::prelude::*;

use crate::bell::Bell;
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
    /// The identifier that tells it from the other timers of this run.
    #[property(get)]
    pub(super) identifier: RefCell<String>,
    /// Its title, possibly empty.
    #[property(get, set = Self::set_name)]
    pub(super) name: RefCell<String>,
    /// What remains, as its row writes it.
    #[property(get)]
    pub(super) countdown: RefCell<String>,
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
    /// Its bell, which rings once when it ends.
    pub(super) bell: Bell,
}

impl Default for TimerItem {
    fn default() -> Self {
        Self {
            timer: RefCell::new(Timer::new(1, String::new())),
            clock: OnceCell::new(),
            identifier: RefCell::default(),
            name: RefCell::default(),
            countdown: RefCell::default(),
            running: Cell::default(),
            paused: Cell::default(),
            stopped: Cell::new(true),
            visible: Cell::default(),
            end: RefCell::default(),
            change: RefCell::default(),
            bell: Bell::new(),
        }
    }
}

impl TimerItem {
    /// Retitles the timer, from its row's entry.
    fn set_name(&self, name: String) {
        if *self.name.borrow() == name {
            return;
        }
        self.timer.borrow_mut().name.clone_from(&name);
        self.name.replace(name);
        let item = self.obj();
        item.notify_name();
        item.emit_by_name::<()>("changed", &[]);
    }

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
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> = LazyLock::new(|| {
            vec![
                // The timer ended and rings.
                Signal::builder("ring").build(),
                // Its title changed, and is to be kept.
                Signal::builder("changed").build(),
            ]
        });
        SIGNALS.as_ref()
    }

    fn dispose(&self) {
        self.end.take();
        self.change.take();
        self.bell.stop();
    }
}
