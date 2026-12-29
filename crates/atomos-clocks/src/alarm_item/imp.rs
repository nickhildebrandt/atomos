// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/alarm-item.vala`; ported to Rust as gtk-rs's subclass, the
//! state machine the model's.
//!
//! The alarm item's subclass.

use std::cell::{Cell, OnceCell, RefCell};
use std::sync::LazyLock;

use atomos_clocks_model::alarm::Alarm;
use glib::prelude::*;
use glib::subclass::Signal;
use glib::subclass::prelude::*;

use crate::alarm_service::AlarmService;
use crate::clock::Clock;

/// The alarm item's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::AlarmItem)]
pub struct AlarmItem {
    /// The alarm.
    pub(super) alarm: RefCell<Alarm>,
    /// The clock it is set and rung by.
    #[property(get, set, construct_only)]
    pub(super) clock: OnceCell<Clock>,
    /// Its identifier.
    #[property(get)]
    pub(super) identifier: RefCell<String>,
    /// Its name, possibly empty.
    #[property(get)]
    pub(super) name: RefCell<String>,
    /// The minute of the day it rings at, the list's order.
    #[property(get)]
    pub(super) minutes: Cell<u32>,
    /// Its time, in the desktop's clock format.
    #[property(get)]
    pub(super) time_label: RefCell<String>,
    /// The days it repeats on; empty for an alarm that rings once.
    #[property(get)]
    pub(super) days_label: RefCell<String>,
    /// Whether it repeats.
    #[property(get)]
    pub(super) repeating: Cell<bool>,
    /// The title its row shows: its name, snoozed or missed; "Alarm"
    /// where it has none of them.
    #[property(get)]
    pub(super) title: RefCell<String>,
    /// Whether it is on.
    #[property(get, set = Self::set_active)]
    pub(super) active: Cell<bool>,
    /// Whether it rings now.
    #[property(get)]
    pub(super) ringing: Cell<bool>,
    /// Whether it is snoozed.
    #[property(get)]
    pub(super) snoozing: Cell<bool>,
    /// Whether it rang unanswered.
    #[property(get)]
    pub(super) missed: Cell<bool>,
    /// Its colour's word, empty for none ([`atomos_palette::Accent`]).
    #[property(get)]
    pub(super) colour: RefCell<String>,
    /// Whether it is selected, while its face selects.
    #[property(get, set)]
    pub(super) selected: Cell<bool>,
    /// The service it is the service's alarm of, which every change is
    /// asked of.
    pub(super) service: RefCell<Option<AlarmService>>,
}

impl Default for AlarmItem {
    fn default() -> Self {
        Self {
            alarm: RefCell::new(Alarm::new(String::new(), 0, 0)),
            clock: OnceCell::new(),
            identifier: RefCell::default(),
            name: RefCell::default(),
            minutes: Cell::default(),
            time_label: RefCell::default(),
            days_label: RefCell::default(),
            repeating: Cell::default(),
            title: RefCell::default(),
            active: Cell::default(),
            ringing: Cell::default(),
            snoozing: Cell::default(),
            missed: Cell::default(),
            colour: RefCell::default(),
            selected: Cell::default(),
            service: RefCell::default(),
        }
    }
}

impl AlarmItem {
    /// Switches the alarm on or off, from its switch: asked of the
    /// service.
    fn set_active(&self, active: bool) {
        self.obj().switch(active);
    }
}

#[glib::object_subclass]
impl ObjectSubclass for AlarmItem {
    const NAME: &'static str = "AtomosClocksAlarmItem";
    type Type = super::AlarmItem;
}

#[glib::derived_properties]
impl ObjectImpl for AlarmItem {
    fn signals() -> &'static [Signal] {
        static SIGNALS: LazyLock<Vec<Signal>> = LazyLock::new(|| {
            vec![
                // A person switched it on or off: whether on.
                Signal::builder("switched")
                    .param_types([bool::static_type()])
                    .build(),
            ]
        });
        SIGNALS.as_ref()
    }
}
