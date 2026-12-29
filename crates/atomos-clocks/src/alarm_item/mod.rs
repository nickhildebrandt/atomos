// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/alarm-item.vala`; ported to Rust, the state machine the
//! model's and every change asked of the alarm service.
//!
//! An alarm as the window shows it (GNOME Clocks' `Alarm.Item`,
//! `src/alarm-item.vala`, whose state machine is the model's
//! [`Alarm`]): its time, its days and its title in the desktop's clock
//! format, its colour, and whether it is on, rings, is snoozed or was
//! missed, and is selected.
//!
//! The alarm is the alarm service's (decision 0138): the item shows the
//! record the service last said ([`AlarmItem::update`]) and asks the
//! service for every change a person makes -- switched, stopped, snoozed
//! -- changing nothing itself; the service rings it, and says it rings.

mod imp;

use std::cell::{Cell, RefCell};

use atomos_clocks_interface::interface::Call;
use atomos_clocks_interface::messages as service;
use atomos_clocks_model::alarm::{self, Alarm, State};
use atomos_clocks_model::clock_face;
use glib::prelude::*;
use glib::subclass::prelude::*;

use crate::alarm_service::AlarmService;
use crate::clock::Clock;
use crate::messages;

glib::wrapper! {
    /// An alarm as the window shows it.
    pub struct AlarmItem(ObjectSubclass<imp::AlarmItem>);
}

impl AlarmItem {
    /// The item of `alarm`, shown by `clock`, whose changes are asked of
    /// `service`.
    #[must_use]
    pub fn new(alarm: Alarm, clock: &Clock, service: Option<&AlarmService>) -> Self {
        let item: Self = glib::Object::builder().property("clock", clock).build();
        item.imp().identifier.replace(alarm.id.clone());
        item.imp().service.replace(service.cloned());
        item.update(alarm);
        item
    }

    /// The alarm.
    #[must_use]
    pub fn alarm(&self) -> Alarm {
        self.imp().alarm.borrow().clone()
    }

    /// Shows `alarm`, as the service said it.
    pub fn update(&self, alarm: Alarm) {
        self.imp().alarm.replace(alarm);
        self.refresh();
    }

    /// Asks the service `call`.
    fn ask(&self, call: &Call) {
        if let Some(service) = self.imp().service.borrow().as_ref() {
            service.call(call);
        }
    }

    /// Switches it on or off, and says so -- where it is a service's --
    /// shown so at once, so that a
    /// second switch before the service's word is a change again, and
    /// shown as the service holds it again where the service did not take
    /// it.
    pub fn switch(&self, active: bool) {
        let Some(service) = self.imp().service.borrow().clone() else {
            return;
        };
        if !set(&self.imp().active, active) {
            return;
        }
        self.notify_active();
        let item = self.downgrade();
        service.call_or(
            &Call::SetAlarmActive(self.identifier(), active),
            move || {
                if let Some(item) = item.upgrade() {
                    item.refresh();
                }
            },
        );
        self.emit_by_name::<()>("switched", &[&active]);
    }

    /// Snoozes it.
    pub fn snooze(&self) {
        self.ask(&Call::SnoozeAlarm(self.identifier()));
    }

    /// Stops it, answered.
    pub fn stop(&self) {
        self.ask(&Call::StopAlarm(self.identifier()));
    }

    /// Calls `then` when a person switches it on or off, with whether on.
    pub fn connect_switched<F: Fn(&Self, bool) + 'static>(&self, then: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "switched",
            false,
            glib::closure_local!(move |item: &Self, active: bool| then(item, active)),
        )
    }

    /// Whether it would ring at the same minute as `other` on some day
    /// (F17).
    #[must_use]
    pub fn conflicts(&self, other: &Alarm) -> bool {
        self.imp().alarm.borrow().conflicts(other)
    }

    /// Writes the texts and states anew from the alarm, in the clock's
    /// format.
    pub fn refresh(&self) {
        let imp = self.imp();
        let alarm = self.alarm();
        let clock = self.clock();
        let (format, words) = (clock.format(), clock.words());
        let ring_time_label = alarm.ring_time().map_or_default(|at| {
            clock_face::written(
                at.to_zoned_datetime(clock.zone()).time(),
                format,
                false,
                &words,
            )
        });
        let title =
            alarm::row_title(&alarm, &ring_time_label).map_or_default(|text| messages::text(&text));
        let days_label = alarm
            .days
            .label(&words)
            .map_or_default(|text| messages::text(&text));
        let state = alarm.state();
        if replaced(&imp.name, alarm.name.clone()) {
            self.notify_name();
        }
        if set(
            &imp.minutes,
            u32::from(alarm.hour) * 60 + u32::from(alarm.minute),
        ) {
            self.notify_minutes();
        }
        let time_label = clock_face::written(alarm.time(), format, false, &words);
        if replaced(&imp.time_label, time_label) {
            self.notify_time_label();
        }
        if set(&imp.repeating, !days_label.is_empty()) {
            self.notify_repeating();
        }
        if replaced(&imp.days_label, days_label) {
            self.notify_days_label();
        }
        let title = if title.is_empty() {
            messages::translated(service::ALARM)
        } else {
            title
        };
        if replaced(&imp.title, title) {
            self.notify_title();
        }
        let colour = alarm
            .colour
            .map_or_default(|colour| colour.word().to_owned());
        if replaced(&imp.colour, colour) {
            self.notify_colour();
        }
        if set(&imp.active, alarm.is_active()) {
            self.notify_active();
        }
        if set(&imp.snoozing, state == State::Snoozing) {
            self.notify_snoozing();
        }
        if set(&imp.missed, state == State::Missed) {
            self.notify_missed();
        }
        if set(&imp.ringing, state == State::Ringing) {
            self.notify_ringing();
        }
    }
}

/// Sets a cell; whether its value changed.
fn set<T: Copy + PartialEq>(cell: &Cell<T>, value: T) -> bool {
    cell.replace(value) != value
}

/// Replaces a cell's value; whether it changed.
fn replaced<T: PartialEq>(cell: &RefCell<T>, value: T) -> bool {
    if *cell.borrow() == value {
        return false;
    }
    cell.replace(value);
    true
}
