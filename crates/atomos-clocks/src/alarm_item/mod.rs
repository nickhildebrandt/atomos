// SPDX-License-Identifier: GPL-3.0-or-later

//! An alarm as the window shows it (GNOME Clocks 51.0's `Alarm.Item`,
//! `src/alarm-item.vala`, whose state machine is the model's
//! [`Alarm`]): its time, its days and its title in the desktop's clock
//! format, whether it is on, rings, is snoozed or was missed, and the bell
//! that rings while it rings.
//!
//! Every change goes through [`AlarmItem::change`], which hands the model
//! the clock's current time, refreshes the texts, rings or stops the bell
//! when the alarm starts or stops ringing, and says `changed` when the
//! alarm is to be kept, `armed` when a person set it to ring. The bell is
//! made when the alarm rings, not when it is named (F19), and stopped with
//! the alarm (F18).

mod imp;

use std::cell::{Cell, RefCell};

use atomos_clocks_model::ZonedDateTime;
use atomos_clocks_model::alarm::{self, Alarm, State};
use atomos_clocks_model::clock_face;
use glib::prelude::*;
use glib::subclass::prelude::*;

use crate::clock::Clock;
use crate::messages;

glib::wrapper! {
    /// An alarm as the window shows it.
    pub struct AlarmItem(ObjectSubclass<imp::AlarmItem>);
}

impl AlarmItem {
    /// The item of `alarm`, read at `clock`'s time.
    #[must_use]
    pub fn new(alarm: Alarm, clock: &Clock) -> Self {
        let item: Self = glib::Object::builder().property("clock", clock).build();
        item.imp().identifier.replace(alarm.id.clone());
        item.imp().alarm.replace(alarm);
        item.refresh();
        item
    }

    /// The alarm.
    #[must_use]
    pub fn alarm(&self) -> Alarm {
        self.imp().alarm.borrow().clone()
    }

    /// Changes the alarm by `change`, handed the clock's current time; a
    /// person's change (`by_person`) that leaves it waiting for its time
    /// says `armed`. Whether the alarm changed.
    pub fn change(&self, by_person: bool, change: impl FnOnce(&mut Alarm, &ZonedDateTime)) -> bool {
        let now = self.clock().now();
        let before = self.alarm();
        change(&mut self.imp().alarm.borrow_mut(), &now);
        let after = self.alarm();
        self.refresh();
        let changed = after != before;
        if changed {
            self.emit_by_name::<()>("changed", &[]);
        }
        if by_person && after.is_active() && after.state() != State::Ringing {
            self.emit_by_name::<()>("armed", &[]);
        }
        changed
    }

    /// Takes the settings of `edited` -- its time, days, name, sound and
    /// durations -- and sets the alarm on (`apply_to_alarm` and `active`).
    pub fn edit(&self, edited: &Alarm) {
        self.change(true, |alarm, now| {
            alarm.name.clone_from(&edited.name);
            alarm.hour = edited.hour;
            alarm.minute = edited.minute;
            alarm.days = edited.days;
            alarm.snooze_minutes = edited.snooze_minutes;
            alarm.ring_minutes = edited.ring_minutes;
            alarm.sound = edited.sound;
            alarm.reset(now);
        });
    }

    /// Reads the alarm at the clock's time: it rings, or counts as missed.
    pub fn tick(&self) {
        self.change(false, |alarm, now| {
            alarm.tick(now);
        });
    }

    /// Snoozes it.
    pub fn snooze(&self) {
        self.change(true, |alarm, _| alarm.snooze());
    }

    /// Stops it, answered.
    pub fn stop(&self) {
        self.change(true, |alarm, now| alarm.stop(now, false));
    }

    /// The zone changed: sets it again from its wall-clock time (F6).
    pub fn rezone(&self) {
        self.change(false, Alarm::rezoned);
    }

    /// Whether it would ring at the same minute as `other` on some day
    /// (F17).
    #[must_use]
    pub fn conflicts(&self, other: &Alarm) -> bool {
        self.imp().alarm.borrow().conflicts(other)
    }

    /// Silences it for good: the bell stops, as when it is removed (F18).
    pub fn silence(&self) {
        self.imp().bell.stop();
    }

    /// Whether its bell rings.
    #[must_use]
    pub fn is_belling(&self) -> bool {
        self.imp().bell.is_ringing()
    }

    /// Writes the texts and states anew from the alarm, in the clock's
    /// format, and rings or stops the bell where the alarm started or
    /// stopped ringing.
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
        if set(&imp.titled, !title.is_empty()) {
            self.notify_titled();
        }
        if replaced(&imp.title, title) {
            self.notify_title();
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
        let ringing = state == State::Ringing;
        if set(&imp.ringing, ringing) {
            match (ringing, alarm.sound.file()) {
                (true, Some(file)) => imp.bell.ring(file, true),
                _ => imp.bell.stop(),
            }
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
