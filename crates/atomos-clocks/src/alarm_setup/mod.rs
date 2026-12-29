// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/alarm-setup-dialog.vala`, `data/ui/alarm-setup-dialog.ui`,
//! `src/widgets.vala`; ported to Rust, a conflict only for the same minute on a shared day and
//! a colour for the name.
//!
//! The dialog that sets up a new alarm or edits one (GNOME Clocks'
//! `Alarm.SetupDialog`, `src/alarm-setup-dialog.vala`,
//! `data/ui/alarm-setup-dialog.ui`): the time, in the desktop's clock
//! format with a toggle of the half of the day in the 12-hour one, the
//! days, the name, the sound, and how long it rings and snoozes; while
//! editing, "Remove Alarm".
//!
//! A time another alarm would ring at on some day of this one's is refused
//! with a banner (F17: upstream refused the same time on any days). The
//! dialog says `done` or `removed`; [`AlarmSetup::alarm`] is the alarm its
//! fields describe.

mod imp;

use adw::prelude::*;
use atomos_clocks_model::alarm::{self, Alarm, DURATIONS};
use atomos_clocks_model::clock_face::{self, Format, Period};
use atomos_clocks_model::sound::Sound;
use atomos_desktop_kit::label;
use glib::subclass::prelude::*;

use crate::alarm_item::AlarmItem;
use crate::clock::Clock;
use crate::colour;
use crate::messages;

glib::wrapper! {
    /// The dialog that sets up or edits an alarm.
    pub struct AlarmSetup(ObjectSubclass<imp::AlarmSetup>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl AlarmSetup {
    /// The dialog for `editing`, or for a new alarm at the clock's current
    /// time; `others` are the alarms beside it.
    #[must_use]
    pub fn new(editing: Option<&AlarmItem>, others: Vec<Alarm>, clock: &Clock) -> Self {
        let dialog: Self = glib::Object::builder().property("clock", clock).build();
        let imp = dialog.imp();
        let alarm = editing.map_or_else(
            || {
                let now = clock.now();
                Alarm::new(
                    alarm::new_id(),
                    now.hour().unsigned_abs(),
                    now.minute().unsigned_abs(),
                )
            },
            AlarmItem::alarm,
        );
        // The template is the new alarm's dialog.
        if editing.is_some() {
            dialog.set_title(&messages::translated(messages::EDIT_ALARM));
            label::set_button(&*imp.ok_button, messages::DONE, messages::translated);
        }
        imp.delete_group.set_visible(editing.is_some());
        imp.others.replace(others);
        dialog.show(&alarm);
        imp.alarm.replace(alarm);
        dialog.wire();
        dialog.check();
        dialog
    }

    /// Fills the fields from `alarm`.
    fn show(&self, alarm: &Alarm) {
        let imp = self.imp();
        let clock = self.clock();
        let words = clock.words();
        // The fields read hours, a ratio sign and minutes left to right in
        // every language.
        imp.time_box.set_direction(gtk::TextDirection::Ltr);
        let hour = match clock.format() {
            Format::TwentyFour => {
                imp.h_spinbutton.set_range(0.0, 23.0);
                alarm.hour
            }
            Format::Twelve => {
                imp.h_spinbutton.set_range(1.0, 12.0);
                imp.am_label.set_label(&words.am);
                imp.pm_label.set_label(&words.pm);
                imp.period_button.set_visible(true);
                let (hour, period) = clock_face::twelve_hour(alarm.hour);
                self.set_period(Some(period));
                hour
            }
        };
        imp.h_spinbutton.set_value(f64::from(hour));
        imp.m_spinbutton.set_value(f64::from(alarm.minute));
        for spin in [&*imp.h_spinbutton, &*imp.m_spinbutton] {
            spin.connect_output(|spin| {
                spin.set_text(&format!("{:02}", spin.value_as_int()));
                glib::Propagation::Stop
            });
            // Writes the value with its zeros now; the signal comes with
            // the next change.
            spin.set_text(&format!("{:02}", spin.value_as_int()));
        }
        imp.name_entry.set_text(&alarm.name);
        colour::furnish(&imp.colour_row);
        colour::choose(&imp.colour_row, alarm.colour);
        imp.repeats.set_up(&words, alarm.days);
        let durations = gtk::StringList::new(&[]);
        for minutes in DURATIONS {
            durations.append(&alarm::duration_label(minutes).map_or_default(messages::translated));
        }
        imp.ring_duration.set_model(Some(&durations));
        imp.snooze_duration.set_model(Some(&durations));
        imp.ring_duration.set_selected(position(alarm.ring_minutes));
        imp.snooze_duration
            .set_selected(position(alarm.snooze_minutes));
        imp.sound_chooser.set_sound(alarm.sound.word());
        self.name_sound();
    }

    /// Checks the time again whenever a field changes.
    fn wire(&self) {
        let imp = self.imp();
        let check = glib::clone!(
            #[weak(rename_to = dialog)]
            self,
            move || dialog.check()
        );
        for spin in [&*imp.h_spinbutton, &*imp.m_spinbutton] {
            let check = check.clone();
            spin.connect_value_changed(move |_| check());
        }
        let on_days = check.clone();
        imp.repeats.connect_days_changed(move |_| on_days());
        imp.name_entry.connect_changed(move |_| check());
        imp.sound_chooser.connect_sound_notify(glib::clone!(
            #[weak(rename_to = dialog)]
            self,
            move |_| dialog.name_sound()
        ));
    }

    /// Writes the chosen sound's name beside "Alarm Sound", and as the
    /// row's value for assistive technologies.
    //
    // A mirror, not a binding: the accessible value has no property to
    // bind (R4.5).
    fn name_sound(&self) {
        let imp = self.imp();
        let label = messages::translated(imp.sound_chooser.chosen().label());
        imp.sound_label.set_label(&label);
        imp.sound_row
            .update_property(&[gtk::accessible::Property::ValueText(&label)]);
    }

    /// The alarm the fields describe, set to ring at its next time.
    #[must_use]
    pub fn alarm(&self) -> Alarm {
        let imp = self.imp();
        let mut alarm = imp.alarm.borrow().clone();
        let hour = u8::try_from(imp.h_spinbutton.value_as_int()).unwrap_or_default();
        alarm.hour = match imp.period.get() {
            Some(period) => clock_face::twenty_four_hour(hour, period),
            None => hour,
        };
        alarm.minute = u8::try_from(imp.m_spinbutton.value_as_int()).unwrap_or_default();
        alarm.name = imp.name_entry.text().to_string();
        alarm.colour = colour::chosen(&imp.colour_row);
        alarm.days = imp.repeats.days();
        alarm.ring_minutes = duration(imp.ring_duration.selected());
        alarm.snooze_minutes = duration(imp.snooze_duration.selected());
        alarm.sound = Sound::of_word(&imp.sound_chooser.sound()).unwrap_or_default();
        alarm.reset(&self.clock().now());
        alarm
    }

    /// Whether the time is taken by another alarm (F17).
    #[must_use]
    pub fn is_taken(&self) -> bool {
        let alarm = self.alarm();
        self.imp()
            .others
            .borrow()
            .iter()
            .any(|other| alarm.conflicts(other))
    }

    /// Refuses a taken time: shows the banner and makes "Add" insensitive
    /// (`avoid_duplicate_alarm`).
    fn check(&self) {
        let taken = self.is_taken();
        let imp = self.imp();
        imp.banner.set_revealed(taken);
        self.action_set_enabled("setup.add", !taken);
    }

    /// The half of the day shown, in the 12-hour format.
    #[must_use]
    pub fn period(&self) -> Option<Period> {
        self.imp().period.get()
    }

    /// Shows a half of the day.
    fn set_period(&self, period: Option<Period>) {
        let imp = self.imp();
        imp.period.set(period);
        imp.period_stack.set_visible_child_name(match period {
            Some(Period::Pm) => "pm",
            _ => "am",
        });
    }

    /// Switches the half of the day (the toggle's `clicked`).
    fn toggle_period(&self) {
        let next = match self.period() {
            Some(Period::Am) => Some(Period::Pm),
            Some(Period::Pm) => Some(Period::Am),
            None => None,
        };
        self.set_period(next);
        self.check();
    }

    /// Calls `then` when the alarm is to be added or its edit kept.
    pub fn connect_done<F: Fn(&Self) + 'static>(&self, then: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "done",
            false,
            glib::closure_local!(move |dialog: &Self| then(dialog)),
        )
    }

    /// Calls `then` when the edited alarm is to be removed.
    pub fn connect_removed<F: Fn(&Self) + 'static>(&self, then: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "removed",
            false,
            glib::closure_local!(move |dialog: &Self| then(dialog)),
        )
    }
}

/// The position of a duration among [`DURATIONS`]; the first for another.
fn position(minutes: u8) -> u32 {
    DURATIONS
        .iter()
        .position(|known| *known == minutes)
        .and_then(|index| u32::try_from(index).ok())
        .unwrap_or_default()
}

/// The duration at a position of [`DURATIONS`]; the first beyond them.
fn duration(position: u32) -> u8 {
    usize::try_from(position)
        .ok()
        .and_then(|index| DURATIONS.get(index).copied())
        .unwrap_or(DURATIONS[0])
}

#[cfg(test)]
mod tests {
    use super::{DURATIONS, duration, position};

    #[test]
    fn durations_are_found_by_their_minutes_and_positions() {
        for (index, minutes) in DURATIONS.into_iter().enumerate() {
            let index = u32::try_from(index).unwrap();
            assert_eq!(position(minutes), index);
            assert_eq!(duration(index), minutes);
        }
        assert_eq!(position(7), 0, "an unknown duration is shown as the first");
        assert_eq!(duration(99), 1, "a position beyond them is the first");
    }
}
