// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/alarm-day-picker-row.vala`,
//! `data/ui/alarm-day-picker-row.ui`; ported to Rust, a set of days in place of a property
//! per weekday.
//!
//! The row of the alarm dialog that picks the days an alarm repeats on: a
//! round toggle per day, from the locale's first weekday on, each showing
//! the day's letter and named by the day's name (GNOME Clocks'
//! `Alarm.DayPickerRow`, `src/alarm-day-picker-row.vala`,
//! `data/ui/alarm-day-picker-row.ui`).
//!
//! Upstream bound each toggle to a property per weekday through an action
//! group; here a toggle sets its day in the row's set of days, and the row
//! says `days-changed`.

mod imp;

use atomos_clocks_model::Weekday;
use atomos_clocks_model::locale::Words;
use atomos_clocks_model::weekdays::Weekdays;
use glib::prelude::*;
use glib::subclass::prelude::*;
use gtk::prelude::*;

use crate::messages;

glib::wrapper! {
    /// The row that picks the days an alarm repeats on.
    pub struct DayPickerRow(ObjectSubclass<imp::DayPickerRow>)
        @extends adw::PreferencesRow, gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

impl DayPickerRow {
    /// Makes the toggles in the order and with the names of `words`, set
    /// to `days`.
    pub fn set_up(&self, words: &Words, days: Weekdays) {
        let imp = self.imp();
        imp.days.set(days);
        let mut toggles = Vec::with_capacity(7);
        for day in Weekdays::ordered(words) {
            let name = &words.names[usize::from(day.to_monday_zero_offset().unsigned_abs())];
            #[expect(
                clippy::disallowed_methods,
                reason = "a weekday's toggle shows the day's symbol, no command (ci/owners.tsv)"
            )]
            let toggle =
                gtk::ToggleButton::with_label(&messages::translated(Weekdays::symbol(day)));
            toggle.set_tooltip_text(Some(name));
            toggle.add_css_class("circular");
            toggle.set_halign(gtk::Align::Start);
            toggle.set_active(days.contains(day));
            // The letter is a graphical detail; the toggle is named by the
            // day's name alone.
            let mut child = toggle.first_child();
            while let Some(letter) = child {
                letter.set_accessible_role(gtk::AccessibleRole::Presentation);
                child = letter.next_sibling();
            }
            toggle.reset_relation(gtk::AccessibleRelation::LabelledBy);
            toggle.update_property(&[
                gtk::accessible::Property::Label(name),
                gtk::accessible::Property::Description(""),
            ]);
            toggle.connect_toggled(glib::clone!(
                #[weak(rename_to = row)]
                self,
                move |toggle| row.toggled(day, toggle.is_active())
            ));
            imp.days_box.append(&toggle);
            toggles.push((day, toggle));
        }
        imp.toggles.replace(toggles);
    }

    /// The days chosen.
    #[must_use]
    pub fn days(&self) -> Weekdays {
        self.imp().days.get()
    }

    /// The toggles and their days, in the order shown.
    #[must_use]
    pub fn toggles(&self) -> Vec<(Weekday, gtk::ToggleButton)> {
        self.imp().toggles.borrow().clone()
    }

    /// A toggle was switched.
    fn toggled(&self, day: Weekday, on: bool) {
        let imp = self.imp();
        imp.days.set(imp.days.get().with(day, on));
        self.emit_by_name::<()>("days-changed", &[]);
    }

    /// Calls `then` when the days change.
    pub fn connect_days_changed<F: Fn(&Self) + 'static>(&self, then: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "days-changed",
            false,
            glib::closure_local!(move |row: &Self| then(row)),
        )
    }
}
