// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/alarm-row.vala`, `data/ui/alarm-row.ui`; ported to Rust, in
//! the one row shape, its buttons named and a missed alarm said in words.
//!
//! A row of the alarms: the title (the name, snoozed or missed), the time,
//! the days it repeats on, a switch and a button that removes it (GNOME
//! Clocks' `Alarm.Row`, `src/alarm-row.vala`, `data/ui/alarm-row.ui`).
//!
//! The row has the one shape of the four lists (decision 0267,
//! [`crate::overview`]): its title in the alarm's colour, beside its
//! swatch. Activating the row edits the alarm (the face's), and the button
//! removes it, the face's `alarm.remove` with the alarm's identifier. The
//! switch and the delete button have accessible names (F28), and a missed
//! alarm is said in the title's words and by the row's `invalid` state,
//! not by red alone (F29).

mod imp;

use atomos_palette::Accent;
use glib::prelude::*;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::alarm_item::AlarmItem;

glib::wrapper! {
    /// A row of the alarms.
    pub struct AlarmRow(ObjectSubclass<imp::AlarmRow>)
        @extends gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

impl AlarmRow {
    /// The row of an alarm.
    #[must_use]
    pub fn new(item: &AlarmItem) -> Self {
        glib::Object::builder().property("item", item).build()
    }

    /// Binds the actions to the alarm, the switch to whether it is on, and
    /// the row's style to its state.
    fn bind(&self) {
        let imp = self.imp();
        let Some(item) = self.item() else {
            return;
        };
        imp.delete_button
            .set_action_target_value(Some(&item.identifier().to_variant()));
        item.bind_property("active", &*imp.toggle, "active")
            .bidirectional()
            .sync_create()
            .build();
        for property in ["active", "missed", "colour"] {
            let handler = item.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = row)]
                    self,
                    move |item, _| row.style(item)
                ),
            );
            imp.handlers.borrow_mut().push(handler);
        }
        self.style(&item);
    }

    /// Marks the row active while the alarm is on, and its title as an
    /// error, and the row invalid, while the alarm is missed.
    //
    // A mirror, not a binding: style classes and accessible states have no
    // property to bind (R4.5).
    fn style(&self, item: &AlarmItem) {
        let imp = self.imp();
        let tint = Accent::of_word(&item.colour());
        atomos_desktop_kit::colour::apply(&*imp.content, tint);
        imp.swatch.set_visible(tint.is_some());
        if item.active() {
            self.add_css_class("active");
        } else {
            self.remove_css_class("active");
        }
        let title = &imp.title;
        if item.missed() {
            title.add_css_class("error");
            self.update_state(&[gtk::accessible::State::Invalid(
                gtk::AccessibleInvalidState::True,
            )]);
        } else {
            title.remove_css_class("error");
            self.reset_state(gtk::AccessibleState::Invalid);
        }
    }
}

impl AlarmRow {
    /// The check that selects the alarm.
    #[must_use]
    pub fn select_check(&self) -> gtk::CheckButton {
        self.imp().select_check.get()
    }

    /// The button that removes the alarm.
    #[must_use]
    pub fn delete_button(&self) -> gtk::Button {
        self.imp().delete_button.get()
    }
}
