// SPDX-License-Identifier: GPL-3.0-or-later

//! A row of the alarms: the title (the name, snoozed or missed), the time,
//! the days it repeats on, a switch and a button that removes it (GNOME
//! Clocks 51.0's `Alarm.Row`, `src/alarm-row.vala`, `data/ui/alarm-row.ui`).
//!
//! Activating the row edits the alarm and the button removes it, the
//! face's actions (`alarm.edit`, `alarm.remove`) with the alarm's
//! identifier. The switch and the delete button have accessible names
//! (F28), and a missed alarm is said in the title's words and by the row's
//! `invalid` state, not by red alone (F29).

mod imp;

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
        let target = Some(item.identifier().to_variant());
        self.set_action_target_value(target.as_ref());
        imp.delete_button.set_action_target_value(target.as_ref());
        item.bind_property("active", &*imp.toggle, "active")
            .bidirectional()
            .sync_create()
            .build();
        for property in ["active", "missed"] {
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
        if item.active() {
            self.add_css_class("active");
        } else {
            self.remove_css_class("active");
        }
        let title = &self.imp().title;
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
