// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/calendar.js`; ported to Rust, a cell a list item rather than an
//! actor.
//!
//! A cell of the date menu's calendar: a day, a weekday's heading or a
//! week's number, its text, its accessible name and its style classes
//! (gnome-shell's `calendar-day`, `calendar-today`, `calendar-weekend`,
//! `calendar-other-month`, `calendar-day-heading` and
//! `calendar-week-number`, `js/ui/calendar.js`).

mod imp;

glib::wrapper! {
    /// A cell of the calendar.
    pub struct DayItem(ObjectSubclass<imp::DayItem>);
}

impl DayItem {
    /// A cell showing `label`, named `name`, styled by `classes`.
    #[must_use]
    pub fn new(label: &str, name: &str, classes: &[&str]) -> Self {
        glib::Object::builder()
            .property("label", label)
            .property("name", name)
            .property(
                "classes",
                classes
                    .iter()
                    .map(|class| (*class).to_owned())
                    .collect::<Vec<String>>(),
            )
            .build()
    }
}
