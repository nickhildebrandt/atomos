// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/dailyForecast.ts`, `data/day-entry.ui`; ported to Rust, the
//! popover opened by activating the row as well.
//!
//! A day of the daily view (GNOME Weather's `DayEntry`,
//! `src/app/dailyForecast.ts:205-380`, `data/day-entry.ui`): the weekday
//! and the date, the condition's picture, the low and the high with the
//! day's range on the week's scale, what falls, and the button of the
//! popover of the day's four parts, which activating the row opens as well
//! ([`SHOW_PARTS`]; upstream opened it on a click of the row alone, which
//! no key reached).

mod imp;

use glib::prelude::*;
use glib::subclass::prelude::*;
use gtk::prelude::*;

use crate::day_item::DayItem;

/// The row's action that opens the popover of the day's parts, which the
/// row's template makes its own: activating the row runs it.
pub const SHOW_PARTS: &str = "row.show-parts";

glib::wrapper! {
    /// A day of the daily view.
    pub struct DayRow(ObjectSubclass<imp::DayRow>)
        @extends gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

impl DayRow {
    /// The row of `item`, a [`DayItem`] of a list's model.
    #[must_use]
    pub fn of(item: &glib::Object) -> Self {
        let day = item.downcast_ref::<DayItem>();
        let row: Self = glib::Object::builder().property("item", day).build();
        // An item of another kind, which no list of the window holds, makes
        // a row of no day, which names nothing.
        if let Some(day) = day {
            row.update_property(&[gtk::accessible::Property::Description(&day.description())]);
            let imp = row.imp();
            for (image, condition) in [
                (&imp.night_image, day.night_condition()),
                (&imp.morning_image, day.morning_condition()),
                (&imp.afternoon_image, day.afternoon_condition()),
                (&imp.evening_image, day.evening_condition()),
            ] {
                // A part MET does not forecast shows no picture, and names
                // none.
                image.set_visible(condition.is_some());
                image.update_property(&[gtk::accessible::Property::Label(
                    &condition.unwrap_or_default(),
                )]);
            }
        }
        row
    }

    /// Opens the popover of the day's parts.
    pub fn show_parts(&self) {
        self.imp().parts_button.popup();
    }

    /// The popover of the day's parts.
    #[must_use]
    pub fn parts(&self) -> gtk::Popover {
        self.imp().parts_popover.get()
    }
}
