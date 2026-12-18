// SPDX-License-Identifier: GPL-3.0-or-later

//! A row of the location search: the place's name and country, its zone
//! with the difference to the local time, and a check mark while it is
//! chosen (GNOME Clocks 51.0's `World.LocationDialogRow`,
//! `src/world-location-dialog-row.vala`,
//! `data/ui/world-location-dialog-row.ui`).

mod imp;

use crate::location_item::LocationItem;

glib::wrapper! {
    /// A row of the location search.
    pub struct LocationRow(ObjectSubclass<imp::LocationRow>)
        @extends gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

impl LocationRow {
    /// The row of a search result.
    #[must_use]
    pub fn new(item: &LocationItem) -> Self {
        glib::Object::builder().property("item", item).build()
    }
}
