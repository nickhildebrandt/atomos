// SPDX-License-Identifier: GPL-3.0-or-later

//! A place of the places popover (GNOME Weather 50.0's `LocationRow`
//! properties, `src/app/locationRow.ts`, and the rows `buildLocation` made,
//! `src/app/world.ts`): a place kept or found, or the current location --
//! its name, its state and country (F12), and whether its forecast is shown.

mod imp;

use atomos_places::Place;
use glib::subclass::prelude::*;

use crate::{messages, places};

glib::wrapper! {
    /// A place of the places popover.
    pub struct PlaceItem(ObjectSubclass<imp::PlaceItem>);
}

impl PlaceItem {
    /// The item of a place of the table: one kept, which may be removed,
    /// or one a search found.
    #[must_use]
    pub fn of_place(place: &Place, kept: bool) -> Self {
        let item: Self = glib::Object::builder()
            .property("name", messages::place_name(&place.name))
            .property("description", places::description(place))
            .build();
        let imp = item.imp();
        imp.identifier.replace(place.identifier.to_owned());
        imp.removable.set(kept);
        item
    }

    /// The current location's item, its description `description`.
    #[must_use]
    pub fn current_location(description: &str) -> Self {
        let item: Self = glib::Object::builder()
            .property("name", messages::translated(messages::CURRENT_LOCATION))
            .property("description", description)
            .build();
        item.imp().current.set(true);
        item
    }
}
