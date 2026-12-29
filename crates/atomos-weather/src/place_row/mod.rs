// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/locationRow.ts`, `src/app/locationRow.ui`; ported to Rust,
//! every place kept removable.
//!
//! A row of the places popover (GNOME Weather's `LocationRow`,
//! `src/app/locationRow.ts`): a place's name over its state and country,
//! a mark where its forecast is shown, and the button that removes a place
//! kept -- `win.remove-place` with the place's identifier -- or, on the
//! current location's row, the switch of `win.automatic-location`, the
//! setting's own action.

mod imp;

use glib::prelude::*;
use glib::subclass::prelude::*;
use gtk::prelude::*;

use crate::messages;
use crate::place_item::PlaceItem;

glib::wrapper! {
    /// A row of the places popover.
    pub struct PlaceRow(ObjectSubclass<imp::PlaceRow>)
        @extends gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

/// The name of the button that removes the place `name`.
#[must_use]
pub fn remove_name(name: &str) -> String {
    atomos_gettext::filled(&messages::translated(messages::REMOVE_NAMED), &[name])
}

impl PlaceRow {
    /// The row of `item`, a [`PlaceItem`] of a list's model.
    #[must_use]
    pub fn of(item: &glib::Object) -> Self {
        let place = item.downcast_ref::<PlaceItem>();
        let row: Self = glib::Object::builder().property("item", place).build();
        // An item of another kind, which no list of the window holds, makes
        // a row of no place, which removes nothing.
        if let Some(place) = place {
            let remove = &row.imp().remove_button;
            remove.set_action_target_value(Some(&place.identifier().to_variant()));
            remove.update_property(&[gtk::accessible::Property::Label(&remove_name(
                &place.name(),
            ))]);
            // The place shown is the row checked, as its mark shows it: a
            // list that selects nothing resets a row's selected state.
            row.checked(place.shown());
            place.connect_shown_notify(glib::clone!(
                #[weak]
                row,
                move |place| row.checked(place.shown())
            ));
        }
        row
    }

    /// Says to the accessibility tree whether the row's place is shown.
    fn checked(&self, shown: bool) {
        let state = if shown {
            gtk::AccessibleTristate::True
        } else {
            gtk::AccessibleTristate::False
        };
        self.update_state(&[gtk::accessible::State::Checked(state)]);
    }
}
