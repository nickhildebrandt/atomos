// SPDX-License-Identifier: GPL-3.0-or-later

//! A row of the world clocks: the place's name, the day and the difference
//! to the local time, the time in a pill coloured by the sun's state, and a
//! button that removes the clock (GNOME Clocks 51.0's `World.Row`,
//! `src/world-row.vala`, `data/ui/world-row.ui`).
//!
//! Activating the row shows the clock on the standalone page, and the
//! button removes it: both the face's actions (`world.show`,
//! `world.remove`), with the place's identifier. The delete button, which
//! upstream named by its tooltip alone, has an accessible name (F28), and
//! the row's title is plain text, not markup.

mod imp;

use atomos_clocks_model::sun::SunState;
use glib::prelude::*;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::world_item::WorldItem;

glib::wrapper! {
    /// A row of the world clocks.
    pub struct WorldRow(ObjectSubclass<imp::WorldRow>)
        @extends adw::ActionRow, adw::PreferencesRow, gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

impl WorldRow {
    /// The row of a world clock.
    #[must_use]
    pub fn new(item: &WorldItem) -> Self {
        glib::Object::builder().property("item", item).build()
    }

    /// Binds the row's and the button's actions to the place, and its colour
    /// to the sun.
    fn bind(&self) {
        if let Some(item) = self.item() {
            let target = Some(item.identifier().to_variant());
            self.set_action_target_value(target.as_ref());
            self.imp()
                .delete_button
                .set_action_target_value(target.as_ref());
            item.connect_sun_state_notify(glib::clone!(
                #[weak(rename_to = row)]
                self,
                move |item| row.colour(item)
            ));
            self.colour(&item);
        }
    }

    /// Gives the row the style class of the sun's state there.
    //
    // A mirror, not a binding: the row keeps several style classes, of which
    // this sets one (R4.5).
    fn colour(&self, item: &WorldItem) {
        let state = item.sun_state();
        for class in SunState::CLASSES {
            if class != state {
                self.remove_css_class(class);
            }
        }
        self.add_css_class(&state);
    }
}
