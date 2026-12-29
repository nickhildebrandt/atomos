// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/world-row.vala`, `data/ui/world-row.ui`; ported to Rust, a
//! list row in the one shape in place of an `AdwActionRow`, its delete button named.
//!
//! A row of the world clocks (GNOME Clocks' `World.Row`,
//! `src/world-row.vala`, `data/ui/world-row.ui`), in the one shape of the
//! four lists (decision 0267, [`crate::overview`]): the place's name, the
//! time there in a pill coloured by the sun's state, the day and the
//! difference to the local time under it, and a button that removes the
//! clock. Upstream's row was an `AdwActionRow` with the time at its end.
//!
//! Activating the row shows the clock on the standalone page (the face's),
//! and the button removes it, the face's `world.remove` with the place's
//! identifier. The delete button, which upstream named by its tooltip
//! alone, has an accessible name (F28), and the title is plain text, not
//! markup.

mod imp;

use atomos_places::sun::SunState;
use glib::prelude::*;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::world_item::WorldItem;

glib::wrapper! {
    /// A row of the world clocks.
    pub struct WorldRow(ObjectSubclass<imp::WorldRow>)
        @extends gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

impl WorldRow {
    /// The row of a world clock.
    #[must_use]
    pub fn new(item: &WorldItem) -> Self {
        glib::Object::builder().property("item", item).build()
    }

    /// Binds the labels and the button's action to the place, and its
    /// colour to the sun.
    fn bind(&self) {
        if let Some(item) = self.item() {
            let imp = self.imp();
            imp.delete_button
                .set_action_target_value(Some(&item.identifier().to_variant()));
            for (property, label) in [
                ("name", &*imp.title_label),
                ("time-label", &*imp.time_label),
                ("subtitle", &*imp.subtitle_label),
            ] {
                item.bind_property(property, label, "label")
                    .sync_create()
                    .build();
            }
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

impl WorldRow {
    /// The check that selects the clock.
    #[must_use]
    pub fn select_check(&self) -> gtk::CheckButton {
        self.imp().select_check.get()
    }

    /// The button that removes the clock.
    #[must_use]
    pub fn delete_button(&self) -> gtk::Button {
        self.imp().delete_button.get()
    }
}
