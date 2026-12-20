// SPDX-License-Identifier: Apache-2.0

//! The view options: the button beside the content whose menu is the
//! app's view options -- its sort's radio items, Reversed, Show Hidden
//! Files -- each a stateful action of the app's (the desktop's rulebook,
//! R23.4), as GNOME Files's "View Options" (`nautilus-view-controls.blp`).
//! `GtkMenuButton` is final, so the button is composed, not subclassed.

mod imp;

use gtk::subclass::prelude::*;

glib::wrapper! {
    /// The button of an app's view options.
    pub struct ViewOptions(ObjectSubclass<imp::ViewOptions>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Default for ViewOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl ViewOptions {
    /// The button, without a menu yet.
    #[must_use]
    pub fn new() -> Self {
        glib::Object::new()
    }

    /// Shows the menu.
    pub fn popup(&self) {
        self.imp().button.popup();
    }
}
