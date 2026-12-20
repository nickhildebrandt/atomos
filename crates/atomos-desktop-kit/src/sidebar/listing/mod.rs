// SPDX-License-Identifier: Apache-2.0

//! Every item of a sidebar as one model: what `AdwSidebar`'s `items` is, a
//! list of its items whose sections are the sidebar's and whose selection
//! is the sidebar's.

mod imp;

use gtk::subclass::prelude::*;

glib::wrapper! {
    /// A sidebar's items, in order: a list model of
    /// [`SidebarItem`](super::SidebarItem)s, sectioned as the sidebar is,
    /// and the selection model of its one selected item. GTK's own models
    /// say no more of their items than that they are objects; this one
    /// says they are items, as libadwaita's does.
    pub struct Listing(ObjectSubclass<imp::Listing>)
        @implements gio::ListModel, gtk::SectionModel, gtk::SelectionModel;
}

impl Default for Listing {
    fn default() -> Self {
        glib::Object::new()
    }
}

impl Listing {
    /// Each section's items, in the sections' order: what the model
    /// flattens.
    pub(super) fn models(&self) -> &gio::ListStore {
        &self.imp().models
    }

    /// Every item, and the one selected.
    pub(super) fn selection(&self) -> &gtk::SingleSelection {
        &self.imp().selection
    }
}
