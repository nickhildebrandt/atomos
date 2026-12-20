// SPDX-License-Identifier: Apache-2.0

//! A row of a sidebar in page mode: an action row of a boxed list that
//! leads on to the item's page.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::sidebar::{filled, shown_with, suffix_followed};

glib::wrapper! {
    /// An action row of a page's boxed list, showing one item: its `item`.
    pub struct PageRow(ObjectSubclass<imp::PageRow>)
        @extends adw::ActionRow, adw::PreferencesRow, gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

impl PageRow {
    /// A row of `item`, which the list hands as an object: the sidebar's
    /// items, every one.
    pub(super) fn made(item: &glib::Object) -> gtk::Widget {
        glib::Object::builder::<Self>()
            .property("item", item)
            .build()
            .upcast()
    }

    /// Shows the item, following every change of it.
    fn bound(&self) {
        let imp = self.imp();
        let item = self.item();
        shown_with(&item, self.upcast_ref());
        item.bind_property("icon-name", &*imp.icon, "icon-name")
            .sync_create()
            .build();
        item.bind_property("icon-name", &*imp.icon, "visible")
            .transform_to(filled)
            .sync_create()
            .build();
        for property in ["title", "subtitle", "use-underline"] {
            item.bind_property(property, self, property)
                .sync_create()
                .build();
        }
        suffix_followed(&item, &imp.suffix, self.upcast_ref());
    }
}
