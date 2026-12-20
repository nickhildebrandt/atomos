// SPDX-License-Identifier: Apache-2.0

//! A row of a sidebar in sidebar mode: an item's icon, title, subtitle and
//! suffix in a navigation list.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::sidebar::{filled, shown_with, suffix_followed};

glib::wrapper! {
    /// A row of the navigation list, showing one item: its `item`.
    pub struct Row(ObjectSubclass<imp::Row>)
        @extends gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

impl Row {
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
        item.bind_property("title", &*imp.title, "label")
            .sync_create()
            .build();
        item.bind_property("title", &*imp.title, "visible")
            .transform_to(filled)
            .sync_create()
            .build();
        item.bind_property("use-underline", &*imp.title, "use-underline")
            .sync_create()
            .build();
        item.bind_property("subtitle", &*imp.subtitle, "label")
            .sync_create()
            .build();
        item.bind_property("subtitle", &*imp.subtitle, "visible")
            .transform_to(filled)
            .sync_create()
            .build();
        suffix_followed(&item, &imp.suffix, self.upcast_ref());
    }
}
