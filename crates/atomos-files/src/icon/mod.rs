// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-grid-cell.c`, `src/nautilus-name-cell.c`;
//! ported to Rust, the thumbnail atomos's own helper's.
//!
//! An item's picture in a view: its thumbnail once one is made, its type's
//! icon until then (GNOME Files's `src/nautilus-grid-cell.c` and
//! `src/nautilus-name-cell.c`, which show `nautilus_file_get_icon_paintable`).

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;

glib::wrapper! {
    /// An item's thumbnail or icon.
    pub struct Icon(ObjectSubclass<imp::Icon>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Icon {
    /// Draws the item's thumbnail, or its icon where it has none.
    //
    // A mirror (the rulebook, R4.5): the image shows one of two properties
    // of the item, which no binding without a closure in the list's
    // factory can choose between.
    fn drawn(&self) {
        let imp = self.imp();
        let item = imp.item.borrow();
        match item.as_ref().map(|item| (item.thumbnail(), item.icon())) {
            Some((Some(thumbnail), _)) => imp.image.set_paintable(Some(&thumbnail)),
            Some((None, icon)) => imp.image.set_from_gicon(&icon.unwrap_or_else(missing)),
            None => imp.image.clear(),
        }
    }
}

/// The icon of a file whose type has none.
fn missing() -> gio::Icon {
    gio::ThemedIcon::new("text-x-generic").upcast()
}
