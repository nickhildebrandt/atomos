// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-grid-cell.c`, `src/nautilus-name-cell.c`;
//! ported to Rust, the thumbnail atomos's own helper's.
//!
//! The icon's subclass.

use std::cell::{Cell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::item::Item;

/// The icon's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::Icon)]
pub struct Icon {
    /// The item shown.
    #[property(get, set = Self::set_item, explicit_notify, nullable)]
    pub(super) item: RefCell<Option<Item>>,
    /// Its size, in pixels.
    #[property(get, set = Self::set_pixel_size, explicit_notify, default = 32)]
    pub(super) pixel_size: Cell<i32>,
    /// What draws it.
    pub(super) image: gtk::Image,
    /// The item's thumbnail watched.
    pub(super) watch: RefCell<Option<(Item, glib::SignalHandlerId)>>,
}

#[glib::object_subclass]
impl ObjectSubclass for Icon {
    const NAME: &'static str = "AtomosFilesIcon";
    type Type = super::Icon;
    type ParentType = adw::Bin;
}

#[glib::derived_properties]
impl ObjectImpl for Icon {
    fn constructed(&self) {
        self.parent_constructed();
        self.pixel_size.set(32);
        self.image.set_pixel_size(32);
        // The name beside or below it says what it is.
        self.image
            .set_accessible_role(gtk::AccessibleRole::Presentation);
        self.obj().set_child(Some(&self.image));
    }

    fn dispose(&self) {
        if let Some((item, handler)) = self.watch.take() {
            item.disconnect(handler);
        }
    }
}

impl WidgetImpl for Icon {}

impl BinImpl for Icon {}

impl Icon {
    /// Shows `item`, and follows its thumbnail.
    fn set_item(&self, item: Option<Item>) {
        if *self.item.borrow() == item {
            return;
        }
        if let Some((watched, handler)) = self.watch.take() {
            watched.disconnect(handler);
        }
        if let Some(item) = &item {
            let handler = item.connect_thumbnail_notify(glib::clone!(
                #[weak(rename_to = icon)]
                self.obj(),
                move |_| icon.drawn()
            ));
            self.watch.replace(Some((item.clone(), handler)));
        }
        self.item.replace(item);
        self.obj().drawn();
        self.obj().notify_item();
    }

    /// Draws it at `size` pixels.
    fn set_pixel_size(&self, size: i32) {
        if self.pixel_size.replace(size) != size {
            self.image.set_pixel_size(size);
            self.obj().notify_pixel_size();
        }
    }
}
