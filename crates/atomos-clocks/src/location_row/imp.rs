// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/world-location-dialog-row.vala`,
//! `data/ui/world-location-dialog-row.ui`; ported to Rust as gtk-rs's subclass.
//!
//! The search result row's subclass.

use std::cell::RefCell;

use glib::prelude::*;
use gtk::subclass::prelude::*;

use crate::location_item::LocationItem;

/// The search result row's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::LocationRow)]
#[template(file = "../../data/ui/location_row.ui")]
pub struct LocationRow {
    /// The place the row shows.
    // An option, not a cell set once: the template's bindings read it
    // before the construct properties are set.
    #[property(get, set, construct_only, nullable)]
    pub(super) item: RefCell<Option<LocationItem>>,
}

#[glib::object_subclass]
impl ObjectSubclass for LocationRow {
    const NAME: &'static str = "AtomosClocksLocationRow";
    type Type = super::LocationRow;
    type ParentType = gtk::ListBoxRow;

    fn class_init(class: &mut Self::Class) {
        LocationItem::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for LocationRow {}

impl WidgetImpl for LocationRow {}
impl ListBoxRowImpl for LocationRow {}
