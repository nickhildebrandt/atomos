// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/locationRow.ts`, `src/app/locationRow.ui`; ported to Rust as
//! the template's subclass.
//!
//! The place row's subclass.

use std::cell::RefCell;

use glib::prelude::*;
use gtk::subclass::prelude::*;

use crate::place_item::PlaceItem;

/// The place row's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::PlaceRow)]
#[template(file = "../../data/ui/place_row.ui")]
pub struct PlaceRow {
    /// The button that removes the place.
    #[template_child]
    pub(super) remove_button: TemplateChild<gtk::Button>,
    /// The place.
    // An option, not a cell set once: the template's bindings read it
    // before the construct properties are set.
    #[property(get, set, construct_only, nullable)]
    pub(super) item: RefCell<Option<PlaceItem>>,
}

#[glib::object_subclass]
impl ObjectSubclass for PlaceRow {
    const NAME: &'static str = "AtomosWeatherPlaceRow";
    type Type = super::PlaceRow;
    type ParentType = gtk::ListBoxRow;

    fn class_init(class: &mut Self::Class) {
        PlaceItem::ensure_type();
        class.bind_template();
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for PlaceRow {}

impl WidgetImpl for PlaceRow {}
impl ListBoxRowImpl for PlaceRow {}
