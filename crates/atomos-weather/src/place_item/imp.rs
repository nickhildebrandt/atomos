// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-weather`: `src/app/locationRow.ts`, `src/app/world.ts`; ported to Rust as the
//! view model's subclass.
//!
//! The place item's subclass.

use std::cell::{Cell, RefCell};

use glib::prelude::*;
use glib::subclass::prelude::*;

/// The place item's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::PlaceItem)]
pub struct PlaceItem {
    /// The place's identifier in the table; empty for the current
    /// location.
    #[property(get)]
    pub(super) identifier: RefCell<String>,
    /// Its name, in the user's language.
    #[property(get, set)]
    pub(super) name: RefCell<String>,
    /// Its state and country, or what the current location's row says.
    #[property(get, set)]
    pub(super) description: RefCell<String>,
    /// Whether it is the current location's row.
    #[property(get)]
    pub(super) current: Cell<bool>,
    /// Whether it is a place kept, which its row offers to remove.
    #[property(get)]
    pub(super) removable: Cell<bool>,
    /// Whether its forecast is the one shown.
    #[property(get, set)]
    pub(super) shown: Cell<bool>,
}

#[glib::object_subclass]
impl ObjectSubclass for PlaceItem {
    const NAME: &'static str = "AtomosWeatherPlaceItem";
    type Type = super::PlaceItem;
}

#[glib::derived_properties]
impl ObjectImpl for PlaceItem {}
