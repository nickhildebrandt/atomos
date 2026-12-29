// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/world-location-dialog.vala`,
//! `src/world-location-dialog-row.vala`; ported to Rust as gtk-rs's subclass, the row's texts
//! held by the item.
//!
//! The search result's subclass.

use std::cell::{Cell, RefCell};

use glib::prelude::*;
use glib::subclass::prelude::*;

/// The search result's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::LocationItem)]
pub struct LocationItem {
    /// The place's identifier.
    #[property(get)]
    pub(super) identifier: RefCell<String>,
    /// The place's name, in the user's language.
    #[property(get)]
    pub(super) name: RefCell<String>,
    /// Its country's name, where it has one.
    #[property(get, nullable)]
    pub(super) country: RefCell<Option<String>>,
    /// Its zone and its difference to the local time.
    #[property(get)]
    pub(super) description: RefCell<String>,
    /// Whether a clock of it exists already.
    #[property(get)]
    pub(super) added: Cell<bool>,
}

#[glib::object_subclass]
impl ObjectSubclass for LocationItem {
    const NAME: &'static str = "AtomosClocksLocationItem";
    type Type = super::LocationItem;
}

#[glib::derived_properties]
impl ObjectImpl for LocationItem {}
