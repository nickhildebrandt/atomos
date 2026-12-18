// SPDX-License-Identifier: GPL-3.0-or-later

//! The lap item's subclass.

use std::cell::RefCell;

use glib::prelude::*;
use glib::subclass::prelude::*;

/// The lap item's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::LapItem)]
pub struct LapItem {
    /// "Lap" and its number.
    #[property(get)]
    pub(super) index_label: RefCell<String>,
    /// How long it took.
    #[property(get)]
    pub(super) duration_label: RefCell<String>,
    /// Its difference to the lap before; empty for the first.
    #[property(get)]
    pub(super) delta_label: RefCell<String>,
    /// The style of the difference: `error` for a slower lap, `accent` for
    /// a faster one, empty otherwise.
    #[property(get)]
    pub(super) delta_class: RefCell<String>,
}

#[glib::object_subclass]
impl ObjectSubclass for LapItem {
    const NAME: &'static str = "AtomosClocksLapItem";
    type Type = super::LapItem;
}

#[glib::derived_properties]
impl ObjectImpl for LapItem {}
