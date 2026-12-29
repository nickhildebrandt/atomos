// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The calendar cell's subclass.

use std::cell::RefCell;

use glib::prelude::*;
use glib::subclass::prelude::*;

/// The calendar cell's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::DayItem)]
pub struct DayItem {
    /// What it shows.
    #[property(get, construct_only)]
    pub(super) label: RefCell<String>,
    /// What a screen reader says of it.
    #[property(get, construct_only)]
    pub(super) name: RefCell<String>,
    /// Its style classes.
    #[property(get, construct_only)]
    pub(super) classes: RefCell<Vec<String>>,
}

#[glib::object_subclass]
impl ObjectSubclass for DayItem {
    const NAME: &'static str = "AtomosShellDayItem";
    type Type = super::DayItem;
}

#[glib::derived_properties]
impl ObjectImpl for DayItem {}
