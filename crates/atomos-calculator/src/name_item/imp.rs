// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The name item's subclass.

use std::cell::RefCell;

use gtk::prelude::*;
use gtk::subclass::prelude::*;

/// The name item's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::NameItem)]
pub struct NameItem {
    /// The name.
    #[property(get, set, construct_only)]
    pub(super) name: RefCell<String>,
    /// What the row shows after the name: a variable's value, a function's
    /// parameters.
    #[property(get, set, construct_only)]
    pub(super) details: RefCell<String>,
    /// A function's definition, as its edit key writes it; empty for a
    /// variable.
    #[property(get, set, construct_only)]
    pub(super) definition: RefCell<String>,
}

#[glib::object_subclass]
impl ObjectSubclass for NameItem {
    const NAME: &'static str = "AtomosCalculatorNameItem";
    type Type = super::NameItem;
}

#[glib::derived_properties]
impl ObjectImpl for NameItem {}
