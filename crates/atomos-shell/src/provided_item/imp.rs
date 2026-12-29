// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The provided item's subclass.

use std::cell::{Cell, RefCell};

use atomos_shell_model::provided::Item;
use glib::prelude::*;
use glib::subclass::prelude::*;

/// The provided item's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::ProvidedItem)]
pub struct ProvidedItem {
    /// The bus name of the provider that gave it.
    #[property(get, construct_only)]
    pub(super) provider: RefCell<String>,
    /// What it is.
    #[property(get, construct_only)]
    pub(super) title: RefCell<String>,
    /// A line more, or nothing.
    #[property(get, construct_only)]
    pub(super) subtitle: RefCell<String>,
    /// Its icon, where it has one.
    #[property(get, construct_only)]
    pub(super) icon: RefCell<Option<gio::Icon>>,
    /// Whether it asks for attention.
    #[property(get, construct_only)]
    pub(super) urgent: Cell<bool>,
    /// Its time as shown, or a result's description; empty where none.
    #[property(get, set)]
    pub(super) text: RefCell<String>,
    /// The item as the provider gave it; a search result's identifier in
    /// its `id`.
    pub(super) item: RefCell<Item>,
}

#[glib::object_subclass]
impl ObjectSubclass for ProvidedItem {
    const NAME: &'static str = "AtomosShellProvidedItem";
    type Type = super::ProvidedItem;
}

#[glib::derived_properties]
impl ObjectImpl for ProvidedItem {}
