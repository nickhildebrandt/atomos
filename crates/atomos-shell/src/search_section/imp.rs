// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The search section's subclass.

use std::cell::RefCell;

use glib::prelude::*;
use glib::subclass::prelude::*;

use crate::provided_item::ProvidedItem;

/// The search section's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::SearchSection)]
pub struct SearchSection {
    /// The provider's name, as a person reads it.
    #[property(get, construct_only)]
    pub(super) name: RefCell<String>,
    /// The provider's icon.
    #[property(get, construct_only)]
    pub(super) icon: RefCell<Option<gio::Icon>>,
    /// The provider's bus name: the section's identity among the others,
    /// one to a provider, whatever its place as other answers come.
    pub(super) provider: RefCell<String>,
    /// The results shown.
    #[property(get)]
    pub(super) results: gio::ListStore,
    /// The terms the results are of.
    pub(super) terms: RefCell<Vec<String>>,
}

impl Default for SearchSection {
    fn default() -> Self {
        Self {
            name: RefCell::default(),
            icon: RefCell::default(),
            provider: RefCell::default(),
            results: gio::ListStore::new::<ProvidedItem>(),
            terms: RefCell::default(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for SearchSection {
    const NAME: &'static str = "AtomosShellSearchSection";
    type Type = super::SearchSection;
}

#[glib::derived_properties]
impl ObjectImpl for SearchSection {}
