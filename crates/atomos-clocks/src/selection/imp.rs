// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The selection's subclass.

use std::cell::Cell;

use glib::prelude::*;
use glib::subclass::prelude::*;

/// The selection's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::Selection)]
pub struct Selection {
    /// Whether the face selects, its rows showing their checks.
    #[property(get, set)]
    pub(super) selecting: Cell<bool>,
    /// How many of the face's items are selected.
    #[property(get)]
    pub(super) count: Cell<u32>,
    /// How many items the face has: with none, there is nothing to select.
    #[property(get)]
    pub(super) items: Cell<u32>,
    /// The face's items, which it counts and unselects.
    pub(super) store: glib::WeakRef<gio::ListStore>,
}

#[glib::object_subclass]
impl ObjectSubclass for Selection {
    const NAME: &'static str = "AtomosClocksSelection";
    type Type = super::Selection;
}

#[glib::derived_properties]
impl ObjectImpl for Selection {}
