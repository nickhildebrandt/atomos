// SPDX-License-Identifier: GPL-3.0-or-later

//! The history's subclass.

use std::cell::{Cell, RefCell};

use adw::subclass::prelude::*;
use atomos_files_model::undo;
use glib::prelude::*;

/// The history's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::History)]
pub struct History {
    /// Whether something can be undone.
    #[property(get, set)]
    pub(super) can_undo: Cell<bool>,
    /// Whether something can be redone.
    #[property(get, set)]
    pub(super) can_redo: Cell<bool>,
    /// Whether an undo or a redo runs: a second waits for it.
    #[property(get, set)]
    pub(super) busy: Cell<bool>,
    /// What was done, as the model keeps it.
    pub(super) records: RefCell<undo::History>,
}

#[glib::object_subclass]
impl ObjectSubclass for History {
    const NAME: &'static str = "AtomosFilesHistory";
    type Type = super::History;
}

#[glib::derived_properties]
impl ObjectImpl for History {}
