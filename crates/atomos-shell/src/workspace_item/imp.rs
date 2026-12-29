// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The workspace item's subclass.

use std::cell::{Cell, RefCell};

use glib::prelude::*;
use glib::subclass::prelude::*;

/// The workspace item's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::WorkspaceItem)]
pub struct WorkspaceItem {
    /// Its index, counted from 0.
    #[property(get, construct_only)]
    pub(super) index: Cell<u32>,
    /// Its accessible name.
    #[property(get, construct_only)]
    pub(super) name: RefCell<String>,
    /// Whether it is the active one.
    #[property(get, construct_only)]
    pub(super) active: Cell<bool>,
}

#[glib::object_subclass]
impl ObjectSubclass for WorkspaceItem {
    const NAME: &'static str = "AtomosShellWorkspaceItem";
    type Type = super::WorkspaceItem;
}

#[glib::derived_properties]
impl ObjectImpl for WorkspaceItem {}
