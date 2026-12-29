// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/fr-window.c`; ported to Rust as a list model's
//! item in place of a `GtkListStore` row.
//!
//! The list row's subclass.

use std::cell::{Cell, RefCell};

use adw::subclass::prelude::*;
use atomos_archive::name::Name;
use glib::prelude::*;

/// The row's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::Item)]
pub struct Item {
    /// Its name, the last part of its path.
    #[property(get, set)]
    pub(super) name: RefCell<String>,
    /// What the size column sorts it by: a file's bytes, a folder's
    /// count of the members directly in it, which its cell shows.
    #[property(get, set)]
    pub(super) size: Cell<u64>,
    /// Its size, written for a person.
    #[property(get, set)]
    pub(super) size_text: RefCell<String>,
    /// Its type, described.
    #[property(get, set)]
    pub(super) kind: RefCell<String>,
    /// Its modification time, in seconds since the epoch; 0 where none
    /// is known.
    #[property(get, set)]
    pub(super) time: Cell<i64>,
    /// Its modification time, written.
    #[property(get, set)]
    pub(super) modified: RefCell<String>,
    /// The folder it lies in, from the archive's top.
    #[property(get, set)]
    pub(super) location: RefCell<String>,
    /// What the hidden columns of the narrow list show, in one line under
    /// its name.
    #[property(get, set)]
    pub(super) details: RefCell<String>,
    /// Whether it is a folder.
    #[property(get, set)]
    pub(super) folder: Cell<bool>,
    /// Its icon.
    #[property(get, set)]
    pub(super) icon: RefCell<Option<gio::Icon>>,
    /// Its path in the archive.
    pub(super) path: RefCell<Name>,
}

#[glib::object_subclass]
impl ObjectSubclass for Item {
    const NAME: &'static str = "AtomosArchiveManagerItem";
    type Type = super::Item;
}

#[glib::derived_properties]
impl ObjectImpl for Item {}
