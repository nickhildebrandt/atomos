// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-view-item.c`, `src/nautilus-file.c`;
//! ported to Rust as the view model's subclass.
//!
//! The item's subclass.

use std::cell::{Cell, OnceCell, RefCell};
use std::path::PathBuf;

use adw::subclass::prelude::*;
use glib::prelude::*;

/// The item's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::Item)]
pub struct Item {
    /// Its name, as a person reads it.
    #[property(get, set)]
    pub(super) name: RefCell<String>,
    /// Its type's icon.
    #[property(get, set)]
    pub(super) icon: RefCell<Option<gio::Icon>>,
    /// Its thumbnail, once the thumbnailer made one.
    #[property(get, set, nullable)]
    pub(super) thumbnail: RefCell<Option<gtk::gdk::Paintable>>,
    /// Its size in bytes; nought for a folder.
    #[property(get, set)]
    pub(super) size: Cell<u64>,
    /// Its size, written for a person; empty for a folder.
    #[property(get, set)]
    pub(super) size_text: RefCell<String>,
    /// Its modification time, in seconds since the epoch; `i64::MIN`
    /// where none is known.
    #[property(get, set, default = i64::MIN)]
    pub(super) modified: Cell<i64>,
    /// Its modification time, written.
    #[property(get, set)]
    pub(super) modified_text: RefCell<String>,
    /// Its content type.
    #[property(get, set)]
    pub(super) content_type: RefCell<String>,
    /// Its type, described.
    #[property(get, set)]
    pub(super) kind: RefCell<String>,
    /// The folder it lies in, written, where a view lists files of many
    /// folders: a search's, Recent, Starred and the trash.
    #[property(get, set)]
    pub(super) location: RefCell<String>,
    /// What a narrow list writes under its name: its folder where many are
    /// listed, its size and its modification time.
    #[property(get, set)]
    pub(super) details: RefCell<String>,
    /// Whether it is a folder, or a link to one.
    #[property(get, set)]
    pub(super) folder: Cell<bool>,
    /// Whether it is hidden.
    #[property(get, set)]
    pub(super) hidden: Cell<bool>,
    /// Whether it is starred.
    #[property(get, set)]
    pub(super) starred: Cell<bool>,
    /// Its path.
    pub(super) path: RefCell<PathBuf>,
    /// Its name's key in the one order of names of a list of files, made
    /// once, when the view first sorts it.
    pub(super) name_key: OnceCell<String>,
}

#[glib::object_subclass]
impl ObjectSubclass for Item {
    const NAME: &'static str = "AtomosFilesItem";
    type Type = super::Item;
}

#[glib::derived_properties]
impl ObjectImpl for Item {}
