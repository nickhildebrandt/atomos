// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/disk.c`; ported to Rust as a GTK 4 subclass.
//!
//! The file system item's subclass: what the File Systems page shows of
//! one.

use std::cell::{Cell, RefCell};

use adw::subclass::prelude::*;
use gtk::prelude::*;

/// The file system item's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::FileSystem)]
pub struct FileSystem {
    /// What is mounted: its device, or the source the kernel names.
    #[property(get, set)]
    pub(super) device: RefCell<String>,
    /// Where it is mounted.
    #[property(get, set)]
    pub(super) directory: RefCell<String>,
    /// Its file system's type.
    #[property(get, set)]
    pub(super) kind: RefCell<String>,
    /// Its size, in bytes.
    #[property(get, set)]
    pub(super) total: Cell<u64>,
    /// What is free, the root's reserve too, in bytes.
    #[property(get, set)]
    pub(super) free: Cell<u64>,
    /// What is free to an unprivileged user, in bytes.
    #[property(get, set)]
    pub(super) available: Cell<u64>,
    /// What is used, in bytes.
    #[property(get, set)]
    pub(super) used: Cell<u64>,
    /// Its size, written.
    #[property(get, set)]
    pub(super) total_text: RefCell<String>,
    /// What is free, the root's reserve too, written.
    #[property(get, set)]
    pub(super) free_text: RefCell<String>,
    /// What is free to an unprivileged user, written.
    #[property(get, set)]
    pub(super) available_text: RefCell<String>,
    /// What is used, written.
    #[property(get, set)]
    pub(super) used_text: RefCell<String>,
    /// What is used of what a user may fill, upstream's percentage.
    #[property(get, set)]
    pub(super) fraction: Cell<f64>,
}

#[glib::object_subclass]
impl ObjectSubclass for FileSystem {
    const NAME: &'static str = "AtomosSystemMonitorFileSystem";
    type Type = super::FileSystem;
}

#[glib::derived_properties]
impl ObjectImpl for FileSystem {}
