// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/proctable.cpp`; ported to Rust as a GTK 4 subclass.
//!
//! The process item's subclass: the model's value, the texts its columns
//! show and its children in the dependencies' tree.

use std::cell::{Cell, RefCell};

use adw::subclass::prelude::*;
use atomos_system_monitor_model::processes::Process as Value;
use gtk::prelude::*;

/// The process item's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::Process)]
pub struct Process {
    /// The model's value, as the last table had it.
    pub(super) value: RefCell<Option<Value>>,
    /// The text of each column, in the model's order of the columns.
    pub(super) texts: RefCell<Vec<String>>,
    /// Its ID.
    #[property(get)]
    pub(super) pid: Cell<u32>,
    /// Its command line, its name's tooltip.
    #[property(get)]
    pub(super) arguments: RefCell<String>,
    /// Changes whenever a column's text does, which the cells are bound to.
    #[property(get)]
    pub(super) revision: Cell<u64>,
    /// Whether it has no children shown, which hides its expander.
    #[property(get)]
    pub(super) leaf: Cell<bool>,
    /// Its children shown in the dependencies' tree.
    pub(super) children: gio::ListStore,
    /// Whether its row was collapsed once.
    pub(super) collapsed: Cell<bool>,
}

impl Default for Process {
    fn default() -> Self {
        Self {
            value: RefCell::default(),
            texts: RefCell::default(),
            pid: Cell::default(),
            arguments: RefCell::default(),
            revision: Cell::default(),
            leaf: Cell::new(true),
            children: gio::ListStore::new::<super::Process>(),
            collapsed: Cell::default(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Process {
    const NAME: &'static str = "AtomosSystemMonitorProcess";
    type Type = super::Process;
}

#[glib::derived_properties]
impl ObjectImpl for Process {}
