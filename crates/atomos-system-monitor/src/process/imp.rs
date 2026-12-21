// SPDX-License-Identifier: GPL-3.0-or-later

//! The process item's subclass: the model's value and the texts its
//! columns show.

use std::cell::{Cell, RefCell};

use adw::subclass::prelude::*;
use atomos_system_monitor_model::processes::Process as Value;
use gtk::prelude::*;

/// The process item's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::Process)]
pub struct Process {
    /// The model's value, as the last table had it.
    pub(super) value: RefCell<Option<Value>>,
    /// Its ID.
    #[property(get)]
    pub(super) pid: Cell<u32>,
    /// Its ID, written.
    #[property(get)]
    pub(super) id: RefCell<String>,
    /// Its name.
    #[property(get)]
    pub(super) name: RefCell<String>,
    /// Its share of the processors, written.
    #[property(get)]
    pub(super) cpu: RefCell<String>,
    /// Its memory, written.
    #[property(get)]
    pub(super) memory: RefCell<String>,
    /// What it read from disks a second, written.
    #[property(get)]
    pub(super) disk_read: RefCell<String>,
    /// What it wrote to disks a second, written.
    #[property(get)]
    pub(super) disk_write: RefCell<String>,
    /// Its command line, as its tooltip.
    #[property(get)]
    pub(super) arguments: RefCell<String>,
}

#[glib::object_subclass]
impl ObjectSubclass for Process {
    const NAME: &'static str = "AtomosSystemMonitorProcess";
    type Type = super::Process;
}

#[glib::derived_properties]
impl ObjectImpl for Process {}

impl Process {
    /// Sets the text `field` keeps to `text`, and notifies `property`
    /// where it changed.
    pub(super) fn written(&self, field: &RefCell<String>, text: String, property: &str) {
        if *field.borrow() != text {
            field.replace(text);
            self.obj().notify(property);
        }
    }
}
