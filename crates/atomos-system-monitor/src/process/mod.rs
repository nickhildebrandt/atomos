// SPDX-License-Identifier: GPL-3.0-or-later

//! A process as the Processes page lists it: an item of its
//! `gio::ListModel`, holding the model's value and the texts of its
//! columns as properties, which the columns' labels are bound to (the
//! rulebook, R4.2 and R4.3). An item is kept while its process lives and
//! changed in place by each table, so that the list neither loses its
//! selection nor jumps when a process ends (upstream's issues #144 and
//! #261).

mod imp;

use std::cmp::Ordering;

use atomos_system_monitor_model::processes::{self, Column, Process as Value, Shown};
use atomos_system_monitor_model::signal::Target;
use glib::subclass::prelude::*;

use crate::messages;

glib::wrapper! {
    /// A process of the list.
    pub struct Process(ObjectSubclass<imp::Process>);
}

impl Process {
    /// The item of `value`.
    #[must_use]
    pub fn new(value: Value) -> Self {
        let item: Self = glib::Object::new();
        item.set_value(value);
        item
    }

    /// Takes `value`, the same process as the next table has it, and
    /// notifies each text that changed.
    pub fn set_value(&self, value: Value) {
        let imp = self.imp();
        imp.pid.set(value.pid);
        imp.written(&imp.id, value.pid.to_string(), "id");
        imp.written(&imp.name, value.name.clone(), "name");
        imp.written(&imp.cpu, messages::percentage(value.cpu), "cpu");
        imp.written(&imp.memory, messages::size(value.memory), "memory");
        imp.written(&imp.disk_read, messages::rate(value.disk_read), "disk-read");
        imp.written(
            &imp.disk_write,
            messages::rate(value.disk_write),
            "disk-write",
        );
        imp.written(&imp.arguments, value.arguments.clone(), "arguments");
        imp.value.replace(Some(value));
    }

    /// How this process sorts against `other` by `column`, the model's
    /// order of the column.
    #[must_use]
    pub fn compared(&self, other: &Self, column: Column) -> Ordering {
        match (
            self.imp().value.borrow().as_ref(),
            other.imp().value.borrow().as_ref(),
        ) {
            (Some(one), Some(another)) => processes::compare(column, one, another),
            (one, another) => one.is_some().cmp(&another.is_some()),
        }
    }

    /// Whether the list shows this process: one of those `shown` chooses,
    /// for the person of `own_uid`, that `query` matches.
    #[must_use]
    pub fn is_shown(&self, shown: Shown, own_uid: u32, query: &str) -> bool {
        self.imp()
            .value
            .borrow()
            .as_ref()
            .is_some_and(|value| shown.shows(value, own_uid) && processes::matches(value, query))
    }

    /// The process as a signal is sent to it.
    #[must_use]
    pub fn target(&self) -> Option<Target> {
        self.imp().value.borrow().as_ref().map(Target::from)
    }
}
