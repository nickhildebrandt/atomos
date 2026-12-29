// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/proctable.cpp`, `src/util.cpp`; ported to Rust, an
//! item kept and changed in place while its process lives.
//!
//! A process as the Processes page lists it: an item of its list models,
//! holding the model's value, the text each column shows of it (the
//! rulebook, R4.2), and its children in the dependencies' tree. An item is
//! kept while its process lives and changed in place by each table, so
//! that the list neither loses its selection nor jumps when a process ends
//! (upstream's issues #144 and #261).
//!
//! The columns' cells show [`Process::text`], bound to the item's
//! `revision`, which changes whenever any text does; each text is the
//! model's value written as upstream's cell functions write it
//! (`src/util.cpp`), by [`written`].

mod imp;

use std::cmp::Ordering;

use atomos_desktop_kit::numbers;
use atomos_quantity_notation::{NOT_KNOWN, Stored};
use atomos_system_monitor_model::priority;
use atomos_system_monitor_model::processes::{self, Column, Process as Value};
use atomos_system_monitor_model::signal::Target;
use atomos_system_monitor_model::text;
use glib::subclass::prelude::*;

use crate::dates;
use crate::messages;

glib::wrapper! {
    /// A process of the list.
    pub struct Process(ObjectSubclass<imp::Process>);
}

impl Process {
    /// The item of `value`, its start as seen at `now`, where the clock
    /// could be read.
    #[must_use]
    pub fn new(value: Value, now: Option<&glib::DateTime>) -> Self {
        let item: Self = glib::Object::new();
        item.set_value(value, now);
        item
    }

    /// Takes `value`, the same process as the next table has it, and
    /// changes the revision where any column's text changed.
    pub fn set_value(&self, value: Value, now: Option<&glib::DateTime>) {
        let imp = self.imp();
        let texts: Vec<String> = Column::ALL
            .iter()
            .map(|column| written(&value, *column, now))
            .collect();
        imp.pid.set(value.pid);
        if *imp.arguments.borrow() != value.arguments {
            imp.arguments.replace(value.arguments.clone());
            self.notify_arguments();
        }
        imp.value.replace(Some(value));
        if *imp.texts.borrow() != texts {
            imp.texts.replace(texts);
            imp.revision.set(imp.revision.get().wrapping_add(1));
            self.notify_revision();
        }
    }

    /// The model's value, as the last table had it.
    #[must_use]
    pub fn value(&self) -> Option<Value> {
        self.imp().value.borrow().clone()
    }

    /// What `column` shows of the process.
    #[must_use]
    pub fn text(&self, column: Column) -> String {
        let index = Column::ALL.iter().position(|own| *own == column);
        index
            .and_then(|index| self.imp().texts.borrow().get(index).cloned())
            .unwrap_or_default()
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

    /// The process as a signal is sent to it.
    #[must_use]
    pub fn target(&self) -> Option<Target> {
        self.imp().value.borrow().as_ref().map(Target::from)
    }

    /// Its children shown in the dependencies' tree.
    #[must_use]
    pub fn children(&self) -> gio::ListStore {
        self.imp().children.clone()
    }

    /// Sets whether it has no children shown, which hides its expander.
    pub fn set_leaf_shown(&self, leaf: bool) {
        if self.imp().leaf.replace(leaf) != leaf {
            self.notify_leaf();
        }
    }

    /// Whether its row was collapsed once, as upstream collapses the
    /// kernel's threads' parent when it is first shown.
    pub(crate) fn collapsed_once(&self) -> &std::cell::Cell<bool> {
        &self.imp().collapsed
    }
}

/// What `column` shows of `value`: its memory in binary units, what its disks
/// moved in decimal units, every quantity by the one writer of its kind
/// (§5d rule 55), the start as seen at `now` -- the dash where the clock
/// could not be read -- and the dash for what is not known (upstream's cell
/// functions, `src/util.cpp`); a measured nought is nought.
#[must_use]
pub fn written(value: &Value, column: Column, now: Option<&glib::DateTime>) -> String {
    let notation = numbers::notation();
    let known = |text: Option<&String>| text.map_or_else(|| NOT_KNOWN.to_owned(), Clone::clone);
    let memory = |bytes: u64| messages::memory(bytes, &notation);
    let stored = |bytes: Option<u64>| {
        bytes.map_or_else(
            || NOT_KNOWN.to_owned(),
            |bytes| Stored(bytes).written(&notation),
        )
    };
    match column {
        Column::Name => value.name.clone(),
        Column::User => value.user.clone(),
        Column::Status => messages::translated(value.state.status()),
        Column::VirtualMemory => memory(value.virtual_memory),
        Column::ResidentMemory => memory(value.resident_memory),
        Column::WritableMemory => value
            .writable_memory
            .map_or_else(|| NOT_KNOWN.to_owned(), memory),
        Column::SharedMemory => memory(value.shared_memory),
        Column::Cpu => messages::share(value.cpu, &notation),
        Column::CpuTime => messages::text(&text::duration(value.cpu_time)),
        Column::Started => now.map_or_else(
            || NOT_KNOWN.to_owned(),
            |now| dates::started(value.started, now),
        ),
        Column::Nice => value.nice.to_string(),
        Column::Pid => value.pid.to_string(),
        Column::SecurityContext => known(value.security_context.as_ref()),
        Column::CommandLine => value.arguments.clone(),
        Column::Memory => memory(value.memory),
        Column::WaitingChannel => known(value.waiting_channel.as_ref()),
        Column::ControlGroup => known(value.control_group.as_ref()),
        Column::DiskReadTotal => stored(value.disk_read_total),
        Column::DiskWriteTotal => stored(value.disk_write_total),
        Column::DiskRead => messages::disk_rate(value.disk_read, &notation),
        Column::DiskWrite => messages::disk_rate(value.disk_write, &notation),
        Column::Priority => messages::translated(priority::level(value.nice)),
    }
}
