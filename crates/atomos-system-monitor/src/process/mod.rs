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

use atomos_system_monitor_model::priority;
use atomos_system_monitor_model::processes::{self, Column, Process as Value};
use atomos_system_monitor_model::signal::Target;
use atomos_system_monitor_model::text;
use glib::subclass::prelude::*;

use crate::dates;
use crate::messages::{self, Units};

glib::wrapper! {
    /// A process of the list.
    pub struct Process(ObjectSubclass<imp::Process>);
}

impl Process {
    /// The item of `value`, its sizes written in `units`, its start as seen
    /// at `now`, where the clock could be read.
    #[must_use]
    pub fn new(value: Value, units: Units, now: Option<&glib::DateTime>) -> Self {
        let item: Self = glib::Object::new();
        item.set_value(value, units, now);
        item
    }

    /// Takes `value`, the same process as the next table has it, and
    /// changes the revision where any column's text changed.
    pub fn set_value(&self, value: Value, units: Units, now: Option<&glib::DateTime>) {
        let imp = self.imp();
        let texts: Vec<String> = Column::ALL
            .iter()
            .map(|column| written(&value, *column, units, now))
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

    /// Writes its texts anew, in `units` and as seen at `now`: nothing
    /// where it was made without its value, as GObject lets any be made.
    pub fn rewritten(&self, units: Units, now: Option<&glib::DateTime>) {
        let value = self.value();
        if let Some(value) = value {
            self.set_value(value, units, now);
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

/// What `column` shows of `value`: sizes in `units`, the start as seen at
/// `now` -- the dash where the clock could not be read -- and the dash for
/// what is nought or not known (upstream's cell functions, `src/util.cpp`).
#[must_use]
pub fn written(
    value: &Value,
    column: Column,
    units: Units,
    now: Option<&glib::DateTime>,
) -> String {
    let known =
        |text: Option<&String>| text.map_or_else(|| messages::NONE.to_owned(), Clone::clone);
    let size = |bytes: Option<u64>| {
        bytes.map_or_else(
            || messages::NONE.to_owned(),
            |bytes| messages::size(bytes, units),
        )
    };
    match column {
        Column::Name => value.name.clone(),
        Column::User => value.user.clone(),
        Column::Status => messages::translated(value.state.status()),
        Column::VirtualMemory => messages::size(value.virtual_memory, units),
        Column::ResidentMemory => messages::size(value.resident_memory, units),
        Column::WritableMemory => size(value.writable_memory),
        Column::SharedMemory => messages::size(value.shared_memory, units),
        Column::Cpu => messages::percentage(value.cpu),
        Column::CpuTime => messages::text(&text::duration(value.cpu_time)),
        Column::Started => now.map_or_else(
            || messages::NONE.to_owned(),
            |now| dates::started(value.started, now),
        ),
        Column::Nice => value.nice.to_string(),
        Column::Pid => value.pid.to_string(),
        Column::SecurityContext => known(value.security_context.as_ref()),
        Column::CommandLine => value.arguments.clone(),
        Column::Memory => messages::size(value.memory, units),
        Column::WaitingChannel => known(value.waiting_channel.as_ref()),
        Column::ControlGroup => known(value.control_group.as_ref()),
        Column::DiskReadTotal => size(value.disk_read_total),
        Column::DiskWriteTotal => size(value.disk_write_total),
        Column::DiskRead => messages::rate(value.disk_read, units),
        Column::DiskWrite => messages::rate(value.disk_write, units),
        Column::Priority => messages::translated(priority::level(value.nice)),
    }
}

#[cfg(test)]
mod tests {
    use super::{Column, Process, Units};

    #[test]
    fn an_item_made_without_its_value_writes_nothing_anew() {
        let item: Process = glib::Object::new();
        item.rewritten(
            Units {
                iec: true,
                bits: false,
            },
            None,
        );
        assert_eq!(item.value(), None);
        assert_eq!(item.text(Column::Name), "");
        assert_eq!(item.revision(), 0);
    }
}
