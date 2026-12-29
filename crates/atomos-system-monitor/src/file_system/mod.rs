// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/disk.c`; ported to Rust, the sizes' texts bound to the
//! labels.
//!
//! A file system as the File Systems page lists it (upstream's `GsmDisk`,
//! `src/disk.c`): an item of its `gio::ListModel`, the model's value as
//! properties, which the columns' sorters read, and the texts of its sizes,
//! which their labels are bound to (the rulebook, R4.2 and R4.3).

mod imp;

use atomos_system_monitor_model::file_systems::FileSystem as Value;

use crate::messages;

glib::wrapper! {
    /// A file system of the list.
    pub struct FileSystem(ObjectSubclass<imp::FileSystem>);
}

impl FileSystem {
    /// The item of `value`.
    #[must_use]
    pub fn new(value: &Value) -> Self {
        glib::Object::builder()
            .property("device", &value.device)
            .property("directory", value.directory.to_string_lossy().as_ref())
            .property("kind", &value.kind)
            .property("total", value.total)
            .property("free", value.free)
            .property("available", value.available)
            .property("used", value.used)
            .property(
                "total-text",
                messages::size(value.total, messages::Units::default()),
            )
            .property(
                "free-text",
                messages::size(value.free, messages::Units::default()),
            )
            .property(
                "available-text",
                messages::size(value.available, messages::Units::default()),
            )
            .property(
                "used-text",
                messages::size(value.used, messages::Units::default()),
            )
            .property("fraction", value.fraction())
            .build()
    }
}
