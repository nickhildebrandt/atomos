// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/disk.c`; ported to Rust, the sizes' texts bound to the
//! labels.
//!
//! A file system as the File Systems page lists it (upstream's `GsmDisk`,
//! `src/disk.c`): an item of its `gio::ListModel`, the model's value as
//! properties, which the columns' sorters read, and the texts of its sizes,
//! which their labels are bound to (the rulebook, R4.2 and R4.3): in
//! decimal units, as a drive is sold, by the one writer of what is stored
//! (§5d rule 55).

mod imp;

use atomos_desktop_kit::numbers;
use atomos_quantity_notation::Stored;
use atomos_system_monitor_model::file_systems::FileSystem as Value;

glib::wrapper! {
    /// A file system of the list.
    pub struct FileSystem(ObjectSubclass<imp::FileSystem>);
}

impl FileSystem {
    /// The item of `value`.
    #[must_use]
    pub fn new(value: &Value) -> Self {
        let notation = numbers::notation();
        let stored = |bytes: u64| Stored(bytes).written(&notation);
        glib::Object::builder()
            .property("device", &value.device)
            .property("directory", value.directory.to_string_lossy().as_ref())
            .property("kind", &value.kind)
            .property("total", value.total)
            .property("free", value.free)
            .property("available", value.available)
            .property("used", value.used)
            .property("total-text", stored(value.total))
            .property("free-text", stored(value.free))
            .property("available-text", stored(value.available))
            .property("used-text", stored(value.used))
            .property("fraction", value.fraction())
            .build()
    }
}
