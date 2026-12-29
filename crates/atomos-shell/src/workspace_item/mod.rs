// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! A workspace as the Activities button's dots and the overview's strip
//! show it: its index, its name, and whether it is the active one.

mod imp;

glib::wrapper! {
    /// A workspace.
    pub struct WorkspaceItem(ObjectSubclass<imp::WorkspaceItem>);
}

impl WorkspaceItem {
    /// The workspace of `index`, counted from 0, `name` its accessible
    /// name, active or not.
    #[must_use]
    pub fn new(index: u32, name: &str, active: bool) -> Self {
        glib::Object::builder()
            .property("index", index)
            .property("name", name)
            .property("active", active)
            .build()
    }
}
