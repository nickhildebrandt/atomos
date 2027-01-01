// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! A variable or a function as the popovers' list models hold it: its
//! name, what the row shows after it, and the definition its edit key puts
//! in the display. The popovers' rows are made from it.

mod imp;

glib::wrapper! {
    /// A variable or a function of a popover's list.
    pub struct NameItem(ObjectSubclass<imp::NameItem>);
}

impl NameItem {
    /// An item of a name, what follows it, and its definition, empty for a
    /// variable.
    #[must_use]
    pub fn new(name: &str, details: &str, definition: &str) -> Self {
        glib::Object::builder()
            .property("name", name)
            .property("details", details)
            .property("definition", definition)
            .build()
    }
}
