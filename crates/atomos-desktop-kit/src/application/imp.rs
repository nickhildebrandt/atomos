// SPDX-License-Identifier: Apache-2.0

//! The application's subclass.

use std::cell::{OnceCell, RefCell};

use adw::subclass::prelude::*;

use crate::operations::Operations;
use crate::program::Program;

/// The application's subclass: what it was made of, set once as it is
/// made, and the work its windows show, there from the start.
#[derive(Debug)]
pub struct Application {
    /// The program.
    pub(super) program: OnceCell<&'static Program>,
    /// The work its windows show.
    pub(super) operations: Operations,
    /// The session bus connection and the object path GIO exported it at,
    /// once registered there: where the dock is told its progress from.
    pub(super) exported: RefCell<Option<(gio::DBusConnection, String)>>,
}

impl Default for Application {
    fn default() -> Self {
        Self {
            program: OnceCell::new(),
            operations: glib::Object::new(),
            exported: RefCell::default(),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Application {
    const NAME: &'static str = "AtomosKitApplication";
    type Type = super::Application;
    type ParentType = adw::Application;
}

impl ObjectImpl for Application {}

impl ApplicationImpl for Application {
    fn dbus_register(
        &self,
        connection: &gio::DBusConnection,
        object_path: &str,
    ) -> Result<(), glib::Error> {
        self.parent_dbus_register(connection, object_path)?;
        self.exported
            .replace(Some((connection.clone(), object_path.to_owned())));
        Ok(())
    }
}

impl GtkApplicationImpl for Application {}

impl AdwApplicationImpl for Application {}
