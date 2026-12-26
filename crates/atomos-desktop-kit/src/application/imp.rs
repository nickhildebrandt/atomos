// SPDX-License-Identifier: Apache-2.0

//! The application's subclass.

use std::cell::{OnceCell, RefCell};

use adw::prelude::*;
use adw::subclass::prelude::*;

use crate::operations::Operations;
use crate::program::Program;

/// The application's subclass: what it was made of, set once as it is
/// made.
#[derive(Debug, Default)]
pub struct Application {
    /// The program.
    pub(super) program: OnceCell<&'static Program>,
    /// The work its windows show.
    pub(super) operations: OnceCell<Operations>,
    /// The session bus connection and the object path GIO exported it at,
    /// once registered there: where the dock is told its progress from.
    pub(super) exported: RefCell<Option<(gio::DBusConnection, String)>>,
    /// Its settings, opened as it was launched, or given by a caller that
    /// opened them itself.
    pub(super) settings: RefCell<Option<gio::Settings>>,
    /// What is served on the bus as the application registers there,
    /// before its name is asked for ([`crate::program::on_registration`]).
    pub(super) registrations: RefCell<Vec<super::Registration>>,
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
        let application = self.obj();
        for serve in self.registrations.borrow().iter() {
            (serve.0)(application.upcast_ref(), connection, object_path);
        }
        Ok(())
    }
}

impl GtkApplicationImpl for Application {}

impl AdwApplicationImpl for Application {}
