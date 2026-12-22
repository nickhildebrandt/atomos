// SPDX-License-Identifier: GPL-3.0-or-later

//! The service's subclass of `GApplication`.

use std::cell::{OnceCell, RefCell};
use std::rc::Rc;

use atomos_journal::Priority;
use atomos_shell_interface::serving::Served;
use gio::subclass::prelude::*;

use super::Setup;
use crate::engine::Engine;
use crate::journal;

/// The service's subclass of `GApplication`.
#[derive(Debug, Default)]
pub struct Service {
    /// How it is set up: its clocks, its bell, its wake and its file;
    /// taken when it starts.
    pub(super) setup: RefCell<Option<Setup>>,
    /// What it does, once started.
    pub(super) engine: OnceCell<Rc<Engine>>,
    /// The connection its interface is served on, while it is.
    pub(super) connection: RefCell<Option<gio::DBusConnection>>,
    /// The interface's registration on that connection.
    pub(super) registration: RefCell<Option<gio::RegistrationId>>,
    /// The live items, served on that connection (decision 0262).
    pub(super) live: RefCell<Option<Served>>,
    /// The hold on the application while anything is pending or rings.
    pub(super) held: RefCell<Option<gio::ApplicationHoldGuard>>,
    /// Whether it failed to start.
    pub(super) failed: std::cell::Cell<bool>,
}

#[glib::object_subclass]
impl ObjectSubclass for Service {
    const NAME: &'static str = "AtomosClocksAlarmsService";
    type Type = super::Service;
    type ParentType = gio::Application;
}

impl ObjectImpl for Service {}

impl ApplicationImpl for Service {
    fn startup(&self) {
        self.parent_startup();
        self.obj().started();
    }

    fn activate(&self) {
        // Activated -- a notification's body clicked -- the service has no
        // window to show; its being started is all an activation does.
        self.parent_activate();
    }

    fn shutdown(&self) {
        // The interface is withdrawn here rather than in `dbus_unregister`,
        // which GApplication also calls as it is finalised, when it can no
        // longer be reached as an object.
        self.live.take();
        if let Some(connection) = self.connection.take()
            && let Some(registration) = self.registration.take()
        {
            journal::failed_if(
                connection.unregister_object(registration),
                Priority::Warning,
                "the interface could not be withdrawn",
            );
        }
        self.obj().stopped();
        self.parent_shutdown();
    }

    fn dbus_register(
        &self,
        connection: &gio::DBusConnection,
        object_path: &str,
    ) -> Result<(), glib::Error> {
        self.parent_dbus_register(connection, object_path)?;
        self.obj().served(connection, object_path)
    }
}
