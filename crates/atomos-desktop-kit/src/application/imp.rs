// SPDX-License-Identifier: Apache-2.0

//! The application's subclass.

use std::cell::{OnceCell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_journal::Priority;
use atomos_journal::message::desktop::APP_WATCHDOG_NOT_STARTED;
use atomos_monotonic::Monotonic;
use atomos_watchdog::{Pacing, Watchdog};

use crate::operations::Operations;
use crate::program::Program;
use crate::watchdog;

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
    /// The watchdog of its main loop, started as it starts up.
    pub(super) watchdog: OnceCell<Rc<Watchdog>>,
}

#[glib::object_subclass]
impl ObjectSubclass for Application {
    const NAME: &'static str = "AtomosKitApplication";
    type Type = super::Application;
    type ParentType = adw::Application;
}

impl ObjectImpl for Application {}

impl ApplicationImpl for Application {
    fn startup(&self) {
        self.parent_startup();
        // The thread that starts the application up is the one its main
        // loop runs on.
        let started = atomos_syscall::thread::gettid()
            .map_err(std::io::Error::from)
            .and_then(|main| {
                let identifier = self.obj().application_id().unwrap_or_default();
                Watchdog::start(
                    &identifier,
                    main,
                    atomos_journal::Process,
                    Arc::new(Monotonic),
                    Pacing::Itself,
                )
            });
        atomos_journal::failed_if(
            &started.map(|started| {
                let started = Rc::new(started);
                let _before = watchdog::watch_main_loop(Some(Rc::clone(&started)));
                let _ = self.watchdog.set(started);
            }),
            Priority::Warning,
            &APP_WATCHDOG_NOT_STARTED,
            "the main loop's watchdog could not be started",
        );
    }

    fn shutdown(&self) {
        // Its loop answers no more from here on: the watchdog stops first,
        // so that the work of quitting -- its last windows closed, its
        // state saved -- is no wait it says.
        self.watchdog
            .get()
            .iter()
            .for_each(|watching| watching.stop());
        self.parent_shutdown();
    }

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

impl GtkApplicationImpl for Application {
    fn window_added(&self, window: &gtk::Window) {
        self.parent_window_added(window);
        // Each window of an app whose watchdog started.
        self.watchdog
            .get()
            .iter()
            .for_each(|watching| watchdog::watch_window(window, watching));
    }
}

impl AdwApplicationImpl for Application {}
