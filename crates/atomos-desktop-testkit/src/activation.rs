// SPDX-License-Identifier: Apache-2.0

//! A fake app reached by D-Bus activation, on the display's own session
//! bus ([`crate::display`]): it owns its well-known name, serves
//! `org.freedesktop.Application` at the object path the name makes, and
//! records each call -- `Activate`, `Open`, `ActivateAction` -- with its
//! parameters, or refuses each while it is told to. A test reads back what
//! a launcher asked it, and with which activation token.
//!
//! The app serves on a connection of its own, on the test's main thread:
//! a launcher's call is answered as the test's main loop turns, as a
//! `block_on` or a wait for a condition turns it. Dropped, it closes its
//! connection, and its name and object leave the bus with it.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use atomos_desktop_kit::launch;
use gtk::gio;
use gtk::glib;
use gtk::prelude::*;

/// The interface an activatable app serves (the Desktop Entry
/// Specification, "D-Bus Activation").
const APPLICATION: &str = r#"<node>
  <interface name="org.freedesktop.Application">
    <method name="Activate">
      <arg type="a{sv}" direction="in"/>
    </method>
    <method name="Open">
      <arg type="as" direction="in"/>
      <arg type="a{sv}" direction="in"/>
    </method>
    <method name="ActivateAction">
      <arg type="s" direction="in"/>
      <arg type="av" direction="in"/>
      <arg type="a{sv}" direction="in"/>
    </method>
  </interface>
</node>"#;

/// The error a refusing app answers with.
pub const REFUSAL: &str = "org.freedesktop.DBus.Error.Failed";

/// The bus's answer to `RequestName` that the name is the caller's now.
const PRIMARY_OWNER: u32 = 1;

/// `RequestName`'s flag that the caller does not wait in a queue for a
/// name another owns.
const DO_NOT_QUEUE: u32 = 4;

/// Why the app could not be served.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The session bus, a connection to it, the interface or the object
    /// could not be had.
    #[error("the app could not be served on the session bus")]
    Unserved(#[source] glib::Error),
    /// The interface's description names no interface of its name.
    #[error("the description of {} names no such interface", launch::INTERFACE)]
    Interface,
    /// The name is another's.
    #[error("the name {name} is another's")]
    Taken {
        /// The name asked for.
        name: String,
    },
}

/// A fake activatable app, serving until it is dropped.
#[derive(Debug)]
pub struct App {
    /// Each call it was made: its method and parameters, in order.
    asked: Rc<RefCell<Vec<(String, glib::Variant)>>>,
    /// Whether it refuses the calls made from now on.
    refusing: Rc<Cell<bool>>,
    /// The connection it serves on, closed as it is dropped.
    connection: gio::DBusConnection,
}

impl App {
    /// The app `name`, serving on the session bus once this returns.
    ///
    /// # Errors
    ///
    /// [`Error`] where the app could not be served on the session bus, or
    /// its name is another's.
    pub fn served(name: &str) -> Result<Self, Error> {
        let address =
            gio::dbus_address_get_for_bus_sync(gio::BusType::Session, gio::Cancellable::NONE)
                .map_err(Error::Unserved)?;
        let connection = gio::DBusConnection::for_address_sync(
            &address,
            gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
                | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
            None,
            gio::Cancellable::NONE,
        )
        .map_err(Error::Unserved)?;
        let node = gio::DBusNodeInfo::for_xml(APPLICATION).map_err(Error::Unserved)?;
        let app = Self {
            asked: Rc::default(),
            refusing: Rc::default(),
            connection,
        };
        let (asked, refusing) = (app.asked.clone(), app.refusing.clone());
        let interface = node
            .lookup_interface(launch::INTERFACE)
            .ok_or(Error::Interface)?;
        // The registration lasts as long as the connection: the app's.
        let _registration = app
            .connection
            .register_object(&launch::object_path(name), &interface)
            .method_call(move |_, _, _, _, method, parameters, invocation| {
                asked.borrow_mut().push((method.to_owned(), parameters));
                if refusing.get() {
                    invocation.return_dbus_error(REFUSAL, "Refused by the test.");
                } else {
                    invocation.return_value(None);
                }
            })
            .build()
            .map_err(Error::Unserved)?;
        let owned = app
            .connection
            .call_sync(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "RequestName",
                Some(&(name, DO_NOT_QUEUE).to_variant()),
                None,
                gio::DBusCallFlags::NONE,
                -1,
                gio::Cancellable::NONE,
            )
            .map_err(Error::Unserved)?;
        if owned.get::<(u32,)>() != Some((PRIMARY_OWNER,)) {
            return Err(Error::Taken {
                name: name.to_owned(),
            });
        }
        Ok(app)
    }

    /// Makes the app refuse the calls made from now on, or answer them.
    pub fn refuse(&self, refusing: bool) {
        self.refusing.set(refusing);
    }

    /// The platform data of each `Activate` it was asked, in order.
    #[must_use]
    pub fn activated(&self) -> Vec<glib::VariantDict> {
        self.asked
            .borrow()
            .iter()
            .filter(|(method, _)| method == launch::ACTIVATE)
            .map(|(_, parameters)| glib::VariantDict::new(Some(&parameters.child_value(0))))
            .collect()
    }

    /// The URIs and platform data of each `Open` it was asked, in order.
    #[must_use]
    pub fn opened(&self) -> Vec<(Vec<String>, glib::VariantDict)> {
        self.asked
            .borrow()
            .iter()
            .filter(|(method, _)| method == launch::OPEN)
            .map(|(_, parameters)| {
                (
                    parameters.child_value(0).get().unwrap_or_default(),
                    glib::VariantDict::new(Some(&parameters.child_value(1))),
                )
            })
            .collect()
    }

    /// The name and the string target, where it has one, of each
    /// `ActivateAction` it was asked, in order: an action a notification's
    /// button or a shell's provider ran.
    #[must_use]
    pub fn actions(&self) -> Vec<(String, Option<String>)> {
        self.asked
            .borrow()
            .iter()
            .filter(|(method, _)| method == ACTIVATE_ACTION)
            .map(|(_, parameters)| {
                let target = parameters
                    .child_value(1)
                    .iter()
                    .next()
                    .and_then(|target| target.as_variant())
                    .and_then(|target| target.str().map(str::to_owned));
                (parameters.child_value(0).get().unwrap_or_default(), target)
            })
            .collect()
    }

    /// The connection it serves on: a test serves another interface of
    /// the app's on it, as the app would on its own.
    #[must_use]
    pub const fn connection(&self) -> &gio::DBusConnection {
        &self.connection
    }
}

/// The method that runs an action of the app.
const ACTIVATE_ACTION: &str = "ActivateAction";

impl Drop for App {
    fn drop(&mut self) {
        // Its name and object leave the bus with the connection.
        let _ = self.connection.close_sync(gio::Cancellable::NONE);
    }
}

/// The activation token of platform `data` under both its keys -- GTK 4's
/// and GTK 3's -- where it holds them.
#[must_use]
pub fn tokens(data: &glib::VariantDict) -> (Option<String>, Option<String>) {
    let token = |key: &str| data.lookup::<String>(key).ok().flatten();
    (token(launch::ACTIVATION_TOKEN), token(launch::STARTUP_ID))
}
