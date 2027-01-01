// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! A provider's list served on its connection (decision 0262): `GetItems`
//! answers the list held, and every change of it is said whole by
//! `ItemsChanged`, to every listener -- the shell takes it only from the
//! connection that owns the provider's declared name.
//!
//! A provider serves at its application's object path, where its
//! `org.freedesktop.Application` is (the Desktop Entry Specification,
//! "Interfaces"): the registration lasts as long as the [`Served`] does.

use std::cell::RefCell;
use std::rc::Rc;

use atomos_shell_model::provided::Item;

use crate::interface::{Call, ITEMS_CHANGED, Interface};
use crate::items;

/// A list served at a path of a connection, for one interface.
#[derive(Debug)]
pub struct Served {
    /// What the registration's handler reads too.
    shared: Rc<Shared>,
    /// The registration, taken back when the list is dropped.
    registration: Option<gio::RegistrationId>,
}

/// What the registration's handler and the list share.
#[derive(Debug)]
struct Shared {
    connection: gio::DBusConnection,
    interface: Interface,
    path: String,
    items: RefCell<Vec<Item>>,
}

impl Served {
    /// Serves `interface` at `path` on `connection`, with no items.
    ///
    /// # Errors
    ///
    /// GIO's, where the introspection does not read or the object serves
    /// the interface already.
    pub fn on(
        connection: &gio::DBusConnection,
        path: &str,
        interface: Interface,
    ) -> Result<Self, glib::Error> {
        let shared = Rc::new(Shared {
            connection: connection.clone(),
            interface,
            path: path.to_owned(),
            items: RefCell::new(Vec::new()),
        });
        let held = Rc::downgrade(&shared);
        let registration = connection
            .register_object(path, &interface.info()?)
            .typed_method_call::<Call>()
            .invoke_and_return(move |_, _, call| match call {
                Call::GetItems => Ok(Some(glib::Variant::tuple_from_iter([items::written(
                    &held
                        .upgrade()
                        .map_or_default(|shared| shared.items.borrow().clone()),
                )]))),
            })
            .build()?;
        Ok(Self {
            shared,
            registration: Some(registration),
        })
    }

    /// The items held.
    #[must_use]
    pub fn items(&self) -> Vec<Item> {
        self.shared.items.borrow().clone()
    }

    /// Holds `items` in place of those held and, where they differ, says
    /// them by `ItemsChanged`: whether they did.
    ///
    /// # Errors
    ///
    /// GIO's, where the connection refuses the signal -- as it does once it
    /// has said `closed`; the items are held all the same, and `GetItems`
    /// answers them. A signal the connection took while it was closing
    /// never reaches the bus -- dropped with what the close found queued,
    /// or written to a socket already closed -- so no listener hears a list
    /// after its connection's close (measurement 0214).
    pub fn set(&self, items: Vec<Item>) -> Result<bool, glib::Error> {
        if *self.shared.items.borrow() == items {
            return Ok(false);
        }
        let said = glib::Variant::tuple_from_iter([items::written(&items)]);
        self.shared.items.replace(items);
        self.shared.connection.emit_signal(
            None,
            &self.shared.path,
            self.shared.interface.word(),
            ITEMS_CHANGED,
            Some(&said),
        )?;
        Ok(true)
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        // The connection may be closed already, and the object gone with
        // it: nothing is left to take back then.
        let connection = &self.shared.connection;
        self.registration
            .take()
            .into_iter()
            .for_each(|registration| {
                let _ = connection.unregister_object(registration);
            });
    }
}
