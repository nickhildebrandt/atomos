// SPDX-License-Identifier: GPL-3.0-or-later

//! A provider's list served (decision 0262): `GetItems` answers the list
//! held, and every change of it is said whole by `ItemsChanged`, to every
//! listener -- the shell takes it only from the connection that owns the
//! provider's declared name.
//!
//! A provider serves at its application's object path, where its
//! `org.freedesktop.Application` is (the Desktop Entry Specification,
//! "Interfaces"), on the connection that owns its name: the list is what
//! `atomos-dbus` serves the object by ([`Implementation`]), on the
//! connection's driver -- atomos's event loop
//! (`atomos_dbus::dispatch::Dispatcher::serve`), or, in a program of GTK's
//! until its port, the connection GLib keeps, which carries the messages
//! the list makes -- and [`List::set`] hands back the signal each change
//! is said by, for that driver to send.

use atomos_dbus::description::{Interface as Described, Method, Property};
use atomos_dbus::message::{self, Message};
use atomos_dbus::served::{Implementation, Outcome};
use atomos_dbus::value::Value;
use atomos_shell_model::provided::Item;

use crate::interface::{self, Interface};

/// A list served at a path, for one interface.
#[derive(Debug)]
pub struct List {
    interface: Interface,
    path: String,
    items: Vec<Item>,
}

impl List {
    /// The list of `interface` served at `path`, with no items.
    #[must_use]
    pub fn new(interface: Interface, path: &str) -> Self {
        Self {
            interface,
            path: path.to_owned(),
            items: Vec::new(),
        }
    }

    /// The interface it is served by.
    #[must_use]
    pub const fn interface(&self) -> Interface {
        self.interface
    }

    /// The path it is served at.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The items held.
    #[must_use]
    pub fn items(&self) -> &[Item] {
        &self.items
    }

    /// Holds `items` in place of those held and, where they differ, hands
    /// back the `ItemsChanged` that says them, for the connection to send;
    /// none where they do not differ.
    ///
    /// # Errors
    ///
    /// `atomos-dbus`'s, where the path the list is served at is no object
    /// path -- its driver refused to serve it there already; the items are
    /// held all the same, and `GetItems` answers them.
    pub fn set(&mut self, items: Vec<Item>) -> Result<Option<Message>, message::Error> {
        if self.items == items {
            return Ok(None);
        }
        self.items = items;
        self.interface
            .items_changed(&self.path, &self.items)
            .map(Some)
    }
}

impl Implementation for List {
    /// `GetItems`, the one method: the items held.
    fn call(&mut self, _: &'static Described, _: &'static Method, _: &Message) -> Outcome {
        Outcome::Returned(interface::answer(&self.items))
    }

    /// The interfaces have no property: never asked.
    fn property(&self, _: &'static Described, _: &'static Property) -> Value {
        Value::from(false)
    }
}

#[cfg(test)]
mod tests {
    use atomos_dbus::description::{Access, Property};
    use atomos_dbus::served::{Implementation as _, Outcome};
    use atomos_dbus::value::Value;
    use atomos_shell_model::provided::Item;

    use super::List;
    use crate::interface::{GET_ITEMS, Interface};

    /// Verifies: R21.6. Technique: state transition (set, set the same,
    /// set other items). Oracle: specification (decision 0262: every change
    /// said whole, nothing said where nothing changed).
    #[test]
    fn a_change_is_said_whole_and_nothing_where_nothing_changed() {
        /// A property no interface of the list's has.
        const NONE: Property = Property::new("None", "b", Access::Read);
        let mut list = List::new(Interface::LiveItems, "/org/example/Clocks");
        assert_eq!(list.interface(), Interface::LiveItems);
        assert_eq!(list.path(), "/org/example/Clocks");
        let item = Item {
            id: "a".to_owned(),
            title: "A".to_owned(),
            ..Item::default()
        };
        let said = list
            .set(vec![item.clone()])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .unwrap_or_else(|| panic!("a change said"));
        assert_eq!(
            crate::items::read(&said.body().unwrap_or_default()[0]),
            Ok(vec![item.clone()])
        );
        assert!(matches!(list.set(vec![item.clone()]), Ok(None)));
        assert_eq!(list.items(), [item]);
        let described = Interface::LiveItems.description();
        let method = described
            .method(GET_ITEMS)
            .unwrap_or_else(|| panic!("GetItems"));
        let call = Interface::LiveItems
            .get_items("org.example.Clocks", "/org/example/Clocks")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let Outcome::Returned(answered) = list.call(described, method, &call) else {
            panic!("GetItems answered");
        };
        assert_eq!(
            crate::items::read(&answered[0]).map(|read| read.len()),
            Ok(1)
        );
        assert_eq!(list.property(described, &NONE), Value::from(false));
        let mut elsewhere = List::new(Interface::DateMenu, "not a path");
        assert!(elsewhere.set(vec![Item::default()]).is_err());
        assert_eq!(elsewhere.items().len(), 1, "held all the same");
    }
}
