// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell's two interfaces of atomos's own, which a provider serves at
//! its application's object path (decision 0262):
//! `de.ts13.atomos.DesktopShell.LiveItems1` and
//! `de.ts13.atomos.DesktopShell.DateMenu1`. Both have one shape, the
//! Clocks' alarm service's (decision 0138):
//!
//! - `GetItems` answers every item, `aa{sv}`;
//! - `ItemsChanged` says them all again after any change, whole, so that
//!   the shell, which missed one, misses nothing.
//!
//! Each is described once ([`Interface::description`]): its
//! introspection, and the refusal of a call of a method it has not, are
//! `atomos-dbus`'s from it (decision 0393). What the person does with an
//! item is the app's own action, run by
//! `org.freedesktop.Application.ActivateAction` -- the one launcher's,
//! `atomos_activation`'s --, as a notification's button runs one: the
//! interfaces have no method for it.

use atomos_dbus::description::{self, Argument, Method, Object, Signal};
use atomos_dbus::message::{self, Message};
use atomos_dbus::value::Value;
use atomos_namespace::ReverseDomainName;
use atomos_shell_model::provided::{DATE_MENU, Item, LIVE_ITEMS};

use crate::items;

/// The method that answers every item.
pub const GET_ITEMS: &str = "GetItems";

/// The signal that says every item after a change.
pub const ITEMS_CHANGED: &str = "ItemsChanged";

/// What `GetItems` answers and `ItemsChanged` carries: every item.
const ITEMS: &[Argument] = &[Argument::new("items", "aa{sv}")];

/// The live items' interface, described.
pub const LIVE_ITEMS_DESCRIPTION: description::Interface = description::Interface::new(
    LIVE_ITEMS,
    &[Method::new(GET_ITEMS, &[], ITEMS)],
    &[Signal::new(ITEMS_CHANGED, ITEMS)],
    &[],
);

/// The date menu's entries' interface, described.
pub const DATE_MENU_DESCRIPTION: description::Interface = description::Interface::new(
    DATE_MENU,
    &[Method::new(GET_ITEMS, &[], ITEMS)],
    &[Signal::new(ITEMS_CHANGED, ITEMS)],
    &[],
);

/// One of the two interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Interface {
    /// `de.ts13.atomos.DesktopShell.LiveItems1`.
    LiveItems,
    /// `de.ts13.atomos.DesktopShell.DateMenu1`.
    DateMenu,
}

impl Interface {
    /// Its name.
    #[must_use]
    pub const fn name(self) -> ReverseDomainName {
        match self {
            Self::LiveItems => LIVE_ITEMS,
            Self::DateMenu => DATE_MENU,
        }
    }

    /// Its name's text.
    #[must_use]
    pub const fn word(self) -> &'static str {
        self.name().word()
    }

    /// Its description: what `Introspect` answers and a call is held to.
    #[must_use]
    pub const fn description(self) -> &'static description::Interface {
        match self {
            Self::LiveItems => &LIVE_ITEMS_DESCRIPTION,
            Self::DateMenu => &DATE_MENU_DESCRIPTION,
        }
    }

    /// The object a provider serves it by.
    ///
    /// # Errors
    ///
    /// `atomos-dbus`'s, were the description to break the grammars, which a
    /// test holds it to.
    pub fn object(self) -> Result<Object, description::Error> {
        Object::new(&[self.description()])
    }

    /// The call `GetItems` of the provider named `destination` at `path`.
    ///
    /// # Errors
    ///
    /// `atomos-dbus`'s, where `destination` is no bus name or `path` no
    /// object path.
    pub fn get_items(self, destination: &str, path: &str) -> Result<Message, message::Error> {
        Message::method_call(path, GET_ITEMS)?
            .with_interface(self.name())?
            .with_destination(destination)
    }

    /// The signal `ItemsChanged` from `path`, saying `items`.
    ///
    /// # Errors
    ///
    /// `atomos-dbus`'s, where `path` is no object path.
    pub fn items_changed(self, path: &str, items: &[Item]) -> Result<Message, message::Error> {
        Message::signal(path, self.name(), ITEMS_CHANGED)?.with_body(answer(items))
    }
}

/// `GetItems`' answer and `ItemsChanged`'s argument: every item.
#[must_use]
pub fn answer(items: &[Item]) -> Vec<Value> {
    vec![items::written(items)]
}

#[cfg(test)]
mod tests {
    use atomos_dbus::message::Kind;
    use atomos_shell_model::provided::Item;

    use super::{GET_ITEMS, ITEMS_CHANGED, Interface};

    /// Verifies: R21.6. Technique: partition (each interface). Oracle:
    /// specification (decision 0262: one shape, `GetItems` and
    /// `ItemsChanged`; the D-Bus Specification's introspection format).
    #[test]
    fn each_interface_is_described_once_and_introspected_from_it() {
        for interface in [Interface::LiveItems, Interface::DateMenu] {
            let object = interface
                .object()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let document = object.document();
            assert!(document.contains(interface.word()), "{interface:?}");
            assert!(document.contains(&format!("<method name=\"{GET_ITEMS}\">")));
            assert!(document.contains(&format!("<signal name=\"{ITEMS_CHANGED}\">")));
            assert_eq!(interface.description().name(), interface.name());
        }
        assert_eq!(
            Interface::LiveItems.word(),
            "de.ts13.atomos.DesktopShell.LiveItems1"
        );
        assert_eq!(
            Interface::DateMenu.word(),
            "de.ts13.atomos.DesktopShell.DateMenu1"
        );
    }

    /// Verifies: R21.6. Technique: example (the call and the signal).
    /// Oracle: relation (the items said read back).
    #[test]
    fn the_call_and_the_signal_name_the_interface_and_say_every_item() {
        let call = Interface::DateMenu
            .get_items("org.example.Weather", "/org/example/Weather")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(call.kind(), Kind::MethodCall);
        assert_eq!(
            call.interface().map(ToString::to_string).as_deref(),
            Some(Interface::DateMenu.word())
        );
        assert!(Interface::DateMenu.get_items("no name!", "/a").is_err());
        let item = Item {
            id: "a".to_owned(),
            title: "A".to_owned(),
            ..Item::default()
        };
        let signal = Interface::LiveItems
            .items_changed("/org/example/Clocks", std::slice::from_ref(&item))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(signal.kind(), Kind::Signal);
        assert_eq!(
            signal.member().map(ToString::to_string).as_deref(),
            Some(ITEMS_CHANGED)
        );
        let body = signal.body().unwrap_or_default();
        assert_eq!(crate::items::read(&body[0]), Ok(vec![item]));
        assert!(
            Interface::LiveItems
                .items_changed("not a path", &[])
                .is_err()
        );
    }
}
