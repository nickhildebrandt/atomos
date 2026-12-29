// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The shell's two interfaces of atomos's own, which a provider serves at
//! its application's object path (decision 0262):
//! `de.ts13.atomos.DesktopShell.LiveItems1` and `de.ts13.atomos.DesktopShell.DateMenu1`.
//! Both have one shape, the Clocks' alarm service's (decision 0138):
//!
//! - `GetItems` answers every item, `aa{sv}`;
//! - `ItemsChanged` says them all again after any change, whole, so that
//!   the shell, which missed one, misses nothing.
//!
//! What the person does with an item is the app's own action, run by
//! `org.freedesktop.Application.ActivateAction` -- the one launcher's,
//! `atomos_activation`'s --, as a notification's button runs one: the
//! interfaces have no method for it.

use atomos_shell_model::provided::{DATE_MENU, LIVE_ITEMS};

/// The method that answers every item.
pub const GET_ITEMS: &str = "GetItems";

/// The signal that says every item after a change.
pub const ITEMS_CHANGED: &str = "ItemsChanged";

/// The live items' introspection, as GDBus serves it.
pub const LIVE_ITEMS_XML: &str = concat!(
    r#"<node>
  <interface name=""#,
    atomos_namespace::reverse_domain!("DesktopShell", "LiveItems1"),
    r#"">
    <method name="GetItems">
      <arg name="items" type="aa{sv}" direction="out"/>
    </method>
    <signal name="ItemsChanged">
      <arg name="items" type="aa{sv}"/>
    </signal>
  </interface>
</node>"#
);

/// The date menu's entries' introspection, as GDBus serves it.
pub const DATE_MENU_XML: &str = concat!(
    r#"<node>
  <interface name=""#,
    atomos_namespace::reverse_domain!("DesktopShell", "DateMenu1"),
    r#"">
    <method name="GetItems">
      <arg name="items" type="aa{sv}" direction="out"/>
    </method>
    <signal name="ItemsChanged">
      <arg name="items" type="aa{sv}"/>
    </signal>
  </interface>
</node>"#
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
    pub const fn word(self) -> &'static str {
        match self {
            Self::LiveItems => LIVE_ITEMS.word(),
            Self::DateMenu => DATE_MENU.word(),
        }
    }

    /// Its introspection.
    #[must_use]
    pub const fn xml(self) -> &'static str {
        match self {
            Self::LiveItems => LIVE_ITEMS_XML,
            Self::DateMenu => DATE_MENU_XML,
        }
    }

    /// Its description in its introspection.
    ///
    /// # Errors
    ///
    /// GIO's, where the introspection does not read, and
    /// `org.freedesktop.DBus.Error.UnknownInterface` where it does not
    /// describe the interface.
    pub fn info(self) -> Result<gio::DBusInterfaceInfo, glib::Error> {
        info_of(self.xml(), self.word())
    }
}

/// The interface `word` the introspection `xml` describes.
///
/// # Errors
///
/// GIO's where `xml` is no introspection, and
/// `org.freedesktop.DBus.Error.UnknownInterface` where it does not
/// describe `word`.
fn info_of(xml: &str, word: &str) -> Result<gio::DBusInterfaceInfo, glib::Error> {
    gio::DBusNodeInfo::for_xml(xml)?
        .lookup_interface(word)
        .ok_or_else(|| glib::Error::new(gio::DBusError::UnknownInterface, word))
}

/// A call of either interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    /// `GetItems`.
    GetItems,
}

impl gio::prelude::DBusMethodCall for Call {
    fn parse_call(
        _object: &str,
        interface: Option<&str>,
        method: &str,
        parameters: glib::Variant,
    ) -> Result<Self, glib::Error> {
        match method {
            GET_ITEMS if parameters.n_children() == 0 => Ok(Self::GetItems),
            GET_ITEMS => Err(glib::Error::new(
                gio::DBusError::InvalidArgs,
                &format!("{GET_ITEMS} takes no arguments, not {}", parameters.type_()),
            )),
            _ => Err(glib::Error::new(
                gio::DBusError::UnknownMethod,
                &format!(
                    "{} has no method {method}",
                    interface.unwrap_or("the interface")
                ),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Interface, info_of};

    #[test]
    fn an_introspection_that_does_not_describe_the_interface_is_refused() {
        let word = Interface::LiveItems.word();
        let refused = info_of("<node/>", word)
            .err()
            .unwrap_or_else(|| panic!("an empty node describes {word}"));
        assert!(refused.matches(gio::DBusError::UnknownInterface));
        assert_eq!(refused.message(), word);
        assert!(info_of("<node", word).is_err());
        assert!(info_of(Interface::DateMenu.xml(), Interface::DateMenu.word()).is_ok());
    }
}
