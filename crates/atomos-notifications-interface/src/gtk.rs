// SPDX-License-Identifier: Apache-2.0

//! GLib's `org.gtk.Notifications` at `/org/gtk/Notifications`
//! ([`DESCRIBED`]), under the name of the same words: what
//! `GNotification` sends -- `AddNotification(app_id, id, notification)`
//! and `RemoveNotification(app_id, id)`, the notification a dictionary of
//! GLib's keys (`title`, `body`, `icon`, `priority`, `default-action`,
//! `buttons`). An action is answered by activating it in its application,
//! through `org.freedesktop.Application`, as GNOME answers it.

use atomos_dbus::description::{Argument, Interface, Method};
use atomos_namespace::{ReverseDomainName, Standard};

/// GLib's name and interface.
pub const NAME: ReverseDomainName =
    ReverseDomainName::standard(Standard::Gtk, "org.gtk.Notifications");

/// Its object.
pub const PATH: &str = "/org/gtk/Notifications";

/// `AddNotification`.
pub const ADD_NOTIFICATION: Method = Method::new(
    "AddNotification",
    &[
        Argument::new("app_id", "s"),
        Argument::new("id", "s"),
        Argument::new("notification", "a{sv}"),
    ],
    &[],
);

/// `RemoveNotification`.
pub const REMOVE_NOTIFICATION: Method = Method::new(
    "RemoveNotification",
    &[Argument::new("app_id", "s"), Argument::new("id", "s")],
    &[],
);

/// The interface, as the daemon serves it.
pub const DESCRIBED: Interface =
    Interface::new(NAME, &[ADD_NOTIFICATION, REMOVE_NOTIFICATION], &[], &[]);

#[cfg(test)]
mod tests {
    use atomos_dbus::description::Object;

    use super::DESCRIBED;

    #[test]
    fn the_description_is_glib_s() {
        // Technique: example. Oracle: GLib's gfdonotificationbackend's and
        // gnome-shell's org.gtk.Notifications.
        let object = Object::new(&[&DESCRIBED])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for written in [
            "<interface name=\"org.gtk.Notifications\">",
            "<arg name=\"notification\" type=\"a{sv}\" direction=\"in\"/>",
            "<method name=\"RemoveNotification\">",
        ] {
            assert!(object.document().contains(written), "{}", object.document());
        }
    }
}
