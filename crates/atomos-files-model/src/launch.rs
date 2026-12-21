// SPDX-License-Identifier: GPL-3.0-or-later

//! An app asked to open files by D-Bus activation (the Desktop Entry
//! Specification, "D-Bus Activation"; GNOME Files 52.alpha's
//! `src/nautilus-mime-actions.c`, which launches through GIO, and GIO's
//! `g_desktop_app_info_launch_uris_with_dbus` in `gio/gdesktopappinfo.c`).
//!
//! An app whose desktop entry says `DBusActivatable=true` is reached on the
//! session bus by the name its desktop file ID makes: the ID without
//! `.desktop` ([`bus_name`]). Its `org.freedesktop.Application` interface
//! ([`INTERFACE`]) is at the object path made of that name ([`object_path`]),
//! and its `Open` method ([`OPEN`]) takes the files' URIs and the platform's
//! data -- the activation token, under both keys GIO writes it by
//! ([`ACTIVATION_TOKEN`], [`STARTUP_ID`]). Where the app does not run, the
//! bus starts it, through the service its D-Bus service file names
//! (`SystemdService=`): the app's own installed unit, never one Files makes.
//! Files hands an app no command line, environment or folder of its own: a
//! file is never run, whatever its mode, as upstream main opens an
//! executable with an app too.

/// The interface an activatable app serves.
pub const INTERFACE: &str = "org.freedesktop.Application";

/// The method that opens files in it.
pub const OPEN: &str = "Open";

/// The platform data's key of the activation token (`xdg-activation-v1`),
/// which GTK 4 reads.
pub const ACTIVATION_TOKEN: &str = "activation-token";

/// The platform data's key of the startup notification's identifier, which
/// GTK 3 reads; GIO writes the token under both.
pub const STARTUP_ID: &str = "desktop-startup-id";

/// The longest name the bus takes, in bytes (the D-Bus Specification,
/// "Valid Names").
pub const LONGEST_NAME: usize = 255;

/// The bus name of the app whose desktop file ID is `desktop_id`: the ID
/// without its `.desktop`, where that is a well-known name -- at least two
/// elements parted by `.`, each of ASCII letters, digits, `_` and `-` and
/// not beginning with a digit, at most [`LONGEST_NAME`] bytes -- as the
/// specification asks of an activatable app's ID. `None` for any other ID:
/// no app can be activated by it.
#[must_use]
pub fn bus_name(desktop_id: &str) -> Option<&str> {
    let name = desktop_id.strip_suffix(".desktop")?;
    let mut elements = 0;
    for element in name.split('.') {
        let mut bytes = element.bytes();
        let first = bytes.next()?;
        if first.is_ascii_digit() || !well_known(first) || !bytes.all(well_known) {
            return None;
        }
        elements += 1;
    }
    (elements >= 2 && name.len() <= LONGEST_NAME).then_some(name)
}

/// Whether `byte` may stand in an element of a well-known name.
const fn well_known(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

/// The object path of the app named `name` on the bus: `/`, then the name
/// with every `.` a `/` and every `-` a `_`, as the specification makes it
/// (`org.example.Text-Editor` is at `/org/example/Text_Editor`).
#[must_use]
pub fn object_path(name: &str) -> String {
    let mut path = String::with_capacity(name.len() + 1);
    path.push('/');
    path.extend(name.chars().map(|character| match character {
        '.' => '/',
        '-' => '_',
        other => other,
    }));
    path
}
