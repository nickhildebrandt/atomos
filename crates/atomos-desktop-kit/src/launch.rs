// SPDX-License-Identifier: Apache-2.0

//! An app launched by D-Bus activation, the one way every launcher of the
//! desktop starts an app (decision 0238): the shell's dock and search, and
//! Files opening a file in its type's app. As the Desktop Entry
//! Specification's "D-Bus Activation" has it, and GIO's
//! `g_desktop_app_info_launch_uris_with_dbus` does it.
//!
//! An app whose desktop entry says `DBusActivatable=true` ([`ACTIVATABLE`])
//! is reached on the session bus by the name its desktop file ID makes: the
//! ID without `.desktop` ([`bus_name`]). Its `org.freedesktop.Application`
//! interface ([`INTERFACE`]) is at the object path made of that name
//! ([`object_path`]): its `Activate` method ([`ACTIVATE`]) brings it up,
//! its `Open` method ([`OPEN`]) opens the URIs it is handed, each with the
//! platform's data -- the activation token, under both keys GIO writes it
//! by ([`ACTIVATION_TOKEN`], [`STARTUP_ID`]). Where the app does not run,
//! the bus starts it, through the service its D-Bus service file names
//! (`SystemdService=`): the app's own installed and confined user unit.
//! A launcher makes no unit, command line, environment or folder for an
//! app, and forks nothing; an entry that is not activatable is offered by
//! none ([`activatable`]).

use gio::prelude::*;

/// The desktop entry's key that says an app is reached on the bus.
pub const ACTIVATABLE: &str = "DBusActivatable";

/// The interface an activatable app serves.
pub const INTERFACE: &str = "org.freedesktop.Application";

/// The method that brings the app up.
pub const ACTIVATE: &str = "Activate";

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

/// The bus name `app` is activated by, where its desktop entry says
/// [`ACTIVATABLE`] and its ID makes one ([`bus_name`]); `None` for every
/// other app, which no launcher offers or starts.
#[must_use]
pub fn activatable(app: &gio::AppInfo) -> Option<String> {
    let entry = app.downcast_ref::<gio_unix::DesktopAppInfo>()?;
    if !entry.boolean(ACTIVATABLE) {
        return None;
    }
    bus_name(&app.id()?).map(str::to_owned)
}

/// Asks the app named `name` on `bus` to come up, with the activation
/// `token` where there is one: `Activate(a{sv})`.
///
/// # Errors
///
/// The app could not be started, or refused.
pub async fn activate(
    bus: &gio::DBusConnection,
    name: &str,
    token: Option<&str>,
) -> Result<(), glib::Error> {
    let parameters = glib::Variant::tuple_from_iter([platform(token)]);
    call(bus, name, ACTIVATE, &parameters).await
}

/// Asks the app named `name` on `bus` to open `uris`, with the activation
/// `token` where there is one: `Open(as, a{sv})`.
///
/// # Errors
///
/// The app could not be started, or refused.
pub async fn open(
    bus: &gio::DBusConnection,
    name: &str,
    uris: &[String],
    token: Option<&str>,
) -> Result<(), glib::Error> {
    let parameters = glib::Variant::tuple_from_iter([uris.to_variant(), platform(token)]);
    call(bus, name, OPEN, &parameters).await
}

/// The platform's data: the activation `token` under both its keys, where
/// there is one that is not empty. Built apart, the dictionary is an
/// `a{sv}`, which a tuple made by `to_variant` would box as `v`.
fn platform(token: Option<&str>) -> glib::Variant {
    let platform = glib::VariantDict::new(None);
    if let Some(token) = token.filter(|token| !token.is_empty()) {
        platform.insert(ACTIVATION_TOKEN, token);
        platform.insert(STARTUP_ID, token);
    }
    platform.end()
}

/// Calls `method` of the app named `name` on `bus` with `parameters`; the
/// bus starts the app where it does not run.
async fn call(
    bus: &gio::DBusConnection,
    name: &str,
    method: &str,
    parameters: &glib::Variant,
) -> Result<(), glib::Error> {
    bus.call_future(
        Some(name),
        &object_path(name),
        INTERFACE,
        method,
        Some(parameters),
        None,
        gio::DBusCallFlags::NONE,
        -1,
    )
    .await
    .map(drop)
}
