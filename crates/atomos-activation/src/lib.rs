// SPDX-License-Identifier: Apache-2.0

//! D-Bus activation of a desktop application, written from the Desktop
//! Entry Specification (section "D-Bus Activation") and the D-Bus
//! Specification's rules for valid names alone, not from any GNOME source.
//!
//! A desktop entry with `DBusActivatable=true` names an application that a
//! launcher starts by a D-Bus message instead of its `Exec` line. The
//! desktop file ID without its `.desktop` suffix is the well-known bus name
//! the application owns; the object path is that name with every '.'
//! turned into '/', every '-' into '_', and a leading '/'. There the
//! application implements the interface `org.freedesktop.Application` with
//! three methods:
//!
//! ```text
//! Activate(a{sv} platform_data)
//! Open(as uris, a{sv} platform_data)
//! ActivateAction(s action_name, av parameter, a{sv} platform_data)
//! ```
//!
//! The platform data carries the launcher's activation token, which lets
//! the started application take the focus.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use gio::prelude::AppInfoExt;
use glib::prelude::*;
use glib::{VariantDict, VariantTy};

/// The interface an activatable application implements.
pub const INTERFACE: &str = "org.freedesktop.Application";

/// The method called when the application is started without files to open.
pub const ACTIVATE: &str = "Activate";

/// The method called when the application is started with files, given as URIs.
pub const OPEN: &str = "Open";

/// The method called when one of the desktop entry's actions is activated.
pub const ACTIVATE_ACTION: &str = "ActivateAction";

/// The desktop entry key that says the application supports D-Bus activation.
pub const ACTIVATABLE: &str = "DBusActivatable";

/// The platform-data key of the XDG activation token (the Wayland protocol's
/// token).
pub const ACTIVATION_TOKEN: &str = "activation-token";

/// The platform-data key of the startup notification ID, the value of
/// `DESKTOP_STARTUP_ID`.
pub const STARTUP_ID: &str = "desktop-startup-id";

/// The longest bus name, in bytes, the D-Bus Specification allows.
pub const LONGEST_NAME: usize = 255;

/// The suffix a desktop file ID ends with.
const SUFFIX: &str = ".desktop";

/// The timeout `gio` reads as its default one.
const DEFAULT_TIMEOUT: i32 = -1;

/// The well-known bus name a desktop file ID makes: the ID without its
/// `.desktop` suffix, where that is a valid D-Bus well-known name.
///
/// A valid well-known name has at least two elements separated by '.', each
/// non-empty, made of ASCII letters, digits, '_' and '-', and not starting with
/// a digit; it does not start with ':' and is at most [`LONGEST_NAME`] bytes
/// long. `None` when the ID has no `.desktop` suffix or the rest is no such
/// name.
#[must_use]
pub fn bus_name(desktop_id: &str) -> Option<&str> {
    desktop_id
        .strip_suffix(SUFFIX)
        .filter(|name| is_well_known(name))
}

/// The well-known bus name by which `app` is reached through D-Bus
/// activation: the name its desktop file ID makes, where `app` is a desktop
/// entry whose `[Desktop Entry]` group says `DBusActivatable=true`.
///
/// `None` when `app` is no desktop entry, when the entry does not set
/// [`ACTIVATABLE`] to true, when it has no desktop file ID (an entry read from
/// a key file alone has none) or when its ID makes no valid well-known name
/// (see [`bus_name`]); such an application is started by its `Exec` line.
#[must_use]
pub fn activatable(app: &gio::AppInfo) -> Option<String> {
    let entry = app.downcast_ref::<gio_unix::DesktopAppInfo>()?;
    if !entry.boolean(ACTIVATABLE) {
        return None;
    }
    let id = app.id()?;
    bus_name(&id).map(str::to_owned)
}

/// The application that opens files of `content_type` by D-Bus activation,
/// with its well-known name: the type's default where it is
/// [`activatable`], else the first of the type's other applications that
/// is; `None` where no application of the type is. GIO resolves the type's
/// applications over `mimeapps.list` and the installed entries' `MimeType`
/// keys. Files opens a file by it, and the Camera its last capture
/// (decision 0266).
#[must_use]
pub fn for_content_type(content_type: &str) -> Option<(gio::AppInfo, String)> {
    gio::AppInfo::default_for_type(content_type, false)
        .into_iter()
        .chain(gio::AppInfo::all_for_type(content_type))
        .find_map(|app| activatable(&app).map(|name| (app, name)))
}

/// The object path made of a well-known name, as the Desktop Entry
/// Specification says: a '/' followed by the name with every '.' replaced by
/// '/' and every '-' replaced by '_'.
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

/// Whether `name` is a valid D-Bus well-known bus name.
fn is_well_known(name: &str) -> bool {
    name.len() <= LONGEST_NAME && name.contains('.') && name.split('.').all(is_element)
}

/// Whether `element` is a valid element of a well-known bus name.
fn is_element(element: &str) -> bool {
    let mut bytes = element.bytes();
    bytes.next().is_some_and(|first| {
        !first.is_ascii_digit() && is_name_byte(first) && bytes.all(is_name_byte)
    })
}

/// Whether `byte` may appear in an element of a bus name.
fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

/// One request a launcher sends an activatable application.
#[derive(Debug, Clone, Copy)]
pub enum Request<'a> {
    /// Start or raise the application without files: `Activate(a{sv}
    /// platform_data)`.
    Activate,
    /// Open the given URIs: `Open(as uris, a{sv} platform_data)`.
    Open(&'a [String]),
    /// Activate one of the desktop entry's actions:
    /// `ActivateAction(s action_name, av parameter, a{sv} platform_data)`.
    Action {
        /// The action's name.
        name: &'a str,
        /// The action's parameter, if it takes one; sent as the only element of
        /// the `av`.
        parameter: Option<&'a glib::Variant>,
    },
}

impl Request<'_> {
    /// The method's name and its parameters tuple, with `platform` (an `a{sv}`)
    /// as the platform data.
    ///
    /// A URI or action name holding a NUL character, which no D-Bus string can
    /// carry, is made empty rather than shortened; [`ask_on`] and [`ask`]
    /// refuse such a request before any call.
    #[must_use]
    pub fn call(&self, platform: glib::Variant) -> (&'static str, glib::Variant) {
        match *self {
            Self::Activate => (ACTIVATE, glib::Variant::tuple_from_iter([platform])),
            Self::Open(uris) => {
                let uris = glib::Variant::array_from_iter_with_type(
                    VariantTy::STRING,
                    uris.iter().map(String::as_str).map(string_variant),
                );
                (OPEN, glib::Variant::tuple_from_iter([uris, platform]))
            }
            Self::Action { name, parameter } => {
                let parameter = glib::Variant::array_from_iter_with_type(
                    VariantTy::VARIANT,
                    parameter.into_iter().map(glib::Variant::from_variant),
                );
                let parameters =
                    glib::Variant::tuple_from_iter([string_variant(name), parameter, platform]);
                (ACTIVATE_ACTION, parameters)
            }
        }
    }
}

/// `text` as a D-Bus string, empty where `text` holds a NUL character no D-Bus
/// string can carry.
fn string_variant(text: &str) -> glib::Variant {
    if text.contains('\0') {
        "".to_variant()
    } else {
        text.to_variant()
    }
}

/// The platform data a launcher sends: the activation token under both
/// [`ACTIVATION_TOKEN`] and [`STARTUP_ID`] (the specification's key and the one
/// X11-era toolkits read), as strings; an empty `a{sv}` for `None` or an empty
/// token.
///
/// A token holding a NUL character is no D-Bus string and is left out like an
/// empty one.
#[must_use]
pub fn platform_data(token: Option<&str>) -> glib::Variant {
    let dictionary = VariantDict::new(None);
    if let Some(token) = token.filter(|token| !token.is_empty() && !token.contains('\0')) {
        let value = token.to_variant();
        dictionary.insert_value(ACTIVATION_TOKEN, &value);
        dictionary.insert_value(STARTUP_ID, &value);
    }
    dictionary.end()
}

/// Refuses a `bus_name` that is no valid well-known name, which has no
/// object path, and a `request` with a URI or action name holding a NUL
/// character, which no D-Bus string carries: the launcher asks no
/// application for less than it was given.
fn refused(bus_name: &str, request: Request<'_>) -> Result<(), glib::Error> {
    let invalid = |why: String| Err(glib::Error::new(gio::IOErrorEnum::InvalidArgument, &why));
    let nul = match request {
        Request::Activate => false,
        Request::Open(uris) => uris.iter().any(|uri| uri.contains('\0')),
        Request::Action { name, .. } => name.contains('\0'),
    };
    if !is_well_known(bus_name) {
        invalid(format!("{bus_name:?} is no valid D-Bus well-known name"))
    } else if nul {
        invalid(format!(
            "{request:?} holds a NUL character, which no D-Bus string carries"
        ))
    } else {
        Ok(())
    }
}

/// Asks the application owning `bus_name` on `connection` for `request` with
/// `token`, calling [`INTERFACE`] at [`object_path`] of `bus_name`, with the
/// default timeout and no reply body expected.
///
/// # Errors
///
/// An `InvalidArgument` error when `bus_name` is no valid well-known name or
/// the request holds a NUL character, and the error of the call when it fails
/// or the reply carries a body.
pub async fn ask_on(
    connection: &gio::DBusConnection,
    bus_name: &str,
    request: Request<'_>,
    token: Option<&str>,
) -> Result<(), glib::Error> {
    refused(bus_name, request)?;
    let (method, parameters) = request.call(platform_data(token));
    connection
        .call_future(
            Some(bus_name),
            &object_path(bus_name),
            INTERFACE,
            method,
            Some(&parameters),
            Some(VariantTy::UNIT),
            gio::DBusCallFlags::NONE,
            DEFAULT_TIMEOUT,
        )
        .await
        .map(drop)
}

/// Asks the application owning `bus_name` on the session bus for `request` with
/// `token`, as [`ask_on`] does.
///
/// # Errors
///
/// An `InvalidArgument` error when `bus_name` is no valid well-known name or
/// the request holds a NUL character, the error of reaching the session bus,
/// and the error of the call.
pub async fn ask(
    bus_name: &str,
    request: Request<'_>,
    token: Option<&str>,
) -> Result<(), glib::Error> {
    refused(bus_name, request)?;
    let connection = gio::bus_get_future(gio::BusType::Session).await?;
    ask_on(&connection, bus_name, request, token).await
}
