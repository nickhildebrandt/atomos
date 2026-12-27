// SPDX-License-Identifier: Apache-2.0

//! The half over GIO, the default feature `gio`: a request asked through
//! GDBus from a GLib main context, and an application found through GIO's
//! desktop app info. It leaves atomos with GLib (D-20261226-2224); the half
//! over atomos-dbus ([`crate::dbus`]) stays.

use gio::prelude::AppInfoExt;
use glib::prelude::*;
use glib::{VariantDict, VariantTy};

use crate::{
    ACTIVATABLE, ACTIVATE, ACTIVATE_ACTION, ACTIVATION_TOKEN, OPEN, Request, STARTUP_ID, bus_name,
    carried, object_path,
};

/// The timeout `gio` reads as its default one.
const DEFAULT_TIMEOUT: i32 = -1;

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

impl Request<'_, glib::Variant> {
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
    if let Some(token) = carried(token) {
        let value = token.to_variant();
        dictionary.insert_value(ACTIVATION_TOKEN, &value);
        dictionary.insert_value(STARTUP_ID, &value);
    }
    dictionary.end()
}

/// [`crate::refused`]'s refusal as GIO says it: an `InvalidArgument` error.
fn refused(bus_name: &str, request: Request<'_, glib::Variant>) -> Result<(), glib::Error> {
    crate::refused(bus_name, request).map_err(|refusal| {
        glib::Error::new(gio::IOErrorEnum::InvalidArgument, &refusal.to_string())
    })
}

/// Asks the application owning `bus_name` on `connection` for `request` with
/// `token`, calling [`crate::INTERFACE`] at [`object_path`] of `bus_name`,
/// with the default timeout and no reply body expected.
///
/// # Errors
///
/// An `InvalidArgument` error when `bus_name` is no valid well-known name or
/// the request holds a NUL character, and the error of the call when it fails
/// or the reply carries a body.
pub async fn ask_on(
    connection: &gio::DBusConnection,
    bus_name: &str,
    request: Request<'_, glib::Variant>,
    token: Option<&str>,
) -> Result<(), glib::Error> {
    refused(bus_name, request)?;
    let (method, parameters) = request.call(platform_data(token));
    connection
        .call_future(
            Some(bus_name),
            &object_path(bus_name),
            crate::INTERFACE,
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
    request: Request<'_, glib::Variant>,
    token: Option<&str>,
) -> Result<(), glib::Error> {
    refused(bus_name, request)?;
    let connection = gio::bus_get_future(gio::BusType::Session).await?;
    ask_on(&connection, bus_name, request, token).await
}
