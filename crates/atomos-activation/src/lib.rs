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
//!
//! ## Two halves, one request
//!
//! A [`Request`] is asked over one of two clients of the bus.
//! [`dbus::ask`] asks it over atomos's own synchronous client
//! (`atomos-dbus`, decision 0150), which links no GLib: the half every
//! build has, and the one that stays. The default feature `gio` adds the
//! half over GIO: `ask_on` and `ask` ask a request through GDBus from a
//! GLib main context, and `activatable` and `for_content_type` find an
//! application through GIO's desktop app info. That half leaves atomos with
//! GLib (D-20261226-2224). Both halves name the same methods, make the same
//! object path ([`object_path`]) and refuse the same requests before any
//! bus is reached ([`refused`]).

#![forbid(unsafe_code)]

pub mod dbus;
#[cfg(feature = "gio")]
mod gio_client;

#[cfg(feature = "gio")]
pub use gio_client::{activatable, ask, ask_on, for_content_type, platform_data};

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

/// One request a launcher sends an activatable application, an action's
/// parameter a value `P` of the client that asks it: `glib::Variant` for
/// the half over GIO, [`atomos_dbus::value::Value`] for [`dbus::ask`].
#[derive(Debug)]
pub enum Request<'a, P> {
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
        parameter: Option<&'a P>,
    },
}

// Written out: derived, both would ask `P` to be `Clone` and `Copy`, which
// a request that only borrows its parameter needs not ask.
impl<P> Clone for Request<'_, P> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<P> Copy for Request<'_, P> {}

impl<P> Request<'_, P> {
    /// The method the request calls.
    #[must_use]
    pub const fn method(&self) -> &'static str {
        match self {
            Self::Activate => ACTIVATE,
            Self::Open(_) => OPEN,
            Self::Action { .. } => ACTIVATE_ACTION,
        }
    }

    /// Whether a URI or the action's name holds a NUL character, which no
    /// D-Bus string carries.
    fn holds_a_nul(&self) -> bool {
        match self {
            Self::Activate => false,
            Self::Open(uris) => uris.iter().any(|uri| uri.contains('\0')),
            Self::Action { name, .. } => name.contains('\0'),
        }
    }
}

/// Why a launcher asks no application for a request: refused before any
/// bus is reached, by both halves alike.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// The bus name is no valid well-known name, which has no object path.
    #[error("{0:?} is no valid D-Bus well-known name")]
    Name(String),
    /// A URI or the action's name holds a NUL character: the launcher asks
    /// no application for less than it was given. The request, as `Debug`
    /// writes it.
    #[error("{0} holds a NUL character, which no D-Bus string carries")]
    Nul(String),
}

/// Nothing where `request` may be asked of the application owning
/// `bus_name`: the refusals both halves make before any bus is reached.
///
/// # Errors
///
/// [`Refused::Name`] where `bus_name` is no valid well-known name, which
/// has no object path, and [`Refused::Nul`] where the request holds a NUL
/// character.
pub fn refused<P: std::fmt::Debug>(bus_name: &str, request: Request<'_, P>) -> Result<(), Refused> {
    if !is_well_known(bus_name) {
        Err(Refused::Name(bus_name.to_owned()))
    } else if request.holds_a_nul() {
        Err(Refused::Nul(format!("{request:?}")))
    } else {
        Ok(())
    }
}

/// The activation token the platform data carries, under both
/// [`ACTIVATION_TOKEN`] and [`STARTUP_ID`] (the specification's key and the
/// one X11-era toolkits read): none for `None` or an empty token, and none
/// for one holding a NUL character, which is no D-Bus string.
fn carried(token: Option<&str>) -> Option<&str> {
    token.filter(|token| !token.is_empty() && !token.contains('\0'))
}
