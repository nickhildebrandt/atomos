// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `src/shell-polkit-authentication-agent.c`; ported to Rust on GDBus,
//! the calls read from polkit's interface definitions.
//!
//! polkit's interfaces as the agent speaks them on the system bus
//! (`data/org.freedesktop.PolicyKit1.AuthenticationAgent.xml` and
//! `org.freedesktop.PolicyKit1.Authority.xml` of polkit 128):
//!
//! - the agent serves `org.freedesktop.PolicyKit1.AuthenticationAgent` at
//!   [`PATH`]: `BeginAuthentication`, which it answers once the dialog is
//!   over, and `CancelAuthentication`, polkitd's withdrawal ([`Call`]);
//! - it asks polkitd's `org.freedesktop.PolicyKit1.Authority` to register
//!   and unregister it as a session's agent ([`registration`],
//!   [`unregistration`]).
//!
//! A refusal is one of polkit's own errors: [`CANCELLED`] for a dialog
//! the person dismissed or polkitd withdrew, [`FAILED`] for anything else.

use std::collections::HashMap;

use glib::prelude::*;

/// polkitd's name on the system bus.
pub const AUTHORITY: &str = "org.freedesktop.PolicyKit1";

/// polkitd's object.
pub const AUTHORITY_PATH: &str = "/org/freedesktop/PolicyKit1/Authority";

/// polkitd's interface.
pub const AUTHORITY_INTERFACE: &str = "org.freedesktop.PolicyKit1.Authority";

/// The object the agent serves at, as GNOME Shell registers it.
pub const PATH: &str = "/org/freedesktop/PolicyKit1/AuthenticationAgent";

/// The agent's interface.
pub const INTERFACE: &str = "org.freedesktop.PolicyKit1.AuthenticationAgent";

/// polkit's error of an authentication dismissed or withdrawn.
pub const CANCELLED: &str = "org.freedesktop.PolicyKit1.Error.Cancelled";

/// polkit's error of anything else.
pub const FAILED: &str = "org.freedesktop.PolicyKit1.Error.Failed";

/// The agent's interface's introspection, as GDBus serves it.
pub const XML: &str = r#"<node>
  <interface name="org.freedesktop.PolicyKit1.AuthenticationAgent">
    <method name="BeginAuthentication">
      <arg name="action_id" type="s" direction="in"/>
      <arg name="message" type="s" direction="in"/>
      <arg name="icon_name" type="s" direction="in"/>
      <arg name="details" type="a{ss}" direction="in"/>
      <arg name="cookie" type="s" direction="in"/>
      <arg name="identities" type="a(sa{sv})" direction="in"/>
    </method>
    <method name="CancelAuthentication">
      <arg name="cookie" type="s" direction="in"/>
    </method>
  </interface>
</node>"#;

/// `BeginAuthentication`'s arguments, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Begin {
    /// The action asked for.
    pub action: String,
    /// What polkitd says it is.
    pub message: String,
    /// The icon polkitd names.
    pub icon: String,
    /// The details, ordered by key.
    pub details: Vec<(String, String)>,
    /// The request's cookie.
    pub cookie: String,
    /// The identities offered: a user's ID for each `unix-user` with one,
    /// none for every other.
    pub identities: Vec<Option<u32>>,
}

/// A call of the agent's interface, its arguments read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    /// `BeginAuthentication`.
    Begin(Begin),
    /// `CancelAuthentication`: the cookie withdrawn.
    Cancel(String),
}

/// `BeginAuthentication`'s argument types, as GLib reads them.
type BeginArguments = (
    String,
    String,
    String,
    HashMap<String, String>,
    String,
    Vec<(String, HashMap<String, glib::Variant>)>,
);

impl gio::prelude::DBusMethodCall for Call {
    fn parse_call(
        _path: &str,
        interface: Option<&str>,
        method: &str,
        parameters: glib::Variant,
    ) -> Result<Self, glib::Error> {
        if interface.is_some_and(|name| name != INTERFACE) {
            return Err(glib::Error::new(
                gio::DBusError::UnknownInterface,
                &format!("{} is not served here", interface.unwrap_or_default()),
            ));
        }
        let mistyped = || {
            glib::Error::new(
                gio::DBusError::InvalidArgs,
                &format!("{method} takes other arguments"),
            )
        };
        match method {
            "BeginAuthentication" => {
                let (action, message, icon, details, cookie, identities) =
                    parameters.get::<BeginArguments>().ok_or_else(mistyped)?;
                let mut details: Vec<(String, String)> = details.into_iter().collect();
                details.sort();
                Ok(Self::Begin(Begin {
                    action,
                    message,
                    icon,
                    details,
                    cookie,
                    identities: identities
                        .iter()
                        .map(|(kind, values)| user(kind, values))
                        .collect(),
                }))
            }
            "CancelAuthentication" => {
                let (cookie,) = parameters.get::<(String,)>().ok_or_else(mistyped)?;
                Ok(Self::Cancel(cookie))
            }
            _ => Err(glib::Error::new(
                gio::DBusError::UnknownMethod,
                &format!("{method} is not served here"),
            )),
        }
    }
}

/// The user an identity names: a `unix-user`'s `uid`, a 32-bit unsigned
/// number, as polkit writes it.
fn user(kind: &str, values: &HashMap<String, glib::Variant>) -> Option<u32> {
    if kind != "unix-user" {
        return None;
    }
    values.get("uid")?.get::<u32>()
}

/// The subject a session's agent is registered for: polkit's
/// `unix-session` with its ID.
fn subject(session: &str) -> glib::Variant {
    let mut values = HashMap::new();
    values.insert("session-id".to_owned(), session.to_variant());
    ("unix-session", values).to_variant()
}

/// The agent's object, as a path.
fn object() -> Result<glib::Variant, glib::BoolError> {
    glib::variant::ObjectPath::try_from(PATH).map(|path| path.to_variant())
}

/// `RegisterAuthenticationAgent`'s arguments: the session's subject, the
/// locale polkitd translates the messages it sends in, and the agent's
/// object.
///
/// # Errors
///
/// GLib's error where [`PATH`] were no object path, which a test holds it
/// to be.
pub fn registration(session: &str, locale: &str) -> Result<glib::Variant, glib::BoolError> {
    Ok(glib::Variant::tuple_from_iter([
        subject(session),
        locale.to_variant(),
        object()?,
    ]))
}

/// `UnregisterAuthenticationAgent`'s arguments: the session's subject and
/// the agent's object.
///
/// # Errors
///
/// As [`registration`]'s.
pub fn unregistration(session: &str) -> Result<glib::Variant, glib::BoolError> {
    Ok(glib::Variant::tuple_from_iter([
        subject(session),
        object()?,
    ]))
}

/// The interface's description, as GDBus registers it: [`XML`] read.
///
/// # Errors
///
/// As [`info_from`]'s, which a test holds [`XML`] clear of.
pub fn info() -> Result<gio::DBusInterfaceInfo, glib::Error> {
    info_from(XML)
}

/// The description of [`INTERFACE`] in the introspection `xml`.
///
/// # Errors
///
/// GLib's error of an introspection that does not read, or names no
/// interface [`INTERFACE`].
pub fn info_from(xml: &str) -> Result<gio::DBusInterfaceInfo, glib::Error> {
    gio::DBusNodeInfo::for_xml(xml)?
        .lookup_interface(INTERFACE)
        .ok_or_else(|| {
            glib::Error::new(
                gio::DBusError::UnknownInterface,
                &format!("the introspection names no {INTERFACE}"),
            )
        })
}
