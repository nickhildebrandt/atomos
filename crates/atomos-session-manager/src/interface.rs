// SPDX-License-Identifier: Apache-2.0

//! The session manager's objects on the person's session bus, under
//! gnome-session's name `org.gnome.SessionManager`: the subset of
//! gnome-session's interface GTK and the shell ask (decision 0209).
//!
//! At `/org/gnome/SessionManager`, `org.gnome.SessionManager`:
//!
//! - **`Inhibit(s app_id, u toplevel_xid, s reason, u flags) -> u
//!   cookie`**, as GTK's `gtk_application_inhibit` asks it, and
//!   **`Uninhibit(u cookie)`**, which only the connection that asked may
//!   call; **`IsInhibited(u flags) -> b`** and **`GetInhibitors() -> ao`**;
//!   the signals **`InhibitorAdded(o)`** and **`InhibitorRemoved(o)`**, and
//!   the property **`InhibitedActions`** (`u`, read), what the held
//!   inhibitions hold off together, announced by `PropertiesChanged`.
//! - **`Logout(u mode)`**, **`Shutdown()`** and **`Reboot()`**, the
//!   session's end, at once where no app's work holds it off and asked of
//!   the person where one does ([`crate::ending`]); an end refused names
//!   why -- the apps that hold it off, or logind's own error by its
//!   name; **`Suspend()`**, the machine suspended at once, as
//!   gnome-session main suspends it; and
//!   **`CanShutdown() -> u`**, **`CanReboot() -> u`** and
//!   **`CanSuspend() -> u`**, gnome-session main's `GsmActionAvailability`
//!   (0 unavailable, 1 blocked, 2 challenge, 3 available) of what logind
//!   answers for the person ([`crate::logind::availability_of`]). Where
//!   logind refuses, the call is refused with logind's own error --
//!   gnome-session answers 0 there --, so that the shell shows why an
//!   entry cannot be used instead of hiding it; where logind does not
//!   answer, with gnome-session's general error ([`forwarded`]).
//!
//! At `/org/gnome/SessionManager/Inhibitor<cookie>`,
//! `org.gnome.SessionManager.Inhibitor`, for each inhibition held: its
//! **`GetAppId`**, **`GetReason`**, **`GetFlags`** and **`GetToplevelXid`**,
//! which the shell's end-session dialog reads, and **`GetClientId`**, the
//! root path, as no app registers as a client here.
//!
//! `Introspect` and `Peer.Ping` are answered on every object, as the D-Bus
//! Specification has every object answer them. What gnome-session serves
//! beside -- clients' registration, autostart, the session's phases -- is
//! not served: no app of atomos's registers (GTK registers only an
//! application that asks to), and the session's programs are units of the
//! system manager.

use std::fmt::Write as _;

use atomos_dbus::connection;
use atomos_dbus::errors::Word;
use atomos_dbus::message::{self, Kind, Message};
use atomos_dbus::names::{self, ObjectPath};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{self, INVALID_ARGS};
use atomos_dbus::value::{self, Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};

use crate::ending::{End, Mode};
use crate::inhibition::{Flags, Held, Inhibition, Refusal};
use crate::logind::Action;

/// The service's name on the session bus.
pub const NAME: ReverseDomainName =
    ReverseDomainName::standard(Standard::Gnome, "org.gnome.SessionManager");

/// Its object.
pub const PATH: &str = "/org/gnome/SessionManager";

/// Its interface, named as the service is ([`NAME`]).
pub const INTERFACE: &str = NAME.word();

/// An inhibition's interface.
pub const INHIBITOR: &str = "org.gnome.SessionManager.Inhibitor";

/// What an inhibition's object path starts with: its cookie follows.
pub const INHIBITOR_PREFIX: &str = "/org/gnome/SessionManager/Inhibitor";

/// The error gnome-session refuses with.
pub const GENERAL_ERROR: ReverseDomainName =
    ReverseDomainName::standard(Standard::Gnome, "org.gnome.SessionManager.GeneralError");

/// The interface every object's introspection is asked over.
const INTROSPECTABLE: &str = specified::INTROSPECTABLE.word();

/// The interface every peer answers.
const PEER: &str = specified::PEER.word();

/// The interface of every object's properties.
const PROPERTIES: &str = specified::PROPERTIES.word();

/// The standard interfaces every object has, as introspection says them.
const STANDARD: &str = r#"  <interface name="org.freedesktop.DBus.Introspectable">
    <method name="Introspect">
      <arg name="data" type="s" direction="out"/>
    </method>
  </interface>
  <interface name="org.freedesktop.DBus.Peer">
    <method name="Ping"/>
    <method name="GetMachineId">
      <arg name="machine_uuid" type="s" direction="out"/>
    </method>
  </interface>
"#;

/// The manager's own interface and its properties', as `Introspect`
/// answers them.
const MANAGER_INTERFACES: &str = r#"  <interface name="org.gnome.SessionManager">
    <method name="Inhibit">
      <arg name="app_id" type="s" direction="in"/>
      <arg name="toplevel_xid" type="u" direction="in"/>
      <arg name="reason" type="s" direction="in"/>
      <arg name="flags" type="u" direction="in"/>
      <arg name="inhibit_cookie" type="u" direction="out"/>
    </method>
    <method name="Uninhibit">
      <arg name="inhibit_cookie" type="u" direction="in"/>
    </method>
    <method name="IsInhibited">
      <arg name="flags" type="u" direction="in"/>
      <arg name="is_inhibited" type="b" direction="out"/>
    </method>
    <method name="GetInhibitors">
      <arg name="inhibitors" type="ao" direction="out"/>
    </method>
    <method name="Logout">
      <arg name="mode" type="u" direction="in"/>
    </method>
    <method name="Shutdown"/>
    <method name="Reboot"/>
    <method name="Suspend"/>
    <method name="CanShutdown">
      <arg name="availability" type="u" direction="out"/>
    </method>
    <method name="CanReboot">
      <arg name="availability" type="u" direction="out"/>
    </method>
    <method name="CanSuspend">
      <arg name="availability" type="u" direction="out"/>
    </method>
    <signal name="InhibitorAdded">
      <arg name="id" type="o"/>
    </signal>
    <signal name="InhibitorRemoved">
      <arg name="id" type="o"/>
    </signal>
    <property name="InhibitedActions" type="u" access="read"/>
  </interface>
  <interface name="org.freedesktop.DBus.Properties">
    <method name="Get">
      <arg name="interface" type="s" direction="in"/>
      <arg name="property" type="s" direction="in"/>
      <arg name="value" type="v" direction="out"/>
    </method>
    <method name="GetAll">
      <arg name="interface" type="s" direction="in"/>
      <arg name="properties" type="a{sv}" direction="out"/>
    </method>
    <signal name="PropertiesChanged">
      <arg name="interface" type="s"/>
      <arg name="changed" type="a{sv}"/>
      <arg name="invalidated" type="as"/>
    </signal>
  </interface>
"#;

/// An inhibition's interface, as `Introspect` answers it.
const INHIBITOR_INTERFACE: &str = r#"  <interface name="org.gnome.SessionManager.Inhibitor">
    <method name="GetAppId">
      <arg name="app_id" type="s" direction="out"/>
    </method>
    <method name="GetClientId">
      <arg name="client_id" type="o" direction="out"/>
    </method>
    <method name="GetReason">
      <arg name="reason" type="s" direction="out"/>
    </method>
    <method name="GetFlags">
      <arg name="flags" type="u" direction="out"/>
    </method>
    <method name="GetToplevelXid">
      <arg name="xid" type="u" direction="out"/>
    </method>
  </interface>
"#;

/// The manager's object's introspection, as `Introspect` answers it: the
/// D-Bus Specification's format without its document type declaration,
/// and a child node for each inhibition held.
#[must_use]
pub fn manager_introspection(held: &Held) -> String {
    let children = held
        .iter()
        .fold(String::new(), |mut children, (cookie, _)| {
            let _ = writeln!(children, "  <node name=\"Inhibitor{cookie}\"/>");
            children
        });
    format!("<node>\n{MANAGER_INTERFACES}{STANDARD}{children}</node>\n")
}

/// An inhibition's object's introspection.
#[must_use]
pub fn inhibitor_introspection() -> String {
    format!("<node>\n{INHIBITOR_INTERFACE}{STANDARD}</node>\n")
}

/// Why an answer could not be made.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A message that breaks the protocol.
    #[error("the answer breaks the protocol")]
    Message(#[from] message::Error),
    /// A value that breaks its type.
    #[error("a value of the answer breaks its type")]
    Value(#[from] value::Error),
    /// A name that breaks its grammar.
    #[error("a name of the answer breaks its grammar")]
    Name(#[from] names::Error),
}

/// What a call asks.
#[expect(
    clippy::large_enum_variant,
    reason = "made once a call and taken apart at once, never kept"
)]
#[derive(Debug)]
pub enum Handled {
    /// It is answered by this message, at once.
    Answer(Message),
    /// It asks for this inhibition to be held.
    Inhibit(Inhibition),
    /// Its holder, by its unique name, gives back the inhibition of this
    /// cookie.
    Uninhibit {
        /// The cookie.
        cookie: u32,
        /// Who asks.
        holder: String,
    },
    /// It asks for the session's end.
    End(End, Mode),
    /// It asks whether the machine may take this action.
    Can(Action),
    /// It asks for the machine to suspend.
    Suspend,
    /// It asks nothing of these objects: no answer, as it is no call.
    Nothing,
}

/// The cookie an inhibition's object path names, where it names one.
#[must_use]
pub fn cookie_of(path: &str) -> Option<u32> {
    path.strip_prefix(INHIBITOR_PREFIX)
        .filter(|digits| !digits.starts_with('0') && digits.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|digits| digits.parse().ok())
}

/// The object path of the inhibition `cookie`.
///
/// # Errors
///
/// None in practice: the path is a prefix and a number.
pub fn inhibitor_path(cookie: u32) -> Result<ObjectPath, names::Error> {
    ObjectPath::read(&format!("{INHIBITOR_PREFIX}{cookie}"))
}

/// What `call` asks of the objects, `held` being what the session holds.
///
/// # Errors
///
/// [`Error`] where an answer could not be made of `call`.
pub fn handled(call: &Message, held: &Held) -> Result<Handled, Error> {
    if call.kind() != Kind::MethodCall {
        return Ok(Handled::Nothing);
    }
    let interface = call.interface().map(|name| -> &str { name });
    let member = call.member().map_or_default(|name| -> &str { name });
    let path = call.path().map_or_default(|path| -> &str { path });
    let Ok(body) = call.body() else {
        return refused(call, INVALID_ARGS, "the arguments do not read");
    };
    match (interface, member) {
        (Some(PEER) | None, "Ping") => return answer(call, Vec::new()),
        (Some(PEER) | None, "GetMachineId") => {
            return refused(
                call,
                specified::UNKNOWN_METHOD,
                "the session manager does not tell the machine's identity",
            );
        }
        _ => {}
    }
    if path == PATH {
        return manager(call, interface, member, body, held);
    }
    match cookie_of(path).and_then(|cookie| held.get(cookie)) {
        Some(inhibition) => inhibitor(call, interface, member, body, inhibition),
        None => refused(call, specified::UNKNOWN_OBJECT, "no such object"),
    }
}

/// A call of the manager's object.
fn manager(
    call: &Message,
    interface: Option<&str>,
    member: &str,
    body: &[Value],
    held: &Held,
) -> Result<Handled, Error> {
    // Whether an action of the machine may be taken: its method is the
    // table's (`logind::Action::calls`), named nowhere else.
    if let (Some(INTERFACE) | None, Some(action)) = (interface, Action::of_method(member)) {
        return if body.is_empty() {
            Ok(Handled::Can(action))
        } else {
            invalid(call)
        };
    }
    match (interface, member, body) {
        (Some(INTROSPECTABLE) | None, "Introspect", []) => {
            answer(call, vec![manager_introspection(held).into()])
        }
        (Some(PROPERTIES), "Get" | "GetAll", _) => properties(call, member, body, held),
        (Some(INTERFACE) | None, "Inhibit", [application, toplevel, reason, flags]) => {
            let (Some(application), Some(toplevel), Some(reason), Some(bits)) = (
                application.string(),
                toplevel.uint32(),
                reason.string(),
                flags.uint32(),
            ) else {
                return invalid(call);
            };
            let Some(flags) = Flags::of(bits) else {
                return refused(call, GENERAL_ERROR, &Refusal::Flags(bits).to_string());
            };
            let Some(holder) = call.sender() else {
                return refused(
                    call,
                    GENERAL_ERROR,
                    "an inhibition is held for a bus's connection",
                );
            };
            Ok(Handled::Inhibit(Inhibition {
                holder: holder.to_string(),
                application: application.to_owned(),
                reason: reason.to_owned(),
                flags,
                toplevel,
            }))
        }
        (Some(INTERFACE) | None, "Uninhibit", [cookie]) => match (cookie.uint32(), call.sender()) {
            (Some(cookie), Some(holder)) => Ok(Handled::Uninhibit {
                cookie,
                holder: holder.to_string(),
            }),
            _ => invalid(call),
        },
        (Some(INTERFACE) | None, "IsInhibited", [flags]) => {
            match flags.uint32().and_then(Flags::of) {
                Some(flags) => answer(call, vec![held.inhibits(flags).into()]),
                None => invalid(call),
            }
        }
        (Some(INTERFACE) | None, "GetInhibitors", []) => {
            let paths: Result<Vec<_>, _> = held
                .iter()
                .map(|(cookie, _)| inhibitor_path(cookie))
                .collect();
            answer(call, vec![Array::of_paths(paths?).into()])
        }
        (Some(INTERFACE) | None, "Logout", [mode]) => match mode.uint32().and_then(Mode::of) {
            Some(mode) => Ok(Handled::End(End::Logout, mode)),
            None => refused(call, INVALID_ARGS, "a logout's mode is 0, 1 or 2"),
        },
        // Asked as a logout without confirmation is: the person asked only
        // where work holds the end off (the owner, D-20261227-1526-19).
        (Some(INTERFACE) | None, "Shutdown", []) => Ok(Handled::End(End::PowerOff, Mode::Heeding)),
        (Some(INTERFACE) | None, "Reboot", []) => Ok(Handled::End(End::Restart, Mode::Heeding)),
        (Some(INTERFACE) | None, "Suspend", []) => Ok(Handled::Suspend),
        (
            Some(INTERFACE) | None,
            "Inhibit" | "Uninhibit" | "IsInhibited" | "GetInhibitors" | "Logout" | "Shutdown"
            | "Reboot" | "Suspend",
            _,
        )
        | (Some(INTROSPECTABLE) | None, "Introspect", _) => invalid(call),
        _ => unknown_method(call),
    }
}

/// A call of the object of `inhibition`.
fn inhibitor(
    call: &Message,
    interface: Option<&str>,
    member: &str,
    body: &[Value],
    inhibition: &Inhibition,
) -> Result<Handled, Error> {
    let value: Value = match (interface, member) {
        (Some(INTROSPECTABLE) | None, "Introspect") => inhibitor_introspection().into(),
        (Some(INHIBITOR) | None, "GetAppId") => inhibition.application.as_str().into(),
        (Some(INHIBITOR) | None, "GetReason") => inhibition.reason.as_str().into(),
        (Some(INHIBITOR) | None, "GetFlags") => inhibition.flags.bits().into(),
        (Some(INHIBITOR) | None, "GetToplevelXid") => inhibition.toplevel.into(),
        (Some(INHIBITOR) | None, "GetClientId") => ObjectPath::root().into(),
        _ => return unknown_method(call),
    };
    if body.is_empty() {
        answer(call, vec![value])
    } else {
        invalid(call)
    }
}

/// A call of the properties' interface on the manager's object.
fn properties(call: &Message, member: &str, body: &[Value], held: &Held) -> Result<Handled, Error> {
    let actions = || Value::Variant(Box::new(held.inhibited().bits().into()));
    match (member, body) {
        ("GetAll", [interface]) if interface.string() == Some(INTERFACE) => {
            let all = Array::dictionary(
                Type::String,
                Type::Variant,
                vec![("InhibitedActions".into(), actions())],
            )?;
            answer(call, vec![all.into()])
        }
        ("Get", [interface, property])
            if interface.string() == Some(INTERFACE)
                && property.string() == Some("InhibitedActions") =>
        {
            answer(call, vec![actions()])
        }
        ("Get", [interface, _]) if interface.string() == Some(INTERFACE) => {
            refused(call, specified::UNKNOWN_PROPERTY, "no such property")
        }
        ("Get" | "GetAll", [interface, ..]) if interface.string().is_some() => {
            refused(call, specified::UNKNOWN_INTERFACE, "no such interface")
        }
        _ => invalid(call),
    }
}

/// The signal `member` -- `InhibitorAdded` or `InhibitorRemoved` -- of
/// the inhibition `cookie`.
///
/// # Errors
///
/// [`Error`] where it could not be made.
pub fn inhibitor_signal(member: &str, cookie: u32) -> Result<Message, Error> {
    Ok(Message::signal(PATH, NAME, member)?.with_body(vec![inhibitor_path(cookie)?.into()])?)
}

/// `PropertiesChanged` announcing that what the inhibitions hold off
/// together is `now`.
///
/// # Errors
///
/// [`Error`] where it could not be made.
pub fn actions_changed(now: Flags) -> Result<Message, Error> {
    let changed = Array::dictionary(
        Type::String,
        Type::Variant,
        vec![(
            "InhibitedActions".into(),
            Value::Variant(Box::new(now.bits().into())),
        )],
    )?;
    let invalidated = Array::new(Type::String, Vec::new())?;
    let body = vec![INTERFACE.into(), changed.into(), invalidated.into()];
    Ok(Message::signal(PATH, specified::PROPERTIES, "PropertiesChanged")?.with_body(body)?)
}

/// The answer to `call` with `body`.
///
/// # Errors
///
/// [`Error`] where it could not be made of `call`.
pub fn answered(call: &Message, body: Vec<Value>) -> Result<Message, Error> {
    Ok(Message::method_return(call)?.with_body(body)?)
}

/// The refusal of `call` as gnome-session refuses, saying `text`.
///
/// # Errors
///
/// [`Error`] where it could not be made of `call`.
pub fn refusal(call: &Message, text: &str) -> Result<Message, Error> {
    Ok(Message::error(call, GENERAL_ERROR, text)?)
}

/// The refusal of `call` by a caller that may not ask it, saying `text`:
/// the bus's `AccessDenied`, as logind refuses a caller polkit does not
/// grant.
///
/// # Errors
///
/// [`Error`] where it could not be made of `call`.
pub fn denied(call: &Message, text: &str) -> Result<Message, Error> {
    Ok(Message::error(
        call,
        atomos_dbus::specified::ACCESS_DENIED,
        text,
    )?)
}

/// The refusal of `call`, which was asked of another that failed as
/// `failure`: the error the other answered, by its own name and text,
/// where it answered one -- logind's `AccessDenied`, for one --, else --
/// the bus's word for it, or a callee's that serves nothing of the call
/// ([`Word::callee_s`]), or no answer -- gnome-session's general error
/// saying `unanswered` and why: passed on, those would read as said of the
/// session manager.
///
/// # Errors
///
/// [`Error`] where it could not be made of `call`.
pub fn forwarded(
    call: &Message,
    failure: &connection::Error,
    unanswered: &str,
) -> Result<Message, Error> {
    // The callee's own word is relayed under the name it came with, never
    // coined anew (decision 0319).
    let relayed = match failure {
        connection::Error::Refused { name, .. } if Word::of(name).callee_s() => {
            Message::relaying_refusal(call, failure)
        }
        _ => None,
    };
    Ok(match relayed {
        Some(relayed) => relayed?,
        None => Message::error(
            call,
            GENERAL_ERROR,
            &format!("{unanswered}: {}", atomos_error::said(failure)),
        )?,
    })
}

/// The answer to `call` with `body`, as handled.
fn answer(call: &Message, body: Vec<Value>) -> Result<Handled, Error> {
    answered(call, body).map(Handled::Answer)
}

/// The refusal of `call` as `name`, saying `text`.
fn refused(call: &Message, name: ReverseDomainName, text: &str) -> Result<Handled, Error> {
    Ok(Handled::Answer(Message::error(call, name, text)?))
}

/// The refusal of `call`, whose arguments are not its method's.
fn invalid(call: &Message) -> Result<Handled, Error> {
    refused(call, INVALID_ARGS, "the arguments are not the method's")
}

/// The refusal of `call`, which names no method of the object.
fn unknown_method(call: &Message) -> Result<Handled, Error> {
    refused(call, specified::UNKNOWN_METHOD, "no such method")
}
