// SPDX-License-Identifier: Apache-2.0

//! The session manager's objects on the person's session bus, under
//! gnome-session's name `org.gnome.SessionManager`: the subset of
//! gnome-session's interface GTK and the shell ask (decision 0209), served
//! from typed descriptions ([`atomos_dbus::served`]) -- `Introspect`,
//! `Properties` and the refusal of every member, interface or object they
//! do not describe answered from them, in the description's own words;
//! `Peer` answered by the connection itself.
//!
//! At `/org/gnome/SessionManager`, `org.gnome.SessionManager` ([`MANAGER`]):
//!
//! - **`Inhibit(s app_id, u toplevel_xid, s reason, u flags) -> u
//!   inhibit_cookie`**, as GTK's `gtk_application_inhibit` asks it,
//!   **`Uninhibit(u inhibit_cookie)`**, which only the connection that
//!   asked may call, and **`IsInhibited(u flags) -> b is_inhibited`**: the
//!   three methods Chromium's engine and GTK ask, described once by
//!   atomos-session-manager-interface ([`gnome`]) for the service and its
//!   callers, and served by that description.
//! - **`GetInhibitors() -> ao`**; the signals **`InhibitorAdded(o)`** and
//!   **`InhibitorRemoved(o)`**, and the property **`InhibitedActions`**
//!   (`u`, read), what the held inhibitions hold off together, announced by
//!   `PropertiesChanged`.
//! - **`Logout(u mode)`**, **`Shutdown()`** and **`Reboot()`**, the
//!   session's end ([`crate::ending`]); **`Suspend()`**, the machine
//!   suspended at once, as gnome-session main suspends it; and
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
//! `org.gnome.SessionManager.Inhibitor` ([`INHIBITOR`]), for each
//! inhibition held, an object below the manager's -- whose `Introspect`
//! lists them -- and no object once it is let go: its **`GetAppId`**,
//! **`GetReason`**, **`GetFlags`** and **`GetToplevelXid`**, which the
//! shell's end-session dialog reads, and **`GetClientId`**, the root path,
//! as no app registers as a client here.
//!
//! The members besides the three, and the inhibitions' interface, are
//! described here and not in the interface crate, which describes only the
//! three methods Chromium's engine and GTK ask: these local descriptions
//! are what the session manager still serves of gnome-session's interface,
//! until D-20261229-0227's move of its callers to `de.ts13.atomos.Session1`
//! deletes them. What gnome-session serves beside -- clients'
//! registration, autostart, the session's phases -- is not served: no app
//! of atomos's registers (GTK registers only an application that asks to),
//! and the session's programs are units of the system manager.

use atomos_dbus::connection;
use atomos_dbus::description::{
    self, Access, Argument, Interface, Method, Object, Property, Signal,
};
use atomos_dbus::errors::Word;
use atomos_dbus::message::{self, Kind, Message};
use atomos_dbus::names::{self, ObjectPath};
use atomos_dbus::served::{self, Failure, Implementation, Outcome};
use atomos_dbus::specified::INVALID_ARGS;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_session_manager_interface::gnome::{self, GENERAL_ERROR};
use atomos_session_manager_interface::{Flags, Malformed};

use crate::ending::{End, Mode};
use crate::inhibition::{self, Held, Inhibition};
use crate::logind::Action;

/// What the name of an inhibition's object below the manager's begins
/// with: its cookie follows, in decimal.
pub const INHIBITOR_NODE: &str = "Inhibitor";

/// `GetInhibitors`: the object of every inhibition held.
pub const GET_INHIBITORS: Method =
    Method::new("GetInhibitors", &[], &[Argument::new("inhibitors", "ao")]);

/// `Logout`, in one of gnome-session's three modes ([`Mode`]).
pub const LOGOUT: Method = Method::new("Logout", &[Argument::new("mode", "u")], &[]);

/// `Shutdown`: the power-off, asked as `Logout`'s normal mode asks.
pub const SHUTDOWN: Method = Method::new("Shutdown", &[], &[]);

/// `Reboot`: the restart, asked as `Logout`'s normal mode asks.
pub const REBOOT: Method = Method::new("Reboot", &[], &[]);

/// `Suspend`: the machine suspended at once.
pub const SUSPEND: Method = Method::new("Suspend", &[], &[]);

/// `CanShutdown`, named by logind's table ([`Action::calls`]).
pub const CAN_SHUTDOWN: Method = can(Action::PowerOff);

/// `CanReboot`, named by logind's table.
pub const CAN_REBOOT: Method = can(Action::Restart);

/// `CanSuspend`, named by logind's table.
pub const CAN_SUSPEND: Method = can(Action::Suspend);

/// What a `Can` method answers: gnome-session main's
/// `GsmActionAvailability`.
const AVAILABILITY: &[Argument] = &[Argument::new("availability", "u")];

/// The method that asks whether `action` may be taken, by the name
/// logind's table gives it, the one place it is named.
const fn can(action: Action) -> Method {
    Method::new(action.calls().asked_as, &[], AVAILABILITY)
}

/// `InhibitorAdded`: an inhibition held, by its object.
pub const INHIBITOR_ADDED: Signal = Signal::new("InhibitorAdded", &[Argument::new("id", "o")]);

/// `InhibitorRemoved`: an inhibition let go, by its object.
pub const INHIBITOR_REMOVED: Signal = Signal::new("InhibitorRemoved", &[Argument::new("id", "o")]);

/// `InhibitedActions`: what the inhibitions held hold off together, their
/// flags' bits.
pub const INHIBITED_ACTIONS: Property = Property::new("InhibitedActions", "u", Access::Read);

/// The manager's interface, `org.gnome.SessionManager` as the session
/// manager serves it: the interface crate's three methods, then the rest
/// it still serves.
pub const MANAGER: Interface = Interface::new(
    gnome::NAME,
    &[
        gnome::INHIBIT,
        gnome::UNINHIBIT,
        gnome::IS_INHIBITED,
        GET_INHIBITORS,
        LOGOUT,
        SHUTDOWN,
        REBOOT,
        SUSPEND,
        CAN_SHUTDOWN,
        CAN_REBOOT,
        CAN_SUSPEND,
    ],
    &[INHIBITOR_ADDED, INHIBITOR_REMOVED],
    &[INHIBITED_ACTIONS],
);

/// `GetAppId`: the app's identifier, as it gave it.
const GET_APP_ID: Method = Method::new("GetAppId", &[], &[Argument::new("app_id", "s")]);

/// `GetClientId`: the client the inhibition is of.
const GET_CLIENT_ID: Method = Method::new("GetClientId", &[], &[Argument::new("client_id", "o")]);

/// `GetReason`: why, in the app's words.
const GET_REASON: Method = Method::new("GetReason", &[], &[Argument::new("reason", "s")]);

/// `GetFlags`: what it holds off, its flags' bits.
const GET_FLAGS: Method = Method::new("GetFlags", &[], &[Argument::new("flags", "u")]);

/// `GetToplevelXid`: the X11 window it was asked for.
const GET_TOPLEVEL_XID: Method = Method::new("GetToplevelXid", &[], &[Argument::new("xid", "u")]);

/// An inhibition's interface, `org.gnome.SessionManager.Inhibitor`.
pub const INHIBITOR: Interface = Interface::new(
    ReverseDomainName::standard(Standard::Gnome, "org.gnome.SessionManager.Inhibitor"),
    &[
        GET_APP_ID,
        GET_CLIENT_ID,
        GET_REASON,
        GET_FLAGS,
        GET_TOPLEVEL_XID,
    ],
    &[],
    &[],
);

/// The objects, their descriptions held to the grammars once
/// ([`Object::new`]): the manager's, and the one of each inhibition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Objects {
    manager: Object,
    inhibitor: Object,
}

impl Objects {
    /// The session manager's objects, [`MANAGER`] and [`INHIBITOR`].
    ///
    /// # Errors
    ///
    /// [`description::Error`] for a rule a description breaks: none in
    /// practice, as every one is a constant here.
    pub fn new() -> Result<Self, description::Error> {
        Ok(Self {
            manager: Object::new(&[&MANAGER])?,
            inhibitor: Object::new(&[&INHIBITOR])?,
        })
    }
}

/// Why an answer could not be made.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A message that breaks the protocol.
    #[error("the answer breaks the protocol")]
    Message(#[from] message::Error),
    /// A name that breaks its grammar.
    #[error("a name of the answer breaks its grammar")]
    Name(#[from] names::Error),
    /// An answer of the description's that could not be made.
    #[error("the description's answer could not be made")]
    Served(#[from] served::Error),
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
    /// It was answered by the objects themselves, and expects no answer:
    /// nothing is sent.
    Quiet,
    /// It asks nothing of these objects: no answer, as it is no call.
    Nothing,
}

/// The cookie an inhibition's object path names, where it names one.
#[must_use]
pub fn cookie_of(path: &str) -> Option<u32> {
    path.strip_prefix(gnome::PATH)?
        .strip_prefix('/')?
        .strip_prefix(INHIBITOR_NODE)
        .filter(|digits| !digits.starts_with('0') && digits.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|digits| digits.parse().ok())
}

/// The object path of the inhibition `cookie`.
///
/// # Errors
///
/// None in practice: the path is the manager's, a name and a number.
pub fn inhibitor_path(cookie: u32) -> Result<ObjectPath, names::Error> {
    ObjectPath::read(&format!("{}/{INHIBITOR_NODE}{cookie}", gnome::PATH))
}

/// What `call` asks of `objects`, `held` being what the session holds:
/// answered by their descriptions at the manager's path and at each held
/// inhibition's, refused as to no object at every other path.
///
/// # Errors
///
/// [`Error`] where an answer could not be made of `call`.
pub fn handled(call: &Message, held: &Held, objects: &Objects) -> Result<Handled, Error> {
    if call.kind() != Kind::MethodCall {
        return Ok(Handled::Nothing);
    }
    let path = call.path().map_or("", AsRef::as_ref);
    let reply = if path == gnome::PATH {
        let children: Vec<String> = held
            .iter()
            .map(|(cookie, _)| format!("{INHIBITOR_NODE}{cookie}"))
            .collect();
        let children: Vec<&str> = children.iter().map(String::as_str).collect();
        let mut serving = Serving {
            held,
            inhibition: None,
            asked: None,
        };
        let answered = served::answer(&objects.manager, &children, call, &mut serving)?;
        if let Some(asked) = serving.asked {
            return Ok(asked);
        }
        answered.reply
    } else if let Some(inhibition) = cookie_of(path).and_then(|cookie| held.get(cookie)) {
        let mut serving = Serving {
            held,
            inhibition: Some(inhibition),
            asked: None,
        };
        served::answer(&objects.inhibitor, &[], call, &mut serving)?.reply
    } else {
        served::answer_unserved(&[], call)?
    };
    Ok(reply.map_or(Handled::Quiet, Handled::Answer))
}

/// The objects served, as their descriptions hand their calls on: what
/// the session holds, and the inhibition called, where it is one's object.
struct Serving<'a> {
    /// What the session holds.
    held: &'a Held,
    /// The inhibition whose object is called; `None` for the manager's.
    inhibition: Option<&'a Inhibition>,
    /// What the call asks the program to carry out, where it asks that.
    asked: Option<Handled>,
}

impl Implementation for Serving<'_> {
    fn call(
        &mut self,
        interface: &'static Interface,
        method: &'static Method,
        call: &Message,
    ) -> Outcome {
        let Ok(arguments) = call.body() else {
            return Outcome::Failed(invalid(interface, method));
        };
        if let Some(inhibition) = self.inhibition {
            return inhibitor(interface, method, inhibition);
        }
        // What the program carries out is answered Later, by its own path:
        // logind's refusal is relayed under logind's own name, which a
        // Failure, of a name typed here, cannot carry.
        let asked = match method.name() {
            name if name == gnome::IS_INHIBITED.name() => {
                return match arguments {
                    [Value::Uint32(bits)] => match Flags::of(*bits) {
                        Some(flags) => Outcome::Returned(vec![self.held.inhibits(flags).into()]),
                        None => Outcome::Failed(invalid(interface, method)),
                    },
                    _ => Outcome::Failed(invalid(interface, method)),
                };
            }
            name if name == GET_INHIBITORS.name() => return self.inhibitors(),
            name if name == gnome::INHIBIT.name() => {
                inhibition_asked(call, arguments, interface, method).map(Handled::Inhibit)
            }
            name if name == gnome::UNINHIBIT.name() => match (arguments, call.sender()) {
                ([Value::Uint32(cookie)], Some(holder)) => Ok(Handled::Uninhibit {
                    cookie: *cookie,
                    holder: holder.to_string(),
                }),
                _ => Err(invalid(interface, method)),
            },
            name if name == LOGOUT.name() => match arguments {
                [Value::Uint32(mode)] => Mode::of(*mode)
                    .map(|mode| Handled::End(End::Logout, mode))
                    .ok_or_else(|| Failure::new(INVALID_ARGS, "a logout's mode is 0, 1 or 2")),
                _ => Err(invalid(interface, method)),
            },
            name if name == SHUTDOWN.name() => Ok(Handled::End(End::PowerOff, Mode::Normal)),
            name if name == REBOOT.name() => Ok(Handled::End(End::Restart, Mode::Normal)),
            name if name == SUSPEND.name() => Ok(Handled::Suspend),
            name => Action::of_method(name)
                .map(Handled::Can)
                .ok_or_else(|| refused(&served::Refusal::unknown_method(interface))),
        };
        match asked {
            Ok(asked) => {
                self.asked = Some(asked);
                Outcome::Later
            }
            Err(failure) => Outcome::Failed(failure),
        }
    }

    /// `InhibitedActions`, the one property described.
    fn property(&self, _: &'static Interface, _: &'static Property) -> Value {
        self.held.inhibited().bits().into()
    }
}

impl Serving<'_> {
    /// `GetInhibitors`' answer: the object of every inhibition held.
    fn inhibitors(&self) -> Outcome {
        let paths: Result<Vec<_>, _> = self
            .held
            .iter()
            .map(|(cookie, _)| inhibitor_path(cookie))
            .collect();
        paths
            .as_ref()
            .map(|paths| vec![Array::of_paths(paths.clone()).into()])
            .map_err(general)
            .map_or_else(Outcome::Failed, Outcome::Returned)
    }
}

/// The answer of `method` of an inhibition's object, `inhibition`'s.
fn inhibitor(
    interface: &'static Interface,
    method: &'static Method,
    inhibition: &Inhibition,
) -> Outcome {
    let value: Value = match method.name() {
        name if name == GET_APP_ID.name() => inhibition.application.as_str().into(),
        name if name == GET_REASON.name() => inhibition.reason.as_str().into(),
        name if name == GET_FLAGS.name() => inhibition.flags.bits().into(),
        name if name == GET_TOPLEVEL_XID.name() => inhibition.toplevel.into(),
        name if name == GET_CLIENT_ID.name() => ObjectPath::root().into(),
        _ => return Outcome::Failed(refused(&served::Refusal::unknown_method(interface))),
    };
    Outcome::Returned(vec![value])
}

/// The inhibition `call` asks for with `arguments`, `Inhibit`'s, read by
/// the interface crate's reader: refused with gnome-session's general
/// error for flags that name nothing an inhibition holds off -- the bits,
/// a number the method describes, said --, or for a caller no bus names.
fn inhibition_asked(
    call: &Message,
    arguments: &[Value],
    interface: &'static Interface,
    method: &'static Method,
) -> Result<Inhibition, Failure> {
    let asked = gnome::Inhibit::read(arguments).map_err(|malformed| match malformed {
        Malformed::Flags(bits) => general(&inhibition::Refusal::Flags(bits)),
        _ => invalid(interface, method),
    })?;
    let holder = call.sender().ok_or_else(|| {
        Failure::new(
            GENERAL_ERROR,
            "an inhibition is held for a bus's connection",
        )
    })?;
    Ok(Inhibition {
        holder: holder.to_string(),
        application: asked.application,
        reason: asked.reason,
        flags: asked.flags,
        toplevel: asked.toplevel,
    })
}

/// The failure of `method` of `interface`, called with arguments that are
/// not its own, as the description refuses them.
fn invalid(interface: &'static Interface, method: &'static Method) -> Failure {
    refused(&served::Refusal::invalid_arguments(interface, method))
}

/// `refusal`, the description's, as a failure of the call.
fn refused(refusal: &served::Refusal) -> Failure {
    Failure::new(refusal.name(), refusal.text())
}

/// `error` as gnome-session's general error, said whole.
fn general<E: std::error::Error>(error: &E) -> Failure {
    Failure::new(GENERAL_ERROR, atomos_error::said(error))
}

/// The signal `signal` -- [`INHIBITOR_ADDED`] or [`INHIBITOR_REMOVED`] --
/// of the inhibition `cookie`.
///
/// # Errors
///
/// [`Error`] where it could not be made.
pub fn inhibitor_signal(signal: &Signal, cookie: u32) -> Result<Message, Error> {
    Ok(Message::signal(gnome::PATH, gnome::NAME, signal.name())?
        .with_body(vec![inhibitor_path(cookie)?.into()])?)
}

/// `PropertiesChanged` announcing that what the inhibitions hold off
/// together is `now`.
///
/// # Errors
///
/// [`Error`] where it could not be made.
pub fn actions_changed(now: Flags) -> Result<Message, Error> {
    Ok(served::changed(
        gnome::PATH,
        &MANAGER,
        &[(&INHIBITED_ACTIONS, now.bits().into())],
        &[],
    )?)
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

#[cfg(test)]
mod tests {
    use atomos_dbus::description::Method;
    use atomos_dbus::message::Message;
    use atomos_dbus::served::{self, Implementation, Outcome};
    use atomos_dbus::value::Value;
    use atomos_session_manager_interface::{Flags, gnome};

    use super::{
        CAN_REBOOT, CAN_SHUTDOWN, CAN_SUSPEND, INHIBITOR, LOGOUT, MANAGER, Serving, can, inhibitor,
    };
    use crate::inhibition::{Held, Inhibition, Limits};
    use crate::logind::Action;

    /// A method neither the manager's description nor an inhibition's
    /// has.
    const OTHER: Method = Method::new("Other", &[], &[]);

    /// What `outcome` was refused with: its error's name and text.
    fn refusal_of(outcome: Outcome) -> (String, String) {
        match outcome {
            Outcome::Failed(failure) => {
                (failure.name().word().to_owned(), failure.text().to_owned())
            }
            other => panic!("refused, not {other:?}"),
        }
    }

    /// `refusal`, atomos-dbus's, as [`refusal_of`] writes it.
    fn said(refusal: &served::Refusal) -> (String, String) {
        (refusal.name().word().to_owned(), refusal.text().to_owned())
    }

    /// Verifies: M3.418. Technique: partition -- each method of the
    /// manager's that takes arguments, handed ones of another signature
    /// than its description's, which atomos-dbus refuses before the
    /// program is asked; and a method neither description has, of the
    /// manager's interface and of an inhibition's. Oracle: specification
    /// -- atomos-dbus's `InvalidArgs` and `UnknownMethod`, said as it says
    /// them, and nothing asked of the program.
    #[test]
    fn arguments_no_reader_takes_and_methods_not_described_are_refused_as_atomos_dbus_refuses() {
        let held = Held::new(Limits::SESSION);
        let call = Message::method_call(gnome::PATH, "Asked")
            .and_then(|call| call.with_body(vec![Value::from("other")]))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut serving = Serving {
            held: &held,
            inhibition: None,
            asked: None,
        };
        for method in [
            &gnome::IS_INHIBITED,
            &gnome::UNINHIBIT,
            &gnome::INHIBIT,
            &LOGOUT,
        ] {
            assert_eq!(
                refusal_of(serving.call(&MANAGER, method, &call)),
                said(&served::Refusal::invalid_arguments(&MANAGER, method)),
                "{}",
                method.name()
            );
        }
        assert_eq!(
            refusal_of(serving.call(&MANAGER, &OTHER, &call)),
            said(&served::Refusal::unknown_method(&MANAGER))
        );
        assert!(serving.asked.is_none(), "{:?}", serving.asked);
        let inhibition = Inhibition {
            holder: ":1.7".to_owned(),
            application: "de.ts13.atomos.Files".to_owned(),
            reason: "Copying".to_owned(),
            flags: Flags::LOGOUT,
            toplevel: 0,
        };
        assert_eq!(
            refusal_of(inhibitor(&INHIBITOR, &OTHER, &inhibition)),
            said(&served::Refusal::unknown_method(&INHIBITOR))
        );
    }

    /// Verifies: R23.15. Technique: example, each action logind's table
    /// names a question of. Oracle: the table -- each `Can` method is the
    /// one it names, of no arguments, answering one availability.
    #[test]
    fn each_can_method_is_made_of_logind_s_table() {
        assert_eq!(can(Action::PowerOff), CAN_SHUTDOWN);
        assert_eq!(can(Action::Restart), CAN_REBOOT);
        assert_eq!(can(Action::Suspend), CAN_SUSPEND);
        assert_eq!(CAN_SUSPEND.name(), "CanSuspend");
    }
}
