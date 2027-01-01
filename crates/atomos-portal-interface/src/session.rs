// SPDX-License-Identifier: Apache-2.0

//! A session (the XDG Desktop Portal specification,
//! `org.freedesktop.portal.Session`): how a portal that serves a caller
//! over time -- a location followed, a screen cast, shortcuts held --
//! keeps what it serves.
//!
//! **Its lifetime.** A portal's `CreateSession` makes a session object at
//! the path the caller's unique name and the token it named make
//! ([`TOKEN`], [`crate::handle`]), which the caller knows before it calls
//! and follows from the start; the portal's later methods name the session
//! by that path. It ends in one of four ways, and in each once:
//!
//! - its caller closes it ([`CLOSE`]): the portal ends what it served, and
//!   says nothing after -- the caller that closed knows;
//! - the portal ends it, and says so to its caller alone:
//!   `Closed(a{sv} details)` ([`Closed`]);
//! - its caller leaves the bus: the portal ends it on the bus's word, and
//!   a new connection of the same program is a new caller, whom no
//!   session survives;
//! - the portal leaves the bus: the caller's client ends it on the bus's
//!   word ([`crate::client`]).
//!
//! **Its signals.** What the session's interface says while it lives --
//! Location's `LocationUpdated`, `GlobalShortcuts`' `Activated` -- is a
//! signal of the portal's one object ([`crate::desktop::PATH`]) whose
//! first argument is the session's path, sent to the session's holder
//! alone ([`told`]) and read by the holder's client ([`Told`]).

use atomos_dbus::message::{self, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};

use crate::desktop;
use crate::results::{self, Error, Results};

/// The interface of a session's object.
pub const INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.Session");

/// The path every session's object lies below.
pub const ROOT: &str = "/org/freedesktop/portal/desktop/session";

/// The option a caller names its session's token by.
pub const TOKEN: &str = "session_handle_token";

/// The version of the Session interface.
pub const VERSION: u32 = 1;

/// The signal the portal ends a session by.
pub const CLOSED: &str = "Closed";

/// The method its caller ends it by.
pub const CLOSE: &str = "Close";

/// A session the portal ended: its `Closed` signal read.
#[derive(Debug, Clone, PartialEq)]
pub struct Closed {
    /// What the portal said of the end.
    pub details: Results,
}

impl Closed {
    /// The end `signal`, a `Closed`, says.
    ///
    /// # Errors
    ///
    /// Where its body is not `(a{sv})`, or its details no dictionary of
    /// results ([`Results::read`]).
    pub fn read(signal: &Message) -> Result<Self, Error> {
        let [details] = results::shaped(signal, "a{sv}")?;
        Ok(Self {
            details: Results::read(details)?,
        })
    }
}

/// The signal `member` of `interface`, saying `rest` of the session at
/// `session`, to its holder `holder` alone: sent from the portal's one
/// object, the session's path its first argument.
///
/// # Errors
///
/// Where the names break their grammars, or the values make no body.
pub fn told(
    holder: &str,
    session: &ObjectPath,
    interface: ReverseDomainName,
    member: &str,
    rest: Vec<Value>,
) -> Result<Message, message::Error> {
    let mut body = vec![Value::ObjectPath(session.clone())];
    body.extend(rest);
    Message::signal(desktop::PATH, interface, member)
        .and_then(|signal| signal.with_destination(holder))
        .and_then(|signal| signal.with_body(body))
}

/// A signal of a session's interface, read: the session it is of, and
/// what it says after.
#[derive(Debug, Clone, PartialEq)]
pub struct Told {
    /// The session's path.
    pub session: ObjectPath,
    /// The signal's arguments after the session's path.
    pub arguments: Vec<Value>,
}

impl Told {
    /// What `signal`, a signal of a session's interface, says.
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] where its first argument is no object path
    /// below [`ROOT`], and [`Error::Body`] for a body that breaks the
    /// wire's rules.
    pub fn read(signal: &Message) -> Result<Self, Error> {
        let unshaped = || Error::Signature {
            expected: "o...",
            found: signal.signature().to_string(),
        };
        let body = signal.body().map_err(Error::Body)?;
        let (session, arguments) = body.split_first().ok_or_else(unshaped)?;
        let session = session
            .object_path()
            .filter(|path| {
                path.strip_prefix(ROOT)
                    .is_some_and(|below| below.starts_with('/'))
            })
            .ok_or_else(unshaped)?;
        Ok(Self {
            session: session.clone(),
            arguments: arguments.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_dbus::message::{Kind, Message};
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::value::{Array, Value};
    use atomos_namespace::ReverseDomainName;

    use super::{CLOSED, Closed, INTERFACE, ROOT, Told, told};
    use crate::desktop;
    use crate::results::Error;

    /// A session's interface of no portal's.
    const FOLLOWED: ReverseDomainName = atomos_namespace::name!("Test", "Followed");

    /// Verifies: REQ-PERM-177. Technique: partition (details, none, another
    /// shape). Oracle: specification -- `Closed(a{sv})`.
    #[test]
    fn a_session_s_end_is_read_as_its_details_and_any_other_shape_refused() {
        let closed = |body: Vec<Value>| {
            Message::signal("/s", INTERFACE, CLOSED)
                .and_then(|signal| signal.with_body(body))
                .expect("a signal")
        };
        let details = Array::variant_dictionary([("why".to_owned(), Value::from("ended"))]);
        let read = Closed::read(&closed(vec![Value::Array(details)])).expect("read");
        assert_eq!(read.details.string("why"), Ok(Some("ended")));
        assert_eq!(
            Closed::read(&closed(vec![Value::from("ended")])),
            Err(Error::Signature {
                expected: "a{sv}",
                found: "s".to_owned()
            })
        );
    }

    /// Requirement: a session's interface signal goes to its holder alone,
    /// and names the session first. Technique: partition (a signal made
    /// and read back; a first argument of another type, a path outside the
    /// sessions, none at all). Oracle: specification -- Location's
    /// `LocationUpdated(o session_handle, a{sv} location)`.
    #[test]
    fn a_session_s_signal_goes_to_its_holder_naming_the_session_first() {
        let session = ObjectPath::read(&format!("{ROOT}/1_7/t1")).expect("a path");
        let signal =
            told(":1.7", &session, FOLLOWED, "Moved", vec![Value::Uint32(3)]).expect("a signal");
        assert_eq!(signal.kind(), Kind::Signal);
        assert_eq!(
            signal.path().map(ToString::to_string).as_deref(),
            Some(desktop::PATH)
        );
        assert_eq!(
            signal.destination().map(ToString::to_string).as_deref(),
            Some(":1.7")
        );
        assert_eq!(
            Told::read(&signal),
            Ok(Told {
                session: session.clone(),
                arguments: vec![Value::Uint32(3)]
            })
        );
        for body in [
            vec![Value::from(
                "/org/freedesktop/portal/desktop/session/1_7/t1",
            )],
            vec![Value::ObjectPath(
                ObjectPath::read("/org/freedesktop/portal/desktop/request/1_7/t1").expect("a path"),
            )],
            vec![Value::ObjectPath(ObjectPath::read(ROOT).expect("a path"))],
            Vec::new(),
        ] {
            let signal = Message::signal(desktop::PATH, FOLLOWED, "Moved")
                .and_then(|signal| signal.with_body(body))
                .expect("a signal");
            assert!(
                matches!(
                    Told::read(&signal),
                    Err(Error::Signature {
                        expected: "o...",
                        ..
                    })
                ),
                "{signal:?}"
            );
        }
    }
}
