// SPDX-License-Identifier: Apache-2.0

//! The session objects of the portals that serve a caller over time (the
//! XDG Desktop Portal specification, `org.freedesktop.portal.Session`):
//! a screen cast, a location followed, shortcuts held -- the one module
//! through which every such portal keeps them.
//!
//! **What a session is** is the protocol's, written once for the portal
//! and its client in `atomos_portal_interface::session`: an object at the
//! path the caller's token makes, which a portal's `CreateSession` makes
//! and its later methods name, with its lifetime -- closed by its caller,
//! ended by the portal with `Closed(a{sv} details)` to the caller alone, or
//! with its caller's departure -- and the signals of its interface, which
//! go to its holder alone ([`Sessions::tell`]).
//!
//! **Whose.** A session is bound to the connection that made it and to the
//! app that connection was told as, by its pidfd ([`crate::caller`]). A
//! portal's method that names a session asks [`Sessions::held`] with its
//! own caller, told for that call: from another connection, or from the
//! same told as another app, the session is not the caller's, and the call
//! is refused (`AccessDenied`) as for a path where nothing lives. A session
//! survives no reconnection: a new connection is a new unique name, and
//! the old one's departure ended the session.
//!
//! **Its object.** Introspection, its `version` property (1) and `Close`,
//! for the connection that made it alone
//! ([`crate::handle::Objects::answer`]), as xdg-desktop-portal answers them
//! by the sender alone: a session's own methods grant nothing, and its
//! connection may end it whatever app it is told as now. `Close` ends it
//! and gives the portal its value back, with no `Closed` after it, as
//! xdg-desktop-portal does: the caller that closed knows. The sessions are
//! one half of the one [`crate::handle::Objects`] a program holds, and
//! made nowhere else.

use std::collections::BTreeSet;
use std::num::NonZeroU32;

use atomos_dbus::message::{self, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::specified::{PROPERTY_READ_ONLY, UNKNOWN_INTERFACE, UNKNOWN_PROPERTY};
use atomos_dbus::value::{Array, Value};
use atomos_namespace::ReverseDomainName;
use atomos_portal_interface::handle::Kind;
use atomos_portal_interface::session::{self, CLOSED, INTERFACE, TOKEN, VERSION};

use crate::call::SessionMethod;
use crate::caller::Caller;
use crate::handle::{self, Answered, Error, Handles};

/// What introspection of a session's object answers.
pub const INTROSPECTION: &str = include_str!("../data/introspection/session.xml");

/// The live sessions, each with the value of the portal's that serves it.
#[derive(Debug)]
pub struct Sessions<S> {
    handles: Handles<S>,
}

impl<S> Sessions<S> {
    /// No sessions: made only by [`crate::handle::Objects`], the one of each a
    /// portal holds.
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            handles: Handles::new(Kind::Session),
        }
    }

    /// A session of `caller`'s, its token from the call's `options` (an
    /// `a{sv}`), served with `state`: its path, at which it lives before
    /// this returns.
    ///
    /// # Errors
    ///
    /// [`handle::token`]'s for the option, and [`Error::Handle`],
    /// [`Error::Limit`] and [`Error::Live`]; each answered as
    /// [`Error::refusal`] names.
    pub fn open(&mut self, caller: Caller, options: &Array, state: S) -> Result<ObjectPath, Error> {
        let token = handle::token(options, TOKEN)?;
        self.handles.open(caller, token, state)
    }

    /// The portal's value of the session at `path`, where it lives and is
    /// `caller`'s: the connection that made it, told as the same app.
    ///
    /// # Errors
    ///
    /// [`Error::Unheld`] where it is not -- another's, or none at all
    /// alike --, answered as access denied.
    pub fn held(&mut self, path: &str, caller: &Caller) -> Result<&mut S, Error> {
        self.handles
            .held(path, caller)
            .ok_or_else(|| Error::Unheld(path.to_owned()))
    }

    /// The session at `path` ended by the portal, with `details`: the
    /// signal `Closed` to its caller alone, and the portal's value -- none
    /// where it lives no more.
    ///
    /// # Errors
    ///
    /// Where the signal cannot be written -- a detail nested deeper than a
    /// message holds --, which ends nothing.
    pub fn end(
        &mut self,
        path: &str,
        details: Vec<(String, Value)>,
    ) -> Result<Option<(Message, S)>, message::Error> {
        let Some(owner) = self.handles.owner(path) else {
            return Ok(None);
        };
        let details = Value::Array(Array::variant_dictionary(details));
        let signal = Message::signal(path, INTERFACE, CLOSED)
            .and_then(|signal| signal.with_destination(&owner.name))
            .and_then(|signal| signal.with_body(vec![details]))?;
        // Written once here, so that a signal that cannot be sent ends
        // nothing.
        signal.encode(NonZeroU32::MIN)?;
        Ok(self.handles.remove(path).map(|(_, state)| (signal, state)))
    }

    /// The signal `member` of `interface` the portal serving the session at
    /// `path` says of it, holding `rest` after the session's path: to its
    /// holder alone -- none where it lives no more.
    ///
    /// # Errors
    ///
    /// Where the signal cannot be made: a member that breaks its grammar,
    /// or values that make no body.
    pub fn tell(
        &self,
        path: &str,
        (interface, member): (ReverseDomainName, &str),
        rest: Vec<Value>,
    ) -> Result<Option<Message>, message::Error> {
        let Some(owner) = self.handles.owner(path) else {
            return Ok(None);
        };
        let session = ObjectPath::read(path).map_err(message::Error::Name)?;
        session::told(&owner.name, &session, interface, member, rest).map(Some)
    }

    /// The answer to `call`, read as `method`, on the session's object at
    /// `path`:
    /// the object is there only for the connection that made it, and its
    /// `Close` ends it.
    ///
    /// # Errors
    ///
    /// Where the answer makes no message: `call` is no method call.
    pub(crate) fn answer(
        &mut self,
        call: &Message,
        path: &str,
        method: SessionMethod,
    ) -> Result<Answered<S>, message::Error> {
        let sender = call.sender().map_or("", |sender| &**sender);
        if !self.handles.is_held_by(path, sender) {
            return Answered::absent(call, path);
        }
        let unserved = |interface: &str| format!("the session serves no {interface}");
        let version = || Value::Variant(Box::new(Value::Uint32(VERSION)));
        match method {
            SessionMethod::Introspect => Answered::returned(call, vec![INTROSPECTION.into()]),
            SessionMethod::Get {
                interface,
                property,
            } => match (interface == INTERFACE.word(), property.as_str()) {
                (true, "version") => Answered::returned(call, vec![version()]),
                (true, _) => Answered::refused(
                    call,
                    UNKNOWN_PROPERTY,
                    &format!("{interface} has no property {property}"),
                ),
                (false, _) => Answered::refused(call, UNKNOWN_INTERFACE, &unserved(&interface)),
            },
            SessionMethod::GetAll { interface } if interface == INTERFACE.word() => {
                let all =
                    Array::variant_dictionary([("version".to_owned(), Value::Uint32(VERSION))]);
                Answered::returned(call, vec![Value::Array(all)])
            }
            SessionMethod::GetAll { interface } => {
                Answered::refused(call, UNKNOWN_INTERFACE, &unserved(&interface))
            }
            SessionMethod::Set => Answered::refused(
                call,
                PROPERTY_READ_ONLY,
                "a session's properties are read-only",
            ),
            SessionMethod::Close => {
                let mut answered = Answered::returned(call, Vec::new())?;
                answered.ended = self.handles.remove(path).map(|(_, state)| state);
                Ok(answered)
            }
        }
    }

    /// Every session of the connection `name`, which left the bus, ended:
    /// the portal's values, in the order of their paths.
    pub(crate) fn depart(&mut self, name: &str) -> Vec<S> {
        self.handles.depart(name)
    }

    /// The unique names of the connections that hold a session: whom the
    /// portal asks the bus about where it may have missed a departure.
    #[must_use]
    pub(crate) fn owners(&self) -> BTreeSet<String> {
        self.handles.owners()
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use atomos_dbus::message::{Kind, Message};
    use atomos_dbus::specified::{
        ACCESS_DENIED, INTROSPECTABLE, PROPERTIES, PROPERTY_READ_ONLY, UNKNOWN_INTERFACE,
        UNKNOWN_OBJECT, UNKNOWN_PROPERTY,
    };
    use atomos_dbus::value::{Array, Value};
    use atomos_namespace::ReverseDomainName;
    use atomos_portal_interface::session::{INTERFACE, ROOT, TOKEN, Told};
    use atomos_portal_interface::{desktop, handle};

    use super::{INTROSPECTION, Sessions};
    use crate::call::{self, Call};
    use crate::caller::{App, Caller};
    use crate::handle::Error;

    /// The caller on the connection `name`, told as `app`.
    fn caller(name: &str, app: App) -> Caller {
        Caller {
            name: name.to_owned(),
            app,
        }
    }

    /// Options naming the token `token`.
    fn token(token: &str) -> Array {
        Array::variant_dictionary([(TOKEN.to_owned(), token.into())])
    }

    /// The answer of `sessions` to `member` of `interface` on `path` from
    /// `sender`, holding `body`.
    fn answer(
        sessions: &mut Sessions<&'static str>,
        sender: &str,
        path: &str,
        (interface, member, body): (ReverseDomainName, &str, Vec<Value>),
    ) -> (Message, Option<&'static str>) {
        let call = Message::method_call(path, member)
            .and_then(|call| call.with_interface(interface))
            .and_then(|call| call.with_sender(sender))
            .and_then(|call| call.with_body(body))
            .expect("a call");
        let call =
            Message::read(&call.encode(NonZeroU32::MIN).expect("encoded")).expect("read back");
        let Call::Session(at, method) = call::read(&call) else {
            panic!("a session's call")
        };
        let answered = sessions.answer(&call, &at, method).expect("answered");
        (answered.reply, answered.ended)
    }

    /// The name of the error `reply` is, or none.
    fn error(reply: &Message) -> Option<String> {
        reply.error_name().map(ToString::to_string)
    }

    /// Verifies: REQ-PERM-176. Technique: decision table (its connection and
    /// app, another connection, the same told as another app, no session).
    /// Oracle: specification -- `AccessDenied`, as for none.
    #[test]
    fn a_session_is_held_only_by_its_connection_told_as_its_app() {
        let mut sessions = Sessions::new();
        let owner = caller(":1.7", App::Confined("org.x".to_owned()));
        let path = sessions
            .open(owner.clone(), &token("s1"), "cast")
            .expect("opened");
        assert_eq!(&*path, "/org/freedesktop/portal/desktop/session/1_7/s1");
        assert_eq!(sessions.held(&path, &owner), Ok(&mut "cast"));
        for stranger in [
            caller(":1.8", App::Confined("org.x".to_owned())),
            caller(":1.7", App::Host),
            caller(":1.7", App::Confined("org.y".to_owned())),
        ] {
            let refused = sessions.held(&path, &stranger);
            assert_eq!(
                refused,
                Err(Error::Unheld(path.to_string())),
                "{stranger:?}"
            );
            assert_eq!(
                refused.map(|_| ()).map_err(|error| error.refusal()),
                Err(ACCESS_DENIED)
            );
        }
        // A path nothing lives at is refused alike.
        let nowhere = format!("{ROOT}/1_7/s2");
        assert_eq!(
            sessions.held(&nowhere, &owner),
            Err(Error::Unheld(nowhere.clone()))
        );
    }

    /// Verifies: REQ-PERM-173, REQ-PERM-176. Technique: partition (each of
    /// its methods, from its caller and from another). Oracle: specification
    /// -- `Session` version 1.
    #[test]
    fn a_session_answers_its_caller_its_version_and_introspection_and_nobody_else() {
        let mut sessions = Sessions::new();
        let path = sessions
            .open(caller(":1.7", App::Host), &token("s1"), "cast")
            .expect("opened");
        let version = Value::Variant(Box::new(Value::Uint32(1)));
        let (reply, _) = answer(
            &mut sessions,
            ":1.7",
            &path,
            (
                PROPERTIES,
                "Get",
                vec![INTERFACE.word().into(), "version".into()],
            ),
        );
        assert_eq!(
            reply.body().expect("a body"),
            std::slice::from_ref(&version)
        );
        let (reply, _) = answer(
            &mut sessions,
            ":1.7",
            &path,
            (PROPERTIES, "GetAll", vec![INTERFACE.word().into()]),
        );
        let Value::Array(all) = &reply.body().expect("a body")[0] else {
            panic!("a dictionary")
        };
        assert_eq!(all.entry("version"), Some(&version));
        let (reply, _) = answer(
            &mut sessions,
            ":1.7",
            &path,
            (INTROSPECTABLE, "Introspect", Vec::new()),
        );
        assert_eq!(reply.body().expect("a body"), [Value::from(INTROSPECTION)]);
        for (asked, name) in [
            (
                (
                    PROPERTIES,
                    "Get",
                    vec![INTERFACE.word().into(), "colour".into()],
                ),
                UNKNOWN_PROPERTY,
            ),
            (
                (PROPERTIES, "Get", vec!["org.x".into(), "version".into()]),
                UNKNOWN_INTERFACE,
            ),
            (
                (PROPERTIES, "GetAll", vec!["org.x".into()]),
                UNKNOWN_INTERFACE,
            ),
            (
                (
                    PROPERTIES,
                    "Set",
                    vec![
                        INTERFACE.word().into(),
                        "version".into(),
                        Value::Variant(Box::new(Value::Uint32(2))),
                    ],
                ),
                PROPERTY_READ_ONLY,
            ),
        ] {
            let (reply, ended) = answer(&mut sessions, ":1.7", &path, asked);
            assert_eq!(error(&reply).as_deref(), Some(name.word()));
            assert_eq!(ended, None);
        }
        for asked in [
            (
                PROPERTIES,
                "Get",
                vec![INTERFACE.word().into(), "version".into()],
            ),
            (INTERFACE, "Close", Vec::new()),
        ] {
            let (reply, ended) = answer(&mut sessions, ":1.8", &path, asked);
            assert_eq!(error(&reply).as_deref(), Some(UNKNOWN_OBJECT.word()));
            assert_eq!(ended, None);
        }
        assert_eq!(sessions.owners().into_iter().collect::<Vec<_>>(), [":1.7"]);
    }

    /// Verifies: REQ-PERM-177, REQ-PERM-178. Technique: state transition
    /// (closed by its caller, ended by the portal). Oracle: specification --
    /// `Closed` to the caller alone, and none after its `Close`.
    #[test]
    fn its_caller_closes_it_and_the_portal_s_end_says_closed_to_its_caller_alone() {
        let mut sessions = Sessions::new();
        let owner = caller(":1.7", App::Host);
        let closed = sessions
            .open(owner.clone(), &token("a"), "a")
            .expect("opened");
        let (reply, ended) = answer(
            &mut sessions,
            ":1.7",
            &closed,
            (INTERFACE, "Close", Vec::new()),
        );
        assert_eq!(reply.kind(), Kind::MethodReturn);
        assert_eq!(ended, Some("a"));
        assert!(sessions.held(&closed, &owner).is_err());
        // The caller's Close ends it: the portal has nothing to end and to
        // say.
        assert!(
            sessions
                .end(&closed, Vec::new())
                .expect("nothing to make")
                .is_none()
        );
        let ending = sessions
            .open(owner.clone(), &token("b"), "b")
            .expect("opened");
        let details = vec![("reason".to_owned(), Value::from("stopped"))];
        let (signal, state) = sessions
            .end(&ending, details)
            .expect("a signal")
            .expect("it lived");
        assert_eq!(state, "b");
        assert_eq!(signal.kind(), Kind::Signal);
        assert_eq!(
            signal.interface().map(ToString::to_string).as_deref(),
            Some(INTERFACE.word())
        );
        assert_eq!(
            signal.member().map(ToString::to_string).as_deref(),
            Some("Closed")
        );
        assert_eq!(
            signal.destination().map(ToString::to_string).as_deref(),
            Some(":1.7")
        );
        let Value::Array(details) = &signal.body().expect("a body")[0] else {
            panic!("details")
        };
        assert_eq!(
            details.entry("reason"),
            Some(&Value::Variant(Box::new("stopped".into())))
        );
        assert!(sessions.owners().is_empty());
    }

    /// Verifies: REQ-PERM-179. Technique: state transition (departed,
    /// reconnected). Oracle: specification -- no session survives its
    /// caller's reconnection.
    #[test]
    fn a_departed_caller_s_sessions_end_and_a_new_connection_holds_none_of_them() {
        let mut sessions = Sessions::new();
        let path = sessions
            .open(caller(":1.7", App::Host), &token("a"), "a")
            .expect("opened");
        sessions
            .open(caller(":1.8", App::Host), &token("a"), "b")
            .expect("opened");
        assert_eq!(sessions.depart(":1.7"), ["a"]);
        // The same process, connected again: another unique name.
        assert!(sessions.held(&path, &caller(":1.9", App::Host)).is_err());
        assert!(sessions.held(&path, &caller(":1.7", App::Host)).is_err());
        assert_eq!(sessions.owners().into_iter().collect::<Vec<_>>(), [":1.8"]);
    }

    /// Verifies: REQ-PERM-174, REQ-PERM-175. Technique: partition (its own
    /// option, a request's, a token that breaks the grammar). Oracle:
    /// specification -- `session_handle_token`.
    #[test]
    fn a_session_s_token_option_is_its_own_and_its_grammar_held() {
        let mut sessions = Sessions::new();
        // The request's option names no session.
        let options = Array::variant_dictionary([("handle_token".to_owned(), "x".into())]);
        let issued = sessions
            .open(caller(":1.7", App::Host), &options, ())
            .expect("opened");
        assert_eq!(&*issued, "/org/freedesktop/portal/desktop/session/1_7/t1");
        assert_eq!(
            sessions.open(caller(":1.7", App::Host), &token("a.b"), ()),
            Err(Error::Handle(handle::Error::Character('.')))
        );
        // Details nested past the 64 containers a message may hold.
        let mut deep = Value::from(1_u32);
        for _ in 0..70 {
            deep = Value::Array(Array::new(deep.type_of(), vec![deep]).expect("an array"));
        }
        assert!(
            sessions
                .end(&issued, vec![("deep".to_owned(), deep)])
                .is_err()
        );
        assert_eq!(sessions.owners().len(), 1);
        assert!(matches!(sessions.end(&issued, Vec::new()), Ok(Some(_))));
    }

    /// Requirement: a session's interface signal goes to its holder alone
    /// and names the session first (a session's lifetime,
    /// `atomos_portal_interface::session`). Technique: state transition
    /// (live, ended). Oracle: specification -- Location's
    /// `LocationUpdated(o session_handle, a{sv} location)`.
    #[test]
    fn a_session_s_signal_goes_to_its_holder_alone_while_it_lives() {
        let mut sessions = Sessions::new();
        let path = sessions
            .open(caller(":1.7", App::Host), &token("a"), "a")
            .expect("opened");
        let interface = atomos_namespace::name!("Test", "Followed");
        let signal = sessions
            .tell(&path, (interface, "Moved"), vec![Value::Uint32(3)])
            .expect("a signal")
            .expect("it lives");
        assert_eq!(
            signal.path().map(ToString::to_string).as_deref(),
            Some(desktop::PATH)
        );
        assert_eq!(
            signal.destination().map(ToString::to_string).as_deref(),
            Some(":1.7")
        );
        assert_eq!(
            Told::read(&signal).map(|told| (told.session.to_string(), told.arguments)),
            Ok((path.to_string(), vec![Value::Uint32(3)]))
        );
        assert!(sessions.end(&path, Vec::new()).expect("ended").is_some());
        assert!(
            sessions
                .tell(&path, (interface, "Moved"), Vec::new())
                .expect("nothing to make")
                .is_none()
        );
    }
}
