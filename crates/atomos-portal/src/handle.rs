// SPDX-License-Identifier: Apache-2.0

//! A handle: the object the portal makes for one caller's request or
//! session, what [`crate::request`] and [`crate::session`] share -- its
//! path, the token the caller names it by, whose it is, and its end when
//! its caller leaves the bus.
//!
//! **The path** (the XDG Desktop Portal specification, `Request` and
//! `Session`) is the protocol's, written once for the portal and its
//! client in `atomos_portal_interface::handle`: `<root>/<caller>/<token>`,
//! the token the caller named in its options (`handle_token`,
//! `session_handle_token`), read here ([`token`]), one that breaks a
//! token's grammar refused as an argument that does not fit. Where a caller
//! names none, the portal issues one, `t<n>` (`HandleToken::numbered`),
//! counted for that caller alone -- no caller learns from its tokens how
//! many others asked --: never a live path, nor a token issued to that
//! caller before. A token the caller named itself and ended may be issued
//! later; its object is gone, and nothing of it follows.
//!
//! **Whose.** A handle is its caller's alone: the connection that made it,
//! and the app that connection was told as ([`Caller`]). Every other
//! connection finds no object at its path -- the same answer as for a path
//! nothing lives at, so that no app learns whether another has a request
//! open --, and a signal of the handle's goes to its caller's unique name
//! alone, a signal with a destination, which the bus hands no other
//! connection (atomos's broker lets nobody eavesdrop). A caller's path names
//! its own unique name, which the bus gives and no client chooses, and no
//! two names make one element: a unique name with an underscore, which a
//! bus may give and atomos's broker and `dbus-daemon` never do, is refused
//! rather than read as another's dot. The owner is compared whole besides.
//!
//! **How many.** A caller holds at most [`LIVE`] of each, as every resource
//! a client asks for has a limit nobody has to switch on (CONTRIBUTING
//! §12); one more is refused as limits exceeded.
//!
//! **The end.** When the caller's connection leaves the bus, the bus says
//! so (`NameOwnerChanged`, its new owner empty): the portal follows that
//! ([`follow`], by the rule [`owner::departures`]), and [`Objects::departed`]
//! ends every handle of the connection, on the bus's word alone
//! ([`owner::left`]).
//! Where messages were let go while it waited for an answer, the departure
//! may be among them: [`Objects::resync`] asks the bus about each owner of
//! a live handle and ends those gone.
//!
//! **One of each, by construction.** The requests and the sessions are
//! made only as the two halves of one [`Objects`], over one type of value
//! each that every asking portal's value is a case of: the program holds
//! one, and every asking portal opens its handles there. Two registries
//! would issue one caller two `t1`s, take one token twice and give it
//! twice its limit; with one, two portals' handles of one caller are told
//! apart by their paths, and an equal token is refused as live.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::message::{self, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::owner;
use atomos_dbus::specified::{ACCESS_DENIED, INVALID_ARGS, LIMITS_EXCEEDED, UNKNOWN_OBJECT};
use atomos_dbus::value::{Array, Value};
use atomos_namespace::ReverseDomainName;
use atomos_portal_interface::desktop::{EXISTS, FAILED};
use atomos_portal_interface::handle::{self, HandleToken, Kind};

use crate::call::{Call, absent};
use crate::caller::Caller;
use crate::request::Requests;
use crate::session::Sessions;

/// How many requests, and how many sessions, one caller holds at most.
/// A portal's request lives while a person answers it, a session while a
/// capture or a location runs: a toolkit holds a handful.
pub const LIVE: usize = 64;

atomos_error::error! {
    /// Why a handle was not made, or is not the caller's.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The token, the caller's name or the path they make breaks the
        /// protocol's grammar (`atomos_portal_interface::handle`).
        #[error("the token or the caller's name breaks the protocol's grammar")]
        Handle(#[from] handle::Error),
        /// The option is no string.
        #[error("the option {key} is of the type {found}, not a string")]
        Kind {
            /// The option's key.
            key: String,
            /// Its value's type.
            found: String,
        },
        /// The path the caller's token makes is that of a live handle.
        #[error("{0} is live already")]
        Live(String),
        /// The caller holds [`LIVE`] handles of the kind already.
        #[error("{0} holds {LIVE} already")]
        Limit(String),
        /// The caller holds no handle at the path.
        #[error("the caller holds nothing at {0}")]
        Unheld(String),
    }
}

impl Error {
    /// The name of the D-Bus error a call that failed so is refused with.
    #[must_use]
    pub const fn refusal(&self) -> ReverseDomainName {
        match self {
            Self::Handle(
                handle::Error::Empty | handle::Error::Long { .. } | handle::Error::Character(_),
            )
            | Self::Kind { .. } => INVALID_ARGS,
            Self::Handle(_) => FAILED,
            Self::Live(_) => EXISTS,
            Self::Limit(_) => LIMITS_EXCEEDED,
            Self::Unheld(_) => ACCESS_DENIED,
        }
    }
}

/// The token of the option `key` of `options`, an `a{sv}`: none where the
/// caller named none.
///
/// # Errors
///
/// [`Error::Kind`] where its value is no string in a variant, and
/// `HandleToken::read`'s.
pub fn token(options: &Array, key: &str) -> Result<Option<HandleToken>, Error> {
    let Some(value) = options.entry(key) else {
        return Ok(None);
    };
    match value.variant() {
        Some(Value::String(text)) => Ok(Some(HandleToken::read(text)?)),
        _ => Err(Error::Kind {
            key: key.to_owned(),
            found: value.variant().unwrap_or(value).type_of().to_string(),
        }),
    }
}

/// Asks the bus on `connection`, within `within`, for every connection's
/// departure ([`owner::departures`]): what [`Objects::departed`] reads.
///
/// # Errors
///
/// What failed on the connection.
pub fn follow(connection: &mut Connection, within: Duration) -> Result<(), connection::Error> {
    let rule = owner::departures().map_err(connection::Error::from)?;
    connection.add_match(&rule, within)
}

/// The names of `names` that no connection holds now, as the bus says:
/// the owners of live handles whose departure the portal may have missed,
/// where messages were let go while it waited for an answer.
fn vanished(
    connection: &mut Connection,
    names: BTreeSet<String>,
    within: Duration,
) -> Result<Vec<String>, connection::Error> {
    let mut gone = Vec::new();
    for name in names {
        if connection.name_owner(&name, within)?.is_none() {
            gone.push(name);
        }
    }
    Ok(gone)
}

/// What a call of a handle's object is answered: the reply, and the
/// handle's own value where the call ended it.
#[derive(Debug)]
pub struct Answered<T> {
    /// The method return or the error, to the caller.
    pub reply: Message,
    /// The ended handle's value: the portal ends what it waited for.
    pub ended: Option<T>,
}

impl<T> Answered<T> {
    /// The reply to `call` holding `body`, ending nothing.
    pub(crate) fn returned(call: &Message, body: Vec<Value>) -> Result<Self, message::Error> {
        Ok(Self {
            reply: Message::method_return(call).and_then(|reply| reply.with_body(body))?,
            ended: None,
        })
    }

    /// The refusal of `call` as the error `name`, saying `text`.
    pub(crate) fn refused(
        call: &Message,
        name: ReverseDomainName,
        text: &str,
    ) -> Result<Self, message::Error> {
        Ok(Self {
            reply: Message::error(call, name, text)?,
            ended: None,
        })
    }

    /// The refusal of a call of a handle's object that is not the
    /// caller's: as if nothing lived at `path`.
    pub(crate) fn absent(call: &Message, path: &str) -> Result<Self, message::Error> {
        Self::refused(call, UNKNOWN_OBJECT, &absent(path))
    }

    /// The same answer, its ended value made a `U` by `made`.
    fn ending<U>(self, made: impl FnOnce(T) -> U) -> Answered<U> {
        Answered {
            reply: self.reply,
            ended: self.ended.map(made),
        }
    }
}

/// What ended with a request or a session its caller closed, or that ended
/// with its caller: the asking portal's value of it, to end what it waited
/// for or served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended<P, S> {
    /// A request's value.
    Request(P),
    /// A session's value.
    Session(S),
}

/// The portal's request and session objects: the one registry of each,
/// over the value `P` an asking portal waits on a request with and the
/// value `S` it serves a session with -- each a case per asking portal.
/// The only way either registry is made, so that every asking portal of a
/// program opens its handles in the one the program holds.
#[derive(Debug)]
pub struct Objects<P, S> {
    requests: Requests<P>,
    sessions: Sessions<S>,
}

impl<P, S> Default for Objects<P, S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P, S> Objects<P, S> {
    /// No requests and no sessions.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            requests: Requests::new(),
            sessions: Sessions::new(),
        }
    }

    /// The requests, where an asking portal opens one and responds.
    pub const fn requests(&mut self) -> &mut Requests<P> {
        &mut self.requests
    }

    /// The sessions, where an asking portal opens one, uses and ends it.
    pub const fn sessions(&mut self) -> &mut Sessions<S> {
        &mut self.sessions
    }

    /// Every request and session ended whose caller left the bus, where
    /// `message` is the bus's word of it ([`owner::left`]): their values,
    /// the requests' first. None for any other message.
    pub fn departed(&mut self, message: &Message) -> Vec<Ended<P, S>> {
        owner::left(message).map_or_else(Vec::new, |name| self.depart(name.as_ref()))
    }

    /// Every request and session ended whose caller the bus on
    /// `connection` says is gone, asked within `within` about each owner:
    /// where messages were let go while the portal waited for an answer, a
    /// departure may have been among them.
    ///
    /// # Errors
    ///
    /// What failed on the connection; what was ended before stays ended.
    pub fn resync(
        &mut self,
        connection: &mut Connection,
        within: Duration,
    ) -> Result<Vec<Ended<P, S>>, connection::Error> {
        let mut owners = self.requests.owners();
        owners.extend(self.sessions.owners());
        Ok(vanished(connection, owners, within)?
            .into_iter()
            .flat_map(|name| self.depart(&name))
            .collect())
    }

    /// The answer to `message`, read as `call`, where it is a call of a
    /// request's or a session's object: none for the portal's own object
    /// and for a refusal, which the portal answers.
    ///
    /// # Errors
    ///
    /// Where the answer makes no message: `message` is no method call.
    pub fn answer(
        &mut self,
        message: &Message,
        call: &Call,
    ) -> Result<Option<Answered<Ended<P, S>>>, message::Error> {
        Ok(Some(match call {
            Call::Request(path, method) => self
                .requests
                .answer(message, path, *method)?
                .ending(Ended::Request),
            Call::Session(path, method) => self
                .sessions
                .answer(message, path, method.clone())?
                .ending(Ended::Session),
            Call::Portal(_) | Call::Refused(..) => return Ok(None),
        }))
    }

    /// Every request and session of the connection `name` ended.
    fn depart(&mut self, name: &str) -> Vec<Ended<P, S>> {
        let requests = self.requests.depart(name).into_iter().map(Ended::Request);
        let sessions = self.sessions.depart(name).into_iter().map(Ended::Session);
        requests.chain(sessions).collect()
    }
}

/// The live handles of one kind: by path, each with its caller and the
/// portal's own value for it.
#[derive(Debug)]
pub(crate) struct Handles<T> {
    /// The kind, whose root the handles lie below.
    kind: Kind,
    /// The live handles.
    live: BTreeMap<String, Held<T>>,
    /// How many tokens each connection was issued, where it named none:
    /// counted until it leaves the bus.
    issued: BTreeMap<String, u64>,
}

/// A live handle: its caller, and the portal's value.
#[derive(Debug)]
struct Held<T> {
    owner: Caller,
    value: T,
}

impl<T> Handles<T> {
    /// No handles of `kind`.
    pub(crate) const fn new(kind: Kind) -> Self {
        Self {
            kind,
            live: BTreeMap::new(),
            issued: BTreeMap::new(),
        }
    }

    /// A handle of `owner`'s holding `value`, at the path `token` makes --
    /// one the portal issues where it is none --, live before this returns
    /// its path.
    ///
    /// # Errors
    ///
    /// [`Error::Handle`] for an owner's name that makes no path,
    /// [`Error::Limit`] where it holds [`LIVE`] already, and
    /// [`Error::Live`] where its token's path is live.
    pub(crate) fn open(
        &mut self,
        owner: Caller,
        token: Option<HandleToken>,
        value: T,
    ) -> Result<ObjectPath, Error> {
        handle::element(&owner.name)?;
        if self.owned_by(&owner.name).count() >= LIVE {
            return Err(Error::Limit(owner.name));
        }
        let path = if let Some(token) = token {
            handle::path(self.kind, &owner.name, &token)?
        } else {
            let issued = self.issued.entry(owner.name.clone()).or_default();
            loop {
                *issued += 1;
                let path = handle::path(self.kind, &owner.name, &HandleToken::numbered(*issued))?;
                if !self.live.contains_key(&*path) {
                    break path;
                }
            }
        };
        if self.live.contains_key(&*path) {
            return Err(Error::Live(path.to_string()));
        }
        self.live.insert(path.to_string(), Held { owner, value });
        Ok(path)
    }

    /// The paths of the handles the connection `name` holds.
    fn owned_by<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a String> {
        self.live
            .iter()
            .filter(move |(_, held)| held.owner.name == name)
            .map(|(path, _)| path)
    }

    /// The caller of the handle at `path`, where it lives.
    pub(crate) fn owner(&self, path: &str) -> Option<&Caller> {
        self.live.get(path).map(|held| &held.owner)
    }

    /// Whether the handle at `path` lives and is the connection `name`'s.
    pub(crate) fn is_held_by(&self, path: &str, name: &str) -> bool {
        self.owner(path).is_some_and(|owner| owner.name == name)
    }

    /// The value of the handle at `path`, where it lives and is `caller`'s:
    /// the same connection, told as the same app.
    pub(crate) fn held(&mut self, path: &str, caller: &Caller) -> Option<&mut T> {
        self.live
            .get_mut(path)
            .filter(|held| held.owner == *caller)
            .map(|held| &mut held.value)
    }

    /// The handle at `path` ended: its caller and its value, where it
    /// lived.
    pub(crate) fn remove(&mut self, path: &str) -> Option<(Caller, T)> {
        self.live.remove(path).map(|held| (held.owner, held.value))
    }

    /// Every handle of the connection `name` ended, and its count of
    /// tokens issued forgotten -- the bus never gives its name again --:
    /// their values, in the order of their paths.
    pub(crate) fn depart(&mut self, name: &str) -> Vec<T> {
        self.issued.remove(name);
        self.live
            .extract_if(.., |_, held| held.owner.name == name)
            .map(|(_, held)| held.value)
            .collect()
    }

    /// The unique names of the connections that hold a handle, or were
    /// issued a token: what is kept for each until it leaves the bus.
    pub(crate) fn owners(&self) -> BTreeSet<String> {
        self.live
            .values()
            .map(|held| held.owner.name.clone())
            .chain(self.issued.keys().cloned())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use atomos_dbus::message::Message;
    use atomos_dbus::specified::{self, ACCESS_DENIED, BUS_PATH, INVALID_ARGS, LIMITS_EXCEEDED};
    use atomos_dbus::value::{Array, Value};
    use atomos_portal_interface::desktop::{EXISTS, FAILED};
    use atomos_portal_interface::handle::{self, HandleToken, Kind};

    use super::{Error, Handles, LIVE, token};
    use crate::caller::{App, Caller};

    /// The bus's name, as a sender's is said.
    const BUS: &str = specified::BUS.word();

    /// The root the tests' handles lie below.
    const ROOT: &str = "/org/freedesktop/portal/desktop/request";

    /// The host's caller on the connection `name`.
    fn host(name: &str) -> Caller {
        Caller {
            name: name.to_owned(),
            app: App::Host,
        }
    }

    /// Options of `entries`, each value in its variant.
    fn options(entries: Vec<(&str, Value)>) -> Array {
        Array::variant_dictionary(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value)),
        )
    }

    /// `message` as it comes from the bus, from `sender`.
    fn from(sender: &str, message: Message) -> Message {
        let message = message.with_sender(sender).expect("a sender");
        Message::read(&message.encode(NonZeroU32::MIN).expect("encoded")).expect("read")
    }

    /// The bus's `NameOwnerChanged` of `name`, from `old` to `new`.
    fn owner_changed(name: &str, old: &str, new: &str) -> Message {
        Message::signal(BUS_PATH, specified::BUS, "NameOwnerChanged")
            .and_then(|signal| signal.with_body(vec![name.into(), old.into(), new.into()]))
            .expect("a signal")
    }

    mod tokens {
        use super::{Array, Error, HandleToken, Value, handle, options, token};

        /// Verifies: REQ-PERM-175. Technique: partition (no token, the
        /// option's token, another option's, one of another type, one that
        /// breaks the grammar, options that are no `a{sv}`). Oracle:
        /// specification -- `handle_token`, a string in a variant.
        #[test]
        fn a_token_is_read_from_its_option_and_one_of_another_type_refused() {
            assert_eq!(token(&options(Vec::new()), "handle_token"), Ok(None));
            assert_eq!(
                token(
                    &options(vec![("handle_token", "gtk1".into())]),
                    "handle_token"
                ),
                Ok(Some(HandleToken::read("gtk1").expect("a token")))
            );
            // Another option's token is not this one's.
            assert_eq!(
                token(
                    &options(vec![("session_handle_token", "s1".into())]),
                    "handle_token"
                ),
                Ok(None)
            );
            assert_eq!(
                token(
                    &options(vec![("handle_token", Value::Uint32(1))]),
                    "handle_token"
                ),
                Err(Error::Kind {
                    key: "handle_token".to_owned(),
                    found: "u".to_owned()
                })
            );
            assert_eq!(
                token(&options(vec![("handle_token", "".into())]), "handle_token"),
                Err(Error::Handle(handle::Error::Empty))
            );
            // A string outside a variant: the options are no `a{sv}`.
            let strings =
                Array::string_dictionary([("handle_token".to_owned(), "gtk1".to_owned())]);
            assert_eq!(
                token(&strings, "handle_token"),
                Err(Error::Kind {
                    key: "handle_token".to_owned(),
                    found: "s".to_owned()
                })
            );
        }
    }

    /// Verifies: REQ-PERM-175, REQ-PERM-180. Technique: decision table
    /// (each cause and its error). Oracle: specification -- the D-Bus
    /// specification's errors and the portal's `Exists`.
    #[test]
    fn each_refusal_is_answered_by_the_error_its_cause_names() {
        for (error, name) in [
            (Error::Handle(handle::Error::Empty), INVALID_ARGS),
            (
                Error::Handle(handle::Error::Long { length: 256 }),
                INVALID_ARGS,
            ),
            (Error::Handle(handle::Error::Character('-')), INVALID_ARGS),
            (
                Error::Kind {
                    key: "k".to_owned(),
                    found: "u".to_owned(),
                },
                INVALID_ARGS,
            ),
            (
                Error::Handle(handle::Error::Unnamed(":".to_owned())),
                FAILED,
            ),
            (Error::Live("/p".to_owned()), EXISTS),
            (Error::Limit(":1.7".to_owned()), LIMITS_EXCEEDED),
            (Error::Unheld("/p".to_owned()), ACCESS_DENIED),
            (
                Error::Handle(handle::Error::Path(
                    atomos_dbus::names::ObjectPath::read("").expect_err("no path"),
                )),
                FAILED,
            ),
        ] {
            assert_eq!(error.refusal(), name, "{}", atomos_error::said(&error));
        }
    }

    /// Verifies: REQ-PERM-174, REQ-PERM-175. Technique: state transition
    /// (opened, a live path asked again), partition (another caller, a
    /// well-known name). Oracle: specification -- `<root>/<caller>/<token>`.
    #[test]
    fn a_handle_lives_at_the_path_its_caller_s_token_makes_and_a_live_path_is_refused() {
        let mut handles = Handles::new(Kind::Request);
        let token = |text: &str| Some(HandleToken::read(text).expect("a token"));
        let path = handles
            .open(host(":1.7"), token("gtk1"), "first")
            .expect("opened");
        assert_eq!(&*path, "/org/freedesktop/portal/desktop/request/1_7/gtk1");
        assert!(handles.is_held_by(&path, ":1.7"));
        assert_eq!(
            handles.open(host(":1.7"), token("gtk1"), "second"),
            Err(Error::Live(path.to_string()))
        );
        // Another caller's same token is another path.
        let other = handles
            .open(host(":1.8"), token("gtk1"), "other")
            .expect("opened");
        assert_eq!(&*other, "/org/freedesktop/portal/desktop/request/1_8/gtk1");
        assert_eq!(
            handles.open(host("org.x"), None, "named"),
            Err(Error::Handle(handle::Error::Unnamed("org.x".to_owned())))
        );
    }

    /// Verifies: REQ-PERM-174. Technique: state transition (named, issued,
    /// ended, issued again, departed). Oracle: specification -- `t<n>`,
    /// counted for its caller alone.
    #[test]
    fn a_caller_that_names_no_token_is_issued_its_own_next_never_live_nor_issued_to_it_before() {
        let mut handles = Handles::new(Kind::Request);
        let token = |text: &str| Some(HandleToken::read(text).expect("a token"));
        let path = |name: &str| format!("{ROOT}/1_7/{name}");
        // The caller names t1 and t3 itself; t3 ends at once.
        handles.open(host(":1.7"), token("t1"), 0).expect("opened");
        handles.open(host(":1.7"), token("t3"), 9).expect("opened");
        assert_eq!(handles.remove(&path("t3")), Some((host(":1.7"), 9)));
        // Issued: past the live t1, then t2; ended, t2 is not issued again.
        let issued = handles.open(host(":1.7"), None, 1).expect("opened");
        assert_eq!(*issued, path("t2"));
        assert!(handles.remove(&issued).is_some());
        // t3 was named by the caller, never issued to it, and its object is
        // gone: it may be issued now.
        assert_eq!(
            *handles.open(host(":1.7"), None, 2).expect("opened"),
            path("t3")
        );
        assert_eq!(
            *handles.open(host(":1.7"), None, 3).expect("opened"),
            path("t4")
        );
        // Another caller's count is its own: nothing of the first's shows.
        assert_eq!(
            &*handles.open(host(":1.8"), None, 4).expect("opened"),
            "/org/freedesktop/portal/desktop/request/1_8/t1"
        );
        // Gone from the bus, the caller's count is forgotten with its
        // handles.
        assert_eq!(handles.depart(":1.7"), [0, 2, 3]);
        assert_eq!(handles.owners().into_iter().collect::<Vec<_>>(), [":1.8"]);
    }

    mod objects {
        use std::num::NonZeroU32;

        use atomos_dbus::message::Message;
        use atomos_dbus::value::Array;
        use atomos_portal_interface::desktop::EXISTS;
        use atomos_portal_interface::{request, session};

        use super::{BUS, from, host, owner_changed};
        use crate::call::{self, Call};
        use crate::handle::{Ended, Error, Objects};

        /// Two asking portals' values, as one program's one type of them.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Portal {
            Screenshot,
            Chooser,
        }

        /// Options naming `token` by `key`, or no token.
        fn named(key: &str, token: Option<&str>) -> Array {
            Array::variant_dictionary(token.map(|token| (key.to_owned(), token.into())))
        }

        /// The call of `member` on `path`, from `sender`, as it comes, read.
        fn asked(sender: &str, path: &str, member: &str) -> (Message, Call) {
            let call = Message::method_call(path, member)
                .and_then(|call| call.with_sender(sender))
                .expect("a call");
            let call =
                Message::read(&call.encode(NonZeroU32::MIN).expect("encoded")).expect("read back");
            let read = call::read(&call);
            (call, read)
        }

        /// Verifies: REQ-PERM-174, REQ-PERM-175. Technique: state transition
        /// (two portals' handles in one registry). Oracle: specification --
        /// `org.freedesktop.portal.Error.Exists`.
        #[test]
        fn two_portals_issue_one_caller_two_paths_and_refuse_its_token_twice() {
            let mut objects = Objects::<Portal, Portal>::new();
            let none = named(request::TOKEN, None);
            let first = objects
                .requests()
                .open(host(":1.7"), &none, Portal::Screenshot)
                .expect("opened");
            let second = objects
                .requests()
                .open(host(":1.7"), &none, Portal::Chooser)
                .expect("opened");
            assert_ne!(first, second);
            let gtk = named(request::TOKEN, Some("gtk1"));
            let taken = objects
                .requests()
                .open(host(":1.7"), &gtk, Portal::Screenshot)
                .expect("opened");
            let refused = objects.requests().open(host(":1.7"), &gtk, Portal::Chooser);
            assert_eq!(refused, Err(Error::Live(taken.to_string())));
            assert_eq!(refused.map_err(|error| error.refusal()), Err(EXISTS));
            // So the sessions.
            let none = named(session::TOKEN, None);
            let first = objects
                .sessions()
                .open(host(":1.7"), &none, Portal::Screenshot)
                .expect("opened");
            let second = objects
                .sessions()
                .open(host(":1.7"), &none, Portal::Chooser)
                .expect("opened");
            assert_ne!(first, second);
            let cast = named(session::TOKEN, Some("cast"));
            objects
                .sessions()
                .open(host(":1.7"), &cast, Portal::Screenshot)
                .expect("opened");
            assert!(matches!(
                objects
                    .sessions()
                    .open(host(":1.7"), &cast, Portal::Chooser),
                Err(Error::Live(_))
            ));
        }

        /// Verifies: REQ-PERM-179. Technique: fault injection (a forged
        /// departure), state transition. Oracle: specification --
        /// `NameOwnerChanged` from the bus alone.
        #[test]
        fn a_departure_ends_both_kinds_and_any_other_message_ends_nothing() {
            let mut objects = Objects::<&str, &str>::default();
            let none = named(request::TOKEN, None);
            objects
                .requests()
                .open(host(":1.7"), &none, "asked")
                .expect("opened");
            objects
                .sessions()
                .open(host(":1.7"), &none, "begun")
                .expect("opened");
            objects
                .requests()
                .open(host(":1.8"), &none, "kept")
                .expect("opened");
            assert_eq!(
                objects.departed(&from(":1.9", owner_changed(":1.7", ":1.7", ""))),
                []
            );
            assert_eq!(
                objects.departed(&from(BUS, owner_changed(":1.7", ":1.7", ""))),
                [Ended::Request("asked"), Ended::Session("begun")]
            );
            assert_eq!(
                objects.departed(&from(BUS, owner_changed(":1.7", ":1.7", ""))),
                []
            );
        }

        /// Verifies: REQ-PERM-173, REQ-PERM-178. Technique: partition (a
        /// request's, a session's, the portal's object, no object). Oracle:
        /// specification -- `Close` ends the object.
        #[test]
        fn a_call_of_a_handle_s_object_is_answered_and_one_of_the_portal_s_is_left_to_it() {
            let mut objects = Objects::<&str, &str>::new();
            let none = named(request::TOKEN, None);
            let request = objects
                .requests()
                .open(host(":1.7"), &none, "asked")
                .expect("opened");
            let session = objects
                .sessions()
                .open(host(":1.7"), &none, "begun")
                .expect("opened");
            for (path, ended) in [
                (request, Ended::Request("asked")),
                (session, Ended::Session("begun")),
            ] {
                let (message, read) = asked(":1.7", &path, "Close");
                let answered = objects
                    .answer(&message, &read)
                    .expect("answered")
                    .expect("a handle's call");
                assert!(answered.reply.error_name().is_none());
                assert_eq!(answered.ended, Some(ended));
            }
            for path in [atomos_portal_interface::desktop::PATH, "/elsewhere"] {
                let (message, read) = asked(":1.7", path, "Introspect");
                assert!(objects.answer(&message, &read).expect("read").is_none());
            }
        }
    }

    /// Verifies: REQ-PERM-180. Technique: boundary (64 and 65, one ended).
    /// Oracle: specification -- `LimitsExceeded`, counted per caller.
    #[test]
    fn a_caller_holds_at_most_its_limit_and_another_caller_is_not_counted() {
        let mut handles = Handles::new(Kind::Request);
        for _ in 0..LIVE {
            handles.open(host(":1.7"), None, ()).expect("opened");
        }
        assert_eq!(
            handles.open(host(":1.7"), None, ()),
            Err(Error::Limit(":1.7".to_owned()))
        );
        assert!(handles.open(host(":1.8"), None, ()).is_ok());
        // One ended, one more is opened.
        let path = format!("{ROOT}/1_7/t1");
        assert!(handles.remove(&path).is_some());
        assert!(handles.open(host(":1.7"), None, ()).is_ok());
    }

    /// Verifies: REQ-PERM-176. Technique: decision table (its connection and
    /// app, another connection, the same told as another app, no handle).
    /// Oracle: specification -- a handle is its caller's alone.
    #[test]
    fn a_handle_is_held_only_by_its_own_connection_told_as_its_own_app() {
        let mut handles = Handles::new(Kind::Request);
        let path = handles.open(host(":1.7"), None, 5).expect("opened");
        assert_eq!(handles.held(&path, &host(":1.7")), Some(&mut 5));
        assert!(!handles.is_held_by(&path, ":1.8"));
        assert_eq!(handles.held(&path, &host(":1.8")), None);
        let app = Caller {
            name: ":1.7".to_owned(),
            app: App::Confined("org.x".to_owned()),
        };
        assert_eq!(handles.held(&path, &app), None);
        assert!(!handles.is_held_by("/nothing", ":1.7"));
        assert_eq!(handles.held("/nothing", &host(":1.7")), None);
    }

    /// Verifies: REQ-PERM-179. Technique: state transition (two callers, one
    /// departed twice). Oracle: specification.
    #[test]
    fn a_departure_ends_every_handle_of_its_connection_and_no_other() {
        let mut handles = Handles::new(Kind::Request);
        for (name, value) in [(":1.7", 1), (":1.8", 2), (":1.7", 3)] {
            handles.open(host(name), None, value).expect("opened");
        }
        assert_eq!(
            handles.owners().into_iter().collect::<Vec<_>>(),
            [":1.7", ":1.8"]
        );
        assert_eq!(handles.depart(":1.7"), [1, 3]);
        assert_eq!(handles.depart(":1.7"), Vec::<i32>::new());
        assert_eq!(handles.owners().into_iter().collect::<Vec<_>>(), [":1.8"]);
        assert_eq!(
            handles.remove(&format!("{ROOT}/1_8/t1")),
            Some((host(":1.8"), 2))
        );
        assert_eq!(handles.remove(&format!("{ROOT}/1_8/t1")), None);
        // Its count of tokens issued is kept until it leaves the bus.
        assert_eq!(handles.owners().into_iter().collect::<Vec<_>>(), [":1.8"]);
        assert_eq!(handles.depart(":1.8"), Vec::<i32>::new());
        assert!(handles.owners().is_empty());
    }
}
