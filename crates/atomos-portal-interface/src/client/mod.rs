// SPDX-License-Identifier: Apache-2.0

//! The one portal client: how every atomos program on atomos's own user
//! interface library calls the desktop portal, over atomos-dbus's
//! connection driven by atomos's event loop (decisions 0150 and 0393), so
//! that no thread waits on the bus and no program writes a client of its
//! own (the coordinator's ruling C3 of 2026-12-26).
//!
//! **A request** ([`Portal::request`], [`Request`]) is followed before its
//! call is sent: the client makes the token, computes the path the portal
//! will make its object at ([`crate::handle`]), follows that path's
//! `Response`, and only then sends the call -- the specification's order,
//! in which an answer the portal sends however soon, even before its reply
//! to the call, is heard. The answer is handed to the call's callback
//! once: the response and its results, or why there is none -- the
//! portal refused the call, answered another path, said nothing within the
//! call's deadline, or left the bus. A request's handle dropped before its
//! answer takes it back: the portal is told `Close`, and the callback never
//! runs.
//!
//! **A session** ([`Portal::session`], [`Session`]) is followed the same
//! way before the call that creates it: its `Closed`, and the signals of
//! its interface that name it, which are handed to the session's holder
//! alone; dropped, it is closed.
//!
//! **Heard from the portal alone.** Any connection on a bus may send a
//! signal to any other, and a match rule that names the portal's
//! well-known name is matched by the bus alone, not by the connection that
//! reads what comes (GLib's CVE-2024-34397 was a client that believed a
//! signal by its path). So the client follows who owns the portal's name
//! ([`crate::desktop::NAME`]) and takes a signal only from that owner, and,
//! once the portal replied, from the connection that replied alone. When
//! the owner leaves the bus, every request and session it made ends,
//! told [`Error::Gone`]; the connection's own end is told to the program by
//! its dispatcher, whose every call ends with it.
//!
//! **Typed calls** of the interfaces the portal serves: the Settings
//! ([`Portal::read_all`], [`Portal::read_one`], [`Portal::follow_settings`])
//! and the Trash ([`Portal::trash_file`]). An interface the portal comes to
//! serve adds its typed calls here, with its server (04-portalprotocol's
//! item 2).
//!
//! The tokens are counted by the connection ([`Dispatcher::counted`]), not
//! by the client: several clients on one connection -- the app layer's and
//! the rights view's -- never name one token twice, and so never follow
//! each other's paths. A [`Portal`] may be cloned as well where several
//! parts of a program call the portal.

mod request;
mod session;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::rc::{Rc, Weak};
use std::time::Duration;

use atomos_dbus::connection;
use atomos_dbus::dispatch::{Dispatcher, Following, Pending, Refused, Signalled, Subscription};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::names::{BusName, ObjectPath};
use atomos_dbus::value::{Array, Value};
use atomos_event_loop::{LoopHandle, RegistrationToken, TimeoutAction, Timer};
use atomos_namespace::ReverseDomainName;

use crate::desktop::{NAME, PATH};
use crate::handle::{self, HandleToken, Kind as HandleKind};
use crate::results;
use crate::settings::{self, Changed, Namespaces};
use crate::trash::{self, Trashed};

pub use self::request::Request;
pub use self::session::{Event, Session};

atomos_error::error! {
    /// Why a call of the portal failed, or its answer could not be had.
    #[derive(Debug)]
    pub enum Error {
        /// The connection is to a peer without a bus, where no portal is.
        #[error("the connection is to a peer without a bus, where no portal is")]
        Peer,
        /// The bus gave the connection a name no handle's path holds.
        #[error("the connection's name makes no handle's path")]
        Handle(#[source] handle::Error),
        /// What was to be sent could not be: a name that breaks its grammar, or
        /// a connection that ended.
        #[error("the call could not be sent")]
        Sent(#[source] Refused),
        /// The loop refused the call's deadline.
        #[error("the loop refused the call's deadline")]
        Loop(#[source] atomos_event_loop::Error),
        /// The call failed: the portal refused it, no answer came within its
        /// deadline, or the connection ended.
        #[error("the portal's call failed")]
        Call(#[source] connection::Error),
        /// The portal's answer could not be read.
        #[error("the portal's answer could not be read")]
        Malformed(#[source] results::Error),
        /// The portal made its object at another path than the token makes:
        /// an answer sent to the path the client follows could not be told
        /// from another's.
        #[error("the portal answered {answered}, where the call's token makes {expected}")]
        Path {
            /// The path the token makes.
            expected: String,
            /// The path the portal answered.
            answered: String,
        },
        /// No answer came within the call's deadline.
        #[error("the portal did not answer within {0:?}")]
        TimedOut(Duration),
        /// The portal that made the object left the bus.
        #[error("the portal left the bus")]
        Gone,
        /// The bus would not send the portal's signals: the rule that follows
        /// them was refused.
        #[error("the bus refused to send the portal's signals")]
        Unheard(#[source] connection::Error),
    }
}

/// A call of a portal's method: its interface, its member, its arguments
/// before its options, and its options, which the client ends with the
/// token it names.
#[derive(Debug)]
pub struct Call {
    interface: ReverseDomainName,
    member: String,
    arguments: Vec<Value>,
    options: Vec<(String, Value)>,
    fds: Vec<OwnedFd>,
}

impl Call {
    /// The call of `member` of `interface`, with no argument but its
    /// options.
    #[must_use]
    pub fn new(interface: ReverseDomainName, member: &str) -> Self {
        Self {
            interface,
            member: member.to_owned(),
            arguments: Vec::new(),
            options: Vec::new(),
            fds: Vec::new(),
        }
    }

    /// The same call, `arguments` before its options.
    #[must_use]
    pub fn with_arguments(mut self, arguments: Vec<Value>) -> Self {
        self.arguments = arguments;
        self
    }

    /// The same call, its option `key` `value`. The option of the token of
    /// what the call makes -- `handle_token` for a request,
    /// `session_handle_token` for a session -- is the client's own: one
    /// given here is not sent.
    #[must_use]
    pub fn with_option(mut self, key: &str, value: Value) -> Self {
        self.options.push((key.to_owned(), value));
        self
    }

    /// The same call, carrying `fds`, which its arguments name by their
    /// indices (`h`).
    #[must_use]
    pub fn with_fds(mut self, fds: Vec<OwnedFd>) -> Self {
        self.fds = fds;
        self
    }

    /// The call as a message to the portal, its options naming `token` by
    /// the option of `kind`.
    fn message(self, kind: HandleKind, token: &HandleToken) -> Result<Message, Error> {
        // The client's token alone: the portal would make its object at
        // another's path.
        let mut options: Vec<(String, Value)> = self
            .options
            .into_iter()
            .filter(|(key, _)| key != kind.option())
            .collect();
        options.push((kind.option().to_owned(), Value::from(token.to_string())));
        let mut body = self.arguments;
        body.push(Value::Array(Array::variant_dictionary(options)));
        method(self.interface, &self.member, body).map(|message| message.with_fds(self.fds))
    }
}

/// The call of `member` of `interface` on the portal's object, holding
/// `body`.
fn method(interface: ReverseDomainName, member: &str, body: Vec<Value>) -> Result<Message, Error> {
    Message::method_call(PATH, member)
        .and_then(|call| call.with_interface(interface))
        .and_then(|call| call.with_destination(NAME.word()))
        .and_then(|call| call.with_body(body))
        .map_err(connection::Error::from)
        .map_err(Refused::Connection)
        .map_err(Error::Sent)
}

/// `then` run on what `weak` points to, where it still lives: what a
/// callback of the loop's does for a handle that may have been dropped.
fn living<T: ?Sized>(weak: &Weak<T>, then: impl FnOnce(&T)) {
    let () = weak.upgrade().map_or((), |living| then(&living));
}

/// What makes a timer of the loop: its deadline, and what it fires.
type Timing =
    Box<dyn Fn(Duration, Box<dyn FnOnce()>) -> Result<RegistrationToken, atomos_event_loop::Error>>;

/// What takes a timer out of the loop.
type Untiming = Box<dyn Fn(RegistrationToken)>;

/// A request or a session the portal made: what ends as the portal leaves
/// the bus.
trait Made {
    /// The portal's name now owned by `owner`, or by nobody: the object
    /// ends where another connection made it.
    fn owner_changed(&self, owner: Option<&BusName>);
}

/// What the client's handles share.
struct Shared {
    dispatcher: Dispatcher,
    /// The connection's unique name, which the handles' paths are made of.
    name: String,
    timer: Timing,
    untimed: Untiming,
    /// Who owns the portal's name, followed.
    following: RefCell<Option<Following>>,
    /// The requests and sessions made and not ended, by number.
    made: RefCell<BTreeMap<u64, Weak<dyn Made>>>,
    /// The number of the next one.
    next: Cell<u64>,
}

impl Shared {
    /// The next token of the connection's, whatever client asks it.
    fn token(&self) -> HandleToken {
        HandleToken::numbered(self.dispatcher.counted())
    }

    /// The path the portal makes the object of `kind` at, named `token`.
    fn path(&self, kind: HandleKind, token: &HandleToken) -> Result<ObjectPath, Error> {
        handle::path(kind, &self.name, token).map_err(Error::Handle)
    }

    /// Whether `message` comes from the portal: the owner of its name as
    /// the bus last said, and, where `portal` is, that connection.
    fn sent_by_portal(&self, message: &Message, portal: Option<&BusName>) -> bool {
        let owner = self.following.borrow().as_ref().and_then(Following::owner);
        let sender = message.sender();
        sender.is_some()
            && sender == owner.as_ref()
            && portal.is_none_or(|portal| sender == Some(portal))
    }

    /// `made` kept until it ends or the portal leaves: its number.
    fn keep(&self, made: Weak<dyn Made>) -> u64 {
        let number = self.next.get();
        self.next.set(number + 1);
        self.made.borrow_mut().insert(number, made);
        number
    }

    /// The object of `number` ended.
    fn forget(&self, number: u64) {
        self.made.borrow_mut().remove(&number);
    }

    /// The object at `path`, of `interface`, taken back by its `member`,
    /// `Close`: sent, no answer waited for.
    fn close(&self, path: &str, (interface, member): (ReverseDomainName, &str)) {
        // A connection that ended closes nothing: the portal ends the
        // object as the bus says it left.
        let _ = Message::method_call(path, member)
            .and_then(|call| call.with_interface(interface))
            .and_then(|call| call.with_destination(NAME.word()))
            .map(|closing| {
                self.dispatcher
                    .send(closing.with_flags(Flags::NO_REPLY_EXPECTED))
            });
    }

    /// `fired` after `within`, on the loop.
    fn after(
        &self,
        within: Duration,
        fired: Box<dyn FnOnce()>,
    ) -> Result<RegistrationToken, Error> {
        (self.timer)(within, fired).map_err(Error::Loop)
    }

    /// The timer `token` taken out of the loop.
    fn untime(&self, token: RegistrationToken) {
        (self.untimed)(token);
    }

    /// The signals of `member` of `interface` -- any, where either is none
    /// -- at `path` followed, those whose first argument is the path
    /// `argument` where it is, handed to `heard`.
    fn subscribe(
        &self,
        (interface, member): (Option<ReverseDomainName>, Option<&str>),
        path: &str,
        argument: Option<&str>,
        heard: impl FnMut(Signalled<'_>) + 'static,
    ) -> Result<Subscription, Error> {
        let mut rule = MatchRule::new().kind(Kind::Signal).path(path);
        if let Some(interface) = interface {
            rule = rule.and_then(|rule| rule.interface(interface.word()));
        }
        if let Some(member) = member {
            rule = rule.and_then(|rule| rule.member(member));
        }
        if let Some(argument) = argument {
            rule = rule.and_then(|rule| rule.argument_path(0, argument));
        }
        self.dispatcher
            .subscribe(
                rule.map_err(connection::Error::from)
                    .map_err(Refused::Connection)
                    .map_err(Error::Sent)?,
                heard,
            )
            .map_err(Error::Sent)
    }
}

/// The portal, called over one connection.
#[derive(Clone)]
pub struct Portal {
    shared: Rc<Shared>,
}

impl std::fmt::Debug for Portal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Portal")
            .field("name", &self.shared.name)
            .finish_non_exhaustive()
    }
}

impl Portal {
    /// The portal called over `dispatcher`'s connection, the deadlines of
    /// its requests timed on the loop of `handle`: who owns the portal's
    /// name followed from here on.
    ///
    /// # Errors
    ///
    /// [`Error::Peer`] for a connection to a peer without a bus, and
    /// [`Error::Sent`] where the owner could not be asked.
    pub fn new<Data: 'static>(
        dispatcher: &Dispatcher,
        handle: &LoopHandle<Data>,
    ) -> Result<Self, Error> {
        let name = dispatcher.unique_name().ok_or(Error::Peer)?.to_string();
        handle::element(&name).map_err(Error::Handle)?;
        let timers = handle.clone();
        let untimers = handle.clone();
        let shared = Rc::new(Shared {
            dispatcher: dispatcher.clone(),
            name,
            timer: Box::new(move |within, fired: Box<dyn FnOnce()>| {
                let mut fired = Some(fired);
                timers.insert_source(Timer::from_duration(within), move |_, _| {
                    let () = fired.take().map_or((), |fired| fired());
                    TimeoutAction::Drop
                })
            }),
            untimed: Box::new(move |token| {
                // A timer that fired is out of the loop already.
                let _ = untimers.remove(token);
            }),
            following: RefCell::new(None),
            made: RefCell::new(BTreeMap::new()),
            next: Cell::new(0),
        });
        let weak = Rc::downgrade(&shared);
        let following = dispatcher
            .follow(NAME.word(), move |heard| {
                // An owner that could not be asked is none: nothing is
                // believed the portal's until the bus says who it is.
                if let (Ok(owner), Some(shared)) = (heard, weak.upgrade()) {
                    owner_changed(&shared, owner);
                }
            })
            .map_err(Error::Sent)?;
        *shared.following.borrow_mut() = Some(following);
        Ok(Self { shared })
    }

    /// `call` sent, a request's method -- its options naming a token the
    /// client counts --, its `Response` followed first; `answered` handed
    /// the answer once, or why none came within `within`. The request is
    /// taken back as the handle that comes back is dropped before.
    ///
    /// # Errors
    ///
    /// Where the call could not be sent, or its deadline not timed:
    /// nothing is sent then, and `answered` never runs.
    pub fn request(
        &self,
        call: Call,
        within: Duration,
        answered: impl FnOnce(Result<crate::request::Responded, Error>) + 'static,
    ) -> Result<Request, Error> {
        request::asked(&self.shared, call, within, Box::new(answered))
    }

    /// `call` sent, a method that creates a session -- its options naming
    /// a token the client counts --, the session's `Closed` and its
    /// interface's signals followed first; `events` handed each, in order,
    /// until the session ends. The session is closed as the handle that
    /// comes back is dropped.
    ///
    /// # Errors
    ///
    /// Where the call could not be sent: nothing is sent then, and
    /// `events` never runs.
    pub fn session(
        &self,
        call: Call,
        within: Duration,
        events: impl FnMut(Event) + 'static,
    ) -> Result<Session, Error> {
        session::created(&self.shared, call, within, Box::new(events))
    }

    /// Every setting of the namespaces `namespaces` name -- each the whole
    /// name, or a prefix before a trailing `*`; none, every namespace --
    /// asked (`Settings.ReadAll`), the answer handed to `answered`.
    ///
    /// # Errors
    ///
    /// Where the call could not be sent: `answered` never runs then.
    pub fn read_all(
        &self,
        namespaces: &[&str],
        within: Duration,
        answered: impl FnOnce(Result<Namespaces, Error>) + 'static,
    ) -> Result<Pending, Error> {
        let patterns = namespaces.iter().map(|name| (*name).to_owned()).collect();
        let call = method(
            settings::INTERFACE,
            settings::READ_ALL,
            vec![Value::Array(Array::of_strings(patterns))],
        )?;
        self.call(call, within, move |answer| {
            answered(answer.and_then(|reply| Namespaces::read(&reply).map_err(Error::Malformed)));
        })
    }

    /// The setting `key` of `namespace` asked (`Settings.ReadOne`), the
    /// answer handed to `answered`: its value, or none where the portal
    /// serves no such setting.
    ///
    /// # Errors
    ///
    /// Where the call could not be sent: `answered` never runs then.
    pub fn read_one(
        &self,
        namespace: &str,
        key: &str,
        within: Duration,
        answered: impl FnOnce(Result<Option<Value>, Error>) + 'static,
    ) -> Result<Pending, Error> {
        let call = method(
            settings::INTERFACE,
            settings::READ_ONE,
            vec![namespace.into(), key.into()],
        )?;
        self.call(call, within, move |answer| {
            answered(match answer {
                Ok(reply) => settings::read_one(&reply)
                    .map(Some)
                    .map_err(Error::Malformed),
                Err(Error::Call(connection::Error::Refused { name, .. }))
                    if name == settings::NOT_FOUND.word() =>
                {
                    Ok(None)
                }
                Err(error) => Err(error),
            });
        })
    }

    /// Every setting the portal says changed (`Settings.SettingChanged`)
    /// handed to `heard`, in order, until the handle that comes back is
    /// dropped; where the bus refuses to send them, `heard` is told so,
    /// once.
    ///
    /// # Errors
    ///
    /// Where the rule could not be sent.
    pub fn follow_settings(
        &self,
        mut heard: impl FnMut(Result<Changed, Error>) + 'static,
    ) -> Result<Subscription, Error> {
        let shared = Rc::downgrade(&self.shared);
        self.shared.subscribe(
            (Some(settings::INTERFACE), Some(settings::CHANGED)),
            PATH,
            None,
            move |signalled| match signalled {
                Signalled::Signal(signal) => {
                    if shared
                        .upgrade()
                        .is_some_and(|shared| shared.sent_by_portal(signal, None))
                    {
                        heard(Changed::read(signal).map_err(Error::Malformed));
                    }
                }
                Signalled::Refused(error) => heard(Err(Error::Unheard(error))),
            },
        )
    }

    /// The file open at `file` moved to the person's trash
    /// (`Trash.TrashFile`), the answer handed to `answered`.
    ///
    /// # Errors
    ///
    /// Where the call could not be sent -- the connection passes no
    /// descriptors among it --: `answered` never runs then.
    pub fn trash_file(
        &self,
        file: OwnedFd,
        within: Duration,
        answered: impl FnOnce(Result<Trashed, Error>) + 'static,
    ) -> Result<Pending, Error> {
        let call = method(trash::INTERFACE, trash::TRASH_FILE, vec![Value::UnixFd(0)])?
            .with_fds(vec![file]);
        self.call(call, within, move |answer| {
            answered(answer.and_then(|reply| Trashed::read(&reply).map_err(Error::Malformed)));
        })
    }

    /// `call` sent, its answer handed to `answered`.
    fn call(
        &self,
        call: Message,
        within: Duration,
        answered: impl FnOnce(Result<Message, Error>) + 'static,
    ) -> Result<Pending, Error> {
        self.shared
            .dispatcher
            .call(call, within, move |answer| {
                answered(answer.map_err(Error::Call));
            })
            .map_err(Error::Sent)
    }
}

/// The portal's name now owned by `owner`: every request and session
/// another connection made ended, each told outside every borrow.
fn owner_changed(shared: &Shared, owner: Option<&BusName>) {
    let made: Vec<Rc<dyn Made>> = shared
        .made
        .borrow()
        .values()
        .filter_map(Weak::upgrade)
        .collect();
    for made in made {
        made.owner_changed(owner);
    }
}

#[cfg(test)]
mod tests {
    use atomos_dbus::value::Value;

    use super::Call;
    use crate::desktop::{NAME, PATH};
    use crate::handle::{HandleToken, Kind};
    use crate::{request, session, trash};

    /// Verifies: REQ-PERM-296. Technique: partition -- a request's call and
    /// a session's, each given a token's option of its own. Oracle:
    /// specification -- the options end the arguments, and the token they
    /// name is the client's alone, so the portal makes its object at the
    /// path the client follows.
    #[test]
    fn a_call_names_the_client_s_token_alone_after_its_arguments() {
        let token = HandleToken::numbered(7);
        for kind in [Kind::Request, Kind::Session] {
            let (file, _other) = std::io::pipe().expect("a pipe");
            let message = Call::new(trash::INTERFACE, "Ask")
                .with_arguments(vec!["label".into()])
                .with_option("kept", true.into())
                .with_option(request::TOKEN, "theirs".into())
                .with_option(session::TOKEN, "theirs".into())
                .with_fds(vec![file.into()])
                .message(kind, &token)
                .expect("a message");
            assert_eq!(
                message.path().map(ToString::to_string).as_deref(),
                Some(PATH)
            );
            assert_eq!(
                message.destination().map(ToString::to_string).as_deref(),
                Some(NAME.word())
            );
            assert_eq!(message.fds().len(), 1);
            let body = message.body().expect("a body");
            assert_eq!(body[0], Value::from("label"));
            let Value::Array(options) = &body[1] else {
                panic!("options, not {body:?}")
            };
            let keys: Vec<&str> = options
                .entries()
                .filter_map(|(key, _)| key.string())
                .collect();
            // The other kind's token is the caller's to name: a request
            // that makes a session names the session's.
            let other = match kind {
                Kind::Request => session::TOKEN,
                Kind::Session => request::TOKEN,
            };
            assert_eq!(keys, ["kept", other, kind.option()]);
            assert_eq!(
                options.entry(kind.option()),
                Some(&Value::Variant(Box::new(Value::from("t7"))))
            );
        }
    }
}
