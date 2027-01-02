// SPDX-License-Identifier: Apache-2.0

//! A connection driven by atomos's event loop, for a program whose thread
//! must never wait on the bus -- a user interface's above all (decision
//! 0393): calls whose answers come to a callback on the loop, signals
//! heard by the match rules a program subscribes, objects served from
//! their descriptions, a name's owner and a remote object's properties
//! followed -- each by a handle whose drop ends it, and none by a method
//! that waits.
//!
//! **Nothing here waits.** What a program sends is queued and written as
//! far as the socket takes it at once; the rest goes when the socket has
//! room, which the connection's source waits for
//! ([`crate::waiting::Source`], the one source a connection is). A call is
//! given how long its answer may take, which is no wait but its deadline:
//! a timer of the loop, at which the call's callback is told the call
//! timed out, as GDBus and sd-bus tell it. So no entry point has a timeout
//! that waits, and a thread that calls them is never held (R12.3).
//!
//! **Each answer once, and none after its handle is gone.** A call's
//! callback runs once: with the answer, the refusal, the end of its time,
//! or the end of the connection, whichever comes first. A call's handle
//! ([`Pending`]) that is dropped takes the call back: its callback never
//! runs, and its answer, where it still comes, is passed over -- what a
//! window that closed asked for reaches nothing of it. The same holds for a
//! subscription ([`Subscription`]), whose match rule is removed from the
//! bus, an object served ([`Registration`]), a name followed
//! ([`Following`]) and a property cache ([`Cache`]).
//!
//! **One way, two drivers.** The wire is the synchronous connection's own
//! ([`crate::connection`]): its framing, its reading, its answer to a call
//! of `org.freedesktop.DBus.Peer`, its judgement of whose an answer is; a
//! served object is answered by [`crate::served`], as a synchronous
//! program answers it; a name's owner is judged by
//! [`crate::owner::Followed`]. What differs is only who drives: the loop
//! here, the caller's own wait there.
//!
//! **In order.** What comes is handed on in the order it came, one message
//! at a time, the dispatcher not borrowed while a program's callback runs:
//! a callback may call, subscribe, serve or drop a handle. A turn hands on
//! at most [`TURN`] messages, so that a flood on one connection holds no
//! other source of the loop; the rest is handed on at the next turn, which
//! the loop takes without a wait.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::rc::{Rc, Weak};
use std::time::Duration;

use atomos_event_loop::{LoopHandle, PostAction, RegistrationToken, TimeoutAction, Timer};
use atomos_namespace::ReverseDomainName;

use crate::connection::{self, Connection, Error, LetGoCalls, Wire, answer_from, driver};
use crate::description::Object;
use crate::matching::MatchRule;
use crate::message::{Flags, Kind, Message};
use crate::names::BusName;
use crate::owner::{self, Followed, Heard};
use crate::peer_to_peer::PeerConnection;
use crate::served::{self, Implementation};
use crate::specified::{BUS, PROPERTIES};
use crate::value::Value;
use crate::waiting::{self, Watch, Watched};

/// The most messages one turn hands on.
pub const TURN: usize = 64;

/// What a subscription's signals are handed to.
type Hearing = Rc<RefCell<dyn FnMut(Signalled<'_>)>>;

/// What makes a timer of the loop: its deadline, and what it fires.
type Timing =
    Box<dyn Fn(Duration, Box<dyn FnOnce()>) -> Result<RegistrationToken, atomos_event_loop::Error>>;

/// What the end of a connection is told to.
type Ending = Box<dyn FnOnce(&Error)>;

/// An object served, with what answers it.
type Serving = (Rc<Object>, Rc<RefCell<dyn Implementation>>);

/// What a name's owner is told to.
type OwnerHeard = Box<dyn FnMut(Result<Option<&BusName>, &Error>)>;

/// What a property cache's changes are told to: its values and the names
/// that changed, or why they could not be read.
type Changing = Box<dyn FnMut(Result<(&BTreeMap<String, Value>, &[String]), &Error>)>;

/// What a subscription hears.
#[derive(Debug)]
pub enum Signalled<'a> {
    /// A signal its rule matches.
    Signal(&'a Message),
    /// The bus refused the rule, or the request for it failed -- it timed
    /// out, which takes the rule back from the bus, or the connection ended
    /// or was closed --: the subscription hears nothing from here on.
    Refused(Error),
}

/// The connection a dispatcher drives: to a bus, or to a peer without one.
#[derive(Debug)]
enum Endpoint {
    Bus(Connection),
    Peer(PeerConnection),
}

impl Endpoint {
    /// Its wire.
    const fn wire(&mut self) -> &mut Wire {
        match self {
            Self::Bus(connection) => connection.wire(),
            Self::Peer(peer) => peer.wire(),
        }
    }

    /// Whether a bus stands between: one that keeps match rules.
    const fn bus(&self) -> bool {
        matches!(self, Self::Bus(_))
    }
}

/// A call waiting for its answer.
struct Waiting {
    /// The unique name the call went to, where it named one.
    callee: Option<String>,
    /// What its answer is handed to.
    answered: Box<dyn FnOnce(Result<Message, Error>)>,
    /// Its deadline's timer.
    timer: Option<RegistrationToken>,
}

/// A subscription's rule and what hears it.
struct Subscribed {
    rule: MatchRule,
    heard: Hearing,
}

/// An object served at a path.
struct Served {
    object: Rc<Object>,
    implementation: Rc<RefCell<dyn Implementation>>,
}

/// What the dispatcher holds.
struct Inner {
    endpoint: Endpoint,
    /// The calls waiting for their answers, by serial.
    waiting: BTreeMap<NonZeroU32, Waiting>,
    /// The subscriptions, by number.
    subscriptions: BTreeMap<u64, Subscribed>,
    /// The objects served, by path.
    served: BTreeMap<String, Served>,
    /// The number of the next subscription.
    next: u64,
    /// The last number the connection counted ([`Dispatcher::counted`]).
    counted: u64,
    /// The loop's timers: a deadline, and what it fires.
    timer: Timing,
    /// A timer taken out of the loop.
    untimed: Box<dyn Fn(RegistrationToken)>,
    /// The source registered again, for a queue that began waiting for
    /// room outside the source's own turn.
    update: Option<Box<dyn Fn()>>,
    /// The source taken out of the loop, for a connection the program
    /// closes outside the source's own turn.
    remove: Option<Box<dyn Fn()>>,
    /// Whether the source's turn runs now: it registers itself again.
    turning: bool,
    /// What the end of the connection is told to, once.
    ended: Option<Ending>,
    /// Whether the connection ended.
    end: bool,
}

impl Inner {
    /// `message` queued to be sent: its serial.
    fn enqueued(&mut self, message: Message) -> Result<NonZeroU32, Refused> {
        if self.end {
            return Err(Refused::Ended);
        }
        Ok(self.endpoint.wire().enqueue(message)?)
    }
}

impl Watched for Inner {
    fn watch(&self) -> Watch<'_> {
        match &self.endpoint {
            Endpoint::Bus(connection) => connection.watch(),
            Endpoint::Peer(peer) => peer.watch(),
        }
    }
}

/// A connection driven by the loop: a handle of it, which may be cloned
/// and held by the program's callbacks; the connection lasts while the
/// loop holds its source.
#[derive(Clone)]
pub struct Dispatcher {
    inner: Rc<RefCell<Inner>>,
}

impl std::fmt::Debug for Dispatcher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Dispatcher").finish_non_exhaustive()
    }
}

atomos_error::error! {
    /// Why a dispatcher could not be made, or a request of it not sent.
    #[derive(Debug)]
    pub enum Refused {
        /// The connection could not be made a source of the loop.
        #[error("the connection could not be made a source of the loop")]
        Source(#[from] waiting::Error),
        /// The loop refused the source.
        #[error("the loop refused the connection's source")]
        Loop(#[from] atomos_event_loop::Error),
        /// The connection refused what was to be sent: a message that breaks
        /// the protocol, descriptors it does not pass, or a connection that
        /// ended.
        #[error("the connection refused what was to be sent")]
        Connection(#[from] Error),
        /// A path served already.
        #[error("an object is served at its path already")]
        Served,
        /// A path to serve at that breaks an object path's grammar.
        #[error("the path to serve at is no object path")]
        Path(#[source] crate::names::Error),
        /// The connection ended before: nothing is sent on it any more.
        #[error("the connection ended")]
        Ended,
    }
}

impl Dispatcher {
    /// `connection`, to a bus, driven by the loop of `handle`; `ended` told
    /// once why the connection ended, when it does -- the bus gone, or its
    /// stream broken --, after every call waiting was told.
    ///
    /// # Errors
    ///
    /// [`Refused::Source`] or [`Refused::Loop`] where the connection could
    /// not be made the loop's source.
    pub fn on_bus<Data: 'static>(
        connection: Connection,
        handle: &LoopHandle<Data>,
        ended: impl FnOnce(&Error) + 'static,
    ) -> Result<Self, Refused> {
        Self::new(Endpoint::Bus(connection), handle, Box::new(ended))
    }

    /// `peer`, a connection to a peer without a bus, driven as
    /// [`Dispatcher::on_bus`] drives one to a bus. A subscription is held
    /// to what the peer sends alone: there is no bus to ask.
    ///
    /// # Errors
    ///
    /// As [`Dispatcher::on_bus`].
    pub fn to_peer<Data: 'static>(
        peer: PeerConnection,
        handle: &LoopHandle<Data>,
        ended: impl FnOnce(&Error) + 'static,
    ) -> Result<Self, Refused> {
        Self::new(Endpoint::Peer(peer), handle, Box::new(ended))
    }

    /// `endpoint` driven by the loop of `handle`.
    fn new<Data: 'static>(
        mut endpoint: Endpoint,
        handle: &LoopHandle<Data>,
        ended: Ending,
    ) -> Result<Self, Refused> {
        endpoint.wire().on_the_loop();
        let timers = handle.clone();
        let untimers = handle.clone();
        let inner = Rc::new(RefCell::new(Inner {
            endpoint,
            waiting: BTreeMap::new(),
            subscriptions: BTreeMap::new(),
            served: BTreeMap::new(),
            next: 0,
            counted: 0,
            timer: Box::new(move |within, fired: Box<dyn FnOnce()>| {
                let mut fired = Some(fired);
                timers.insert_source(Timer::from_duration(within), move |_, _| {
                    if let Some(fired) = fired.take() {
                        fired();
                    }
                    TimeoutAction::Drop
                })
            }),
            untimed: Box::new(move |token| {
                // A timer that fired is out of the loop already.
                let _ = untimers.remove(token);
            }),
            update: None,
            remove: None,
            turning: false,
            ended: Some(ended),
            end: false,
        }));
        let source = waiting::Source::new(Rc::clone(&inner))?;
        let turned = Rc::downgrade(&inner);
        let token = handle.insert_source(source, move |(), _| turn(&turned))?;
        let updated = handle.clone();
        let removed = handle.clone();
        let mut borrowed = inner.borrow_mut();
        borrowed.update = Some(Box::new(move || {
            // Refused only where the loop ended, or the source left it: no
            // wait is left to change then.
            let _ = updated.update(token);
        }));
        borrowed.remove = Some(Box::new(move || {
            // Refused only where the source left the loop already.
            let _ = removed.remove(token);
        }));
        drop(borrowed);
        Ok(Self { inner })
    }

    /// The connection closed by the program: taken out of the loop, every
    /// call waiting told it closed ([`Error::Closed`]) -- `ended` is not
    /// told, the program ended it --, and every request after it refused.
    /// Its socket is closed as the last handle of it is dropped -- those
    /// a name followed and a property cache hold among them.
    pub fn close(&self) {
        let (ended, remove) = {
            let mut inner = self.inner.borrow_mut();
            if inner.end {
                return;
            }
            inner.end = true;
            // A turn running now takes its source out as it ends.
            let remove = if inner.turning {
                None
            } else {
                inner.remove.take()
            };
            (inner.ended.take(), remove)
        };
        // What the program's callback holds is let go with the dispatcher
        // not borrowed: a handle among it takes itself back.
        drop(ended);
        if let Some(remove) = remove {
            remove();
        }
        tell_waiting(&self.inner, || Error::Closed);
    }

    /// The calls the connection let go unanswered or refused since last
    /// asked ([`LetGoCalls`]): driven by the loop, only an answer of its
    /// own past [`QUEUED_BYTES`](crate::connection::QUEUED_BYTES) waiting
    /// to be sent is.
    #[must_use]
    pub fn let_go_calls(&self) -> LetGoCalls {
        self.inner.borrow_mut().endpoint.wire().let_go_calls()
    }

    /// Whether the connection ended -- why, the program was told as it
    /// did --: every request after it is refused.
    #[must_use]
    pub fn ended(&self) -> bool {
        self.inner.borrow().end
    }

    /// The unique name the bus gave the connection (`Hello`): none for a
    /// connection to a peer without a bus, which has no name. What a
    /// protocol builds an object path of the caller's from -- a portal's
    /// request and session objects -- before the connection sends the call
    /// that makes them.
    #[must_use]
    pub fn unique_name(&self) -> Option<BusName> {
        match &self.inner.borrow().endpoint {
            Endpoint::Bus(connection) => Some(connection.unique_name().clone()),
            Endpoint::Peer(_) => None,
        }
    }

    /// The next number of the connection's own count, from 1: unique on
    /// the connection, however many parts of a program ask it, as long as
    /// the connection lives -- what a protocol names the objects it makes of
    /// the connection's by, a portal's handle tokens among them, which two
    /// clients on one connection must never name twice.
    #[must_use]
    pub fn counted(&self) -> u64 {
        let mut inner = self.inner.borrow_mut();
        inner.counted += 1;
        inner.counted
    }

    /// `message` sent, queued behind what waits already, never waited for:
    /// its serial.
    ///
    /// # Errors
    ///
    /// [`Refused::Connection`] for a message the connection refuses.
    pub fn send(&self, message: Message) -> Result<NonZeroU32, Refused> {
        let serial = self.inner.borrow_mut().enqueued(message)?;
        self.flushed();
        Ok(serial)
    }

    /// `call` sent, its answer handed to `answered` on the loop once it
    /// comes -- an error answered as [`Error::Refused`] -- or, where none
    /// came within `within`, [`Error::TimedOut`], or where the connection
    /// ended first, why. Never waited for: the handle that comes back takes
    /// the call back as it is dropped, and `answered` never runs then. Who
    /// may answer is as for [`Connection::call`]: a unique name's own
    /// connection or the bus, and the bus alone for its own methods.
    ///
    /// # Errors
    ///
    /// [`Refused::Connection`] for a call the connection refuses; nothing
    /// is sent then, and `answered` never runs.
    pub fn call(
        &self,
        call: Message,
        within: Duration,
        answered: impl FnOnce(Result<Message, Error>) + 'static,
    ) -> Result<Pending, Refused> {
        let callee = call
            .destination()
            .filter(|destination| destination.is_unique() || **destination == BUS.word())
            .map(ToString::to_string);
        let serial = {
            let mut inner = self.inner.borrow_mut();
            if inner.end {
                return Err(Refused::Ended);
            }
            // The deadline first, so that no call is sent without one; the
            // serial it fires for is the call's, once the call is queued.
            let slot = Rc::new(std::cell::Cell::new(None));
            let firing = Rc::clone(&slot);
            let weak = Rc::downgrade(&self.inner);
            let timer = (inner.timer)(
                within,
                Box::new(move || {
                    if let Some(serial) = firing.get()
                        && let Some(waiting) = taken(&weak, serial)
                    {
                        (waiting.answered)(Err(Error::TimedOut(within)));
                    }
                }),
            )?;
            let serial = match inner.enqueued(call) {
                Ok(serial) => serial,
                Err(refused) => {
                    (inner.untimed)(timer);
                    return Err(refused);
                }
            };
            slot.set(Some(serial));
            inner.waiting.insert(
                serial,
                Waiting {
                    callee,
                    answered: Box::new(answered),
                    timer: Some(timer),
                },
            );
            serial
        };
        self.flushed();
        Ok(Pending {
            serial: Some(serial),
            dispatcher: Rc::downgrade(&self.inner),
        })
    }

    /// The signals `rule` matches handed to `heard`, in the order they come:
    /// the bus asked to send them (`AddMatch`), and told to stop
    /// (`RemoveMatch`) as the handle that comes back is dropped. Where the
    /// bus refuses the rule, `heard` is told so, once.
    ///
    /// # Errors
    ///
    /// [`Refused::Connection`] where the request could not be sent.
    pub fn subscribe(
        &self,
        rule: MatchRule,
        heard: impl FnMut(Signalled<'_>) + 'static,
    ) -> Result<Subscription, Refused> {
        let heard: Hearing = Rc::new(RefCell::new(heard));
        let text = rule.to_string();
        let (number, bus) = {
            let mut inner = self.inner.borrow_mut();
            let number = inner.next;
            inner.next += 1;
            inner.subscriptions.insert(
                number,
                Subscribed {
                    rule: rule.clone(),
                    heard: Rc::clone(&heard),
                },
            );
            (number, inner.endpoint.bus())
        };
        let subscription = Subscription {
            number,
            rule,
            dispatcher: Rc::downgrade(&self.inner),
        };
        if bus {
            let added = driver("AddMatch", vec![text.as_str().into()])?;
            let weak = Rc::downgrade(&self.inner);
            self.call(added, connection::REPLY_TIMEOUT, move |answer| {
                let Err(error) = answer else { return };
                let Some(inner) = weak.upgrade() else { return };
                // Held to nothing from here on, where it is still held.
                let held = inner.borrow_mut().subscriptions.remove(&number);
                if held.is_none() {
                    return;
                }
                drop(held);
                // A rule whose answer did not come in time may be the bus's
                // still: taken back, unanswered.
                if matches!(error, Error::TimedOut(_))
                    && let Ok(removed) = driver("RemoveMatch", vec![text.into()])
                {
                    let dispatcher = Dispatcher { inner };
                    let _ = dispatcher.send(removed.with_flags(Flags::NO_REPLY_EXPECTED));
                }
                // Not told where it hears now: it hears nothing more.
                if let Ok(mut heard) = heard.try_borrow_mut() {
                    heard(Signalled::Refused(error));
                }
            })?
            .detach();
        }
        Ok(subscription)
    }

    /// `object` served at `path` by `implementation`: its calls answered on
    /// the loop ([`served::answer`]), until the handle that comes back is
    /// dropped. A call to a path nothing is served at is refused as to no
    /// object, or, where objects are served below it, its `Introspect`
    /// answered with their names.
    ///
    /// # Errors
    ///
    /// [`Refused::Path`] for a path that breaks an object path's grammar,
    /// and [`Refused::Served`] where an object is served at `path` already.
    pub fn serve(
        &self,
        path: &str,
        object: Rc<Object>,
        implementation: Rc<RefCell<dyn Implementation>>,
    ) -> Result<Registration, Refused> {
        crate::names::ObjectPath::read(path).map_err(Refused::Path)?;
        let mut inner = self.inner.borrow_mut();
        if inner.served.contains_key(path) {
            return Err(Refused::Served);
        }
        inner.served.insert(
            path.to_owned(),
            Served {
                object,
                implementation,
            },
        );
        Ok(Registration {
            path: path.to_owned(),
            dispatcher: Rc::downgrade(&self.inner),
        })
    }

    /// The owner of the well-known name `name` followed: the bus asked to
    /// send its changes, then who owns it; `heard` told who owns it once
    /// the bus answered -- `None` for nobody --, again at each change, and
    /// why, where the bus could not be asked. The bus sends its answer
    /// after every change before it and before every change after it, and
    /// the loop hands them on in that order: the answer says what came
    /// before it, and each change after it is followed ([`Followed`]).
    ///
    /// # Errors
    ///
    /// [`Refused::Connection`] for a name that is no bus name, or a request
    /// that could not be sent.
    pub fn follow(
        &self,
        name: &str,
        heard: impl FnMut(Result<Option<&BusName>, &Error>) + 'static,
    ) -> Result<Following, Refused> {
        let rule = owner::rule(name).map_err(Error::Rule)?;
        let state = Rc::new(RefCell::new(Owner {
            followed: Followed::unasked(name).map_err(Error::Rule)?,
            answered: false,
            told: false,
            heard: Some(Box::new(heard)),
        }));
        let hearing = Rc::clone(&state);
        let subscription = self.subscribe(rule, move |signalled| {
            let Signalled::Signal(message) = signalled else {
                return;
            };
            let change = {
                let mut owner = hearing.borrow_mut();
                // Before the answer, the answer says it.
                if owner.answered {
                    owner.followed.heard(message)
                } else {
                    Heard::Other
                }
            };
            if let Heard::Owner(now) = change {
                tell(&hearing, Ok(now.as_ref()));
            }
        })?;
        let mut following = Following {
            state,
            _subscription: subscription,
            asked: None,
            dispatcher: self.clone(),
        };
        following.ask_again()?;
        Ok(following)
    }

    /// The properties of `interface` of the object at `path` of
    /// `destination` followed: read whole (`GetAll`), then each
    /// `PropertiesChanged` its owner sends applied in order, a property it
    /// invalidates read again (`Get`); `changed` handed the cache's values
    /// and the names of what changed, after each change is in the cache, or
    /// why a property could not be read -- `GetAll` or `Get` refused, past
    /// its time, or the connection's end --: a cache whose `GetAll` failed
    /// stays unloaded, and is made anew where the program wants it.
    /// Only the connection that answered `GetAll` is believed: a program
    /// that follows the owner of `destination` makes a cache anew where it
    /// changes ([`Dispatcher::follow`]).
    ///
    /// # Errors
    ///
    /// [`Refused::Connection`] for names that break their grammars, or a
    /// request that could not be sent.
    pub fn cache(
        &self,
        destination: &str,
        path: &str,
        interface: ReverseDomainName,
        changed: impl FnMut(Result<(&BTreeMap<String, Value>, &[String]), &Error>) + 'static,
    ) -> Result<Cache, Refused> {
        let rule = MatchRule::new()
            .kind(Kind::Signal)
            .interface(PROPERTIES.word())
            .and_then(|rule| rule.member(served::PROPERTIES_CHANGED))
            .and_then(|rule| rule.path(path))
            .and_then(|rule| rule.argument(0, interface.word()))
            .map_err(Error::Rule)?;
        let get_all = Message::method_call(path, "GetAll")
            .and_then(|call| call.with_interface(PROPERTIES))
            .and_then(|call| call.with_destination(destination))
            .and_then(|call| call.with_body(vec![interface.word().into()]))
            .map_err(Error::Message)?;
        let shared = Rc::new(Shared {
            state: RefCell::new(Cached {
                values: BTreeMap::new(),
                owner: None,
                loaded: false,
                changed: Some(Box::new(changed)),
                asked: BTreeMap::new(),
                next: 0,
            }),
            destination: destination.to_owned(),
            path: path.to_owned(),
            interface,
            dispatcher: self.clone(),
        });
        let hearing = Rc::downgrade(&shared);
        let subscription = self.subscribe(rule, move |signalled| {
            if let (Signalled::Signal(message), Some(shared)) = (signalled, hearing.upgrade()) {
                shared.heard(message);
            }
        })?;
        let loading = Rc::downgrade(&shared);
        let loaded = self.call(get_all, connection::REPLY_TIMEOUT, move |answer| {
            let Some(shared) = loading.upgrade() else {
                return;
            };
            let asked = shared.state.borrow_mut().asked.remove(&u64::MAX);
            drop(asked);
            match answer {
                Ok(answer) => shared.loaded(&answer),
                Err(error) => shared.failed(&error),
            }
        })?;
        shared.state.borrow_mut().asked.insert(u64::MAX, loaded);
        Ok(Cache {
            shared,
            _subscription: subscription,
        })
    }

    /// What waits to be sent written as far as the socket takes it now,
    /// and the source made to wait for room where something is left -- by
    /// the source's own turn where it runs now.
    fn flushed(&self) {
        let update = {
            let mut inner = self.inner.borrow_mut();
            let wire = inner.endpoint.wire();
            let before = wire.sending();
            // A failure is the next turn's to read and end on.
            let _ = wire.flush(connection::Deadline::now());
            let after = inner.endpoint.wire().sending();
            !inner.turning && (before || after)
        };
        if update {
            let inner = self.inner.borrow();
            if let Some(update) = &inner.update {
                update();
            }
        }
    }
}

/// The call of `serial` of the dispatcher `weak`, taken from those
/// waiting, its timer taken out of the loop: `None` where it is answered,
/// taken back, or the dispatcher gone.
fn taken(weak: &Weak<RefCell<Inner>>, serial: NonZeroU32) -> Option<Waiting> {
    let inner = weak.upgrade()?;
    let mut inner = inner.try_borrow_mut().ok()?;
    let waiting = inner.waiting.remove(&serial)?;
    if let Some(timer) = waiting.timer {
        (inner.untimed)(timer);
    }
    Some(waiting)
}

/// What one message is to the program, decided with the dispatcher
/// borrowed and carried out without.
enum Handed {
    /// A call's answer, to its callback.
    Answer(
        Box<dyn FnOnce(Result<Message, Error>)>,
        Result<Message, Error>,
    ),
    /// A signal, to the subscriptions whose rules match it.
    Signal(Message, Vec<(u64, Hearing)>),
    /// A call, to the object served at its path, the paths below it named.
    Call(Message, Option<Serving>, Vec<String>),
    /// Nothing for the program.
    Nothing,
}

/// One turn of the dispatcher `weak`'s source: what is queued sent as far
/// as the socket takes it, and up to [`TURN`] messages handed on, each in
/// its order; where the connection ended, every call waiting told, then
/// the program, and the source taken out of the loop.
fn turn(weak: &Weak<RefCell<Inner>>) -> PostAction {
    let Some(inner) = weak.upgrade() else {
        return PostAction::Remove;
    };
    match inner.try_borrow_mut() {
        Ok(mut borrowed) => borrowed.turning = true,
        // Asked again before the next wait.
        Err(_) => return PostAction::Continue,
    }
    let mut ended = None;
    for _ in 0..TURN {
        let mut borrowed = inner.borrow_mut();
        if borrowed.end {
            break;
        }
        let wire = borrowed.endpoint.wire();
        let received = wire
            .flush(connection::Deadline::now())
            .and_then(|_| wire.receive(Duration::ZERO));
        let message = match received {
            Ok(Some(message)) => message,
            Ok(None) => break,
            Err(error) => {
                ended = Some(error);
                break;
            }
        };
        let handed = handed(&mut borrowed, message);
        drop(borrowed);
        hand(&inner, handed);
    }
    let mut borrowed = inner.borrow_mut();
    borrowed.turning = false;
    let Some(error) = ended else {
        // Closed by the program during the turn, or not.
        return if borrowed.end {
            PostAction::Remove
        } else {
            PostAction::Continue
        };
    };
    borrowed.end = true;
    let told = borrowed.ended.take();
    drop(borrowed);
    tell_waiting(&inner, || ended_as(&error));
    if let Some(told) = told {
        told(&error);
    }
    PostAction::Remove
}

/// Every call still waiting on the dispatcher `inner` told `error`, one at
/// a time, each taken out before it is told: a handle an earlier callback
/// drops takes its call back, and it is told nothing.
fn tell_waiting(inner: &Rc<RefCell<Inner>>, error: impl Fn() -> Error) {
    loop {
        let waiting = {
            let mut borrowed = inner.borrow_mut();
            let Some((_, waiting)) = borrowed.waiting.pop_first() else {
                return;
            };
            if let Some(timer) = waiting.timer {
                (borrowed.untimed)(timer);
            }
            waiting
        };
        (waiting.answered)(Err(error()));
    }
}

/// The error a call still waiting is told where the connection ended with
/// `error`: the end itself, or that the stream is used no more.
const fn ended_as(error: &Error) -> Error {
    match error {
        Error::Closed => Error::Closed,
        Error::Cut => Error::Cut,
        _ => Error::Broken,
    }
}

/// What `message` is to the program, decided with the dispatcher `inner`
/// borrowed: an answer taken from the calls waiting -- where it is the
/// callee's or the bus's --, a signal with the subscriptions that hear it,
/// a call with the object at its path and the paths below.
fn handed(inner: &mut Inner, message: Message) -> Handed {
    match message.kind() {
        Kind::MethodReturn | Kind::Error => {
            let Some(serial) = message.reply_serial() else {
                return Handed::Nothing;
            };
            let Some(callee) = inner
                .waiting
                .get(&serial)
                .map(|waiting| waiting.callee.clone())
            else {
                // Answered, taken back, or past its time already.
                return Handed::Nothing;
            };
            let Some(outcome) = answer_from(message, callee.as_deref()) else {
                return Handed::Nothing;
            };
            let Some(waiting) = inner.waiting.remove(&serial) else {
                return Handed::Nothing;
            };
            if let Some(timer) = waiting.timer {
                (inner.untimed)(timer);
            }
            Handed::Answer(waiting.answered, outcome)
        }
        Kind::Signal => {
            let heard = inner
                .subscriptions
                .iter()
                .filter(|(_, subscribed)| subscribed.rule.matches(&message))
                .map(|(number, subscribed)| (*number, Rc::clone(&subscribed.heard)))
                .collect();
            Handed::Signal(message, heard)
        }
        Kind::MethodCall => {
            let path = message.path().map_or("/", AsRef::as_ref).to_owned();
            let served = inner
                .served
                .get(&path)
                .map(|served| (Rc::clone(&served.object), Rc::clone(&served.implementation)));
            let children = children(inner.served.keys(), &path);
            Handed::Call(message, served, children)
        }
    }
}

/// The names of the paths among `paths` one element below `path`, or of
/// the elements below it that lead to them, each once, in order.
fn children<'a>(paths: impl Iterator<Item = &'a String>, path: &str) -> Vec<String> {
    let prefix = if path == "/" {
        "/".to_owned()
    } else {
        format!("{path}/")
    };
    let mut names: Vec<String> = Vec::new();
    for below in paths.filter_map(|served| served.strip_prefix(prefix.as_str())) {
        let name = below.split('/').next().unwrap_or(below);
        if !name.is_empty() && names.last().is_none_or(|last| last != name) {
            names.push(name.to_owned());
        }
    }
    names
}

/// `handed` carried out, the dispatcher `inner` not borrowed: an answer
/// handed to its call's callback, a signal to its subscriptions, a call
/// answered by its object and the answer and any signal sent.
fn hand(inner: &Rc<RefCell<Inner>>, handed: Handed) {
    match handed {
        Handed::Answer(answered, outcome) => answered(outcome),
        Handed::Signal(message, heard) => {
            for (number, heard) in heard {
                // One an earlier subscription's callback dropped hears no
                // more; one that hears while it hears is not told twice at
                // once.
                let held = inner
                    .try_borrow()
                    .is_ok_and(|inner| inner.subscriptions.contains_key(&number));
                if held && let Ok(mut heard) = heard.try_borrow_mut() {
                    heard(Signalled::Signal(&message));
                }
            }
        }
        Handed::Call(call, served, children) => {
            let children: Vec<&str> = children.iter().map(String::as_str).collect();
            let answered = match served {
                Some((object, implementation)) => match implementation.try_borrow_mut() {
                    Ok(mut implementation) => {
                        served::answer(&object, &children, &call, &mut *implementation)
                            .map(|answered| [answered.reply, answered.signal])
                            .map_err(drop)
                    }
                    // Its program holds it: it cannot answer now.
                    Err(_) => Err(()),
                },
                None => served::answer_unserved(&children, &call)
                    .map(|reply| [reply, None])
                    .map_err(drop),
            };
            let sent = answered.unwrap_or_else(|()| {
                // The object could not answer: its caller is told so, never
                // left without an answer.
                let expected = !call.flags().contains(Flags::NO_REPLY_EXPECTED);
                let failed = Message::error(
                    &call,
                    crate::specified::FAILED,
                    "the object could not make its answer",
                );
                [failed.ok().filter(|_| expected), None]
            });
            let dispatcher = Dispatcher {
                inner: Rc::clone(inner),
            };
            for message in sent.into_iter().flatten() {
                // What cannot be sent ends the connection, which the turn
                // reads next.
                let _ = dispatcher.send(message);
            }
        }
        Handed::Nothing => {}
    }
}

/// A call's handle: the call is taken back as it is dropped, and its
/// callback never runs then.
#[derive(Debug)]
#[must_use = "the call is taken back as its handle is dropped"]
pub struct Pending {
    serial: Option<NonZeroU32>,
    dispatcher: Weak<RefCell<Inner>>,
}

impl Pending {
    /// The call left to run its course, its callback told whatever comes:
    /// for a call whose answer the program wants whatever it does
    /// meanwhile.
    pub fn detach(mut self) {
        self.serial = None;
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(serial) = self.serial {
            drop(taken(&self.dispatcher, serial));
        }
    }
}

/// A subscription's handle: the bus is told to stop sending what its rule
/// matches as it is dropped, and nothing more is heard.
#[derive(Debug)]
#[must_use = "the subscription ends as its handle is dropped"]
pub struct Subscription {
    number: u64,
    rule: MatchRule,
    dispatcher: Weak<RefCell<Inner>>,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let Some(inner) = self.dispatcher.upgrade() else {
            return;
        };
        let (removed, bus) = {
            let Ok(mut borrowed) = inner.try_borrow_mut() else {
                return;
            };
            let removed = borrowed.subscriptions.remove(&self.number);
            (removed, borrowed.endpoint.bus() && !borrowed.end)
        };
        // What its callback holds is let go with the dispatcher not
        // borrowed: a handle among it takes itself back.
        drop(removed);
        if bus && let Ok(removed) = driver("RemoveMatch", vec![self.rule.to_string().into()]) {
            // No answer is waited for: the rule is the bus's to forget.
            let _ = Dispatcher { inner }.send(removed.with_flags(Flags::NO_REPLY_EXPECTED));
        }
    }
}

/// An object's handle: it is served no more as the handle is dropped.
#[derive(Debug)]
#[must_use = "the object is served no more as its handle is dropped"]
pub struct Registration {
    path: String,
    dispatcher: Weak<RefCell<Inner>>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let Some(inner) = self.dispatcher.upgrade() else {
            return;
        };
        let removed = inner
            .try_borrow_mut()
            .ok()
            .and_then(|mut borrowed| borrowed.served.remove(&self.path));
        // Its implementation let go with the dispatcher not borrowed: a
        // handle it holds takes itself back.
        drop(removed);
    }
}

/// What a name's follower holds.
struct Owner {
    followed: Followed,
    /// Whether the bus answered who owns it.
    answered: bool,
    /// Whether the program was told an answer yet.
    told: bool,
    /// What it tells, while it is not telling.
    heard: Option<OwnerHeard>,
}

/// `said` told to the follower `state`'s program, the follower not
/// borrowed while it is.
fn tell(state: &Rc<RefCell<Owner>>, said: Result<Option<&BusName>, &Error>) {
    let Some(mut heard) = state.borrow_mut().heard.take() else {
        return;
    };
    heard(said);
    state.borrow_mut().heard = Some(heard);
}

/// A name followed ([`Dispatcher::follow`]): it is followed no more as the
/// handle is dropped.
#[must_use = "the name is followed no more as its handle is dropped"]
pub struct Following {
    state: Rc<RefCell<Owner>>,
    _subscription: Subscription,
    asked: Option<Pending>,
    dispatcher: Dispatcher,
}

impl std::fmt::Debug for Following {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Following")
            .field("name", &self.name())
            .field("owner", &self.owner())
            .finish_non_exhaustive()
    }
}

impl Following {
    /// The name followed.
    #[must_use]
    pub fn name(&self) -> BusName {
        self.state.borrow().followed.name().clone()
    }

    /// Who owns the name now, as the bus last said: `None` where nobody
    /// does, or the bus has not answered yet. The one a program calls, and
    /// whose messages alone it heeds as the name's: the loop hands on each
    /// message after every change before it.
    #[must_use]
    pub fn owner(&self) -> Option<BusName> {
        self.state.borrow().followed.owner().cloned()
    }

    /// Who owns the name asked of the bus again: where the program has
    /// reason to doubt it -- an answer that could not be had. The changes
    /// before the new answer are the answer's to say.
    ///
    /// # Errors
    ///
    /// [`Refused::Connection`] where the question could not be sent.
    pub fn ask_again(&mut self) -> Result<(), Refused> {
        let name = self.name();
        let asked = driver("GetNameOwner", vec![name.as_ref().into()])?;
        let state = Rc::clone(&self.state);
        self.state.borrow_mut().answered = false;
        let pending = self
            .dispatcher
            .call(asked, connection::REPLY_TIMEOUT, move |answer| {
                let owner = match answer {
                    Ok(answer) => Ok(answer
                        .body()
                        .ok()
                        .and_then(|body| {
                            body.first().and_then(Value::string).map(ToOwned::to_owned)
                        })
                        .and_then(|owner| BusName::read(&owner).ok())
                        .filter(BusName::is_unique)),
                    Err(Error::Refused { name, .. })
                        if name == crate::specified::NAME_HAS_NO_OWNER.word() =>
                    {
                        Ok(None)
                    }
                    Err(error) => Err(error),
                };
                let (change, first) = {
                    let mut owner_state = state.borrow_mut();
                    let first = !std::mem::replace(&mut owner_state.told, true);
                    owner_state.answered = true;
                    let change = owner
                        .as_ref()
                        .map(|owner| owner_state.followed.answered(owner.clone()));
                    (change, first)
                };
                match (change, &owner) {
                    (Ok(Heard::Owner(now)), _) => tell(&state, Ok(now.as_ref())),
                    // The first answer is told whatever it says.
                    (Ok(_), Ok(now)) if first => tell(&state, Ok(now.as_ref())),
                    (_, Err(error)) => tell(&state, Err(error)),
                    _ => {}
                }
            })?;
        self.asked = Some(pending);
        Ok(())
    }
}

/// What a property cache holds.
struct Cached {
    values: BTreeMap<String, Value>,
    /// The unique name that answered `GetAll`: the one believed.
    owner: Option<String>,
    /// Whether `GetAll` was answered.
    loaded: bool,
    /// What a change is told to, while it is not telling.
    changed: Option<Changing>,
    /// The questions waiting for their answers, by number.
    asked: BTreeMap<u64, Pending>,
    /// The number of the next question.
    next: u64,
}

/// What a property cache and its callbacks share.
struct Shared {
    state: RefCell<Cached>,
    destination: String,
    path: String,
    interface: ReverseDomainName,
    dispatcher: Dispatcher,
}

impl Shared {
    /// `GetAll`'s `answer` taken as the properties' values, and told.
    fn loaded(&self, answer: &Message) {
        let values: BTreeMap<String, Value> = match answer.body() {
            Ok([Value::Array(properties)]) => entries(properties),
            _ => BTreeMap::new(),
        };
        let names: Vec<String> = values.keys().cloned().collect();
        {
            let mut state = self.state.borrow_mut();
            state.values = values;
            state.owner = answer.sender().map(ToString::to_string);
            state.loaded = true;
        }
        self.told(&names);
    }

    /// `message`, a `PropertiesChanged` of the interface at the path,
    /// applied where it is the owner's: the changed values taken, the
    /// invalidated ones read again.
    fn heard(self: &Rc<Self>, message: &Message) {
        let believed = {
            let state = self.state.borrow();
            state.loaded && state.owner.as_deref() == message.sender().map(AsRef::as_ref)
        };
        if !believed {
            return;
        }
        let Ok(
            [
                Value::String(_),
                Value::Array(changed),
                Value::Array(invalidated),
            ],
        ) = message.body()
        else {
            return;
        };
        let changed = entries(changed);
        let invalidated: Vec<String> = invalidated
            .items()
            .iter()
            .filter_map(|name| name.string().map(ToOwned::to_owned))
            .collect();
        let mut names: Vec<String> = changed.keys().cloned().collect();
        {
            let mut state = self.state.borrow_mut();
            state.values.extend(changed);
            for name in &invalidated {
                state.values.remove(name);
            }
        }
        names.extend(invalidated.iter().cloned());
        self.told(&names);
        for name in invalidated {
            self.read_again(name);
        }
    }

    /// The property `name` read again (`Get`), and told once it is.
    fn read_again(self: &Rc<Self>, name: String) {
        let get = Message::method_call(&self.path, "Get")
            .and_then(|call| call.with_interface(PROPERTIES))
            .and_then(|call| call.with_destination(&self.destination))
            .and_then(|call| {
                call.with_body(vec![self.interface.word().into(), name.as_str().into()])
            });
        // Of the names the cache was made with, and one the owner sent.
        let Ok(get) = get else {
            return;
        };
        let number = {
            let mut state = self.state.borrow_mut();
            state.next += 1;
            state.next
        };
        let weak = Rc::downgrade(self);
        let pending = self
            .dispatcher
            .call(get, connection::REPLY_TIMEOUT, move |answer| {
                let Some(shared) = weak.upgrade() else {
                    return;
                };
                let asked = shared.state.borrow_mut().asked.remove(&number);
                drop(asked);
                let answer = match answer {
                    Ok(answer) => answer,
                    Err(error) => return shared.failed(&error),
                };
                let value = answer
                    .body()
                    .ok()
                    .and_then(|body| body.first().and_then(Value::variant).cloned());
                // An answer of another shape leaves the property unknown, as
                // the owner's word that it changed did.
                if let Some(value) = value {
                    shared.state.borrow_mut().values.insert(name.clone(), value);
                    shared.told(&[name]);
                }
            });
        // A question that cannot be sent leaves the property unknown; the
        // connection's end says why.
        if let Ok(pending) = pending {
            self.state.borrow_mut().asked.insert(number, pending);
        }
    }

    /// `names` told to the program with the values now, the cache not
    /// borrowed while it is: its callback may drop or close what it likes.
    fn told(&self, names: &[String]) {
        let values = self.state.borrow().values.clone();
        self.tell(Ok((&values, names)));
    }

    /// Why a property could not be read, told to the program.
    fn failed(&self, error: &Error) {
        self.tell(Err(error));
    }

    /// `said` told to the program's callback, taken out while it runs.
    fn tell(&self, said: Result<(&BTreeMap<String, Value>, &[String]), &Error>) {
        let Some(mut changed) = self.state.borrow_mut().changed.take() else {
            return;
        };
        changed(said);
        self.state.borrow_mut().changed = Some(changed);
    }
}

/// The entries of `properties`, an `a{sv}`, each out of its variant.
fn entries(properties: &crate::value::Array) -> BTreeMap<String, Value> {
    properties
        .entries()
        .filter_map(|(name, value)| Some((name.string()?.to_owned(), value.variant()?.clone())))
        .collect()
}

/// A remote object's properties, followed ([`Dispatcher::cache`]): they are
/// followed no more as the cache is dropped.
#[must_use = "the properties are followed no more as the cache is dropped"]
pub struct Cache {
    shared: Rc<Shared>,
    _subscription: Subscription,
}

impl std::fmt::Debug for Cache {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Cache")
            .field("values", &self.shared.state.borrow().values)
            .finish_non_exhaustive()
    }
}

impl Cache {
    /// Whether `GetAll` was answered: before, the cache holds nothing.
    #[must_use]
    pub fn loaded(&self) -> bool {
        self.shared.state.borrow().loaded
    }

    /// The value of the property `name`, where the cache holds it.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Value> {
        self.shared.state.borrow().values.get(name).cloned()
    }

    /// Every value the cache holds, by name.
    #[must_use]
    pub fn values(&self) -> BTreeMap<String, Value> {
        self.shared.state.borrow().values.clone()
    }
}

#[cfg(test)]
mod tests {
    //! The connection driven by atomos's event loop, on a bus of the test's
    //! own: calls answered to their callbacks once, and never after their
    //! handles are dropped; deadlines; signals by subscriptions; objects
    //! served from their descriptions; a name's owner and a remote object's
    //! properties followed; the end of the bus told to every call waiting.
    //! Each test waits by the loop itself, for as long as an answer may
    //! take. Here, beside the module, since a test target gated on the
    //! `event-loop` feature is run by no stage.

    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::num::NonZeroU32;
    use std::rc::Rc;
    use std::time::{Duration, Instant};

    use atomos_event_loop::{EventLoop, LoopHandle};
    use atomos_namespace::{ReverseDomainName, name, reverse_domain_path};
    use atomos_testkit::bus::{Bus, Scripted};
    use atomos_testkit::timeout::Timeout;

    use super::{Dispatcher, Pending, Refused, Signalled, Subscription};
    use crate::connection::{Connection, Error, LetGoCalls, driver};
    use crate::description::{Access, Argument, Interface, Method, Object, Property, Signal};
    use crate::matching::MatchRule;
    use crate::message::{Kind, Message};
    use crate::names::BusName;
    use crate::served::{self, Implementation, Outcome};
    use crate::specified::{BUS, INTROSPECTABLE, PEER, PROPERTIES, UNKNOWN_OBJECT};
    use crate::value::Value;

    /// How long every answer on a bus is waited for.
    const PATIENCE: Duration = Timeout::Answer.duration();

    /// A connection to `bus`, of this crate's own types (the test kit's bus
    /// links the crate as a crate of its own).
    fn connected(bus: &Bus) -> Connection {
        Connection::open(bus.address(), PATIENCE)
            .unwrap_or_else(|error| panic!("a connection: {}", atomos_error::said(&error)))
    }

    /// The served object's interface and its name on the bus.
    const TEST: ReverseDomainName = name!("Test", "Dispatched");

    /// The object's path.
    const PATH: &str = reverse_domain_path!("Test", "Dispatched");

    /// The interface served.
    const SERVED: Interface = Interface::new(
        TEST,
        &[
            Method::new(
                "Echo",
                &[Argument::new("said", "s")],
                &[Argument::new("said", "s")],
            ),
            Method::new("Never", &[], &[]),
        ],
        &[Signal::new("Told", &[Argument::new("what", "s")])],
        &[Property::new("Count", "u", Access::ReadWrite)],
    );

    /// The object served: it echoes, never answers `Never`, and keeps its
    /// count, counting the calls it was made.
    #[derive(Default)]
    struct Echoing {
        count: u32,
        calls: usize,
    }

    impl Implementation for Echoing {
        fn call(
            &mut self,
            _: &'static Interface,
            method: &'static Method,
            call: &Message,
        ) -> Outcome {
            self.calls += 1;
            match method.name() {
                "Echo" => Outcome::Returned(call.body().expect("its body").to_vec()),
                _ => Outcome::Later,
            }
        }

        fn property(&self, _: &'static Interface, _: &'static Property) -> Value {
            Value::Uint32(self.count)
        }

        fn set(
            &mut self,
            _: &'static Interface,
            _: &'static Property,
            value: Value,
        ) -> Result<(), served::Failure> {
            self.count = value.uint32().unwrap_or_default();
            Ok(())
        }
    }

    /// A loop whose data the tests do not use.
    fn event_loop() -> EventLoop<()> {
        EventLoop::new().expect("a loop")
    }

    /// `connection` driven by `handle`'s loop, its end recorded in `ended`.
    fn dispatched(
        connection: Connection,
        handle: &LoopHandle<()>,
        ended: &Rc<RefCell<Option<String>>>,
    ) -> Dispatcher {
        let ended = Rc::clone(ended);
        Dispatcher::on_bus(connection, handle, move |why| {
            *ended.borrow_mut() = Some(why.to_string());
        })
        .expect("dispatched")
    }

    /// The loop turned until `holds`, within an answer's time: whether it
    /// came.
    fn until(event_loop: &mut EventLoop<()>, holds: impl Fn() -> bool) -> bool {
        let deadline = Instant::now() + PATIENCE;
        while !holds() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            event_loop.dispatch(Some(left), &mut ()).expect("a turn");
        }
        true
    }

    /// A connection to `bus` that owns the test's name.
    fn owning(bus: &Bus) -> Connection {
        let mut connection = connected(bus);
        assert_eq!(
            connection
                .request_name(TEST, 4, PATIENCE)
                .expect("the name"),
            1
        );
        connection
    }

    /// A call of `member` of the served object, with `body`.
    fn served_call(member: &str, body: Vec<Value>) -> Message {
        Message::method_call(PATH, member)
            .and_then(|call| call.with_interface(TEST))
            .and_then(|call| call.with_destination(TEST.word()))
            .and_then(|call| call.with_body(body))
            .expect("a call")
    }

    /// The served object's description.
    fn object() -> Rc<Object> {
        Rc::new(Object::new(&[&SERVED]).expect("described"))
    }

    /// The text an answer carries first.
    fn text_of(answer: &Result<Message, Error>) -> String {
        answer.as_ref().expect("answered").body().expect("its body")[0]
            .string()
            .expect("a text")
            .to_owned()
    }

    /// What a callback was handed, kept.
    type Outcomes = Rc<RefCell<Vec<Result<Message, Error>>>>;

    /// A property cache's values after a change, and the names it changed.
    type Change = (BTreeMap<String, Value>, Vec<String>);

    /// A callback that keeps what it is handed in `outcomes`.
    fn kept(outcomes: &Outcomes) -> impl FnOnce(Result<Message, Error>) + 'static {
        let outcomes = Rc::clone(outcomes);
        move |outcome| outcomes.borrow_mut().push(outcome)
    }

    /// Verifies: REQ-BUS-165. Technique: state transition -- a call answered,
    /// one taken back, one past its deadline. Oracle: specification -- each
    /// answer reaches its callback once, and none after its handle is gone.
    #[test]
    fn an_answer_reaches_its_call_s_callback_once_and_never_after_its_handle_is_gone() {
        let bus = Bus::start("dbus-dispatch");
        let mut event_loop = event_loop();
        let handle = event_loop.handle();
        let ended = Rc::default();
        let service = dispatched(owning(&bus), &handle, &ended);
        let echoing = Rc::new(RefCell::new(Echoing::default()));
        let _served = service
            .serve(PATH, object(), echoing.clone())
            .expect("served");
        let client = dispatched(connected(&bus), &handle, &ended);
        let outcomes: Outcomes = Rc::default();
        let answered = client
            .call(
                served_call("Echo", vec!["one".into()]),
                PATIENCE,
                kept(&outcomes),
            )
            .expect("sent");
        // Taken back before its answer came: the answer is passed over.
        let taken_back = client
            .call(
                served_call("Echo", vec!["two".into()]),
                PATIENCE,
                kept(&outcomes),
            )
            .expect("sent");
        drop(taken_back);
        let after = client
            .call(
                served_call("Echo", vec!["three".into()]),
                PATIENCE,
                kept(&outcomes),
            )
            .expect("sent");
        assert!(until(&mut event_loop, || outcomes.borrow().len() == 2));
        let said: Vec<Value> = outcomes
            .borrow()
            .iter()
            .map(|outcome| {
                outcome
                    .as_ref()
                    .expect("answered")
                    .body()
                    .expect("its body")[0]
                    .clone()
            })
            .collect();
        assert_eq!(said, [Value::from("one"), Value::from("three")]);
        assert_eq!(echoing.borrow().calls, 3, "every call reached the object");
        drop((answered, after));
        // A call never answered ends at its deadline, told once: one
        // already reached fires on the loop's next turn.
        let deadline = Duration::ZERO;
        let never = client
            .call(served_call("Never", Vec::new()), deadline, kept(&outcomes))
            .expect("sent");
        assert!(until(&mut event_loop, || outcomes.borrow().len() == 3));
        assert!(
            matches!(outcomes.borrow()[2], Err(Error::TimedOut(within)) if within == deadline),
            "{:?}",
            outcomes.borrow()[2]
        );
        drop(never);
        assert_eq!(*ended.borrow(), None);
    }

    /// Verifies: REQ-BUS-175. Technique: partition -- a connection to a bus,
    /// one to a peer without one. Oracle: specification -- the name is the
    /// one the bus's `Hello` gave, and a peer without a bus names none.
    #[test]
    fn a_connection_to_a_bus_is_named_by_its_hello_and_one_to_a_peer_by_none() {
        let bus = Bus::start("dbus-dispatch");
        let event_loop = event_loop();
        let handle = event_loop.handle();
        let ended = Rc::default();
        let connection = connected(&bus);
        let name = connection.unique_name().clone();
        assert!(name.is_unique());
        let on_bus = dispatched(connection, &handle, &ended);
        assert_eq!(on_bus.unique_name(), Some(name));
        let (peer, _other) = crate::peer_to_peer::tests::pair();
        let to_peer = Dispatcher::to_peer(peer, &handle, |_| {}).expect("dispatched");
        assert_eq!(to_peer.unique_name(), None);
    }

    /// Verifies: REQ-BUS-174. Technique: partition -- two handles of one
    /// connection, and another connection. Oracle: specification -- the
    /// count is the connection's: no number twice on one connection,
    /// whichever handle asks, and each connection counts from 1.
    #[test]
    fn a_connection_counts_each_number_once_whichever_handle_asks() {
        let (peer, _other) = crate::peer_to_peer::tests::pair();
        let (second, _its_other) = crate::peer_to_peer::tests::pair();
        let event_loop = event_loop();
        let handle = event_loop.handle();
        let one = Dispatcher::to_peer(peer, &handle, |_| {}).expect("dispatched");
        let clone = one.clone();
        assert_eq!([one.counted(), clone.counted(), one.counted()], [1, 2, 3]);
        let another = Dispatcher::to_peer(second, &handle, |_| {}).expect("dispatched");
        assert_eq!(another.counted(), 1);
    }

    /// Verifies: REQ-BUS-165. Technique: example. Oracle: specification --
    /// a call returns before any answer exists: the service it calls is never
    /// served meanwhile.
    #[test]
    fn a_call_returns_without_its_answer_and_waits_for_nothing() {
        let bus = Bus::start("dbus-dispatch");
        let event_loop = event_loop();
        let ended = Rc::default();
        // The name's owner reads nothing while the call is made.
        let _silent = owning(&bus);
        let client = dispatched(connected(&bus), &event_loop.handle(), &ended);
        let outcomes: Outcomes = Rc::default();
        let pending = client
            .call(
                served_call("Echo", vec!["x".into()]),
                PATIENCE,
                kept(&outcomes),
            )
            .expect("sent");
        assert!(outcomes.borrow().is_empty());
        drop(pending);
    }

    /// Verifies: REQ-BUS-163, REQ-BUS-165. Technique: example, each standard
    /// answer and a signal. Oracle: specification -- the D-Bus Specification
    /// 0.43's standard interfaces.
    #[test]
    fn a_served_object_answers_from_its_description_and_its_signals_reach_their_subscriptions() {
        let bus = Bus::start("dbus-dispatch");
        let mut event_loop = event_loop();
        let handle = event_loop.handle();
        let ended = Rc::default();
        let service = dispatched(owning(&bus), &handle, &ended);
        let _served = service
            .serve(PATH, object(), Rc::new(RefCell::new(Echoing::default())))
            .expect("served");
        assert!(matches!(
            service.serve(PATH, object(), Rc::new(RefCell::new(Echoing::default()))),
            Err(Refused::Served)
        ));
        let client = dispatched(connected(&bus), &handle, &ended);
        let outcomes: Outcomes = Rc::default();
        let introspect = |path: &str| {
            Message::method_call(path, "Introspect")
                .and_then(|call| call.with_interface(INTROSPECTABLE))
                .and_then(|call| call.with_destination(TEST.word()))
                .expect("a call")
        };
        let asked = [
            client.call(introspect(PATH), PATIENCE, kept(&outcomes)),
            client.call(introspect("/de/ts13"), PATIENCE, kept(&outcomes)),
            client.call(introspect("/elsewhere"), PATIENCE, kept(&outcomes)),
        ];
        assert!(until(&mut event_loop, || outcomes.borrow().len() == 3));
        let answers = outcomes.borrow();
        assert_eq!(text_of(&answers[0]), object().document());
        let below = text_of(&answers[1]);
        assert!(below.contains("<node name=\"atomos\"/>"), "{below}");
        assert!(
            matches!(&answers[2], Err(Error::Refused { name, .. }) if name == UNKNOWN_OBJECT.word()),
            "{:?}",
            answers[2]
        );
        drop(answers);
        drop(asked);
        // Peer, answered by the connection itself: nothing let go.
        let pinged: Outcomes = Rc::default();
        let ping = Message::method_call(PATH, "Ping")
            .and_then(|call| call.with_interface(PEER))
            .and_then(|call| call.with_destination(TEST.word()))
            .expect("a ping");
        client
            .call(ping, PATIENCE, kept(&pinged))
            .expect("sent")
            .detach();
        assert!(until(&mut event_loop, || pinged.borrow().len() == 1));
        assert!(pinged.borrow()[0].is_ok(), "{:?}", pinged.borrow()[0]);
        assert_eq!(service.let_go_calls(), LetGoCalls::default());
        // A property set is told by its signal, which a subscription hears.
        let heard = Rc::new(RefCell::new(Vec::new()));
        let hearing = Rc::clone(&heard);
        let rule = MatchRule::new()
            .kind(Kind::Signal)
            .interface(PROPERTIES.word())
            .expect("a rule");
        let subscription = client
            .subscribe(rule, move |signalled| {
                if let Signalled::Signal(signal) = signalled {
                    hearing
                        .borrow_mut()
                        .push(signal.body().expect("its body").to_vec());
                }
            })
            .expect("subscribed");
        // The rule is the bus's once AddMatch is answered: a call after it is
        // answered after it.
        let synced: Outcomes = Rc::default();
        client
            .call(introspect(PATH), PATIENCE, kept(&synced))
            .expect("sent")
            .detach();
        assert!(until(&mut event_loop, || synced.borrow().len() == 1));
        let set = Message::method_call(PATH, "Set")
            .and_then(|call| call.with_interface(PROPERTIES))
            .and_then(|call| call.with_destination(TEST.word()))
            .and_then(|call| {
                call.with_body(vec![
                    TEST.word().into(),
                    "Count".into(),
                    Value::Variant(Box::new(Value::Uint32(5))),
                ])
            })
            .expect("a call");
        client
            .call(set, PATIENCE, kept(&synced))
            .expect("sent")
            .detach();
        assert!(until(&mut event_loop, || heard.borrow().len() == 1));
        assert_eq!(heard.borrow()[0][0], Value::from(TEST.word()));
        // Its subscription dropped, a signal reaches it no more.
        drop(subscription);
        let count = SERVED.property("Count").expect("described");
        let changed = served::changed(PATH, &SERVED, &[(count, Value::Uint32(6))], &[]);
        service.send(changed.expect("a signal")).expect("sent");
        client
            .call(introspect(PATH), PATIENCE, kept(&synced))
            .expect("sent")
            .detach();
        assert!(until(&mut event_loop, || synced.borrow().len() == 3));
        assert_eq!(heard.borrow().len(), 1);
    }

    /// Verifies: REQ-BUS-165, REQ-BUS-167. Technique: state transition -- a
    /// name taken, its property changed and invalidated, the name let go.
    /// Oracle: specification -- `NameOwnerChanged` and `PropertiesChanged`
    /// as the D-Bus Specification 0.43 writes them.
    #[test]
    fn a_name_s_owner_and_a_remote_object_s_properties_are_followed() {
        let bus = Bus::start("dbus-dispatch");
        let mut event_loop = event_loop();
        let handle = event_loop.handle();
        let ended = Rc::default();
        let client = dispatched(connected(&bus), &handle, &ended);
        let owners: Rc<RefCell<Vec<Option<String>>>> = Rc::default();
        let hearing = Rc::clone(&owners);
        let following = client
            .follow(TEST.word(), move |owner| {
                hearing
                    .borrow_mut()
                    .push(owner.expect("asked").map(ToString::to_string));
            })
            .expect("followed");
        assert!(until(&mut event_loop, || owners.borrow().len() == 1));
        assert_eq!(owners.borrow()[0], None, "nobody owns it yet");
        let owner = owning(&bus);
        let unique = owner.unique_name().to_string();
        let service = dispatched(owner, &handle, &ended);
        let echoing = Rc::new(RefCell::new(Echoing::default()));
        let served = service
            .serve(PATH, object(), echoing.clone())
            .expect("served");
        assert!(until(&mut event_loop, || owners.borrow().len() == 2));
        assert_eq!(owners.borrow()[1].as_deref(), Some(unique.as_str()));
        assert_eq!(following.owner(), BusName::read(&unique).ok());
        // The object's properties, followed.
        let changes: Rc<RefCell<Vec<Change>>> = Rc::default();
        let noting = Rc::clone(&changes);
        let cache = client
            .cache(TEST.word(), PATH, TEST, move |changed| {
                let (values, names) = changed.expect("read");
                noting.borrow_mut().push((values.clone(), names.to_vec()));
            })
            .expect("cached");
        assert!(until(&mut event_loop, || cache.loaded()));
        assert_eq!(cache.get("Count"), Some(Value::Uint32(0)));
        let count = SERVED.property("Count").expect("described");
        echoing.borrow_mut().count = 9;
        service
            .send(
                served::changed(PATH, &SERVED, &[(count, Value::Uint32(9))], &[])
                    .expect("a signal"),
            )
            .expect("sent");
        assert!(until(&mut event_loop, || cache.get("Count")
            == Some(Value::Uint32(9))));
        // Invalidated, it is read again.
        echoing.borrow_mut().count = 11;
        service
            .send(served::changed(PATH, &SERVED, &[], &[count]).expect("a signal"))
            .expect("sent");
        assert!(until(&mut event_loop, || cache.get("Count")
            == Some(Value::Uint32(11))));
        let told: Vec<Vec<String>> = changes
            .borrow()
            .iter()
            .map(|(_, names)| names.clone())
            .collect();
        assert_eq!(
            told,
            [
                vec!["Count".to_owned()],
                vec!["Count".to_owned()],
                vec!["Count".to_owned()],
                vec!["Count".to_owned()]
            ]
        );
        assert_eq!(cache.values().len(), 1);
        // Its owner closed, nobody owns the name.
        drop(served);
        service.close();
        drop(service);
        assert!(until(&mut event_loop, || owners.borrow().len() == 3));
        assert_eq!(owners.borrow()[2], None);
        assert_eq!(following.owner(), None);
        assert_eq!(
            *ended.borrow(),
            None,
            "a connection the program closed is told nothing"
        );
    }

    /// Verifies: REQ-BUS-165. Technique: state transition -- callbacks that
    /// drop another's handle, close the connection, or are dropped by an
    /// earlier one's, as a window's teardown does. Oracle: specification --
    /// nothing is told after its handle is gone, and a callback may do all of
    /// it without a panic.
    #[test]
    fn a_callback_may_drop_handles_and_close_and_what_it_drops_hears_nothing() {
        let mut bus = Bus::start("dbus-dispatch");
        let mut event_loop = event_loop();
        let handle = event_loop.handle();
        let ended = Rc::default();
        let service = dispatched(owning(&bus), &handle, &ended);
        let client = dispatched(connected(&bus), &handle, &ended);
        // Two subscriptions hear one signal: the first's callback drops the
        // second, which hears nothing of it.
        let second: Rc<RefCell<Option<Subscription>>> = Rc::default();
        let heard: Rc<RefCell<Vec<&str>>> = Rc::default();
        let rule = || {
            MatchRule::new()
                .kind(Kind::Signal)
                .interface(TEST.word())
                .expect("a rule")
        };
        let (dropping, noting) = (Rc::clone(&second), Rc::clone(&heard));
        let _first = client
            .subscribe(rule(), move |_| {
                noting.borrow_mut().push("first");
                dropping.borrow_mut().take();
            })
            .expect("subscribed");
        let noting = Rc::clone(&heard);
        *second.borrow_mut() = Some(
            client
                .subscribe(rule(), move |_| noting.borrow_mut().push("second"))
                .expect("subscribed"),
        );
        let synced: Outcomes = Rc::default();
        client
            .call(served_call("Echo", Vec::new()), PATIENCE, kept(&synced))
            .expect("sent")
            .detach();
        assert!(until(&mut event_loop, || synced.borrow().len() == 1));
        let told = Message::signal(PATH, TEST, "Told")
            .and_then(|signal| signal.with_body(vec!["x".into()]))
            .expect("a signal");
        service.send(told).expect("sent");
        assert!(until(&mut event_loop, || !heard.borrow().is_empty()));
        assert_eq!(*heard.borrow(), ["first"]);
        // At the bus's end, the first call's callback drops the second's handle
        // and closes the connection: the second is told nothing. Both wait for
        // a connection that reads nothing.
        let silent = connected(&bus);
        let unique = silent.unique_name().to_string();
        let to_the_silent = || {
            Message::method_call(PATH, "Echo")
                .and_then(|call| call.with_interface(TEST))
                .and_then(|call| call.with_destination(&unique))
                .expect("a call")
        };
        let outcomes: Outcomes = Rc::default();
        let later: Rc<RefCell<Option<Pending>>> = Rc::default();
        let (taking_back, closing, noting) =
            (Rc::clone(&later), client.clone(), Rc::clone(&outcomes));
        let _first_call = client
            .call(to_the_silent(), PATIENCE, move |outcome| {
                noting.borrow_mut().push(outcome);
                taking_back.borrow_mut().take();
                closing.close();
            })
            .expect("sent");
        *later.borrow_mut() = Some(
            client
                .call(to_the_silent(), PATIENCE, kept(&outcomes))
                .expect("sent"),
        );
        bus.stop();
        assert!(until(&mut event_loop, || !outcomes.borrow().is_empty()));
        event_loop
            .dispatch(Some(Duration::ZERO), &mut ())
            .expect("a turn");
        assert_eq!(outcomes.borrow().len(), 1, "{:?}", outcomes.borrow());
        // A cache whose GetAll cannot be answered says why.
        let refused: Rc<RefCell<Vec<String>>> = Rc::default();
        let noting = Rc::clone(&refused);
        let other = Bus::start("dbus-dispatch");
        let cacher = dispatched(connected(&other), &handle, &ended);
        let _cache = cacher
            .cache("de.ts13.atomos.Test.Nobody", PATH, TEST, move |changed| {
                if let Err(error) = changed {
                    noting.borrow_mut().push(error.to_string());
                }
            })
            .expect("cached");
        assert!(until(&mut event_loop, || !refused.borrow().is_empty()));
        drop(service);
    }

    /// Verifies: REQ-BUS-165, REQ-PERM-98. Technique: fault injection -- a
    /// stranger's answer of the call's serial comes before the real one, as
    /// a session's `dbus-daemon` lets it through. Oracle: specification --
    /// a call of the bus's own methods takes the bus's answer alone, and a
    /// call to a well-known name whoever's holds it.
    #[test]
    fn a_stranger_s_answer_to_a_call_of_the_bus_is_passed_over() {
        let fake = Scripted::serve(|peer| {
            peer.authenticate(true);
            peer.welcome();
            for (serial, senders) in [(100, &[":1.99", BUS.word()][..]), (200, &[":1.42"])] {
                let asked = peer.message();
                // As a message of this crate's own types.
                let bytes = asked.encode(asked.serial().expect("sent")).expect("sent");
                let asked = Message::read(&bytes).expect("a call");
                for (serial, sender) in (serial..).zip(senders) {
                    let answer = Message::method_return(&asked)
                        .and_then(|answer| answer.with_sender(sender))
                        .and_then(|answer| answer.with_body(vec![(*sender).into()]))
                        .expect("an answer");
                    let serial = NonZeroU32::new(serial).expect("not nought");
                    peer.write(&answer.encode(serial).expect("encoded"));
                }
            }
        });
        let connection = Connection::open(fake.address(), PATIENCE).expect("a connection");
        let mut event_loop = event_loop();
        let ended = Rc::default();
        let client = dispatched(connection, &event_loop.handle(), &ended);
        let outcomes: Outcomes = Rc::default();
        let asked = driver("GetNameOwner", vec![TEST.word().into()]).expect("a call");
        let _of_the_bus = client.call(asked, PATIENCE, kept(&outcomes)).expect("sent");
        assert!(until(&mut event_loop, || outcomes.borrow().len() == 1));
        assert_eq!(text_of(&outcomes.borrow()[0]), BUS.word());
        let _of_a_name = client
            .call(served_call("Never", Vec::new()), PATIENCE, kept(&outcomes))
            .expect("sent");
        assert!(until(&mut event_loop, || outcomes.borrow().len() == 2));
        assert_eq!(text_of(&outcomes.borrow()[1]), ":1.42");
        fake.ended();
    }

    /// Verifies: REQ-BUS-165. Technique: fault injection -- the bus gone.
    /// Oracle: specification -- every call waiting is told the end, then the
    /// program, and nothing is sent after.
    #[test]
    fn the_bus_s_end_is_told_to_every_call_waiting_and_then_to_the_program() {
        let mut bus = Bus::start("dbus-dispatch");
        let mut event_loop = event_loop();
        let ended = Rc::default();
        let _silent = owning(&bus);
        let client = dispatched(connected(&bus), &event_loop.handle(), &ended);
        let outcomes: Outcomes = Rc::default();
        let _pending = client
            .call(
                served_call("Echo", vec!["x".into()]),
                PATIENCE,
                kept(&outcomes),
            )
            .expect("sent");
        bus.stop();
        assert!(until(&mut event_loop, || ended.borrow().is_some()));
        assert!(
            matches!(outcomes.borrow()[..], [Err(Error::Closed)]),
            "{:?}",
            outcomes.borrow()
        );
        assert!(client.ended());
        assert!(matches!(
            client.send(served_call("Echo", Vec::new())),
            Err(Refused::Ended)
        ));
    }

    /// Verifies: REQ-BUS-165. Technique: state transition -- a connection
    /// closed by its program while a call waits. Oracle: specification -- the
    /// call is told the connection closed, at once; the program, which closed
    /// it, is told nothing; nothing is sent after.
    #[test]
    fn a_connection_its_program_closes_tells_its_calls_and_sends_nothing_more() {
        let bus = Bus::start("dbus-dispatch");
        let mut event_loop = event_loop();
        let ended = Rc::default();
        let _silent = owning(&bus);
        let client = dispatched(connected(&bus), &event_loop.handle(), &ended);
        let outcomes: Outcomes = Rc::default();
        let _pending = client
            .call(
                served_call("Echo", vec!["x".into()]),
                PATIENCE,
                kept(&outcomes),
            )
            .expect("sent");
        client.close();
        assert!(
            matches!(outcomes.borrow()[..], [Err(Error::Closed)]),
            "{:?}",
            outcomes.borrow()
        );
        client.close();
        assert!(client.ended());
        assert!(matches!(
            client.call(served_call("Echo", Vec::new()), PATIENCE, kept(&outcomes)),
            Err(Refused::Ended)
        ));
        event_loop
            .dispatch(Some(Duration::ZERO), &mut ())
            .expect("a turn");
        assert_eq!(*ended.borrow(), None);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BUS-165. Technique: property over which calls are
        /// taken back. Oracle: specification -- each kept call's callback runs
        /// once, with its own answer; none of a call taken back runs.
        #[test]
        fn each_kept_call_is_answered_once_and_none_taken_back(kept_calls in proptest::collection::vec(proptest::bool::ANY, 1..12)) {
            let bus = Bus::start("dbus-dispatch");
            let mut event_loop = event_loop();
            let handle = event_loop.handle();
            let ended = Rc::default();
            let service = dispatched(owning(&bus), &handle, &ended);
            let _served = service
                .serve(PATH, object(), Rc::new(RefCell::new(Echoing::default())))
                .expect("served");
            let client = dispatched(connected(&bus), &handle, &ended);
            let outcomes: Rc<RefCell<Vec<String>>> = Rc::default();
            let mut held = Vec::new();
            for (index, keep) in kept_calls.iter().enumerate() {
                let noting = Rc::clone(&outcomes);
                let pending = client
                    .call(served_call("Echo", vec![index.to_string().into()]), PATIENCE, move |answer| {
                        let said = answer.expect("answered").body().expect("its body")[0]
                            .string()
                            .expect("a text")
                            .to_owned();
                        noting.borrow_mut().push(said);
                    })
                    .expect("sent");
                if *keep {
                    held.push(pending);
                }
            }
            // A last call, kept, whose answer comes after every other's.
            let last: Outcomes = Rc::default();
            held.push(client.call(served_call("Echo", vec!["last".into()]), PATIENCE, kept(&last)).expect("sent"));
            proptest::prop_assert!(until(&mut event_loop, || last.borrow().len() == 1));
            let expected: Vec<String> = kept_calls
                .iter()
                .enumerate()
                .filter(|(_, keep)| **keep)
                .map(|(index, _)| index.to_string())
                .collect();
            proptest::prop_assert_eq!(&*outcomes.borrow(), &expected);
        }
    }
}
