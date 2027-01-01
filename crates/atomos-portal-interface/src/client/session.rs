// SPDX-License-Identifier: Apache-2.0

//! A session created through the client: its `Closed` and the signals of
//! its interface followed before the call that creates it is sent, each
//! handed to its holder in order, and the session closed as its handle is
//! dropped.
//!
//! **Its states.** Asked: followed, the call sent. Opened: the portal
//! replied with the token's path ([`Event::Opened`]); its interface's
//! signals that name it are handed on ([`Event::Told`]), each heard from
//! the portal that made it alone -- one the portal sent before its reply,
//! from the owner of its name, before [`Event::Opened`], as the bus
//! brought them. Ended, once, by the first of: the
//! portal's `Closed` ([`Event::Closed`]); the portal's refusal of the call,
//! a reply naming another path, or the call's deadline; the portal leaving
//! the bus; the bus refusing to send its signals -- each
//! [`Event::Ended`] --; or its handle dropped, which closes it and hands
//! on nothing.

use std::cell::RefCell;
use std::rc::{Rc, Weak};
use std::time::Duration;

use atomos_dbus::connection;
use atomos_dbus::dispatch::{Pending, Signalled, Subscription};
use atomos_dbus::message::Message;
use atomos_dbus::names::{BusName, ObjectPath};

use super::{Call, Error, Made, Shared, living};
use crate::desktop::PATH;
use crate::handle::Kind;
use crate::results;
use crate::session::{CLOSE, CLOSED, Closed, INTERFACE, Told};

/// What happens to a session, as its holder is told.
#[derive(Debug)]
pub enum Event {
    /// The portal made it.
    Opened,
    /// A signal of its interface named it.
    Told(Told),
    /// The portal ended it.
    Closed(Closed),
    /// It ended, or was never made, for this reason.
    Ended(Error),
}

/// What a session's events are handed to.
type Events = Box<dyn FnMut(Event)>;

/// A session created ([`super::Portal::session`]): closed as it is
/// dropped.
#[must_use = "the session is closed as its handle is dropped"]
pub struct Session {
    state: Rc<RefCell<Holding>>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Session")
            .field("path", &self.path())
            .finish_non_exhaustive()
    }
}

impl Session {
    /// The path of its object: the one its token makes, which the portal's
    /// later methods name it by.
    #[must_use]
    pub fn path(&self) -> ObjectPath {
        self.state.borrow().path.clone()
    }

    /// Whether it ended.
    #[must_use]
    pub fn ended(&self) -> bool {
        !self.state.borrow().live
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Closed by its holder: the portal ends what it served, and says
        // nothing after.
        drop(end(&self.state, true));
    }
}

/// A session's state.
struct Holding {
    /// The client's shared part, held while the object lives: a handle
    /// outliving every [`super::Portal`] still hears the portal and closes
    /// its object.
    shared: Rc<Shared>,
    path: ObjectPath,
    /// The connection that replied to the call: the portal that made it.
    portal: Option<BusName>,
    /// Whether it has not ended.
    live: bool,
    /// What its events are handed to, while none is being handed.
    events: Option<Events>,
    call: Option<Pending>,
    closed: Option<Subscription>,
    told: Option<Subscription>,
    /// Its number among the client's objects, once it is one.
    made: Option<u64>,
}

impl Made for RefCell<Holding> {
    fn owner_changed(&self, owner: Option<&BusName>) {
        let left = self
            .try_borrow()
            .is_ok_and(|holding| holding.portal.is_some() && holding.portal.as_ref() != owner);
        last(
            left.then(|| end(self, false)).flatten(),
            Event::Ended(Error::Gone),
        );
    }
}

/// The session `call` creates at `shared`'s portal, its reply within
/// `within`, its events handed to `events`.
pub(super) fn created(
    shared: &Rc<Shared>,
    call: Call,
    within: Duration,
    events: Events,
) -> Result<Session, Error> {
    let token = shared.token();
    let path = shared.path(Kind::Session, &token)?;
    let message = call.message(Kind::Session, &token)?;
    let session = Session {
        state: Rc::new(RefCell::new(Holding {
            shared: Rc::clone(shared),
            path: path.clone(),
            portal: None,
            live: true,
            events: Some(events),
            call: None,
            closed: None,
            told: None,
            made: None,
        })),
    };
    // Followed first: an end or a signal sent before the call's reply is
    // heard.
    let weak = Rc::downgrade(&session.state);
    let closed = shared.subscribe(
        (Some(INTERFACE), Some(CLOSED)),
        &path,
        None,
        move |signalled| living(&weak, |state| heard(state, signalled, heard_closed)),
    );
    session.state.borrow_mut().closed = Some(forgetting(&session, closed)?);
    let weak = Rc::downgrade(&session.state);
    let told = shared.subscribe((None, None), PATH, Some(&path), move |signalled| {
        living(&weak, |state| heard(state, signalled, heard_told));
    });
    session.state.borrow_mut().told = Some(forgetting(&session, told)?);
    let weak = Rc::downgrade(&session.state);
    let pending = shared
        .dispatcher
        .call(message, within, move |answer| {
            living(&weak, |state| replied(state, answer));
        })
        .map_err(Error::Sent);
    session.state.borrow_mut().call = Some(forgetting(&session, pending)?);
    let made: Weak<dyn Made> = Rc::downgrade(&session.state) as Weak<RefCell<Holding>>;
    session.state.borrow_mut().made = Some(shared.keep(made));
    Ok(session)
}

/// `result`, where it is a failure of the session's making: the session
/// ended without an event, and nothing closed, since no call was sent.
fn forgetting<T>(session: &Session, result: Result<T, Error>) -> Result<T, Error> {
    if result.is_err() {
        drop(end(&session.state, false));
    }
    result
}

/// The answer to the call that creates the session.
fn replied(state: &RefCell<Holding>, answer: Result<Message, connection::Error>) {
    let reply = match answer {
        Ok(reply) => reply,
        Err(error) => {
            // Past its deadline, the session may live: it is closed.
            let close = matches!(error, connection::Error::TimedOut(_));
            return last(end(state, close), Event::Ended(Error::Call(error)));
        }
    };
    let answered = results::shaped(&reply, "o")
        .and_then(|[path]| results::typed(path.object_path().cloned(), &reply, "o"));
    // Not borrowed: no borrow is held while the loop hands on, nor while
    // anything is sent.
    let mut holding = state.borrow_mut();
    match answered {
        Ok(answered) if answered == holding.path => {
            holding.portal = reply.sender().cloned();
            drop(holding);
            tell(state, Event::Opened);
        }
        Ok(answered) => {
            // The session made elsewhere is closed too.
            let (shared, expected) = (Rc::clone(&holding.shared), holding.path.to_string());
            drop(holding);
            shared.close(&answered, (INTERFACE, CLOSE));
            let answered = answered.to_string();
            last(
                end(state, true),
                Event::Ended(Error::Path { expected, answered }),
            );
        }
        Err(error) => {
            drop(holding);
            last(end(state, true), Event::Ended(Error::Malformed(error)));
        }
    }
}

/// Whether `signal` comes from the portal that made the session, or, not
/// made yet, from the owner of the portal's name.
fn from_portal(state: &RefCell<Holding>, signal: &Message) -> bool {
    state.try_borrow().is_ok_and(|holding| {
        holding.live
            && holding
                .shared
                .sent_by_portal(signal, holding.portal.as_ref())
    })
}

/// What one of the session's subscriptions heard: a signal handed to
/// `signal`, and the bus's refusal to send them, which ends the session.
fn heard(
    state: &RefCell<Holding>,
    signalled: Signalled<'_>,
    signal: fn(&RefCell<Holding>, &Message),
) {
    match signalled {
        Signalled::Signal(message) => signal(state, message),
        Signalled::Refused(error) => last(end(state, true), Event::Ended(Error::Unheard(error))),
    }
}

/// A `Closed` at the session's path.
fn heard_closed(state: &RefCell<Holding>, signal: &Message) {
    if from_portal(state, signal) {
        let event = Closed::read(signal)
            .map_or_else(|error| Event::Ended(Error::Malformed(error)), Event::Closed);
        last(end(state, false), event);
    }
}

/// A signal of the session's interface: handed on where it names this
/// session, and no other's.
fn heard_told(state: &RefCell<Holding>, signal: &Message) {
    if let Ok(told) = Told::read(signal)
        && state
            .try_borrow()
            .is_ok_and(|holding| holding.path == told.session)
        && from_portal(state, signal)
    {
        tell(state, Event::Told(told));
    }
}

/// `event` handed to the holder, the state not borrowed while it is: the
/// holder may drop the session, which then hears nothing more.
fn tell(state: &RefCell<Holding>, event: Event) {
    // None while one is handed: the holder's own events are not handed
    // within each other.
    let events = state
        .try_borrow_mut()
        .ok()
        .and_then(|mut holding| holding.events.take());
    let () = events.map_or((), |mut events| {
        events(event);
        // Kept for the next where the holder kept the session.
        if let Ok(mut holding) = state.try_borrow_mut()
            && holding.live
        {
            holding.events = Some(events);
        }
    });
}

/// The session ended, where it had not: what its events go to, after its
/// subscriptions and its call are let go, and the session closed at the
/// portal where `close` asks it.
fn end(state: &RefCell<Holding>, close: bool) -> Option<Events> {
    let mut holding = state.try_borrow_mut().ok()?;
    if !holding.live {
        return None;
    }
    holding.live = false;
    let parts = (
        holding.closed.take(),
        holding.told.take(),
        holding.call.take(),
        holding.made.take(),
    );
    let events = holding.events.take();
    let (shared, path) = (Rc::clone(&holding.shared), holding.path.clone());
    drop(holding);
    let (closed, told, call, made) = parts;
    if let Some(made) = made {
        shared.forget(made);
    }
    if close {
        shared.close(&path, (INTERFACE, CLOSE));
    }
    // Let go with the state not borrowed: a handle among them takes itself
    // back.
    drop((closed, told, call));
    events
}

/// The last `event` handed to `events`, where the session had not ended
/// before.
fn last(events: Option<Events>, event: Event) {
    let () = events.map_or((), |mut events| events(event));
}
