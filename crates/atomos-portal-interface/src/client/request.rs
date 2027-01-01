// SPDX-License-Identifier: Apache-2.0

//! A request asked through the client: its `Response` followed before its
//! call is sent, its answer handed on once, and the request taken back as
//! its handle is dropped first.
//!
//! **Its states.** Asked: the `Response` at the token's path followed, the
//! call sent, the deadline timed. Then, whichever comes first, once:
//!
//! - the portal's `Response` -- before its reply to the call or after --:
//!   handed on, the request ended by the portal;
//! - the portal's refusal of the call, or the connection's end before its
//!   reply: handed on, no request made;
//! - a reply naming another path than the token's: that path closed, and
//!   the request handed on as failed ([`Error::Path`]);
//! - the deadline: the request closed, and handed on as past it;
//! - the portal leaving the bus after it made the request: handed on
//!   ([`Error::Gone`]);
//! - the bus refusing to send its `Response`: the request closed, and
//!   handed on ([`Error::Unheard`]);
//! - its handle dropped: the request closed, and nothing handed on.
//!
//! Nothing is handed on while the client's own state is borrowed: a
//! callback may drop any handle, or ask again.

use std::cell::RefCell;
use std::rc::{Rc, Weak};
use std::time::Duration;

use atomos_dbus::connection;
use atomos_dbus::dispatch::{Pending, Signalled, Subscription};
use atomos_dbus::message::Message;
use atomos_dbus::names::{BusName, ObjectPath};
use atomos_event_loop::RegistrationToken;

use super::{Call, Error, Made, Shared, living};
use crate::handle::Kind;
use crate::request::{CLOSE, INTERFACE, RESPONSE, Responded};
use crate::results;

/// What a request's answer is handed to.
type Answered = Box<dyn FnOnce(Result<Responded, Error>)>;

/// A request asked ([`super::Portal::request`]): taken back as it is
/// dropped before its answer came.
#[must_use = "the request is taken back as its handle is dropped"]
pub struct Request {
    state: Rc<RefCell<Asking>>,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Request")
            .field("path", &self.path())
            .finish_non_exhaustive()
    }
}

impl Request {
    /// The path of its object: the one its token makes.
    #[must_use]
    pub fn path(&self) -> ObjectPath {
        self.state.borrow().path.clone()
    }

    /// Whether it is answered, or ended without an answer.
    #[must_use]
    pub fn ended(&self) -> bool {
        self.state.borrow().answered.is_none()
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        // Taken back before its answer: the portal ends what it waited for.
        drop(end(&self.state, true));
    }
}

/// A request's state.
struct Asking {
    /// The client's shared part, held while the object lives: a handle
    /// outliving every [`super::Portal`] still hears the portal and closes
    /// its object.
    shared: Rc<Shared>,
    path: ObjectPath,
    /// The connection that replied to the call: the portal that made it.
    portal: Option<BusName>,
    /// What its answer is handed to, until it is.
    answered: Option<Answered>,
    call: Option<Pending>,
    subscription: Option<Subscription>,
    timer: Option<RegistrationToken>,
    /// Its number among the client's objects, once it is one.
    made: Option<u64>,
}

impl Made for RefCell<Asking> {
    fn owner_changed(&self, owner: Option<&BusName>) {
        let left = self
            .try_borrow()
            .is_ok_and(|asking| asking.portal.is_some() && asking.portal.as_ref() != owner);
        told(left.then(|| end(self, false)).flatten(), Err(Error::Gone));
    }
}

/// The request `call` asks of `shared`'s portal, answered to `answered`
/// within `within`.
pub(super) fn asked(
    shared: &Rc<Shared>,
    call: Call,
    within: Duration,
    answered: Answered,
) -> Result<Request, Error> {
    let token = shared.token();
    let path = shared.path(Kind::Request, &token)?;
    let message = call.message(Kind::Request, &token)?;
    let request = Request {
        state: Rc::new(RefCell::new(Asking {
            shared: Rc::clone(shared),
            path: path.clone(),
            portal: None,
            answered: Some(answered),
            call: None,
            subscription: None,
            timer: None,
            made: None,
        })),
    };
    // Followed first: an answer sent before the call's reply is heard.
    let weak = Rc::downgrade(&request.state);
    let subscription = shared.subscribe(
        (Some(INTERFACE), Some(RESPONSE)),
        &path,
        None,
        move |signalled| living(&weak, |state| heard(state, signalled)),
    );
    request.state.borrow_mut().subscription = Some(forgetting(&request, subscription)?);
    let weak = Rc::downgrade(&request.state);
    let timer = shared.after(
        within,
        Box::new(move || {
            living(&weak, |state| {
                told(end(state, true), Err(Error::TimedOut(within)));
            });
        }),
    );
    request.state.borrow_mut().timer = Some(forgetting(&request, timer)?);
    let weak = Rc::downgrade(&request.state);
    let pending = shared
        .dispatcher
        .call(message, within, move |answer| {
            living(&weak, |state| replied(state, answer));
        })
        .map_err(Error::Sent);
    request.state.borrow_mut().call = Some(forgetting(&request, pending)?);
    let made: Weak<dyn Made> = Rc::downgrade(&request.state) as Weak<RefCell<Asking>>;
    request.state.borrow_mut().made = Some(shared.keep(made));
    Ok(request)
}

/// `result`, where it is a failure of the request's making: the request
/// ended without its callback, and nothing closed, since no call was sent.
fn forgetting<T>(request: &Request, result: Result<T, Error>) -> Result<T, Error> {
    if result.is_err() {
        drop(end(&request.state, false));
    }
    result
}

/// The answer to the request's call.
fn replied(state: &RefCell<Asking>, answer: Result<Message, connection::Error>) {
    let reply = match answer {
        Ok(reply) => reply,
        Err(error) => {
            // Past its deadline, the request may live: it is taken back.
            let close = matches!(error, connection::Error::TimedOut(_));
            return told(end(state, close), Err(Error::Call(error)));
        }
    };
    let answered = results::shaped(&reply, "o")
        .and_then(|[path]| results::typed(path.object_path().cloned(), &reply, "o"));
    // Not borrowed: no borrow is held while the loop hands on, nor while
    // anything is sent.
    let mut asking = state.borrow_mut();
    match answered {
        Ok(answered) if answered == asking.path => {
            asking.portal = reply.sender().cloned();
        }
        Ok(answered) => {
            // The object made elsewhere is taken back too: nothing of the
            // call's is left at the portal.
            let (shared, expected) = (Rc::clone(&asking.shared), asking.path.to_string());
            drop(asking);
            shared.close(&answered, (INTERFACE, CLOSE));
            told(
                end(state, true),
                Err(Error::Path {
                    expected,
                    answered: answered.to_string(),
                }),
            );
        }
        Err(error) => {
            drop(asking);
            told(end(state, true), Err(Error::Malformed(error)));
        }
    }
}

/// What the request's subscription heard.
fn heard(state: &RefCell<Asking>, signalled: Signalled<'_>) {
    match signalled {
        Signalled::Signal(signal) => {
            let from_portal = state
                .try_borrow()
                .is_ok_and(|asking| asking.shared.sent_by_portal(signal, asking.portal.as_ref()));
            // Another connection's signal at the path is none of the
            // portal's answer.
            if from_portal {
                let responded = Responded::read(signal).map_err(Error::Malformed);
                told(end(state, false), responded);
            }
        }
        Signalled::Refused(error) => told(end(state, true), Err(Error::Unheard(error))),
    }
}

/// The request ended, where it had not: what its answer goes to, after
/// the subscription, the call and the timer are let go, and the request
/// closed at the portal where `close` asks it.
fn end(state: &RefCell<Asking>, close: bool) -> Option<Answered> {
    let mut asking = state.try_borrow_mut().ok()?;
    let answered = asking.answered.take()?;
    let parts = (
        asking.subscription.take(),
        asking.call.take(),
        asking.timer.take(),
        asking.made.take(),
    );
    let (shared, path) = (Rc::clone(&asking.shared), asking.path.clone());
    drop(asking);
    let (subscription, call, timer, made) = parts;
    if let Some(timer) = timer {
        shared.untime(timer);
    }
    if let Some(made) = made {
        shared.forget(made);
    }
    if close {
        shared.close(&path, (INTERFACE, CLOSE));
    }
    // Let go with the state not borrowed: a handle among them takes itself
    // back.
    drop((subscription, call));
    Some(answered)
}

/// `outcome` handed to `answered`, where the request had not ended before.
fn told(answered: Option<Answered>, outcome: Result<Responded, Error>) {
    let () = answered.map_or((), |answered| answered(outcome));
}
