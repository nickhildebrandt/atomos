// SPDX-License-Identifier: Apache-2.0

//! A client on the loop (the `event-loop` feature): calls sent over one
//! connection without a wait, and their replies handed to a callback the
//! loop runs -- for a program that runs atomos's event loop (decision
//! 0149), whose loop a call must never stop.
//!
//! **Nothing here waits, by construction.** No entry point takes a timeout
//! it would wait out: [`Dispatcher::call`] and [`Dispatcher::send`] queue
//! the call and send what the socket takes at once, and the rest is sent
//! as the loop finds the socket writable; a call's `within` is its
//! deadline, which a timer of the loop keeps. Nor does the dispatcher
//! connect: it is made over a stream its program connected
//! ([`Dispatcher::over`]).
//!
//! **One code, two drivers.** A call is queued and sent by the one
//! [`Connection`], and a reply read by the one reading the synchronous
//! client ([`crate::client::Client`]) waits between in poll(2); here the
//! loop wakes for it.
//!
//! **Replies, in order.** Varlink answers a connection's calls in the
//! order they were made, each with one reply, or -- a call that asked for
//! more -- with replies that continue until the last. Each reply goes to
//! its call's callback ([`Pending`]): once, or for a call that asked for
//! more, each until the last. A call whose first reply did not come within
//! its deadline is told [`Error::TimedOut`] once, and its replies that
//! come late are read and dropped, so that every later call is answered
//! by its own; a call that asked for more has its deadline until its
//! first reply, and its stream none. A call whose [`Pending`] is dropped
//! is told nothing more: its callback is dropped with it.
//!
//! **A failure ends every call.** Where the connection fails -- the
//! service ended it, sent what is no reply or a reply nobody awaits --,
//! each call still awaited is told [`Error::Failed`], once, in order, and
//! every call after is refused at once. A dropped dispatcher closes its
//! connection and tells nothing more -- but a failure it is telling as it
//! is dropped, which every call it awaited is told.
//!
//! **Fair to the loop.** One readiness hands at most [`ROUND`] replies on;
//! where more were read whole, the loop dispatches the source again before
//! it waits.
//!
//! ```
//! use std::cell::RefCell;
//! use std::io::Write as _;
//! use std::os::unix::net::UnixStream;
//! use std::rc::Rc;
//! use std::time::Duration;
//!
//! use atomos_event_loop::EventLoop;
//! use atomos_varlink::dispatch::Dispatcher;
//! use atomos_varlink::message::Call;
//!
//! let (ours, mut service) = UnixStream::pair()?;
//! let mut event_loop = EventLoop::<Vec<String>>::new()?;
//! let dispatcher = Dispatcher::over(ours, 1 << 16, &event_loop.handle())?;
//! let _pending = dispatcher.call(
//!     Call::new("org.example.Thing.Get", Default::default()),
//!     Vec::new(),
//!     Duration::from_secs(5),
//!     |answered, said: &mut Vec<String>| {
//!         said.push(answered.map_or_else(|error| error.to_string(), |answer| {
//!             answer.reply.parameters["thing"].to_string()
//!         }));
//!     },
//! )?;
//! service.write_all(b"{\"parameters\":{\"thing\":1}}\0")?;
//! let mut said = Vec::new();
//! event_loop.dispatch(Some(Duration::from_secs(5)), &mut said)?;
//! assert_eq!(said, ["1"]);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::convert::Infallible;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::time::Duration;

use atomos_event_loop::{
    EventSource, Generic, Interest, LoopHandle, Poll, PostAction, Readiness, RegistrationToken,
    TimeoutAction, Timer, Token, TokenFactory, Watching,
};

use crate::client::{self, Answer};
use crate::connection::{self, Connection, Descriptors};
use crate::message::Call;

/// The most replies one readiness hands on.
pub const ROUND: usize = 16;

atomos_error::error! {
    /// Why a call was not answered.
    #[derive(Debug, Clone)]
    pub enum Error {
        /// Its first reply did not come within its deadline.
        #[error("no reply came within {0:?}")]
        TimedOut(Duration),
        /// The connection failed or ended before its reply, or before it was
        /// made: why, shared by every call it carried.
        #[error("the connection failed")]
        Failed(#[source] Arc<connection::Error>),
        /// The connection's descriptor could not be duplicated for the loop.
        #[error("the connection could not be waited for")]
        Watched(#[source] Arc<std::io::Error>),
        /// The loop refused the connection's source, or a call's deadline.
        #[error("the loop refused the connection")]
        Loop(#[source] Arc<atomos_event_loop::Error>),
    }
}

/// The loop's refusal, as the dispatcher's.
fn refused(error: atomos_event_loop::Error) -> Error {
    Error::Loop(Arc::new(error))
}

/// What a call's replies are handed to, with the loop's data.
type Callback<Data> = Box<dyn FnMut(Result<Answer, Error>, &mut Data)>;

/// A call awaited.
struct Entry<Data> {
    /// The loop its deadline is a timer of.
    handle: LoopHandle<Data>,
    /// Whether it asked for more replies.
    more: bool,
    /// Its callback, until its last reply, its deadline or its cancellation.
    answered: RefCell<Option<Callback<Data>>>,
    /// Its deadline's timer, until its first reply.
    deadline: Cell<Option<RegistrationToken>>,
    /// Whether nothing more is handed to it: its deadline passed or its
    /// [`Pending`] was dropped.
    done: Cell<bool>,
}

/// A call awaited, whatever the loop's data: what its handle reaches.
trait Awaited {
    /// Told nothing more: its deadline taken out and its callback dropped.
    fn cancel(&self);

    /// Whether it asked for more replies, and whether nothing more is
    /// handed to it.
    fn state(&self) -> (bool, bool);
}

impl<Data> Awaited for Entry<Data> {
    fn cancel(&self) {
        self.done.set(true);
        self.unwatched();
        // Taken out before it is dropped: what its drop drops may cancel.
        let answered = self.answered.borrow_mut().take();
        drop(answered);
    }

    fn state(&self) -> (bool, bool) {
        (self.more, self.done.get())
    }
}

impl<Data> Entry<Data> {
    /// Its deadline's timer taken out of the loop.
    fn unwatched(&self) {
        if let Some(token) = self.deadline.take() {
            // A timer out of a loop that ended, or that fired, is out.
            let _ = self.handle.remove(token);
        }
    }

    /// `answered` handed to its callback with `data`, and the callback kept
    /// for the next reply unless `last`.
    fn hand(&self, answered: Result<Answer, Error>, last: bool, data: &mut Data) {
        let taken = self.answered.borrow_mut().take();
        if let Some(mut callback) = taken {
            if last {
                self.done.set(true);
            }
            callback(answered, data);
            if !self.done.get() {
                *self.answered.borrow_mut() = Some(callback);
            }
        }
    }
}

/// The connection and the calls it carries.
struct State<Data> {
    connection: Connection,
    /// Its descriptor as the loop watches it.
    watching: Watching<Rc<OwnedFd>>,
    /// The calls awaited, in the order they were made.
    awaited: VecDeque<Rc<Entry<Data>>>,
    /// Why it failed, once it did.
    failed: Option<Error>,
}

/// What a dispatcher, its source and its calls' timers share.
struct Shared<Data> {
    state: RefCell<State<Data>>,
    handle: LoopHandle<Data>,
    /// Whether the source is to be handed its events before the loop waits:
    /// replies read whole, or a failure to tell.
    held: Rc<Cell<bool>>,
    /// The source's registration.
    token: Cell<Option<RegistrationToken>>,
    /// Whether the dispatcher was dropped.
    closed: Cell<bool>,
}

/// A client of one Varlink service on the loop whose data is `Data`.
pub struct Dispatcher<Data> {
    shared: Rc<Shared<Data>>,
}

/// A call's awaited replies: dropped, its callback is dropped, never run
/// again, and its replies are read and dropped -- unless it was detached.
#[must_use = "a call whose pending reply is dropped is told nothing"]
pub struct Pending {
    entry: Rc<dyn Awaited>,
    /// Whether its call is answered without it.
    detached: bool,
}

impl Pending {
    /// Its call answered as it would have been, without the handle: for a
    /// call whose answer nothing need take back.
    pub fn detach(mut self) {
        self.detached = true;
    }
}

impl<Data> std::fmt::Debug for Dispatcher<Data> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.shared.state.try_borrow();
        formatter
            .debug_struct("Dispatcher")
            .field(
                "awaited",
                &state.as_ref().map(|state| state.awaited.len()).ok(),
            )
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (more, done) = self.entry.state();
        formatter
            .debug_struct("Pending")
            .field("more", &more)
            .field("done", &done)
            .field("detached", &self.detached)
            .finish()
    }
}

impl Drop for Pending {
    /// Its call told nothing more, unless it was detached.
    fn drop(&mut self) {
        if !self.detached {
            self.entry.cancel();
        }
    }
}

impl<Data> Drop for Dispatcher<Data> {
    /// Its connection's source taken out of the loop -- by its next
    /// dispatch, where it is dropped by its own source's callback -- and
    /// every call it carried told nothing more.
    fn drop(&mut self) {
        let shared = &self.shared;
        shared.closed.set(true);
        let awaited = std::mem::take(&mut shared.state.borrow_mut().awaited);
        for entry in awaited {
            entry.cancel();
        }
        if let Some(token) = shared.token.take() {
            // From its own source's callback, the loop refuses; the source
            // then leaves by what its callback returns.
            let _ = shared.handle.remove(token);
        }
    }
}

/// The connection's descriptor as a source, which the loop asks before it
/// waits whether it holds replies read whole or a failure to tell.
struct Source {
    descriptor: Generic<Rc<OwnedFd>, Infallible>,
    held: Rc<Cell<bool>>,
}

impl EventSource for Source {
    /// What the descriptor was ready for.
    type Event = Readiness;
    type Ret = PostAction;
    type Error = Infallible;

    const ASKED_BEFORE_SLEEP: bool = true;

    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> Result<PostAction, Infallible>
    where
        F: FnMut(Readiness) -> PostAction,
    {
        self.descriptor
            .process_events(readiness, token, |ready| Ok(callback(ready)))
    }

    fn register(
        &mut self,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.descriptor.register(poll, tokens)
    }

    fn reregister(
        &mut self,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.descriptor.reregister(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), atomos_event_loop::Error> {
        self.descriptor.unregister(poll)
    }

    fn before_sleep(&mut self) -> Result<bool, atomos_event_loop::Error> {
        Ok(self.held.get())
    }
}

impl<Data: 'static> Dispatcher<Data> {
    /// A dispatcher over the connected `stream`, its replies at most
    /// `limit` bytes long, descriptors taken beside them, on the loop of
    /// `handle`.
    ///
    /// # Errors
    ///
    /// [`Error::Watched`] and [`Error::Loop`].
    pub fn over(
        stream: UnixStream,
        limit: usize,
        handle: &LoopHandle<Data>,
    ) -> Result<Self, Error> {
        let copy = stream
            .try_clone()
            .map_err(|error| Error::Watched(Arc::new(error)))?;
        let descriptor = Generic::new(Rc::new(OwnedFd::from(copy)));
        let watching = descriptor.watching();
        let held = Rc::new(Cell::new(false));
        let shared = Rc::new(Shared {
            state: RefCell::new(State {
                connection: Connection::new(stream, limit, Descriptors::Taken),
                watching,
                awaited: VecDeque::new(),
                failed: None,
            }),
            handle: handle.clone(),
            held: Rc::clone(&held),
            token: Cell::new(None),
            closed: Cell::new(false),
        });
        let weak = Rc::downgrade(&shared);
        let token = handle
            .insert_source(
                Source { descriptor, held },
                move |readiness, data: &mut Data| dispatched(&weak, readiness, data),
            )
            .map_err(refused)?;
        shared.token.set(Some(token));
        Ok(Self { shared })
    }

    /// `call` sent with `descriptors` as a call that is answered, whatever
    /// its `oneway` says; its replies handed to `answered` on the loop, with
    /// the loop's data -- once, or where it asks for more, each until the
    /// last -- or [`Error::TimedOut`] once, where its first reply did not
    /// come within `within`. Nothing waits: what the socket does not take
    /// now is sent as it can.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the connection failed before, and
    /// [`Error::Loop`] where the loop refused the deadline's timer: the call
    /// is not sent.
    pub fn call(
        &self,
        mut call: Call,
        descriptors: Vec<OwnedFd>,
        within: Duration,
        answered: impl FnMut(Result<Answer, Error>, &mut Data) + 'static,
    ) -> Result<Pending, Error> {
        self.failure()?;
        call.oneway = false;
        let entry = Rc::new(Entry {
            handle: self.shared.handle.clone(),
            more: call.more,
            answered: RefCell::new(Some(Box::new(answered))),
            deadline: Cell::new(None),
            done: Cell::new(false),
        });
        let expiring = Rc::downgrade(&entry);
        let deadline = self
            .shared
            .handle
            .insert_source(Timer::from_duration(within), move |_, data: &mut Data| {
                if let Some(entry) = expiring.upgrade() {
                    entry.deadline.set(None);
                    entry.hand(Err(Error::TimedOut(within)), true, data);
                }
                TimeoutAction::Drop
            })
            .map_err(refused)?;
        entry.deadline.set(Some(deadline));
        let mut state = self.shared.state.borrow_mut();
        state.awaited.push_back(Rc::clone(&entry));
        state.connection.send(&call.json(), descriptors);
        self.shared.flush(&mut state);
        Ok(Pending {
            entry,
            detached: false,
        })
    }

    /// `call` sent with `descriptors` as a one-way call, which nothing
    /// answers, whatever its `oneway` and `more` say. Nothing waits.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] where the connection failed before: the call is
    /// not sent.
    pub fn send(&self, mut call: Call, descriptors: Vec<OwnedFd>) -> Result<(), Error> {
        self.failure()?;
        call.oneway = true;
        call.more = false;
        let mut state = self.shared.state.borrow_mut();
        state.connection.send(&call.json(), descriptors);
        self.shared.flush(&mut state);
        Ok(())
    }

    /// How many bytes wait to be sent: what a program that calls without
    /// end bounds itself by.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.shared.state.borrow().connection.queued()
    }

    /// Nothing, where the connection has not failed.
    fn failure(&self) -> Result<(), Error> {
        self.shared
            .state
            .borrow()
            .failed
            .clone()
            .map_or(Ok(()), Err)
    }
}

impl<Data> Shared<Data> {
    /// What is queued sent as far as the socket takes it, its descriptor
    /// watched for room to write while something is left; a failure kept,
    /// and the source to be handed its events, so that the loop tells it.
    fn flush(&self, state: &mut State<Data>) {
        let watched = match state.connection.flush() {
            Ok(all) => state
                .watching
                .watch(if all { Interest::READ } else { Interest::BOTH })
                .map_err(refused),
            Err(error) => Err(Error::Failed(Arc::new(error))),
        };
        if let Err(error) = watched {
            if state.failed.is_none() {
                state.failed = Some(error);
            }
            self.held.set(true);
        }
    }

    /// The next reply, with the call it answers and whether it is that
    /// call's last; none where none is read whole, or the connection
    /// failed -- which is kept.
    fn next(&self) -> Option<(Rc<Entry<Data>>, Answer, bool)> {
        let mut state = self.state.borrow_mut();
        if state.failed.is_some() {
            return None;
        }
        let answer = match client::replied(&mut state.connection) {
            Ok(Some(answer)) => answer,
            Ok(None) => return None,
            Err(error) => {
                state.failed = Some(Error::Failed(Arc::new(error)));
                return None;
            }
        };
        let last = !answer.reply.continues;
        let unawaited = match state.awaited.front() {
            None => Some("reply"),
            Some(entry) if !last && !entry.more => Some("further reply"),
            Some(_) => None,
        };
        if let Some(what) = unawaited {
            state.failed = Some(Error::Failed(Arc::new(connection::Error::Unexpected(what))));
            return None;
        }
        let entry = if last {
            state.awaited.pop_front()
        } else {
            state.awaited.front().cloned()
        }?;
        Some((entry, answer, last))
    }

    /// Every call still awaited told why the connection failed, once, in
    /// order; whether it failed.
    fn failed(&self, data: &mut Data) -> bool {
        let (failure, awaited) = {
            let mut state = self.state.borrow_mut();
            let Some(failure) = state.failed.clone() else {
                return false;
            };
            (failure, std::mem::take(&mut state.awaited))
        };
        for entry in awaited {
            entry.unwatched();
            entry.hand(Err(failure.clone()), true, data);
        }
        true
    }
}

/// What the loop found the connection ready for, handled with `data`: what
/// is queued sent, the replies read handed on, at most [`ROUND`], and a
/// failure told; whether the source stays.
fn dispatched<Data>(
    weak: &Weak<Shared<Data>>,
    readiness: Readiness,
    data: &mut Data,
) -> PostAction {
    let Some(shared) = weak.upgrade() else {
        return PostAction::Remove;
    };
    if readiness.writable {
        shared.flush(&mut shared.state.borrow_mut());
    }
    if readiness.readable {
        for _ in 0..ROUND {
            // A dispatcher dropped by a callback reads nothing more.
            let Some((entry, answer, last)) =
                (!shared.closed.get()).then(|| shared.next()).flatten()
            else {
                break;
            };
            entry.unwatched();
            entry.hand(Ok(answer), last, data);
        }
    }
    if shared.failed(data) || shared.closed.get() {
        return PostAction::Remove;
    }
    shared
        .held
        .set(shared.state.borrow().connection.holds_message());
    PostAction::Continue
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use atomos_event_loop::EventLoop;
    use atomos_json::{Map, json};
    use atomos_testkit::timeout::Timeout;
    use proptest::collection::vec;
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{Dispatcher, Error, Pending, ROUND};
    use crate::client::Answer;
    use crate::connection::{Connection, Descriptors, Filled};
    use crate::message::{Call, Message, Reply};

    /// What the calls of a test were handed: each call's number, and the
    /// reply's number, or the failure said.
    type Heard = Vec<(u32, Result<u64, String>)>;

    /// A dispatcher on a loop of its own, and the service's end.
    fn connected() -> (EventLoop<Heard>, Dispatcher<Heard>, UnixStream) {
        let event_loop = EventLoop::new().expect("a loop");
        let (ours, service) = UnixStream::pair().expect("a socket pair");
        let dispatcher = Dispatcher::over(ours, 1 << 16, &event_loop.handle()).expect("over");
        (event_loop, dispatcher, service)
    }

    /// What call `call` keeps of each reply it is handed.
    fn kept(call: u32) -> impl FnMut(Result<Answer, Error>, &mut Heard) + 'static {
        move |answered, heard| {
            heard.push((
                call,
                answered
                    .map(|answer| answer.reply.parameters["n"].as_u64().unwrap_or(u64::MAX))
                    .map_err(|error| atomos_error::said(&error)),
            ));
        }
    }

    /// A call of a test's interface, asking for more where `more`.
    fn asked(more: bool) -> Call {
        let mut call = Call::new("org.example.Thing.Get", Map::new());
        call.more = more;
        call
    }

    /// Call `number` made, its first reply awaited for half a minute.
    fn made(dispatcher: &Dispatcher<Heard>, number: u32, more: bool) -> Pending {
        dispatcher
            .call(
                asked(more),
                Vec::new(),
                Timeout::Answer.duration(),
                kept(number),
            )
            .expect("made")
    }

    /// Reply `n` written by the service, continuing where `continues`.
    fn replied(service: &UnixStream, n: u64, continues: bool) {
        let mut reply = Reply::new(Map::new());
        reply.parameters.insert("n".to_owned(), json!(n));
        reply.continues = continues;
        let mut bytes = reply.json();
        bytes.push(0);
        let mut service = service;
        service.write_all(&bytes).expect("written");
    }

    /// The loop dispatched `times`, none waiting.
    fn dispatched(event_loop: &mut EventLoop<Heard>, heard: &mut Heard, times: usize) {
        for _ in 0..times {
            event_loop
                .dispatch(Some(Duration::ZERO), heard)
                .expect("dispatched");
        }
    }

    /// Verifies: REQ-BUS-168.
    /// Technique: state-transition, a call answered and nothing after.
    /// Oracle: specification, Varlink's one reply to a call.
    #[test]
    fn a_reply_is_handed_to_its_call_once() {
        let (mut event_loop, dispatcher, service) = connected();
        let pending = made(&dispatcher, 1, false);
        replied(&service, 7, false);
        let mut heard = Heard::new();
        dispatched(&mut event_loop, &mut heard, 3);
        assert_eq!(heard, [(1, Ok(7))]);
        assert_eq!(
            format!("{pending:?}"),
            "Pending { more: false, done: true, detached: false }"
        );
        assert_eq!(
            format!("{dispatcher:?}"),
            "Dispatcher { awaited: Some(0), .. }"
        );
    }

    /// Verifies: REQ-BUS-168.
    /// Technique: state-transition, a handle let go of before the reply.
    /// Oracle: specification, `Pending::detach`.
    #[test]
    fn a_detached_call_is_handed_its_reply_without_its_handle() {
        let (mut event_loop, dispatcher, service) = connected();
        made(&dispatcher, 1, false).detach();
        replied(&service, 7, false);
        let mut heard = Heard::new();
        dispatched(&mut event_loop, &mut heard, 3);
        assert_eq!(heard, [(1, Ok(7))]);
    }

    /// Verifies: REQ-BUS-168.
    /// Technique: state-transition, a stream to its last reply, and calls
    /// in turn. Oracle: specification, Varlink's `more` and `continues`.
    #[test]
    fn each_reply_of_a_stream_is_handed_on_until_its_last_and_then_the_next_call_s() {
        let (mut event_loop, dispatcher, service) = connected();
        let _stream = made(&dispatcher, 1, true);
        let _next = made(&dispatcher, 2, false);
        replied(&service, 10, true);
        replied(&service, 11, true);
        replied(&service, 12, false);
        replied(&service, 20, false);
        let mut heard = Heard::new();
        dispatched(&mut event_loop, &mut heard, 2);
        assert_eq!(heard, [(1, Ok(10)), (1, Ok(11)), (1, Ok(12)), (2, Ok(20))]);
    }

    /// Verifies: REQ-BUS-168.
    /// Technique: boundary, a stream of a round's replies and more.
    /// Oracle: specification, the module's fairness.
    #[test]
    fn replies_past_a_round_are_handed_on_before_the_loop_waits() {
        let (mut event_loop, dispatcher, service) = connected();
        let _stream = made(&dispatcher, 1, true);
        let past = u64::try_from(ROUND).expect("a count") + 4;
        for n in 0..past {
            replied(&service, n, n + 1 < past);
        }
        let mut heard = Heard::new();
        event_loop
            .dispatch(Some(Duration::ZERO), &mut heard)
            .expect("dispatched");
        assert_eq!(heard.len(), ROUND);
        // Held whole, the rest is handed on without a wait.
        event_loop
            .dispatch(Some(Timeout::Answer.duration()), &mut heard)
            .expect("dispatched");
        assert_eq!(heard.len(), ROUND + 4);
    }

    /// Verifies: REQ-BUS-168.
    /// Technique: boundary, a deadline of nought.
    /// Oracle: specification, the module's deadline and order.
    #[test]
    fn a_call_not_answered_in_time_is_told_so_once_and_its_late_reply_is_dropped() {
        let (mut event_loop, dispatcher, service) = connected();
        let _late = dispatcher
            .call(asked(false), Vec::new(), Duration::ZERO, kept(1))
            .expect("made");
        let mut heard = Heard::new();
        dispatched(&mut event_loop, &mut heard, 1);
        assert_eq!(
            heard,
            [(1, Err(format!("no reply came within {:?}", Duration::ZERO)))]
        );
        let _next = made(&dispatcher, 2, false);
        replied(&service, 10, false);
        replied(&service, 20, false);
        dispatched(&mut event_loop, &mut heard, 2);
        assert_eq!(heard[1..], [(2, Ok(20))]);
    }

    /// Verifies: REQ-BUS-168.
    /// Technique: fault-injection, a service that ends its side, and one that
    /// replies to nothing or continues a call that asked for no more.
    /// Oracle: specification, the module's failures.
    #[test]
    fn a_failure_ends_every_call_awaited_once_and_refuses_every_call_after() {
        let (mut event_loop, dispatcher, service) = connected();
        let _first = made(&dispatcher, 1, false);
        let _second = made(&dispatcher, 2, true);
        // Its side ended with the calls unread: dropped, the socket would
        // reset the connection instead (ECONNRESET), as the kernel does for
        // data no one read.
        service.shutdown(std::net::Shutdown::Write).expect("shut");
        let mut heard = Heard::new();
        dispatched(&mut event_loop, &mut heard, 2);
        let failed = "the connection failed: the peer ended the connection".to_owned();
        assert_eq!(heard, [(1, Err(failed.clone())), (2, Err(failed.clone()))]);
        let refused = dispatcher
            .call(asked(false), Vec::new(), Duration::ZERO, kept(3))
            .map(drop)
            .map_err(|error| atomos_error::said(&error));
        assert_eq!(refused, Err(failed.clone()));
        let sent = dispatcher
            .send(asked(false), Vec::new())
            .map_err(|error| atomos_error::said(&error));
        assert_eq!(sent, Err(failed));
        for (pending, unawaited) in [
            (
                false,
                "the connection failed: a reply came where none is answered",
            ),
            (
                true,
                "the connection failed: a further reply came where none is answered",
            ),
        ] {
            let (mut event_loop, dispatcher, service) = connected();
            let _made = pending.then(|| made(&dispatcher, 1, false));
            replied(&service, 1, true);
            let mut heard = Heard::new();
            dispatched(&mut event_loop, &mut heard, 2);
            let refused = dispatcher
                .send(asked(false), Vec::new())
                .map_err(|error| atomos_error::said(&error));
            assert_eq!(refused, Err(unawaited.to_owned()));
            assert_eq!(
                heard,
                if pending {
                    vec![(1, Err(unawaited.to_owned()))]
                } else {
                    Vec::new()
                }
            );
        }
    }

    /// Verifies: REQ-BUS-168.
    /// Technique: scenario, a service that reads nothing until its socket
    /// is full, so that no call is sent whole. Oracle: specification, the
    /// module's "nothing here waits": the test would not end otherwise.
    #[test]
    fn calls_to_a_service_that_reads_nothing_return_at_once_and_are_sent_as_it_reads() {
        let (mut event_loop, dispatcher, service) = connected();
        let mut parameters = Map::new();
        parameters.insert("long".to_owned(), json!("x".repeat(60 * 1024)));
        let mut pendings = Vec::new();
        while dispatcher.queued() == 0 {
            let call = Call::new("org.example.Thing.Get", parameters.clone());
            pendings.push(
                dispatcher
                    .call(call, Vec::new(), Timeout::Answer.duration(), kept(1))
                    .expect("made"),
            );
        }
        // Sent one-way, whatever it asked.
        dispatcher.send(asked(true), Vec::new()).expect("queued");
        let mut connection = Connection::new(
            service.try_clone().expect("a copy"),
            1 << 20,
            Descriptors::Refused,
        );
        let mut heard = Heard::new();
        let mut read = Vec::new();
        while read.len() < pendings.len() + 1 {
            if let Some(received) = connection.received().expect("read") {
                read.push(received.message);
            } else if connection.fill().expect("filled") == Filled::Waiting {
                dispatched(&mut event_loop, &mut heard, 1);
            }
        }
        assert_eq!(dispatcher.queued(), 0);
        let Some(Message::Call(last)) = read.last() else {
            panic!("a call came last: {read:?}");
        };
        assert!(last.oneway && !last.more, "{last:?}");
        assert_eq!(heard, []);
    }

    /// Verifies: REQ-BUS-168.
    /// Technique: state-transition, a dispatcher dropped by the callback
    /// it runs. Oracle: specification, the module's dropped dispatcher.
    #[test]
    fn a_dispatcher_dropped_by_its_own_callback_hands_nothing_more() {
        /// The loop's data: the dispatcher, and the calls that were handed
        /// a reply.
        struct Held(Option<Dispatcher<Held>>, Vec<u64>);
        let mut event_loop = EventLoop::<Held>::new().expect("a loop");
        let (ours, service) = UnixStream::pair().expect("a socket pair");
        let dispatcher = Dispatcher::over(ours, 1 << 16, &event_loop.handle()).expect("over");
        let call = |n: u32| {
            move |answered: Result<Answer, Error>, held: &mut Held| {
                held.1.push(u64::from(n));
                if answered.is_ok() {
                    held.0 = None;
                }
            }
        };
        let _first = dispatcher
            .call(
                asked(false),
                Vec::new(),
                Timeout::Answer.duration(),
                call(1),
            )
            .expect("made");
        let _second = dispatcher
            .call(
                asked(false),
                Vec::new(),
                Timeout::Answer.duration(),
                call(2),
            )
            .expect("made");
        replied(&service, 1, false);
        replied(&service, 2, false);
        let mut held = Held(Some(dispatcher), Vec::new());
        for _ in 0..3 {
            event_loop
                .dispatch(Some(Duration::ZERO), &mut held)
                .expect("dispatched");
        }
        assert_eq!(held.1, [1]);
        assert!(held.0.is_none());
    }

    /// Verifies: REQ-BUS-168.
    /// Technique: fault-injection, a service gone before a call is sent,
    /// and a loop that ended. Oracle: the kernel's `EPIPE`, and the loop's
    /// own refusal.
    #[test]
    fn a_call_that_cannot_be_sent_is_told_so_on_the_loop_and_an_ended_loop_refuses() {
        let (mut event_loop, dispatcher, service) = connected();
        drop(service);
        let _unsent = made(&dispatcher, 1, false);
        let mut heard = Heard::new();
        dispatched(&mut event_loop, &mut heard, 1);
        assert_eq!(
            heard,
            [(
                1,
                Err(
                    "the connection failed: the connection's socket failed: Broken pipe (os \
                     error 32)"
                        .to_owned()
                )
            )]
        );
        let (event_loop, dispatcher, _service) = connected();
        drop(event_loop);
        let said = |error: Error| atomos_error::said(&error);
        let ended = "the loop refused the connection: the event loop has ended".to_owned();
        assert_eq!(
            dispatcher
                .call(asked(false), Vec::new(), Duration::ZERO, kept(1))
                .map(drop)
                .map_err(said),
            Err(ended.clone())
        );
        let (ours, _theirs) = UnixStream::pair().expect("a socket pair");
        let gone = EventLoop::<Heard>::new().expect("a loop");
        let handle = gone.handle();
        drop(gone);
        assert_eq!(
            Dispatcher::over(ours, 1, &handle).map(drop).map_err(said),
            Err(ended)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BUS-168.
        /// Technique: property, calls of every shape made in a row. Oracle:
        /// specification, Varlink's order: each call's replies are its own
        /// and in turn, each handed once.
        #[test]
        fn every_reply_is_handed_once_to_the_call_it_answers(
            further in vec(0_u64..4, 1..8),
        ) {
            let (mut event_loop, dispatcher, service) = connected();
            let mut pendings = Vec::new();
            let mut expected = Heard::new();
            for (call, more) in (1..).zip(&further) {
                pendings.push(made(&dispatcher, call, *more > 0));
                for n in 0..=*more {
                    replied(&service, n, n < *more);
                    expected.push((call, Ok(n)));
                }
            }
            let mut heard = Heard::new();
            dispatched(&mut event_loop, &mut heard, expected.len() + 1);
            prop_assert_eq!(heard, expected);
            prop_assert_eq!(pendings.len(), further.len());
        }

        /// Verifies: REQ-BUS-168.
        /// Technique: property, calls whose pending replies are dropped
        /// before the replies come. Oracle: specification, `Pending`.
        #[test]
        fn a_call_whose_pending_reply_is_dropped_is_handed_nothing(
            dropped in vec(any::<bool>(), 1..8),
        ) {
            let (mut event_loop, dispatcher, service) = connected();
            let pendings: Vec<Option<Pending>> = (1..)
                .zip(&dropped)
                .map(|(call, gone)| {
                    let pending = made(&dispatcher, call, false);
                    (!*gone).then_some(pending)
                })
                .collect();
            let mut expected = Heard::new();
            for ((call, gone), n) in (1..).zip(&dropped).zip(0..) {
                replied(&service, n, false);
                if !*gone {
                    expected.push((call, Ok(n)));
                }
            }
            let mut heard = Heard::new();
            dispatched(&mut event_loop, &mut heard, 2);
            prop_assert_eq!(heard, expected);
            prop_assert_eq!(pendings.len(), dropped.len());
        }
    }
}
