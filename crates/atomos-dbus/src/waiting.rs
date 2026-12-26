// SPDX-License-Identifier: Apache-2.0

//! How a program waits for what comes on its connections: the one way,
//! which cannot sleep over a message read already.
//!
//! A connection reads what its socket has in chunks, and a chunk may hold
//! more than the read was for: the answer a call waited for with a signal
//! or another's call behind it, the first call of a peer with the end of
//! its authentication. What is read is the connection's, and the socket
//! never says it again. A program that waited on the socket alone would
//! sleep while a whole message waited to be handled -- until more came, or
//! its caller gave up. So the socket is handed out for nothing but a wait
//! that asks first: a connection, or a client made of one, is a
//! [`Watched`], whose [`Watch`] carries the socket together with whether
//! something is held already, and the two ways to wait on one honour it:
//!
//! - [`Wait`], one `poll(2)` over watches and any other descriptors a
//!   program has (a listener, a signalfd, an eventfd, a pidfd): while a
//!   watch holds something it does not wait, though it still asks the
//!   kernel, so that every other descriptor's readiness is told in the same
//!   turn and none is starved by a busy connection;
//! - [`Source`], a watched thing in an [`atomos_event_loop`] loop, the
//!   compositor's and the notifications daemon's: asked before every wait
//!   of the loop ([`EventSource::before_sleep`]), it has its callback run
//!   at once while anything is held.
//!
//! A client that keeps work of its own beside its connection's -- a queue
//! of what it made of messages, a state to be read again -- says so in
//! its watch ([`Watch::or_held`]).
//!
//! A connection whose stream broke -- a header that breaks the protocol, a
//! write cut short -- stays held, so that its next receive says so at once:
//! a program that reads a failure from a connection ends it, or takes its
//! source out of the loop, and never waits on it again, which would not
//! wait at all.

use std::cell::RefCell;
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_event_loop::{EventSource, Generic, Poll, PostAction, Token, TokenFactory};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

/// What a program waits on for D-Bus: a connection's socket, readable when
/// more came, and whether a message is held already, which the socket will
/// not say. Made by [`Watched::watch`]; its socket goes nowhere but into
/// [`Wait`] and [`Source`].
#[derive(Debug, Clone, Copy)]
pub struct Watch<'a> {
    socket: BorrowedFd<'a>,
    held: bool,
}

impl<'a> Watch<'a> {
    /// The watch of a connection's `socket`: `held` where it holds a whole
    /// message read already.
    pub(crate) const fn of(socket: BorrowedFd<'a>, held: bool) -> Self {
        Self { socket, held }
    }

    /// A descriptor that holds nothing it read -- an eventfd, a pipe, a
    /// signalfd -- as a watch, for an interface that takes either: ready
    /// when the kernel says so, and never before.
    #[must_use]
    pub const fn descriptor(file: BorrowedFd<'a>) -> Self {
        Self::of(file, false)
    }

    /// The same watch, held also where `also` holds: for a client that
    /// keeps work of its own beside its connection's.
    #[must_use]
    pub const fn or_held(self, also: bool) -> Self {
        Self {
            socket: self.socket,
            held: self.held || also,
        }
    }

    /// Whether something is held already: a wait on it returns at once.
    #[must_use]
    pub const fn held(&self) -> bool {
        self.held
    }
}

/// A connection, or a client made of one: what [`Wait`] and [`Source`]
/// wait on.
pub trait Watched {
    /// Its socket, and whether it holds anything already.
    fn watch(&self) -> Watch<'_>;
}

/// Where a watch or a descriptor stands in a [`Wait`], to ask its
/// [`Ready`] for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place(usize);

/// One wait of a program on its watches and its other descriptors, by
/// `poll(2)`, made up place by place and then waited.
#[derive(Debug, Default)]
pub struct Wait<'a> {
    descriptors: Vec<PollFd<'a>>,
    held: Vec<bool>,
}

impl<'a> Wait<'a> {
    /// A wait on nothing yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            descriptors: Vec::new(),
            held: Vec::new(),
        }
    }

    /// `watch` waited on: ready once its socket is readable, hung up or
    /// failed, or at once where it holds something already.
    pub fn watch(&mut self, watch: Watch<'a>) -> Place {
        self.descriptors
            .push(PollFd::from_borrowed_fd(watch.socket, PollFlags::IN));
        self.held.push(watch.held);
        Place(self.held.len() - 1)
    }

    /// `file` waited on for `events`, as `poll(2)` waits: an empty set waits
    /// for its hang-up or failure alone.
    pub fn descriptor(&mut self, file: BorrowedFd<'a>, events: PollFlags) -> Place {
        self.descriptors
            .push(PollFd::from_borrowed_fd(file, events));
        self.held.push(false);
        Place(self.held.len() - 1)
    }

    /// Waits until a place is ready or `longest` has passed -- never, for
    /// `None` --, and not at all where a watch holds something: `poll(2)`
    /// is asked then with no time, so that what the other places have is
    /// told too. A signal that interrupts the wait does not end it: it
    /// waits on for what is left.
    ///
    /// # Errors
    ///
    /// What `poll(2)` failed with but an interruption: it fails only for
    /// the kernel's memory, every descriptor here being open and the
    /// timeout its own.
    pub fn until(mut self, longest: Option<Duration>) -> Result<Ready, Errno> {
        let held = self.held.iter().any(|held| *held);
        let longest = if held { Some(Duration::ZERO) } else { longest };
        // A wait longer than an `Instant` counts is a wait without end.
        let end = longest.and_then(|longest| Instant::now().checked_add(longest));
        retry_on_intr(|| {
            let left = end.map(|end| Timespec::from(end.saturating_duration_since(Instant::now())));
            atomos_syscall::event::poll(&mut self.descriptors, left.as_ref())
        })?;
        Ok(Ready {
            events: self
                .descriptors
                .iter()
                .zip(&self.held)
                .map(|(descriptor, held)| {
                    if *held {
                        descriptor.revents() | PollFlags::IN
                    } else {
                        descriptor.revents()
                    }
                })
                .collect(),
        })
    }
}

/// What a [`Wait`] found, place by place; it borrows nothing, so that the
/// program may read from what it waited on at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ready {
    events: Vec<PollFlags>,
}

impl Ready {
    /// Whether `place` is ready: something to read or held, a hang-up, a
    /// failure, or what else it was waited on for.
    #[must_use]
    pub fn is_ready(&self, place: Place) -> bool {
        !self.events(place).is_empty()
    }

    /// What `place` is ready for, as `poll(2)` says it; a watch that holds
    /// something is readable. `place` is one this wait made; for one past
    /// its places, nothing.
    #[must_use]
    pub fn events(&self, place: Place) -> PollFlags {
        self.events
            .get(place.0)
            .copied()
            .unwrap_or_else(PollFlags::empty)
    }
}

/// A watched thing, shared, as a source of an [`atomos_event_loop`] loop:
/// its callback is handed `()` whenever the connection's socket is
/// readable, hung up or failed, and before the loop waits at all while
/// anything is held ([`EventSource::before_sleep`]). The callback reads
/// from the thing through its own share of it.
///
/// The loop waits on a duplicate of the socket (`F_DUPFD_CLOEXEC`), which
/// the source closes as it leaves the loop: the connection itself stays
/// whose it is.
#[derive(Debug)]
pub struct Source<T> {
    watched: Rc<RefCell<T>>,
    socket: Generic<OwnedFd>,
}

impl<T: Watched> Source<T> {
    /// `watched` as a source, waited on once it is in a loop.
    ///
    /// # Errors
    ///
    /// Where `watched` is borrowed mutably now, or its socket cannot be
    /// duplicated.
    pub fn new(watched: Rc<RefCell<T>>) -> Result<Self, io::Error> {
        let socket = {
            let held = watched.try_borrow().map_err(io::Error::other)?;
            held.watch().socket.try_clone_to_owned()?
        };
        Ok(Self {
            watched,
            socket: Generic::new(socket),
        })
    }
}

impl<T: Watched> EventSource for Source<T> {
    type Event = ();
    type Ret = io::Result<PostAction>;

    fn process_events<C>(&mut self, token: Token, callback: C) -> Result<PostAction, io::Error>
    where
        C: FnMut(()) -> Result<PostAction, io::Error>,
    {
        self.socket.process_events(token, callback)
    }

    fn register(
        &mut self,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.socket.register(poll, tokens)
    }

    fn reregister(
        &mut self,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.socket.reregister(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), atomos_event_loop::Error> {
        self.socket.unregister(poll)
    }

    fn before_sleep(&mut self) -> Result<Option<Token>, atomos_event_loop::Error> {
        let held = self
            .watched
            .try_borrow()
            .map_err(|_| atomos_event_loop::Error::Busy)?
            .watch()
            .held();
        Ok(self.socket.token().filter(|_| held))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::io::Write as _;
    use std::num::NonZeroU32;
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_event_loop::{EventLoop, PostAction, TimeoutAction, Timer};
    use atomos_syscall::event::PollFlags;
    use atomos_testkit::timeout::Timeout;

    use super::{Source, Wait, Watch, Watched as _};
    use crate::authentication::Guid;
    use crate::connection::Error;
    use crate::message::{Kind, Message};
    use crate::peer_to_peer::PeerConnection;

    const GUID: Guid = Guid::new([0x5a; 16]);
    const WITHIN: Duration = Timeout::Answer.duration();

    /// What a client writes to authenticate, asking for no descriptors.
    const AUTHENTICATION: &[u8] = b"\0AUTH EXTERNAL\r\nDATA\r\nBEGIN\r\n";

    /// A call of the client's, of `serial`.
    fn call(serial: u32) -> Vec<u8> {
        Message::method_call("/a", "Ask")
            .and_then(|call| call.with_interface("org.example.Peer"))
            .and_then(|call| call.encode(NonZeroU32::new(serial).expect("a serial")))
            .expect("a call")
    }

    /// The server's end of a connection whose client wrote `after` in the
    /// same write as the end of its authentication -- read with it, so
    /// that the socket never says it --, and the client's raw end.
    fn holding(after: &[u8]) -> (PeerConnection, UnixStream) {
        let (server, mut client) = UnixStream::pair().expect("a pair");
        let bytes = [AUTHENTICATION, after].concat();
        assert_eq!(client.write(&bytes).expect("written"), bytes.len());
        let server = PeerConnection::accept(OwnedFd::from(server), GUID, WITHIN).expect("accepted");
        (server, client)
    }

    /// Verifies: REQ-BUS-149. Technique: fault-injection, partition.
    /// Oracle: specification.
    ///
    /// The forced order: the call is read with the authentication, and
    /// nothing more comes. A wait without a bound that returns at the
    /// patience's timer, the connection not ready, slept over it.
    #[test]
    fn a_wait_on_a_connection_that_holds_a_message_returns_at_once_ready_and_tells_the_rest() {
        let (mut server, _client) = holding(&call(1));
        assert!(server.watch().held());
        let timer = Timeout::Answer.timer();
        let mut wait = Wait::new();
        let connection = wait.watch(server.watch());
        let patience = wait.descriptor(timer.as_fd(), PollFlags::IN);
        let ready = wait.until(None).expect("waited");
        assert!(ready.is_ready(connection), "the held call was slept over");
        assert!(
            !ready.is_ready(patience),
            "the wait waited its patience out"
        );
        // Beside descriptors that are ready and one that is not.
        let (quiet, _quiet_writer) = std::io::pipe().expect("a pipe");
        let (written, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"x").expect("written");
        let mut wait = Wait::new();
        let connection = wait.watch(server.watch());
        let silent = wait.descriptor(quiet.as_fd(), PollFlags::IN);
        let readable = wait.descriptor(written.as_fd(), PollFlags::IN);
        let ready = wait.until(Some(WITHIN)).expect("waited");
        assert_eq!(ready.events(connection), PollFlags::IN);
        assert_eq!(ready.events(readable), PollFlags::IN);
        assert!(!ready.is_ready(silent));
        let came = server.receive(Duration::ZERO).expect("received");
        assert_eq!(came.map(|came| came.kind()), Some(Kind::MethodCall));
        // Taken, nothing is held, and the socket has nothing: not ready.
        assert!(!server.watch().held());
        let mut wait = Wait::new();
        let connection = wait.watch(server.watch());
        let ready = wait.until(Some(Duration::ZERO)).expect("waited");
        assert!(!ready.is_ready(connection));
    }

    /// Verifies: REQ-BUS-149. Technique: partition. Oracle: specification.
    #[test]
    fn a_descriptor_holds_nothing_and_a_client_s_own_work_holds_its_watch() {
        let (quiet, _writer) = std::io::pipe().expect("a pipe");
        let plain = Watch::descriptor(quiet.as_fd());
        assert!(!plain.held());
        assert!(plain.or_held(true).held());
        assert!(!plain.or_held(false).held());
        let timer = Timeout::Answer.timer();
        let mut wait = Wait::new();
        let place = wait.watch(plain.or_held(true));
        let patience = wait.descriptor(timer.as_fd(), PollFlags::IN);
        let ready = wait.until(None).expect("not waited at all");
        assert!(ready.is_ready(place));
        assert!(
            !ready.is_ready(patience),
            "the wait waited its patience out"
        );
        // Held no more, the pipe is not ready; a place this wait never made
        // is nothing of its.
        let mut wait = Wait::new();
        let place = wait.watch(plain);
        let ready = wait.until(Some(Duration::ZERO)).expect("waited");
        assert!(!ready.is_ready(place));
        assert!(ready.events(super::Place(7)).is_empty());
    }

    /// Verifies: REQ-BUS-150. Technique: fault-injection, state-transition.
    /// Oracle: specification.
    ///
    /// The source's callback is run at the first dispatch, though its
    /// socket has nothing, while a call read with the authentication is
    /// held -- a dispatch without a bound, which a wait would end only at
    /// the patience's timer --; then for what the socket brings; and not
    /// once it left the loop.
    #[test]
    fn a_loop_runs_a_connection_s_source_without_waiting_while_it_holds_a_message() {
        let (server, mut client) = holding(&call(1));
        let server = Rc::new(RefCell::new(server));
        let mut event_loop = EventLoop::<Vec<Kind>>::new().expect("a loop");
        let reading = Rc::clone(&server);
        event_loop
            .handle()
            .insert_source(
                Source::new(Rc::clone(&server)).expect("a source"),
                move |(), came: &mut Vec<Kind>| {
                    while let Some(message) = reading
                        .borrow_mut()
                        .receive(Duration::ZERO)
                        .map_err(std::io::Error::other)?
                    {
                        came.push(message.kind());
                    }
                    // Its third message asks it to be registered again, its
                    // fourth to leave.
                    Ok(match came.len() {
                        3 => PostAction::Reregister,
                        4 => PostAction::Remove,
                        _ => PostAction::Continue,
                    })
                },
            )
            .expect("inserted");
        let waited = Rc::new(Cell::new(false));
        let out = Rc::clone(&waited);
        let _patience = event_loop
            .handle()
            .insert_source(Timer::from_duration(WITHIN), move |_, _| {
                out.set(true);
                TimeoutAction::Drop
            })
            .expect("the patience's timer");
        let mut came = Vec::new();
        event_loop.dispatch(None, &mut came).expect("a turn");
        assert_eq!(came, [Kind::MethodCall], "the held call was slept over");
        assert!(!waited.get(), "the turn waited its patience out");
        for (serial, count) in [(2, 2), (3, 3), (4, 4)] {
            client.write_all(&call(serial)).expect("written");
            event_loop
                .dispatch(Some(WITHIN), &mut came)
                .expect("a turn");
            assert_eq!(came.len(), count, "the socket's call");
        }
        // Gone from the loop: what comes is no turn's.
        client.write_all(&call(5)).expect("written");
        event_loop
            .dispatch(Some(Duration::ZERO), &mut came)
            .expect("a turn");
        assert_eq!(came.len(), 4);
        let unread = server.borrow_mut().receive(WITHIN).expect("received");
        assert_eq!(
            unread.map(|unread| unread.serial()),
            Some(NonZeroU32::new(5))
        );
    }

    /// Verifies: REQ-BUS-150. Technique: fault-injection. Oracle:
    /// specification.
    #[test]
    fn a_source_whose_connection_is_borrowed_is_neither_made_nor_asked() {
        let (server, _client) = holding(&[]);
        let server = Rc::new(RefCell::new(server));
        let borrowed = server.borrow_mut();
        assert!(Source::new(Rc::clone(&server)).is_err());
        drop(borrowed);
        let mut event_loop = EventLoop::<()>::new().expect("a loop");
        event_loop
            .handle()
            .insert_source(
                Source::new(Rc::clone(&server)).expect("a source"),
                |(), (): &mut ()| Ok(PostAction::Continue),
            )
            .expect("inserted");
        let borrowed = server.borrow_mut();
        let asked = event_loop.dispatch(Some(Duration::ZERO), &mut ());
        assert!(
            matches!(asked, Err(atomos_event_loop::Error::Busy)),
            "{asked:?}"
        );
        drop(borrowed);
        event_loop
            .dispatch(Some(Duration::ZERO), &mut ())
            .expect("asked once let go");
    }

    /// Verifies: REQ-BUS-151. Technique: partition, fault-injection.
    /// Oracle: specification.
    ///
    /// A header's start that breaks the protocol, read with the end of the
    /// authentication: held, so that a wait returns at once, and reported
    /// by the next receive, after which the stream is broken for good. One
    /// header for each way its start can break: an order no byte names,
    /// fields longer than an array may be, a message longer than a message
    /// may be. Less than a header's start, or a whole header with its body
    /// still to come, is nothing held.
    #[test]
    fn a_header_that_breaks_the_protocol_is_held_and_reported_by_the_next_receive() {
        let header = |order: u8, body: u32, fields: u32| {
            let mut header = vec![order, 1, 0, 1];
            header.extend(body.to_le_bytes());
            header.extend(1_u32.to_le_bytes());
            header.extend(fields.to_le_bytes());
            header
        };
        for broken in [
            header(b'x', 0, 0),
            header(b'l', 0, (64 << 20) + 1),
            header(b'l', 128 << 20, 0),
        ] {
            let (mut server, _client) = holding(&broken);
            assert!(server.pending(), "{broken:?}");
            assert!(server.watch().held(), "{broken:?}");
            let reported = server.receive(WITHIN);
            assert!(matches!(reported, Err(Error::Message(_))), "{reported:?}");
            assert!(server.pending());
            let again = server.receive(WITHIN);
            assert!(matches!(again, Err(Error::Broken)), "{again:?}");
        }
        let whole = call(1);
        for unfinished in [&whole[..15], &whole[..16], &whole[..whole.len() - 1]] {
            let (server, _client) = holding(unfinished);
            assert!(!server.pending(), "{unfinished:?}");
            assert!(!server.watch().held(), "{unfinished:?}");
        }
    }
}
