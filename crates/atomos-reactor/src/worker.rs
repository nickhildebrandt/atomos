// SPDX-License-Identifier: Apache-2.0

//! One thread of a reactor: its listener, its connections and its
//! wakeup, waited for on its own event loop; its pool of blocks, its
//! deadlines, kept in a store of the loop's one kind
//! ([`atomos_event_loop::Deadlines`]), and its counts.
//!
//! A turn of the loop waits until a socket is ready, a deadline is due or
//! a connection that spent its budget waits to be served again, and hands
//! out what is ready: a listener's connections accepted, up to a bound a
//! turn, by atomos-serving's accepting (the one accept step,
//! D-20261226-2153), its pause after a failure ended early by a close, and
//! each held to its source's share by atomos-serving's census; a
//! connection's bytes read, its handler served and its answer
//! sent, up to its budget of bytes a turn, so that one connection that
//! never stops sending cannot keep the thread from the others. A
//! connection whose answer the kernel had no room for is watched for room
//! to write until it is sent, and reads on only while what it queued is
//! below its bound. One that finds the pool lent out waits, reading
//! nothing, until a block is given back.
//!
//! What a connection waits for besides its socket is one state of its own
//! ([`Awaiting`]), its place in at most one of the thread's two lists, the
//! next turn's and the pool's; a list's entry is served only where its
//! connection's state confirms it. Whatever step of a connection fails
//! severs it with that step and its cause ([`Severed`]): counted by cause
//! and said at the first, second, fourth connection of a cause and on, as
//! its handler is told it failed.

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::mpsc::SyncSender;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::nonblocking::{Step, Want};
use atomos_event_loop::{
    DeadlineKey, Deadlines, EventLoop, Generic, Interest, LoopHandle, Ping, PostAction,
    RegistrationToken, make_ping,
};
use atomos_monotonic::Now;
use atomos_peer::User;
use atomos_serving::Place;
use atomos_serving::accepting::{Accepted, Accepting, Closing, Descriptor, Listener, Taken};
use atomos_syscall::net::{self, Shutdown, SocketAddrAny, sockopt};
use atomos_syscall_process::Errno;

use crate::buffers::Pool;
use crate::connection::{Came, Held, Input, Io, Output, RECORD, Socket, Transport};
use crate::counts::Counts;
use crate::severing::Severed;
use crate::{Ending, Error, Handler, Peer, Phase, Service, Settings, Sources, Verdict};

/// The most connections one turn accepts from the listener: the rest are
/// accepted at the next turn, after the connections ready now are served.
const ACCEPTS_A_TURN: usize = 64;

/// How long a listener rests after a failure to accept -- the process
/// having no descriptor to spare, above all -- before it tries again,
/// unless a connection of its thread closes first: nginx's delay after
/// `EMFILE` (`accept_mutex_delay`). A thread that holds no connection has
/// none to close, and the listener's share of the group's connections
/// waits on it.
const RETRY_ACCEPT: Duration = Duration::from_millis(500);

/// The bytes a lingering connection reads at once, and lets go.
const DRAIN: usize = 4_096;

/// A thread's state: the data its loop hands every callback.
struct Worker<S: Service> {
    thread: usize,
    settings: Arc<Settings<S>>,
    counts: Arc<Counts>,
    handle: LoopHandle<Self>,
    /// The connections, each in a box of its own: one is taken from its
    /// place while it is driven, and put back, at every event -- a move of
    /// a pointer rather than of the connection (measurement 0568).
    connections: Vec<Option<Box<Connection<S::Handler>>>>,
    /// The places no connection holds.
    vacant: Vec<usize>,
    held: usize,
    pool: Pool,
    /// A TLS record's room, which a connection's answer is gathered in.
    record: Vec<u8>,
    /// The connections' deadlines, each with its connection's place.
    deadlines: Deadlines<usize>,
    /// The places of the connections to serve at the next turn, each
    /// confirmed by its connection's [`Awaiting::Turn`]: a place taken out
    /// of the list since, or by another connection, is passed over.
    again: Vec<usize>,
    /// The places of the connections that found no block in the pool, each
    /// confirmed by its connection's [`Awaiting::Block`].
    parked: Vec<usize>,
    /// The listener's place in the loop.
    listening: RegistrationToken,
    /// What tells the listener's accepting that a connection closed.
    closing: Closing,
    /// A connection closed while the listener rested: its rest ends at the
    /// turn's end.
    freed: bool,
    /// The events of this turn.
    events: u64,
    stopping: bool,
}

/// One connection of a thread.
struct Connection<H> {
    /// The source's count, given back as the connection goes -- first of
    /// all, before its handler is dropped.
    _place: Place,
    handler: H,
    transport: Transport,
    token: Option<RegistrationToken>,
    input: Input,
    output: Output,
    peer: Peer,
    /// The phase it is in.
    phase: Phase,
    /// Its handler set its phase since its deadline was set: the phase's
    /// deadline is set once its answer is all sent.
    phased: bool,
    /// The send progress deadline, while an answer waits: renewed as the
    /// kernel takes its bytes ([`crate::Bounds::send`]).
    sending: Option<Instant>,
    /// The end of its life: [`crate::Bounds::lifetime`] after it was
    /// accepted.
    ends: Instant,
    deadline: Option<DeadlineKey>,
    /// Whether it goes on, or is closed once its answer is sent.
    course: Course,
    /// It read nothing more as its answer waited: what it has is to be
    /// served first as it is driven again.
    stalled: bool,
    /// What it waits for besides its socket: its one place among the
    /// thread's lists.
    waiting: Awaiting,
}

/// What a connection waits for besides its socket: the one list of its
/// thread's it is in, where it is in one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Awaiting {
    /// Its socket alone.
    Socket,
    /// The next turn: it spent its budget, or left what it read for room
    /// its answer took.
    Turn,
    /// A block of the pool: it reads nothing until one is given back.
    Block,
}

/// Whether a connection goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Course {
    /// It reads and is served.
    Open,
    /// Its handler said to close it once its answer is sent.
    Closing,
    /// The peer sends no more: it is closed once its answer is sent.
    Ended,
    /// Its handler closed it and its answer is sent: its sending is shut,
    /// and what the peer still sends is read and let go until the peer
    /// ends, or a bound of time or bytes is reached -- so that the close
    /// leaves nothing unread for the kernel to answer with a reset, which
    /// would cost the peer the answer it has not read (RFC 9112 section
    /// 9.6).
    Lingering {
        /// The bytes it read and let go so far.
        drained: usize,
    },
}

/// What driving a connection came to.
enum Driven {
    Kept,
    Closed(Ending),
}

/// What a connection's last read in a turn came to, which decides how it
/// is watched once the turn is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Read {
    /// Nothing was read: what it left was served first, or it read no more.
    Nothing,
    /// Bytes came: `more` where they filled the room -- what it left may
    /// wait in the TLS session, where the socket says nothing of it --,
    /// else all the socket and the session held were read, and the socket
    /// says when more comes.
    Bytes {
        /// Whether they filled the room.
        more: bool,
    },
    /// The read must wait for what the transport wants first.
    Waits(Want),
    /// Its input filled its block, its handler using none of it: it cannot
    /// be served.
    Overflowed,
}

/// Runs a reactor's thread, `made`, until it is stopped; its wakeup is
/// sent back on `started` once it waits.
pub(crate) fn run<S: Service>(
    made: Made<S>,
    started: &SyncSender<Result<Ping, Error>>,
) -> Result<(), Error> {
    let Made {
        mut event_loop,
        mut worker,
        wakeup,
    } = made;
    // The reactor waits for this message; where it is gone, so is the
    // reactor, and the thread stops at its next turn.
    let _ = started.send(Ok(wakeup));
    while !worker.stopping {
        let unwaited = worker.unwaited();
        worker.events = 0;
        let dispatched = if unwaited {
            event_loop.dispatch(Some(Duration::ZERO), &mut worker)
        } else {
            // The next deadline handed as it is: the loop arms its timer
            // descriptor again only where that deadline moves
            // (measurement 0568).
            let until = worker.deadlines.next_deadline();
            event_loop.dispatch_until(until, &mut worker)
        };
        dispatched.map_err(Error::Loop)?;
        worker.expire();
        worker.unpark();
        worker.serve_again();
        worker.mind_listener();
        worker.counts.turn(worker.events, unwaited);
    }
    worker.close_all();
    Ok(())
}

/// A thread's loop and state, made.
pub(crate) struct Made<S: Service> {
    event_loop: EventLoop<Worker<S>>,
    worker: Worker<S>,
    /// What wakes the loop to stop it.
    wakeup: Ping,
}

/// Thread `thread`'s loop and state, its `listener` and wakeup in the
/// loop; the listener waited on exclusively where `shared`, as every
/// thread waits on it.
pub(crate) fn make<S: Service>(
    thread: usize,
    (listener, shared): (OwnedFd, bool),
    settings: Arc<Settings<S>>,
    counts: Arc<Counts>,
) -> Result<Made<S>, Error> {
    accepting_from(thread, (Descriptor(listener), shared), settings, counts)
}

/// [`make`], its listener any that hands a connection with its peer's
/// address: a test's, whose accept fails as the test says.
fn accepting_from<S: Service, L: Listener<Stream = Taken> + 'static>(
    thread: usize,
    (listener, shared): (L, bool),
    settings: Arc<Settings<S>>,
    counts: Arc<Counts>,
) -> Result<Made<S>, Error> {
    let event_loop = EventLoop::on(Arc::clone(&settings.clock)).map_err(Error::Loop)?;
    let handle = event_loop.handle();
    let (ping, wakeup) = make_ping().map_err(Error::Loop)?;
    handle
        .insert_source(wakeup, |(), worker: &mut Worker<S>| {
            worker.stopping = true;
        })
        .map_err(Error::Loop)?;
    let accepting = Accepting::new(listener, &format!("reactor thread {thread}"))
        .at_once(ACCEPTS_A_TURN)
        .pausing(RETRY_ACCEPT, RETRY_ACCEPT);
    let accepting = if shared {
        accepting.exclusive()
    } else {
        accepting
    };
    let closing = accepting.closing();
    let listening = handle
        .insert_source(accepting, |accepted, worker: &mut Worker<S>| {
            worker.events += 1;
            match accepted {
                Accepted::Connection(Taken { socket, peer }) => worker.admit(socket, peer),
                Accepted::Refused { .. } => worker.counts.refused_accept(),
                // A listener shut for reading leaves the thread's loop: the
                // thread accepts nothing more, which is said once and counted.
                Accepted::Shut((priority, message, line)) => {
                    worker.counts.listener_shut();
                    atomos_journal::say(priority, message, line);
                }
                // A rest's end is no failure: the counts say the rest.
                Accepted::Resumed(_) => {}
            }
        })
        .map_err(Error::Loop)?;
    let bounds = &settings.bounds;
    let pool = Pool::new(bounds.block, bounds.blocks, bounds.kept);
    let worker = Worker {
        thread,
        counts,
        handle,
        connections: Vec::new(),
        vacant: Vec::new(),
        held: 0,
        pool,
        record: Vec::with_capacity(RECORD),
        deadlines: Deadlines::new(),
        again: Vec::new(),
        parked: Vec::new(),
        listening,
        closing,
        freed: false,
        events: 0,
        stopping: false,
        settings,
    };
    Ok(Made {
        event_loop,
        worker,
        wakeup: ping,
    })
}

impl<S: Service> Worker<S> {
    /// Now, on the reactor's clock: its loop's.
    fn now(&self) -> Instant {
        self.settings.clock.now()
    }

    /// Whether the next wait only looks: a connection waits to be served
    /// again. Else it lasts until the next deadline, or for ever; the
    /// listener's rest is a timer of the loop's own.
    fn unwaited(&self) -> bool {
        // A block given back after the parked were looked at serves one
        // of them at once.
        let unparks = !self.parked.is_empty() && self.pool.available() > 0;
        !self.again.is_empty() || unparks
    }

    /// The connection `socket` of `peer` taken in, where its source and
    /// the thread are below their bounds and it can be served; dropped
    /// where it is not -- counted, and where it failed, said.
    fn admit(&mut self, socket: OwnedFd, peer: SocketAddrAny) {
        let taken = match self.admission(&socket, peer) {
            Ok(Some((peer, place))) => self.take_in(socket, peer, place),
            Ok(None) => Ok(()),
            Err(severed) => Err(severed),
        };
        if let Err(severed) = taken {
            self.sever(&severed);
        }
    }

    /// Who `socket`, of `peer`, is and its place in the census, where the
    /// thread and its source are below their bounds: none, counted, where
    /// either is not.
    ///
    /// # Errors
    ///
    /// [`Severed::Unnamed`], [`Severed::Unaddressed`]: the kernel could
    /// not say who it is.
    fn admission(
        &self,
        socket: &OwnedFd,
        peer: SocketAddrAny,
    ) -> Result<Option<(Peer, Place)>, Severed> {
        if self.held >= self.settings.bounds.connections {
            self.counts.refused_full();
            return Ok(None);
        }
        let admitted = match &self.settings.census {
            Sources::Addresses(census) => {
                let address = SocketAddr::try_from(peer).map_err(Severed::Unaddressed)?;
                census
                    .admit(&address.ip().into(), || false)
                    .map(|place| (Peer::Address(address), place))
            }
            Sources::Users(census) => {
                let user = User::of(socket).map_err(Severed::Unnamed)?;
                census
                    .admit(&user, || false)
                    .map(|place| (Peer::User(user), place))
            }
        };
        Ok(admitted.inspect_err(|_| self.counts.refused_source()).ok())
    }

    /// `socket` of `peer`, admitted to `place`, taken into the loop and
    /// served what came with it -- but a TLS one, served as its first bytes
    /// are ready to be read.
    ///
    /// # Errors
    ///
    /// [`Severed::Watch`] where the loop refused it: the connection is
    /// dropped.
    fn take_in(&mut self, socket: OwnedFd, peer: Peer, place: Place) -> Result<(), Severed> {
        if let Peer::Address(_) = peer {
            // Its answers sent as they are queued; one that refuses is
            // served all the same, its answers coalesced.
            let _ = sockopt::set_tcp_nodelay(&socket, true);
        }
        let source = Generic::<_, Infallible>::new(Rc::new(socket));
        let held = source.watching();
        // A TLS session is begun at the peer's first bytes.
        let transport = if self.settings.tls.is_some() {
            Transport::Silent(held)
        } else {
            Transport::Plain(held)
        };
        let at = self
            .vacant
            .last()
            .copied()
            .unwrap_or(self.connections.len());
        let token = self
            .handle
            .insert_source(source, move |_, worker: &mut Self| Ok(worker.ready(at)))
            .map_err(Severed::Watch)?;
        let _ = self.vacant.pop_if(|last| *last == at);
        let held = self.connections.len().max(at + 1);
        self.connections.resize_with(held, || None);
        let now = self.now();
        let handler = self.settings.service.connected(self.thread, &peer);
        let mut connection = Box::new(Connection {
            handler,
            transport,
            token: Some(token),
            input: Input::default(),
            output: Output::default(),
            peer,
            _place: place,
            phase: Phase::Head,
            phased: false,
            sending: None,
            ends: later(now, self.settings.bounds.lifetime),
            deadline: None,
            course: Course::Open,
            stalled: false,
            waiting: Awaiting::Socket,
        });
        self.arm(at, &mut connection, now);
        self.connections[at] = Some(connection);
        self.held += 1;
        self.counts.accepted();
        // A connection's first bytes may have come with it -- but a TLS
        // one's begin its session, and are read as the loop says they are
        // ready: one that says nothing holds no session.
        let plain = matches!(
            self.connections[at]
                .as_ref()
                .map(|connection| &connection.transport),
            Some(Transport::Plain(_))
        );
        if plain && !self.serve_place(at) {
            self.remove(at);
        }
        Ok(())
    }

    /// The connection at `place` is ready: served; taken out of the loop
    /// where it ended.
    fn ready(&mut self, place: usize) -> PostAction {
        self.events += 1;
        if self.serve_place(place) {
            return PostAction::Continue;
        }
        // The loop drops its source.
        self.forget(place);
        PostAction::Remove
    }

    /// The connection at `place` driven, and whether it is kept. One that
    /// is not is ended, but still in its place, for its caller to take
    /// out.
    fn serve_place(&mut self, place: usize) -> bool {
        let taken = self.connections[place].take();
        taken.is_none_or(|mut connection| {
            let kept = match self.drive(place, &mut connection) {
                Driven::Kept => true,
                Driven::Closed(ending) => {
                    self.end(&mut connection, ending);
                    false
                }
            };
            self.connections[place] = Some(connection);
            kept
        })
    }

    /// A connection's handshake carried on, what came read and served
    /// up to the turn's budget, and its answer sent; what it is watched
    /// for set from where it stands. A failure of a step of it ends it,
    /// counted and said by its cause.
    fn drive(&mut self, place: usize, connection: &mut Connection<S::Handler>) -> Driven {
        self.driven(place, connection).unwrap_or_else(|severed| {
            self.sever(&severed);
            Driven::Closed(Ending::Failed)
        })
    }

    /// `severed` counted by its cause, and said where its count is one a
    /// run of them says.
    fn sever(&self, severed: &Severed) {
        let count = self.counts.severed(severed.cause());
        if let Some((priority, message, line)) = severed.said(self.thread, count) {
            atomos_journal::say(priority, message, line);
        }
    }

    /// [`Worker::drive`].
    ///
    /// # Errors
    ///
    /// [`Severed`]: the step of the connection that failed.
    fn driven(
        &mut self,
        place: usize,
        connection: &mut Connection<S::Handler>,
    ) -> Result<Driven, Severed> {
        if let Course::Lingering { drained } = &mut connection.course {
            let most = self.settings.bounds.linger_bytes;
            return drain(connection.transport.held(), drained, most);
        }
        if connection.waiting == Awaiting::Block {
            // A connection that waits for a block is watched for nothing:
            // its socket ready is its peer's reset or hang-up, which would
            // wake the loop at every turn until it is ended.
            if connection.transport.held().interest() == Interest::HANG_UP {
                return Err(Severed::HungUp);
            }
            // Ready to write: its answer is sent on. It still waits for a
            // block, its place still in the pool's list, which serves it
            // once one is given back -- in that list once, however often
            // room comes.
        }
        // Its first bytes came, or its end: its TLS session begun.
        if let (Transport::Silent(held), Some(acceptor)) =
            (&connection.transport, &self.settings.tls)
        {
            let session = acceptor
                .session(Socket(held.clone()))
                .map_err(Severed::Session)?;
            connection.transport = Transport::Tls(Box::new(session));
        }
        if let Transport::Tls(session) = &mut connection.transport
            && !session.is_established()
            && let Step::Wants(want) = session.handshake().map_err(Severed::Handshake)?
        {
            return watched(
                connection,
                interest(want == Want::Read, want == Want::Write),
            );
        }
        // An answer queued when it was driven, whatever event drives it: what
        // its handler left for want of room is served once it is sent.
        let answered = !connection.output.is_empty();
        let taken = connection.output.taken();
        let record = &mut self.record;
        connection
            .output
            .flush(&mut connection.transport, &mut self.pool, record)
            .map_err(Severed::Send)?;
        let last = self.read_and_serve(place, connection)?;
        if last == Read::Overflowed {
            return Ok(Driven::Closed(Ending::Overflow));
        }
        let answering = answered || !connection.output.is_empty();
        let record = &mut self.record;
        let waits = connection
            .output
            .flush(&mut connection.transport, &mut self.pool, record)
            .map_err(Severed::Send)?;
        let sent = waits.is_none();
        connection.input.release(&mut self.pool);
        let left = !connection.input.is_empty() && connection.course != Course::Closing;
        if sent && answering && left {
            // An answer is sent, and what the connection read is not all
            // served: its handler may have waited for room, and what it
            // left may be all the peer sends -- served again at the next
            // turn rather than at the peer's next bytes, or never.
            connection.stalled = true;
            self.queue_again(place, connection);
        } else if sent && left && self.pool.available() == 0 {
            // Its handler had no room: the pool is lent out. What it left
            // is served first once it has one.
            connection.stalled = true;
            self.park(place, connection);
        } else if sent {
            connection.stalled = false;
            match connection.course {
                Course::Closing => return self.linger(place, connection),
                Course::Ended => return Ok(Driven::Closed(Ending::Peer)),
                Course::Open | Course::Lingering { .. } => {}
            }
        }
        self.reckon(place, connection, taken);
        self.watch(place, connection, last, waits)
    }

    /// `connection`, at `place`, due where its answer stands once it is
    /// driven, the kernel having taken `taken` bytes of its queue all told
    /// before. While an answer waits, the send progress deadline
    /// ([`crate::Bounds::send`]): set as it begins to wait, then moved on
    /// by each byte the kernel takes at [`crate::Bounds::send_rate`], never
    /// further than the bound from now -- one renewal a drive in which the
    /// kernel took any, none for one in which it took nothing. Once it is
    /// all sent, or where none waits, the deadline of its phase from now,
    /// where its handler set one or it was sending.
    fn reckon(&mut self, place: usize, connection: &mut Connection<S::Handler>, taken: u64) {
        let bounds = &self.settings.bounds;
        if connection.output.is_empty() {
            let sent = connection.sending.take().is_some();
            if std::mem::take(&mut connection.phased) || sent {
                let now = self.now();
                self.arm(place, connection, now);
            }
            return;
        }
        let progress = connection.output.taken().saturating_sub(taken);
        let at = match connection.sending {
            None => later(self.now(), bounds.send),
            Some(at) if progress > 0 => {
                later(at, share(progress, bounds.send_rate)).min(later(self.now(), bounds.send))
            }
            Some(_) => return,
        };
        connection.sending = Some(at);
        let due = at.min(connection.ends);
        self.due(place, connection, due);
    }

    /// What came read and served, up to the turn's budget, what the
    /// connection left as its answer waited first: the last read.
    ///
    /// # Errors
    ///
    /// [`Severed::Read`].
    fn read_and_serve(
        &mut self,
        place: usize,
        connection: &mut Connection<S::Handler>,
    ) -> Result<Read, Severed> {
        // Read from the settings, not a clone of their `Arc`, whose count
        // every thread's connections would write at each event.
        let (mut budget, output) = (self.settings.bounds.turn, self.settings.bounds.output);
        // What it read and did not serve as its answer waited is served
        // first, whether the peer sends more or not -- unless its handler
        // closed it.
        let mut leftover = connection.stalled
            && !connection.input.is_empty()
            && connection.course != Course::Closing;
        connection.stalled = false;
        let mut last = Read::Nothing;
        loop {
            if connection.output.queued() >= output {
                connection.stalled = true;
                return Ok(last);
            }
            if !std::mem::take(&mut leftover) {
                if connection.course != Course::Open {
                    return Ok(last);
                }
                let read = connection
                    .input
                    .read(&mut connection.transport, &mut self.pool, budget)
                    .map_err(Severed::Read)?;
                match read {
                    Came::Bytes { count, more } => {
                        budget = budget.saturating_sub(count);
                        last = Read::Bytes { more };
                    }
                    Came::Ended => {
                        connection.course = Course::Ended;
                        last = Read::Nothing;
                    }
                    Came::Waits(want) => return Ok(Read::Waits(want)),
                    Came::NoBlock => {
                        self.counts.refused_buffer();
                        self.park(place, connection);
                        return Ok(Read::Nothing);
                    }
                    Came::Full => return Ok(Read::Overflowed),
                }
            }
            let unused = connection.input.bytes().len();
            if self.serve(connection) == Verdict::Close {
                connection.course = Course::Closing;
            }
            // A handler that used nothing of what came while an answer
            // waits has no room for its next: it is served again once the
            // answer is sent, and reads no more until then -- else its
            // input would fill and end it.
            if connection.input.bytes().len() == unused && !connection.output.is_empty() {
                connection.stalled = true;
                return Ok(last);
            }
            // All the socket and the session held was read: read on only
            // once the socket says it has more, as a bare level-triggered
            // loop reads -- a read more a request, answered `EAGAIN`, cost
            // a tenth of the requests a processor second (measurement
            // 0395).
            if last == (Read::Bytes { more: false }) {
                return Ok(last);
            }
            if budget == 0 && connection.course == Course::Open {
                self.counts.spent();
                self.queue_again(place, connection);
                return Ok(last);
            }
        }
    }

    /// What `connection`, at `place`, is watched for once driven, its `last`
    /// read made and its answer sent but what its transport `waits` for:
    /// read while it is open and reads on; written to while its answer
    /// waits for room, or a read must write first. A connection that reads
    /// nothing more is not woken by what it would read -- its end, or a
    /// peer that sends and never reads -- at every turn. Served again at
    /// the next turn where its last read filled its room.
    fn watch(
        &mut self,
        place: usize,
        connection: &mut Connection<S::Handler>,
        last: Read,
        waits: Option<Want>,
    ) -> Result<Driven, Severed> {
        let reads = connection.course == Course::Open
            && !connection.stalled
            && connection.waiting != Awaiting::Block;
        // Over TLS, what a read had no room for, and what the session read
        // ahead, stays in the session, where the socket says nothing of
        // it: read at the next turn. A part of a record read ahead is read
        // again too, once: that read answers nothing, costs one `read(2)`
        // the socket has nothing for, and leaves the connection waiting on
        // the socket for the rest -- it does not come back, so no spin.
        if reads && last == (Read::Bytes { more: true }) {
            self.queue_again(place, connection);
        }
        // An answer that waits is watched for what its transport waits for:
        // a TLS write that must read first is woken by something to read,
        // never by the room to write the socket has.
        watched(
            connection,
            interest(
                reads || waits == Some(Want::Read),
                waits == Some(Want::Write) || last == Read::Waits(Want::Write),
            ),
        )
    }

    /// `connection`, at `place`, closed by its handler and its answer
    /// sent, made to linger: its handler told, its sending shut -- a TLS
    /// session's `close_notify` first -- and what the peer still sends let
    /// go until the peer ends, or for [`crate::Bounds::linger`] at most.
    ///
    /// # Errors
    ///
    /// [`Severed::Shut`]: its handler is told it failed. [`Severed::Watch`],
    /// [`Severed::Read`]: its handler was told it closed, as its sending
    /// was shut.
    fn linger(
        &mut self,
        place: usize,
        connection: &mut Connection<S::Handler>,
    ) -> Result<Driven, Severed> {
        close_session(connection);
        net::shutdown(connection.transport.held(), Shutdown::Write).map_err(Severed::Shut)?;
        self.told(connection, Ending::Closed);
        connection.course = Course::Lingering { drained: 0 };
        connection.sending = None;
        let at = later(self.now(), self.settings.bounds.linger);
        self.due(place, connection, at);
        let mut drained = 0;
        let most = self.settings.bounds.linger_bytes;
        let driven = drain(connection.transport.held(), &mut drained, most);
        connection.course = Course::Lingering { drained };
        driven
    }

    /// `connection`, at `place`, served again once the pool has a block.
    fn park(&mut self, place: usize, connection: &mut Connection<S::Handler>) {
        if connection.waiting != Awaiting::Block {
            connection.waiting = Awaiting::Block;
            self.parked.push(place);
        }
    }

    /// The connections that waited for a block served again at this turn,
    /// where the pool has one now.
    fn unpark(&mut self) {
        if self.pool.available() == 0 {
            return;
        }
        for place in std::mem::take(&mut self.parked) {
            // A place taken since holds another connection, or none.
            if let Some(connection) = self.connections[place].as_mut()
                && connection.waiting == Awaiting::Block
            {
                connection.waiting = Awaiting::Turn;
                self.again.push(place);
            }
        }
    }

    /// The listener's rest ended where a connection of its thread closed
    /// during it: a descriptor is free again. Its accepting rests it after
    /// a failure, for [`RETRY_ACCEPT`] at most.
    fn mind_listener(&mut self) {
        if std::mem::take(&mut self.freed) {
            // A listener the loop no longer holds has no rest to end; one
            // the kernel would not watch again rests on until its timer.
            let _ = self.handle.update(self.listening);
        }
    }

    /// The connection's handler served with what it has; its phase and
    /// count of requests taken from what it said, its phase's deadline set
    /// once it is driven ([`Worker::reckon`]).
    fn serve(&mut self, connection: &mut Connection<S::Handler>) -> Verdict {
        let mut io = Io {
            input: &mut connection.input,
            output: &mut connection.output,
            pool: &mut self.pool,
            bounds: &self.settings.bounds,
            phase: None,
            served: 0,
            ended: connection.course == Course::Ended,
            transport: &connection.transport,
            peer: &connection.peer,
            thread: self.thread,
        };
        let verdict = connection.handler.serve(&mut io);
        let (phase, served) = (io.phase, io.served);
        if served > 0 {
            self.counts.requests(served);
        }
        if let Some(phase) = phase {
            connection.phase = phase;
            connection.phased = true;
        }
        verdict
    }

    /// `connection`, at `place`, served again at the next turn -- unless it
    /// waits for a block, which serves it once one is given back.
    fn queue_again(&mut self, place: usize, connection: &mut Connection<S::Handler>) {
        if connection.waiting == Awaiting::Socket {
            connection.waiting = Awaiting::Turn;
            self.again.push(place);
        }
    }

    /// The connections to serve at this turn served.
    fn serve_again(&mut self) {
        for place in std::mem::take(&mut self.again) {
            // A place taken out of the list since, or by another
            // connection, is passed over.
            let Some(connection) = self.connections[place].as_mut() else {
                continue;
            };
            if connection.waiting != Awaiting::Turn {
                continue;
            }
            connection.waiting = Awaiting::Socket;
            if !self.serve_place(place) {
                self.remove(place);
            }
        }
    }

    /// The deadline of the connection at `place` set from its phase, begun
    /// at `since`, and the end of its life.
    fn arm(&mut self, place: usize, connection: &mut Connection<S::Handler>, since: Instant) {
        let bounds = &self.settings.bounds;
        let phase = match connection.phase {
            Phase::Head => bounds.head,
            Phase::Body => bounds.body,
            Phase::Idle => bounds.idle,
        };
        let at = later(since, phase).min(connection.ends);
        self.due(place, connection, at);
    }

    /// `connection`, at `place`, due `at`: its entry in the thread's
    /// deadlines moved there in one step where it holds one -- a deadline
    /// set anew at each request (measurement 0568) --, else inserted.
    fn due(&mut self, place: usize, connection: &mut Connection<S::Handler>, at: Instant) {
        let moved = connection
            .deadline
            .and_then(|key| self.deadlines.reschedule(key, at));
        connection.deadline = Some(moved.unwrap_or_else(|| self.deadlines.insert(at, place)));
    }

    /// The connections whose deadline passed, closed.
    fn expire(&mut self) {
        let now = self.now();
        while let Some((_, place)) = self.deadlines.take_due(now) {
            // A lingering connection's time is up: it was closed, not
            // expired.
            let lingering = self.connections[place]
                .as_ref()
                .is_some_and(|connection| matches!(connection.course, Course::Lingering { .. }));
            if !lingering {
                self.counts.expired();
            }
            self.close_place(place, Ending::Deadline);
        }
    }

    /// The connection at `place`, where one is, ended by `ending` and
    /// taken out.
    fn close_place(&mut self, place: usize, ending: Ending) {
        let taken = self.connections[place].take();
        let Some(mut taken) = taken else { return };
        self.end(&mut taken, ending);
        self.connections[place] = Some(taken);
        self.remove(place);
    }

    /// `connection` ended: its handler told -- but where it lingers, which
    /// was told as it began to -- and its buffers given back, its deadline
    /// cancelled.
    fn end(&mut self, connection: &mut Connection<S::Handler>, ending: Ending) {
        if !matches!(connection.course, Course::Lingering { .. }) {
            self.finish(connection, ending);
        }
        let _ = connection
            .deadline
            .take()
            .and_then(|key| self.deadlines.cancel(key));
    }

    /// `connection`'s serving finished: a TLS session's `close_notify`
    /// sent where the kernel has room -- the peer is told the end is the
    /// end, as far as it can be -- its handler told why, its buffers given
    /// back.
    fn finish(&mut self, connection: &mut Connection<S::Handler>, ending: Ending) {
        close_session(connection);
        self.told(connection, ending);
    }

    /// `connection`'s handler told why it ended, its buffers given back.
    fn told(&mut self, connection: &mut Connection<S::Handler>, ending: Ending) {
        connection.handler.ended(ending);
        connection.input.consume(usize::MAX);
        connection.input.release(&mut self.pool);
        connection.output.release(&mut self.pool);
    }

    /// The ended connection at `place` taken out of the loop and dropped.
    fn remove(&mut self, place: usize) {
        let token = self.connections[place]
            .as_mut()
            .and_then(|connection| connection.token.take());
        // A source already gone from the loop is stale: nothing is left to
        // take out.
        let _ = token.map(|token| self.handle.remove(token));
        self.forget(place);
    }

    /// The connection at `place` dropped, its place vacant.
    fn forget(&mut self, place: usize) {
        self.connections[place] = None;
        self.vacant.push(place);
        self.held -= 1;
        self.counts.closed();
        self.freed |= self.closing.closed();
    }

    /// Every connection ended: the thread stops.
    fn close_all(&mut self) {
        for place in 0..self.connections.len() {
            self.close_place(place, Ending::Stopped);
        }
    }
}

/// What a connection that reads where `reads` says and writes where
/// `writes` says is watched for: neither is its hang-up alone.
const fn interest(reads: bool, writes: bool) -> Interest {
    Interest {
        readable: reads,
        writable: writes,
        exceptional: false,
    }
}

/// `connection` watched for `interest`: kept.
///
/// # Errors
///
/// [`Severed::Watch`] where the loop refused.
fn watched<H>(connection: &Connection<H>, interest: Interest) -> Result<Driven, Severed> {
    let held = connection.transport.held();
    held.watch(interest).map_err(Severed::Watch)?;
    Ok(Driven::Kept)
}

/// `connection`'s TLS session's `close_notify` sent, where it has one
/// begun and the kernel has room: its peer told the end is the end, as
/// far as it can be.
fn close_session<H>(connection: &mut Connection<H>) {
    if let Transport::Tls(session) = &mut connection.transport
        && session.is_established()
    {
        let _ = session.close();
    }
}

/// What a lingering connection's peer still sent, read from `held` and
/// let go, `drained` the bytes so far: it ends where the peer ended its
/// sending, or where it sent more than `most`
/// ([`crate::Bounds::linger_bytes`]); else it waits for more.
///
/// # Errors
///
/// [`Severed::Read`]: the read failed -- the peer reset it, as one that
/// closes with an answer unread does. [`Severed::Watch`].
fn drain(held: &Held, drained: &mut usize, most: usize) -> Result<Driven, Severed> {
    let mut room = [0_u8; DRAIN];
    loop {
        let read = atomos_syscall::io::read(held, &mut room);
        if read == Err(Errno::AGAIN) {
            held.watch(Interest::READ).map_err(Severed::Watch)?;
            return Ok(Driven::Kept);
        }
        // Its failure severs it by that cause; its end ends it, its answer
        // sent already.
        let count = read.map_err(|errno| Severed::Read(io::Error::from(errno)))?;
        *drained = drained.saturating_add(count);
        if count == 0 || *drained > most {
            return Ok(Driven::Closed(Ending::Closed));
        }
    }
}

/// The time the kernel taking `bytes` moves a send progress deadline on,
/// at `rate` bytes a second.
fn share(bytes: u64, rate: NonZeroU32) -> Duration {
    let nanoseconds = u128::from(bytes) * 1_000_000_000 / u128::from(rate.get());
    Duration::from_nanos(u64::try_from(nanoseconds).unwrap_or(u64::MAX))
}

/// `by` after `at`: a bound past a century is a century, as far as the
/// clock can say.
fn later(at: Instant, by: Duration) -> Instant {
    /// A century: further than any connection lives.
    const CENTURY: Duration = Duration::from_hours(100 * 365 * 24);
    at.checked_add(by.min(CENTURY)).unwrap_or(at)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read as _, Write as _};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use atomos_monotonic::{Monotonic, Moved, Now};
    use atomos_serving::accepting::{Descriptor, Listener};
    use atomos_serving::{Caps, Census};
    use atomos_syscall::net::{self, AddressFamily, SocketType, Waiting, sockopt};
    use atomos_syscall_process::Errno;

    use super::{Awaiting, Made, Taken, Worker, accepting_from, share};
    use crate::counts::Counts;
    use crate::{
        Bounds, Cause, Handler, Io, Peer, Phase, Service, Settings, Sources, Verdict, sockets,
    };

    /// A service whose connections are closed at once.
    struct Closing;

    impl Service for Closing {
        type Handler = Closing;

        fn connected(&self, _thread: usize, _peer: &Peer) -> Closing {
            Closing
        }
    }

    impl Handler for Closing {
        fn serve(&mut self, _io: &mut Io<'_>) -> Verdict {
            Verdict::Close
        }
    }

    /// Each connection answered with a byte, then closed.
    struct Answering;

    impl Service for Answering {
        type Handler = Answering;

        fn connected(&self, _thread: usize, _peer: &Peer) -> Answering {
            Answering
        }
    }

    impl Handler for Answering {
        fn serve(&mut self, io: &mut Io<'_>) -> Verdict {
            let _ = io.send(b"a");
            Verdict::Close
        }
    }

    /// A thread's loop and state of [`Closing`] under `bounds`, its
    /// listener on the loopback.
    fn worker(bounds: Bounds) -> Made<Closing> {
        let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let (mut listeners, _) =
            sockets::listeners(loopback, 1, 16, None, crate::UNSENT).expect("a listener");
        made(listeners.remove(0), bounds)
    }

    /// The caps of a test's census: four connections a source.
    fn caps() -> Caps {
        Caps::per_source(std::num::NonZeroU32::MIN.saturating_add(3))
    }

    /// A thread's loop and state of [`Closing`] under `bounds`, with
    /// `listener`.
    fn made(listener: OwnedFd, bounds: Bounds) -> Made<Closing> {
        let census = Sources::Addresses(Census::new(caps()));
        made_counting(listener, bounds, census, Arc::new(Monotonic))
    }

    /// A thread's loop and state of [`Closing`] under `bounds`, with
    /// `listener`, counting its sources in `census`, on `clock`.
    fn made_counting(
        listener: OwnedFd,
        bounds: Bounds,
        census: Sources,
        clock: Arc<dyn Now + Send + Sync>,
    ) -> Made<Closing> {
        made_serving(Closing, Descriptor(listener), bounds, census, clock)
    }

    /// A thread's loop and state of `service` under `bounds`, accepting
    /// from `listener`, counting its sources in `census`, on `clock`.
    fn made_serving<S: Service, L: Listener<Stream = Taken> + 'static>(
        service: S,
        listener: L,
        bounds: Bounds,
        census: Sources,
        clock: Arc<dyn Now + Send + Sync>,
    ) -> Made<S> {
        let settings = Arc::new(Settings {
            service,
            bounds,
            tls: None,
            census,
            clock,
        });
        let counts = Arc::new(Counts::default());
        accepting_from(0, (listener, false), settings, counts).expect("made")
    }

    /// Decision 0381's rest, by atomos-serving's accepting: a listener
    /// whose `accept(2)` fails rests -- a turn asks nothing of it -- until
    /// a connection of its thread closes, and is asked again at the next
    /// turn.
    #[test]
    fn a_listener_that_fails_rests_until_a_connection_of_its_thread_closes() {
        // A listener out of descriptors, ready at every wait for the client
        // that waits on it: each accept fails (`EMFILE`).
        let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let (mut listeners, address) =
            sockets::listeners(loopback, 1, 16, None, crate::UNSENT).expect("a listener");
        let _client = std::net::TcpStream::connect(address).expect("connected");
        let census = Sources::Addresses(Census::new(caps()));
        let Made {
            mut event_loop,
            mut worker,
            ..
        } = made_serving(
            Closing,
            Starved(Descriptor(listeners.remove(0))),
            Bounds::default(),
            census,
            Arc::new(Monotonic),
        );
        let mut turn = |worker: &mut Worker<Closing>| {
            event_loop
                .dispatch(Some(Duration::ZERO), worker)
                .expect("dispatched");
            worker.mind_listener();
            worker.counts.read().refused_accept
        };
        assert_eq!(turn(&mut worker), 1);
        // It rests: the wait's bound is its own timer's, the store holds
        // nothing.
        assert_eq!(worker.deadlines.next_deadline(), None);
        // A connection of its thread closes before the rest's end: no turn
        // came between, so nothing can have ended it.
        worker.counts.accepted();
        worker.connections.push(None);
        worker.held = 1;
        worker.forget(0);
        assert!(worker.freed);
        assert_eq!(turn(&mut worker), 1);
        assert!(!worker.freed);
        assert_eq!(turn(&mut worker), 2);
    }

    /// A listening socket whose every `accept(2)` fails for want of a
    /// descriptor.
    struct Starved(Descriptor);

    impl AsFd for Starved {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.0.as_fd()
        }
    }

    impl Listener for Starved {
        type Stream = Taken;

        fn accept_stream(&self) -> io::Result<Option<Taken>> {
            Err(Errno::MFILE.into())
        }
    }

    /// A socket the kernel says listens no more -- one that never listened,
    /// ready at every wait as hung up, whose accept fails `EINVAL` --
    /// leaves the thread's loop at its first failure, counted as shut and
    /// never as a refused accept, and is asked nothing again.
    #[test]
    fn a_socket_that_listens_no_more_leaves_the_thread_s_loop() {
        let socket = net::socket_waiting(
            AddressFamily::INET,
            SocketType::STREAM,
            None,
            Waiting::Returns,
        )
        .expect("a socket");
        let Made {
            mut event_loop,
            mut worker,
            ..
        } = made(socket, Bounds::default());
        for _ in 0..2 {
            event_loop
                .dispatch(Some(Duration::ZERO), &mut worker)
                .expect("dispatched");
        }
        let counts = worker.counts.read();
        assert_eq!((counts.refused_accept, counts.listener_shut), (0, 1));
    }

    #[test]
    fn a_block_given_back_while_a_connection_waits_for_one_ends_the_wait_at_once() {
        let mut made = worker(Bounds {
            blocks: 1,
            ..Bounds::default()
        });
        let worker = &mut made.worker;
        assert!(!worker.unwaited());
        let block = worker.pool.take().expect("the one block");
        worker.parked.push(0);
        // Lent out: nothing to wait for but the loop.
        assert!(!worker.unwaited());
        assert_eq!(worker.deadlines.next_deadline(), None);
        worker.pool.give(block);
        assert!(worker.unwaited());
    }

    /// Verifies: REQ-SERVING-12. Technique: state-transition. Oracle:
    /// specification.
    ///
    /// A connection that waits for a block of the lent-out pool is watched
    /// for nothing but its hang-up: its peer's hang-up severs it by that
    /// cause, and gives its place back.
    #[test]
    fn a_connection_that_hangs_up_while_it_waits_for_a_block_is_severed_by_that_cause() {
        let directory = atomos_testkit::shallow::directory("worker").expect("a directory");
        let path = directory.path().join("socket");
        let listener = UnixListener::bind(&path).expect("bound");
        listener.set_nonblocking(true).expect("not waiting");
        let Made {
            mut event_loop,
            mut worker,
            ..
        } = made_counting(
            OwnedFd::from(listener),
            Bounds {
                blocks: 1,
                ..Bounds::default()
            },
            Sources::Users(Census::new(caps())),
            Arc::new(Monotonic),
        );
        let block = worker.pool.take().expect("the one block");
        // Three, the third of a cause not said: counted all the same.
        for hung_up in 1..=3 {
            let mut client = UnixStream::connect(&path).expect("connected");
            client.write_all(b"x").expect("written");
            event_loop
                .dispatch(Some(Duration::ZERO), &mut worker)
                .expect("dispatched");
            let counts = worker.counts.read();
            assert_eq!((counts.held, counts.refused_buffer), (1, hung_up));
            drop(client);
            event_loop
                .dispatch(Some(Duration::ZERO), &mut worker)
                .expect("dispatched");
            let counts = worker.counts.read();
            assert_eq!((counts.held, counts.severed(Cause::HungUp)), (0, hung_up));
        }
        worker.pool.give(block);
    }

    /// Verifies: REQ-SERVING-1. Technique: boundary. Oracle: specification.
    ///
    /// A connection's deadline is reckoned on the reactor's clock: on a
    /// test's, the thread waits until that clock's moment of it, which
    /// stays as the clock moves, and the connection is closed once the
    /// clock is moved to its deadline, not a nanosecond before, with no
    /// time passing.
    #[test]
    fn a_connection_s_deadline_falls_on_the_reactor_s_clock() {
        let directory = atomos_testkit::shallow::directory("worker").expect("a directory");
        let path = directory.path().join("socket");
        let listener = UnixListener::bind(&path).expect("bound");
        listener.set_nonblocking(true).expect("not waiting");
        let clock = Arc::new(Moved::new());
        let head = Duration::from_secs(10);
        let Made {
            mut event_loop,
            mut worker,
            ..
        } = made_counting(
            OwnedFd::from(listener),
            Bounds {
                head,
                ..Bounds::default()
            },
            Sources::Users(Census::new(caps())),
            Arc::clone(&clock) as Arc<dyn Now + Send + Sync>,
        );
        let _client = UnixStream::connect(&path).expect("connected");
        event_loop
            .dispatch(Some(Duration::ZERO), &mut worker)
            .expect("dispatched");
        assert_eq!(worker.counts.read().held, 1);
        let deadline = clock.now() + head;
        assert_eq!(worker.deadlines.next_deadline(), Some(deadline));
        clock.advance(head.saturating_sub(Moved::LEAST_STEP));
        worker.expire();
        assert_eq!(worker.deadlines.next_deadline(), Some(deadline));
        assert_eq!(worker.counts.read().held, 1);
        clock.advance(Moved::LEAST_STEP);
        worker.expire();
        let counts = worker.counts.read();
        assert_eq!((counts.held, counts.expired), (0, 1));
        assert_eq!(worker.deadlines.next_deadline(), None);
    }

    /// A Unix socket at `path` for a worker, which does not wait.
    fn unix_listener(path: &Path) -> OwnedFd {
        let listener = UnixListener::bind(path).expect("bound");
        listener.set_nonblocking(true).expect("not waiting");
        OwnedFd::from(listener)
    }

    /// Each connection answered once, whatever it sends, with four MiB
    /// held once -- more than its socket takes at once.
    struct Flooding;

    impl Service for Flooding {
        type Handler = Flooding;

        fn connected(&self, _thread: usize, _peer: &Peer) -> Flooding {
            Flooding
        }
    }

    impl Handler for Flooding {
        fn serve(&mut self, io: &mut Io<'_>) -> Verdict {
            let came = io.input().len();
            io.consume(came);
            let answer: Arc<[u8]> = Arc::from(vec![b'a'; 4 << 20]);
            // Answered at the first bytes alone.
            let _ = io.send_shared(&answer);
            Verdict::Keep
        }
    }

    /// Verifies: REQ-SERVING-12. Technique: state-transition. Oracle:
    /// specification.
    ///
    /// A connection that waits for a block of the lent-out pool while its
    /// answer waits for room is woken by the room: its answer is sent on,
    /// and it still waits for a block, once in the pool's list, severed by
    /// nothing, until a block given back serves it; and an entry of a list
    /// is served only where its connection's state confirms it.
    #[test]
    fn a_connection_that_waits_for_a_block_sends_its_answer_as_room_comes() {
        let directory = atomos_testkit::shallow::directory("worker").expect("a directory");
        let path = directory.path().join("socket");
        let Made {
            mut event_loop,
            mut worker,
            ..
        } = made_serving(
            Flooding,
            Descriptor(unix_listener(&path)),
            Bounds {
                blocks: 1,
                output: 8 << 20,
                ..Bounds::default()
            },
            Sources::Users(Census::new(caps())),
            Arc::new(Monotonic),
        );
        let mut client = UnixStream::connect(&path).expect("connected");
        client.write_all(b"x").expect("written");
        event_loop
            .dispatch(Some(Duration::ZERO), &mut worker)
            .expect("dispatched");
        // The pool lent out, what comes next finds no block.
        let block = worker.pool.take().expect("the one block");
        client.write_all(b"y").expect("written");
        event_loop
            .dispatch(Some(Duration::ZERO), &mut worker)
            .expect("dispatched");
        assert_eq!(worker.counts.read().refused_buffer, 1);
        let waiting = |worker: &Worker<Flooding>| worker.connections[0].as_ref().map(|c| c.waiting);
        assert_eq!(waiting(&worker), Some(Awaiting::Block));
        // An entry of the next turn's list its connection's state does not
        // confirm is passed over, and a place no connection holds too.
        worker.again.extend([0, 1]);
        worker.connections.push(None);
        worker.serve_again();
        assert_eq!(waiting(&worker), Some(Awaiting::Block));
        // Parked again, it takes no second place in the pool's list.
        let mut connection = worker.connections[0].take().expect("the connection");
        worker.park(0, &mut connection);
        worker.connections[0] = Some(connection);
        assert_eq!(worker.parked, [0]);
        // Room comes as the peer reads: the answer is sent on.
        client.set_nonblocking(true).expect("not waiting");
        let mut read = 0;
        let mut room = vec![0; 1 << 16];
        while let Ok(count) = client.read(&mut room) {
            read += count;
        }
        assert!(read > 0);
        event_loop
            .dispatch(Some(Duration::ZERO), &mut worker)
            .expect("dispatched");
        let counts = worker.counts.read();
        assert_eq!((counts.held, counts.refused_buffer), (1, 2));
        assert_eq!(counts.severed.iter().sum::<u64>(), 0);
        assert_eq!(waiting(&worker), Some(Awaiting::Block));
        assert_eq!(worker.parked, [0]);
        // The block given back, it is served from the pool's list at the
        // next turn, and waits for its socket again.
        worker.pool.give(block);
        worker.unpark();
        worker.serve_again();
        assert_eq!(waiting(&worker), Some(Awaiting::Socket));
        assert_eq!(worker.parked, Vec::<usize>::new());
    }

    /// Verifies: REQ-SERVING-12. Technique: fault-injection. Oracle:
    /// specification (`unix(7)`: `SO_PEERCRED` of a socket alone; `ip(7)`).
    ///
    /// A connection whose peer the kernel cannot name -- no user, over a
    /// Unix socket; no address of IPv4 or IPv6, over TCP -- is severed by
    /// that cause before it is served, and holds no place.
    #[test]
    fn a_connection_whose_peer_cannot_be_named_is_severed_by_that_cause() {
        let directory = atomos_testkit::shallow::directory("worker").expect("a directory");
        let path = directory.path().join("socket");
        let listener = unix_listener(&path);
        // A Unix socket's address, as no TCP peer's.
        let unix = net::getsockname(&listener).expect("an address");
        let Made {
            event_loop: _users_loop,
            worker: mut users,
            ..
        } = made_counting(
            listener,
            Bounds::default(),
            Sources::Users(Census::new(caps())),
            Arc::new(Monotonic),
        );
        // A file, of which the kernel names no peer.
        let file = std::fs::File::open("/dev/null").expect("/dev/null");
        users.admit(OwnedFd::from(file), unix);
        let counts = users.counts.read();
        assert_eq!((counts.held, counts.severed(Cause::Peer)), (0, 1));
        let Made {
            event_loop: _addresses_loop,
            worker: mut addresses,
            ..
        } = worker(Bounds::default());
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        addresses.admit(OwnedFd::from(ours), unix);
        let counts = addresses.counts.read();
        assert_eq!((counts.held, counts.severed(Cause::Peer)), (0, 1));
    }

    /// Verifies: REQ-SERVING-12. Technique: fault-injection. Oracle:
    /// specification (`epoll_ctl(2)`: `EPERM` for a regular file).
    ///
    /// A connection the thread's loop refuses to watch is severed by that
    /// cause before it is served, and holds no place.
    #[test]
    fn a_connection_the_loop_cannot_watch_is_severed_by_that_cause() {
        // The loop held: it ends as it is dropped.
        let Made {
            event_loop: _held,
            mut worker,
            ..
        } = worker(Bounds::default());
        let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let (listeners, _) =
            sockets::listeners(loopback, 1, 16, None, crate::UNSENT).expect("a listener");
        let peer = net::getsockname(&listeners[0]).expect("an address");
        // A file epoll watches not, as a connection's descriptor.
        let file = std::fs::File::open("/dev/null").expect("/dev/null");
        worker.admit(OwnedFd::from(file), peer);
        let counts = worker.counts.read();
        assert_eq!((counts.held, counts.severed(Cause::Watch)), (0, 1));
    }

    /// Verifies: REQ-SERVING-1. Technique: state-transition. Oracle:
    /// specification (RFC 9112 section 9.6).
    ///
    /// A connection its handler closes lingers, its sending shut, until
    /// its peer ends: then it is closed, its place given back.
    #[test]
    fn a_connection_its_handler_closes_lingers_until_its_peer_ends() {
        let directory = atomos_testkit::shallow::directory("worker").expect("a directory");
        let path = directory.path().join("socket");
        let Made {
            mut event_loop,
            mut worker,
            ..
        } = made_counting(
            unix_listener(&path),
            Bounds::default(),
            Sources::Users(Census::new(caps())),
            Arc::new(Monotonic),
        );
        let mut client = UnixStream::connect(&path).expect("connected");
        client.write_all(b"x").expect("written");
        event_loop
            .dispatch(Some(Duration::ZERO), &mut worker)
            .expect("dispatched");
        // Served and closed by its handler: its sending shut, it lingers.
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).expect("its end");
        assert_eq!((rest.len(), worker.counts.read().held), (0, 1));
        drop(client);
        event_loop
            .dispatch(Some(Duration::ZERO), &mut worker)
            .expect("dispatched");
        assert_eq!(worker.counts.read().held, 0);
    }

    /// Verifies: REQ-SERVING-12. Technique: fault-injection. Oracle:
    /// specification (`unix(7)`: a peer closed with data unread resets).
    ///
    /// A lingering connection whose peer resets it -- closed with the
    /// answer unread -- is severed by its failed read, counted by that
    /// cause, and holds no place.
    #[test]
    fn a_lingering_connection_its_peer_resets_is_severed_by_its_read() {
        let directory = atomos_testkit::shallow::directory("worker").expect("a directory");
        let path = directory.path().join("socket");
        let Made {
            mut event_loop,
            mut worker,
            ..
        } = made_serving(
            Answering,
            Descriptor(unix_listener(&path)),
            Bounds::default(),
            Sources::Users(Census::new(caps())),
            Arc::new(Monotonic),
        );
        let mut client = UnixStream::connect(&path).expect("connected");
        client.write_all(b"x").expect("written");
        event_loop
            .dispatch(Some(Duration::ZERO), &mut worker)
            .expect("dispatched");
        assert_eq!(worker.counts.read().held, 1);
        // Closed with its answer unread: the kernel resets the connection.
        drop(client);
        event_loop
            .dispatch(Some(Duration::ZERO), &mut worker)
            .expect("dispatched");
        let counts = worker.counts.read();
        assert_eq!((counts.held, counts.severed(Cause::Read)), (0, 1));
    }

    /// Each line answered with a body of 200 KiB held once, where the
    /// connection's room holds it: the server of speed-r18's slow-read
    /// attack.
    struct Bodies(Arc<[u8]>);

    impl Service for Bodies {
        type Handler = Bodies;

        fn connected(&self, _thread: usize, _peer: &Peer) -> Bodies {
            Bodies(Arc::clone(&self.0))
        }
    }

    impl Handler for Bodies {
        fn serve(&mut self, io: &mut Io<'_>) -> Verdict {
            while let Some(end) = io.input().iter().position(|&byte| byte == b'\n') {
                if io.room() < self.0.len() {
                    break;
                }
                io.consume(end + 1);
                io.served();
                io.send_shared(&self.0).expect("room for the body");
                io.phase(Phase::Idle);
            }
            Verdict::Keep
        }
    }

    /// The most a segment the kernel builds holds on the loopback: its
    /// device's `gso_max_size`, 64 KiB.
    const SEGMENT: u32 = 64 << 10;

    /// Verifies: REQ-SERVING-16 (the unsent bytes the kernel holds of a
    /// connection bounded), finding speed-r18-4. Technique: scenario,
    /// speed-r18's slow-read attack. Oracle: specification (tcp(7),
    /// `tcpi_notsent_bytes`).
    ///
    /// Twenty peers each ask forty answers of 200 KiB at once, take 4 MiB
    /// as fast as they can, and then nothing: each of the thread's sockets
    /// holds at most the reactor's bound and one segment unsent, the rest
    /// of the answers waiting in its queue -- where with the kernel's
    /// default a socket's send buffer, megabytes on the loopback, holds
    /// what its peer's receive buffer leaves. Each peer's receive buffer is
    /// held at 256 KiB: one the kernel grows as its reader takes fast would
    /// take the 4 MiB left itself, and leave its server's socket nothing
    /// unsent to bound.
    #[test]
    fn a_peer_that_stops_taking_leaves_the_kernel_at_most_the_bound_and_a_segment_unsent() {
        let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let (mut listeners, address) =
            sockets::listeners(loopback, 1, 64, None, crate::UNSENT).expect("a listener");
        let census = Sources::Addresses(Census::new(Caps::per_source(
            std::num::NonZeroU32::MIN.saturating_add(63),
        )));
        let Made {
            mut event_loop,
            mut worker,
            ..
        } = made_serving(
            Bodies(Arc::from(vec![b'z'; 200 << 10])),
            Descriptor(listeners.remove(0)),
            Bounds::default(),
            census,
            Arc::new(Monotonic),
        );
        // A turn waits for nothing: what the peers take, the kernel's
        // loopback has made room for by the next.
        let mut turn = |worker: &mut Worker<Bodies>| {
            event_loop
                .dispatch(Some(Duration::ZERO), worker)
                .expect("dispatched");
            worker.expire();
            worker.unpark();
            worker.serve_again();
        };
        let fast = 4 << 20;
        let mut peers: Vec<(std::net::TcpStream, usize)> = (0..20)
            .map(|_| {
                let socket =
                    net::socket(AddressFamily::INET, SocketType::STREAM, None).expect("a socket");
                sockopt::set_socket_recv_buffer_size(&socket, 256 << 10)
                    .expect("its receive buffer");
                net::connect(&socket, &address).expect("connected");
                let mut peer = std::net::TcpStream::from(socket);
                peer.write_all(&b"a\n".repeat(40)).expect("asked");
                peer.set_nonblocking(true).expect("not waiting");
                (peer, 0)
            })
            .collect();
        let bound = std::time::Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
        let mut room = vec![0; 1 << 16];
        while peers.iter().any(|(_, taken)| *taken < fast) {
            assert!(
                std::time::Instant::now() < bound,
                "the peers took too little"
            );
            turn(&mut worker);
            for (peer, taken) in &mut peers {
                while *taken < fast {
                    let want = room.len().min(fast - *taken);
                    match peer.read(&mut room[..want]) {
                        Ok(count) if count > 0 => *taken += count,
                        _ => break,
                    }
                }
            }
        }
        // They take nothing more: the thread sends until a turn finds the
        // kernel taking no more of any.
        let sent = |worker: &Worker<Bodies>| -> u64 {
            worker
                .connections
                .iter()
                .flatten()
                .map(|connection| connection.output.taken())
                .sum()
        };
        let bound = std::time::Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
        loop {
            assert!(std::time::Instant::now() < bound, "the kernel kept taking");
            let before = sent(&worker);
            turn(&mut worker);
            if sent(&worker) == before {
                break;
            }
        }
        let unsent: Vec<u32> = worker
            .connections
            .iter()
            .flatten()
            .map(|connection| {
                sockopt::tcp_unsent_bytes(connection.transport.held()).expect("counted")
            })
            .collect();
        println!("unsent bytes a socket: {unsent:?}");
        assert_eq!(unsent.len(), 20);
        assert!(
            unsent
                .iter()
                .all(|&bytes| bytes <= crate::UNSENT.get().saturating_add(SEGMENT)),
            "{unsent:?}"
        );
    }

    /// A thread on `clock` serving [`Bodies`] of 200 KiB under `bounds`,
    /// the kernel holding 4 KiB of an answer unsent, and a peer of it
    /// whose receive buffer is narrow, which does not wait: its one
    /// request taken in and its answer queued, with no time passing.
    fn sending(bounds: &Bounds, clock: &Arc<Moved>) -> (Made<Bodies>, std::net::TcpStream) {
        let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let unsent = std::num::NonZeroU32::MIN.saturating_add((4 << 10) - 1);
        let (mut listeners, address) =
            sockets::listeners(loopback, 1, 16, None, unsent).expect("a listener");
        let mut made = made_serving(
            Bodies(Arc::from(vec![b'z'; 200 << 10])),
            Descriptor(listeners.remove(0)),
            Bounds {
                unsent,
                ..bounds.clone()
            },
            Sources::Addresses(Census::new(caps())),
            Arc::clone(clock) as Arc<dyn Now + Send + Sync>,
        );
        let socket = net::socket(AddressFamily::INET, SocketType::STREAM, None).expect("a socket");
        sockopt::set_socket_recv_buffer_size(&socket, 4 << 10).expect("its receive buffer");
        net::connect(&socket, &address).expect("connected");
        let mut peer = std::net::TcpStream::from(socket);
        peer.write_all(b"a\n").expect("asked");
        peer.set_nonblocking(true).expect("not waiting");
        // Accepted, then its request read and answered: each a wait of the
        // loop's that its event ends.
        let answer = atomos_testkit::timeout::Timeout::Answer.duration();
        let bound = std::time::Instant::now() + answer;
        while made.worker.counts.read().requests == 0 {
            assert!(std::time::Instant::now() < bound, "no request was read");
            made.event_loop
                .dispatch(Some(answer), &mut made.worker)
                .expect("dispatched");
        }
        assert_eq!(made.worker.counts.read().requests, 1);
        (made, peer)
    }

    /// `peer` of `made`'s thread taking `piece` bytes of its answer each
    /// time `clock` moves on by what the default least rate takes to take
    /// them -- a second for 1 KiB --, the thread served after each, until
    /// it has taken all 200 KiB or its connection is gone: how much it
    /// took.
    fn taken_at(
        made: &mut Made<Bodies>,
        clock: &Moved,
        peer: &mut std::net::TcpStream,
        piece: usize,
    ) -> usize {
        let whole = 200 << 10;
        let mut taken = 0;
        let mut room = vec![0; piece];
        let tick = share(
            u64::try_from(piece).expect("a piece's bytes"),
            Bounds::default().send_rate,
        );
        while taken < whole && made.worker.counts.read().held == 1 {
            // A read the socket has nothing for takes nothing this time.
            taken += peer.read(&mut room).unwrap_or(0);
            clock.advance(tick);
            made.event_loop
                .dispatch(Some(Duration::ZERO), &mut made.worker)
                .expect("dispatched");
            made.worker.expire();
            made.worker.serve_again();
        }
        taken
    }

    /// Verifies: REQ-SERVING-16 (the idle bound counted once the answer is
    /// all sent; a peer that keeps taking keeps its answer), finding
    /// speed-r18-2. Technique: scenario, speed-r18's slow reader on the
    /// reactor's clock. Oracle: specification.
    ///
    /// A peer that takes a 200 KiB answer at the default least rate gets
    /// it whole, though the idle bound is the time that rate takes for 50
    /// KiB -- a quarter of the answer's -- as speed-r18's reader at 1 KiB a
    /// second outlasted an idle bound of 60 seconds: while it waits, its
    /// connection is held to the send progress deadline, renewed as the
    /// kernel takes, and not to the idle bound counted from the queuing,
    /// which cut speed-r18's reader at 60 seconds and 120 KiB. The bound
    /// is the rate's, not a number, so that the test holds whatever
    /// default 06-edge3 or 04-httpserver give the rate.
    #[test]
    fn a_peer_that_keeps_taking_gets_an_answer_longer_than_the_idle_bound_whole() {
        let clock = Arc::new(Moved::new());
        let bounds = Bounds {
            idle: share(50 << 10, Bounds::default().send_rate),
            ..Bounds::default()
        };
        let (mut made, mut peer) = sending(&bounds, &clock);
        let taken = taken_at(&mut made, &clock, &mut peer, 1 << 10);
        assert_eq!(taken, 200 << 10);
        assert!(clock.passed() > 3 * bounds.idle, "{:?}", clock.passed());
        assert_eq!(made.worker.counts.read().expired, 0);
    }

    /// Verifies: REQ-SERVING-16 (the send progress deadline). Technique:
    /// boundary, on the reactor's clock. Oracle: specification.
    ///
    /// A peer that takes nothing of its answer is ended at the send
    /// progress deadline after it was queued, not a nanosecond before.
    #[test]
    fn a_peer_that_takes_nothing_is_ended_at_the_send_progress_deadline() {
        let clock = Arc::new(Moved::new());
        let send = Bounds::default().send;
        let (mut made, _peer) = sending(
            &Bounds {
                idle: Bounds::default().lifetime,
                ..Bounds::default()
            },
            &clock,
        );
        let worker = &mut made.worker;
        clock.advance(send.saturating_sub(Duration::from_nanos(1)));
        worker.expire();
        assert_eq!(worker.counts.read().held, 1);
        clock.advance(Duration::from_nanos(1));
        worker.expire();
        let counts = worker.counts.read();
        assert_eq!((counts.held, counts.expired), (0, 1));
    }

    /// Verifies: REQ-SERVING-16 (the least rate an answer is taken at).
    /// Technique: boundary, on the reactor's clock. Oracle: specification.
    ///
    /// A peer that takes at the default least rate where the least rate
    /// is four times it falls behind by three quarters of a second each
    /// second: renewed past the send progress deadline as it takes, it is
    /// ended all the same, long before it has its answer. The send bound
    /// is the time the default rate takes for 50 KiB, so the peer is ended
    /// after about 67 KiB, whatever the default rate.
    #[test]
    fn a_peer_under_the_least_rate_is_ended_though_it_keeps_taking() {
        let clock = Arc::new(Moved::new());
        let rate = Bounds::default().send_rate;
        let bounds = Bounds {
            send_rate: rate.saturating_mul(std::num::NonZeroU32::MIN.saturating_add(3)),
            send: share(50 << 10, rate),
            idle: Bounds::default().lifetime,
            ..Bounds::default()
        };
        let (mut made, mut peer) = sending(&bounds, &clock);
        let taken = taken_at(&mut made, &clock, &mut peer, 1 << 10);
        assert!(taken < 100 << 10, "{taken} bytes taken");
        assert!(clock.passed() > bounds.send, "{:?}", clock.passed());
        let counts = made.worker.counts.read();
        assert_eq!((counts.held, counts.expired), (0, 1));
    }

    /// Verifies: REQ-SERVING-12. Technique: fault-injection. Oracle:
    /// specification (`shutdown(2)` of a listening socket).
    ///
    /// A listener shut for reading by another holder leaves the thread's
    /// loop, counted once: the thread accepts nothing more.
    #[test]
    fn a_listener_shut_for_reading_is_counted_once_as_it_leaves() {
        let directory = atomos_testkit::shallow::directory("worker").expect("a directory");
        let path = directory.path().join("socket");
        let listener = UnixListener::bind(&path).expect("bound");
        listener.set_nonblocking(true).expect("not waiting");
        let copy = listener.try_clone().expect("a copy");
        let Made {
            mut event_loop,
            mut worker,
            ..
        } = made_counting(
            OwnedFd::from(listener),
            Bounds::default(),
            Sources::Users(Census::new(caps())),
            Arc::new(Monotonic),
        );
        UnixStream::from(OwnedFd::from(copy))
            .shutdown(std::net::Shutdown::Read)
            .expect("shut for reading");
        for _ in 0..2 {
            event_loop
                .dispatch(Some(Duration::ZERO), &mut worker)
                .expect("dispatched");
        }
        let counts = worker.counts.read();
        assert_eq!((counts.listener_shut, counts.accepted), (1, 0));
    }
}
