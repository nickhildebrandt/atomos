// SPDX-License-Identifier: Apache-2.0

//! One thread of a reactor: its listener, its connections and its
//! wakeup, waited for on its own event loop; its pool of blocks, its
//! timing wheel of deadlines and its counts.
//!
//! A turn of the loop waits until a socket is ready, a deadline is due or
//! a connection that spent its budget waits to be served again, and hands
//! out what is ready: a listener's connections accepted, up to a bound a
//! turn, by atomos-serving's accepting (the one accept step,
//! D-20261226-2153), its pause after a failure ended early by a close; a
//! connection's bytes read, its handler served and its answer
//! sent, up to its budget of bytes a turn, so that one connection that
//! never stops sending cannot keep the thread from the others. A
//! connection whose answer the kernel had no room for is watched for room
//! to write until it is sent, and reads on only while what it queued is
//! below its bound. One that finds the pool lent out waits, reading
//! nothing, until a block is given back.

use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::sync::mpsc::SyncSender;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::nonblocking::{Step, Want};
use atomos_event_loop::{
    Duplex, EventLoop, LoopHandle, Ping, PostAction, RegistrationToken, make_ping,
};
use atomos_serving::accepting::{Accepted, Accepting, Closing, Listener};
use atomos_syscall::net::{self, Shutdown, SocketAddrAny, Waiting, sockopt};
use atomos_syscall_process::Errno;

use crate::buffers::Pool;
use crate::connection::{Came, Input, Io, Output, RECORD, Socket, Transport};
use crate::counts::Counts;
use crate::sources::Admitted;
use crate::wheel::{Key, Wheel};
use crate::{Ending, Error, Handler, Phase, Service, Settings, Verdict};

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

/// A thread's listener, as atomos-serving's accepting takes it.
struct Listening(OwnedFd);

/// A connection a thread's listener accepted, and its peer's address.
struct Taken {
    socket: OwnedFd,
    peer: SocketAddrAny,
}

impl AsFd for Listening {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl AsFd for Taken {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl Listener for Listening {
    type Stream = Taken;

    /// The listener does not wait: [`crate::sockets::listeners`] made it
    /// so; its connection does not either.
    #[expect(
        clippy::disallowed_methods,
        reason = "the reactor's worker accepts by its own rest (decision 0381)"
    )]
    fn accept_stream(&self) -> Result<Option<Taken>, io::Error> {
        match net::accept_from(&self.0, Waiting::Returns) {
            Ok((socket, peer)) => Ok(Some(Taken { socket, peer })),
            Err(Errno::AGAIN) => Ok(None),
            Err(errno) => Err(errno.into()),
        }
    }
}

/// The bytes a lingering connection reads at once, and lets go.
const DRAIN: usize = 4_096;

/// A thread's state: the data its loop hands every callback.
struct Worker<S: Service> {
    thread: usize,
    settings: Arc<Settings<S>>,
    counts: Arc<Counts>,
    handle: LoopHandle<Self>,
    connections: Vec<Option<Connection<S::Handler>>>,
    /// The places no connection holds.
    vacant: Vec<usize>,
    held: usize,
    pool: Pool,
    /// A TLS record's room, which a connection's answer is gathered in.
    record: Vec<u8>,
    /// The connections' deadlines, in milliseconds from `started`.
    wheel: Wheel<usize>,
    started: Instant,
    /// The connections to serve again at the next turn.
    again: Vec<usize>,
    /// The connections that found no block in the pool: served again once
    /// one is given back.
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
    _admitted: Admitted,
    handler: H,
    transport: Transport,
    token: Option<RegistrationToken>,
    input: Input,
    output: Output,
    peer: SocketAddr,
    /// The phase it is in, and since when, in the wheel's ticks.
    phase: Phase,
    since: u64,
    /// When it was accepted, in the wheel's ticks.
    born: u64,
    deadline: Option<Key>,
    /// Whether it goes on, or is closed once its answer is sent.
    course: Course,
    /// It read nothing more as its answer waited: what it has is to be
    /// served first as it is driven again.
    stalled: bool,
    /// It is in the list of those to serve again.
    again: bool,
    /// It waits for a block of the pool, and reads nothing until then.
    parked: bool,
    /// The bytes it read and let go while it lingered.
    drained: usize,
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
    Lingering,
}

/// What driving a connection came to.
enum Driven {
    Kept,
    Closed(Ending),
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
        let timeout = worker.timeout();
        let unwaited = timeout == Some(Duration::ZERO);
        worker.events = 0;
        event_loop
            .dispatch(timeout, &mut worker)
            .map_err(Error::Loop)?;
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
/// loop.
pub(crate) fn make<S: Service>(
    thread: usize,
    listener: OwnedFd,
    settings: Arc<Settings<S>>,
    counts: Arc<Counts>,
) -> Result<Made<S>, Error> {
    let event_loop = EventLoop::new().map_err(Error::Loop)?;
    let handle = event_loop.handle();
    let (ping, wakeup) = make_ping().map_err(Error::Loop)?;
    handle
        .insert_source(wakeup, |(), worker: &mut Worker<S>| {
            worker.stopping = true;
        })
        .map_err(Error::Loop)?;
    let accepting = Accepting::new(Listening(listener), &format!("reactor thread {thread}"))
        .at_once(ACCEPTS_A_TURN)
        .pausing(RETRY_ACCEPT, RETRY_ACCEPT);
    let closing = accepting.closing();
    let listening = handle
        .insert_source(accepting, |accepted, worker: &mut Worker<S>| {
            worker.events += 1;
            match accepted {
                Accepted::Connection(Taken { socket, peer }) => {
                    worker.admit(socket, peer);
                }
                Accepted::Refused { .. } => worker.counts.refused_accept(),
                // The reactor says nothing itself: its counts are what its
                // server reads of it.
                Accepted::Resumed(_) | Accepted::Shut(_) => {}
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
        wheel: Wheel::new(),
        started: Instant::now(),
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
    /// The wheel's time now: milliseconds since the thread started.
    fn now(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// How long the next wait may last: not at all where a connection
    /// waits to be served again, until the next deadline, or for ever.
    fn timeout(&self) -> Option<Duration> {
        // A block given back after the parked were looked at serves one
        // of them at once.
        let unparks = !self.parked.is_empty() && self.pool.available() > 0;
        if !self.again.is_empty() || unparks {
            return Some(Duration::ZERO);
        }
        // The listener's rest is a timer of the loop's own.
        let next = self.wheel.next();
        next.map(|at| Duration::from_millis(at.saturating_sub(self.now())))
    }

    /// The connection `socket` of `peer` taken in, where its source and
    /// the thread are below their bounds; dropped where they are not, or
    /// it cannot be served.
    fn admit(&mut self, socket: OwnedFd, peer: SocketAddrAny) -> Option<()> {
        let peer = SocketAddr::try_from(peer).ok()?;
        let admitted = self.admission(peer)?;
        sockopt::set_tcp_nodelay(&socket, true).ok()?;
        let (source, duplex) = Duplex::new(socket);
        let transport = match &self.settings.tls {
            Some(acceptor) => Transport::Tls(Box::new(acceptor.session(Socket(duplex)).ok()?)),
            None => Transport::Plain(duplex),
        };
        let place = self
            .vacant
            .last()
            .copied()
            .unwrap_or(self.connections.len());
        let inserted = self
            .handle
            .insert_source(source, move |(), worker: &mut Self| Ok(worker.ready(place)));
        let token = inserted.ok()?;
        let _ = self.vacant.pop_if(|last| *last == place);
        let held = self.connections.len().max(place + 1);
        self.connections.resize_with(held, || None);
        let now = self.now();
        let handler = self.settings.service.connected(self.thread, peer);
        let mut connection = Connection {
            handler,
            transport,
            token: Some(token),
            input: Input::default(),
            output: Output::default(),
            peer,
            _admitted: admitted,
            phase: Phase::Head,
            since: now,
            born: now,
            deadline: None,
            course: Course::Open,
            stalled: false,
            again: false,
            parked: false,
            drained: 0,
        };
        self.arm(place, &mut connection);
        self.connections[place] = Some(connection);
        self.held += 1;
        self.counts.accepted();
        // A connection's first bytes may have come with it.
        if !self.serve_place(place, false) {
            self.remove(place);
        }
        Some(())
    }

    /// A connection of `peer` admitted: where the thread and the source
    /// are below their bounds, counted where either is not.
    fn admission(&self, peer: SocketAddr) -> Option<Admitted> {
        if self.held >= self.settings.bounds.connections {
            self.counts.refused_full();
            return None;
        }
        let admitted = self.settings.sources.admit(peer.ip());
        if admitted.is_none() {
            self.counts.refused_source();
        }
        admitted
    }

    /// The connection at `place` is ready: served; taken out of the loop
    /// where it ended.
    fn ready(&mut self, place: usize) -> PostAction {
        self.events += 1;
        if self.serve_place(place, false) {
            return PostAction::Continue;
        }
        // The loop drops its source.
        self.forget(place);
        PostAction::Remove
    }

    /// The connection at `place` driven -- taken off the list of those to
    /// serve again where `again` says it is served from it -- and whether
    /// it is kept. One that is not is ended, but still in its place, for
    /// its caller to take out.
    fn serve_place(&mut self, place: usize, again: bool) -> bool {
        let taken = self.connections[place].take();
        taken.is_none_or(|mut connection| {
            connection.again = connection.again && !again;
            // A connection that waits for a block is watched for nothing:
            // its socket ready is its peer's reset or hang-up, which
            // would wake the loop at every turn until it is ended.
            let watched = connection.transport.duplex().watches();
            let hung_up = !again && connection.parked && watched == (false, false);
            let driven = if hung_up {
                Driven::Closed(Ending::Failed)
            } else {
                self.drive(place, &mut connection)
            };
            let kept = match driven {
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
    /// for set from where it stands. A failure of the socket, the session
    /// or the loop ends it.
    fn drive(&mut self, place: usize, connection: &mut Connection<S::Handler>) -> Driven {
        let driven = self.driven(place, connection);
        driven.unwrap_or(Driven::Closed(Ending::Failed))
    }

    /// [`Worker::drive`]: `None` where something failed.
    fn driven(&mut self, place: usize, connection: &mut Connection<S::Handler>) -> Option<Driven> {
        if connection.course == Course::Lingering {
            return self.drain(connection);
        }
        if let Transport::Tls(session) = &mut connection.transport
            && !session.is_established()
            && let Step::Wants(want) = session.handshake().ok()?
        {
            return watched(connection, want == Want::Read, want == Want::Write);
        }
        let record = &mut self.record;
        connection
            .output
            .flush(&mut connection.transport, &mut self.pool, record)
            .ok()?;
        connection.parked = false;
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
        let mut waits_to_write = false;
        // Whether its last read had all the socket and the session held:
        // read on only once the socket says it has more, as a bare
        // level-triggered loop reads -- a read more a request, answered
        // `EAGAIN`, cost a tenth of the requests a processor second
        // (measurement 0395).
        let mut drained = false;
        // Whether its last read filled its room, with no read after it:
        // what it left may wait in the session, where the socket says
        // nothing of it.
        let mut filled = false;
        loop {
            if connection.output.queued() >= output {
                connection.stalled = true;
                break;
            }
            if !leftover {
                if connection.course != Course::Open {
                    break;
                }
                let read = connection
                    .input
                    .read(&mut connection.transport, &mut self.pool, budget);
                filled = false;
                match read.ok()? {
                    Came::Bytes { count, more } => {
                        budget = budget.saturating_sub(count);
                        drained = !more;
                        filled = more;
                    }
                    Came::Ended => connection.course = Course::Ended,
                    Came::Waits(want) => {
                        waits_to_write = want == Want::Write;
                        break;
                    }
                    Came::NoBlock => {
                        self.counts.refused_buffer();
                        self.park(place, connection);
                        break;
                    }
                    Came::Full => return Some(Driven::Closed(Ending::Overflow)),
                }
            }
            leftover = false;
            let unused = connection.input.bytes().len();
            let verdict = self.serve(place, connection);
            if verdict == Verdict::Close && connection.course != Course::Closing {
                connection.course = Course::Closing;
            }
            // A handler that used nothing of what came while an answer
            // waits has no room for its next: it is served again once the
            // answer is sent, and reads no more until then -- else its
            // input would fill and end it.
            if connection.input.bytes().len() == unused && !connection.output.is_empty() {
                connection.stalled = true;
                break;
            }
            if drained {
                break;
            }
            if budget == 0 && connection.course == Course::Open {
                self.counts.spent();
                self.queue_again(place, connection);
                break;
            }
        }
        let answering = !connection.output.is_empty();
        let record = &mut self.record;
        let waits = connection
            .output
            .flush(&mut connection.transport, &mut self.pool, record)
            .ok()?;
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
                Course::Ended => return Some(Driven::Closed(Ending::Peer)),
                Course::Open | Course::Lingering => {}
            }
        }
        self.watch(place, connection, (filled, waits, waits_to_write))
    }

    /// What `connection`, at `place`, is watched for once driven: read
    /// while it is open and reads on; written to while its answer waits
    /// for room -- `waits` is what its transport waits for, and
    /// `waits_to_write` a read that must write first. A connection that
    /// reads nothing more is not woken by what it would read -- its end,
    /// or a peer that sends and never reads -- at every turn. Served
    /// again at the next turn where its last read `filled` its room.
    fn watch(
        &mut self,
        place: usize,
        connection: &mut Connection<S::Handler>,
        (filled, waits, waits_to_write): (bool, Option<Want>, bool),
    ) -> Option<Driven> {
        let reads = connection.course == Course::Open && !connection.stalled && !connection.parked;
        // Over TLS, what a read had no room for stays in the session,
        // where the socket says nothing of it: read at the next turn. Only
        // that: a part of a record the session holds is read on once the
        // socket says the rest came, and a connection served again for it
        // would spin.
        if reads && filled {
            self.queue_again(place, connection);
        }
        // An answer that waits is watched for what its transport waits for:
        // a TLS write that must read first is woken by something to read,
        // never by the room to write the socket has.
        watched(
            connection,
            reads || waits == Some(Want::Read),
            waits == Some(Want::Write) || waits_to_write,
        )
    }

    /// `connection`, at `place`, closed by its handler and its answer
    /// sent, made to linger: its handler told, its sending shut -- a TLS
    /// session's `close_notify` first -- and what the peer still sends let
    /// go until the peer ends, or for [`crate::Bounds::linger`] at most.
    fn linger(&mut self, place: usize, connection: &mut Connection<S::Handler>) -> Option<Driven> {
        self.finish(connection, Ending::Closed);
        connection.course = Course::Lingering;
        let _ = connection
            .deadline
            .take()
            .and_then(|key| self.wheel.cancel(key));
        let at = milliseconds(self.settings.bounds.linger).saturating_add(self.now());
        connection.deadline = Some(self.wheel.insert(at, place));
        let shut = net::shutdown(connection.transport.duplex(), Shutdown::Write);
        shut.ok()?;
        self.drain(connection)
    }

    /// What a lingering connection's peer still sent, read and let go: it
    /// ends where the peer ended its sending or failed, or where it sent
    /// more than [`crate::Bounds::linger_bytes`]; else it waits for more.
    fn drain(&mut self, connection: &mut Connection<S::Handler>) -> Option<Driven> {
        let mut room = [0_u8; DRAIN];
        loop {
            let read = atomos_syscall::io::read(connection.transport.duplex(), &mut room);
            if read == Err(Errno::AGAIN) {
                return watched(connection, true, false);
            }
            // Its end, or its failure: nothing more comes.
            let count = read.unwrap_or(0);
            connection.drained = connection.drained.saturating_add(count);
            if count == 0 || connection.drained > self.settings.bounds.linger_bytes {
                return Some(Driven::Closed(Ending::Closed));
            }
        }
    }

    /// `connection`, at `place`, served again once the pool has a block.
    fn park(&mut self, place: usize, connection: &mut Connection<S::Handler>) {
        self.parked.extend((!connection.parked).then_some(place));
        connection.parked = true;
    }

    /// The connections that waited for a block served again, where the
    /// pool has one now.
    fn unpark(&mut self) {
        if self.pool.available() == 0 {
            return;
        }
        for place in std::mem::take(&mut self.parked) {
            // A place taken since holds another connection, or none; one
            // to be served again already is not served twice.
            let waits = self.connections[place].as_mut().is_some_and(|connection| {
                let waits = connection.parked && !connection.again;
                connection.again |= waits;
                waits
            });
            self.again.extend(waits.then_some(place));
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
    /// count of requests taken from what it said.
    fn serve(&mut self, place: usize, connection: &mut Connection<S::Handler>) -> Verdict {
        let protocol = match &connection.transport {
            Transport::Tls(session) => session.protocol(),
            Transport::Plain(_) => None,
        };
        let mut io = Io {
            input: &mut connection.input,
            output: &mut connection.output,
            pool: &mut self.pool,
            bounds: &self.settings.bounds,
            phase: None,
            served: 0,
            ended: connection.course == Course::Ended,
            protocol,
            peer: connection.peer,
            thread: self.thread,
        };
        let verdict = connection.handler.serve(&mut io);
        let (phase, served) = (io.phase, io.served);
        if served > 0 {
            self.counts.requests(served);
        }
        if let Some(phase) = phase {
            connection.phase = phase;
            connection.since = self.now();
            self.rearm(place, connection);
        }
        verdict
    }

    /// `connection`, at `place`, served again at the next turn.
    fn queue_again(&mut self, place: usize, connection: &mut Connection<S::Handler>) {
        if !connection.again {
            connection.again = true;
            self.again.push(place);
        }
    }

    /// The connections that spent their budget served again.
    fn serve_again(&mut self) {
        for place in std::mem::take(&mut self.again) {
            if !self.serve_place(place, true) {
                self.remove(place);
            }
        }
    }

    /// The deadline of the connection at `place` set from its phase and
    /// its lifetime.
    fn arm(&mut self, place: usize, connection: &mut Connection<S::Handler>) {
        let bounds = &self.settings.bounds;
        let phase = match connection.phase {
            Phase::Head => bounds.head,
            Phase::Body => bounds.body,
            Phase::Idle => bounds.idle,
        };
        let at = milliseconds(phase)
            .saturating_add(connection.since)
            .min(milliseconds(bounds.lifetime).saturating_add(connection.born));
        connection.deadline = Some(self.wheel.insert(at, place));
    }

    /// The deadline of `connection`, at `place`, set anew.
    fn rearm(&mut self, place: usize, connection: &mut Connection<S::Handler>) {
        let _ = connection
            .deadline
            .take()
            .and_then(|key| self.wheel.cancel(key));
        self.arm(place, connection);
    }

    /// The connections whose deadline passed, closed.
    fn expire(&mut self) {
        let mut due = Vec::new();
        let now = self.now();
        self.wheel.advance(now, |_, place| due.push(place));
        for place in due {
            // A lingering connection's time is up: it was closed, not
            // expired.
            let lingering = self.connections[place]
                .as_ref()
                .is_some_and(|connection| connection.course == Course::Lingering);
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
        if connection.course != Course::Lingering {
            self.finish(connection, ending);
        }
        let _ = connection
            .deadline
            .take()
            .and_then(|key| self.wheel.cancel(key));
    }

    /// `connection`'s serving finished: a TLS session's `close_notify`
    /// sent where the kernel has room -- the peer is told the end is the
    /// end, as far as it can be -- its handler told why, its buffers given
    /// back.
    fn finish(&mut self, connection: &mut Connection<S::Handler>, ending: Ending) {
        if let Transport::Tls(session) = &mut connection.transport
            && session.is_established()
        {
            let _ = session.close();
        }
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

/// `connection` watched for something to read where `reads` says, and for
/// room to write where `writes` says: kept, or `None` where the loop
/// refused.
fn watched<H>(connection: &Connection<H>, reads: bool, writes: bool) -> Option<Driven> {
    let watch = connection.transport.duplex().watch(reads, writes);
    watch.ok().map(|()| Driven::Kept)
}

/// `duration` in the wheel's ticks, a millisecond each, rounded up.
fn milliseconds(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros().div_ceil(1000)).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::os::fd::OwnedFd;
    use std::sync::Arc;
    use std::time::Duration;

    use atomos_syscall::net::{self, AddressFamily, SocketType, Waiting};

    use super::{Made, Worker, make};
    use crate::counts::Counts;
    use crate::sources::Sources;
    use crate::{Bounds, Handler, Io, Service, Settings, Verdict, sockets};

    /// A service whose connections are closed at once.
    struct Closing;

    impl Service for Closing {
        type Handler = Closing;

        fn connected(&self, _thread: usize, _peer: SocketAddr) -> Closing {
            Closing
        }
    }

    impl Handler for Closing {
        fn serve(&mut self, _io: &mut Io<'_>) -> Verdict {
            Verdict::Close
        }
    }

    /// A thread's loop and state of [`Closing`] under `bounds`, its
    /// listener on the loopback.
    fn worker(bounds: Bounds) -> Made<Closing> {
        let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let (mut listeners, _) = sockets::listeners(loopback, 1, 16, None).expect("a listener");
        made(listeners.remove(0), bounds)
    }

    /// A thread's loop and state of [`Closing`] under `bounds`, with
    /// `listener`.
    fn made(listener: OwnedFd, bounds: Bounds) -> Made<Closing> {
        let settings = Arc::new(Settings {
            service: Closing,
            bounds,
            tls: None,
            sources: Arc::new(Sources::new(4)),
        });
        let counts = Arc::new(Counts::default());
        make(0, listener, settings, counts).expect("made")
    }

    /// Decision 0381's rest, by atomos-serving's accepting: a listener
    /// whose `accept(2)` fails rests -- a turn asks nothing of it -- until
    /// a connection of its thread closes, and is asked again at the next
    /// turn.
    #[test]
    fn a_listener_that_fails_rests_until_a_connection_of_its_thread_closes() {
        // A socket that does not listen, ready at every wait as hung up:
        // each accept fails (`EINVAL`), as one out of descriptors does.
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
        let mut turn = |worker: &mut Worker<Closing>| {
            event_loop
                .dispatch(Some(Duration::ZERO), worker)
                .expect("dispatched");
            worker.mind_listener();
            worker.counts.read().refused_accept
        };
        assert_eq!(turn(&mut worker), 1);
        // It rests: the wait's bound is its own timer's, the wheel holds
        // nothing.
        assert_eq!(worker.timeout(), None);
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

    #[test]
    fn a_block_given_back_while_a_connection_waits_for_one_ends_the_wait_at_once() {
        let mut made = worker(Bounds {
            blocks: 1,
            ..Bounds::default()
        });
        let worker = &mut made.worker;
        assert_eq!(worker.timeout(), None);
        let block = worker.pool.take().expect("the one block");
        worker.parked.push(0);
        // Lent out: nothing to wait for but the loop.
        assert_eq!(worker.timeout(), None);
        worker.pool.give(block);
        assert_eq!(worker.timeout(), Some(std::time::Duration::ZERO));
    }
}
