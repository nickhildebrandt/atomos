// SPDX-License-Identifier: Apache-2.0

//! The bus's one thread: its listening socket and every connection's,
//! waited on together, the bytes and descriptors moved between them and
//! the [`Broker`].
//!
//! **One thread, on purpose.** The spec promises that a sender's messages
//! arrive in order, and GDBus drops a well-known name's new owner's signal
//! that arrives before the `NameOwnerChanged` that names it; one thread
//! makes that order the order the broker handles things in, with nothing
//! to lock. One core is ample: the session bus of a desktop counted 107
//! connections and spent 134 s of processor time in 10.6 days
//! (`research/dbus-broker.md` §2).
//!
//! **Fair.** Each round reads at most [`READ`] bytes from each open
//! connection that has some, so that one sending without pause delays the
//! others by one read, not by all it sends.
//!
//! **Exhaustion is no end.** Where the bus has as many descriptors as it
//! may (`EMFILE`, `ENFILE`), its listening socket leaves the wait for a
//! pause that doubles with each failure in a row, from 10 ms to a second,
//! and is said at each doubling -- atomos-serving's one paused accept
//! (`atomos_serving::accepting`, decision 0381): by then a connection may
//! have left, or descriptors in flight been written --; a connection whose
//! process descriptor cannot be had then, or that the kernel will not let
//! the bus watch (`ENOSPC`: the bus's user's watches, `max_user_watches`),
//! is refused alone, and said -- not the bus, as `dbus-broker`'s
//! CVE-2026-16730 ended it.
//!
//! **The bus never reads past its limit, and no unit stops another's
//! reads.** The bus keeps a reserve of descriptors for itself
//! ([`crate::broker::RESERVED_DESCRIPTORS`]) and shares the rest out among
//! its users, each place that holds a connection -- a unit, or a
//! connection of no unit -- keeping a reserve of its own: a connection is
//! accepted only where its socket, pidfd and reserve stay within its
//! user's share and what is charged to the users leaves room for them; and
//! read only where what waits in it admits as many descriptors as one read
//! may bring, and its place's reserve or its part of the rest does too
//! ([`Broker::admits_read`]) -- a connection that may not be read waits,
//! its bytes in the kernel's buffer, and is not waited on for them;
//! whatever another unit does, every place's connection that holds its
//! descriptors waiting is read. So the kernel never drops what a sender
//! passes for want of room (decision 0240, amended 2026-12-26, 2026-12-28
//! and 2026-12-29). A connection refused as it is accepted -- its user
//! holds as many connections as one user may, its user's share holds no
//! reserve for it, or the room does not, or the bus has no descriptor
//! left for its process, or the kernel will not let the bus watch its
//! socket (`ENOSPC`, `ENOMEM`) --, is told to the supervisor, naming its
//! user, and closed ([`Unadmitted`]).
//!
//! **A connection's end before what others sent after it, in one
//! round.** A connection that hung up is read to its end -- what it sent
//! before it closed is handled -- and closed before the round reads
//! anybody else's: where the close and a message another sent after it
//! are both ready in the same round, the message finds the names the close
//! released, as the order of the two in time says, not the order the loop
//! keeps its connections in (found by the desktop's tests on the test's
//! own bus, 2026-12-22: a service ended, and a request for its name, sent
//! after, was told the name was taken). A wait that took in all one wait
//! takes is looked at again without a wait ([`EventLoop::filled`]),
//! so that every hang-up the kernel had at that moment is in the round.
//! Where they fall in two rounds the message comes first: the close is not
//! yet seen -- a process another thread of the closing one forked holds
//! its socket until its exec, or the round's wait found the other's send
//! before the close came -- and no bus can order what it has not seen.
//!
//! **Every connection the broker ends is closed, and said.** The broker
//! ends a connection that breaks the protocol, one that leaves the bus's
//! own messages unread over its budget, and one that takes nothing of an
//! outbox over its budget for as long as the bus waits (decision 0240):
//! the loop asks the broker after each round how long until the next of
//! those may be, and waits no longer ([`Broker::expire`]). It hands each
//! ending, with why, to whoever runs it -- the bus's program, which says it
//! in the journal -- as soon as the broker has ended it, and closes the
//! socket once that is said: the client finds its connection's end only
//! with the reason in the journal before it, as it finds a refusal said
//! before its answer -- also a client that then ends the bus at once, as
//! a failing test ends the broker it runs (the broker's trace test, whose
//! captures of 2026-12-27 held no line of the close it failed on). One
//! client meets its end before the line: one whose socket refused a
//! write, whose further writes the bus refuses from the moment it shuts
//! its reading -- before what the client sent is read to its end and its
//! refusals said, which bounds what one connection makes the bus read
//! (the loop's `flushed`).
//!
//! **Every connection closed is told, and how.** A connection the broker
//! did not end is closed where it hung up -- its end of file read, its
//! socket reset, or shut both ways --, and where the bus lets it go: it
//! shut its reading while the bus had something to write it (a write
//! refused, `EPIPE`, the socket showing no hang-up), a write or a read of
//! it failed otherwise, or descriptors it sent were cut on the way. The
//! loop hands the supervisor each close with its [`Departure`], so that a
//! connection the bus let go is never closed without a word of why: the
//! bus's program says each but a hang-up, which is the client's own end
//! (found by the broker's trace test, 2026-12-27: a client that shut its
//! reading before the bus wrote its welcome whole was let go, and nothing
//! said so).
//!
//! **Its supervisor.** The loop is run by a [`Supervisor`], which it
//! waits on beside the sockets and tells what concerns it: each connection
//! accepted, whose identity the supervisor settles
//! ([`Broker::identify`]) -- the connection's `Hello` waits until then,
//! and its socket is not read --, each connection ended, a call for the
//! policy to be compiled again ([`Broker::reload_asked`]) and every call
//! refused for access ([`Broker::refused`]). The bus's program is
//! supervised by its launcher, over the controller
//! ([`crate::program`]); a bus a test runs in its own process by
//! [`Local`], which judges each connection by the same function the
//! launcher does ([`crate::identity::judged`]).
//!
//! **One wait, whose cost grows with what is ready.** The thread waits on
//! atomos's one event loop (`atomos-event-loop`, decision 0149): the
//! supervisor's descriptor, the listening socket -- atomos-serving's
//! [`Accepting`], which takes at most the room the connections awaiting
//! their verdict leave ([`AWAITING`]) -- and each connection's socket, a
//! source of its own, watched for what the bus would do with it: read
//! while it is neither held for its verdict nor past what the bus admits
//! reading, written while its outbox holds something. A watch is changed
//! in the kernel only where that changes, so a wait hands the kernel no
//! descriptor of a connection that says nothing: `poll(2)`, which the
//! bus waited with until roadmap M22.108, handed it every one at every
//! wait (measurement 0572: 1,002 descriptors a wake beside 1,000 idle
//! connections, against none). The loop's sources tell what was ready,
//! and the round handles it in the order above: ends first, then reads,
//! each connection once.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::ops::ControlFlow;
use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_bus_policy::Groups;
use atomos_event_loop::{
    EventLoop, Generic, Interest, LoopHandle, PostAction, Readiness, RegistrationToken, Watching,
};
use atomos_journal::Said;
use atomos_serving::accepting::{Accepted, Accepting, Closing, Listener, Room, Unblocked};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::sockopt::socket_is_listening;
use atomos_syscall::net::{Received, RecvFlags, SendFlags, recvmsg, sendmsg, shutdown_reading};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::broker::{Broker, Credentials, Ending, PeerId, Unadmitted};
use crate::identity::{self, Unidentified};

/// The most bytes read from one connection in one round.
pub const READ: usize = 64 * 1024;

/// The most connections waiting for their verdict at once: while this
/// many wait, the listening socket is not waited on, and the next
/// connections wait in its queue. It bounds what the bus and its
/// supervisor have in flight to each other -- one report and one verdict
/// a connection, some 64 KiB in a socket's buffer at most, below the
/// 208 KiB the kernel gives one (`net.core.wmem_default`) -- so that
/// neither ever waits to write while the other does; and what a burst of
/// connections costs the supervisor at once.
pub const AWAITING: usize = 64;

/// What the journal calls the bus's listening socket, in the lines of its
/// accepting.
const SOCKET: &str = "the bus's socket";

atomos_error::error! {
    /// Why the loop ended, or could not be made.
    #[derive(Debug)]
    pub enum Error {
        /// The socket it was handed to accept on does not listen: nothing
        /// would ever be accepted from it.
        #[error("the bus's socket does not listen")]
        NotListening,
        /// Whether the socket it was handed listens could not be read.
        #[error("whether the bus's socket listens could not be read")]
        Listener(#[source] Errno),
        /// The listening socket was shut for reading by another holder of it,
        /// and accepts no connection any more: said once by its accepting, and
        /// the bus ends, for its unit to be started again.
        #[error("the bus's socket was shut for reading, and accepts no connection any more")]
        Shut,
        /// The loop failed: its wait, or the kernel's watch of the
        /// supervisor's descriptor or of the listening socket.
        #[error("the bus's loop failed")]
        Loop(#[source] atomos_event_loop::Error),
    }
}

atomos_error::error! {
    /// How a connection the broker did not end came to be closed: it hung up,
    /// or the bus let it go, and why.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Departure {
        /// It hung up: its end of file read, its socket reset by its close
        /// (`ECONNRESET`), or shut down both ways.
        #[error("it hung up")]
        HungUp,
        /// It shut its reading while the bus had something to write it: the
        /// write refused (`EPIPE`), the socket showing no hang-up.
        #[error("it shut its reading while the bus had something to write it")]
        ReadingShut,
        /// A write to it failed otherwise.
        #[error("a write to it failed")]
        WriteFailed(#[source] Errno),
        /// A read of it failed otherwise.
        #[error("a read of it failed")]
        ReadFailed(#[source] Errno),
        /// Descriptors it sent were cut on the way (`MSG_CTRUNC`).
        #[error("descriptors it sent were cut on the way")]
        DescriptorsCut,
    }
}

impl Departure {
    /// How a write that failed with `errno` lets its connection go: a
    /// hang-up where the write found its peer gone (`EPIPE`, `ECONNRESET`)
    /// and its socket shows a hang-up (`hung_up`, a wait asking for
    /// nothing; `None` where that wait failed), so that a client that
    /// closed with the bus's message unread is not said as one the bus let
    /// go; any other failure is the bus's own (`ETOOMANYREFS`, `ENOBUFS`,
    /// `ENOMEM`), and said, a hang-up beside it or not. A close under way
    /// as the write fails -- the kernel shuts the closing end before it
    /// marks the bus's -- can show no hang-up yet; it is told apart once
    /// more when the close is told ([`Departure::told`]).
    #[must_use]
    fn of_write(errno: Errno, hung_up: Option<bool>) -> Self {
        match (errno, hung_up) {
            (Errno::PIPE | Errno::CONNRESET, Some(true)) => Self::HungUp,
            (Errno::PIPE, Some(false)) => Self::ReadingShut,
            (errno, _) => Self::WriteFailed(errno),
        }
    }

    /// `self` as it is told, the socket now showing `shown` (`None` where
    /// that wait failed): a reading shut whose socket shows a reset by now
    /// (`POLLERR`: its peer closed with bytes of the bus's unread, which a
    /// peer that only shut its reading never sets) was a close under way
    /// when the write failed, and is the client's hang-up. Read after the
    /// bus shut its own reading, a hang-up shown tells nothing: both ways
    /// are shut then, whoever shut the other.
    #[must_use]
    fn told(self, shown: Option<PollFlags>) -> Self {
        match (self, shown) {
            (Self::ReadingShut, Some(shown)) if shown.contains(PollFlags::ERROR) => Self::HungUp,
            (how, _) => how,
        }
    }

    /// How a read that failed with `errno` lets its connection go: a reset
    /// is its close with bytes of the bus's unread.
    #[must_use]
    fn of_read(errno: Errno) -> Self {
        if errno == Errno::CONNRESET {
            Self::HungUp
        } else {
            Self::ReadFailed(errno)
        }
    }

    /// What a read received, or how it ends its connection: descriptors
    /// cut on the way, or its end of file.
    ///
    /// # Errors
    ///
    /// [`Departure::DescriptorsCut`] or [`Departure::HungUp`].
    fn of_received(received: Received) -> Result<Received, Self> {
        if received.descriptors_cut {
            Err(Self::DescriptorsCut)
        } else if received.length == 0 {
            Err(Self::HungUp)
        } else {
            Ok(received)
        }
    }
}

/// Who runs a bus's loop: what the loop waits on beside its sockets, and
/// whom it tells what concerns the bus's policy and its journal.
pub trait Supervisor {
    /// The descriptor the loop waits on beside its sockets, shared with
    /// the loop while it runs ([`Bus::run`]): once it is readable or
    /// hung up, [`Supervisor::readable`] is asked. A supervisor that reads
    /// through a connection of its own shares a copy of that connection's
    /// socket -- made before the broker confines itself, as its list of
    /// system calls refuses the call a copy takes after (decision 0139).
    fn descriptor(&self) -> Rc<OwnedFd>;

    /// Whether the supervisor holds what it read and has not handed over:
    /// the loop asks [`Supervisor::readable`] then without waiting.
    fn pending(&self) -> bool;

    /// The descriptor is readable or hung up: what it says handed to
    /// `broker` -- verdicts on connections, a policy compiled again.
    /// [`ControlFlow::Break`] ends the loop.
    fn readable(&mut self, broker: &mut Broker) -> ControlFlow<()>;

    /// `peer` accepted: who it is to be settled ([`Broker::identify`]),
    /// now or once its verdict comes.
    fn connected(&mut self, broker: &mut Broker, peer: PeerId);

    /// A call of `peer` refused for access, with what it was told
    /// ([`Broker::refused`]): told before `peer`'s end is, before the
    /// refusal is written to `peer`, and before the loop stops.
    fn refused(&mut self, peer: PeerId, why: &str);

    /// `peer`, ended by the bus for `why`, closed.
    fn ended(&mut self, peer: PeerId, why: &Ending);

    /// `peer`, which the broker did not end, closed: it hung up, or the bus
    /// let it go, as `how` says.
    fn left(&mut self, peer: PeerId, how: &Departure);

    /// A connection refused as it was accepted, for `why` -- which names
    /// its user --, and closed: said in the journal.
    fn unadmitted(&mut self, why: &Unadmitted);

    /// A line of the listening socket's accepting, an instance of the
    /// journal's catalogue: a run of failures to accept, at its first,
    /// second, fourth failure and on, the run's end, or the socket shut
    /// (`atomos_serving::accepting`): said in the journal.
    fn accepting(&mut self, said: &Said);

    /// A round handled, at `now`: what the bus asked since -- its policy
    /// compiled again ([`Broker::reload_asked`]) -- dealt with. How long
    /// until the supervisor is to be asked again at the latest: a
    /// verdict's deadline. A break ends the loop.
    fn handled(&mut self, broker: &mut Broker, now: Instant) -> ControlFlow<(), Option<Duration>>;
}

/// The supervisor of a bus a test runs in its own process: it judges each
/// connection as it is accepted, by the function the launcher judges it by
/// ([`identity::judged`]), compiles the bus's policy again as it was
/// made, and hands each connection the bus ends to `ended`. The loop stops
/// once `stop` is readable or hung up.
pub struct Local<'a> {
    stop: Rc<OwnedFd>,
    ended: &'a mut dyn FnMut(PeerId, &Ending),
    processes: PathBuf,
}

impl std::fmt::Debug for Local<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Local")
            .field("stop", &self.stop)
            .field("processes", &self.processes)
            .finish_non_exhaustive()
    }
}

impl<'a> Local<'a> {
    /// A supervisor stopped by `stop`, each ending handed to `ended`, its
    /// connections' processes read under `/proc`.
    #[must_use]
    pub fn new(stop: OwnedFd, ended: &'a mut dyn FnMut(PeerId, &Ending)) -> Self {
        Self {
            stop: Rc::new(stop),
            ended,
            processes: PathBuf::from("/proc"),
        }
    }
}

impl Supervisor for Local<'_> {
    fn descriptor(&self) -> Rc<OwnedFd> {
        Rc::clone(&self.stop)
    }

    fn pending(&self) -> bool {
        false
    }

    fn readable(&mut self, _: &mut Broker) -> ControlFlow<()> {
        ControlFlow::Break(())
    }

    fn connected(&mut self, broker: &mut Broker, peer: PeerId) {
        let verdict = broker
            .credentials_of(peer)
            .map_or(Err(Unidentified::Unnamed), |credentials| {
                identity::judged(credentials, &self.processes)
            });
        broker.identify(peer, verdict);
    }

    // A test's bus has no journal: its refusals are its test's to see in
    // the answers.
    fn refused(&mut self, _: PeerId, _: &str) {}

    fn ended(&mut self, peer: PeerId, why: &Ending) {
        (self.ended)(peer, why);
    }

    // A test's bus has no journal: a connection it let go is its test's to
    // see as closed.
    fn left(&mut self, _: PeerId, _: &Departure) {}

    // A test's bus has no journal: its refused connections are its test's
    // to see as closed.
    fn unadmitted(&mut self, _: &Unadmitted) {}

    // A test's bus has no journal: a connection not accepted is its test's
    // to see as waiting.
    fn accepting(&mut self, _: &Said) {}

    fn handled(&mut self, broker: &mut Broker, _: Instant) -> ControlFlow<(), Option<Duration>> {
        if broker.reload_asked() {
            let options = broker.options().clone();
            broker.configure(options);
        }
        ControlFlow::Continue(None)
    }
}

/// What the loop's sources told in one wait, for the round to handle in
/// its order.
#[derive(Debug, Default)]
struct Told {
    /// Whether the supervisor's descriptor is readable or hung up.
    supervisor: bool,
    /// The connections the listening socket accepted, in order.
    accepted: Vec<OwnedFd>,
    /// The lines of its accepting.
    said: Vec<Said>,
    /// Whether it was shut for reading.
    shut: bool,
    /// Each connection ready, with what, in the connections' order: once
    /// each, whatever number of the round's dispatches told it.
    peers: BTreeMap<PeerId, Readiness>,
}

impl Told {
    /// What the listening socket's accepting handed over.
    fn accepting(&mut self, accepted: Accepted<OwnedFd>) {
        match accepted {
            Accepted::Connection(socket) => self.accepted.push(socket),
            Accepted::Resumed(said) => self.said.push(said),
            Accepted::Refused { said, .. } => self.said.extend(said),
            Accepted::Shut(said) => {
                self.said.push(said);
                self.shut = true;
            }
        }
    }
}

/// A connection's socket, and its source in the loop.
#[derive(Debug)]
struct Connection {
    /// The socket, read and written by the bus, and what the loop watches
    /// it for.
    socket: Watching<Rc<OwnedFd>>,
    /// Its source.
    token: RegistrationToken,
}

/// The bus between two waits: its broker, its connections, and what the
/// loop's sources told in the last.
#[derive(Debug)]
struct State {
    broker: Broker,
    /// What the loop's sources are inserted and taken out through.
    handle: LoopHandle<Self>,
    sockets: BTreeMap<PeerId, Connection>,
    /// The listening socket's source.
    listening: RegistrationToken,
    /// Whether the listening socket is waited on: not while [`AWAITING`]
    /// connections wait for their verdict.
    accepting: bool,
    /// How many connections the listening socket accepts in the next
    /// wait: as many as make up [`AWAITING`] waiting for their verdict.
    room: Room,
    /// What tells the listening socket's accepting that a connection
    /// closed: a pause after a failure -- `EMFILE`, say -- ends then,
    /// rather than at its timer.
    closing: Closing,
    /// A connection closed while the accepting paused: it is registered
    /// again before the next wait, which ends the pause.
    freed: bool,
    /// The connections the last wait told writable: written to with those
    /// something was queued for ([`Broker::queued`]).
    writable: BTreeSet<PeerId>,
    /// The connections written to since the loop was made, each write of
    /// one counted ([`Bus::flushes`]).
    flushes: u64,
    /// What the last wait told.
    told: Told,
    /// How long until an outbox over its budget may have stalled.
    deadline: Option<Duration>,
    /// How long until the supervisor is to be asked again.
    supervised: Option<Duration>,
    /// The connections the broker did not end that were let go, each with
    /// how and its socket, until the supervisor is told: the socket is
    /// closed once it is.
    left: Vec<(PeerId, Departure, Option<Rc<OwnedFd>>)>,
    /// The first failure of the loop's to take a connection's source out:
    /// the round ends the bus with it.
    failed: Option<atomos_event_loop::Error>,
    buffer: Vec<u8>,
}

/// The bus's wait: the epoll instance and timer descriptor of its event
/// loop, made before the broker confines itself -- its list of system
/// calls refuses the calls that make them (decision 0139) -- and handed to
/// its loop once the launcher has said which bus to serve
/// ([`Bus::on`]).
#[derive(Debug)]
pub struct Waiting(EventLoop<State>);

impl Waiting {
    /// A wait of its own.
    ///
    /// # Errors
    ///
    /// [`Error::Loop`] where the kernel refuses its epoll instance or its
    /// timer descriptor.
    pub fn new() -> Result<Self, Error> {
        EventLoop::new().map(Self).map_err(Error::Loop)
    }
}

/// The bus's thread: its listening socket, its connections' sockets and
/// its broker, in one event loop.
#[derive(Debug)]
pub struct Bus {
    waiting: Waiting,
    state: State,
}

impl Bus {
    /// The loop of `broker`, accepting connections on `listener`, which
    /// listens and does not block: made so by whoever hands it over, the
    /// launcher or systemd, never here -- the broker's filter refuses
    /// `fcntl` but to read a descriptor's own flags (decision 0139).
    ///
    /// # Errors
    ///
    /// As [`Bus::on`], and [`Error::Loop`] where its wait cannot be
    /// made ([`Waiting::new`]).
    pub fn new(listener: OwnedFd, broker: Broker) -> Result<Self, Error> {
        Self::on(Waiting::new()?, listener, broker)
    }

    /// The loop of `broker` on `waiting`, accepting connections on
    /// `listener`, as [`Bus::new`] has it.
    ///
    /// # Errors
    ///
    /// [`Error::NotListening`] where `listener` does not listen, or
    /// [`Error::Listener`] where whether it does cannot be read -- checked
    /// here, so that no failure of a socket that cannot listen is waited
    /// out later --, and [`Error::Loop`] where the kernel refuses to watch
    /// it.
    pub fn on(waiting: Waiting, listener: OwnedFd, broker: Broker) -> Result<Self, Error> {
        if !socket_is_listening(&listener).map_err(Error::Listener)? {
            return Err(Error::NotListening);
        }
        Self::accepting(
            waiting,
            Accepting::new(Unblocked::new(listener), SOCKET),
            broker,
        )
    }

    /// A bus of `broker` on `waiting`, accepting by `accepting` -- the
    /// listening socket's, or a test's scripted one -- at most as many at
    /// once as make up [`AWAITING`].
    ///
    /// # Errors
    ///
    /// [`Error::Loop`] where the loop would not take the socket in.
    fn accepting<L>(
        waiting: Waiting,
        accepting: Accepting<L>,
        broker: Broker,
    ) -> Result<Self, Error>
    where
        L: Listener<Stream = OwnedFd> + 'static,
    {
        let handle = waiting.0.handle();
        let room = Room::default();
        let accepting = accepting.at_once(AWAITING).within(room.clone());
        let closing = accepting.closing();
        let listening = handle
            .insert_source(accepting, |accepted, state: &mut State| {
                state.told.accepting(accepted);
            })
            .map_err(Error::Loop)?;
        Ok(Self {
            waiting,
            state: State {
                broker,
                handle,
                sockets: BTreeMap::new(),
                listening,
                accepting: true,
                room,
                closing,
                freed: false,
                writable: BTreeSet::new(),
                flushes: 0,
                told: Told::default(),
                deadline: None,
                supervised: None,
                left: Vec::new(),
                failed: None,
                buffer: vec![0; READ],
            },
        })
    }

    /// Its broker.
    #[must_use]
    pub const fn broker(&self) -> &Broker {
        &self.state.broker
    }

    /// How many times it wrote to a connection since it was made: once for
    /// each connection something was queued for, or that a wait told
    /// writable, in each of a round's writes -- never one for each
    /// connection it holds (measurement 0572).
    #[must_use]
    pub const fn flushes(&self) -> u64 {
        self.state.flushes
    }

    /// The loop run by `supervisor`, until it says to stop, its descriptor
    /// waited on beside the sockets meanwhile.
    ///
    /// # Errors
    ///
    /// [`Error`] where the loop fails, or its listening socket was shut:
    /// the bus cannot go on then.
    pub fn run(&mut self, supervisor: &mut dyn Supervisor) -> Result<(), Error> {
        let watched = self
            .state
            .handle
            .insert_source(
                Generic::<_, Infallible>::new(supervisor.descriptor()),
                |_, state: &mut State| {
                    state.told.supervisor = true;
                    Ok(PostAction::Continue)
                },
            )
            .map_err(Error::Loop)?;
        let ended = loop {
            match self.round(supervisor, None) {
                Ok(ControlFlow::Continue(())) => {}
                Ok(ControlFlow::Break(())) => break Ok(()),
                Err(error) => break Err(error),
            }
        };
        // What the supervisor's last commands made -- a held call refused
        // once its verdict came, a connection ended or let go -- is told
        // before the bus stops, as in every other round, also where the
        // bus stops for a failure.
        self.state.reap(supervisor);
        // Its descriptor the supervisor's alone again.
        let unwatched = self.state.handle.remove(watched).map_err(Error::Loop);
        ended.and(unwatched)
    }

    /// One round of the loop: a wait -- `longest` at the most, where it is
    /// given --, and what it found handled. Whether the supervisor said to
    /// stop.
    ///
    /// # Errors
    ///
    /// As [`Bus::run`].
    fn round(
        &mut self,
        supervisor: &mut dyn Supervisor,
        longest: Option<Duration>,
    ) -> Result<ControlFlow<()>, Error> {
        let pending = supervisor.pending();
        let wait = [self.state.prepared(pending)?, longest]
            .into_iter()
            .flatten()
            .min();
        self.waiting
            .0
            .dispatch(wait, &mut self.state)
            .map_err(Error::Loop)?;
        // A wait that took in all it takes may have left connections that
        // were ready at the same moment, a hang-up among them: looked at
        // again without a wait, until a look tells no connection the
        // round has not been told of, so that every hang-up the kernel
        // had goes before what others sent after it.
        while self.waiting.0.filled() {
            let told = self.state.told.peers.len();
            self.waiting
                .0
                .dispatch(Some(Duration::ZERO), &mut self.state)
                .map_err(Error::Loop)?;
            if self.state.told.peers.len() == told {
                break;
            }
        }
        self.state.handled(supervisor, pending)
    }
}

impl State {
    /// Each socket watched for what the bus would do with it before the
    /// next wait, and how long that wait may last: none where the
    /// supervisor has `pending` what it read. A connection held until who
    /// it is is settled, or that the broker does not admit a read of
    /// ([`Broker::admits_read`]), is waited on only for its end, and for
    /// room to write what waits for it; the listening socket not while
    /// [`AWAITING`] connections wait for their verdict, and for as many as
    /// make up [`AWAITING`] while fewer do. A watch is changed in the
    /// kernel only where it changes.
    ///
    /// # Errors
    ///
    /// [`Error::Loop`] where the kernel refuses a watch's change.
    fn prepared(&mut self, pending: bool) -> Result<Option<Duration>, Error> {
        let room = AWAITING.saturating_sub(self.broker.awaiting());
        self.room.set(room);
        let freed = std::mem::take(&mut self.freed);
        if (room > 0) != self.accepting {
            // Enabled, it is registered again, which ends a pause a close
            // freed; disabled, the pause ends as it is enabled.
            self.accepting = room > 0;
            let watched = if self.accepting {
                self.handle.enable(self.listening)
            } else {
                self.handle.disable(self.listening)
            };
            watched.map_err(Error::Loop)?;
        } else if freed && self.accepting {
            self.handle.update(self.listening).map_err(Error::Loop)?;
        }
        for (peer, connection) in &self.sockets {
            let interest = Interest {
                readable: !self.broker.is_held(*peer) && self.broker.admits_read(*peer),
                writable: self
                    .broker
                    .outbox_of(*peer)
                    .is_some_and(|outbox| !outbox.is_empty()),
            };
            connection.socket.watch(interest).map_err(Error::Loop)?;
        }
        // The deadlines were reckoned before the wait began: they are past
        // when the wait ends.
        Ok([
            pending.then_some(Duration::ZERO),
            self.deadline,
            self.supervised,
        ]
        .into_iter()
        .flatten()
        .min())
    }

    /// What the last wait told handled, in the round's order: the
    /// supervisor's word, the connections accepted, those that hung up --
    /// each read to its end and closed before anybody else's is read --,
    /// one read of each other that is readable, the outboxes written, the
    /// broker's deadlines and the supervisor's. Whether the supervisor said
    /// to stop.
    ///
    /// # Errors
    ///
    /// [`Error::Shut`] where the listening socket was shut, [`Error::Loop`]
    /// where a connection's source could not be taken out of the loop, or
    /// the kernel refused to watch the supervisor's descriptor.
    fn handled(
        &mut self,
        supervisor: &mut dyn Supervisor,
        pending: bool,
    ) -> Result<ControlFlow<()>, Error> {
        let told = std::mem::take(&mut self.told);
        // What the wait accepted is admitted -- counted in its user's
        // share -- or closed before the controller is read: what one read
        // of it brings is the room the bus keeps for connections not yet
        // counted (`RESERVED_DESCRIPTORS`), never both at once.
        for socket in told.accepted {
            self.connect(socket, supervisor)?;
        }
        if (told.supervisor || pending) && supervisor.readable(&mut self.broker).is_break() {
            return Ok(ControlFlow::Break(()));
        }
        self.reap(supervisor);
        for said in &told.said {
            supervisor.accepting(said);
        }
        if told.shut {
            return Err(Error::Shut);
        }
        // Each connection that hung up first, read to its end and
        // closed: a message another connection sent after the close
        // finds the bus as the close left it -- its names released --
        // whichever comes first in the connections' order.
        let (gone, open): (Vec<_>, Vec<_>) = told
            .peers
            .into_iter()
            .partition(|(_, readiness)| readiness.hung_up);
        for (peer, _) in gone {
            self.drain(peer, None);
            self.reap(supervisor);
        }
        for (peer, readiness) in open {
            if readiness.writable {
                self.writable.insert(peer);
            }
            if readiness.readable
                && let Reading::Ended(how) = self.read(peer)
            {
                self.close(peer, how);
            }
            self.reap(supervisor);
        }
        self.write();
        let now = Instant::now();
        self.deadline = self.broker.expire(now);
        self.reap(supervisor);
        match supervisor.handled(&mut self.broker, now) {
            ControlFlow::Break(()) => return Ok(ControlFlow::Break(())),
            ControlFlow::Continue(next) => self.supervised = next,
        }
        self.reap(supervisor);
        // What the supervisor's answers queued goes out before the next
        // wait, which wakes for an outbox only once it is not empty; a
        // connection that refused it is told and closed now, not once the
        // next wait ends.
        self.write();
        self.reap(supervisor);
        self.failed
            .take()
            .map(Error::Loop)
            .map_or(Ok(ControlFlow::Continue(())), Err)
    }

    /// Every connection the broker ended told the supervisor, with why,
    /// and then closed, as is every other connection let go, with how --
    /// each after the calls the bus refused it, which the supervisor names
    /// it in while it still knows it. Told before its socket closes, so
    /// that what the client sees as its end comes after the journal's
    /// reason for it.
    fn reap(&mut self, supervisor: &mut dyn Supervisor) {
        for (peer, why) in self.broker.refused() {
            supervisor.refused(peer, &why);
        }
        for (peer, why) in self.broker.ended() {
            let socket = self.unwatched(peer);
            supervisor.ended(peer, &why);
            drop(socket);
        }
        for (peer, how, socket) in std::mem::take(&mut self.left) {
            let how = match (&how, socket.as_ref()) {
                (Departure::ReadingShut, Some(socket)) => how.told(shown(socket)),
                _ => how,
            };
            supervisor.left(peer, &how);
            drop(socket);
        }
    }

    /// `socket`, accepted, made a connection: who it is, as the kernel
    /// says it -- or closed, where the bus cannot tell --, its socket
    /// watched, and handed to the supervisor to settle who it is beyond
    /// that.
    ///
    /// # Errors
    ///
    /// [`Error::Loop`] where the loop failed otherwise than by the
    /// kernel's refusal to watch the connection, which refuses it alone.
    fn connect(&mut self, socket: OwnedFd, supervisor: &mut dyn Supervisor) -> Result<(), Error> {
        let admitted = credentials(&socket).and_then(|credentials| {
            let user = credentials.uid;
            self.broker.connect(credentials).map(|peer| (peer, user))
        });
        match admitted {
            Ok((peer, user)) => {
                let source = Generic::<_, Infallible>::new(Rc::new(socket));
                let socket = source.watching();
                let inserted =
                    self.handle
                        .insert_source(source, move |readiness, state: &mut Self| {
                            let told = state.told.peers.entry(peer).or_insert(Readiness::EMPTY);
                            told.readable |= readiness.readable;
                            told.writable |= readiness.writable;
                            told.hung_up |= readiness.hung_up;
                            Ok(PostAction::Continue)
                        });
                let watched = watched(inserted, user)?.map(|token| Connection { socket, token });
                self.settled(peer, watched, supervisor);
            }
            // Refused alone, and said: its socket closed as it goes out of
            // scope, once it is.
            Err(why) => {
                self.freed |= self.closing.closed();
                supervisor.unadmitted(&why);
            }
        }
        self.reap(supervisor);
        Ok(())
    }

    /// `peer`, admitted by the broker, made a connection where its socket
    /// is `watched`, and handed to the supervisor; refused alone where the
    /// kernel would not let the bus watch it, and said -- gone from the
    /// broker as it came, its socket closed as it goes out of scope.
    fn settled(
        &mut self,
        peer: PeerId,
        watched: Result<Connection, Unadmitted>,
        supervisor: &mut dyn Supervisor,
    ) {
        match watched {
            Ok(connection) => {
                self.sockets.insert(peer, connection);
                supervisor.connected(&mut self.broker, peer);
            }
            Err(why) => {
                self.broker.hang_up(peer);
                self.freed |= self.closing.closed();
                supervisor.unadmitted(&why);
            }
        }
    }

    /// What `peer` sent, one read of it, handed to the broker, where the
    /// broker admits a read of it ([`Broker::admits_read`]) and its socket
    /// is held; where the read finds the connection's end, how it ended,
    /// for its caller to close it.
    ///
    /// The socket was said to be readable, or is being let go
    /// ([`State::drain`]), and this thread alone reads it, so a read
    /// that finds nothing (`EAGAIN`) is of a connection that sends no more;
    /// being non-blocking, it is not interrupted (`EINTR`): an error is the
    /// socket's end, and said with its number ([`Departure::of_read`]).
    fn read(&mut self, peer: PeerId) -> Reading {
        // A connection the broker holds a socket of only while it holds the
        // connection: one it ended or that hung up is admitted no read.
        let Some(connection) = self
            .sockets
            .get(&peer)
            .filter(|_| self.broker.admits_read(peer))
        else {
            return Reading::Unread;
        };
        match recvmsg(
            connection.socket.get_ref(),
            &mut self.buffer,
            RecvFlags::DONTWAIT,
        )
        .map_err(Departure::of_read)
        .and_then(Departure::of_received)
        {
            // A protocol broken ends the connection in the broker, which
            // names it among those it ended.
            Ok(received) => {
                let _ = self.broker.receive(
                    peer,
                    &self.buffer[..received.length],
                    received.descriptors,
                );
                Reading::Read
            }
            Err(how) => Reading::Ended(how),
        }
    }

    /// As much as the socket takes written to each connection something was
    /// queued for, or that the last wait told writable -- a connection whose
    /// socket took only part is watched for room to write, and told so --;
    /// a socket that fails is let go ([`State::drain`]). A connection that
    /// has nothing waiting costs a write nothing.
    fn write(&mut self) {
        let mut peers = self.broker.queued();
        peers.append(&mut self.writable);
        for peer in peers {
            self.flushes += 1;
            if let Err(how) = self.flush(peer) {
                self.drain(peer, Some(&how));
            }
        }
    }

    /// `peer`, which hung up or whose socket refused a write -- `failed`
    /// says how, its reading shut down then ([`State::flushed`]) --,
    /// read to its end and closed, with how it went: what it sent before
    /// it went is handled. A client
    /// that sends a signal and exits at once -- `dbus-send` -- closes its
    /// socket while the bus still has its welcome to write; the write
    /// fails (`EPIPE`) in a round whose wait came before the close,
    /// and closed there, the signal it sent was lost unread (found by
    /// `atomos-dbus`'s oracle of `dbus-send`, 2026-12-22). `dbus-daemon`
    /// reads a connection's last bytes before it lets it go too -- where
    /// the broker admits a read of it: one it does not is let go with what
    /// it sent last unread.
    fn drain(&mut self, peer: PeerId, failed: Option<&Departure>) {
        while self.sockets.contains_key(&peer) {
            match self.read(peer) {
                Reading::Read => {}
                // Ended by the broker for what it sent last -- a protocol
                // broken --: its end is told, with why, and its socket closed
                // with the broker's ended ([`State::reap`]), once.
                Reading::Unread if !self.broker.is_connected(peer) => return,
                Reading::Unread => self.close(peer, failed.cloned().unwrap_or(Departure::HungUp)),
                Reading::Ended(how) => self.close(peer, failed.cloned().unwrap_or(how)),
            }
        }
    }

    /// As much of what waits for `peer` written as its socket takes; where
    /// its socket refused a write, how that lets it go.
    ///
    /// Every socket the loop holds is a connection the broker holds: the
    /// loop closes each one the broker ended before it writes.
    fn flush(&mut self, peer: PeerId) -> Result<(), Departure> {
        self.flushed(peer).unwrap_or(Ok(()))
    }

    /// As [`State::flush`]: `None` for a connection of no socket.
    ///
    /// A refused write is told apart by the socket's state then
    /// ([`Departure::of_write`]): one that shows a hang-up is of a client
    /// that closed with the bus's message unread; `EPIPE` without one, of
    /// a client that shut its reading and is still there.
    ///
    /// A socket that refuses a write has its reading shut down
    /// (`shutdown(2)`, `SHUT_RD`) before it is let go: no more is read from
    /// it than its peer has sent already. A client that shut its own reading
    /// -- the bus's write to it fails -- could otherwise keep the bus's one
    /// thread reading what it sends on, past the round's fairness bound; now
    /// its further writes fail (`EPIPE`), and what was queued, a socket's
    /// buffer at most, is read to its end. The call takes no descriptor of
    /// its own, and on a connected Unix socket the loop holds it has no
    /// failure to answer: only a descriptor that is no socket, or none, is
    /// refused.
    fn flushed(&mut self, peer: PeerId) -> Option<Result<(), Departure>> {
        let socket = self.sockets.get(&peer)?.socket.get_ref();
        let outbox = self.broker.outbox(peer)?;
        while let Some(chunk) = outbox.chunk() {
            let fds: Vec<std::os::fd::BorrowedFd<'_>> = chunk.fds.iter().map(AsFd::as_fd).collect();
            // Non-blocking, so never interrupted.
            match sendmsg(
                socket,
                chunk.bytes,
                &fds,
                SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
            ) {
                Ok(count) => outbox.written(count),
                Err(Errno::AGAIN) => return Some(Ok(())),
                Err(errno) => {
                    let how = Departure::of_write(
                        errno,
                        shown(socket).map(|shown| shown.contains(PollFlags::HUP)),
                    );
                    let _ = shutdown_reading(socket);
                    return Some(Err(how));
                }
            }
        }
        Some(Ok(()))
    }

    /// `peer` gone, `how`: told to the broker, and kept with its socket for
    /// the supervisor, which is told before the socket closes
    /// ([`State::reap`]).
    fn close(&mut self, peer: PeerId, how: Departure) {
        self.broker.hang_up(peer);
        let socket = self.unwatched(peer);
        self.left.push((peer, how, socket));
    }

    /// `peer`'s socket out of the loop and out of the bus's hands: where it
    /// held one, the socket, open until its holder drops it. Where the loop
    /// cannot take its source out -- which leaves it watched, and its end
    /// told at every wait --, the round ends the bus.
    fn unwatched(&mut self, peer: PeerId) -> Option<Rc<OwnedFd>> {
        let connection = self.sockets.remove(&peer)?;
        let removed = self.handle.remove(connection.token);
        self.failed = self.failed.take().or_else(|| removed.err());
        // Its socket closes within the round, and its process's pidfd as
        // the broker lets it go: a pause after a failure to accept ends.
        self.freed |= self.closing.closed();
        Some(Rc::clone(connection.socket.get_ref()))
    }
}

/// What one read of a connection found.
#[derive(Debug, PartialEq, Eq)]
enum Reading {
    /// Bytes, handed to the broker.
    Read,
    /// Nothing read: the broker admits no read of it, or it holds no
    /// socket.
    Unread,
    /// The connection's end, and how.
    Ended(Departure),
}

/// What `socket` shows -- a hang-up (`POLLHUP`: its peer closed, or both
/// ways shut), a pending error (`POLLERR`) -- by a wait that asks for
/// nothing, which `poll(2)` answers unasked, and does not wait; `None`
/// where the wait failed.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until lane servingusers5 takes it onto the event loop, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
fn shown(socket: &impl AsFd) -> Option<PollFlags> {
    let mut state = [PollFd::new(socket, PollFlags::empty())];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    atomos_syscall::io::retry_on_intr(|| poll(&mut state, Some(&now)))
        .ok()
        .map(|_| state[0].revents())
}

/// What a connection's source in the loop came to, of `user`'s: its
/// token; or, where the kernel refused to watch it (`ENOSPC`: as many
/// watches as the bus's user may make, `max_user_watches`; `ENOMEM`), the
/// connection refused alone, said naming its user -- never the bus.
///
/// # Errors
///
/// [`Error::Loop`] for any other failure of the loop's.
fn watched(
    inserted: Result<RegistrationToken, atomos_event_loop::Error>,
    user: u32,
) -> Result<Result<RegistrationToken, Unadmitted>, Error> {
    match inserted {
        Ok(token) => Ok(Ok(token)),
        Err(atomos_event_loop::Error::Kernel { errno, .. })
            if errno == Errno::NOSPC || errno == Errno::NOMEM =>
        {
            Ok(Err(Unadmitted::Unwatched { user, errno }))
        }
        Err(error) => Err(Error::Loop(error)),
    }
}

/// Who is at the other end of `socket`, as the kernel says
/// ([`atomos_peer::Credentials`]). Its groups are its supplementary
/// groups and its effective group, in order, each once, as `dbus-daemon`
/// counts a connection's groups.
///
/// # Errors
///
/// [`Unadmitted::Untold`] where the kernel cannot say -- the peer gone
/// already, or its groups unread, which no policy of groups could judge
/// -- or the bus has no descriptor left for the process's own: each
/// refuses that connection alone, said.
fn credentials(socket: &OwnedFd) -> Result<Credentials, Unadmitted> {
    let peer = atomos_peer::Credentials::of(socket).map_err(Unadmitted::Untold)?;
    let gids = Groups::of(peer.groups().iter().copied().chain([peer.gid()]));
    Ok(Credentials {
        uid: peer.user().uid(),
        gids,
        pid: peer.pid(),
        pidfd: peer.into_process().map(Rc::new),
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::Shutdown;
    use std::num::NonZeroU32;
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_bus_policy::Scope;
    use atomos_dbus::authentication::Guid;
    use atomos_dbus::message::Message;
    use atomos_dbus::specified::BUS;
    use atomos_namespace::ReverseDomainName;
    use atomos_syscall::event::PollFlags;
    use atomos_syscall::net::{MAX_DESCRIPTORS, SendFlags, sendmsg};
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;

    use super::{AWAITING, Bus, Departure, Reading, shown, watched};
    use crate::broker::{
        Broker, CONNECTION_DESCRIPTORS, Limits, Monitoring, Options, PeerId, Unadmitted,
    };
    use crate::identity::Identity;

    /// The interface the listener hears the signals of: of no service's.
    const TEST: ReverseDomainName = atomos_namespace::name!("Test");

    /// The interface of a signal to the sender alone: of no service's.
    const OTHER: ReverseDomainName = atomos_namespace::name!("Test", "Other");

    /// A loop of a session bus, driven by the test's hand rather than by
    /// its run: its listening socket in `directory`.
    fn driven(directory: &std::path::Path) -> Bus {
        bounded(directory, Limits::default(), crate::program::DESCRIPTORS)
    }

    /// As [`driven`], the bus held to `limits` and able to hold
    /// `descriptors`.
    fn bounded(directory: &std::path::Path, limits: Limits, descriptors: u64) -> Bus {
        let listener = UnixListener::bind(directory.join("bus")).expect("a listening socket");
        listener.set_nonblocking(true).expect("not blocking");
        Bus::new(OwnedFd::from(listener), broker(limits, descriptors)).expect("the bus's loop")
    }

    /// A session bus's broker, held to `limits` and able to hold
    /// `descriptors`.
    fn broker(limits: Limits, descriptors: u64) -> Broker {
        Broker::new(
            Options {
                guid: Guid::new([0x5a; 16]),
                machine_id: None,
                monitoring: Monitoring::Refused,
                policy: atomos_bus_policy::Policy::of(Scope::Session),
                limits,
                activatable: std::collections::BTreeSet::new(),
                own_uid: atomos_syscall::process::getuid().as_raw(),
                own_pid: std::process::id(),
            },
            descriptors,
        )
    }

    /// A listening socket whose accepts answer as the test scripts them,
    /// readied by a client that waits on it: `accept(2)`'s failures where
    /// no test can bring the process to its limit of descriptors.
    struct Scripted {
        socket: UnixListener,
        answers:
            std::cell::RefCell<std::collections::VecDeque<Result<Option<OwnedFd>, std::io::Error>>>,
    }

    impl std::os::fd::AsFd for Scripted {
        fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
            self.socket.as_fd()
        }
    }

    impl atomos_serving::accepting::Listener for Scripted {
        type Stream = OwnedFd;

        fn accept_stream(&self) -> Result<Option<OwnedFd>, std::io::Error> {
            self.answers.borrow_mut().pop_front().unwrap_or(Ok(None))
        }
    }

    /// A client of `driven` connected: its end, the bus's accepted as the
    /// loop accepts one.
    fn connected(driven: &mut Bus) -> UnixStream {
        let (bus, client) = UnixStream::pair().expect("a pair");
        // Not blocking, as the loop accepts every socket it connects.
        bus.set_nonblocking(true).expect("not blocking");
        let (stop, _stopped) = UnixStream::pair().expect("a pair");
        let mut ended = |_: PeerId, _: &crate::broker::Ending| {};
        driven
            .state
            .connect(
                OwnedFd::from(bus),
                &mut super::Local::new(OwnedFd::from(stop), &mut ended),
            )
            .expect("connected");
        client
    }

    /// A client of `driven`, authenticated and greeted (`Hello`), its
    /// connection read and the welcome written: its end, and its peer.
    fn joined(driven: &mut Bus) -> (UnixStream, PeerId) {
        let mut client = connected(driven);
        let peer = *driven.state.sockets.keys().last().expect("connected");
        let uid = atomos_syscall::process::getuid().as_raw();
        let hex = atomos_hexadecimal::encode(uid.to_string());
        client
            .write_all(format!("\0AUTH EXTERNAL {hex}\r\nBEGIN\r\n").as_bytes())
            .expect("authenticated");
        sent(&mut client, &bus_call("Hello", Vec::new()), 1);
        read(driven, peer);
        driven.state.write();
        (client, peer)
    }

    /// The connections `driven` closed and has not told yet, each with how.
    fn left(driven: &Bus) -> Vec<(PeerId, Departure)> {
        driven
            .state
            .left
            .iter()
            .map(|(peer, how, _)| (*peer, how.clone()))
            .collect()
    }

    /// One read of `peer` by `driven`, against what the bus holds now.
    fn read(driven: &mut Bus, peer: PeerId) {
        driven.state.read(peer);
    }

    /// A call of the bus's `member` with `body`.
    fn bus_call(member: &str, body: Vec<atomos_dbus::value::Value>) -> Message {
        Message::method_call(atomos_dbus::specified::BUS_PATH, member)
            .and_then(|call| call.with_interface(BUS))
            .and_then(|call| call.with_destination(BUS.word()))
            .and_then(|call| call.with_body(body))
            .expect("a call")
    }

    /// `message` written on `client` with `serial`.
    fn sent(client: &mut UnixStream, message: &Message, serial: u32) {
        let bytes = message
            .encode(NonZeroU32::new(serial).expect("not nought"))
            .expect("encoded");
        client.write_all(&bytes).expect("written");
    }

    /// Every message the bus wrote `client` so far, its `OK` line passed
    /// over.
    fn received(client: &mut UnixStream) -> Vec<Message> {
        client.set_nonblocking(true).expect("non-blocking");
        let mut bytes = Vec::new();
        let mut chunk = [0_u8; 4096];
        while let Ok(count) = client.read(&mut chunk) {
            if count == 0 {
                break;
            }
            bytes.extend_from_slice(&chunk[..count]);
        }
        let start = bytes
            .windows(2)
            .position(|pair| pair == b"\r\n")
            .expect("the OK line")
            + 2;
        let mut rest = &bytes[start..];
        let mut messages = Vec::new();
        while let Some(length) = Message::length(rest).expect("a length") {
            messages.push(Message::read(&rest[..length]).expect("a message"));
            rest = &rest[length..];
        }
        messages
    }

    /// A supervisor that goes on, compiles the policy again as it was made
    /// where asked, and keeps each end it is told -- whether the client's
    /// end of the socket, where it holds one, still finds the bus's open
    /// then: an end told before its socket closes.
    struct Recording {
        /// Its end of a pair whose other end it keeps too: never readable.
        descriptor: (Rc<OwnedFd>, UnixStream),
        client: Option<UnixStream>,
        /// Whether it has read what it is to handle already, as the
        /// controller's does a message it read whole: asked to read at
        /// once, and then says to stop.
        pending: bool,
        told: Vec<String>,
    }

    impl Recording {
        /// A recording supervisor, watching `client` where one is given.
        fn new(client: Option<&UnixStream>) -> Self {
            let (descriptor, other) = UnixStream::pair().expect("a pair");
            Self {
                descriptor: (Rc::new(OwnedFd::from(descriptor)), other),
                client: client.map(|client| client.try_clone().expect("its socket")),
                pending: false,
                told: Vec::new(),
            }
        }

        /// How the client's end finds the bus's: `open` where a read finds
        /// nothing yet, `closed` at its end of file.
        fn seen(&mut self) -> &'static str {
            let Some(client) = self.client.as_mut() else {
                return "unwatched";
            };
            client.set_nonblocking(true).expect("non-blocking");
            match client.read(&mut [0_u8; 1]) {
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => "open",
                Ok(0) => "closed",
                other => panic!("the client read {other:?}"),
            }
        }
    }

    impl super::Supervisor for Recording {
        fn descriptor(&self) -> Rc<OwnedFd> {
            Rc::clone(&self.descriptor.0)
        }

        fn pending(&self) -> bool {
            self.pending
        }

        fn readable(&mut self, broker: &mut Broker) -> std::ops::ControlFlow<()> {
            self.told
                .push(format!("read, {} awaiting", broker.awaiting()));
            std::ops::ControlFlow::Break(())
        }

        fn connected(&mut self, _: &mut Broker, peer: PeerId) {
            self.told.push(format!("connected {}", peer.unique_name()));
        }

        fn refused(&mut self, _: PeerId, _: &str) {}

        fn ended(&mut self, peer: PeerId, _: &crate::broker::Ending) {
            let seen = self.seen();
            self.told
                .push(format!("ended {} ({seen})", peer.unique_name()));
        }

        fn left(&mut self, peer: PeerId, how: &Departure) {
            let seen = self.seen();
            self.told
                .push(format!("left {}: {how} ({seen})", peer.unique_name()));
        }

        fn unadmitted(&mut self, why: &Unadmitted) {
            self.told
                .push(format!("unadmitted: {}", atomos_error::said(why)));
        }

        fn accepting(&mut self, _: &atomos_journal::Said) {}

        fn handled(
            &mut self,
            broker: &mut Broker,
            _: std::time::Instant,
        ) -> std::ops::ControlFlow<(), Option<std::time::Duration>> {
            if broker.reload_asked() {
                let options = broker.options().clone();
                broker.configure(options);
            }
            std::ops::ControlFlow::Continue(None)
        }
    }

    /// Bytes no message begins with: an endianness that is none.
    const BROKEN: [u8; 16] = *b"X\x01\x00\x01\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00";

    /// Verifies: REQ-PERM-289. Technique: state-transition -- a connection
    /// the broker ends, and one that hangs up by shutting its writing
    /// alone, each in its round. Oracle: specification -- the supervisor
    /// told while the client still finds the bus's socket open, which it
    /// finds closed once the round is over.
    #[test]
    fn an_end_is_told_before_its_socket_closes() {
        let directory = atomos_testkit::shallow::directory("bus-loop").expect("a directory");
        let mut driven = driven(directory.path());
        let (mut breaking, broken) = joined(&mut driven);
        let _welcome = received(&mut breaking);
        breaking.write_all(&BROKEN).expect("written");
        let mut recording = Recording::new(Some(&breaking));
        assert!(
            driven
                .round(&mut recording, Some(Timeout::Answer.duration()))
                .expect("a round")
                .is_continue()
        );
        assert_eq!(
            recording.told,
            [format!("ended {} (open)", broken.unique_name())]
        );
        assert_eq!(recording.seen(), "closed");
        // Shut for writing alone: readable at its end of file, and no
        // hang-up shown -- closed in the round that reads it.
        let (mut leaving, left_peer) = joined(&mut driven);
        let _welcome = received(&mut leaving);
        leaving.shutdown(Shutdown::Write).expect("its writing shut");
        let mut recording = Recording::new(Some(&leaving));
        assert!(
            driven
                .round(&mut recording, Some(Timeout::Answer.duration()))
                .expect("a round")
                .is_continue()
        );
        assert_eq!(
            recording.told,
            [format!(
                "left {}: it hung up (open)",
                left_peer.unique_name()
            )]
        );
        assert_eq!(recording.seen(), "closed");
    }

    /// Verifies: REQ-PERM-289. Technique: state-transition -- the answer
    /// the supervisor's own command queues, written in the round's last
    /// write, refused. Oracle: specification -- the end told, and the
    /// socket closed, before the round is over, not once the next wait
    /// ends.
    #[test]
    fn a_connection_that_refuses_the_round_s_last_write_is_told_in_that_round() {
        let directory = atomos_testkit::shallow::directory("bus-loop").expect("a directory");
        let mut driven = driven(directory.path());
        let (mut client, peer) = joined(&mut driven);
        let _welcome = received(&mut client);
        sent(&mut client, &bus_call("ReloadConfig", Vec::new()), 2);
        client.shutdown(Shutdown::Read).expect("its reading shut");
        let mut recording = Recording::new(None);
        assert!(
            driven
                .round(&mut recording, Some(Timeout::Answer.duration()))
                .expect("a round")
                .is_continue()
        );
        assert_eq!(
            recording.told,
            [format!(
                "left {}: it shut its reading while the bus had something to write it (unwatched)",
                peer.unique_name()
            )]
        );
        assert!(driven.state.sockets.is_empty() && driven.state.left.is_empty());
    }

    /// Verifies: REQ-PERM-289. Technique: state-transition -- a connection
    /// whose socket refused a write, read to its end, and ended by the
    /// broker for what it sent last. Oracle: specification -- its end told
    /// once, as the broker's, never a second time as let go.
    #[test]
    fn a_connection_ended_while_it_is_let_go_is_told_once() {
        let directory = atomos_testkit::shallow::directory("bus-loop").expect("a directory");
        let mut driven = driven(directory.path());
        let (mut client, peer) = joined(&mut driven);
        let _welcome = received(&mut client);
        sent(&mut client, &bus_call("GetId", Vec::new()), 2);
        driven.state.read(peer);
        client.shutdown(Shutdown::Read).expect("its reading shut");
        client.write_all(&BROKEN).expect("written");
        driven.state.write();
        assert!(left(&driven).is_empty(), "not let go: ended");
        let mut recording = Recording::new(None);
        driven.state.reap(&mut recording);
        assert_eq!(
            recording.told,
            [format!("ended {} (unwatched)", peer.unique_name())]
        );
        assert!(driven.state.sockets.is_empty());
    }

    /// A supervisor that stops the bus after one round, and keeps what the
    /// loop tells it, in order: where its descriptor is readable, its one
    /// command is the verdict on `held`, read in the same batch as its end
    /// -- the launcher's last word before it ended --; where it is not, it
    /// says to stop once the round is handled.
    struct Stopping {
        descriptor: Rc<OwnedFd>,
        held: PeerId,
        told: Vec<String>,
    }

    impl super::Supervisor for Stopping {
        fn descriptor(&self) -> Rc<OwnedFd> {
            Rc::clone(&self.descriptor)
        }

        fn pending(&self) -> bool {
            false
        }

        fn readable(&mut self, broker: &mut Broker) -> std::ops::ControlFlow<()> {
            broker.identify(self.held, Ok(Identity { unit: None }));
            std::ops::ControlFlow::Break(())
        }

        fn connected(&mut self, _: &mut Broker, _: PeerId) {}

        fn refused(&mut self, peer: PeerId, why: &str) {
            self.told
                .push(format!("refused {}: {why}", peer.unique_name()));
        }

        fn ended(&mut self, peer: PeerId, _: &crate::broker::Ending) {
            self.told.push(format!("ended {}", peer.unique_name()));
        }

        fn left(&mut self, peer: PeerId, how: &Departure) {
            self.told
                .push(format!("left {}: {how}", peer.unique_name()));
        }

        fn unadmitted(&mut self, why: &crate::broker::Unadmitted) {
            self.told.push(format!("unadmitted: {why}"));
        }

        fn accepting(&mut self, (_, _, line): &atomos_journal::Said) {
            self.told.push(format!("accepting: {line}"));
        }

        fn handled(
            &mut self,
            _: &mut Broker,
            _: std::time::Instant,
        ) -> std::ops::ControlFlow<(), Option<std::time::Duration>> {
            std::ops::ControlFlow::Break(())
        }
    }

    /// Verifies: REQ-PERM-268. Technique: state-transition -- a call and
    /// the connection's end found in one wait, `IN` and `HUP` together.
    /// Oracle: specification.
    #[test]
    fn a_refusal_and_its_connection_s_end_in_one_round_are_told_in_that_order() {
        let directory = atomos_testkit::shallow::directory("bus-loop").expect("a directory");
        let mut driven = driven(directory.path());
        let mut options = driven.state.broker.options().clone();
        options.policy = atomos_bus_policy::Policy::of(Scope::System);
        driven.state.broker.configure(options);
        let (mut client, peer) = joined(&mut driven);
        let name = "de.ts13.atomos.Refused";
        sent(
            &mut client,
            &bus_call("RequestName", vec![name.into(), 0_u32.into()]),
            2,
        );
        drop(client);
        // The supervisor's descriptor has nothing to read: the one wait
        // finds the connection alone, its call and its end at once.
        let (descriptor, _launcher) = UnixStream::pair().expect("a pair");
        let mut stopping = Stopping {
            descriptor: Rc::new(OwnedFd::from(descriptor)),
            held: peer,
            told: Vec::new(),
        };
        driven.run(&mut stopping).expect("stopped");
        let unique = peer.unique_name();
        let [refused, left] = stopping.told.as_slice() else {
            panic!("not a refusal and an end: {:?}", stopping.told);
        };
        assert!(
            refused.starts_with(&format!("refused {unique}: ")) && refused.contains(name),
            "{:?}",
            stopping.told
        );
        assert_eq!(
            left,
            &format!("left {unique}: it hung up"),
            "{:?}",
            stopping.told
        );
    }

    /// Verifies: REQ-PERM-268. Technique: state-transition -- a call held
    /// until its connection's verdict, refused once the verdict comes, in
    /// the batch whose next word stops the bus. Oracle: specification.
    #[test]
    fn a_refusal_made_as_the_bus_stops_is_told_before_it_stops() {
        let directory = atomos_testkit::shallow::directory("bus-loop").expect("a directory");
        let mut driven = driven(directory.path());
        let mut options = driven.state.broker.options().clone();
        options.policy = atomos_bus_policy::Policy::of(Scope::System);
        driven.state.broker.configure(options);
        let (bus, mut client) = UnixStream::pair().expect("a pair");
        bus.set_nonblocking(true).expect("not blocking");
        driven
            .state
            .connect(OwnedFd::from(bus), &mut Recording::new(None))
            .expect("connected");
        let held = *driven.state.sockets.keys().last().expect("connected");
        let uid = atomos_syscall::process::getuid().as_raw();
        let hex = atomos_hexadecimal::encode(uid.to_string());
        client
            .write_all(format!("\0AUTH EXTERNAL {hex}\r\nBEGIN\r\n").as_bytes())
            .expect("authenticated");
        sent(&mut client, &bus_call("Hello", Vec::new()), 1);
        let name = "de.ts13.atomos.Refused";
        sent(
            &mut client,
            &bus_call("RequestName", vec![name.into(), 0_u32.into()]),
            2,
        );
        driven.state.read(held);
        assert!(driven.state.broker.is_held(held), "waits for its verdict");
        let (descriptor, mut launcher) = UnixStream::pair().expect("a pair");
        launcher.write_all(b"\0").expect("the launcher's word");
        let mut stopping = Stopping {
            descriptor: Rc::new(OwnedFd::from(descriptor)),
            held,
            told: Vec::new(),
        };
        driven.run(&mut stopping).expect("stopped");
        let [told] = stopping.told.as_slice() else {
            panic!("not one refusal told: {:?}", stopping.told);
        };
        assert!(
            told.starts_with(&format!("refused {}: ", held.unique_name())) && told.contains(name),
            "{told}"
        );
    }

    /// Requirement: a test's bus judges each connection in its own process,
    /// and compiles its policy again as it was made (roadmap M22.37).
    /// Technique: state transition -- connected, judged, a reload asked
    /// and answered. Oracle: the D-Bus spec's `Hello`, dbus-daemon(1)'s
    /// `ReloadConfig`.
    #[test]
    fn a_test_s_bus_judges_its_connections_and_reloads_as_it_was_made() {
        let directory = atomos_testkit::shallow::directory("bus-loop").expect("a directory");
        let mut driven = driven(directory.path());
        let (stop, _stopped) = UnixStream::pair().expect("a pair");
        let mut ended = |_: PeerId, _: &crate::broker::Ending| {};
        let mut local = super::Local::new(OwnedFd::from(stop), &mut ended);
        assert!(format!("{local:?}").starts_with("Local"));
        let (mut client, peer) = joined(&mut driven);
        assert_eq!(driven.state.broker.awaiting(), 0, "judged as it connected");
        let options = driven.state.broker.options().clone();
        sent(&mut client, &bus_call("ReloadConfig", Vec::new()), 2);
        read(&mut driven, peer);
        assert!(
            super::Supervisor::handled(
                &mut local,
                &mut driven.state.broker,
                std::time::Instant::now()
            )
            .is_continue()
        );
        driven.state.write();
        let answered = received(&mut client);
        assert!(
            answered
                .iter()
                .any(|message| message.reply_serial().map(NonZeroU32::get) == Some(2)),
            "{answered:?}"
        );
        assert_eq!(
            driven.state.broker.options(),
            &options,
            "compiled again as it was made"
        );
        // A connection the broker does not know is judged as one with no
        // name, and passed over.
        super::Supervisor::connected(&mut local, &mut driven.state.broker, PeerId::new(99));
        assert!(!driven.state.broker.is_connected(PeerId::new(99)));
        // A connection not accepted is the test's to see as waiting.
        super::Supervisor::accepting(
            &mut local,
            &(
                atomos_journal::Priority::Error,
                &atomos_journal::message::journal::CONNECTION_NOT_ACCEPTED,
                "the bus's socket: a connection could not be accepted".to_owned(),
            ),
        );
    }

    /// Requirement: at most [`AWAITING`] connections wait for their verdict
    /// at once; the next waits in the listening socket's queue, which the
    /// loop does not wait on meanwhile, until one is judged (roadmap
    /// M22.37); each is taken not blocking. Technique: boundary --
    /// `AWAITING`, and one past it, in one readiness of the listening
    /// socket. Oracle: the constant, and fcntl(2)'s status flags.
    #[test]
    fn at_most_awaiting_connections_wait_for_their_verdict() {
        let directory = atomos_testkit::shallow::directory("bus-loop").expect("a directory");
        let mut driven = driven(directory.path());
        let mut unjudging = Recording::new(None);
        let clients: Vec<UnixStream> = (0..=AWAITING)
            .map(|_| UnixStream::connect(directory.path().join("bus")).expect("connected"))
            .collect();
        let mut round = |driven: &mut Bus| {
            assert!(
                driven
                    .round(&mut unjudging, Some(Duration::ZERO))
                    .expect("a round")
                    .is_continue()
            );
        };
        round(&mut driven);
        assert_eq!(driven.state.sockets.len(), AWAITING);
        assert_eq!(driven.state.broker.awaiting(), AWAITING);
        // Each taken not blocking, by `accept4` itself: the broker's filter
        // refuses the `fcntl` that would make it so after (decision 0139).
        for connection in driven.state.sockets.values() {
            assert!(
                atomos_syscall::fs::fcntl_getfl(connection.socket.get_ref())
                    .expect("its status")
                    .contains(atomos_syscall::fs::OFlags::NONBLOCK)
            );
        }
        round(&mut driven);
        assert_eq!(
            driven.state.sockets.len(),
            AWAITING,
            "the next waits in the queue"
        );
        assert!(!driven.state.accepting, "the socket is not waited on");
        let first = *driven.state.sockets.keys().next().expect("one");
        driven.state.broker.identify(first, Ok(Identity::default()));
        round(&mut driven);
        assert_eq!(
            driven.state.sockets.len(),
            AWAITING + 1,
            "taken once one is judged"
        );
        assert_eq!(clients.len(), AWAITING + 1);
    }

    /// Requirement: a connection is read only while what waits in it
    /// admits one read more within `CONNECTION_DESCRIPTORS`, its bytes
    /// left in the kernel's buffer until then; hung up then, it is let go
    /// unread, and what it held with it (decision 0240, amended
    /// 2026-12-26: the review of block busquotas, finding 5). Technique:
    /// boundary -- two reads' descriptors waiting, a message's first bytes
    /// with each. Oracle: the bus's counts, and what the client is
    /// answered.
    #[test]
    fn a_connection_is_read_only_while_what_it_holds_admits_a_read() {
        let directory = atomos_testkit::shallow::directory("bus-loop").expect("a directory");
        let mut driven = driven(directory.path());
        let (mut client, peer) = joined(&mut driven);
        let _welcome = received(&mut client);
        let held = driven.state.broker.descriptors_held();
        let null = std::fs::File::open("/dev/null").expect("null");
        let batch = vec![null.as_fd(); MAX_DESCRIPTORS];
        for _ in 0..2 {
            assert!(driven.state.broker.admits_read(peer));
            sendmsg(&client, b"l", &batch, SendFlags::empty()).expect("sent");
            assert_eq!(driven.state.read(peer), Reading::Read);
        }
        assert_eq!(
            driven.state.broker.descriptors_held(),
            held + CONNECTION_DESCRIPTORS
        );
        // Held to it: not read, nothing answered.
        assert!(!driven.state.broker.admits_read(peer));
        sent(&mut client, &bus_call("GetId", Vec::new()), 2);
        assert_eq!(driven.state.read(peer), Reading::Unread);
        driven.state.write();
        let mut chunk = [0_u8; 512];
        assert_eq!(
            client.read(&mut chunk).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::WouldBlock)
        );
        // Hung up: let go unread, its descriptors with it.
        drop(client);
        driven.state.drain(peer, None);
        assert!(driven.state.sockets.is_empty());
        assert_eq!(driven.state.broker.descriptors_held(), 0);
    }

    /// Requirement: a connection beyond its user's cap is refused as it
    /// is accepted and closed, the bus going on (decision 0240, amended
    /// 2026-12-26). Technique: boundary -- the cap of one at its second,
    /// under either supervisor. Oracle: the closed sockets, and the
    /// sockets the loop holds.
    #[test]
    fn a_connection_beyond_its_user_s_cap_is_closed() {
        let directory = atomos_testkit::shallow::directory("bus-loop").expect("a directory");
        let mut driven = bounded(
            directory.path(),
            Limits {
                connections: 1,
                ..Limits::default()
            },
            crate::program::DESCRIPTORS,
        );
        let (_client, peer) = joined(&mut driven);
        let mut refused = connected(&mut driven);
        let mut chunk = [0_u8; 16];
        assert_eq!(refused.read(&mut chunk).expect("closed"), 0);
        // Alike under another supervisor.
        let (bus, mut refused) = UnixStream::pair().expect("a pair");
        bus.set_nonblocking(true).expect("not blocking");
        driven
            .state
            .connect(OwnedFd::from(bus), &mut Recording::new(None))
            .expect("refused alone");
        assert_eq!(refused.read(&mut chunk).expect("closed"), 0);
        assert_eq!(
            driven.state.sockets.keys().copied().collect::<Vec<_>>(),
            [peer]
        );
    }

    #[test]
    fn what_a_client_sent_before_a_write_to_it_failed_is_handled() {
        // A listener of the signals of `de.ts13.atomos.Test`, and a sender to
        // whom the listener writes, so that the bus has something to write
        // it: the sender's signal, sent as it closes its socket, is still
        // unread when that write fails (EPIPE) -- as `dbus-send` closes
        // while the bus has its welcome to write.
        let directory = atomos_testkit::shallow::directory("bus-loop").expect("a directory");
        let mut driven = driven(directory.path());
        let (mut listener, listening) = joined(&mut driven);
        sent(
            &mut listener,
            &bus_call(
                "AddMatch",
                vec!["type='signal',interface='de.ts13.atomos.Test'".into()],
            ),
            2,
        );
        read(&mut driven, listening);
        driven.state.write();
        let (mut sender, sending) = joined(&mut driven);
        let to_sender = Message::signal("/a", OTHER, "Told")
            .and_then(|signal| signal.with_destination(&sending.unique_name()))
            .expect("a signal");
        sent(&mut listener, &to_sender, 3);
        read(&mut driven, listening);
        let said = Message::signal("/a", TEST, "Said").expect("a signal");
        sent(&mut sender, &said, 2);
        drop(sender);
        driven.state.write();
        assert!(
            !driven.state.sockets.contains_key(&sending),
            "the sender is let go"
        );
        // Closed with the bus's message unread: its own end, not the bus's
        // letting it go.
        assert_eq!(left(&driven), [(sending, Departure::HungUp)]);
        // The listener was written before the sender failed: what the
        // sender's last bytes queued for it goes in the next round, whose
        // wait watches the listener's socket for room to write it.
        assert!(
            driven
                .state
                .broker
                .outbox_of(listening)
                .is_some_and(|outbox| !outbox.is_empty()),
            "the signal waits for the listener"
        );
        driven.state.write();
        let heard: Vec<String> = received(&mut listener)
            .iter()
            .filter_map(|message| message.member().map(ToString::to_string))
            .collect();
        assert!(heard.iter().any(|member| member == "Said"), "{heard:?}");
    }

    #[test]
    fn a_connection_let_go_after_a_failed_write_sends_no_more_than_it_had_queued() {
        // A client that shut its own reading and sends on: the bus's write
        // to it fails, its reading is shut down there, its next write
        // fails, and what it queued before is still read and routed -- so
        // the bus's thread reads no more than a socket's buffer of it.
        let directory = atomos_testkit::shallow::directory("bus-loop").expect("a directory");
        let mut driven = driven(directory.path());
        let (mut listener, listening) = joined(&mut driven);
        sent(
            &mut listener,
            &bus_call(
                "AddMatch",
                vec!["type='signal',interface='de.ts13.atomos.Test'".into()],
            ),
            2,
        );
        read(&mut driven, listening);
        driven.state.write();
        let (mut sender, sending) = joined(&mut driven);
        let to_sender = Message::signal("/a", OTHER, "Told")
            .and_then(|signal| signal.with_destination(&sending.unique_name()))
            .expect("a signal");
        sent(&mut listener, &to_sender, 3);
        read(&mut driven, listening);
        let said = Message::signal("/a", TEST, "Said").expect("a signal");
        sent(&mut sender, &said, 2);
        sender.shutdown(Shutdown::Read).expect("its reading shut");
        assert_eq!(
            driven.state.flush(sending),
            Err(Departure::ReadingShut),
            "the write to it fails"
        );
        let more = said
            .encode(NonZeroU32::new(3).expect("not nought"))
            .expect("encoded");
        let refused = sender.write_all(&more).expect_err("no more is taken");
        assert_eq!(refused.kind(), std::io::ErrorKind::BrokenPipe);
        driven.state.drain(sending, Some(&Departure::ReadingShut));
        assert!(!driven.state.sockets.contains_key(&sending), "let go");
        // Let go for the write it refused, though its read ended at its end
        // of file.
        assert_eq!(left(&driven), [(sending, Departure::ReadingShut)]);
        driven.state.write();
        let heard: Vec<String> = received(&mut listener)
            .iter()
            .filter_map(|message| message.member().map(ToString::to_string))
            .collect();
        assert_eq!(
            heard.iter().filter(|member| *member == "Said").count(),
            1,
            "{heard:?}"
        );
    }

    /// Verifies: REQ-PERM-289 -- every connection the bus closes is told
    /// with how, a client's own hang-up told apart from the bus letting it
    /// go, and that said with why. Technique: partition -- each failure of a
    /// write with and without a hang-up shown, and where that could not be
    /// seen; a reset and any other failure of a read; a read of bytes, of
    /// none, and of descriptors cut. Oracle: unix(7) and send(2): `EPIPE`
    /// for a peer that closed or shut its reading, which only the
    /// peer's close shows as `POLLHUP`; `ECONNRESET` for a close with bytes
    /// unread.
    #[test]
    fn a_close_is_told_as_a_hang_up_or_as_the_bus_letting_go_and_why() {
        assert_eq!(
            Departure::of_write(Errno::PIPE, Some(true)),
            Departure::HungUp
        );
        assert_eq!(
            Departure::of_write(Errno::CONNRESET, Some(true)),
            Departure::HungUp
        );
        // The bus's own failure, said though the client went too.
        assert_eq!(
            Departure::of_write(Errno::TOOMANYREFS, Some(true)),
            Departure::WriteFailed(Errno::TOOMANYREFS)
        );
        assert_eq!(
            Departure::of_write(Errno::PIPE, Some(false)),
            Departure::ReadingShut
        );
        assert_eq!(
            Departure::of_write(Errno::PIPE, None),
            Departure::WriteFailed(Errno::PIPE)
        );
        assert_eq!(
            Departure::of_write(Errno::TOOMANYREFS, Some(false)),
            Departure::WriteFailed(Errno::TOOMANYREFS)
        );
        assert_eq!(Departure::of_read(Errno::CONNRESET), Departure::HungUp);
        assert_eq!(
            Departure::of_read(Errno::NOMEM),
            Departure::ReadFailed(Errno::NOMEM)
        );
        let received = |length, descriptors_cut| atomos_syscall::net::Received {
            length,
            full_length: length,
            data_cut: false,
            from: None,
            time: None,
            descriptors: Vec::new(),
            descriptors_cut,
            credentials: None,
        };
        assert_eq!(
            Departure::of_received(received(3, false)).map(|received| received.length),
            Ok(3)
        );
        assert_eq!(
            Departure::of_received(received(0, false)).map(|received| received.length),
            Err(Departure::HungUp)
        );
        assert_eq!(
            Departure::of_received(received(3, true)).map(|received| received.length),
            Err(Departure::DescriptorsCut)
        );
        // Each said with why, a failure's number with it.
        let said: Vec<String> = [
            Departure::HungUp,
            Departure::ReadingShut,
            Departure::WriteFailed(Errno::TOOMANYREFS),
            Departure::ReadFailed(Errno::NOMEM),
            Departure::DescriptorsCut,
        ]
        .iter()
        .map(|how| atomos_error::said(how))
        .collect();
        assert_eq!(
            said,
            [
                "it hung up".to_owned(),
                "it shut its reading while the bus had something to write it".to_owned(),
                format!(
                    "a write to it failed: {}",
                    atomos_error::said(&Errno::TOOMANYREFS)
                ),
                format!("a read of it failed: {}", atomos_error::said(&Errno::NOMEM)),
                "descriptors it sent were cut on the way".to_owned(),
            ]
        );
        // Told again: a reading shut whose socket shows a reset by then is
        // a hang-up; a hang-up shown tells nothing, nor a wait that failed.
        assert_eq!(
            Departure::ReadingShut.told(Some(PollFlags::HUP | PollFlags::ERROR)),
            Departure::HungUp
        );
        assert_eq!(
            Departure::ReadingShut.told(Some(PollFlags::HUP)),
            Departure::ReadingShut
        );
        assert_eq!(Departure::ReadingShut.told(None), Departure::ReadingShut);
        assert_eq!(
            Departure::WriteFailed(Errno::NOBUFS).told(Some(PollFlags::ERROR)),
            Departure::WriteFailed(Errno::NOBUFS)
        );
    }

    /// Verifies: REQ-PERM-289 -- a connection refused as it is accepted is
    /// refused alone, and said, naming its user: one the kernel will not
    /// let the bus watch, or whose process the bus cannot hold; any other
    /// failure of the loop's is the loop's. Technique: partition -- the
    /// loop's answer to a connection's watch. Oracle: `epoll_ctl(2)`'s
    /// `ENOSPC` (`max_user_watches`), and the errors of a descriptor not to
    /// be had (`EMFILE`).
    #[test]
    fn a_connection_the_bus_cannot_watch_or_name_is_refused_alone_and_said() {
        let refused = watched(
            Err(atomos_event_loop::Error::Kernel {
                call: "epoll_ctl",
                errno: Errno::NOSPC,
            }),
            7,
        );
        let why = refused
            .expect("refused alone, not the loop's")
            .expect_err("refused");
        assert_eq!(
            why,
            Unadmitted::Unwatched {
                user: 7,
                errno: Errno::NOSPC
            }
        );
        assert_eq!(
            atomos_error::said(&why),
            format!(
                "the bus could not watch the connection of its user 7: {}",
                atomos_error::said(&Errno::NOSPC)
            )
        );
        assert!(matches!(
            watched(Err(atomos_event_loop::Error::Ended), 7),
            Err(super::Error::Loop(atomos_event_loop::Error::Ended))
        ));
        assert!(matches!(
            watched(
                Err(atomos_event_loop::Error::Kernel {
                    call: "epoll_ctl",
                    errno: Errno::NOMEM,
                }),
                7
            ),
            Ok(Err(Unadmitted::Unwatched {
                errno: Errno::NOMEM,
                ..
            }))
        ));
        assert!(matches!(
            watched(
                Err(atomos_event_loop::Error::Kernel {
                    call: "epoll_ctl",
                    errno: Errno::BADF,
                }),
                7
            ),
            Err(super::Error::Loop(atomos_event_loop::Error::Kernel {
                errno: Errno::BADF,
                ..
            }))
        ));
        // Refused alone: gone from the broker as it came, and said.
        let directory = tempfile::tempdir().expect("a directory");
        let mut driven = driven(directory.path());
        let (bus, _client) = UnixStream::pair().expect("a pair");
        let credentials = super::credentials(&OwnedFd::from(bus)).expect("its credentials");
        let peer = driven.state.broker.connect(credentials).expect("admitted");
        let mut ordering = Recording::new(None);
        driven.state.settled(peer, Err(why.clone()), &mut ordering);
        assert_eq!(driven.broker().peers().count(), 0);
        assert_eq!(
            ordering.told,
            [format!("unadmitted: {}", atomos_error::said(&why))]
        );
        let untold = Unadmitted::Untold(atomos_peer::Untold::Unheld {
            uid: 7,
            errno: Errno::MFILE,
        });
        assert_eq!(
            atomos_error::said(&untold),
            format!(
                "no descriptor is left for the process of its user 7: {}",
                atomos_error::said(&Errno::MFILE)
            )
        );
    }

    /// Verifies: REQ-PERM-289. Technique: state-transition -- two clients
    /// that shut their reading and ask, the answer refused, both let go;
    /// one closes, its welcome unread, before the close is told. Oracle:
    /// unix(7) -- both ways shut once the bus shut its own reading, so a
    /// hang-up shows for both; a close with bytes unread leaves a reset
    /// (`POLLERR`), which a client that only shut its reading never does.
    #[test]
    fn a_reading_shut_is_told_as_a_hang_up_once_its_client_closed() {
        let directory = atomos_testkit::shallow::directory("bus-loop").expect("a directory");
        let mut driven = driven(directory.path());
        let (mut staying, stays) = joined(&mut driven);
        let (mut closing, closes) = joined(&mut driven);
        for client in [&mut staying, &mut closing] {
            client.shutdown(Shutdown::Read).expect("its reading shut");
            sent(client, &bus_call("GetId", Vec::new()), 2);
        }
        driven.state.read(stays);
        driven.state.read(closes);
        driven.state.write();
        assert_eq!(
            left(&driven),
            [
                (stays, Departure::ReadingShut),
                (closes, Departure::ReadingShut)
            ]
        );
        assert!(driven.state.left.iter().all(|(_, _, socket)| {
            socket
                .as_ref()
                .and_then(shown)
                .is_some_and(|shown| shown.contains(PollFlags::HUP))
        }));
        drop(closing);
        let mut recording = Recording::new(None);
        driven.state.reap(&mut recording);
        assert_eq!(
            recording.told,
            [
                format!(
                    "left {}: it shut its reading while the bus had something to write it \
                     (unwatched)",
                    stays.unique_name()
                ),
                format!("left {}: it hung up (unwatched)", closes.unique_name()),
            ]
        );
        drop(staying);
    }

    /// Verifies: REQ-BUS-170 -- the bus accepts on a socket that listens,
    /// or is not made. Technique: partition -- a listening socket, a
    /// connected one, a file that is no socket. Oracle: getsockopt(2)'s
    /// `SO_ACCEPTCONN` and its `ENOTSOCK`.
    #[test]
    fn a_bus_is_made_only_on_a_socket_that_listens() {
        let directory = tempfile::tempdir().expect("a directory");
        let driven = driven(directory.path());
        assert_eq!(driven.broker().peers().count(), 0);
        let broker = || {
            Broker::new(
                driven.state.broker.options().clone(),
                crate::program::DESCRIPTORS,
            )
        };
        let (connected, _other) = UnixStream::pair().expect("a pair");
        let refused = Bus::new(OwnedFd::from(connected), broker()).map(|_| ());
        assert!(matches!(refused, Err(super::Error::NotListening)));
        assert_eq!(
            refused.map_err(|error| atomos_error::said(&error)),
            Err("the bus's socket does not listen".to_owned())
        );
        let file = std::fs::File::open("/dev/null").expect("null");
        let refused = Bus::new(OwnedFd::from(file), broker()).map(|_| ());
        assert!(matches!(
            refused,
            Err(super::Error::Listener(Errno::NOTSOCK))
        ));
    }

    /// Verifies: REQ-BUS-170 -- a connection's end goes before what others
    /// sent after it however many were ready with it: a wait that took in
    /// all one wait takes (32) is looked at again, without a wait, until no
    /// connection more is told. Technique: boundary -- 40 connections
    /// ready at one moment, the last of them hung up, beyond what one wait
    /// takes in. Oracle: specification -- its socket closed in that round,
    /// every other connection kept.
    #[test]
    fn a_hang_up_beyond_what_one_wait_takes_in_is_closed_in_its_round() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut driven = driven(directory.path());
        let mut clients: Vec<(UnixStream, PeerId)> = (0..40).map(|_| joined(&mut driven)).collect();
        // Thirty-nine send the start of a message, and then the last hangs
        // up: the last of them the kernel was told of.
        for (client, _) in &mut clients[..39] {
            client.write_all(b"l").expect("written");
        }
        let (last, gone) = clients.pop().expect("forty");
        drop(last);
        let mut recording = Recording::new(None);
        assert!(
            driven
                .round(&mut recording, Some(Timeout::Answer.duration()))
                .expect("a round")
                .is_continue()
        );
        assert!(
            !driven.state.sockets.contains_key(&gone),
            "{:?}",
            recording.told
        );
        assert_eq!(driven.state.sockets.len(), 39);
    }

    /// Verifies: REQ-BUS-114 (the bus's reserve of descriptors) -- what a
    /// wake accepted is counted in its user's share, or closed, before the
    /// controller is read in that wake: the room of one read of the
    /// controller is the room of connections not yet counted, never both
    /// at once. Technique: state-transition -- a connection waiting to be
    /// accepted and the controller's message read at one wait. Oracle:
    /// specification, `RESERVED_DESCRIPTORS`'s account.
    #[test]
    fn a_connection_accepted_is_counted_before_the_controller_is_read() {
        let directory = atomos_testkit::shallow::directory("bus-loop").expect("a directory");
        let mut driven = driven(directory.path());
        let _client = UnixStream::connect(directory.path().join("bus")).expect("connected");
        let mut ordering = Recording::new(None);
        ordering.pending = true;
        driven
            .run(&mut ordering)
            .expect("run until it said to stop");
        assert_eq!(ordering.told, ["connected :1.1", "read, 1 awaiting"]);
    }

    /// Verifies: REQ-SERVING-2 -- a pause after a failure to accept ends
    /// once a connection of the bus's closes, not at its timer: a
    /// descriptor is free again. Technique: fault injection -- `EMFILE`
    /// answered by a scripted socket, its pause longer than the test's
    /// wait. Oracle: specification -- the connection waiting is accepted
    /// in the round after the close.
    #[test]
    fn a_pause_after_a_failure_to_accept_ends_once_a_connection_closes() {
        let directory = atomos_testkit::shallow::directory("bus-loop").expect("a directory");
        let path = directory.path().join("bus");
        let socket = UnixListener::bind(&path).expect("a listening socket");
        let _waiting = UnixStream::connect(&path).expect("connected");
        let (accepted, _client) = UnixStream::pair().expect("a pair");
        accepted.set_nonblocking(true).expect("not blocking");
        let long = Timeout::Answer.duration() * 4;
        let scripted = Scripted {
            socket,
            answers: std::cell::RefCell::new(
                [
                    Err(std::io::Error::from(Errno::MFILE)),
                    Ok(Some(OwnedFd::from(accepted))),
                ]
                .into_iter()
                .collect(),
            ),
        };
        let mut driven = Bus::accepting(
            super::Waiting::new().expect("a loop"),
            atomos_serving::accepting::Accepting::new(scripted, "scripted").pausing(long, long),
            broker(Limits::default(), crate::program::DESCRIPTORS),
        )
        .expect("the bus's loop");
        let first = connected(&mut driven);
        let mut recording = Recording::new(None);
        assert!(
            driven
                .round(&mut recording, Some(Duration::ZERO))
                .expect("a round")
                .is_continue()
        );
        // Refused, and paused: the first connection alone.
        assert_eq!(driven.state.sockets.len(), 1);
        drop(first);
        assert!(
            driven
                .round(&mut recording, Some(Timeout::Answer.duration()))
                .expect("a round")
                .is_continue()
        );
        assert!(driven.state.sockets.is_empty());
        assert!(
            driven
                .round(&mut recording, Some(Timeout::Answer.duration()))
                .expect("a round")
                .is_continue()
        );
        assert_eq!(driven.state.sockets.len(), 1);
    }

    /// Verifies: REQ-BUS-170 -- a wake writes to the connections something
    /// was queued for, never to every connection the bus holds. Technique:
    /// metamorphic -- 10 and 100 idle connections beside one that calls.
    /// Oracle: a count of the loop's writes to a connection, one for the
    /// call answered whatever the number idle (measurement 0572).
    #[test]
    fn a_wake_writes_to_the_connection_answered_alone_whatever_the_number_idle() {
        for idle in [10, 100] {
            let directory = tempfile::tempdir().expect("a directory");
            let mut driven = driven(directory.path());
            let _idle: Vec<(UnixStream, PeerId)> = (0..idle).map(|_| joined(&mut driven)).collect();
            let (mut calling, _) = joined(&mut driven);
            let _welcome = received(&mut calling);
            let before = driven.flushes();
            sent(&mut calling, &bus_call("GetId", Vec::new()), 2);
            let mut recording = Recording::new(None);
            assert!(
                driven
                    .round(&mut recording, Some(Timeout::Answer.duration()))
                    .expect("a round")
                    .is_continue()
            );
            assert_eq!(driven.flushes() - before, 1, "beside {idle} idle");
        }
    }

    /// Verifies: REQ-SERVING-10 -- a listening socket shut for reading by
    /// another holder of it is said once, and the bus ends, for its unit to
    /// be started again: it accepts no connection any more. Technique:
    /// state-transition. Oracle: shutdown(2) on a listening Unix socket,
    /// which leaves it readable with nothing to accept (`POLLRDHUP`).
    #[test]
    fn a_bus_whose_socket_was_shut_says_so_and_ends() {
        let directory = atomos_testkit::shallow::directory("bus-loop").expect("a directory");
        let options = driven(directory.path()).state.broker.options().clone();
        let listener = UnixListener::bind(directory.path().join("shut")).expect("listening");
        listener.set_nonblocking(true).expect("not blocking");
        let holder = listener.try_clone().expect("another holder");
        let mut shut = Bus::new(
            OwnedFd::from(listener),
            Broker::new(options, crate::program::DESCRIPTORS),
        )
        .expect("the bus's loop");
        atomos_syscall::net::shutdown_reading(&holder).expect("its reading shut");
        let (descriptor, _launcher) = UnixStream::pair().expect("a pair");
        let mut stopping = Stopping {
            descriptor: Rc::new(OwnedFd::from(descriptor)),
            held: PeerId::new(1),
            told: Vec::new(),
        };
        let ended = shut.run(&mut stopping);
        assert!(matches!(ended, Err(super::Error::Shut)), "{ended:?}");
        assert_eq!(
            ended.map_err(|error| atomos_error::said(&error)),
            Err(
                "the bus's socket was shut for reading, and accepts no connection any more"
                    .to_owned()
            )
        );
        assert_eq!(
            stopping.told,
            [
                "accepting: the bus's socket: the socket was shut for reading, and accepts no \
              connection any more"
            ]
        );
    }

    /// Verifies: REQ-BUS-170 -- each connection is watched for what the bus
    /// would do with it, and its watch changed only where that changes.
    /// Technique: state-transition -- a connection joined, with an answer
    /// queued, written, and one held for its verdict. Oracle:
    /// specification (decision 0228, roadmap M22.108): read while neither
    /// held nor past what the bus admits reading, written while its outbox
    /// holds something; no wait while the supervisor holds what it read.
    #[test]
    fn a_connection_is_watched_only_for_what_the_bus_would_do_with_it() {
        use atomos_event_loop::Interest;

        let directory = tempfile::tempdir().expect("a directory");
        let mut driven = driven(directory.path());
        let (mut client, peer) = joined(&mut driven);
        let interest = |driven: &Bus, peer| {
            driven
                .state
                .sockets
                .get(&peer)
                .map(|connection| connection.socket.interest())
        };
        assert_eq!(driven.state.prepared(false).expect("watched"), None);
        assert_eq!(interest(&driven, peer), Some(Interest::READ));
        // An answer queued: room to write it waited for too, until it is
        // written.
        sent(&mut client, &bus_call("GetId", Vec::new()), 2);
        driven.state.read(peer);
        assert_eq!(
            driven.state.prepared(true).expect("watched"),
            Some(Duration::ZERO),
            "no wait while the supervisor holds what it read"
        );
        assert_eq!(interest(&driven, peer), Some(Interest::BOTH));
        driven.state.write();
        driven.state.prepared(false).expect("watched");
        assert_eq!(interest(&driven, peer), Some(Interest::READ));
        // Held for its verdict: waited on for its end alone.
        let (bus, mut held) = UnixStream::pair().expect("a pair");
        bus.set_nonblocking(true).expect("not blocking");
        let mut unjudging = Recording::new(None);
        driven
            .state
            .connect(OwnedFd::from(bus), &mut unjudging)
            .expect("connected");
        let waiting = *driven.state.sockets.keys().last().expect("connected");
        let uid = atomos_syscall::process::getuid().as_raw();
        held.write_all(
            format!(
                "\0AUTH EXTERNAL {}\r\nBEGIN\r\n",
                atomos_hexadecimal::encode(uid.to_string())
            )
            .as_bytes(),
        )
        .expect("authenticated");
        sent(&mut held, &bus_call("Hello", Vec::new()), 1);
        driven.state.read(waiting);
        driven.state.write();
        assert!(driven.state.broker.is_held(waiting));
        driven.state.prepared(false).expect("watched");
        assert_eq!(interest(&driven, waiting), Some(Interest::HANG_UP));
    }
}
