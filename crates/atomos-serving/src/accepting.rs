// SPDX-License-Identifier: Apache-2.0
//
// The source's shape -- a listening socket paused behind a timer of the
// loop's -- from atomos-wayland's own (Smithay, commit c1328901, by Victor
// Berger, Victoria Brekenfeld and the Smithay contributors, under the MIT
// licence, whose notice is in atomos-wayland's ATTRIBUTION.md), where it was
// atomos's own already; moved here to be shared.

//! A listening socket's connections accepted, and its failures to accept
//! waited out: the accepting path of the services on the serving loop
//! ([`Serving`](crate::Serving)) and of the compositor's sockets, and, by
//! [`serve`], of the programs that answer one connection at a time on a
//! thread of their own.
//!
//! `accept(2)` that fails for want of a descriptor -- `EMFILE`, the
//! process's own limit, or `ENFILE`, the machine's -- fails again at once,
//! as long as nothing is closed: a loop that only goes round spins at a
//! whole core, and one that says each failure fills the journal as fast.
//! So a failure pauses the socket -- it leaves the loop's epoll set, and a
//! timer of the loop's ends the pause -- for the one doubling
//! [`Backoff`]'s pause, from [`FIRST_PAUSE`] to [`LONGEST_PAUSE`]; the
//! connections already accepted are served all the while, as nothing
//! sleeps. A run of failures is said at its first, second, fourth, eighth
//! failure and on -- a line for every doubling, never one for every
//! failure; the next connection accepted ends the run, and says so
//! ([`Failures`]). Each line is an instance of a message of the
//! journal's catalogue, whichever program says it: a failure
//! [`CONNECTION_NOT_ACCEPTED`], a run's end [`ACCEPTING_AGAIN`], a shut
//! socket [`SOCKET_SHUT`].
//!
//! A socket shut for reading -- by another holder of it, as a sandbox
//! shuts the socket it was handed -- is ready at every wait and holds
//! nothing to accept: it would turn the loop without end. A readiness
//! with nothing to accept is no such thing by itself -- another holder of
//! the socket may have taken the client first --, so the socket's state
//! decides (`POLLRDHUP`), and a shut socket leaves the loop, said once
//! ([`Accepted::Shut`]). So does a socket the kernel says is no listening
//! one any more ([`BROKEN`]) -- a TCP one shut for reading among them,
//! which listens no more, as one that never listened, and whose
//! `accept(2)` fails (`EINVAL`) --: no pause mends that, only a new
//! socket, which the service manager gives the service it starts again.
//! Waiting out is for what heals: a want of descriptors or memory, a
//! connection's own failure.
//!
//! A failure that is a connection's own -- it ended, or its network
//! failed, before it was taken -- is no failure of the socket's: accept(2)
//! has such errors "treated like `EAGAIN` by retrying", and the next
//! connection is asked for at once ([`GONE`]). A socket paused for want
//! of a descriptor that a closed connection gave back need not wait out
//! its pause: its holder tells it so ([`Closing`]).
//!
//! The defaults -- [`AT_ONCE`] a readiness, pauses from [`FIRST_PAUSE`]
//! to [`LONGEST_PAUSE`] -- are the services'; a holder with other bounds
//! sets its own ([`Accepting::at_once`], [`Accepting::pausing`]):
//! atomos-reactor's threads, 64 a turn and a rest of 500 ms ended by a
//! close (decision 0381).
//!
//! A socket is a [`Listener`]: a Unix one, a TCP one, one whose
//! connections come not blocking ([`Unblocked`]: the bus's broker), or one
//! held by its descriptor alone, of whichever family ([`Descriptor`]) -- as
//! atomos-reactor's threads hold theirs, each one of a `SO_REUSEPORT`
//! group or the one the service manager handed; [`Accepting::exclusive`]
//! makes a socket many loops wait on wake one of them. A holder that takes
//! only so many connections at once bounds a readiness by its [`Room`].
//!
//! A program that answers one connection at a time on a thread of its own
//! accepts by [`serve`] until it is on a loop: the same pauses and lines,
//! the pause waited by the caller.
//!
//! A program whose loop is its own `poll(2)` -- not yet the serving
//! loop's -- holds its socket's [`Accepting`] as [`Polled`]: the same
//! source in a loop of its own, whose descriptor the program's poll waits
//! on and whose pause bounds that wait, so that nothing sleeps and the
//! program's other descriptors are served while the socket rests.

use std::cell::Cell;
use std::convert::Infallible;
use std::io;
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_event_loop::{
    EventLoop, EventSource, Generic, Poll, PostAction, Readiness, TimeoutAction, Timer, Token,
    TokenFactory,
};
use atomos_journal::message::Message;
use atomos_journal::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED, SOCKET_SHUT};
use atomos_journal::{Priority, Said};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::{self, SocketAddrAny, Waiting};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::Backoff;

/// How long the first failure in a row waits.
pub const FIRST_PAUSE: Duration = Duration::from_millis(10);

/// How long a failure waits at most, however many came before it.
pub const LONGEST_PAUSE: Duration = Duration::from_secs(1);

/// The most connections one readiness of a socket accepts. The socket is
/// watched level-triggered: where more wait, it is ready again at the next
/// wait, after the other sources the kernel readied meanwhile -- so a
/// flood of connections, held or closed as they come, never holds the
/// loop's turn from the connections already held.
pub const AT_ONCE: usize = 16;

/// The failures that are the machine's or the process's want of something,
/// which nothing but time or a person mends -- said at the error level; any
/// other at the warning level. A holder that wants one after the accept, as
/// it serves the connection, tells its socket so ([`Closing::wanted`]).
pub const WANTING: [Errno; 4] = [Errno::NFILE, Errno::NOMEM, Errno::MFILE, Errno::NOBUFS];

/// The failures that are a connection's own, and leave the socket as it
/// was: `ECONNABORTED`, and the network errors accept(2) passes on from
/// the connection it took -- its errors of TCP/IP that are no misuse of
/// the socket. Each took its connection out of the queue, so asking again
/// at once takes the next.
pub const GONE: [Errno; 8] = [
    Errno::CONNABORTED,
    Errno::PROTO,
    Errno::NOPROTOOPT,
    Errno::NETDOWN,
    Errno::NETUNREACH,
    Errno::HOSTDOWN,
    Errno::HOSTUNREACH,
    Errno::NONET,
];

/// Whether `error` is a connection's own failure ([`GONE`]).
fn gone(error: &io::Error) -> bool {
    Errno::from_io_error(error).is_some_and(|errno| GONE.contains(&errno))
}

/// The failures that say the socket is no listening one any more: its
/// descriptor closed under it (`EBADF`), no socket (`ENOTSOCK`), a socket
/// that does not listen (`EINVAL`) or cannot (`EOPNOTSUPP`). Nothing but a
/// new socket mends them, so the socket leaves the loop as a shut one does
/// ([`Accepted::Shut`]) rather than pausing without end.
pub const BROKEN: [Errno; 4] = [Errno::BADF, Errno::NOTSOCK, Errno::INVAL, Errno::OPNOTSUPP];

/// The line that says `socket` is no listening socket any more, `error`
/// the kernel's word for it ([`BROKEN`]); none for any other failure.
fn broken(socket: &str, error: &io::Error) -> Option<Said> {
    Errno::from_io_error(error)
        .is_some_and(|errno| BROKEN.contains(&errno))
        .then(|| {
            (
                Priority::Warning,
                &SOCKET_SHUT,
                format!(
                    "{socket}: the socket is no listening socket any more: {}",
                    atomos_error::said(error)
                ),
            )
        })
}

/// A run of failures to accept on one socket, as long as it lasts: the one
/// [`Backoff`]'s pauses, from [`FIRST_PAUSE`] to [`LONGEST_PAUSE`], and the
/// lines a run says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failures {
    backoff: Backoff,
}

impl Default for Failures {
    fn default() -> Self {
        Self::pausing(FIRST_PAUSE, LONGEST_PAUSE)
    }
}

impl Failures {
    /// A run whose pauses double from `first` to `longest`: the same for
    /// each failure where the two are equal.
    #[must_use]
    pub const fn pausing(first: Duration, longest: Duration) -> Self {
        Self {
            backoff: Backoff::new(first, longest),
        }
    }

    /// The failure `error` to accept on `socket`: how long to wait before
    /// accepting again, and the line to say -- where this failure is one of
    /// a run's that are said.
    pub fn failed(&mut self, socket: &str, error: &io::Error) -> (Duration, Option<Said>) {
        let pause = self.backoff.failed();
        let said = self.backoff.to_be_said().then(|| {
            let wanting = Errno::from_io_error(error).is_some_and(|errno| WANTING.contains(&errno));
            (
                if wanting {
                    Priority::Error
                } else {
                    Priority::Warning
                },
                &CONNECTION_NOT_ACCEPTED,
                format!(
                    "{socket}: a connection could not be accepted, {} time(s) in a row: {}; \
                     asked again in {} ms",
                    self.backoff.failures(),
                    atomos_error::said(error),
                    pause.as_millis()
                ),
            )
        });
        (pause, said)
    }

    /// A connection accepted on `socket`: the line that says a run of
    /// failures ended, where there was one.
    pub fn accepted(&mut self, socket: &str) -> Option<Said> {
        let failed = self.backoff.succeeded();
        (failed > 0).then(|| {
            (
                Priority::Info,
                &ACCEPTING_AGAIN,
                format!("{socket}: accepting again, after {failed} failure(s) in a row"),
            )
        })
    }
}

/// Each of `connections` answered by `answer`, in turn, for as long as they
/// come: one that could not be accepted waited for by `pause`, as
/// [`Failures`] has it, and said by `say` with the message it is an
/// instance of -- until a failure says the socket is no listening one any
/// more ([`BROKEN`]), which is said and ends the serving.
pub fn serve<S>(
    connections: impl IntoIterator<Item = Result<S, io::Error>>,
    socket: &str,
    mut answer: impl FnMut(S),
    mut pause: impl FnMut(Duration),
    mut say: impl FnMut(Priority, &'static Message, &str),
) {
    let mut failures = Failures::default();
    for connection in connections {
        match connection {
            Ok(stream) => {
                if let Some((priority, message, line)) = failures.accepted(socket) {
                    say(priority, message, &line);
                }
                answer(stream);
            }
            // Gone before it was taken: the next is asked for.
            Err(error) if gone(&error) => {}
            Err(error) => {
                if let Some((priority, message, line)) = broken(socket, &error) {
                    say(priority, message, &line);
                    return;
                }
                let (waited, said) = failures.failed(socket, &error);
                if let Some((priority, message, line)) = said {
                    say(priority, message, &line);
                }
                pause(waited);
            }
        }
    }
}

/// A listening socket the loop accepts from.
pub trait Listener: AsFd {
    /// A connection accepted from it.
    type Stream: AsFd;

    /// The next waiting connection; `None` where none waits.
    ///
    /// # Errors
    ///
    /// What `accept(2)` answered other than that nothing waits.
    fn accept_stream(&self) -> Result<Option<Self::Stream>, io::Error>;
}

impl Listener for UnixListener {
    type Stream = UnixStream;

    /// The listener does not wait: its maker made it so.
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-serving's one paused accept (decision 0381)"
    )]
    fn accept_stream(&self) -> Result<Option<UnixStream>, io::Error> {
        match self.accept() {
            Ok((stream, _address)) => Ok(Some(stream)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// A Unix listening socket whose connections `accept4(2)` itself makes
/// not blocking and closed on exec, each a descriptor of its own: for a
/// holder that reads and writes its connections only without waiting, and
/// may change no descriptor's flags after -- the bus's broker, whose list
/// of system calls refuses the `fcntl(2)` that would (decision 0139).
#[derive(Debug)]
pub struct Unblocked(OwnedFd);

impl Unblocked {
    /// `listener`, a listening Unix socket that does not wait: its maker
    /// made it so -- the launcher or systemd, as the broker is handed it.
    #[must_use]
    pub const fn new(listener: OwnedFd) -> Self {
        Self(listener)
    }
}

impl AsFd for Unblocked {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Listener for Unblocked {
    type Stream = OwnedFd;

    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-serving's one paused accept (decision 0381)"
    )]
    fn accept_stream(&self) -> Result<Option<OwnedFd>, io::Error> {
        match atomos_syscall::net::accept_from(&self.0, atomos_syscall::net::Waiting::Returns) {
            Ok((stream, _address)) => Ok(Some(stream)),
            Err(Errno::AGAIN) => Ok(None),
            Err(errno) => Err(errno.into()),
        }
    }
}

/// How many more connections a socket's holder takes, shared between the
/// holder and the socket's [`Accepting`] ([`Accepting::within`]): the
/// holder sets it, each connection accepted takes one, and at none a
/// readiness accepts nothing more -- the next connections wait in the
/// socket's queue. A holder that takes only so many at once -- the bus's
/// broker, at most `AWAITING` connections waiting for their verdict --
/// sets the room it has before each wait, and takes the socket out of its
/// loop while it has none (`LoopHandle::disable`): a socket that is ready
/// and accepts nothing would end every wait at once.
#[derive(Debug, Clone, Default)]
pub struct Room(Rc<Cell<usize>>);

impl Room {
    /// Room for `connections` more, none taken since.
    pub fn set(&self, connections: usize) {
        self.0.set(connections);
    }

    /// How many more are taken.
    #[must_use]
    pub fn left(&self) -> usize {
        self.0.get()
    }

    /// One taken.
    fn took(&self) {
        self.0.set(self.0.get().saturating_sub(1));
    }
}

impl Listener for TcpListener {
    type Stream = TcpStream;

    /// The listener does not wait: its maker made it so.
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-serving's one paused accept (decision 0381)"
    )]
    fn accept_stream(&self) -> Result<Option<TcpStream>, io::Error> {
        match self.accept() {
            Ok((stream, _address)) => Ok(Some(stream)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// A listening socket held by its descriptor alone, of whichever family --
/// TCP, a Unix socket the service manager handed, or the instance
/// channel's vsock one -- whose connections come with their peer's address
/// as the kernel wrote it ([`Taken`]), a vsock peer's context ID among
/// them, which no peer says of itself: as atomos-reactor's threads and the
/// instance channel's listener hold theirs.
#[derive(Debug)]
pub struct Descriptor(pub OwnedFd);

/// A connection a [`Descriptor`] accepted, and its peer's address.
#[derive(Debug)]
pub struct Taken {
    /// The connection, made not to wait.
    pub socket: OwnedFd,
    /// Its peer's address.
    pub peer: SocketAddrAny,
}

impl AsFd for Descriptor {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl AsFd for Taken {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl Listener for Descriptor {
    type Stream = Taken;

    /// The listener does not wait: its maker made it so; its connections do
    /// not wait either.
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-serving's one paused accept (decision 0381)"
    )]
    fn accept_stream(&self) -> Result<Option<Taken>, io::Error> {
        match net::accept_from(&self.0, Waiting::Returns) {
            Ok((socket, peer)) => Ok(Some(Taken { socket, peer })),
            Err(Errno::AGAIN) => Ok(None),
            Err(errno) => Err(errno.into()),
        }
    }
}

/// What accepting hands its callback.
#[derive(Debug)]
pub enum Accepted<S> {
    /// A connection, accepted.
    Connection(S),
    /// Connections are accepted again after a run of failures: the line
    /// that says so.
    Resumed(Said),
    /// A connection could not be accepted; the socket waits `pause` before
    /// it asks again, and `said` is the line to say, where this failure is
    /// one of those a run of them says.
    Refused {
        /// How long the socket waits.
        pause: Duration,
        /// The line, where there is one.
        said: Option<Said>,
    },
    /// The socket was shut for reading, or is no listening socket any more
    /// ([`BROKEN`]), and leaves the loop: the line that says so.
    Shut(Said),
}

/// The accepting of a listening socket, paused and backed off after a
/// failure: a source of the loop, or a part of one made of more.
#[derive(Debug)]
pub struct Accepting<L: Listener> {
    socket: Generic<L, Infallible>,
    pause: Option<Timer>,
    /// The most connections one readiness accepts.
    at_once: usize,
    /// Its name, its run of failures and whether it pauses, shared with
    /// its holder's [`Closing`].
    shared: Rc<Shared>,
    /// How many more its holder takes, where it bounds them.
    room: Option<Room>,
}

/// What a socket's accepting shares with its holder's [`Closing`].
#[derive(Debug)]
struct Shared {
    /// What the journal calls the socket.
    name: String,
    failures: Cell<Failures>,
    rest: Cell<Rest>,
}

impl Shared {
    /// The failure `error`, counted in the run: its pause and its line, as
    /// [`Failures::failed`] has them.
    fn failed(&self, error: &io::Error) -> (Duration, Option<Said>) {
        let mut failures = self.failures.get();
        let failed = failures.failed(&self.name, error);
        self.failures.set(failures);
        failed
    }

    /// A connection accepted: the run's end, said where there was one.
    fn accepted(&self) -> Option<Said> {
        let mut failures = self.failures.get();
        let said = failures.accepted(&self.name);
        self.failures.set(failures);
        said
    }
}

/// Where a socket's accepting stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rest {
    /// It accepts.
    Accepting,
    /// A failure paused it.
    Paused,
    /// A connection closed while it paused: the pause ends at its next
    /// registration.
    Freed,
    /// Its holder could not serve a connection for want of a descriptor
    /// ([`Closing::wanted`]): a pause this long begins at its next
    /// registration.
    Wanting(Duration),
}

/// What tells a socket's accepting about its holder's connections: that
/// one closed -- a descriptor is free again, and a pause ends at the
/// socket's next registration, its holder's `LoopHandle::update` of it,
/// rather than at its timer (nginx's rest after `EMFILE`, decision 0381)
/// --, or that one could not be served for want of a descriptor, which
/// pauses the socket as a failed `accept(2)` does.
#[derive(Debug, Clone)]
pub struct Closing(Rc<Shared>);

impl Closing {
    /// A connection closed: whether the socket pauses, which its holder
    /// then ends by registering it again -- once for any number of closes.
    #[must_use = "a pause a close freed ends only once the socket is registered again"]
    pub fn closed(&self) -> bool {
        let paused = self.0.rest.get() == Rest::Paused;
        if paused {
            self.0.rest.set(Rest::Freed);
        }
        paused
    }

    /// A connection the socket handed could not be served for want of what
    /// `error` says -- a descriptor or memory its holder asked for after
    /// the accept, which took the last --: a failure to accept like any,
    /// counted in the socket's run, and paused for once its holder
    /// registers the socket again (`LoopHandle::update`). The pause and the
    /// line to say where the run says this failure, as
    /// [`Accepted::Refused`] hands them.
    #[must_use = "the line is the holder's to say, and the pause begins only once the socket is registered again"]
    pub fn wanted(&self, error: &io::Error) -> (Duration, Option<Said>) {
        let (pause, said) = self.0.failed(error);
        self.0.rest.set(Rest::Wanting(pause));
        (pause, said)
    }
}

impl<L: Listener> Accepting<L> {
    /// `listener`, called `name` in what is said of it. It must not wait:
    /// its maker made it so (`set_nonblocking`), as
    /// [`Serving::new`](crate::Serving::new) does.
    #[must_use]
    pub fn new(listener: L, name: &str) -> Self {
        Self {
            socket: Generic::new(listener),
            pause: None,
            at_once: AT_ONCE,
            shared: Rc::new(Shared {
                name: name.to_owned(),
                failures: Cell::new(Failures::default()),
                rest: Cell::new(Rest::Accepting),
            }),
            room: None,
        }
    }

    /// At most `at_once` connections accepted a readiness, one at the
    /// least, rather than [`AT_ONCE`].
    #[must_use]
    pub fn at_once(mut self, at_once: usize) -> Self {
        self.at_once = at_once.max(1);
        self
    }

    /// A failure's pauses doubled from `first` to `longest`, rather than
    /// from [`FIRST_PAUSE`] to [`LONGEST_PAUSE`]: the same pause for each
    /// where the two are equal.
    #[must_use]
    pub fn pausing(self, first: Duration, longest: Duration) -> Self {
        self.shared.failures.set(Failures::pausing(first, longest));
        self
    }

    /// At most as many connections a readiness as `room` has left, each
    /// taking one of it: a holder that takes only so many at once.
    #[must_use]
    pub fn within(mut self, room: Room) -> Self {
        self.room = Some(room);
        self
    }

    /// Waited on by this loop alone among the loops that wait on the same
    /// socket, one of them woken for each connection rather than all
    /// ([`Generic::exclusive`]): a socket every thread of a server accepts
    /// from.
    #[must_use]
    pub fn exclusive(mut self) -> Self {
        self.socket = self.socket.exclusive();
        self
    }

    /// What tells the socket about its holder's connections: a close,
    /// which ends a pause, and a want, which begins one.
    #[must_use]
    pub fn closing(&self) -> Closing {
        Closing(Rc::clone(&self.shared))
    }

    /// The name the socket is said by.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.shared.name
    }

    /// One connection accepted, or the socket's lack of one, or its failure,
    /// handed on: what ends the readiness, where it ends.
    fn accepted(
        &mut self,
        result: Result<Option<L::Stream>, io::Error>,
        callback: &mut impl FnMut(Accepted<L::Stream>),
    ) -> Option<PostAction> {
        match result {
            Ok(Some(stream)) => {
                if let Some(said) = self.shared.accepted() {
                    callback(Accepted::Resumed(said));
                }
                if let Some(room) = &self.room {
                    room.took();
                }
                callback(Accepted::Connection(stream));
                None
            }
            Ok(None) => Some(PostAction::Continue),
            Err(error) => {
                let (pause, said) = self.shared.failed(&error);
                callback(Accepted::Refused { pause, said });
                self.pause = Some(Timer::from_duration(pause));
                self.shared.rest.set(Rest::Paused);
                // The socket stops asking until the pause has passed.
                self.socket.pause();
                Some(PostAction::Reregister)
            }
        }
    }
}

impl<L: Listener> Accepting<L> {
    /// A want its holder told ([`Closing::wanted`]) laid as a failure's
    /// pause of `pause`: the socket out of the loop's set and the pause's
    /// timer in it -- a pause that runs already begun again. Where the
    /// kernel refuses to take the socket out, there is no pause: the
    /// socket stays watched, and the refusal is handed back.
    fn wanted(
        &mut self,
        pause: Duration,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        if self.pause.is_none() {
            self.socket.pause();
            if let Err(error) = self.socket.reregister(poll, tokens) {
                self.socket.resume();
                self.shared.rest.set(Rest::Accepting);
                return Err(error);
            }
        }
        self.shared.rest.set(Rest::Paused);
        self.pause
            .insert(Timer::from_duration(pause))
            .register(poll, tokens)
    }
}

impl<L: Listener> EventSource for Accepting<L> {
    type Event = Accepted<L::Stream>;
    type Ret = ();
    /// A failure to accept pauses the socket, and fails nothing.
    type Error = Infallible;

    /// One readiness of the loop: the pause ended, or the waiting
    /// connections accepted, [`AT_ONCE`] at the most or the holder's
    /// bound, a connection's own failure passed over, and handed to
    /// `callback` -- or the socket's end, where nothing waited and it was
    /// shut, or where the kernel said it is no listening socket any more.
    ///
    /// Only the readiness's first `accept(2)` was told by the socket that a
    /// connection waits. Each later one asks whether another came, and
    /// Linux takes the new descriptor -- and the file and the socket behind
    /// it -- before it looks: in a process at its descriptor limit the one
    /// after a connection accepted fails with `EMFILE` though none waits.
    /// So a later failure ends the readiness and is no refusal. The socket
    /// is watched level-triggered: where a connection does wait, it is
    /// ready again at once, and the next readiness's first `accept(2)`
    /// fails for it and is counted.
    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> Result<PostAction, Infallible>
    where
        F: FnMut(Accepted<L::Stream>),
    {
        if let Some(pause) = self.pause.as_mut() {
            let mut elapsed = false;
            pause.process_events(readiness, token, |_| {
                elapsed = true;
                TimeoutAction::Drop
            })?;
            if elapsed {
                self.pause = None;
                self.shared.rest.set(Rest::Accepting);
                self.socket.resume();
                return Ok(PostAction::Reregister);
            }
        }
        // The socket's own source says whether the event is its own.
        let mut readable = false;
        self.socket.process_events(readiness, token, |_| {
            readable = true;
            Ok(PostAction::Continue)
        })?;
        if !readable {
            return Ok(PostAction::Continue);
        }
        for attempt in 0..self.at_once {
            // The holder's room taken: the rest wait in the socket's queue.
            if self.room.as_ref().is_some_and(|room| room.left() == 0) {
                return Ok(PostAction::Continue);
            }
            let result = self.socket.get_ref().accept_stream();
            if result.as_ref().is_err_and(gone) {
                continue;
            }
            let first = attempt == 0;
            if !first && result.is_err() {
                return Ok(PostAction::Continue);
            }
            if first
                && let Err(error) = &result
                && let Some(said) = broken(&self.shared.name, error)
            {
                callback(Accepted::Shut(said));
                return Ok(PostAction::Remove);
            }
            if first && matches!(result, Ok(None)) && shut(self.socket.get_ref()) {
                callback(Accepted::Shut((
                    Priority::Warning,
                    &SOCKET_SHUT,
                    format!(
                        "{}: the socket was shut for reading, and accepts no connection any more",
                        self.shared.name
                    ),
                )));
                return Ok(PostAction::Remove);
            }
            if let Some(action) = self.accepted(result, &mut callback) {
                return Ok(action);
            }
        }
        // More may wait: the socket is ready again at the next wait.
        Ok(PostAction::Continue)
    }

    /// Registers the socket with its interest of now -- none while a pause
    /// runs -- and the pause anew, whether they were registered before or
    /// not: one way for an insertion and a registration again, so that a
    /// source made of this one may register it at any time. A pause a
    /// close freed ([`Closing`]) ends here, its timer dropped -- once the
    /// socket is watched again: where the kernel refuses that, the pause
    /// stands, and its timer, still in the loop, ends it. A want its holder
    /// told ([`Closing::wanted`]) begins its pause here.
    fn register(
        &mut self,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        if let Rest::Wanting(pause) = self.shared.rest.get() {
            return self.wanted(pause, poll, tokens);
        }
        let freed = self.shared.rest.get() == Rest::Freed && self.pause.is_some();
        if freed {
            self.socket.resume();
        }
        if let Err(error) = self.socket.reregister(poll, tokens) {
            if freed {
                self.socket.pause();
                self.shared.rest.set(Rest::Paused);
            }
            return Err(error);
        }
        if self.shared.rest.get() == Rest::Freed {
            self.shared.rest.set(Rest::Accepting);
            self.pause = None;
        }
        if let Some(pause) = self.pause.as_mut() {
            // A timer registered again leaves its earlier place first.
            pause.register(poll, tokens)?;
        }
        Ok(())
    }

    fn reregister(
        &mut self,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.register(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), atomos_event_loop::Error> {
        self.socket.unregister(poll)?;
        if let Some(pause) = self.pause.as_mut() {
            pause.unregister(poll)?;
        }
        Ok(())
    }
}

/// A socket's [`Accepting`] for a program whose loop is its own `poll(2)`:
/// the source alone in a loop of its own, whose descriptor
/// ([`AsFd`]) the program's poll waits on for reading -- ready while a
/// connection waits, never while a pause runs, as the socket has left the
/// set -- and whose pause bounds that wait ([`Polled::left`]); after each
/// wait, [`Polled::taken`] hands on what the socket's readiness or its
/// pause's end brought. The pauses, the bound of a readiness and the lines
/// are [`Accepting`]'s own.
///
/// It is the drive of a loop that is not yet the serving loop's, and goes
/// with its last user: the Network Manager's reconciler, which brief
/// 02-servingusers2 moves onto [`Service`](crate::Service), and
/// atomos-location's loop, which brief 03-servingusers3 moves.
///
/// ```
/// use std::os::unix::net::{UnixListener, UnixStream};
/// use std::time::Instant;
///
/// use atomos_serving::accepting::{Accepted, Accepting, Polled};
///
/// let directory = atomos_testkit::shallow::directory("polled")?;
/// let path = directory.path().join("socket");
/// let listener = UnixListener::bind(&path)?;
/// listener.set_nonblocking(true)?;
/// let mut polled = Polled::new(Accepting::new(listener, "socket"))?;
/// // No pause: nothing bounds the program's wait.
/// assert_eq!(polled.left(Instant::now()), None);
/// let _client = UnixStream::connect(&path)?;
/// // The program's poll found the descriptor ready; what it brought:
/// let taken = polled.taken()?;
/// assert!(matches!(taken.as_slice(), [Accepted::Connection(_)]));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Polled<L: Listener> {
    event_loop: EventLoop<Vec<Accepted<L::Stream>>>,
}

impl<L: Listener> std::fmt::Debug for Polled<L> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Polled").finish_non_exhaustive()
    }
}

impl<L: Listener + 'static> Polled<L> {
    /// `accepting` in a loop of its own.
    ///
    /// # Errors
    ///
    /// Where the loop cannot be made, or the socket not watched.
    pub fn new(accepting: Accepting<L>) -> Result<Self, atomos_event_loop::Error> {
        let event_loop = EventLoop::new()?;
        event_loop.handle().insert_source(
            accepting,
            |accepted, taken: &mut Vec<Accepted<L::Stream>>| taken.push(accepted),
        )?;
        Ok(Self { event_loop })
    }
}

impl<L: Listener> Polled<L> {
    /// The longest the program's wait may last at `now`: what is left of
    /// the pause that runs; none where none runs.
    #[must_use]
    pub fn left(&self, now: Instant) -> Option<Duration> {
        self.event_loop
            .next_deadline()
            .map(|deadline| deadline.saturating_duration_since(now))
    }

    /// What the socket brought since the last look, without a wait: the
    /// connections a readiness accepted, a failure and its pause, the end
    /// of a run or of the socket -- each as [`Accepting`] hands it.
    ///
    /// # Errors
    ///
    /// Where the loop's look failed, which ends it.
    pub fn taken(&mut self) -> Result<Vec<Accepted<L::Stream>>, atomos_event_loop::Error> {
        let mut taken = Vec::new();
        self.event_loop.dispatch(Some(Duration::ZERO), &mut taken)?;
        Ok(taken)
    }
}

impl<L: Listener> AsFd for Polled<L> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.event_loop.as_fd()
    }
}

/// Whether `listener` was shut for reading, or hung up, or fails: a look
/// that fails cannot say it lives.
fn shut(listener: &impl AsFd) -> bool {
    let mut polled = [PollFd::new(
        listener,
        PollFlags::IN | PollFlags::READ_HANG_UP,
    )];
    let now = Timespec::from(Duration::ZERO);
    let looked = poll(&mut polled, Some(&now));
    looked.is_err()
        || polled[0].revents().intersects(
            PollFlags::READ_HANG_UP | PollFlags::HUP | PollFlags::ERROR | PollFlags::NVAL,
        )
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::fs::File;
    use std::io;
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::os::fd::{AsFd, BorrowedFd};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::rc::Rc;
    use std::time::{Duration, Instant};

    use atomos_event_loop::EventLoop;
    use atomos_journal::Priority;
    use atomos_journal::message::Message;
    use atomos_journal::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED, SOCKET_SHUT};
    use atomos_syscall::net::{self, Shutdown};
    use atomos_syscall_process::Errno;
    use atomos_testkit::shallow::Directory;
    use atomos_testkit::timeout::Timeout;

    use super::{
        Accepted, Accepting, BROKEN, Descriptor, FIRST_PAUSE, Failures, GONE, LONGEST_PAUSE,
        Listener, Polled, Taken, serve,
    };

    /// What a process out of descriptors is told.
    fn out_of_descriptors() -> std::io::Error {
        std::io::Error::from_raw_os_error(24)
    }

    /// Verifies: REQ-SERVING-2. Technique: boundary. Oracle: specification.
    #[test]
    fn each_failure_in_a_row_waits_twice_as_long_up_to_a_second() {
        let mut failures = Failures::default();
        let waited: Vec<u128> = (0..10)
            .map(|_| failures.failed("keep", &out_of_descriptors()).0.as_millis())
            .collect();
        assert_eq!(waited, [10, 20, 40, 80, 160, 320, 640, 1000, 1000, 1000]);
        // However long the run, never past the longest, and never nought.
        let mut long = Failures::default();
        for _ in 0..100_000 {
            let (pause, _) = long.failed("keep", &out_of_descriptors());
            assert!(pause >= FIRST_PAUSE && pause <= LONGEST_PAUSE);
        }
        // A connection accepted begins again from the first pause.
        assert!(failures.accepted("keep").is_some());
        assert_eq!(
            failures.failed("keep", &out_of_descriptors()).0,
            FIRST_PAUSE
        );
    }

    /// Verifies: REQ-SERVING-2. Technique: boundary. Oracle: specification.
    #[test]
    fn a_run_is_said_at_each_doubling_and_its_end_once() {
        let mut failures = Failures::default();
        let said: Vec<u32> = (1..=20)
            .filter(|_| failures.failed("keep", &out_of_descriptors()).1.is_some())
            .collect();
        // Five lines for twenty failures: the first, second, fourth, eighth
        // and sixteenth.
        assert_eq!(said.len(), 5);
        let (priority, message, line) = failures.accepted("keep").expect("the run's end said");
        assert_eq!(priority, Priority::Info);
        assert_eq!(message, &ACCEPTING_AGAIN);
        assert_eq!(line, "keep: accepting again, after 20 failure(s) in a row");
        // Nothing to say of a connection after another.
        assert_eq!(failures.accepted("keep"), None);
    }

    /// Verifies: REQ-SERVING-2. Technique: partition. Oracle: specification.
    #[test]
    fn wanting_a_descriptor_is_an_error_and_anything_else_a_warning() {
        let mut failures = Failures::default();
        let (_, said) = failures.failed("/run/atomos-keyring/keep", &out_of_descriptors());
        let (priority, message, line) = said.expect("the first is said");
        assert_eq!(priority, Priority::Error);
        assert_eq!(message, &CONNECTION_NOT_ACCEPTED);
        assert_eq!(
            line,
            format!(
                "/run/atomos-keyring/keep: a connection could not be accepted, 1 time(s) in a \
                 row: {}; asked again in 10 ms",
                out_of_descriptors()
            )
        );
        for code in [23, 12, 105] {
            let (_, said) =
                Failures::default().failed("keep", &std::io::Error::from_raw_os_error(code));
            assert_eq!(said.map(|(priority, ..)| priority), Some(Priority::Error));
        }
        let aborted = std::io::Error::from(std::io::ErrorKind::ConnectionAborted);
        let (_, said) = Failures::default().failed("keep", &aborted);
        assert_eq!(said.map(|(priority, ..)| priority), Some(Priority::Warning));
    }

    /// Verifies: REQ-SERVING-2. Technique: state-transition. Oracle:
    /// specification.
    #[test]
    fn a_loop_waits_out_its_failures_says_them_and_answers_the_next() {
        // Three failures, a connection, a failure again, a connection: each
        // answered, each failure waited for -- the second run from the first
        // pause again -- and said, the first run's end too.
        let connections = vec![
            Err(out_of_descriptors()),
            Err(out_of_descriptors()),
            Err(out_of_descriptors()),
            Ok(1),
            Err(out_of_descriptors()),
            Ok(2),
        ];
        let (mut answered, mut paused, mut said) = (Vec::new(), Vec::new(), Vec::new());
        serve(
            connections,
            "keep",
            |stream| answered.push(stream),
            |pause: Duration| paused.push(pause.as_millis()),
            |priority, message: &'static Message, line: &str| {
                said.push((priority, message.name, line.to_owned()));
            },
        );
        assert_eq!(answered, [1, 2]);
        assert_eq!(paused, [10, 20, 40, 10]);
        let kinds: Vec<(Priority, &str)> = said
            .iter()
            .map(|(priority, message, _)| (*priority, *message))
            .collect();
        assert_eq!(
            kinds,
            [
                // The first and second of the first run, not its third.
                (Priority::Error, "connection-not-accepted"),
                (Priority::Error, "connection-not-accepted"),
                (Priority::Info, "accepting-again"),
                (Priority::Error, "connection-not-accepted"),
                (Priority::Info, "accepting-again"),
            ]
        );
        assert!(
            said[2].2.ends_with("after 3 failure(s) in a row"),
            "{said:?}"
        );
    }

    /// Verifies: REQ-SERVING-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_connection_s_own_failure_is_passed_over_and_never_paused_for() {
        let connections = GONE
            .iter()
            .map(|errno| Err(io::Error::from(*errno)))
            .chain([Ok(1)]);
        let (mut answered, mut paused, mut said) = (Vec::new(), Vec::new(), 0);
        serve(
            connections,
            "keep",
            |stream| answered.push(stream),
            |pause: Duration| paused.push(pause),
            |_, _, _: &str| said += 1,
        );
        assert_eq!((answered, paused, said), (vec![1], vec![], 0));
    }

    /// Verifies: REQ-SERVING-2. Technique: partition. Oracle: specification
    /// (accept(2): `EBADF`, `ENOTSOCK`, `EINVAL`, `EOPNOTSUPP` -- no
    /// listening socket).
    ///
    /// A thread that serves ends at the first failure that says its socket
    /// is no listening one any more, said once and never paused for; the
    /// connection after it is never asked for. The breaker beside it: a
    /// want of a descriptor is paused for, and the next connection answered.
    #[test]
    fn a_thread_serves_no_more_once_its_socket_is_no_listening_one() {
        for errno in BROKEN {
            let connections = [Err(io::Error::from(errno)), Ok(1)];
            let (mut answered, mut paused, mut said) = (Vec::new(), Vec::new(), Vec::new());
            serve(
                connections,
                "keep",
                |stream| answered.push(stream),
                |pause: Duration| paused.push(pause),
                |priority, message: &'static Message, line: &str| {
                    said.push((priority, message.id, line.to_owned()));
                },
            );
            assert_eq!((answered, paused), (vec![], vec![]), "{errno:?}");
            assert_eq!(
                said,
                [(
                    Priority::Warning,
                    SOCKET_SHUT.id,
                    format!(
                        "keep: the socket is no listening socket any more: {}",
                        atomos_error::said(&io::Error::from(errno))
                    )
                )]
            );
        }
        let (mut answered, mut paused) = (Vec::new(), 0);
        serve(
            [Err(out_of_descriptors()), Ok(1)],
            "keep",
            |stream| answered.push(stream),
            |_| paused += 1,
            |_, _, _: &str| {},
        );
        assert_eq!((answered, paused), (vec![1], 1));
    }

    /// Verifies: REQ-SERVING-2. Technique: boundary. Oracle: specification.
    #[test]
    fn a_run_paused_by_equal_bounds_waits_the_same_for_each_failure() {
        let rest = LONGEST_PAUSE;
        let mut failures = Failures::pausing(rest, rest);
        let waited: Vec<Duration> = (0..4)
            .map(|_| failures.failed("reactor", &out_of_descriptors()).0)
            .collect();
        assert_eq!(waited, [rest; 4]);
    }

    /// A listener whose `accept(2)` answers as the test scripts it, readied
    /// by a client of the real socket it stands on -- or, where `refused`
    /// says, a descriptor epoll refuses to watch, `/dev/null`.
    struct Scripted {
        socket: UnixListener,
        unwatchable: File,
        refused: Rc<Cell<bool>>,
        answers: RefCell<VecDeque<Result<Option<UnixStream>, io::Error>>>,
    }

    impl AsFd for Scripted {
        fn as_fd(&self) -> BorrowedFd<'_> {
            if self.refused.get() {
                self.unwatchable.as_fd()
            } else {
                self.socket.as_fd()
            }
        }
    }

    impl Listener for Scripted {
        type Stream = UnixStream;

        fn accept_stream(&self) -> Result<Option<UnixStream>, io::Error> {
            self.answers.borrow_mut().pop_front().unwrap_or(Ok(None))
        }
    }

    /// A [`Scripted`] listener answering `answers`, readied by a client:
    /// its directory and client, to be kept while it is used.
    fn scripted(
        answers: impl IntoIterator<Item = Result<Option<UnixStream>, io::Error>>,
    ) -> (Directory, UnixStream, Scripted) {
        // Shallow enough for a socket's address (§5d rule 31).
        let directory = atomos_testkit::shallow::directory("accepting").expect("a directory");
        let path = directory.path().join("socket");
        let socket = UnixListener::bind(&path).expect("bound");
        let client = UnixStream::connect(&path).expect("connected");
        let scripted = Scripted {
            socket,
            unwatchable: File::open("/dev/null").expect("/dev/null"),
            refused: Rc::new(Cell::new(false)),
            answers: RefCell::new(answers.into_iter().collect()),
        };
        (directory, client, scripted)
    }

    /// Verifies: REQ-SERVING-2. Technique: partition. Oracle: specification.
    ///
    /// A readiness whose first answers are a connection's own failures
    /// goes on to the connection after them, within the holder's bound, and
    /// pauses nothing.
    #[test]
    fn a_readiness_passes_over_a_connection_s_failure_within_its_bound() {
        let (one, _) = UnixStream::pair().expect("a pair");
        let (two, _) = UnixStream::pair().expect("a pair");
        let (three, _) = UnixStream::pair().expect("a pair");
        let (_directory, _client, scripted) = scripted([
            Err(io::Error::from(Errno::CONNABORTED)),
            Ok(Some(one)),
            Err(io::Error::from(Errno::PROTO)),
            Ok(Some(two)),
            // Past the holder's bound of four: the next readiness's.
            Ok(Some(three)),
        ]);
        let mut event_loop = EventLoop::<Vec<&'static str>>::new().expect("a loop");
        event_loop
            .handle()
            .insert_source(
                Accepting::new(scripted, "scripted").at_once(4),
                |accepted, seen: &mut Vec<&'static str>| {
                    seen.push(match accepted {
                        Accepted::Connection(_) => "connection",
                        Accepted::Resumed(_) => "resumed",
                        Accepted::Refused { .. } => "refused",
                        Accepted::Shut(_) => "shut",
                    });
                },
            )
            .expect("inserted");
        let mut seen = Vec::new();
        event_loop
            .dispatch(Some(Duration::ZERO), &mut seen)
            .expect("dispatched");
        assert_eq!(seen, ["connection", "connection"]);
        // The client is still queued: the socket is ready again, and the
        // rest is accepted.
        event_loop
            .dispatch(Some(Duration::ZERO), &mut seen)
            .expect("dispatched");
        assert_eq!(seen, ["connection", "connection", "connection"]);
    }

    /// Verifies: REQ-SERVING-2. Technique: state-transition, fault-injection.
    /// Oracle: specification.
    ///
    /// A connection its holder could not serve for want of a descriptor
    /// pauses the socket as a failed accept does: counted in the run and
    /// said as the run says it, nothing asked of the socket while the pause
    /// stands -- a second want within it laying it anew --, and the run's
    /// end said with the next connection accepted.
    /// Where the kernel refuses to take the socket out of the loop's set,
    /// there is no pause, and the refusal is handed to the holder.
    #[test]
    fn a_connection_its_holder_could_not_serve_for_want_pauses_the_socket() {
        let (one, _) = UnixStream::pair().expect("a pair");
        let (_directory, _client, scripted) = scripted([Ok(Some(one))]);
        let refused = Rc::clone(&scripted.refused);
        let long = Timeout::Answer.duration() * 4;
        let accepting = Accepting::new(scripted, "scripted").pausing(long, long);
        assert_eq!(accepting.name(), "scripted");
        let closing = accepting.closing();
        let mut event_loop = EventLoop::<Vec<&'static str>>::new().expect("a loop");
        let handle = event_loop.handle();
        let token = handle
            .insert_source(accepting, |accepted, seen: &mut Vec<&'static str>| {
                seen.push(match accepted {
                    Accepted::Connection(_) => "connection",
                    Accepted::Resumed(_) => "resumed",
                    Accepted::Refused { .. } => "refused",
                    Accepted::Shut(_) => "shut",
                });
            })
            .expect("inserted");
        let (pause, said) = closing.wanted(&out_of_descriptors());
        assert_eq!(pause, long);
        assert_eq!(
            said.map(|(priority, message, _)| (priority, message.id)),
            Some((Priority::Error, CONNECTION_NOT_ACCEPTED.id))
        );
        handle.update(token).expect("paused");
        let mut seen = Vec::new();
        event_loop
            .dispatch(Some(Duration::ZERO), &mut seen)
            .expect("dispatched");
        assert_eq!(seen, Vec::<&str>::new(), "asked within its pause");
        // A second want within the pause lays its pause anew: the socket
        // stays out, said as the run's second failure.
        let (pause, said) = closing.wanted(&out_of_descriptors());
        assert_eq!(pause, long);
        assert!(
            said.is_some_and(|(_, _, line)| line.contains(", 2 time(s) in a row: ")),
            "the second failure"
        );
        handle.update(token).expect("paused anew");
        event_loop
            .dispatch(Some(Duration::ZERO), &mut seen)
            .expect("dispatched");
        assert_eq!(seen, Vec::<&str>::new(), "asked within its pause");
        // A close ends the pause: the waiting client is taken, the run's end
        // said first.
        assert!(closing.closed());
        handle.update(token).expect("watched again");
        event_loop
            .dispatch(Some(Duration::ZERO), &mut seen)
            .expect("dispatched");
        assert_eq!(seen, ["resumed", "connection"]);
        // The kernel will not take the socket out: no pause stands.
        refused.set(true);
        let _ = closing.wanted(&out_of_descriptors());
        assert!(handle.update(token).is_err());
        assert!(!closing.closed(), "a pause stands");
    }

    /// Verifies: REQ-SERVING-2. Technique: partition. Oracle: specification
    /// (accept(2): `EBADF`, `ENOTSOCK`, `EINVAL`, `EOPNOTSUPP` -- no
    /// listening socket).
    ///
    /// A socket the kernel says is no listening one any more leaves the
    /// loop at its first such failure, said once, as a shut one does; the
    /// breaker beside it, a want of a descriptor, pauses the socket and
    /// keeps it.
    #[test]
    fn a_socket_that_is_no_listening_one_any_more_leaves_the_loop() {
        let accepted = |errno: Errno| {
            let (_directory, _client, scripted) = scripted([Err(io::Error::from(errno))]);
            let mut event_loop = EventLoop::<Vec<Accepted<UnixStream>>>::new().expect("a loop");
            event_loop
                .handle()
                .insert_source(
                    Accepting::new(scripted, "scripted"),
                    |accepted, seen: &mut Vec<Accepted<UnixStream>>| seen.push(accepted),
                )
                .expect("inserted");
            let mut seen = Vec::new();
            event_loop
                .dispatch(Some(Duration::ZERO), &mut seen)
                .expect("dispatched");
            seen
        };
        for errno in BROKEN {
            let seen = accepted(errno);
            let [Accepted::Shut((priority, message, line))] = seen.as_slice() else {
                panic!("{errno:?}: {seen:?}");
            };
            assert_eq!((*priority, message.id), (Priority::Warning, SOCKET_SHUT.id));
            assert_eq!(
                *line,
                format!(
                    "scripted: the socket is no listening socket any more: {}",
                    atomos_error::said(&io::Error::from(errno))
                )
            );
        }
        let seen = accepted(Errno::MFILE);
        assert!(
            matches!(seen.as_slice(), [Accepted::Refused { .. }]),
            "{seen:?}"
        );
    }

    /// Verifies: REQ-SERVING-2. Technique: fault-injection. Oracle:
    /// specification.
    ///
    /// A close told while the socket pauses, where the kernel then refuses
    /// to watch the socket again: the pause stands, and a later close is
    /// told again and ends it.
    #[test]
    fn a_pause_a_close_freed_stands_where_the_socket_cannot_be_watched_again() {
        let (_directory, _client, scripted) = scripted([Err(io::Error::from(Errno::MFILE))]);
        let refused = Rc::clone(&scripted.refused);
        let long = Timeout::Answer.duration() * 4;
        let accepting = Accepting::new(scripted, "scripted").pausing(long, long);
        let closing = accepting.closing();
        let mut event_loop = EventLoop::<Vec<Duration>>::new().expect("a loop");
        let handle = event_loop.handle();
        let token = handle
            .insert_source(accepting, |accepted, paused: &mut Vec<Duration>| {
                if let Accepted::Refused { pause, .. } = accepted {
                    paused.push(pause);
                }
            })
            .expect("inserted");
        let mut paused = Vec::new();
        event_loop
            .dispatch(Some(Duration::ZERO), &mut paused)
            .expect("dispatched");
        assert_eq!(paused, [long]);
        refused.set(true);
        assert!(closing.closed());
        assert!(handle.update(token).is_err());
        // The pause stands: the next close is told, and ends it.
        refused.set(false);
        assert!(closing.closed());
        handle.update(token).expect("watched again");
        assert!(!closing.closed());
    }

    /// Whether `polled`'s descriptor is readable within `within`, as a
    /// program's `poll(2)` sees it: the wait ends at its bound where not.
    fn ready_within(polled: &impl AsFd, within: Duration) -> bool {
        let mut watched = [atomos_syscall::event::PollFd::new(
            polled,
            atomos_syscall::event::PollFlags::IN,
        )];
        let within = atomos_syscall::time::Timespec::from(within);
        atomos_syscall::event::poll(&mut watched, Some(&within)).expect("polled") == 1
    }

    /// A listening socket of the test's own in `directory`, made not to
    /// wait, and its path.
    fn listening(directory: &Directory) -> (UnixListener, std::path::PathBuf) {
        let path = directory.path().join("socket");
        let listener = UnixListener::bind(&path).expect("bound");
        listener.set_nonblocking(true).expect("made not to wait");
        (listener, path)
    }

    /// Verifies: REQ-SERVING-2. Technique: scenario. Oracle: specification.
    ///
    /// A socket held for a program's own poll: its descriptor not ready
    /// while nothing waits, and nothing to hand on; ready with a
    /// connection, which the look without a wait hands on.
    #[test]
    fn a_polled_socket_is_ready_with_a_connection_alone_and_hands_it_on() {
        let directory = atomos_testkit::shallow::directory("polled").expect("a directory");
        let (listener, path) = listening(&directory);
        let mut polled = Polled::new(Accepting::new(listener, "socket")).expect("held");
        assert_eq!(format!("{polled:?}"), "Polled { .. }");
        assert!(!ready_within(&polled, Duration::ZERO));
        assert!(polled.taken().expect("looked").is_empty());
        let _client = UnixStream::connect(&path).expect("connected");
        assert!(ready_within(&polled, Timeout::Answer.duration()));
        let taken = polled.taken().expect("looked");
        assert!(
            matches!(taken.as_slice(), [Accepted::Connection(_)]),
            "{taken:?}"
        );
        assert!(!ready_within(&polled, Duration::ZERO));
    }

    /// The test that runs alone in a child, its table of descriptors full.
    const CHILD: &str = "ATOMOS_SERVING_ACCEPTING_CHILD";

    /// Verifies: REQ-SERVING-2. Technique: fault-injection, the process's
    /// table of descriptors held full in a child of its own. Oracle:
    /// `accept(2)`'s `EMFILE`, the specification's pauses.
    ///
    /// A connection the process has no descriptor for: refused and said at
    /// the error level, the socket out of the program's wait for the first
    /// pause, which bounds that wait; the pause past and a descriptor
    /// free, the waiting connection taken and the run's end said.
    #[test]
    fn a_polled_socket_out_of_descriptors_leaves_the_wait_for_its_pause_and_takes_the_freed_one() {
        let name = "accepting::tests::a_polled_socket_out_of_descriptors_leaves_the_wait_for_its_pause_and_takes_the_freed_one";
        if std::env::var_os(CHILD).is_none() {
            let output =
                atomos_testkit::run::Run::new(std::env::current_exe().expect("the test binary"))
                    .args(["--exact", name, "--test-threads=1"])
                    .env(CHILD, "1")
                    .timeout(Timeout::Answer)
                    .stderr_to_stdout()
                    .output()
                    .expect("the test again");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        let directory = atomos_testkit::shallow::directory("polled").expect("a directory");
        let (listener, path) = listening(&directory);
        let mut polled = Polled::new(Accepting::new(listener, "socket")).expect("held");
        let _client = UnixStream::connect(&path).expect("connected");
        let mut full = atomos_testkit::descriptors::Full::held();
        assert!(ready_within(&polled, Timeout::Answer.duration()));
        let taken = polled.taken().expect("looked");
        let [
            Accepted::Refused {
                pause,
                said: Some((Priority::Error, message, line)),
            },
        ] = taken.as_slice()
        else {
            panic!("a refusal said: {taken:?}");
        };
        assert_eq!(*message, &CONNECTION_NOT_ACCEPTED);
        assert_eq!(*pause, FIRST_PAUSE);
        assert!(
            line.starts_with("socket: a connection could not be accepted, 1 time(s) in a row: ")
                && line.contains("(os error 24)"),
            "{line}"
        );
        // Out of the wait while the pause runs, though the connection
        // waits; the pause the wait's bound.
        let left = polled
            .left(std::time::Instant::now())
            .expect("the pause bounds the wait");
        assert!(left <= FIRST_PAUSE, "{left:?}");
        assert!(!ready_within(&polled, left));
        full.free();
        // The pause past: the socket is watched again, and its connection
        // taken.
        assert!(polled.taken().expect("looked").is_empty());
        assert_eq!(polled.left(std::time::Instant::now()), None);
        assert!(ready_within(&polled, Timeout::Answer.duration()));
        let taken = polled.taken().expect("looked");
        let [
            Accepted::Resumed((Priority::Info, message, line)),
            Accepted::Connection(_),
        ] = taken.as_slice()
        else {
            panic!("the connection and the run's end: {taken:?}");
        };
        assert_eq!(*message, &ACCEPTING_AGAIN);
        assert_eq!(line, "socket: accepting again, after 1 failure(s) in a row");
        drop(full);
    }

    /// Verifies: REQ-SERVING-4. Technique: boundary -- a room of two before
    /// three connections, and a room taken whole. Oracle: specification.
    ///
    /// A readiness accepts no more than its holder's room has left, each
    /// connection taking one of it; the rest wait in the socket's queue and
    /// are taken once the holder gives room again.
    #[test]
    fn a_readiness_accepts_no_more_than_its_holder_s_room() {
        let directory = atomos_testkit::shallow::directory("polled").expect("a directory");
        let (listener, path) = listening(&directory);
        let room = super::Room::default();
        room.set(2);
        let mut event_loop = EventLoop::<Vec<Accepted<UnixStream>>>::new().expect("a loop");
        event_loop
            .handle()
            .insert_source(
                Accepting::new(listener, "socket").within(room.clone()),
                |accepted, taken: &mut Vec<Accepted<UnixStream>>| taken.push(accepted),
            )
            .expect("inserted");
        let _clients: Vec<UnixStream> = (0..3)
            .map(|_| UnixStream::connect(&path).expect("connected"))
            .collect();
        let mut taken = Vec::new();
        event_loop
            .dispatch(Some(Timeout::Answer.duration()), &mut taken)
            .expect("dispatched");
        assert_eq!((taken.len(), room.left()), (2, 0));
        // No room: a readiness takes nothing, the third waits.
        event_loop
            .dispatch(Some(Duration::ZERO), &mut taken)
            .expect("dispatched");
        assert_eq!(taken.len(), 2);
        room.set(5);
        event_loop
            .dispatch(Some(Timeout::Answer.duration()), &mut taken)
            .expect("dispatched");
        assert_eq!((taken.len(), room.left()), (3, 4));
        assert!(
            taken
                .iter()
                .all(|accepted| matches!(accepted, Accepted::Connection(_)))
        );
    }

    /// Verifies: REQ-SERVING-4. Technique: partition -- a connection
    /// waiting, none, a socket that does not listen. Oracle: specification,
    /// fcntl(2)'s status flags and accept(2)'s `EINVAL`.
    ///
    /// An unblocked listener hands each connection not blocking and closed
    /// on exec, as `accept4(2)` made it; none where none waits; and what
    /// the kernel refuses as the refusal.
    #[test]
    fn an_unblocked_listener_hands_its_connections_not_blocking() {
        use atomos_syscall::fs::{OFlags, fcntl_getfl};

        let directory = atomos_testkit::shallow::directory("polled").expect("a directory");
        let (listener, path) = listening(&directory);
        let unblocked = super::Unblocked::new(listener.into());
        assert!(matches!(unblocked.accept_stream(), Ok(None)));
        let _client = UnixStream::connect(&path).expect("connected");
        let stream = unblocked
            .accept_stream()
            .expect("accepted")
            .expect("a connection");
        assert!(
            fcntl_getfl(&stream)
                .expect("its status")
                .contains(OFlags::NONBLOCK)
        );
        assert!(
            atomos_syscall::io::fcntl_getfd(&stream)
                .expect("its flags")
                .contains(atomos_syscall::io::FdFlags::CLOEXEC)
        );
        // A socket that does not listen cannot be accepted from.
        let (unlistening, _) = UnixStream::pair().expect("a pair");
        let refused = super::Unblocked::new(unlistening.into())
            .accept_stream()
            .expect_err("refused");
        assert_eq!(Errno::from_io_error(&refused), Some(Errno::INVAL));
    }
    /// A loop of a test's own, which keeps what a TCP socket's accepting
    /// hands on.
    type Tcp = EventLoop<Vec<Accepted<TcpStream>>>;

    /// A TCP socket of the test's own on the loopback, made not to wait,
    /// accepted on a loop of its own as `tcp`: the loop, and the socket's
    /// address.
    fn tcp() -> (Tcp, TcpListener, std::net::SocketAddr) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        listener.set_nonblocking(true).expect("made not to wait");
        let address = listener.local_addr().expect("its address");
        let copy = listener.try_clone().expect("a copy");
        let event_loop = Tcp::new().expect("a loop");
        event_loop
            .handle()
            .insert_source(
                Accepting::new(listener, "tcp"),
                |accepted, taken: &mut Vec<Accepted<TcpStream>>| taken.push(accepted),
            )
            .expect("inserted");
        (event_loop, copy, address)
    }

    /// What the loop hands on at the first of its turns that hands on
    /// anything, within the bound of an answer.
    fn handed(event_loop: &mut Tcp) -> Vec<Accepted<TcpStream>> {
        let deadline = Instant::now() + Timeout::Answer.duration();
        let mut taken = Vec::new();
        while taken.is_empty() {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(
                !left.is_zero(),
                "nothing handed on within an answer's bound"
            );
            event_loop
                .dispatch(Some(left), &mut taken)
                .expect("dispatched");
        }
        taken
    }

    /// Verifies: REQ-SERVING-2. Technique: state-transition. Oracle:
    /// specification, the peer's address as the client knows its own, and
    /// `accept(2)`'s `EINVAL` of a socket that does not listen.
    ///
    /// A TCP socket on the loopback: nothing handed on while nothing
    /// waits; a client's connection accepted, its peer the client; the
    /// socket shut for reading by another holder of it listens no more,
    /// as one that never listened: no listening socket any more
    /// ([`BROKEN`]), said once at the warning level, and the socket leaves
    /// the loop, never asked again.
    #[test]
    fn a_tcp_socket_s_connection_is_accepted_and_its_shut_leaves_the_loop() {
        let (mut event_loop, copy, address) = tcp();
        let mut taken = Vec::new();
        event_loop
            .dispatch(Some(Duration::ZERO), &mut taken)
            .expect("dispatched");
        assert!(taken.is_empty(), "{taken:?}");
        let client = TcpStream::connect(address).expect("connected");
        let taken = handed(&mut event_loop);
        let [Accepted::Connection(stream)] = taken.as_slice() else {
            panic!("a connection: {taken:?}");
        };
        assert_eq!(
            stream.peer_addr().expect("its peer"),
            client.local_addr().expect("the client's address")
        );
        net::shutdown(&copy, Shutdown::Read).expect("shut for reading");
        let taken = handed(&mut event_loop);
        let [Accepted::Shut((Priority::Warning, message, line))] = taken.as_slice() else {
            panic!("the socket's end said: {taken:?}");
        };
        assert_eq!(*message, &SOCKET_SHUT);
        assert_eq!(
            *line,
            format!(
                "tcp: the socket is no listening socket any more: {}",
                atomos_error::said(&io::Error::from(Errno::INVAL))
            )
        );
        // Left: a wait of nought finds nothing to hand on.
        let mut after = Vec::new();
        event_loop
            .dispatch(Some(Duration::ZERO), &mut after)
            .expect("dispatched");
        assert!(after.is_empty(), "{after:?}");
    }

    /// Verifies: REQ-SERVING-2. Technique: fault-injection, the process's
    /// table of descriptors held full in a child of its own. Oracle:
    /// `accept(2)`'s `EMFILE`, the specification's pauses.
    ///
    /// A TCP connection the process has no descriptor for: refused, said
    /// at the error level and paused for the first pause; refused again
    /// once that pause is past, and paused twice as long; a descriptor
    /// free, the waiting connection accepted once the second pause is
    /// past, and the run's end said before it.
    #[test]
    fn a_tcp_socket_out_of_descriptors_backs_off_and_accepts_the_freed_one() {
        let name =
            "accepting::tests::a_tcp_socket_out_of_descriptors_backs_off_and_accepts_the_freed_one";
        if std::env::var_os(CHILD).is_none() {
            let output =
                atomos_testkit::run::Run::new(std::env::current_exe().expect("the test binary"))
                    .args(["--exact", name, "--test-threads=1"])
                    .env(CHILD, "1")
                    .timeout(Timeout::Answer)
                    .stderr_to_stdout()
                    .output()
                    .expect("the test again");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        let (mut event_loop, _copy, address) = tcp();
        let _client = TcpStream::connect(address).expect("connected");
        let mut full = atomos_testkit::descriptors::Full::held();
        let mut refusals = Vec::new();
        for _ in 0..2 {
            let taken = handed(&mut event_loop);
            let [
                Accepted::Refused {
                    pause,
                    said: Some((Priority::Error, message, line)),
                },
            ] = taken.as_slice()
            else {
                panic!("a refusal said: {taken:?}");
            };
            assert_eq!(*message, &CONNECTION_NOT_ACCEPTED);
            assert!(line.contains("(os error 24)"), "{line}");
            refusals.push(*pause);
        }
        assert_eq!(refusals, [FIRST_PAUSE, FIRST_PAUSE * 2]);
        full.free();
        let taken = handed(&mut event_loop);
        let [
            Accepted::Resumed((Priority::Info, message, line)),
            Accepted::Connection(_),
        ] = taken.as_slice()
        else {
            panic!("the connection and the run's end: {taken:?}");
        };
        assert_eq!(*message, &ACCEPTING_AGAIN);
        assert_eq!(line, "tcp: accepting again, after 2 failure(s) in a row");
        drop(full);
    }

    /// A Unix stream socket bound at `name` in `directory`, which does not
    /// wait.
    fn unix_socket(directory: &Directory, name: &str) -> std::os::fd::OwnedFd {
        use atomos_syscall::net::{AddressFamily, SocketAddrUnix, SocketType, Waiting};

        let socket = atomos_syscall::net::socket_waiting(
            AddressFamily::UNIX,
            SocketType::STREAM,
            None,
            Waiting::Returns,
        )
        .expect("a socket");
        let address = SocketAddrUnix::new(directory.path().join(name)).expect("an address");
        atomos_syscall::net::bind(&socket, &address).expect("bound");
        socket
    }

    /// A client of the socket at `name` in `directory`, bound at a path of
    /// its own, `client`, so that the kernel has an address to write for
    /// it: the client and its address as the kernel holds it.
    fn named_client(
        directory: &Directory,
        name: &str,
        client: &str,
    ) -> (std::os::fd::OwnedFd, atomos_syscall::net::SocketAddrAny) {
        use atomos_syscall::net::SocketAddrUnix;

        let socket = unix_socket(directory, client);
        // A Unix connection is made at once while the backlog has room,
        // though the socket does not wait.
        let address = SocketAddrUnix::new(directory.path().join(name)).expect("an address");
        atomos_syscall::net::connect(&socket, &address).expect("connected");
        let named = atomos_syscall::net::getsockname(&socket).expect("its address");
        (socket, named)
    }

    /// Verifies: REQ-SERVING-2. Technique: partition. Oracle: specification
    /// (accept(2): the address is the peer's, written at the connection).
    ///
    /// A socket held by its descriptor hands each connection with the
    /// address the kernel wrote for its peer, made not to wait as it was
    /// accepted -- through a loop as by itself --; none waiting is no
    /// failure, and a socket that does not listen fails as the kernel says.
    #[test]
    fn a_socket_held_by_its_descriptor_hands_each_connection_with_its_peer_s_address() {
        use atomos_syscall::fs::{OFlags, fcntl_getfl};
        use atomos_syscall::net::SocketAddrAny;

        // Shallow enough for a socket's address (§5d rule 31).
        let directory = atomos_testkit::shallow::directory("accepting").expect("a directory");
        let listener = unix_socket(&directory, "socket");
        atomos_syscall::net::listen(&listener, 16).expect("listening");
        let socket = Descriptor(listener);
        assert!(matches!(socket.accept_stream(), Ok(None)));
        let (_first, first) = named_client(&directory, "socket", "first");
        let Ok(Some(Taken {
            socket: taken,
            peer,
        })) = socket.accept_stream()
        else {
            panic!("the waiting connection taken");
        };
        assert_eq!(peer, first, "the peer's address, as the kernel wrote it");
        let flags = fcntl_getfl(&taken).expect("its flags");
        assert!(flags.contains(OFlags::NONBLOCK), "{flags:?}");
        // Through a loop: the socket waited on, its connection's peer named.
        let (_second, second) = named_client(&directory, "socket", "second");
        let mut event_loop = EventLoop::<Vec<Taken>>::new().expect("a loop");
        event_loop
            .handle()
            .insert_source(
                Accepting::new(socket, "held"),
                |accepted, taken: &mut Vec<Taken>| {
                    if let Accepted::Connection(connection) = accepted {
                        taken.push(connection);
                    }
                },
            )
            .expect("inserted");
        let mut taken = Vec::new();
        event_loop
            .dispatch(Some(Timeout::Answer.duration()), &mut taken)
            .expect("dispatched");
        let peers: Vec<SocketAddrAny> = taken
            .iter()
            .map(|connection| {
                // The connection is its own descriptor.
                assert_eq!(
                    std::os::fd::AsRawFd::as_raw_fd(&connection.as_fd()),
                    std::os::fd::AsRawFd::as_raw_fd(&connection.socket)
                );
                connection.peer
            })
            .collect();
        assert_eq!(peers, [second]);
        // A socket that does not listen fails as the kernel says.
        let unlistening = Descriptor(unix_socket(&directory, "unlistening"));
        assert!(unlistening.as_fd().try_clone_to_owned().is_ok());
        assert_eq!(
            unlistening
                .accept_stream()
                .map(|_| ())
                .map_err(|error| error.raw_os_error()),
            Err(Some(22))
        );
    }
}
