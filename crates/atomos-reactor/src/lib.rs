// SPDX-License-Identifier: Apache-2.0

//! The one engine that moves bytes for atomos's servers and proxies, the
//! many-thread drive of the one serving core (D-20261226-2153): it accepts
//! by atomos-serving's accepting, holds each source to its share by
//! atomos-serving's census, and runs one form of handler whatever its
//! listening socket -- TCP or Unix, bound by itself or given by systemd.
//! The HTTP server, the edge and the pooler are to serve their protocols on
//! it, none with a loop of its own (decision 0381); until their blocks land
//! no program of atomos's runs it, and its own tests and measurements are
//! its users.
//!
//! A [`Reactor`] runs a thread on each processor it is given -- by
//! default those its starting thread may run on, as the unit's
//! `CPUAffinity=` leaves them -- each pinned to its processor, with its own
//! event loop (atomos-event-loop, decision 0149), its own pool of buffers
//! and its own deadlines, in a store of the loop's one kind. Where it binds its listeners itself, each
//! thread has its own of one `SO_REUSEPORT` group ([`Listening::Bound`]);
//! a socket it is given -- systemd's, taken through
//! `atomos_syscall::io::take_inherited`, or a Unix socket the program bound
//! -- is waited on by every thread, one woken for each connection
//! ([`Listening::Given`]). A connection lives on the thread that accepted
//! it, and threads share nothing but the count of each source's
//! connections. A connection is accepted without waiting, sent to at once
//! (`TCP_NODELAY`, over TCP), read into one block of its thread's pool and
//! answered from blocks or from bodies shared among connections, handed to
//! the kernel in one vectored send; its blocks go back to the pool as soon
//! as they are empty. Its TLS, where the reactor is given an acceptor, is
//! atomos-cryptography's policy without blocking
//! ([`atomos_cryptography::tls::nonblocking`]), its session begun at the
//! connection's first byte -- one that says nothing holds none -- and each
//! read taking all the socket has, whole records held read at once.
//!
//! Every resource is bounded ([`Bounds`]): the connections a thread holds,
//! those of one source across all threads (API-1118), the bytes a
//! connection reads into and queues to send and those the kernel holds of
//! it unsent, the blocks a thread lends, the bytes a connection reads a
//! turn -- one that never stops sending is served again at the next turn,
//! after the others -- and the time a connection spends in each phase of a
//! request, waits for its answer to be taken, and in all.
//!
//! A protocol is a [`Service`], which gives each connection a
//! [`Handler`] -- told its [`Peer`]: a TCP peer's address, or the user the
//! kernel named at a Unix socket's `connect` --; the handler is handed the
//! connection's [`Io`] each time something came, uses what it can and
//! queues its answer. A handler is written once, for TCP and Unix alike. Datagrams are
//! the protocol's own to read and send, on the sockets [`sockets`] binds
//! and [`steering`] steers to their connection's thread, with
//! atomos-syscall's `recvmmsg`, segmentation and ECN.
//!
//! ```
//! use std::io::{Read as _, Write as _};
//! use std::net::{Ipv4Addr, SocketAddr, TcpStream};
//!
//! use atomos_reactor::{Config, Handler, Io, Listening, Peer, Reactor, Service, Verdict};
//!
//! /// Each line sent back as it came.
//! struct Echo;
//!
//! impl Service for Echo {
//!     type Handler = Echo;
//!
//!     fn connected(&self, _thread: usize, _peer: &Peer) -> Echo {
//!         Echo
//!     }
//! }
//!
//! impl Handler for Echo {
//!     fn serve(&mut self, io: &mut Io<'_>) -> Verdict {
//!         let came = io.input().to_vec();
//!         io.consume(came.len());
//!         match io.send(&came) {
//!             Ok(()) => Verdict::Keep,
//!             Err(_) => Verdict::Close,
//!         }
//!     }
//! }
//!
//! let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
//! let mut config = Config::new(Listening::Bound(loopback));
//! config.processors = Some(vec![0]);
//! let reactor = Reactor::start(config, Echo)?;
//! let address = reactor.address().ok_or("a TCP address")?;
//! let mut client = TcpStream::connect(address)?;
//! client.write_all(b"hello\n")?;
//! let mut answer = [0; 6];
//! client.read_exact(&mut answer)?;
//! assert_eq!(&answer, b"hello\n");
//! reactor.stop()?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod buffers;
mod connection;
pub mod counts;
mod severing;
pub mod sockets;
pub mod steering;
mod worker;

use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_cryptography::tls::nonblocking::Acceptor;
use atomos_event_loop::Ping;
use atomos_monotonic::{Monotonic, Now};
use atomos_peer::User;
use atomos_serving::{Caps, Census, Prefix};
use atomos_syscall_process::Errno;

use crate::counts::Counts;

pub use connection::{Full, Io};
pub use severing::Cause;

/// A protocol served on a reactor: what gives each connection its handler.
/// It is shared by every thread.
pub trait Service: Send + Sync + 'static {
    /// What serves one connection, on the thread that holds it.
    type Handler: Handler;

    /// The handler of a connection of `peer`, accepted by thread
    /// `thread`.
    fn connected(&self, thread: usize, peer: &Peer) -> Self::Handler;
}

/// Who is at the other end of a connection: what its handler is told, and
/// what its source is counted by ([`Bounds::per_source`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peer {
    /// A TCP peer, by its address: counted by its address's
    /// [`Prefix`].
    Address(SocketAddr),
    /// The peer of a Unix socket, by the user the kernel named at its
    /// `connect` (`SO_PEERCRED`, decision 0216): counted by the user.
    User(User),
}

impl std::fmt::Display for Peer {
    /// A TCP peer's address, or `user <ID>`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Address(address) => address.fmt(formatter),
            Self::User(user) => write!(formatter, "user {}", user.uid()),
        }
    }
}

/// Where a reactor's threads take their connections from.
#[derive(Debug)]
pub enum Listening {
    /// A listening TCP socket a thread, bound at the address, all of one
    /// `SO_REUSEPORT` group ([`sockets::listeners`]): the kernel shares
    /// the connections out among the threads.
    Bound(SocketAddr),
    /// One listening stream socket, TCP or Unix, the program was given --
    /// handed by systemd and taken through atomos-syscall's one activation
    /// reader, `atomos_syscall::io::take_inherited`, or bound by the program
    /// itself: every thread waits on it, and one of them is woken for each
    /// connection (`EPOLLEXCLUSIVE`). A server on a privileged port holds no
    /// right to bind it so.
    Given(OwnedFd),
}

/// What serves one connection: handed its [`Io`] each time something
/// came, it uses what it can of the input, queues its answer and says
/// whether the connection goes on.
pub trait Handler: 'static {
    /// The connection's input served: called as bytes came, as the peer
    /// ended its sending, and again with what is left once an answer is
    /// sent -- a handler that leaves a request for want of room
    /// ([`Io::room`]) is served it then. A handler uses all it can at each
    /// call: what it leaves waits for more to come, or for room.
    fn serve(&mut self, io: &mut Io<'_>) -> Verdict;

    /// The connection ended, and why. Called once, after the last
    /// [`Handler::serve`].
    fn ended(&mut self, ending: Ending) {
        let _ = ending;
    }
}

/// What a handler says of its connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// It goes on: more is awaited.
    Keep,
    /// It is closed once what is queued is sent.
    Close,
}

/// The phase a connection is in, each with its deadline ([`Bounds`]):
/// set by its handler as a request goes on. While an answer is queued its
/// connection is held to the send progress deadline instead
/// ([`Bounds::send`]), whatever its phase: the phase's deadline counts from
/// the moment the answer is all sent, or the phase is set, whichever is
/// later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Phase {
    /// A request's head is awaited: where a connection starts.
    Head,
    /// A request's body is awaited.
    Body,
    /// No request is under way: the connection is kept for the next.
    Idle,
}

/// Why a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ending {
    /// Its handler closed it, its answer sent: told as the connection
    /// begins to linger ([`Bounds::linger`]).
    Closed,
    /// The peer ended its sending, and the answer was sent.
    Peer,
    /// Its phase's deadline, its answer's send progress deadline, or its
    /// lifetime's, passed.
    Deadline,
    /// Its input filled its block, the handler using none of it.
    Overflow,
    /// Its socket or its TLS failed, or the peer reset it.
    Failed,
    /// The reactor stopped.
    Stopped,
}

/// The connections one source holds by default: 256.
const PER_SOURCE: NonZeroU32 = NonZeroU32::MIN.saturating_add(255);

/// The least rate a queued answer is taken at by default: 1 KiB a second.
const SEND_RATE: NonZeroU32 = NonZeroU32::MIN.saturating_add(1_023);

/// The bytes the kernel holds unsent of a connection by default, past the
/// segment it builds: 16 KiB.
pub(crate) const UNSENT: NonZeroU32 = NonZeroU32::MIN.saturating_add((16 << 10) - 1);

/// The bounds of a reactor's resources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bounds {
    /// The bytes of a block of a thread's pool: the most a connection
    /// holds of what it read and its handler did not use.
    pub block: usize,
    /// The blocks a thread lends at once: the bound of its buffers'
    /// memory.
    pub blocks: usize,
    /// The blocks given back that a thread keeps for the next lending.
    pub kept: usize,
    /// The bytes a connection queues to send at most; it reads nothing
    /// more while it has queued as many.
    pub output: usize,
    /// The bytes a connection reads a turn before the others are served.
    pub turn: usize,
    /// The connections a thread holds.
    pub connections: usize,
    /// The connections one source -- a TCP peer's address [`Prefix`], a
    /// Unix socket's user -- holds across all threads (API-1118).
    pub per_source: NonZeroU32,
    /// The time a request's head may take to come.
    pub head: Duration,
    /// The time a request's body may take to come.
    pub body: Duration,
    /// The time a connection is kept with no request under way, from the
    /// moment its answer is all handed to the kernel -- which holds at most
    /// [`Bounds::unsent`] of it unsent on a TCP connection, and on a Unix
    /// one what its send buffer takes.
    pub idle: Duration,
    /// The send progress deadline: the time a connection's queued answer
    /// may wait with nothing of it taken by the kernel, renewed as bytes
    /// are taken, but at [`Bounds::send_rate`] -- a connection whose peer
    /// takes nothing, and which is not behind that rate, is ended this
    /// long after the last byte it took. Over TLS the bytes are counted as
    /// each record is taken whole, up to 16 KiB: a bound shorter than a
    /// record's time at the least rate (16 s at the defaults) ends a peer
    /// that takes at that rate.
    pub send: Duration,
    /// The least rate, in bytes a second, a queued answer is taken at:
    /// each byte the kernel takes moves the connection's deadline on by
    /// its share of a second at this rate, and never further than
    /// [`Bounds::send`] from now. A peer that takes more banks no more
    /// than that, and one that takes less is ended once it falls
    /// [`Bounds::send`] behind -- a byte every while holds no connection
    /// for its lifetime.
    pub send_rate: NonZeroU32,
    /// The bytes the kernel holds of a TCP connection's answer unsent,
    /// past the segment it builds (`TCP_NOTSENT_LOWAT`, set on the
    /// listeners and taken by each connection at its accept): the rest
    /// waits in the connection's queue ([`Bounds::output`]), counted by the
    /// reactor, rather than in the kernel's memory of every socket of the
    /// machine. `u32::MAX` is no bound. Nought is none either -- the kernel
    /// reads it as the machine's `net.ipv4.tcp_notsent_lowat`, no bound by
    /// default -- and so no bound of this type:
    ///
    /// ```compile_fail
    /// let bounds = atomos_reactor::Bounds {
    ///     unsent: 0,
    ///     ..atomos_reactor::Bounds::default()
    /// };
    /// ```
    pub unsent: NonZeroU32,
    /// The time a connection is kept in all.
    pub lifetime: Duration,
    /// The time a connection its handler closed lingers, its answer sent
    /// and its sending shut, reading and letting go what the peer still
    /// sends, before it is closed -- at once where the peer ends first.
    pub linger: Duration,
    /// The bytes a lingering connection reads and lets go before it is
    /// closed all the same.
    pub linger_bytes: usize,
}

impl Default for Bounds {
    /// A server's bounds: 16 KiB blocks, 16,384 of them a thread
    /// (256 MiB), 256 KiB queued and 64 KiB read a turn a connection,
    /// 16,384 connections a thread and 256 a source, 10 seconds for a
    /// head, 60 for a body, 60 idle and an hour in all; an answer taken
    /// at 1 KiB a second at least, and nothing of it for 60 seconds at
    /// most (nginx's `send_timeout`), and 16 KiB of it unsent in the
    /// kernel; a close lingers 5 seconds and 1 MiB at most (nginx's
    /// `lingering_timeout`).
    fn default() -> Self {
        Self {
            block: 16 << 10,
            blocks: 16_384,
            kept: 1_024,
            output: 256 << 10,
            turn: 64 << 10,
            connections: 16_384,
            per_source: PER_SOURCE,
            head: Duration::from_secs(10),
            body: Duration::from_secs(60),
            idle: Duration::from_secs(60),
            send: Duration::from_secs(60),
            send_rate: SEND_RATE,
            unsent: UNSENT,
            lifetime: Duration::from_secs(3_600),
            linger: Duration::from_secs(5),
            linger_bytes: 1 << 20,
        }
    }
}

/// How a reactor is started.
#[derive(Debug)]
pub struct Config {
    /// Where its threads take their connections from.
    pub listening: Listening,
    /// The processors it runs a thread on, one each; `None` for those the
    /// starting thread may run on.
    pub processors: Option<Vec<usize>>,
    /// Its bounds.
    pub bounds: Bounds,
    /// The TLS its connections speak, where they speak it.
    pub tls: Option<Acceptor>,
    /// The congestion control the connections of the listeners it binds
    /// use (`TCP_CONGESTION`), where not the system's default: one the
    /// kernel allows an unprivileged process
    /// (`net.ipv4.tcp_allowed_congestion_control`).
    pub congestion: Option<String>,
    /// The connections each listener it binds queues before they are
    /// accepted.
    pub backlog: i32,
    /// The clock its threads' loops and deadlines read now on: the
    /// machine's, or a test's, which moves them with no time passing
    /// (§5d rule 28).
    pub clock: Arc<dyn Now + Send + Sync>,
}

impl Config {
    /// A reactor taking its connections from `listening`, its threads on
    /// the starting thread's processors, with the default bounds, plain
    /// bytes and the system's congestion control.
    #[must_use]
    pub fn new(listening: Listening) -> Self {
        Self {
            listening,
            processors: None,
            bounds: Bounds::default(),
            tls: None,
            congestion: None,
            backlog: 4_096,
            clock: Arc::new(Monotonic),
        }
    }
}

/// What every thread of a reactor shares.
#[derive(Debug)]
pub(crate) struct Settings<S> {
    pub(crate) service: S,
    pub(crate) bounds: Bounds,
    pub(crate) tls: Option<Acceptor>,
    pub(crate) census: Sources,
    pub(crate) clock: Arc<dyn Now + Send + Sync>,
}

/// The census of a reactor's sources, across its threads: of the kind its
/// listening socket's peers are.
#[derive(Debug, Clone)]
pub(crate) enum Sources {
    /// TCP peers, by their address's prefix.
    Addresses(Census<Prefix>),
    /// The peers of a Unix socket, by their user.
    Users(Census<User>),
}

/// Why a reactor did not start or did not run.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A call of the kernel's was refused.
    #[error("the kernel refused the reactor's {call}")]
    Kernel {
        /// The call, as its manual page names it.
        call: &'static str,
        /// What the kernel answered.
        #[source]
        errno: Errno,
    },
    /// A thread's event loop failed.
    #[error("a reactor thread's event loop failed")]
    Loop(#[source] atomos_event_loop::Error),
    /// A thread could not be started.
    #[error("reactor thread {thread} could not be started")]
    Spawned {
        /// The thread's index.
        thread: usize,
        /// What the system answered.
        #[source]
        error: io::Error,
    },
    /// A thread ended by a panic.
    #[error("reactor thread {thread} panicked")]
    Panicked {
        /// The thread's index.
        thread: usize,
    },
    /// The reactor was given no processor to run on.
    #[error("the reactor was given no processor")]
    NoProcessor,
    /// The socket the reactor was given is no listening stream socket of
    /// TCP or a Unix socket.
    #[error("the socket the reactor was given is no listening stream socket of TCP or Unix")]
    NotListening,
    /// The kernel named a socket the reactor bound by no IP address of
    /// its family's whole structure.
    #[error("the kernel named the reactor's bound socket by no IP address")]
    Unaddressed(#[source] atomos_syscall::malformed::Malformed),
}

impl Error {
    /// The error of `call`, refused with `errno`: for `map_err`.
    pub(crate) fn kernel(call: &'static str) -> impl FnOnce(Errno) -> Self {
        move |errno| Self::Kernel { call, errno }
    }
}

/// A running reactor: its threads serve until it is stopped or dropped.
#[derive(Debug)]
pub struct Reactor {
    address: Option<SocketAddr>,
    threads: Vec<Thread>,
}

/// One running thread of a reactor.
#[derive(Debug)]
struct Thread {
    wakeup: Ping,
    counts: Arc<Counts>,
    joined: Option<JoinHandle<Result<(), Error>>>,
}

impl Reactor {
    /// `service` served on a thread per processor of `config`, each
    /// taking its connections from `config.listening`: returned once every
    /// thread waits for its first connection.
    ///
    /// # Errors
    ///
    /// [`Error::NoProcessor`] for an empty list of processors;
    /// [`Error::NotListening`] for a socket given that does not listen;
    /// [`Error::Kernel`] of a listener's socket, option, bind or listen,
    /// of the congestion control the kernel refused, of a thread's
    /// processor, or of a socket given that could not be looked at or
    /// shared; [`Error::Spawned`]; [`Error::Loop`] where a thread's loop
    /// could not be made. The threads started are stopped.
    pub fn start<S: Service>(config: Config, service: S) -> Result<Self, Error> {
        let processors = if let Some(processors) = config.processors {
            processors
        } else {
            let thread = atomos_syscall::thread::gettid().map_err(Error::kernel("gettid"))?;
            atomos_syscall::process::sched_getaffinity(thread)
                .map_err(Error::kernel("sched_getaffinity"))?
        };
        if processors.is_empty() {
            return Err(Error::NoProcessor);
        }
        // A socket given is one every thread waits on.
        let (listeners, address, shared) = match config.listening {
            Listening::Bound(address) => {
                let (listeners, address) = sockets::listeners(
                    address,
                    processors.len(),
                    config.backlog,
                    config.congestion.as_deref(),
                    config.bounds.unsent,
                )?;
                (listeners, Some(address), false)
            }
            Listening::Given(socket) => {
                let unsent = config.bounds.unsent;
                let (listeners, address) = sockets::given(socket, processors.len(), unsent)?;
                (listeners, address, true)
            }
        };
        let caps = Caps::per_source(config.bounds.per_source);
        let census = match address {
            Some(_) => Sources::Addresses(Census::new(caps)),
            None => Sources::Users(Census::new(caps)),
        };
        let settings = Arc::new(Settings {
            service,
            census,
            bounds: config.bounds,
            tls: config.tls,
            clock: config.clock,
        });
        let mut reactor = Self {
            address,
            threads: Vec::with_capacity(processors.len()),
        };
        for (index, (listener, processor)) in listeners.into_iter().zip(processors).enumerate() {
            let counts = Arc::new(Counts::default());
            let (started, wakeup) = mpsc::sync_channel(1);
            let thread_settings = Arc::clone(&settings);
            let thread_counts = Arc::clone(&counts);
            let spawned = std::thread::Builder::new()
                .name(format!("reactor-{index}"))
                .spawn(move || {
                    let made = atomos_syscall::thread::gettid()
                        .map_err(Error::kernel("gettid"))
                        .and_then(|thread| {
                            atomos_syscall::process::sched_setaffinity(thread, &[processor])
                                .map_err(Error::kernel("sched_setaffinity"))
                        })
                        .and_then(|()| {
                            let listener = (listener, shared);
                            worker::make(index, listener, thread_settings, thread_counts)
                        });
                    match made {
                        Ok(made) => worker::run(made, &started),
                        Err(error) => {
                            let _ = started.send(Err(error));
                            Ok(())
                        }
                    }
                });
            let thread = index;
            let joined = spawned.map_err(|error| Error::Spawned { thread, error })?;
            // A thread that ended without a word panicked.
            let woken = wakeup
                .recv()
                .unwrap_or(Err(Error::Panicked { thread: index }));
            match woken {
                Ok(wakeup) => reactor.threads.push(Thread {
                    wakeup,
                    counts,
                    joined: Some(joined),
                }),
                Err(error) => {
                    let _ = joined.join();
                    return Err(error);
                }
            }
        }
        Ok(reactor)
    }

    /// The TCP address its listeners share -- its port the kernel's choice
    /// where the configuration named port 0 --; `None` where it listens on
    /// a Unix socket.
    #[must_use]
    pub const fn address(&self) -> Option<SocketAddr> {
        self.address
    }

    /// The number of its threads.
    #[must_use]
    pub fn threads(&self) -> usize {
        self.threads.len()
    }

    /// Each thread's counts as they are now, in the threads' order.
    #[must_use]
    pub fn counts(&self) -> Vec<counts::Snapshot> {
        self.threads
            .iter()
            .map(|thread| thread.counts.read())
            .collect()
    }

    /// Every thread stopped, its connections closed, and waited for.
    ///
    /// # Errors
    ///
    /// The first thread's failure: [`Error::Loop`], or
    /// [`Error::Panicked`].
    pub fn stop(mut self) -> Result<(), Error> {
        self.stop_threads()
    }

    /// Every thread woken to stop, and joined.
    fn stop_threads(&mut self) -> Result<(), Error> {
        for thread in &self.threads {
            thread.wakeup.ping();
        }
        let mut first = Ok(());
        for (index, thread) in self.threads.iter_mut().enumerate() {
            let Some(joined) = thread.joined.take() else {
                continue;
            };
            let ended = joined
                .join()
                .unwrap_or(Err(Error::Panicked { thread: index }));
            first = first.and(ended);
        }
        first
    }
}

impl Drop for Reactor {
    /// Its threads stopped and joined: a reactor dropped leaves no thread
    /// serving.
    fn drop(&mut self) {
        // Nothing is left to tell a failure to; `stop` tells it.
        let _ = self.stop_threads();
    }
}
