// SPDX-License-Identifier: Apache-2.0

//! The one engine that moves bytes for atomos's servers and proxies: the
//! HTTP server, the edge and the pooler serve their protocols on it, and
//! none has a loop of its own.
//!
//! A [`Reactor`] runs a thread on each processor it is given -- by
//! default those its starting thread may run on, as the unit's
//! `CPUAffinity=` leaves them -- each pinned to its processor, with its own
//! listener of one `SO_REUSEPORT` group, its own event loop
//! (atomos-event-loop, decision 0149), its own pool of buffers and its own
//! timing wheel: a connection lives on the thread that accepted it, and
//! threads share nothing but the count of each source's connections. A
//! connection is accepted without waiting, sent to at once
//! (`TCP_NODELAY`), read into one block of its thread's pool and answered
//! from blocks or from bodies shared among connections, handed to the
//! kernel in one vectored send; its blocks go back to the pool as soon as
//! they are empty. Its TLS, where the reactor is given an acceptor, is
//! atomos-cryptography's policy without blocking
//! ([`atomos_cryptography::tls::nonblocking`]).
//!
//! Every resource is bounded ([`Bounds`]): the connections a thread holds,
//! those of one source across all threads (API-1118), the bytes a
//! connection reads into and queues to send, the blocks a thread lends,
//! the bytes a connection reads a turn -- one that never stops sending is
//! served again at the next turn, after the others -- and the time a
//! connection spends in each phase of a request and in all.
//!
//! A protocol is a [`Service`], which gives each connection a
//! [`Handler`]; the handler is handed the connection's [`Io`] each time
//! something came, uses what it can and queues its answer. Datagrams are
//! the protocol's own to read and send, on the sockets [`sockets`] binds
//! and [`steering`] steers to their connection's thread, with
//! atomos-syscall's `recvmmsg`, `sendmmsg`, segmentation and ECN.
//!
//! ```
//! use std::io::{Read as _, Write as _};
//! use std::net::{Ipv4Addr, SocketAddr, TcpStream};
//!
//! use atomos_reactor::{Config, Handler, Io, Reactor, Service, Verdict};
//!
//! /// Each line sent back as it came.
//! struct Echo;
//!
//! impl Service for Echo {
//!     type Handler = Echo;
//!
//!     fn connected(&self, _thread: usize, _peer: SocketAddr) -> Echo {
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
//! let mut config = Config::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
//! config.processors = Some(vec![0]);
//! let reactor = Reactor::start(config, Echo)?;
//! let mut client = TcpStream::connect(reactor.address())?;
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
pub mod sockets;
mod sources;
pub mod steering;
mod wheel;
mod worker;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_cryptography::tls::nonblocking::Acceptor;
use atomos_event_loop::Ping;
use atomos_syscall_process::Errno;

use crate::counts::Counts;
use crate::sources::Sources;

pub use connection::{Full, Io};

/// A protocol served on a reactor: what gives each connection its handler.
/// It is shared by every thread.
pub trait Service: Send + Sync + 'static {
    /// What serves one connection, on the thread that holds it.
    type Handler: Handler;

    /// The handler of a connection of `peer`, accepted by thread
    /// `thread`.
    fn connected(&self, thread: usize, peer: SocketAddr) -> Self::Handler;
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
/// set by its handler as a request goes on.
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
    /// Its phase's deadline, or its lifetime's, passed.
    Deadline,
    /// Its input filled its block, the handler using none of it.
    Overflow,
    /// Its socket or its TLS failed, or the peer reset it.
    Failed,
    /// The reactor stopped.
    Stopped,
}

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
    /// The connections one source holds across all threads (API-1118).
    pub per_source: u32,
    /// The time a request's head may take to come.
    pub head: Duration,
    /// The time a request's body may take to come.
    pub body: Duration,
    /// The time a connection is kept with no request under way.
    pub idle: Duration,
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
    /// head, 60 for a body, 60 idle and an hour in all; a close lingers
    /// 5 seconds and 1 MiB at most (nginx's `lingering_timeout`).
    fn default() -> Self {
        Self {
            block: 16 << 10,
            blocks: 16_384,
            kept: 1_024,
            output: 256 << 10,
            turn: 64 << 10,
            connections: 16_384,
            per_source: 256,
            head: Duration::from_secs(10),
            body: Duration::from_secs(60),
            idle: Duration::from_secs(60),
            lifetime: Duration::from_secs(3_600),
            linger: Duration::from_secs(5),
            linger_bytes: 1 << 20,
        }
    }
}

/// How a reactor is started.
#[derive(Debug)]
pub struct Config {
    /// The address its listeners share.
    pub address: SocketAddr,
    /// The processors it runs a thread on, one each; `None` for those the
    /// starting thread may run on.
    pub processors: Option<Vec<usize>>,
    /// Its bounds.
    pub bounds: Bounds,
    /// The TLS its connections speak, where they speak it.
    pub tls: Option<Acceptor>,
    /// The congestion control its connections use (`TCP_CONGESTION`),
    /// where not the system's default: one the kernel allows an
    /// unprivileged process (`net.ipv4.tcp_allowed_congestion_control`).
    pub congestion: Option<String>,
    /// The connections each listener queues before they are accepted.
    pub backlog: i32,
}

impl Config {
    /// A reactor on `address`, its threads on the starting thread's
    /// processors, with the default bounds, plain TCP and the system's
    /// congestion control.
    #[must_use]
    pub fn new(address: SocketAddr) -> Self {
        Self {
            address,
            processors: None,
            bounds: Bounds::default(),
            tls: None,
            congestion: None,
            backlog: 4_096,
        }
    }
}

/// What every thread of a reactor shares.
#[derive(Debug)]
pub(crate) struct Settings<S> {
    pub(crate) service: S,
    pub(crate) bounds: Bounds,
    pub(crate) tls: Option<Acceptor>,
    pub(crate) sources: Arc<Sources>,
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
    address: SocketAddr,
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
    /// listening on `config.address`: returned once every thread waits
    /// for its first connection.
    ///
    /// # Errors
    ///
    /// [`Error::NoProcessor`] for an empty list of processors;
    /// [`Error::Kernel`] of a listener's socket, option, bind or listen,
    /// of the congestion control the kernel refused, or of a thread's
    /// processor; [`Error::Spawned`]; [`Error::Loop`] where a thread's
    /// loop could not be made. The threads started are stopped.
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
        let (listeners, address) = sockets::listeners(
            config.address,
            processors.len(),
            config.backlog,
            config.congestion.as_deref(),
        )?;
        let settings = Arc::new(Settings {
            service,
            sources: Arc::new(Sources::new(config.bounds.per_source)),
            bounds: config.bounds,
            tls: config.tls,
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

    /// The address its listeners share: its port the kernel's choice
    /// where the configuration named port 0.
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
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
