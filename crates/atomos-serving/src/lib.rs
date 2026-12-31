// SPDX-License-Identifier: Apache-2.0

//! The one serving core of atomos's socket services (D-20261226-2153):
//! the pieces every program that answers on a socket is made of, each
//! written once, and the serving loop (decision 0136 point 2: one thread,
//! one wait; decision 0149's loop) that a small service runs them on.
//! atomos-reactor, the many-thread drive of the servers and proxies, stands
//! on the same pieces: it accepts by [`accepting`] and holds its peers to a
//! [`Census`]. Power, the Secret Service and the login daemon serve on the
//! loop; the other services that wait in a loop of their own move onto it
//! one after the other.
//!
//! - [`accepting`]: a listening socket's connections accepted, a few at
//!   each readiness so that a flood holds no other source, and a failure to accept -- a process out of descriptors --
//!   waited out by the loop's own timer for the one [`Backoff`]'s pause,
//!   the open connections served meanwhile, and said at each doubling;
//! - [`Serving`]: a service's listening socket held to its [`Caps`] -- in
//!   all and per user, typed configuration each service gives as data --,
//!   each connection handed over with its [`Place`] in the [`Census`] --
//!   counted for the user the kernel named at its `connect` --, one
//!   over a cap closed as it came, as systemd closes one past
//!   `MaxConnections=` -- but where the service keeps a reserve past the
//!   total for the callers its own rule admits --, and one whose caller the
//!   service's rule of who may connect refuses closed alike: that rule
//!   judges each caller once, as it is accepted, and what it judged is
//!   handed on with the connection;
//! - [`Census`]: the connections held, in all and per [`Source`] -- a
//!   user, an address [`Prefix`], a virtual machine's [`ContextId`] --,
//!   one table without a lock that every thread of a drive admits into;
//! - [`Conversation`]: a connection as a source, its descriptor waited for
//!   until it is readable and, while the service has something [`Queued`]
//!   to send on it, writable ([`atomos_event_loop::Interest`]) -- and
//!   writable alone once the queue reaches its [`HighWater`], read again
//!   once it drained below; what it reads and writes is its protocol's;
//! - [`Service`]: the loop itself, which a stop signal ends through the
//!   loop's one `Signals` source, and which tells the service manager it
//!   is ready, alive and stopping;
//! - [`handed`]: the listening socket systemd hands a service, taken only
//!   where it is a Unix stream socket that listens.
//!
//! Who may ask what stays each service's to judge -- by
//! [`atomos_peer::Caller`] and its rules, at the connection or at each
//! call --; the caps count by the user alone, which every judgement
//! begins with.
//!
//! The one [`Backoff`] is the doubling backoff for every other failure
//! tried again, where its pauses are not a protocol's own.
//!
//! A service holds its socket's connections as they come, and stops
//! itself once it has one:
//!
//! ```
//! use std::num::NonZeroU32;
//! use std::os::unix::net::{UnixListener, UnixStream};
//!
//! use atomos_journal::notify::Systemd;
//! use atomos_serving::{Caps, Connection, Ended, Served, Service, Serving};
//!
//! let directory = atomos_testkit::shallow::directory("serving")?;
//! let path = directory.path().join("socket");
//! let listener = UnixListener::bind(&path)?;
//! // One connection at once, of one user.
//! let caps = Caps::new(NonZeroU32::MIN, NonZeroU32::MIN);
//! // No stop signal: the service ends by its own stop.
//! let mut service = Service::<Vec<Connection>>::new(&[])?;
//! service.handle().insert_source(
//!     Serving::new(listener, "socket", caps)?,
//!     |served, held: &mut Vec<Connection>| {
//!         if let Served::Connection(connection) = served {
//!             held.push(connection);
//!         }
//!     },
//! )?;
//! let _client = UnixStream::connect(&path)?;
//! let stop = service.stop();
//! let mut held = Vec::new();
//! let ended = service.serve(&mut held, &mut Systemd::default(), |held| {
//!     if !held.is_empty() {
//!         stop.stop();
//!     }
//!     None
//! })?;
//! assert_eq!(ended, Ended::Stopped);
//! assert_eq!(held.len(), 1);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod accepting;
mod backoff;
mod caps;
mod census;
mod conversation;
mod handed;
mod service;
mod serving;

pub use backoff::{Backoff, spread};
pub use caps::Caps;
pub use census::{Census, ContextId, Full, Keyed, Place, Prefix, Source};
pub use conversation::{Conversation, HighWater, Queued, Turn};
pub use handed::{Handed, handed};
pub use service::{Ended, Error, Service};
pub use serving::{Connection, Served, Serving};
