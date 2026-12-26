// SPDX-License-Identifier: Apache-2.0

//! The serving loop of atomos's socket services (decision 0136 point 2: one
//! thread, one wait; decision 0149's loop): the pieces a service on it is
//! made of, each written once. Power and the Secret Service serve on it;
//! the other services that wait in a loop of their own move onto it one
//! after the other.
//!
//! - [`accepting`]: a listening socket's connections accepted, a few at
//!   each readiness so that a flood holds no other source, and a failure to accept -- a process out of descriptors --
//!   waited out by the loop's own timer for the one [`Backoff`]'s pause,
//!   the open connections served meanwhile, and said at each doubling;
//! - [`Serving`]: a service's listening socket held to its [`Caps`] -- in
//!   all and per user, typed configuration each service gives as data --,
//!   each connection handed over with its [`Place`] in the census --
//!   counted for the user the kernel named at its `connect` --, one
//!   over a cap closed as it came, as systemd closes one past
//!   `MaxConnections=` -- but where the service keeps a reserve past the
//!   total for the callers its own rule admits --, and one whose caller the
//!   service's rule of who may connect refuses closed alike;
//! - [`Conversation`]: a connection as a source, its descriptor waited for
//!   until it is readable and, while the service has something [`Queued`]
//!   to send on it, writable ([`atomos_event_loop::Interest`]) -- and
//!   writable alone once the queue reaches its [`HighWater`], read again
//!   once it drained below; what it reads and writes is its protocol's;
//! - [`Service`]: the loop itself, which a stop signal ends through the
//!   loop's one `Signals` source, and which tells the service manager it
//!   is ready, alive and stopping.
//!
//! Who may ask what stays each service's to judge -- by
//! [`atomos_peer::Caller`] and its rules, at the connection or at each
//! call --; the caps count by the user alone, which every judgement
//! begins with.
//!
//! A service over the network, which knows its peer by its address and
//! runs a thread for each connection, holds them to its [`Caps`] by
//! address ([`Caps::by_address`]) in a [`Census`] of its own, shared
//! between its threads: a connection over a cap -- [`Full`] says which --
//! is closed as it came.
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
//! use std::time::Duration;
//!
//! use atomos_journal::notify::Supervisor;
//! use atomos_serving::{Caps, Connection, Ended, Served, Service, Serving};
//!
//! /// A service manager that hears nothing and watches nothing.
//! struct Unwatched;
//!
//! impl Supervisor for Unwatched {
//!     fn tell(&mut self, _state: &str) {}
//!
//!     fn watchdog(&self) -> Option<Duration> {
//!         None
//!     }
//! }
//!
//! let directory = tempfile::tempdir()?;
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
//! let ended = service.serve(&mut held, &mut Unwatched, |held| {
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
mod conversation;
mod service;
mod serving;

pub use backoff::Backoff;
pub use caps::{Caps, Census, Full, Place};
pub use conversation::{Conversation, HighWater, Queued, Turn};
pub use service::{Ended, Error, Service};
pub use serving::{Connection, Served, Serving};
