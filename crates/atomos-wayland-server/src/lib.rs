// SPDX-License-Identifier: Apache-2.0

//! Follows `wayland-server`: `src/lib.rs`; the root of both upstreams' code,
//! adopted as atomos's own (roadmap M22.5).
//!
//! The server's side of the Wayland protocol: every client's connection,
//! the reading of its requests off the wire, its objects, the globals, and
//! the dispatch of each request to the compositor's handler of its object.
//!
//! It is wayland-backend's server half and wayland-server's interface to
//! it, adopted as atomos code (roadmap M22.5, Q-615). What the adoption
//! changes is what one client can do to the others:
//!
//! - **Every queue of a connection is bounded**
//!   ([`bounds`]): the descriptors a client sends and no request has taken
//!   count with those a request had kept against one bound,
//!   [`bounds::DESCRIPTORS`], in the display's one [`Descriptors`]; past
//!   it, the client is ended and the descriptor closed. What is written for
//!   a client grows to [`bounds::OUTGOING_BYTES`], as libwayland 1.23's
//!   buffer grows, rather than ending it at 4 KiB.
//! - **A client's ids are bounded** ([`Display::new`]): its map of objects
//!   grows to the highest id the client named, which wayland-backend bound
//!   by nothing short of the server's first id; each side of it holds at
//!   most the ids the display's owner gives, and past them the client is
//!   ended with `wl_display.no_memory`.
//! - **A malformed request ends its client with `wl_display.error`**, at
//!   the turn that reads it ([`wire`]), as libwayland ends it; nothing is
//!   waited for that the client never sent.
//! - **Nothing panics under the display's lock** (`state`): what
//!   wayland-backend answered by a panic that poisoned the lock, and ended
//!   the session, is a refusal of the one request or event.
//! - **A new object is made or refused** ([`DataInit`]): a handler of a
//!   request that makes one answers with the receipt only making or
//!   refusing it gives ([`Taken`]), so a handler that does neither does not
//!   compile, and the display never serves an object without its data.
//!
//! The protocol's vocabulary -- an interface's table, a message and its
//! arguments, an enumeration's value ([`protocol::WEnum`]) -- is
//! wayland-backend's `protocol` module, which the client side of the
//! protocol's generated code is written in too: one vocabulary for both
//! sides ([`protocol`]), named through it alone.
//!
//! ```
//! use std::os::unix::net::UnixStream;
//! use std::sync::Arc;
//!
//! use atomos_wayland_server::Display;
//!
//! // A display whose handlers act on a state of `()`, each client taking
//! // at most 64 ids of each side, and one client.
//! let mut display = Display::<()>::new(64).expect("an epoll instance");
//! let (ours, theirs) = UnixStream::pair().expect("a socket pair");
//! let client = display
//!     .handle()
//!     .insert_client(ours, Arc::new(()))
//!     .expect("served");
//! // Nothing said yet: nothing to read.
//! assert!(display.ready_clients().expect("asked").is_empty());
//! // The client hangs up: its socket is ready, and its dispatch ends it.
//! drop(theirs);
//! assert_eq!(display.ready_clients().expect("asked"), [client.id()]);
//! assert!(display.dispatch_client(&mut (), &client.id(), &()).is_err());
//! assert!(display.ready_clients().expect("asked").is_empty());
//! ```

#![forbid(unsafe_code)]

pub mod bounds;
mod client;
mod connection;
mod core;
mod dispatch;
mod display;
mod global;
mod id;
mod ledger;
mod listening;
mod map;
pub mod meter;
mod registry;
mod resource;
mod state;
pub mod wire;

pub use crate::core::{
    DISPLAY_ERRORS, WL_CALLBACK_INTERFACE, WL_DISPLAY_INTERFACE, WL_REGISTRY_INTERFACE,
};
pub use dispatch::{DataInit, Dispatch, Make, New, Parsed, Permit, ResourceData, Served, Taken};
pub use display::{Display, DisplayHandle, Unmade};
pub use global::GlobalDispatch;
pub use id::{ClientId, DisconnectReason, GlobalId, InvalidId, ObjectId, Unsent};
pub use ledger::{Charge, Descriptors, Kept, Ledger, One, Ticket, Units};
pub use listening::{ListeningSocket, Unheld};
pub use registry::GlobalInfo;
pub use resource::{Client, ParsedRequest, Resource, Unread, Weak};
pub use state::{ClientData, Handle, WeakHandle};
/// The protocol's vocabulary, shared with its client side.
pub use wayland_backend::protocol;
