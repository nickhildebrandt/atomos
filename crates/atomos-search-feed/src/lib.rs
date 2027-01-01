// SPDX-License-Identifier: Apache-2.0

//! The change feed of a person's home (decision 0205): the one privileged
//! step of the central search.
//!
//! A mark on a whole file system (`FAN_MARK_FILESYSTEM`) costs nothing per
//! directory and pins nothing in memory, where inotify pins an inode for
//! every directory it watches -- but only `CAP_SYS_ADMIN` may make it. So
//! it is made by `atomos-search-feed`, this crate's program: a
//! socket-activated service that holds that capability alone, serves one
//! connection (systemd's `Accept=yes`, the connection its standard input),
//! and links nothing of the session's.
//!
//! What it and the person's search service speak -- the Varlink interface
//! `de.ts13.atomos.SearchFeed`, its refusals and its frames, and the client
//! -- is `atomos-search-feed-interface`, which both depend on, so that the
//! person's search links nothing of this privileged program (CONTRIBUTING
//! §5d rule 4). The group never leaves the service: a group made with
//! privilege would tell its holder who did each thing and let it mark any
//! file it can read, at root's expense.
//!
//! - [`grant`]: whether a home is granted a feed, and of which file
//!   systems.
//! - [`service`]: one connection served -- the call answered, the
//!   capabilities shed, the events relayed.
//! - [`command_line`]: its program's command line's tree, by which `main`
//!   reads its words.
//!
//! The program is `src/main.rs`; this library is what it and its own
//! tests link (§5d rule 4) -- among them the tests that serve the person's
//! search's index the feed of this very service end to end
//! (`tests/followed.rs`, `tests/namespaced.rs`).
//!
//! ```
//! use atomos_search_feed::grant::HOMES;
//!
//! // A person's home dataset is named `<pool>/atomos-homes/<name>`.
//! assert_eq!(HOMES, "atomos-homes");
//! ```

#![forbid(unsafe_code)]

use atomos_search_feed_interface::refusal::Refusal;
use atomos_syscall_process::Errno;

pub mod command_line;
pub mod grant;
pub mod service;

atomos_error::error! {
    /// Why a connection was not served.
    #[derive(Debug)]
    pub enum Error {
        /// A capability could not be made ineffective: before the peer was
        /// read, or after the marks it was raised for.
        #[error("the capabilities could not be lowered")]
        Lowered(#[source] Errno),
        /// The Varlink exchange failed: the socket, a message, or the peer gone
        /// or silent.
        #[error("the Varlink exchange failed")]
        Varlink(#[source] atomos_varlink::connection::Error),
        /// The kernel could not say who connected (`atomos-peer`).
        #[error(transparent)]
        Caller(atomos_peer::Refusal),
        /// The home was refused a feed: what the service answered the peer.
        #[error("the feed was refused")]
        Refused(#[from] Refusal),
        /// The peer called what the service does not answer.
        #[error("the peer called {method}, which the service does not answer")]
        Called {
            /// The method it called.
            method: String,
        },
        /// The mount table could not be read.
        #[error("the mount table could not be read")]
        Mounts(#[source] atomos_mounts::Error),
        /// The capabilities could not be shed before the feed was relayed.
        #[error("the capabilities could not be shed")]
        Shed(#[source] Errno),
        /// The kernel refused a step of the exchange or the relay.
        #[error("the kernel refused a step of the exchange or the relay")]
        Exchange(#[source] Errno),
        /// A frame could not be sent.
        #[error("the feed's frames could not be passed")]
        Framing(#[source] std::io::Error),
        /// What the group gave is no events as the kernel writes them.
        #[error("the group gave what is no events")]
        Malformed(#[source] atomos_syscall::malformed::Malformed),
    }
}

impl atomos_error::Sided for Error {
    /// As the feed's service sees it. The peer's: what it asked and was refused
    /// or not answered, what it sent that is no message, and that it went or
    /// stayed silent. The service's own: its connection not taken or its caller
    /// not named, its mount table not read, its capabilities not lowered or not
    /// shed, the kernel's refusal of a step of its own -- the mark among them
    /// (the [`Refusal`]'s side) -- and a group that gave what is no events. The
    /// person's side of the exchange says its own
    /// (`atomos_search_feed_interface::Error`).
    fn side(&self) -> atomos_error::Side {
        use atomos_error::Side;
        match self {
            Self::Varlink(error) => error.side(),
            Self::Refused(refusal) => refusal.side(),
            Self::Framing(error) => Side::of_stream(error),
            Self::Called { .. } => Side::Peer,
            Self::Lowered(_)
            | Self::Caller(_)
            | Self::Mounts(_)
            | Self::Shed(_)
            | Self::Exchange(_)
            | Self::Malformed(_) => Side::Own,
        }
    }
}
