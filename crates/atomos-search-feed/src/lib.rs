// SPDX-License-Identifier: Apache-2.0

//! The change feed of a person's home (decision 0205): the one privileged
//! step of the central search, and the protocol its service and the
//! person's own search service speak.
//!
//! A mark on a whole file system (`FAN_MARK_FILESYSTEM`) costs nothing per
//! directory and pins nothing in memory, where inotify pins an inode for
//! every directory it watches -- but only `CAP_SYS_ADMIN` may make it. So
//! it is made by `atomos-search-feed`, this crate's program: a
//! socket-activated service that holds that capability alone, serves one
//! connection (systemd's `Accept=yes`, the connection its standard input),
//! and links nothing of the session's.
//!
//! The protocol is Varlink (decision 0136), interface
//! `de.ts13.atomos.SearchFeed` (`data/de.ts13.atomos.SearchFeed.varlink`): one
//! call, `Grant`, the home its one descriptor, answered with the datasets
//! beneath the home that are marked with it or with a typed refusal
//! ([`grant`]); asked with `upgrade`, the connection then carries the
//! feed's frames ([`service`], [`client`]). The group never leaves the
//! service: a group made with privilege would tell its holder who did each
//! thing and let it mark any file it can read, at root's expense.
//!
//! - [`grant`]: whether a home is granted a feed, and of which file
//!   systems.
//! - [`service`]: one connection served -- the call answered, the
//!   capabilities shed, the events relayed.
//! - [`client`]: the feed as the person's service asks for it and reads
//!   it.
//!
//! The program is `src/main.rs`; this library is what it, the person's
//! service (`atomos-search`, the client side), the integration tests and
//! the fuzz target `read_feed_answers` link.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::Duration;

use atomos_syscall::fs::fanotify::{EventFlags, InitFlags};
use atomos_syscall_process::Errno;
use atomos_varlink::service::Interface;

pub mod client;
pub mod grant;
pub mod service;

/// The socket the feed's service listens on, as its socket unit names it.
pub const SOCKET: &str = atomos_namespace::varlink_socket!("atomos-search-feed", "SearchFeed");

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("SearchFeed"),
    include_str!(concat!(
        "../data/",
        atomos_namespace::reverse_domain!("SearchFeed"),
        ".varlink"
    )),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// The interface's description, as `varlinkctl introspect` shows it.
pub const DESCRIPTION: &str = DEFINITION.description();

/// The one method's name, whole.
pub const GRANT: &str = atomos_namespace::reverse_domain!("SearchFeed", "Grant");

/// The longest Varlink message either side takes: a call without
/// parameters, a reply that names the datasets beneath a home.
pub const LIMIT: usize = 64 * 1024;

/// What the feed tells: names made, removed and renamed, of directories
/// too.
pub const EVENTS: EventFlags = EventFlags::CREATE
    .union(EventFlags::DELETE)
    .union(EventFlags::RENAME)
    .union(EventFlags::ONDIR);

/// How a group of the feed reports, beside the handle of what changed,
/// which every group reports: each change by its directory's handle and
/// its name, and a name made, removed or moved by its file's handle too.
pub const REPORTS: InitFlags = InitFlags::REPORT_DIR_FID
    .union(InitFlags::REPORT_NAME)
    .union(InitFlags::REPORT_TARGET_FID);

/// The most bytes one read of the group takes, and one frame holds.
pub const BATCH: usize = 64 * 1024;

/// How long either side waits for the other: the service for the call, the
/// person's service for the reply and for each part of what it asked. A
/// wait is bounded by `poll(2)`, not by the socket's timeout, which a
/// signal would turn into a failed read (CONTRIBUTING.md §5d rule 38); a
/// wait a signal breaks off is made again with what is left of it.
pub const PATIENCE: Duration = Duration::from_secs(10);

/// What the person's service sends to have every event that waits.
pub const ASK: u8 = b'?';

/// The most reads of a group one answer holds -- the service's of a home
/// dataset's, the person's service's of its own group's: 16 MiB of
/// [`BATCH`]es, more than the kernel's queue holds when full -- 16384
/// events of at most some 600 bytes each, the two handles and the name --
/// so that an answer takes a full queue whole, its overflow last, and still
/// ends where a group never runs dry, a build writing beneath the home:
/// what it holds beyond is read after the answer.
pub const READS: usize = 256;

/// Why a connection was not served, or a feed not had or not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The Varlink exchange failed: the socket, a message, or the peer gone
    /// or silent.
    #[error("the Varlink exchange failed")]
    Varlink(#[source] atomos_varlink::connection::Error),
    /// The kernel could not say who connected (`atomos-peer`).
    #[error(transparent)]
    Caller(atomos_peer::Refusal),
    /// The feed's service could not be reached.
    #[error("the feed's service at {} cannot be reached", path.display())]
    Unreachable {
        /// Its socket.
        path: PathBuf,
        /// Why not.
        #[source]
        source: atomos_varlink::connection::Error,
    },
    /// The feed was refused: the service said why, or this side refused.
    #[error("the feed was refused")]
    Refused(#[from] grant::Refusal),
    /// The peer called what the service does not answer.
    #[error("the peer called {method}, which the service does not answer")]
    Called {
        /// The method it called.
        method: String,
    },
    /// The service answered what is no grant.
    #[error("the feed's service answered what is no grant")]
    Answer,
    /// The mount table could not be read.
    #[error("the mount table could not be read")]
    Mounts(#[source] atomos_mounts::Error),
    /// The capabilities could not be shed before the feed was relayed.
    #[error("the capabilities could not be shed")]
    Shed(#[source] Errno),
    /// The kernel refused a step of the exchange or the relay.
    #[error("the kernel refused a step of the exchange or the relay")]
    Exchange(#[source] Errno),
    /// A frame, or the ask for one, could not be sent or read.
    #[error("the feed's frames could not be passed")]
    Framing(#[source] std::io::Error),
    /// A frame says a length no read of a group gives.
    #[error("a frame of the feed says {length} bytes, more than a batch's {BATCH}")]
    Frame {
        /// The length it says.
        length: usize,
    },
    /// The feed's service ended the feed.
    #[error("the feed's service ended the feed")]
    Ended,
    /// What the group gave is no events as the kernel writes them.
    #[error("the group gave what is no events")]
    Malformed(#[source] atomos_syscall::malformed::Malformed),
}

impl atomos_error::Sided for Error {
    /// As the feed's service sees it. The peer's: what it asked and was
    /// refused or not answered, what it sent that is no message, and that
    /// it went or stayed silent -- and, read on the person's side, what the
    /// service answered that is no grant or no frame, and that it ended the
    /// feed. The service's own: its connection not taken or its caller not
    /// named, its mount table not read, its capabilities not shed, the
    /// kernel's refusal of a step of its own -- the mark among them (the
    /// [`grant::Refusal`]'s side) -- and a group that gave what is no
    /// events.
    fn side(&self) -> atomos_error::Side {
        use atomos_error::Side;
        match self {
            Self::Varlink(error) => error.side(),
            Self::Refused(refusal) => refusal.side(),
            Self::Framing(error) => Side::of_stream(error),
            Self::Called { .. } | Self::Answer | Self::Frame { .. } | Self::Ended => Side::Peer,
            Self::Caller(_)
            | Self::Unreachable { .. }
            | Self::Mounts(_)
            | Self::Shed(_)
            | Self::Exchange(_)
            | Self::Malformed(_) => Side::Own,
        }
    }
}
