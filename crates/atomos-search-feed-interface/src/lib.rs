// SPDX-License-Identifier: Apache-2.0

//! The interface between the central search's feed service and the
//! person's search service (decision 0205): what both sides of
//! `de.ts13.atomos.SearchFeed` speak, held once, so that neither links the
//! other's program (CONTRIBUTING §5d rule 4).
//!
//! The protocol is Varlink (decision 0136), interface
//! `de.ts13.atomos.SearchFeed` (`data/de.ts13.atomos.SearchFeed.varlink`):
//! one call, `Grant`, the home its one descriptor, answered with the
//! datasets beneath the home that are marked with it or with a typed
//! refusal ([`refusal`]); asked with `upgrade`, the connection then carries
//! the feed's frames ([`frame`]) -- each a read of the service's fanotify
//! group, made with [`REPORTS`] and marking [`EVENTS`], the reads a `?`
//! ([`ASK`]) is answered with and an empty frame last.
//!
//! - [`refusal`]: why a grant is refused, written as the service's reply
//!   and read from it.
//! - [`frame`]: a frame written and read.
//! - [`client`]: the feed as the person's service asks for it and reads
//!   it.
//!
//! This crate is a leaf of the protocol and holds no program: the feed's
//! service (`atomos-search-feed`, which holds `CAP_SYS_ADMIN`) and the
//! person's search (`atomos-search`) each depend on it, and on nothing of
//! the other.
//!
//! ```
//! use atomos_search_feed_interface::frame;
//!
//! // A frame is its length in four bytes, little-endian, then its bytes.
//! let mut written = Vec::new();
//! frame::write(&mut written, b"events").expect("written to memory");
//! assert_eq!(written[..4], 6_u32.to_le_bytes());
//! assert_eq!(frame::read(&mut written).expect("one frame"), Some(b"events".to_vec()));
//! assert!(written.is_empty());
//! ```

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::Duration;

use atomos_syscall::fs::fanotify::{EventFlags, InitFlags};
use atomos_varlink::service::Interface;

pub mod client;
pub mod frame;
pub mod refusal;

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

/// How a group of the feed reports, and so how the events a frame carries
/// are laid out, beside the handle of what changed, which every group
/// reports: each change by its directory's handle and its name, and a name
/// made, removed or moved by its file's handle too.
pub const REPORTS: InitFlags = InitFlags::REPORT_DIR_FID
    .union(InitFlags::REPORT_NAME)
    .union(InitFlags::REPORT_TARGET_FID);

/// The most bytes one read of the group takes, and one frame holds.
pub const BATCH: usize = 64 * 1024;

/// How long either side waits for the other: the service for the call, the
/// person's service for the reply and for each part of what it asked. A
/// wait is bounded by `poll(2)`, not by the socket's timeout, which a
/// signal would turn into a failed read (CONTRIBUTING.md §5d rule 38); a
/// wait a signal breaks off is made again with what is left of it
/// ([`atomos_varlink::client::ready`]).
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

atomos_error::error! {
    /// Why the person's service had no feed, or could not read it or its own
    /// group's changes.
    #[derive(Debug)]
    pub enum Error {
        /// The Varlink exchange failed: the socket, a message, or the service
        /// gone or silent.
        #[error("the Varlink exchange failed")]
        Varlink(#[source] atomos_varlink::connection::Error),
        /// The feed's service could not be reached.
        #[error("the feed's service at {} cannot be reached", path.display())]
        Unreachable {
            /// Its socket.
            path: PathBuf,
            /// Why not.
            #[source]
            source: atomos_varlink::connection::Error,
        },
        /// The feed was refused: the service said why.
        #[error("the feed was refused")]
        Refused(#[from] refusal::Refusal),
        /// The service answered what is no grant.
        #[error("the feed's service answered what is no grant")]
        Answer,
        /// The ask for a frame could not be sent, or a frame not read.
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
        /// The kernel refused a read of the changes: of the group the person's
        /// service makes of its own where the home is no home dataset.
        #[error("the kernel refused a read of the changes")]
        Exchange(#[source] atomos_syscall_process::Errno),
    }
}

impl atomos_error::Sided for Error {
    /// As the person's side of the exchange sees it, the feed's service its
    /// peer. The peer's: what the service refused or did not answer, what
    /// it answered that is no grant or no frame, that it ended the feed,
    /// and that it went or stayed silent. Its own: the service not reached
    /// and the kernel's refusal of a read of its own group.
    fn side(&self) -> atomos_error::Side {
        use atomos_error::Side;
        match self {
            Self::Varlink(error) => error.side(),
            Self::Refused(refusal) => refusal.side(),
            Self::Framing(error) => Side::of_stream(error),
            Self::Answer | Self::Frame { .. } | Self::Ended => Side::Peer,
            Self::Unreachable { .. } | Self::Exchange(_) => Side::Own,
        }
    }
}
