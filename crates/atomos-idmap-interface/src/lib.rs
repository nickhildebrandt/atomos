// SPDX-License-Identifier: Apache-2.0

//! What the map service of a person's user namespaces and its client speak
//! (decisions 0298 §6 and 0325 point 7): `de.ts13.atomos.IdMap`, held once,
//! so that neither the client nor anything else links the privileged
//! program (CONTRIBUTING §5d rule 4).
//!
//! The kernel writes a map of more than the writer's own id only for a
//! writer that holds `CAP_SETUID` (`CAP_SETGID`) in the namespace's parent
//! and whose credentials are privileged over the namespace
//! (`user_namespaces(7)`; `new_idmap_permitted` and `map_write` in the
//! kernel's `kernel/user_namespace.c`). No program on an atomos image
//! carries a set-ID bit or a file capability (decision 0325), so that
//! writer is a service, `atomos-idmap`, under an account of its own with
//! those two capabilities from its unit; and the command every rootless
//! tool executes by name -- `newuidmap` and `newgidmap`, newuidmap(1)'s
//! interface: util-linux's `unshare --map-auto`, a container tool in a
//! person's terminal, the engine's sandbox laying a Debian environment --
//! is atomos's client of it, with no bit and no capability ([`client`]).
//!
//! The protocol is Varlink (decision 0136), interface
//! `de.ts13.atomos.IdMap` (`data/de.ts13.atomos.IdMap.varlink`): one call,
//! `Map`, the process its one descriptor, a pidfd, and the map's kind and
//! extents its parameters ([`request`]); answered with nothing, or with a
//! typed refusal ([`refusal`]).
//!
//! - [`request`]: the call written by the client and read by the service.
//! - [`refusal`]: why a map is refused, written as the service's reply and
//!   read from it, and the faults of an extent and of a map.
//! - [`arguments`]: newuidmap(1)'s arguments, read.
//! - [`client`]: the map asked of the service, and the client programs'
//!   one `main`.
//!
//! ```
//! use atomos_idmap_interface::{arguments, request};
//! use atomos_syscall_process::thread::Ids;
//!
//! // `unshare --map-auto` asks for the person's own id and their range.
//! let asked = arguments::read(&["4242", "0", "1000", "1", "1", "1879048192", "65536"])?;
//! assert_eq!(asked.pid, 4242);
//! assert_eq!(asked.extents.len(), 2);
//! assert_eq!(request::word(Ids::Users), "users");
//! # Ok::<(), arguments::Malformed>(())
//! ```

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::Duration;

use atomos_varlink::service::Interface;

pub mod arguments;
pub mod client;
pub mod refusal;
pub mod request;

/// The socket the service listens on, as its socket unit names it.
pub const SOCKET: &str = atomos_namespace::varlink_socket!("atomos-idmap", "IdMap");

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("IdMap"),
    include_str!(concat!(
        "../data/",
        atomos_namespace::reverse_domain!("IdMap"),
        ".varlink"
    )),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// The interface's description, as `varlinkctl introspect` shows it.
pub const DESCRIPTION: &str = DEFINITION.description();

/// The one method's name, whole.
pub const MAP: &str = atomos_namespace::reverse_domain!("IdMap", "Map");

/// The longest Varlink message either side takes: a call of the most
/// extents the kernel takes
/// ([`atomos_syscall_process::thread::MOST_EXTENTS`]), each some 70
/// bytes as JSON, and a reply, which names a refusal.
pub const LIMIT: usize = 64 * 1024;

/// How long either side waits for the other: the service for the call, the
/// client for the reply. A wait is bounded by `poll(2)`
/// ([`atomos_varlink::client::ready`]), never by the socket's timeout,
/// which a signal would turn into a failed read (CONTRIBUTING.md §5d
/// rule 38).
pub const PATIENCE: Duration = Duration::from_secs(10);

/// Why the client had no map written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The service could not be reached.
    #[error("the map service at {} cannot be reached", path.display())]
    Unreachable {
        /// Its socket.
        path: PathBuf,
        /// Why not.
        #[source]
        source: atomos_varlink::connection::Error,
    },
    /// The Varlink exchange failed: the socket, a message, or the service
    /// gone or silent.
    #[error("the Varlink exchange failed")]
    Varlink(#[source] atomos_varlink::connection::Error),
    /// The map was refused: the service said why.
    #[error("the map was refused")]
    Refused(#[from] refusal::Refusal),
    /// The service answered what is no reply of `Map`'s.
    #[error("the map service answered what is no reply of Map's")]
    Answer,
}

impl atomos_error::Sided for Error {
    /// As the client sees it, the service its peer: what the service
    /// refused as the refusal's side says it, what it answered that is no
    /// reply and its silence are the peer's; the service not reached is the
    /// client's own.
    fn side(&self) -> atomos_error::Side {
        use atomos_error::Side;
        match self {
            Self::Varlink(error) => error.side(),
            Self::Refused(refusal) => refusal.side(),
            Self::Answer => Side::Peer,
            Self::Unreachable { .. } => Side::Own,
        }
    }
}
