// SPDX-License-Identifier: Apache-2.0

//! What the synchronising process is handed as it starts, each part taken
//! ready or its failure said: the key exchange's TLS client and the
//! renewal of the revocation source it judges by, its word to stop, the kernel's routes, and the socket systemd hands it to serve the
//! time service's interface on -- held to be a listening stream socket of
//! the Unix domain, its connections taken through atomos-serving's core.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;

use atomos_cryptography::tls::NtsClient;
use atomos_error::said;
use atomos_journal::message::time::{TIME_INTERFACE_UNSERVED, TIME_SERVICE_NOT_STARTED};
use atomos_journal::{Journal, Priority};
use atomos_revocation::machine::Renewal;
use atomos_syscall::net::{AddressFamily, SocketType, sockopt};
use atomos_syscall_process::Errno;
use atomos_time_interface::server::{Product, Server as Interface};

/// What the synchronising process is handed ([`super::synchronise`]):
/// the key exchange's TLS client, the renewal of the revocation source
/// that client judges by where it judges by one, the descriptor its word
/// to stop is read from, the one the kernel's routes are announced on, and the socket
/// systemd hands it to serve the time service's interface on.
pub type Handed = (
    Result<NtsClient, atomos_cryptography::tls::Error>,
    Option<Renewal>,
    Result<OwnedFd, Errno>,
    Result<OwnedFd, Errno>,
    Result<OwnedFd, std::io::Error>,
);

/// Each part of what the synchronising process was `handed`, ready -- or,
/// where one is not, nothing, its failure said on `journal`.
pub(super) fn taken(
    (client, renewal, stop, routes, listening): Handed,
    journal: &mut dyn Journal,
) -> Option<(NtsClient, Option<Renewal>, OwnedFd, OwnedFd, Interface)> {
    let client = match client {
        Ok(client) => client,
        Err(error) => {
            journal.say(Priority::Error, &TIME_SERVICE_NOT_STARTED, said(&error));
            return None;
        }
    };
    let stop = match stop {
        Ok(stop) => stop,
        Err(error) => {
            journal.say(
                Priority::Error,
                &TIME_SERVICE_NOT_STARTED,
                format_args!("no word to stop can be waited for: {}", said(&error)),
            );
            return None;
        }
    };
    let routes = match routes {
        Ok(routes) => routes,
        Err(error) => {
            journal.say(
                Priority::Error,
                &TIME_SERVICE_NOT_STARTED,
                format_args!("no route made can be waited for: {}", said(&error)),
            );
            return None;
        }
    };
    let interface = match listening.map_err(Refused::Unhanded).and_then(listened) {
        Ok(interface) => interface,
        Err(error) => {
            journal.say(
                Priority::Error,
                &TIME_INTERFACE_UNSERVED,
                format_args!(
                    "the time service's interface is not served: {}",
                    said(&error)
                ),
            );
            return None;
        }
    };
    Some((client, renewal, stop, routes, interface))
}

/// Why the time service's interface is not served.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// systemd handed no descriptor.
    #[error("systemd handed the process no socket")]
    Unhanded(#[source] std::io::Error),
    /// What the kernel said of the descriptor handed.
    #[error("the descriptor systemd handed")]
    Socket(#[source] Errno),
    /// A descriptor that is no listening stream socket of the Unix domain.
    #[error("the descriptor systemd handed is no listening stream socket of the Unix domain")]
    Kind,
    /// The socket could not be put in the serving core's loop.
    #[error("the socket could not be served")]
    Unserved(#[source] std::io::Error),
}

/// The interface's server on `handed`, which systemd hands the process --
/// held to be a listening stream socket of the Unix domain, as the
/// interface's socket unit makes it -- its connections taken through
/// atomos-serving's core, answering that the clock is unset until the
/// first synchronisation is published.
///
/// # Errors
///
/// [`Refused`].
pub fn listened(handed: OwnedFd) -> Result<Interface, Refused> {
    let domain = sockopt::socket_domain(&handed).map_err(Refused::Socket)?;
    let kind = sockopt::socket_type(&handed).map_err(Refused::Socket)?;
    let listening = sockopt::socket_is_listening(&handed).map_err(Refused::Socket)?;
    if domain != AddressFamily::UNIX || kind != SocketType::STREAM || !listening {
        return Err(Refused::Kind);
    }
    Interface::listening(
        UnixListener::from(handed),
        Product {
            name: env!("CARGO_PKG_NAME"),
            version: atomos_version::STATED,
        },
        atomos_time_interface::Synchronisation::default(),
    )
    .map_err(Refused::Unserved)
}
