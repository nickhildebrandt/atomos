// SPDX-License-Identifier: Apache-2.0

//! The port of a socket a test bound, read only while the socket stays
//! bound (CONTRIBUTING.md §5d rule 37).
//!
//! **The race this ends.** A port found free -- a socket bound to port 0,
//! its port read, and the socket given up -- is free only at the moment it
//! is read: the kernel may hand it to anybody before it is used, to another
//! test's server, or to any socket bound to port 0 meanwhile, and a client
//! then asks somebody else's server (QA, 2026-12-14). The socket is given up
//! as a temporary of the statement that reads its port, dropped before its
//! port is used, or ended with a block its port leaves.
//!
//! **What the construction proves.** The standard library's way to read a
//! listener's or a datagram socket's port, `local_addr`, is refused
//! everywhere by its owner-table rows (`ci/owners.tsv`, §7a rule 17) but
//! here and in a product's own server that says why. A test reads its port
//! through a [`Port`], which keeps a duplicate of the socket's descriptor:
//! for as long as the `Port` lives the socket stays bound, wherever the
//! socket itself was moved -- into a server's thread -- or whether it was
//! dropped, and the kernel hands its port to nobody else. So a port read
//! from a socket bound to port 0 is never free while its `Port` lives, and
//! the form "found free and given up" fails at once -- the server that is
//! handed the number fails its bind with `EADDRINUSE` -- rather than racing
//! another test for it. The duplicate is closed on `exec`, as every
//! descriptor the standard library opens is, so a program the test starts
//! carries none.
//!
//! **What it does not.** A number copied out of a `Port` and used after the
//! `Port` was dropped is a port found free again: no type sees the copy --
//! `Port::of_listener(&listener)?.number()`, a `Port` that is a temporary of
//! the statement taking its number, among them. Review holds that a `Port`
//! lives, bound to a name in the test's scope, as long as its number is
//! used.
//!
//! **A listener kept listening.** The duplicate keeps a listener's socket
//! itself, not only its port: while the `Port` lives, a client's connection
//! to a listener the test dropped is queued on its backlog rather than
//! refused, and waits until its own bound. A test that is to see a server
//! gone refuse drops the server's `Port` with it, or keeps the number alone
//! where the server binds again.
//!
//! **A server of another process.** A server that binds port 0 itself and
//! says the port it got -- `openssl s_server -accept 127.0.0.1:0` and its
//! `ACCEPT` line -- is told port 0 and read: the form rule 37 prefers, as the
//! kernel picks the port at the server's own bind. A server that must be
//! told its port is started by [`crate::listening::started`] on a
//! [`crate::listening::candidate`], which binds nothing; a port that is to
//! refuse is [`crate::listening::refusing`]. None of them needs a `Port`.

use std::fmt;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::os::fd::{AsFd as _, OwnedFd};

/// The address a socket was bound to, and a duplicate of its descriptor,
/// which keeps the socket bound for as long as this lives.
pub struct Port {
    /// The address the socket was bound to, its port among it.
    address: SocketAddr,
    /// The duplicate that keeps the socket, and so its port, bound.
    held: OwnedFd,
}

impl Port {
    /// The port of a listener: its address, with the listener held bound
    /// until the `Port` is dropped.
    ///
    /// # Errors
    ///
    /// Where the kernel does not say the listener's address, or refuses a
    /// duplicate of its descriptor (the process is out of descriptors).
    pub fn of_listener(listener: &TcpListener) -> Result<Port, std::io::Error> {
        #[expect(
            clippy::disallowed_methods,
            reason = "the one read of a test's listener's port: the Port it makes holds the \
                      socket bound while it lives (CONTRIBUTING.md §5d rule 37)"
        )]
        let address = listener.local_addr()?;
        Ok(Port {
            address,
            held: listener.as_fd().try_clone_to_owned()?,
        })
    }

    /// The port of a datagram socket: its address, with the socket held
    /// bound until the `Port` is dropped.
    ///
    /// # Errors
    ///
    /// Where the kernel does not say the socket's address, or refuses a
    /// duplicate of its descriptor (the process is out of descriptors).
    pub fn of_datagrams(socket: &UdpSocket) -> Result<Port, std::io::Error> {
        #[expect(
            clippy::disallowed_methods,
            reason = "the one read of a test's datagram socket's port: the Port it makes holds \
                      the socket bound while it lives (CONTRIBUTING.md §5d rule 37)"
        )]
        let address = socket.local_addr()?;
        Ok(Port {
            address,
            held: socket.as_fd().try_clone_to_owned()?,
        })
    }

    /// The address the socket was bound to.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The port's number.
    #[must_use]
    pub fn number(&self) -> u16 {
        self.address.port()
    }
}

impl fmt::Display for Port {
    /// The port's number.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.number())
    }
}

impl fmt::Debug for Port {
    /// The address, and the duplicate that holds it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Port")
            .field("address", &self.address)
            .field("held", &self.held)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::{Ipv4Addr, TcpListener, UdpSocket};

    use super::Port;

    /// Verifies: REQ-CI-644. Technique: state-transition. Oracle: observation.
    ///
    /// A listener bound to port 0, its `Port` made, the listener dropped,
    /// against the kernel's bind(2) contract, `EADDRINUSE` for an address a
    /// socket is bound to: the port the `Port` says is the listener's, and
    /// while the `Port` lives a second bind of it fails though the listener
    /// is gone.
    #[test]
    fn a_listeners_port_stays_bound_while_its_port_lives() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port of the loopback");
        let port = Port::of_listener(&listener).expect("its port");
        assert_eq!(port.address().ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(port.number(), 0, "{port:?}");
        assert_eq!(port.to_string(), port.number().to_string());
        let debugged = format!("{port:?}");
        assert!(
            debugged.starts_with(&format!("Port {{ address: {}, held: ", port.address())),
            "{debugged}"
        );
        drop(listener);
        let again = TcpListener::bind(port.address()).map(drop);
        assert_eq!(
            again.map_err(|error| error.kind()),
            Err(ErrorKind::AddrInUse),
            "{port:?}"
        );
    }

    /// Verifies: REQ-CI-644. Technique: state-transition. Oracle: observation.
    ///
    /// A datagram socket bound to port 0, its `Port` made, the socket
    /// dropped, against the kernel's bind(2) contract: the port stays the
    /// `Port`'s, `EADDRINUSE` to a second bind, while the `Port` lives. That
    /// it is let go with the `Port` is not asked: a fork another test thread
    /// made carries a copy of every descriptor until it executes (§5d rule
    /// 36), so a port let go is free again only once each such copy is gone,
    /// which no test of this process can wait for.
    #[test]
    fn a_datagram_sockets_port_stays_bound_while_its_port_lives() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port of the loopback");
        let port = Port::of_datagrams(&socket).expect("its port");
        assert_eq!(port.address().ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(port.number(), 0, "{port:?}");
        let address = port.address();
        drop(socket);
        let again = UdpSocket::bind(address).map(drop);
        assert_eq!(
            again.map_err(|error| error.kind()),
            Err(ErrorKind::AddrInUse),
            "{port:?}"
        );
    }
}
