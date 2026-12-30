// SPDX-License-Identifier: Apache-2.0

//! A server's port: listened on so that it can be kept once its server is
//! gone -- bound and never listening, so that the kernel refuses a
//! connection there and gives the port to no other socket meanwhile -- its
//! listener shut, and listened on again from where it was kept, never free
//! in between.
//!
//! **The races this ends.** A server dropped gives its port back to the
//! kernel, which hands it to the next socket bound to port 0: another
//! test's device or server in the same process, which then answers where a
//! test asks for silence -- a scanner gone was answered by another test's,
//! with a key nobody had confirmed, in 5 of 735 runs (2026-12-26) -- and a
//! server that comes back to the port it had finds it taken. And a listener
//! closed still listens while another descriptor of its socket is open: a
//! program another thread of the test starts carries a copy of each from
//! its fork until it executes one, and a connection is taken into the
//! listener's queue meanwhile and reset later -- the harness's server away
//! was so connected to in 5 of 10 runs beside tests that start programs
//! (2026-12-26). A listener is therefore [`shut`] before it goes: then it
//! listens for none of its descriptors. A port that never had a server is
//! held by atomos-testkit's `listening::refusing`; this is the one way for a
//! port that had one.
//!
//! **How.** `SO_REUSEPORT` (socket(7)): sockets of one user that each set
//! it before their bind share a port. A [`listener`] on a port the kernel
//! picks sets it, so that a socket that sets it too binds the port beside
//! the listener while it listens ([`Kept::beside`]); the listener then
//! goes, and the kept socket, bound and never listening, holds the port, at
//! which the kernel answers a connection with a reset (`ECONNREFUSED`). A
//! listener that sets it binds the port again beside the kept socket before
//! that is let go ([`Kept::listener`]).
//!
//! **Nobody else shares the port.** The kernel shares a port by the option
//! only with a socket of the same user that set it too and names the port
//! in its bind -- never with a socket bound to port 0, nor with one of
//! another user (socket(7)) -- and only this module's sockets set it: a
//! [`Kept`], and a listener on a port the kernel picked, which nobody else
//! names. A listener told its port sets nothing, so that two servers told
//! one address are refused as they always were, and such a port is not
//! kept. The kept socket does not set `SO_REUSEADDR`: with it, a socket
//! that sets it and names the port -- the standard library's listener, or
//! a listener here told the port -- would share the port while no listener
//! holds it.
//!
//! Each socket is closed when the process executes a program
//! ([`atomos_syscall::net::socket`]): a program a parallel test starts does
//! not hold the port after the test let it go.

use std::net::{SocketAddr, TcpListener};
use std::os::fd::OwnedFd;

use atomos_syscall::net::{self, AddressFamily, SocketType, sockopt};

/// How many connections wait to be taken at most, as the standard
/// library's listener lets them.
const BACKLOG: i32 = 128;

/// A listener of TCP at `address`, with `SO_REUSEADDR` set as the standard
/// library's listener sets it, so that a connection it took and closed
/// keeps no port from the next listener there; at port 0, one the kernel
/// picks, which can be kept once the listener is gone ([`Kept::beside`]).
/// A port `address` names is the listener's alone, and not kept.
///
/// # Errors
///
/// What the kernel answered: `EADDRINUSE` where `address` is taken,
/// `EADDRNOTAVAIL` where no card has it.
pub fn listener(address: SocketAddr) -> Result<TcpListener, std::io::Error> {
    listening(address, address.port() == 0)
}

/// A listener at `address`, sharing its port with a [`Kept`] where
/// `shared`.
fn listening(address: SocketAddr, shared: bool) -> Result<TcpListener, std::io::Error> {
    let socket = net::socket(family(address), SocketType::STREAM, None)?;
    sockopt::set_socket_reuseaddr(&socket, true)?;
    sockopt::set_socket_reuseport(&socket, shared)?;
    net::bind(&socket, &address)?;
    net::listen(&socket, BACKLOG)?;
    Ok(TcpListener::from(socket))
}

/// `listener` listening no more, for any descriptor of its socket -- a copy
/// a program another thread starts carries from its fork until it executes
/// one, which a close of this one leaves listening, included -- and an
/// accept waiting on it ended (`shutdown(2)` of its reading; the accept
/// says `EINVAL`).
///
/// # Errors
///
/// What the kernel answered: `ENOTCONN` for a socket that does not listen.
pub fn shut(listener: &TcpListener) -> Result<(), std::io::Error> {
    net::shutdown(listener, net::Shutdown::Read)?;
    Ok(())
}

/// A port kept: a socket bound to it and never listening, at which the
/// kernel refuses a connection, held until this is dropped or a listener
/// takes the port again ([`Kept::listener`]).
#[derive(Debug)]
#[must_use = "the port is kept only while this is held"]
pub struct Kept {
    held: OwnedFd,
    address: SocketAddr,
}

impl Kept {
    /// The port of `address` -- where a [`listener`] listens, its port as
    /// the kernel gave it -- kept beside the listener, and held once that
    /// is gone.
    ///
    /// # Errors
    ///
    /// What the kernel answered: `EADDRINUSE` where a socket at `address`
    /// does not share its port, as a listener not of [`listener`]'s making
    /// does not.
    pub fn beside(address: SocketAddr) -> Result<Self, std::io::Error> {
        let held = net::socket(family(address), SocketType::STREAM, None)?;
        sockopt::set_socket_reuseport(&held, true)?;
        net::bind(&held, &address)?;
        Ok(Self { held, address })
    }

    /// Where it is kept.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// A listener at the port again, which can be kept again as one on a
    /// port the kernel picked ([`listener`]), the port let go of only once
    /// that listens: no other socket is given it in between.
    ///
    /// # Errors
    ///
    /// What the kernel answered, as [`listener`] says it; the port is let
    /// go of then.
    pub fn listener(self) -> Result<TcpListener, std::io::Error> {
        let listening = listening(self.address, true);
        drop(self.held);
        listening
    }
}

/// The family of sockets `address` is one of.
fn family(address: SocketAddr) -> AddressFamily {
    match address {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    }
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read as _, Write as _};
    use std::net::{SocketAddr, TcpListener, TcpStream};

    use super::{Kept, listener, shut};

    /// The loopback's addresses of both families, their ports the kernel's
    /// to pick.
    fn loopbacks() -> [SocketAddr; 2] {
        [
            "127.0.0.1:0".parse().expect("an address"),
            "[::1]:0".parse().expect("an address"),
        ]
    }

    /// A connection to `at`, `byte` sent on it and read back by whoever
    /// `listening` accepts it as.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn spoken_to(listening: &TcpListener, at: SocketAddr, byte: u8) {
        let mut client = TcpStream::connect(at).expect("connected");
        let (mut accepted, _) = TcpListener::accept(listening).expect("accepted");
        client.write_all(&[byte]).expect("written");
        let mut read = [0_u8; 1];
        accepted.read_exact(&mut read).expect("read");
        assert_eq!(read, [byte]);
    }

    /// Verifies: M0.454. Technique: state transition -- listened on, kept
    /// beside its listener, its listener gone -- on both families of the
    /// loopback. Oracle: socket(7) and tcp(7): a port bound and listened on by
    /// nobody is answered with a reset (`ECONNREFUSED`); one bound without
    /// `SO_REUSEPORT` is not shared (`EADDRINUSE`), whether the standard
    /// library's listener or a socket that is not listening.
    #[test]
    fn a_kept_port_refuses_a_connection_and_is_taken_by_no_other_socket() {
        for loopback in loopbacks() {
            let listening = listener(loopback).expect("listening");
            let at = listening.local_addr().expect("its address");
            spoken_to(&listening, at, b'a');
            let kept = Kept::beside(at).expect("kept");
            assert_eq!(kept.address(), at);
            // While it listens, the listener alone takes a connection.
            spoken_to(&listening, at, b'b');
            drop(listening);
            assert_eq!(
                TcpStream::connect(at)
                    .map(drop)
                    .map_err(|error| error.kind()),
                Err(ErrorKind::ConnectionRefused),
                "{at}"
            );
            assert_eq!(
                TcpListener::bind(at)
                    .map(drop)
                    .map_err(|error| error.kind()),
                Err(ErrorKind::AddrInUse),
                "{at}"
            );
            // Nor by a listener of this module's told the port.
            assert_eq!(
                listener(at).map(drop).map_err(|error| error.kind()),
                Err(ErrorKind::AddrInUse),
                "{at}"
            );
            drop(kept);
        }
    }

    /// Verifies: M0.454. Technique: state transition -- listened on, a
    /// connection taken and closed by the server first (its side then waits in
    /// `TIME_WAIT`), kept, listened on again, kept again. Oracle: the new
    /// listener is at the same address and takes the next connection, and once
    /// it goes the port kept again refuses. That the port is never free in
    /// between holds by construction -- `Kept::listener` binds the new listener
    /// before it lets the kept socket go -- since a gap of two statements cannot
    /// be observed deterministically.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_kept_port_is_listened_on_again_at_its_address_and_kept_again() {
        for loopback in loopbacks() {
            let listening = listener(loopback).expect("listening");
            let at = listening.local_addr().expect("its address");
            {
                let _client = TcpStream::connect(at).expect("connected");
                let (accepted, _) = TcpListener::accept(&listening).expect("accepted");
                drop(accepted);
            }
            let kept = Kept::beside(at).expect("kept");
            drop(listening);
            let again = kept.listener().expect("listening again");
            assert_eq!(again.local_addr().expect("its address"), at);
            spoken_to(&again, at, b'c');
            // And kept once more, as it was the first time.
            let kept = Kept::beside(at).expect("kept again");
            drop(again);
            assert_eq!(
                TcpStream::connect(at)
                    .map(drop)
                    .map_err(|error| error.kind()),
                Err(ErrorKind::ConnectionRefused),
                "{at}"
            );
            drop(kept);
        }
    }

    /// Verifies: M0.454. Technique: state transition -- listening, its
    /// descriptor copied as a fork copies it, an accept waiting on another
    /// copy, shut, closed. Oracle: shutdown(2) is the socket's, not a
    /// descriptor's: the waiting accept ends (`EINVAL`), and a connection is
    /// refused (`ECONNREFUSED`) while the copy is still open.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_listener_shut_takes_no_connection_while_a_copy_of_it_is_open() {
        let listening = listener("127.0.0.1:0".parse().expect("an address")).expect("listening");
        let at = listening.local_addr().expect("its address");
        let forked = listening.try_clone().expect("a copy of its descriptor");
        let waiting = listening.try_clone().expect("a copy of its descriptor");
        let (told, ended) = std::sync::mpsc::channel();
        let accepting = std::thread::spawn(move || {
            let _ = told.send(
                TcpListener::accept(&waiting)
                    .map(drop)
                    .map_err(|error| error.kind()),
            );
        });
        let kept = Kept::beside(at).expect("kept");
        shut(&listening).expect("shut");
        drop(listening);
        assert_eq!(
            ended.recv_timeout(crate::PATIENCE),
            Ok(Err(ErrorKind::InvalidInput))
        );
        accepting.join().expect("its accept ended");
        assert_eq!(
            TcpStream::connect(at)
                .map(drop)
                .map_err(|error| error.kind()),
            Err(ErrorKind::ConnectionRefused)
        );
        drop((forked, kept));
    }

    /// Verifies: M0.454. Technique: error guessing -- a socket bound and never
    /// listened on. Oracle: shutdown(2): `ENOTCONN`.
    #[test]
    fn a_socket_that_does_not_listen_is_not_shut() {
        let socket = atomos_syscall::net::socket(
            atomos_syscall::net::AddressFamily::INET,
            atomos_syscall::net::SocketType::STREAM,
            None,
        )
        .expect("a socket");
        atomos_syscall::net::bind(
            &socket,
            &"127.0.0.1:0".parse::<SocketAddr>().expect("an address"),
        )
        .expect("bound");
        assert_eq!(
            shut(&TcpListener::from(socket)).map_err(|error| error.kind()),
            Err(ErrorKind::NotConnected)
        );
    }

    /// Verifies: M0.454. Technique: error guessing -- the standard library's
    /// listener, which sets no `SO_REUSEPORT`. Oracle: socket(7): the bind
    /// beside it is refused (`EADDRINUSE`), and it keeps listening.
    #[test]
    fn a_port_whose_listener_does_not_share_it_is_not_kept() {
        let listening = TcpListener::bind("127.0.0.1:0").expect("listening");
        let at = listening.local_addr().expect("its address");
        let refused = Kept::beside(at);
        assert_eq!(
            refused.map(drop).map_err(|error| error.kind()),
            Err(ErrorKind::AddrInUse)
        );
        spoken_to(&listening, at, b'd');
    }

    /// Verifies: M0.454. Technique: error guessing -- the two binds that fail.
    /// Oracle: bind(2): `EADDRINUSE`, and `EADDRNOTAVAIL` for an address of
    /// TEST-NET-1 (RFC 5737), which no card has and which the kernel binds only
    /// where `ip_nonlocal_bind` is set, as no build machine sets it.
    #[test]
    fn a_listener_at_a_taken_address_or_one_no_card_has_says_what_the_kernel_said() {
        let taken = TcpListener::bind("127.0.0.1:0").expect("listening");
        let at = taken.local_addr().expect("its address");
        assert_eq!(
            listener(at).map(drop).map_err(|error| error.kind()),
            Err(ErrorKind::AddrInUse)
        );
        let nowhere: SocketAddr = "192.0.2.1:0".parse().expect("an address");
        assert_eq!(
            listener(nowhere).map(drop).map_err(|error| error.kind()),
            Err(ErrorKind::AddrNotAvailable)
        );
        assert_eq!(
            Kept::beside(nowhere)
                .map(drop)
                .map_err(|error| error.kind()),
            Err(ErrorKind::AddrNotAvailable)
        );
    }
}
