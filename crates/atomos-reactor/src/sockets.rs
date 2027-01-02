// SPDX-License-Identifier: Apache-2.0

//! The sockets of a reactor's threads: a listener each, all of one
//! `SO_REUSEPORT` group, so that the kernel shares the connections out
//! among the threads by a hash of their addresses and no thread waits on
//! another's queue; a datagram socket each, of one group as well, which
//! [`crate::steering`] may choose among.
//!
//! A thread-per-listener group is chosen over one listener watched by
//! every thread with `EPOLLEXCLUSIVE`: that wakes one waiting thread a
//! connection, but the thread then accepts from a queue every thread
//! shares, and the first to look takes what came -- the measured spread of
//! connections over threads is the hash's in the group and the waiting
//! order's with the shared queue (the httpcore study's race, case A). A
//! socket the reactor is given ([`given`]) is one such shared queue: it
//! cannot be made a group without the right to bind its address, which a
//! server given a privileged port does not hold.

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;

use atomos_syscall::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use atomos_syscall::net::{self, AddressFamily, SocketType, Waiting, sockopt};

use crate::Error;

/// `count` listening TCP sockets of one group at `address` -- its port
/// chosen by the kernel for the first where `address` names port 0, and
/// taken by the others -- each not waiting, with `backlog` connections
/// queued at most, using the congestion control `congestion` names where
/// it names one (`TCP_CONGESTION`), and holding at most `unsent` bytes
/// unsent past the segment being built (`TCP_NOTSENT_LOWAT`,
/// [`crate::Bounds::unsent`]): each connection a listener accepts takes
/// both from it. And the address they listen on.
///
/// # Errors
///
/// [`Error::Kernel`] of the socket, its options -- a congestion control
/// the kernel does not allow an unprivileged process -- its bind
/// (`EADDRINUSE` where another group holds the address) or its listen;
/// [`Error::Unaddressed`] where the kernel names the socket bound by no
/// IP address.
pub fn listeners(
    address: SocketAddr,
    count: usize,
    backlog: i32,
    congestion: Option<&str>,
    unsent: NonZeroU32,
) -> Result<(Vec<OwnedFd>, SocketAddr), Error> {
    group(address, count, SocketType::STREAM, |socket| {
        let controlled =
            congestion.map_or(Ok(()), |name| sockopt::set_tcp_congestion(socket, name));
        controlled.map_err(Error::kernel("setsockopt"))?;
        sockopt::set_tcp_notsent_lowat(socket, unsent.get())
            .map_err(Error::kernel("setsockopt"))?;
        net::listen(socket, backlog).map_err(Error::kernel("listen"))
    })
}

/// `socket`, a listening stream socket of TCP or Unix the program was
/// given, made not to wait and held once for each of `count` threads --
/// each its own descriptor of the one socket, which its thread's loop
/// waits on exclusively --, one of TCP made to hold at most `unsent` bytes
/// unsent as [`listeners`] makes its own; and its TCP address, `None` for
/// a Unix socket.
///
/// # Errors
///
/// [`Error::NotListening`] for a socket that does not listen, of another
/// type or of another family; [`Error::Kernel`] of the calls that look at
/// it, set its bound, make it not wait and copy its descriptor.
pub fn given(
    socket: OwnedFd,
    count: usize,
    unsent: NonZeroU32,
) -> Result<(Vec<OwnedFd>, Option<SocketAddr>), Error> {
    let listening = sockopt::socket_is_listening(&socket).map_err(Error::kernel("getsockopt"))?;
    let kind = sockopt::socket_type(&socket).map_err(Error::kernel("getsockopt"))?;
    let family = sockopt::socket_domain(&socket).map_err(Error::kernel("getsockopt"))?;
    if !listening || kind != SocketType::STREAM {
        return Err(Error::NotListening);
    }
    // A socket of another family names no address of TCP's.
    let address = if family == AddressFamily::UNIX {
        None
    } else {
        let name = net::getsockname(&socket).map_err(Error::kernel("getsockname"))?;
        let address = SocketAddr::try_from(name).map_err(|_| Error::NotListening)?;
        sockopt::set_tcp_notsent_lowat(&socket, unsent.get())
            .map_err(Error::kernel("setsockopt"))?;
        Some(address)
    };
    let status = fcntl_getfl(&socket).map_err(Error::kernel("fcntl"))?;
    fcntl_setfl(&socket, status | OFlags::NONBLOCK).map_err(Error::kernel("fcntl"))?;
    let mut sockets = Vec::with_capacity(count);
    for _ in 1..count {
        sockets.push(atomos_syscall::io::dup(&socket).map_err(Error::kernel("fcntl"))?);
    }
    sockets.push(socket);
    Ok((sockets, address))
}

/// `count` UDP sockets of one group at `address`, as [`listeners`] binds
/// them, each not waiting, told the ECN codepoint of what came and given
/// the datagrams a sender sent at once joined (`UDP_GRO`), where
/// `joined` says; and the address they are bound to.
///
/// # Errors
///
/// [`Error::Kernel`] of the socket, its options or its bind;
/// [`Error::Unaddressed`] where the kernel names the socket bound by no
/// IP address.
pub fn datagram_sockets(
    address: SocketAddr,
    count: usize,
    joined: bool,
) -> Result<(Vec<OwnedFd>, SocketAddr), Error> {
    group(address, count, SocketType::DGRAM, |socket| {
        match address {
            SocketAddr::V4(_) => sockopt::set_ip_recvtos(socket, true),
            SocketAddr::V6(_) => sockopt::set_ipv6_recvtclass(socket, true),
        }
        .map_err(Error::kernel("setsockopt"))?;
        if joined {
            sockopt::set_udp_gro(socket, true).map_err(Error::kernel("setsockopt"))?;
        }
        Ok(())
    })
}

/// `count` sockets of `kind`, of one `SO_REUSEPORT` group at `address`,
/// each made ready by `ready` after its bind.
fn group(
    address: SocketAddr,
    count: usize,
    kind: SocketType,
    ready: impl Fn(&OwnedFd) -> Result<(), Error>,
) -> Result<(Vec<OwnedFd>, SocketAddr), Error> {
    let family = match address {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    };
    let mut bound = address;
    let mut sockets = Vec::with_capacity(count);
    for _ in 0..count {
        let socket = net::socket_waiting(family, kind, None, Waiting::Returns)
            .map_err(Error::kernel("socket"))?;
        sockopt::set_socket_reuseport(&socket, true).map_err(Error::kernel("setsockopt"))?;
        net::bind(&socket, &bound).map_err(Error::kernel("bind"))?;
        ready(&socket)?;
        if bound.port() == 0 {
            bound = SocketAddr::try_from(
                net::getsockname(&socket).map_err(Error::kernel("getsockname"))?,
            )
            .map_err(Error::Unaddressed)?;
        }
        sockets.push(socket);
    }
    Ok((sockets, bound))
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{Ipv4Addr, SocketAddr, TcpStream};
    use std::num::NonZeroU32;

    use atomos_syscall::net::{self, Waiting, sockopt};

    use super::{datagram_sockets, listeners};

    /// The unsent bytes a test's listeners hold at most: the default's.
    const UNSENT: NonZeroU32 = crate::UNSENT;

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_group_of_listeners_shares_one_port_and_each_accepts_what_it_is_given() {
        let (sockets, address) = listeners(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            3,
            16,
            None,
            UNSENT,
        )
        .expect("listening");
        assert_eq!(sockets.len(), 3);
        assert_eq!(address.ip(), Ipv4Addr::LOCALHOST);
        let mut clients: Vec<TcpStream> = (0..12)
            .map(|_| TcpStream::connect(address).expect("connected"))
            .collect();
        let mut accepted = 0;
        for socket in &sockets {
            while let Ok((mut stream, peer)) = net::accept_from(socket, Waiting::Returns)
                .map(|(stream, peer)| (std::fs::File::from(stream), peer))
            {
                assert_eq!(
                    SocketAddr::try_from(peer).expect("an address").ip(),
                    Ipv4Addr::LOCALHOST
                );
                stream.write_all(b"x").expect("written");
                accepted += 1;
            }
        }
        assert_eq!(accepted, 12);
        for client in &mut clients {
            let mut byte = [0; 1];
            client.read_exact(&mut byte).expect("read");
        }
    }

    #[test]
    fn a_group_of_datagram_sockets_is_bound_to_one_port() {
        let (sockets, address) =
            datagram_sockets(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), 2, true).expect("bound");
        assert_eq!(sockets.len(), 2);
        assert!(address.port() > 0);
        let (v6, _) = datagram_sockets(
            SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0)),
            1,
            false,
        )
        .expect("bound");
        assert_eq!(v6.len(), 1);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_connection_takes_the_congestion_control_and_the_unsent_bound_its_listener_was_given() {
        let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        // The system's own, and another it allows an unprivileged process.
        let (plain, address) = listeners(loopback, 1, 16, None, UNSENT).expect("listening");
        let _client = TcpStream::connect(address).expect("connected");
        let (accepted, _) = net::accept_from(&plain[0], Waiting::Returns).expect("accepted");
        let default = sockopt::tcp_congestion(&accepted).expect("its congestion control");
        let allowed = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_allowed_congestion_control")
            .expect("the allowed congestion controls");
        let other = allowed
            .split_whitespace()
            .find(|name| *name != default)
            .expect("another allowed congestion control")
            .to_owned();
        let (given, address) = listeners(loopback, 2, 16, Some(&other), UNSENT).expect("listening");
        let clients: Vec<_> = (0..8)
            .map(|_| TcpStream::connect(address).expect("connected"))
            .collect();
        let mut taken = 0;
        for listener in &given {
            while let Ok((accepted, _)) = net::accept_from(listener, Waiting::Returns) {
                assert_eq!(
                    sockopt::tcp_congestion(&accepted).as_deref(),
                    Ok(other.as_str())
                );
                assert_eq!(sockopt::tcp_notsent_lowat(&accepted), Ok(UNSENT.get()));
                taken += 1;
            }
        }
        assert_eq!(taken, clients.len());
        assert!(matches!(
            listeners(loopback, 1, 16, Some("no-such-control"), UNSENT),
            Err(crate::Error::Kernel {
                call: "setsockopt",
                ..
            })
        ));
    }
}
