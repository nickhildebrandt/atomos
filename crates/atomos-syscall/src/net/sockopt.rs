// SPDX-License-Identifier: Apache-2.0
//
// The options follow rustix 1.1.6's `net::sockopt` by Dan Gohman and the
// rustix contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! A socket's options, socket(7), ip(7) and ipv6(7): each read or set by a
//! function of its own, with its value's own type.

use std::net::Ipv4Addr;
use std::os::fd::{AsFd, OwnedFd};
use std::time::Duration;

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

use super::{AddressFamily, SocketType};
use crate::process::{Gid, Uid};
use crate::raw;

/// Which of a socket's two timeouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Timeout {
    /// `SO_RCVTIMEO`: how long a receive, or an accept, waits.
    Recv,
    /// `SO_SNDTIMEO`: how long a send waits.
    Send,
}

impl Timeout {
    /// The option's name.
    const fn raw(self) -> i32 {
        match self {
            Self::Recv => libc::SO_RCVTIMEO,
            Self::Send => libc::SO_SNDTIMEO,
        }
    }
}

/// The process at the other end of a Unix socket, as it was when it
/// connected (`SO_PEERCRED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UCred {
    /// Its ID, where it is in the reader's PID namespace; `None` where it
    /// is not -- a process in a container, or every one once the reader
    /// runs in a namespace of its own (`PrivatePIDs=`) --, which the kernel
    /// says as process nought.
    pub pid: Option<Pid>,
    /// Its effective user.
    pub uid: Uid,
    /// Its effective group.
    pub gid: Gid,
}

/// A boolean option's value.
fn flag(set: bool) -> libc::c_int {
    libc::c_int::from(set)
}

/// `setsockopt(SO_RCVTIMEO or SO_SNDTIMEO)`: how long a receive or a send
/// waits; `None` for as long as it takes. A timeout is rounded up to the
/// microseconds the kernel is told it in, so that one shorter than a
/// microsecond is a microsecond -- never the zero the kernel reads as no
/// bound at all -- as the standard library's `set_read_timeout` rounds it.
///
/// # Errors
///
/// [`Errno::INVAL`] for a timeout of zero, which bounds nothing, or one of
/// more seconds than a `time_t` holds; what the kernel answered.
pub fn set_socket_timeout(
    socket: impl AsFd,
    which: Timeout,
    timeout: Option<Duration>,
) -> Result<(), Errno> {
    let value = match timeout {
        None => libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
        Some(timeout) if timeout.is_zero() => return Err(Errno::INVAL),
        Some(timeout) => {
            let micros = timeout.subsec_nanos().div_ceil(1000);
            let (seconds, micros) = if micros == 1_000_000 {
                (timeout.as_secs().checked_add(1).ok_or(Errno::INVAL)?, 0)
            } else {
                (timeout.as_secs(), micros)
            };
            libc::timeval {
                tv_sec: i64::try_from(seconds).map_err(|_| Errno::INVAL)?,
                tv_usec: i64::from(micros),
            }
        }
    };
    raw::net::setsockopt(socket.as_fd(), libc::SOL_SOCKET, which.raw(), &value)
}

/// `getsockopt(SO_RCVTIMEO or SO_SNDTIMEO)`: how long a receive or a send
/// waits, as the kernel keeps it -- in its ticks, rounded up; `None` for as
/// long as it takes.
///
/// # Errors
///
/// What the kernel answered; [`Errno::INVAL`] for a time below zero,
/// which the kernel never keeps.
pub fn socket_timeout(socket: impl AsFd, which: Timeout) -> Result<Option<Duration>, Errno> {
    let value: libc::timeval = raw::net::getsockopt(socket.as_fd(), libc::SOL_SOCKET, which.raw())?;
    let seconds = u64::try_from(value.tv_sec).map_err(|_| Errno::INVAL)?;
    let micros = u64::try_from(value.tv_usec).map_err(|_| Errno::INVAL)?;
    let timeout = Duration::from_secs(seconds) + Duration::from_micros(micros);
    Ok((!timeout.is_zero()).then_some(timeout))
}

/// `setsockopt(SO_LINGER)`: how long a close waits for what is unsent;
/// `Some(ZERO)` resets the connection at once, `None` closes as usual.
///
/// # Errors
///
/// What the kernel answered.
pub fn set_socket_linger(socket: impl AsFd, linger: Option<Duration>) -> Result<(), Errno> {
    let value = libc::linger {
        l_onoff: flag(linger.is_some()),
        l_linger: linger
            .map_or(Ok(0), |linger| i32::try_from(linger.as_secs()))
            .map_err(|_| Errno::INVAL)?,
    };
    raw::net::setsockopt(socket.as_fd(), libc::SOL_SOCKET, libc::SO_LINGER, &value)
}

/// `setsockopt(SO_REUSEADDR)`: whether an address is bound again while a
/// connection of it lingers.
///
/// # Errors
///
/// What the kernel answered.
pub fn set_socket_reuseaddr(socket: impl AsFd, reuse: bool) -> Result<(), Errno> {
    raw::net::setsockopt(
        socket.as_fd(),
        libc::SOL_SOCKET,
        libc::SO_REUSEADDR,
        &flag(reuse),
    )
}

/// `setsockopt(SO_RCVBUF)`: the most the socket's receive queue holds,
/// asked: the kernel keeps twice it, room for its own bookkeeping, held to
/// `net.core.rmem_max` for a process without `CAP_NET_ADMIN`.
///
/// # Errors
///
/// [`Errno::INVAL`] for more than an `int` holds; what the kernel answered.
pub fn set_socket_recv_buffer_size(socket: impl AsFd, size: usize) -> Result<(), Errno> {
    let size = libc::c_int::try_from(size).map_err(|_| Errno::INVAL)?;
    raw::net::setsockopt(socket.as_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, &size)
}

/// `setsockopt(SO_SNDBUF)`: the most the socket's sent records not yet read
/// hold, asked: the kernel keeps twice it, no less than its least
/// (`SOCK_MIN_SNDBUF`), held to `net.core.wmem_max` for a process without
/// `CAP_NET_ADMIN`.
///
/// # Errors
///
/// [`Errno::INVAL`] for more than an `int` holds; what the kernel answered.
pub fn set_socket_send_buffer_size(socket: impl AsFd, size: usize) -> Result<(), Errno> {
    let size = libc::c_int::try_from(size).map_err(|_| Errno::INVAL)?;
    raw::net::setsockopt(socket.as_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF, &size)
}

/// `setsockopt(SO_REUSEPORT)`: whether sockets of one user share a port.
///
/// # Errors
///
/// What the kernel answered.
pub fn set_socket_reuseport(socket: impl AsFd, reuse: bool) -> Result<(), Errno> {
    raw::net::setsockopt(
        socket.as_fd(),
        libc::SOL_SOCKET,
        libc::SO_REUSEPORT,
        &flag(reuse),
    )
}

/// `setsockopt(SO_BINDTODEVICE)`: the one network card a socket hears and
/// sends by, by its name -- what arrives by another is not delivered to it,
/// and what it sends leaves by this one whatever the routes say (socket(7)).
/// An empty name unbinds it. Since Linux 5.7 a socket not yet bound to a
/// card is bound without a privilege; binding it again asks for
/// `CAP_NET_RAW`.
///
/// # Errors
///
/// [`Errno::INVAL`] for a name of [`libc::IFNAMSIZ`] bytes or more, or with
/// a NUL in it, which no card is called; what the kernel answered:
/// `ENODEV` for no card of that name, `EPERM` for a socket bound to a card
/// already, by a process without `CAP_NET_RAW`.
pub fn set_socket_bind_device(socket: impl AsFd, name: &str) -> Result<(), Errno> {
    if name.len() >= libc::IFNAMSIZ || name.as_bytes().contains(&0) {
        return Err(Errno::INVAL);
    }
    let mut value: [libc::c_char; libc::IFNAMSIZ] = [0; libc::IFNAMSIZ];
    for (slot, byte) in value.iter_mut().zip(name.bytes()) {
        *slot = libc::c_char::from_ne_bytes([byte]);
    }
    raw::net::setsockopt(
        socket.as_fd(),
        libc::SOL_SOCKET,
        libc::SO_BINDTODEVICE,
        &value,
    )
}

/// `getsockopt(SO_BINDTODEVICE)`: the name of the network card a socket is
/// bound to, empty for none.
///
/// # Errors
///
/// What the kernel answered.
pub fn socket_bind_device(socket: impl AsFd) -> Result<String, Errno> {
    let value: [libc::c_char; libc::IFNAMSIZ] =
        raw::net::getsockopt(socket.as_fd(), libc::SOL_SOCKET, libc::SO_BINDTODEVICE)?;
    let bytes: Vec<u8> = value
        .iter()
        .map(|byte| byte.to_ne_bytes()[0])
        .take_while(|byte| *byte != 0)
        .collect();
    String::from_utf8(bytes).map_err(|_| Errno::INVAL)
}

/// `setsockopt(IPV6_V6ONLY)`: whether an IPv6 socket takes IPv6 alone,
/// not IPv4 mapped into it.
///
/// # Errors
///
/// What the kernel answered.
pub fn set_ipv6_v6only(socket: impl AsFd, only: bool) -> Result<(), Errno> {
    raw::net::setsockopt(
        socket.as_fd(),
        libc::IPPROTO_IPV6,
        libc::IPV6_V6ONLY,
        &flag(only),
    )
}

/// `setsockopt(IP_MULTICAST_IF)`: the network card an IPv4 socket's
/// multicast leaves by, by its index -- nought for the one the routes pick
/// -- and the address it is sent from where the socket is bound to none
/// of its own: `source`, or with [`Ipv4Addr::UNSPECIFIED`] the one the
/// kernel picks for the card, which is never one of host scope, the
/// loopback's (ip(7), a `struct ip_mreqn`).
///
/// # Errors
///
/// [`Errno::INVAL`] for an index no `int` holds; what the kernel answered:
/// `EADDRNOTAVAIL` for no card of that index.
pub fn set_ip_multicast_if(socket: impl AsFd, index: u32, source: Ipv4Addr) -> Result<(), Errno> {
    let request = libc::ip_mreqn {
        imr_multiaddr: libc::in_addr { s_addr: 0 },
        imr_address: libc::in_addr {
            s_addr: u32::from(source).to_be(),
        },
        imr_ifindex: libc::c_int::try_from(index).map_err(|_| Errno::INVAL)?,
    };
    raw::net::setsockopt(
        socket.as_fd(),
        libc::IPPROTO_IP,
        libc::IP_MULTICAST_IF,
        &request,
    )
}

/// `setsockopt(IP_MULTICAST_TTL)`: the time to live of an IPv4 socket's
/// multicast, how many routers it may pass less one.
///
/// # Errors
///
/// [`Errno::INVAL`] for more than 255.
pub fn set_ip_multicast_ttl(socket: impl AsFd, ttl: u32) -> Result<(), Errno> {
    let ttl = libc::c_int::try_from(ttl).map_err(|_| Errno::INVAL)?;
    raw::net::setsockopt(
        socket.as_fd(),
        libc::IPPROTO_IP,
        libc::IP_MULTICAST_TTL,
        &ttl,
    )
}

/// `getsockopt(IP_MULTICAST_TTL)`: the time to live of an IPv4 socket's
/// multicast.
///
/// # Errors
///
/// What the kernel answered.
pub fn ip_multicast_ttl(socket: impl AsFd) -> Result<u32, Errno> {
    let ttl: libc::c_int =
        raw::net::getsockopt(socket.as_fd(), libc::IPPROTO_IP, libc::IP_MULTICAST_TTL)?;
    u32::try_from(ttl).map_err(|_| Errno::INVAL)
}

/// `setsockopt(IPV6_MULTICAST_IF)`: the network card an IPv6 socket's
/// multicast leaves by, by its index; nought for the one the routes pick.
///
/// # Errors
///
/// [`Errno::INVAL`] for an index no `int` holds; what the kernel answered:
/// [`Errno::NODEV`] for no card of that index.
pub fn set_ipv6_multicast_if(socket: impl AsFd, index: u32) -> Result<(), Errno> {
    let index = libc::c_int::try_from(index).map_err(|_| Errno::INVAL)?;
    raw::net::setsockopt(
        socket.as_fd(),
        libc::IPPROTO_IPV6,
        libc::IPV6_MULTICAST_IF,
        &index,
    )
}

/// `getsockopt(IPV6_MULTICAST_IF)`: the index of the network card an IPv6
/// socket's multicast leaves by; nought for the one the routes pick.
///
/// # Errors
///
/// What the kernel answered.
pub fn ipv6_multicast_if(socket: impl AsFd) -> Result<u32, Errno> {
    let index: libc::c_int =
        raw::net::getsockopt(socket.as_fd(), libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_IF)?;
    u32::try_from(index).map_err(|_| Errno::INVAL)
}

/// `setsockopt(IPV6_MULTICAST_HOPS)`: the hop limit of an IPv6 socket's
/// multicast.
///
/// # Errors
///
/// [`Errno::INVAL`] for more than 255.
pub fn set_ipv6_multicast_hops(socket: impl AsFd, hops: u32) -> Result<(), Errno> {
    let hops = libc::c_int::try_from(hops).map_err(|_| Errno::INVAL)?;
    raw::net::setsockopt(
        socket.as_fd(),
        libc::IPPROTO_IPV6,
        libc::IPV6_MULTICAST_HOPS,
        &hops,
    )
}

/// `getsockopt(IPV6_MULTICAST_HOPS)`: the hop limit of an IPv6 socket's
/// multicast.
///
/// # Errors
///
/// What the kernel answered.
pub fn ipv6_multicast_hops(socket: impl AsFd) -> Result<u32, Errno> {
    let hops: libc::c_int = raw::net::getsockopt(
        socket.as_fd(),
        libc::IPPROTO_IPV6,
        libc::IPV6_MULTICAST_HOPS,
    )?;
    u32::try_from(hops).map_err(|_| Errno::INVAL)
}

/// `getsockopt(SO_DOMAIN)`: the socket's address family.
///
/// # Errors
///
/// What the kernel answered.
pub fn socket_domain(socket: impl AsFd) -> Result<AddressFamily, Errno> {
    let family: libc::c_int =
        raw::net::getsockopt(socket.as_fd(), libc::SOL_SOCKET, libc::SO_DOMAIN)?;
    u16::try_from(family)
        .map(AddressFamily::from_raw)
        .map_err(|_| Errno::INVAL)
}

/// `getsockopt(SO_TYPE)`: the socket's type.
///
/// # Errors
///
/// What the kernel answered: `ENOTSOCK` for a descriptor of no socket.
pub fn socket_type(socket: impl AsFd) -> Result<SocketType, Errno> {
    let kind: libc::c_int = raw::net::getsockopt(socket.as_fd(), libc::SOL_SOCKET, libc::SO_TYPE)?;
    Ok(SocketType::from_raw(kind))
}

/// `getsockopt(SO_ACCEPTCONN)`: whether the socket listens for
/// connections -- `listen(2)` was called on it.
///
/// # Errors
///
/// What the kernel answered: `ENOTSOCK` for a descriptor of no socket.
pub fn socket_is_listening(socket: impl AsFd) -> Result<bool, Errno> {
    let listening: libc::c_int =
        raw::net::getsockopt(socket.as_fd(), libc::SOL_SOCKET, libc::SO_ACCEPTCONN)?;
    Ok(listening != 0)
}

/// `setsockopt(SO_PASSCRED)`: whether each message received comes with who
/// sent it, as [`super::Received::credentials`].
///
/// # Errors
///
/// What the kernel answered.
pub fn set_socket_passcred(socket: impl AsFd, pass: bool) -> Result<(), Errno> {
    raw::net::setsockopt(
        socket.as_fd(),
        libc::SOL_SOCKET,
        libc::SO_PASSCRED,
        &flag(pass),
    )
}

/// One instruction of a classic BPF program, `struct sock_filter`
/// (`linux/filter.h`): what a socket's filter runs on each message before
/// the kernel queues it ([`attach_socket_filter`]). The instructions a
/// program is made of are its constructors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketFilter {
    code: u16,
    jump_true: u8,
    jump_false: u8,
    value: u32,
}

/// `BPF_LD | BPF_W | BPF_ABS`.
const LOAD_WORD: u16 = 0x20;

/// `BPF_JMP | BPF_JEQ | BPF_K`.
const JUMP_IF_EQUAL: u16 = 0x15;

/// `BPF_RET | BPF_K`.
const RETURN: u16 = 0x06;

impl SocketFilter {
    /// Loads the 32 bits at `offset` of the message, read in network
    /// order, into the accumulator.
    #[must_use]
    pub const fn load_word(offset: u32) -> Self {
        Self {
            code: LOAD_WORD,
            jump_true: 0,
            jump_false: 0,
            value: offset,
        }
    }

    /// Goes on `if_equal` instructions further where the accumulator is
    /// `value`, `otherwise` further where it is not.
    #[must_use]
    pub const fn jump_if_equal(value: u32, if_equal: u8, otherwise: u8) -> Self {
        Self {
            code: JUMP_IF_EQUAL,
            jump_true: if_equal,
            jump_false: otherwise,
            value,
        }
    }

    /// Ends the program, keeping `length` bytes of the message: nought
    /// drops it, `u32::MAX` keeps it whole.
    #[must_use]
    pub const fn keep(length: u32) -> Self {
        Self {
            code: RETURN,
            jump_true: 0,
            jump_false: 0,
            value: length,
        }
    }
}

/// `setsockopt(SO_ATTACH_FILTER)`: `program` run by the kernel on every
/// message for the socket before it is queued -- one it drops never wakes
/// the reader. The kernel checks the program and copies it.
///
/// # Errors
///
/// [`Errno::INVAL`] for a program of more instructions than its count's 16
/// bits hold, before the call; what the kernel answered -- [`Errno::INVAL`]
/// for a program it does not take.
pub fn attach_socket_filter(socket: impl AsFd, program: &[SocketFilter]) -> Result<(), Errno> {
    let instructions: Vec<libc::sock_filter> = program
        .iter()
        .map(|instruction| libc::sock_filter {
            code: instruction.code,
            jt: instruction.jump_true,
            jf: instruction.jump_false,
            k: instruction.value,
        })
        .collect();
    raw::net::attach_filter(socket.as_fd(), &instructions)
}

/// `getsockopt(SO_PEERCRED)`: the process at the other end of a Unix
/// socket.
///
/// # Errors
///
/// [`Errno::INVAL`] for a socket with no peer; what the kernel answered.
pub fn socket_peercred(socket: impl AsFd) -> Result<UCred, Errno> {
    let peer: libc::ucred =
        raw::net::getsockopt(socket.as_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED)?;
    credentials(peer)
}

/// `getsockopt(SO_PEERGROUPS)`: the supplementary groups of the process at
/// the other end of a Unix socket, as they were when it connected -- what
/// a bus says a peer's `UnixGroupIDs` are.
///
/// # Errors
///
/// [`Errno::NODATA`] for a socket with no peer; what the kernel answered.
pub fn socket_peergroups(socket: impl AsFd) -> Result<Vec<Gid>, Errno> {
    // Most processes have few groups: a first guess, and the kernel's count
    // where it is short.
    peergroups(socket, 16)
}

/// The peer's groups, room for `guess` of them made first. The groups are
/// the peer's at its connect, so the kernel's count holds for the second
/// call.
fn peergroups(socket: impl AsFd, guess: usize) -> Result<Vec<Gid>, Errno> {
    let mut groups: Vec<libc::gid_t> = vec![0; guess];
    loop {
        let (answered, count) = raw::net::getsockopt_groups(
            socket.as_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERGROUPS,
            &mut groups,
        );
        match answered {
            Ok(()) => {
                groups.truncate(count.min(groups.len()));
                return Ok(groups.into_iter().map(Gid::from_raw).collect());
            }
            Err(Errno::RANGE) if count > groups.len() => groups.resize(count, 0),
            Err(errno) => return Err(errno),
        }
    }
}

/// What `SO_PEERCRED` answered, read: a socket with no peer the kernel says
/// as user and group -1 (`cred_to_ucred`), which no process holds -- one
/// whose user the reader's user namespace does not map is said as the
/// overflow user instead.
pub(super) fn credentials(peer: libc::ucred) -> Result<UCred, Errno> {
    if peer.uid == u32::MAX {
        return Err(Errno::INVAL);
    }
    Ok(UCred {
        pid: Pid::from_raw(peer.pid),
        uid: Uid::from_raw(peer.uid),
        gid: Gid::from_raw(peer.gid),
    })
}

/// `getsockopt(SO_PEERPIDFD)`: a pidfd of the process at the other end of a
/// Unix socket, as it was when it connected (Linux 6.5): it names that
/// process for as long as it is open, whatever reuses its ID, where
/// [`socket_peercred`]'s ID names whoever has the number now.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NODATA`] for a socket with no peer;
/// [`Errno::SRCH`] or [`Errno::INVAL`] where the peer's process is gone.
pub fn socket_peerpidfd(socket: impl AsFd) -> Result<OwnedFd, Errno> {
    raw::net::getsockopt_descriptor(socket.as_fd(), libc::SOL_SOCKET, libc::SO_PEERPIDFD)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4, SocketAddrV6, UdpSocket};
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use atomos_syscall_process::Errno;

    use super::Timeout;
    use crate::event::{PollFd, PollFlags};
    use crate::net::{AddressFamily, RecvFlags, SocketType};
    use crate::time::Timespec;

    #[test]
    fn a_receive_queue_is_kept_at_twice_what_is_asked() {
        let socket =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("a socket");
        super::set_socket_recv_buffer_size(&socket, 4096).expect("set");
        let kept: libc::c_int = crate::raw::net::getsockopt(
            std::os::fd::AsFd::as_fd(&socket),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
        )
        .expect("read back");
        assert_eq!(kept, 8192);
        assert_eq!(
            super::set_socket_recv_buffer_size(&socket, usize::MAX),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn a_send_buffer_is_kept_at_twice_what_is_asked_and_never_below_the_least() {
        let socket =
            crate::net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a socket");
        let kept = |socket: &std::os::fd::OwnedFd| -> libc::c_int {
            crate::raw::net::getsockopt(
                std::os::fd::AsFd::as_fd(socket),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
            )
            .expect("read back")
        };
        super::set_socket_send_buffer_size(&socket, 4096).expect("set");
        assert_eq!(kept(&socket), 8192);
        // One byte asked is the least the kernel keeps, some kilobytes.
        super::set_socket_send_buffer_size(&socket, 1).expect("set");
        let least = kept(&socket);
        assert!((2048..8192).contains(&least), "{least}");
        assert_eq!(
            super::set_socket_send_buffer_size(&socket, usize::MAX),
            Err(Errno::INVAL)
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the call itself, held by its own tests: a timeout set and read back, cleared, refused and rounded, and a receive that ends in it (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_timeout_is_set_and_read_back_as_the_kernel_keeps_it() {
        // The kernel keeps a timeout in its ticks (`HZ`), so one of whole
        // hundredths of a second, which every `HZ` divides, comes back as it
        // was set.
        let socket =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        assert_eq!(super::socket_timeout(&socket, Timeout::Recv), Ok(None));
        super::set_socket_timeout(&socket, Timeout::Recv, Some(Duration::from_millis(1500)))
            .expect("set");
        super::set_socket_timeout(&socket, Timeout::Send, Some(Duration::from_secs(3)))
            .expect("set");
        assert_eq!(
            super::socket_timeout(&socket, Timeout::Recv),
            Ok(Some(Duration::from_millis(1500)))
        );
        assert_eq!(
            super::socket_timeout(&socket, Timeout::Send),
            Ok(Some(Duration::from_secs(3)))
        );
        super::set_socket_timeout(&socket, Timeout::Recv, None).expect("cleared");
        assert_eq!(super::socket_timeout(&socket, Timeout::Recv), Ok(None));
        assert_eq!(
            super::set_socket_timeout(&socket, Timeout::Recv, Some(Duration::MAX)),
            Err(Errno::INVAL)
        );
        assert_eq!(
            super::set_socket_timeout(&socket, Timeout::Recv, Some(Duration::from_secs(u64::MAX))),
            Err(Errno::INVAL)
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the call itself, held by its own tests: a timeout set and read back, cleared, refused and rounded, and a receive that ends in it (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_timeout_is_rounded_up_and_never_to_no_bound() {
        let socket =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        // Zero bounds nothing: refused, rather than taken for no bound.
        assert_eq!(
            super::set_socket_timeout(&socket, Timeout::Recv, Some(Duration::ZERO)),
            Err(Errno::INVAL)
        );
        // Less than a microsecond is a microsecond, which the kernel keeps
        // as its one tick: a bound, not none.
        super::set_socket_timeout(&socket, Timeout::Recv, Some(Duration::from_nanos(1)))
            .expect("set");
        let kept = super::socket_timeout(&socket, Timeout::Recv).expect("read");
        assert!(kept.is_some_and(|kept| !kept.is_zero()), "{kept:?}");
        // A fraction just short of a second rounds up into the second.
        super::set_socket_timeout(&socket, Timeout::Send, Some(Duration::new(1, 999_999_999)))
            .expect("set");
        assert_eq!(
            super::socket_timeout(&socket, Timeout::Send),
            Ok(Some(Duration::from_secs(2)))
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the call itself, held by its own tests: a timeout set and read back, cleared, refused and rounded, and a receive that ends in it (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_receive_waits_no_longer_than_its_timeout() {
        let socket =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        crate::net::bind(&socket, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bound");
        super::set_socket_timeout(&socket, Timeout::Recv, Some(Duration::from_millis(20)))
            .expect("set");
        let mut buffer = [0_u8; 1];
        // A receive with a timeout that a signal ends first answers `EINTR`,
        // which the kernel never restarts (signal(7)); a test's process is
        // sent one by a sibling test's spawn of a program that is not there
        // (epoll's `whole_waits`), and the receive is then made again.
        assert_eq!(
            crate::io::retry_on_intr(|| crate::net::recv(
                &socket,
                &mut buffer,
                crate::net::RecvFlags::empty()
            )),
            Err(Errno::AGAIN)
        );
    }

    #[test]
    fn the_boolean_options_and_linger_are_taken() {
        let socket =
            crate::net::socket(AddressFamily::INET6, SocketType::STREAM, None).expect("made");
        super::set_ipv6_v6only(&socket, true).expect("set");
        super::set_socket_reuseaddr(&socket, true).expect("set");
        super::set_socket_reuseport(&socket, false).expect("set");
        super::set_socket_linger(&socket, Some(Duration::ZERO)).expect("set");
        super::set_socket_linger(&socket, None).expect("set");
        assert_eq!(
            super::set_socket_linger(&socket, Some(Duration::MAX)),
            Err(Errno::INVAL)
        );
        // IPv6 only: an IPv4 address mapped into IPv6 is refused at the
        // bind (`EINVAL`), and taken where the option is off -- each bound
        // to port 0, whichever the kernel finds free. A port an IPv6-only
        // socket was given is not free for IPv4: the kernel gives it with
        // no look at the IPv4 sockets on it, and any other process's socket
        // bound to port 0 on 127.0.0.1 -- a test's server -- may hold it;
        // an IPv4 bind of it failed so (`EADDRINUSE`) in a gate, and in 115
        // of 200 runs beside 8000 such sockets (measurement 0123).
        let mapped = SocketAddrV6::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped(), 0, 0, 0);
        assert_eq!(crate::net::bind(&socket, &mapped), Err(Errno::INVAL));
        let both =
            crate::net::socket(AddressFamily::INET6, SocketType::STREAM, None).expect("made");
        super::set_ipv6_v6only(&both, false).expect("set");
        assert_eq!(crate::net::bind(&both, &mapped), Ok(()));
        let four = crate::net::socket(AddressFamily::INET, SocketType::STREAM, None).expect("made");
        // An IPv4 socket has no IPv6 option.
        assert_eq!(
            super::set_ipv6_v6only(&four, true),
            Err(Errno::from_raw_os_error(libc::ENOPROTOOPT))
        );
        assert_eq!(super::socket_domain(&socket), Ok(AddressFamily::INET6));
    }

    #[test]
    fn a_unix_socket_s_peer_is_this_process() {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let peer = super::socket_peercred(&ours).expect("its peer");
        assert_eq!(
            peer.pid
                .map(|pid| pid.as_raw_nonzero().get().cast_unsigned()),
            Some(std::process::id())
        );
        assert_eq!(peer.uid, crate::process::geteuid());
        assert_eq!(peer.gid, crate::process::getegid());
        drop(theirs);
        // A socket never connected has no peer: the kernel says user -1,
        // which no process is.
        let lone = crate::net::socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("made");
        assert_eq!(super::socket_peercred(&lone).map(drop), Err(Errno::INVAL));
        let datagrams =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        assert_eq!(
            super::socket_peercred(&datagrams).map(drop),
            Err(Errno::INVAL)
        );
        let pipe = std::io::pipe().expect("a pipe").0;
        assert_eq!(
            super::socket_peercred(&pipe).map(drop),
            Err(Errno::from_raw_os_error(libc::ENOTSOCK))
        );
    }

    #[test]
    fn a_peer_s_pidfd_names_the_process_that_connected() {
        use std::os::fd::AsRawFd as _;
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let pidfd = super::socket_peerpidfd(&ours).expect("a pidfd");
        let information =
            std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))
                .expect("its information");
        assert!(
            information
                .lines()
                .any(|line| line == format!("Pid:\t{}", std::process::id())),
            "{information}"
        );
        drop(theirs);
    }

    #[test]
    fn a_peer_s_groups_are_those_of_the_process_that_connected() {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let mut groups: Vec<u32> = super::socket_peergroups(&ours)
            .expect("its groups")
            .into_iter()
            .map(crate::process::Gid::as_raw)
            .collect();
        groups.sort_unstable();
        let status = std::fs::read_to_string("/proc/self/status").expect("its status");
        let mut own: Vec<u32> = status
            .lines()
            .find_map(|line| line.strip_prefix("Groups:"))
            .expect("a Groups line")
            .split_whitespace()
            .map(|group| group.parse().expect("a number"))
            .collect();
        own.sort_unstable();
        assert_eq!(groups, own);
        // Room for none made first: the kernel's count, and the groups.
        let mut again: Vec<u32> = super::peergroups(&ours, 0)
            .expect("its groups")
            .into_iter()
            .map(crate::process::Gid::as_raw)
            .collect();
        again.sort_unstable();
        assert_eq!(again, own);
        drop(theirs);
    }

    #[test]
    fn a_short_buffer_is_told_how_many_groups_there_are() {
        // SC-3: the kernel writes no more than it is told, and says how
        // many there are where they do not fit.
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        let all = super::socket_peergroups(&ours).expect("its groups");
        let mut none: [libc::gid_t; 0] = [];
        let (answered, count) = crate::raw::net::getsockopt_groups(
            std::os::fd::AsFd::as_fd(&ours),
            libc::SOL_SOCKET,
            libc::SO_PEERGROUPS,
            &mut none,
        );
        if all.is_empty() {
            assert_eq!((answered, count), (Ok(()), 0));
        } else {
            assert_eq!((answered, count), (Err(Errno::RANGE), all.len()));
        }
        let socket =
            crate::net::socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("a socket");
        assert_eq!(super::socket_peergroups(&socket), Err(Errno::NODATA));
    }

    #[test]
    fn a_filter_drops_what_it_does_not_keep_before_the_reader_wakes() {
        use super::SocketFilter;
        use crate::net::{RecvFlags, SocketAddrUnix};
        let directory = tempfile::tempdir().expect("a directory");
        let path = SocketAddrUnix::new(directory.path().join("socket")).expect("short");
        let reader =
            crate::net::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("a socket");
        crate::net::bind(&reader, &path).expect("bound");
        super::set_socket_passcred(&reader, true).expect("credentials asked for");
        // Kept: a message whose first four bytes are "keep"; dropped: any
        // other.
        let program = [
            SocketFilter::load_word(0),
            SocketFilter::jump_if_equal(u32::from_be_bytes(*b"keep"), 0, 1),
            SocketFilter::keep(u32::MAX),
            SocketFilter::keep(0),
        ];
        super::attach_socket_filter(&reader, &program).expect("attached");
        let writer =
            crate::net::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("a socket");
        let mut buffer = [0_u8; 64];
        // The kernel drops it silently for a Unix sender, and nothing waits.
        for _ in 0..3 {
            crate::net::sendto(&writer, b"drop me", &path).expect("sent");
        }
        assert_eq!(
            crate::net::recvmsg(&reader, &mut buffer, RecvFlags::DONTWAIT).err(),
            Some(Errno::AGAIN)
        );
        crate::net::sendto(&writer, b"keep me", &path).expect("sent");
        let kept =
            crate::net::recvmsg(&reader, &mut buffer, RecvFlags::DONTWAIT).expect("the kept one");
        assert_eq!(&buffer[..kept.length], b"keep me");
        assert_eq!(
            kept.credentials.map(|sender| sender.uid),
            Some(crate::process::geteuid())
        );
        assert_eq!(
            kept.credentials
                .and_then(|sender| sender.pid)
                .map(|pid| pid.as_raw_nonzero().get()),
            i32::try_from(std::process::id()).ok()
        );
        // A program the kernel does not take, and one too long to count.
        assert_eq!(super::attach_socket_filter(&reader, &[]), Err(Errno::INVAL));
        let endless = vec![SocketFilter::keep(0); usize::from(u16::MAX) + 1];
        assert_eq!(
            super::attach_socket_filter(&reader, &endless),
            Err(Errno::INVAL)
        );
        // Without asking, no credentials come.
        super::set_socket_passcred(&reader, false).expect("credentials no longer asked for");
        crate::net::sendto(&writer, b"keep it", &path).expect("sent");
        let plain = crate::net::recvmsg(&reader, &mut buffer, RecvFlags::DONTWAIT).expect("came");
        assert_eq!(plain.credentials, None);
    }

    #[test]
    fn a_filter_s_instructions_are_the_kernel_s_codes() {
        use super::SocketFilter;
        let code = |instruction: SocketFilter| instruction.code;
        let load = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
        let jump = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
        let back = libc::BPF_RET | libc::BPF_K;
        assert_eq!(u32::from(code(SocketFilter::load_word(8))), load);
        assert_eq!(u32::from(code(SocketFilter::jump_if_equal(1, 2, 3))), jump);
        assert_eq!(u32::from(code(SocketFilter::keep(0))), back);
        let jumped = SocketFilter::jump_if_equal(1, 2, 3);
        assert_eq!(
            (jumped.jump_true, jumped.jump_false, jumped.value),
            (2, 3, 1)
        );
        assert_eq!(SocketFilter::load_word(24).value, 24);
        assert_eq!(
            libc::SO_PASSCRED.cast_unsigned(),
            linux_raw_sys::net::SO_PASSCRED
        );
        assert_eq!(
            libc::SO_ATTACH_FILTER.cast_unsigned(),
            linux_raw_sys::net::SO_ATTACH_FILTER
        );
    }

    #[test]
    fn a_socket_without_a_peer_has_no_peer_s_pidfd() {
        let socket =
            crate::net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a socket");
        assert_eq!(
            super::socket_peerpidfd(&socket).map(drop),
            Err(Errno::NODATA)
        );
        assert_eq!(
            libc::SO_PEERPIDFD.cast_unsigned(),
            linux_raw_sys::net::SO_PEERPIDFD
        );
    }

    #[test]
    fn a_peer_outside_the_reader_s_pid_namespace_is_still_its_user() {
        // A child in user and PID namespaces of its own reads a socket whose
        // peer, its parent, is in a PID namespace it cannot see.
        let status = crate::raw::process::forked(|| {
            let (ours, _theirs) = UnixStream::pair().expect("a pair");
            if !(crate::thread::in_namespaces()
                && crate::thread::unshare(crate::thread::UnshareFlags::NEWPID).is_ok())
            {
                return false;
            }
            crate::raw::process::forked(|| {
                super::socket_peercred(&ours).is_ok_and(|peer| {
                    peer.pid.is_none() && peer.uid.is_root() && peer.gid.as_raw() == 0
                })
            }) == 0
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn what_the_kernel_says_of_no_peer_is_refused_and_of_an_unseen_one_kept() {
        let said = |pid, uid, gid| super::credentials(libc::ucred { pid, uid, gid });
        assert_eq!(said(0, u32::MAX, u32::MAX).map(drop), Err(Errno::INVAL));
        let unseen = said(0, 65534, 65534).expect("a peer");
        assert_eq!(unseen.pid, None);
        assert_eq!(unseen.uid.as_raw(), 65534);
        assert_eq!(
            said(7, 0, 0)
                .expect("a peer")
                .pid
                .map(|pid| pid.as_raw_nonzero().get()),
            Some(7)
        );
    }

    /// A card's index no machine has.
    const ABSENT: u32 = 0x7fff_fff0;

    #[test]
    fn an_ipv4_multicast_leaves_by_the_card_it_is_told() {
        // A receiver joined to a group on the loopback alone: a multicast
        // told to leave by the loopback reaches it, whatever the routes
        // say of the group.
        let group = Ipv4Addr::new(224, 0, 0, 251);
        let receiver = UdpSocket::bind((group, 0)).expect("a receiver");
        receiver
            .join_multicast_v4(&group, &Ipv4Addr::LOCALHOST)
            .expect("joined on the loopback");
        let port = receiver.local_addr().expect("its port").port();
        let sender =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        super::set_ip_multicast_if(&sender, 1, Ipv4Addr::LOCALHOST).expect("the loopback");
        super::set_ip_multicast_ttl(&sender, 255).expect("set");
        assert_eq!(super::ip_multicast_ttl(&sender), Ok(255));
        let sender = UdpSocket::from(sender);
        sender
            .send_to(b"asked", (group, port))
            .expect("sent out of the loopback");
        // Waited for by poll(2), which no socket timeout bounds: the
        // loopback hands the datagram on within the send, or very soon.
        let mut ready = [PollFd::new(&receiver, PollFlags::IN)];
        let within = Timespec {
            tv_sec: 30,
            tv_nsec: 0,
        };
        assert_eq!(crate::event::poll(&mut ready, Some(&within)), Ok(1));
        let mut buffer = [0_u8; 8];
        let (length, _, from) =
            crate::net::recvfrom(&receiver, &mut buffer, RecvFlags::DONTWAIT).expect("received");
        assert_eq!(&buffer[..length], b"asked");
        // Sent from the address given, which the kernel would never pick
        // for a group: the loopback's is of host scope.
        assert_eq!(
            from.and_then(|from| SocketAddrV4::try_from(from).ok())
                .map(|from| *from.ip()),
            Some(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            super::set_ip_multicast_if(&sender, ABSENT, Ipv4Addr::UNSPECIFIED),
            Err(Errno::from_raw_os_error(libc::EADDRNOTAVAIL))
        );
        assert_eq!(
            super::set_ip_multicast_if(&sender, u32::MAX, Ipv4Addr::UNSPECIFIED),
            Err(Errno::INVAL)
        );
        assert_eq!(super::set_ip_multicast_ttl(&sender, 256), Err(Errno::INVAL));
        assert_eq!(
            super::set_ip_multicast_ttl(&sender, u32::MAX),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn a_socket_is_bound_to_a_card_by_a_name_a_card_can_have() {
        // socket(7), SO_BINDTODEVICE: a first binding needs no privilege
        // (Linux 5.7) and is read back as the card's name; a card that is
        // not there is the kernel's ENODEV, and a name no card can have is
        // refused before the kernel is asked.
        let socket =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        assert_eq!(super::socket_bind_device(&socket), Ok(String::new()));
        assert_eq!(
            super::set_socket_bind_device(&socket, "atomos-absent0"),
            Err(Errno::NODEV)
        );
        assert_eq!(
            super::set_socket_bind_device(&socket, "sixteen-bytes-ab"),
            Err(Errno::INVAL),
            "IFNAMSIZ counts the NUL"
        );
        assert_eq!(
            super::set_socket_bind_device(&socket, "l\0o"),
            Err(Errno::INVAL)
        );
        super::set_socket_bind_device(&socket, "lo").expect("bound to the loopback");
        assert_eq!(super::socket_bind_device(&socket), Ok("lo".to_owned()));
    }

    #[test]
    fn an_ipv6_multicast_s_card_and_hop_limit_are_set_and_read_back() {
        let socket =
            crate::net::socket(AddressFamily::INET6, SocketType::DGRAM, None).expect("made");
        assert_eq!(super::ipv6_multicast_if(&socket), Ok(0), "the routes'");
        super::set_ipv6_multicast_if(&socket, 1).expect("the loopback");
        assert_eq!(super::ipv6_multicast_if(&socket), Ok(1));
        super::set_ipv6_multicast_if(&socket, 0).expect("the routes'");
        assert_eq!(super::ipv6_multicast_if(&socket), Ok(0));
        assert_eq!(
            super::set_ipv6_multicast_if(&socket, ABSENT),
            Err(Errno::NODEV)
        );
        assert_eq!(
            super::set_ipv6_multicast_if(&socket, u32::MAX),
            Err(Errno::INVAL)
        );
        assert_eq!(super::ipv6_multicast_hops(&socket), Ok(1), "the default");
        super::set_ipv6_multicast_hops(&socket, 255).expect("set");
        assert_eq!(super::ipv6_multicast_hops(&socket), Ok(255));
        assert_eq!(
            super::set_ipv6_multicast_hops(&socket, 256),
            Err(Errno::INVAL)
        );
        assert_eq!(
            super::set_ipv6_multicast_hops(&socket, u32::MAX),
            Err(Errno::INVAL)
        );
        // An IPv4 socket has no IPv6 option to read.
        let four = crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        assert_eq!(super::ipv6_multicast_if(&four), Err(Errno::OPNOTSUPP));
        assert_eq!(super::ipv6_multicast_hops(&four), Err(Errno::OPNOTSUPP));
        let six = crate::net::socket(AddressFamily::INET6, SocketType::DGRAM, None).expect("made");
        assert_eq!(super::ip_multicast_ttl(&six).map(drop), Ok(()));
    }

    #[test]
    fn the_multicast_options_are_the_kernel_s() {
        use linux_raw_sys::net as kernel;
        for (ours, theirs) in [
            (libc::IP_MULTICAST_IF, kernel::IP_MULTICAST_IF),
            (libc::IP_MULTICAST_TTL, kernel::IP_MULTICAST_TTL),
            (libc::IPV6_MULTICAST_IF, kernel::IPV6_MULTICAST_IF),
            (libc::IPV6_MULTICAST_HOPS, kernel::IPV6_MULTICAST_HOPS),
        ] {
            assert_eq!(ours.cast_unsigned(), theirs);
        }
        assert_eq!(size_of::<libc::ip_mreqn>(), size_of::<kernel::ip_mreqn>());
    }

    #[test]
    fn a_socket_says_its_type_and_whether_it_listens() {
        let unbound =
            super::super::socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("made");
        assert_eq!(super::socket_type(&unbound), Ok(SocketType::STREAM));
        assert_eq!(super::socket_is_listening(&unbound), Ok(false));
        let name = format!("atomos-syscall-listening-{}", std::process::id());
        let address = std::os::unix::net::SocketAddr::from_abstract_name(name).expect("a name");
        let listener = std::os::unix::net::UnixListener::bind_addr(&address).expect("bound");
        assert_eq!(super::socket_is_listening(&listener), Ok(true));
        let datagrams =
            super::super::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("made");
        assert_eq!(super::socket_type(&datagrams), Ok(SocketType::DGRAM));
        let pipe = std::io::pipe().expect("a pipe").0;
        let not_a_socket = Errno::from_raw_os_error(libc::ENOTSOCK);
        assert_eq!(super::socket_type(&pipe), Err(not_a_socket));
        assert_eq!(super::socket_is_listening(&pipe), Err(not_a_socket));
    }
}
