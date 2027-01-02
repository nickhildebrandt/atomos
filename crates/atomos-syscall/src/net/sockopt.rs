// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/net/sockopt.rs`, `src/net/sockopt.rs`,
//! `src/net/types.rs`; `SO_BINDTODEVICE`, `SO_TIMESTAMPNS`,
//! `SO_TIMESTAMPING`, `SO_PEERGROUPS`, `SO_PEERPIDFD`, `UDP_GRO`,
//! `TCP_NOTSENT_LOWAT` and `TCP_INFO` are atomos's own.
//!
//! A socket's options, socket(7), ip(7), ipv6(7) and tcp(7): each read or
//! set by a function of its own, with its value's own type; and the one
//! connect a timeout bounds, [`connect_unix_stream_within`], which takes it
//! off again.

use std::net::Ipv4Addr;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;
use bitflags::bitflags;

use super::{AddressFamily, Protocol, SocketAddrUnix, SocketType};
use crate::process::{Gid, Uid};
use crate::raw;

/// Which of a socket's two timeouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Timeout {
    /// `SO_RCVTIMEO`: how long a receive, or an accept, waits.
    Recv,
    /// `SO_SNDTIMEO`: how long a send, or a connect, waits.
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

/// The process at the other end of a Unix socket: as it was when it
/// connected (`SO_PEERCRED`, [`socket_peercred`]), or as it sent a message
/// (`SCM_CREDENTIALS`, [`super::Received::credentials`]).
///
/// Its user and group are the kernel's mapping of the process's into the
/// reader's user namespace (`from_kuid_munged`, `from_kgid_munged`): a
/// user or a group the namespace does not map is said as the overflow user
/// or group (`/proc/sys/kernel/overflowuid` and `overflowgid`,
/// `proc_sys_kernel(5)`), and cannot be told from a process that is that
/// user or in that group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UCred {
    /// Its ID, where it is in the reader's PID namespace; `None` where it
    /// is not -- a process in a container, or every one once the reader
    /// runs in a namespace of its own (`PrivatePIDs=`) --, which the kernel
    /// says as process nought.
    pub pid: Option<Pid>,
    /// Its user: for `SO_PEERCRED` its effective one; for
    /// `SCM_CREDENTIALS` the one it named -- its real, effective or saved
    /// user, or any with `CAP_SETUID` -- or its real one where it named
    /// none (unix(7)).
    pub uid: Uid,
    /// Its group, as its user: the effective one, or the one it named, or
    /// its real one.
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

/// A Unix stream socket connected to `address` within `within`, handed out
/// with no timeout. connect(2) of a Unix stream socket waits while the
/// listener's queue of connections is full, woken by the kernel when it has
/// room, for as long as the socket's send timeout lets it, and then answers
/// `EAGAIN` (Linux's `unix_stream_connect`, `net/unix/af_unix.c`): the
/// timeout is set for the connect alone and taken off before the stream is
/// returned, so that whatever reads and writes it bounds that by its own
/// means -- `atomos_cryptography::tls::Uninterrupted`, or a poll with a
/// deadline (CONTRIBUTING.md §5d rule 38). A connect a signal interrupts is
/// made again with what is left, by the monotonic clock from the first.
///
/// # Errors
///
/// [`Errno::TIMEDOUT`] where `within` passes, at once where it is none;
/// what the kernel answered: [`Errno::NOENT`] where no socket is at the
/// address, [`Errno::CONNREFUSED`] where nothing listens on it.
#[expect(
    clippy::disallowed_methods,
    reason = "the connect's own bound, taken off before the stream is handed out: nothing is read or written on the socket while it has a timeout (CONTRIBUTING.md §5d rule 38)"
)]
pub fn connect_unix_stream_within(
    address: &SocketAddrUnix,
    within: Duration,
) -> Result<UnixStream, Errno> {
    let started = Instant::now();
    let stream = super::socket(AddressFamily::UNIX, SocketType::STREAM, None)?;
    loop {
        let left = within.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(Errno::TIMEDOUT);
        }
        set_socket_timeout(&stream, Timeout::Send, Some(left))?;
        match super::connect(&stream, address) {
            Ok(()) => break,
            Err(Errno::INTR) => {}
            Err(Errno::AGAIN) => return Err(Errno::TIMEDOUT),
            Err(errno) => return Err(errno),
        }
    }
    set_socket_timeout(&stream, Timeout::Send, None)?;
    Ok(UnixStream::from(stream))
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

/// `setsockopt(SO_KEEPALIVE)`: whether a TCP connection that has been
/// quiet for its idle time ([`set_tcp_keepalive_idle`]) is probed, an
/// empty segment the peer's kernel answers whatever its program does --
/// so that a peer gone with its network is told from one that is only
/// silent (tcp(7)).
///
/// # Errors
///
/// What the kernel answered.
pub fn set_socket_keepalive(socket: impl AsFd, keep: bool) -> Result<(), Errno> {
    raw::net::setsockopt(
        socket.as_fd(),
        libc::SOL_SOCKET,
        libc::SO_KEEPALIVE,
        &flag(keep),
    )
}

/// `getsockopt(SO_KEEPALIVE)`: whether a quiet TCP connection is probed.
///
/// # Errors
///
/// What the kernel answered.
pub fn socket_keepalive(socket: impl AsFd) -> Result<bool, Errno> {
    let kept: libc::c_int =
        raw::net::getsockopt(socket.as_fd(), libc::SOL_SOCKET, libc::SO_KEEPALIVE)?;
    Ok(kept != 0)
}

/// `span` in whole seconds, rounded up, as the kernel takes a keepalive's
/// times.
fn whole_seconds(span: Duration) -> Result<libc::c_int, Errno> {
    if span.is_zero() {
        return Err(Errno::INVAL);
    }
    let seconds = span
        .as_secs()
        .saturating_add(u64::from(span.subsec_nanos() > 0));
    libc::c_int::try_from(seconds).map_err(|_| Errno::INVAL)
}

/// A keepalive's time the kernel answered, in seconds.
fn seconds_kept(seconds: libc::c_int) -> Result<Duration, Errno> {
    u64::try_from(seconds)
        .map(Duration::from_secs)
        .map_err(|_| Errno::INVAL)
}

/// `setsockopt(TCP_KEEPIDLE)`: how long a TCP connection is quiet before
/// its first probe, where it is probed at all ([`set_socket_keepalive`]),
/// in whole seconds rounded up.
///
/// # Errors
///
/// [`Errno::INVAL`] for no time, or more seconds than an `int` holds; what
/// the kernel answered -- [`Errno::INVAL`] beyond its own most, 32,767
/// seconds.
pub fn set_tcp_keepalive_idle(socket: impl AsFd, idle: Duration) -> Result<(), Errno> {
    raw::net::setsockopt(
        socket.as_fd(),
        libc::IPPROTO_TCP,
        libc::TCP_KEEPIDLE,
        &whole_seconds(idle)?,
    )
}

/// `getsockopt(TCP_KEEPIDLE)`: how long a TCP connection is quiet before
/// its first probe.
///
/// # Errors
///
/// What the kernel answered.
pub fn tcp_keepalive_idle(socket: impl AsFd) -> Result<Duration, Errno> {
    seconds_kept(raw::net::getsockopt(
        socket.as_fd(),
        libc::IPPROTO_TCP,
        libc::TCP_KEEPIDLE,
    )?)
}

/// `setsockopt(TCP_KEEPINTVL)`: how long after a probe the next is sent,
/// in whole seconds rounded up.
///
/// # Errors
///
/// As [`set_tcp_keepalive_idle`].
pub fn set_tcp_keepalive_interval(socket: impl AsFd, interval: Duration) -> Result<(), Errno> {
    raw::net::setsockopt(
        socket.as_fd(),
        libc::IPPROTO_TCP,
        libc::TCP_KEEPINTVL,
        &whole_seconds(interval)?,
    )
}

/// `getsockopt(TCP_KEEPINTVL)`: how long after a probe the next is sent.
///
/// # Errors
///
/// What the kernel answered.
pub fn tcp_keepalive_interval(socket: impl AsFd) -> Result<Duration, Errno> {
    seconds_kept(raw::net::getsockopt(
        socket.as_fd(),
        libc::IPPROTO_TCP,
        libc::TCP_KEEPINTVL,
    )?)
}

/// `setsockopt(TCP_USER_TIMEOUT)` (RFC 5482): how long what was sent -- a
/// probe among it -- may go unanswered before the kernel ends the
/// connection, which a read or a write then fails with
/// [`Errno::TIMEDOUT`]; in whole milliseconds rounded up, `None` for the
/// kernel's own retries, some minutes. A probed connection is ended once it
/// has been quiet that long and a probe is unanswered, rather than after
/// the probes' count (`tcp_keepalive_timer`).
///
/// # Errors
///
/// [`Errno::INVAL`] for no time, or more milliseconds than an `int` holds;
/// what the kernel answered.
pub fn set_tcp_user_timeout(socket: impl AsFd, timeout: Option<Duration>) -> Result<(), Errno> {
    let milliseconds = match timeout {
        None => 0,
        Some(timeout) if timeout.is_zero() => return Err(Errno::INVAL),
        Some(timeout) => {
            let rounded = timeout.as_millis() + u128::from(timeout.subsec_nanos() % 1_000_000 > 0);
            libc::c_int::try_from(rounded).map_err(|_| Errno::INVAL)?
        }
    };
    raw::net::setsockopt(
        socket.as_fd(),
        libc::IPPROTO_TCP,
        libc::TCP_USER_TIMEOUT,
        &milliseconds,
    )
}

/// `getsockopt(TCP_USER_TIMEOUT)`: how long what was sent may go
/// unanswered; `None` for the kernel's own retries.
///
/// # Errors
///
/// What the kernel answered.
pub fn tcp_user_timeout(socket: impl AsFd) -> Result<Option<Duration>, Errno> {
    let milliseconds: libc::c_int =
        raw::net::getsockopt(socket.as_fd(), libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT)?;
    let milliseconds = u64::try_from(milliseconds).map_err(|_| Errno::INVAL)?;
    Ok((milliseconds > 0).then(|| Duration::from_millis(milliseconds)))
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

/// `setsockopt(SO_BROADCAST)`: whether a datagram socket may send to a
/// broadcast address.
///
/// # Errors
///
/// What the kernel answered.
pub fn set_socket_broadcast(socket: impl AsFd, broadcast: bool) -> Result<(), Errno> {
    raw::net::setsockopt(
        socket.as_fd(),
        libc::SOL_SOCKET,
        libc::SO_BROADCAST,
        &flag(broadcast),
    )
}

/// The longest name of a network card, its NUL not counted: `IFNAMSIZ`
/// less one.
const LONGEST_CARD_NAME: usize = 15;

/// `setsockopt(SO_BINDTODEVICE)`: the socket bound to the network card
/// named `card` -- an IP socket hears only what arrives by that card, and
/// what it sends leaves by it, whatever the routes say -- or, for `None`,
/// to no card. The kernel finds the card by its name when the option is set
/// and keeps its index. A packet socket's receive does not heed it: a
/// packet socket is bound to its card by [`packet_socket`](super::packet_socket).
///
/// A name the kernel would cut short to its fifteen bytes, and so read as
/// another card's, is refused before the call, as is one with a NUL.
///
/// # Errors
///
/// [`Errno::NODEV`] for a name no card can have -- none, 16 bytes or more,
/// or with a NUL -- and for one no card of the socket's network namespace
/// has; [`Errno::PERM`] where the socket is bound to a card already and
/// the caller lacks `CAP_NET_RAW` in that namespace.
pub fn set_socket_bindtodevice(socket: impl AsFd, card: Option<&str>) -> Result<(), Errno> {
    // No name at all is what the kernel reads as no card.
    let name = match card {
        None => &[][..],
        Some(name) if name.is_empty() || name.len() > LONGEST_CARD_NAME || name.contains('\0') => {
            return Err(Errno::NODEV);
        }
        Some(name) => name.as_bytes(),
    };
    raw::net::setsockopt_bytes(
        socket.as_fd(),
        libc::SOL_SOCKET,
        libc::SO_BINDTODEVICE,
        name,
    )
}

/// `setsockopt(SO_RCVBUF)`: the most the socket's receive queue holds,
/// asked: the kernel keeps twice it, room for its own bookkeeping, what is
/// asked held to `net.core.rmem_max` whatever the process may (`sock.c`,
/// `sk_setsockopt`); beyond it [`set_socket_recv_buffer_size_forced`].
///
/// # Errors
///
/// [`Errno::INVAL`] for more than an `int` holds; what the kernel answered.
pub fn set_socket_recv_buffer_size(socket: impl AsFd, size: usize) -> Result<(), Errno> {
    let size = libc::c_int::try_from(size).map_err(|_| Errno::INVAL)?;
    raw::net::setsockopt(socket.as_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, &size)
}

/// `setsockopt(SO_RCVBUFFORCE)`: as [`set_socket_recv_buffer_size`],
/// beyond `net.core.rmem_max`, for a process with `CAP_NET_ADMIN` in the
/// first user namespace -- the machine's, not the socket's network
/// namespace's (`sockopt_capable`).
///
/// # Errors
///
/// [`Errno::INVAL`] for more than an `int` holds; [`Errno::PERM`] for a
/// process without the capability; what else the kernel answered.
pub fn set_socket_recv_buffer_size_forced(socket: impl AsFd, size: usize) -> Result<(), Errno> {
    let size = libc::c_int::try_from(size).map_err(|_| Errno::INVAL)?;
    raw::net::setsockopt(
        socket.as_fd(),
        libc::SOL_SOCKET,
        libc::SO_RCVBUFFORCE,
        &size,
    )
}

/// `getsockopt(SO_RCVBUF)`: the most the socket's receive queue holds, as
/// the kernel keeps it -- twice what was asked, its bookkeeping counted
/// in.
///
/// # Errors
///
/// What the kernel answered.
pub fn socket_recv_buffer_size(socket: impl AsFd) -> Result<usize, Errno> {
    let size: libc::c_int =
        raw::net::getsockopt(socket.as_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF)?;
    usize::try_from(size).map_err(|_| Errno::INVAL)
}

/// `setsockopt(SO_SNDBUF)`: the most the socket's sent records not yet read
/// hold, asked: the kernel keeps twice it, no less than its least
/// (`SOCK_MIN_SNDBUF`), what is asked held to `net.core.wmem_max` whatever
/// the process may (`sock.c`, `sk_setsockopt`); beyond it
/// [`set_socket_send_buffer_size_forced`].
///
/// # Errors
///
/// [`Errno::INVAL`] for more than an `int` holds; what the kernel answered.
pub fn set_socket_send_buffer_size(socket: impl AsFd, size: usize) -> Result<(), Errno> {
    let size = libc::c_int::try_from(size).map_err(|_| Errno::INVAL)?;
    raw::net::setsockopt(socket.as_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF, &size)
}

/// `setsockopt(SO_SNDBUFFORCE)`: as [`set_socket_send_buffer_size`],
/// beyond `net.core.wmem_max`, for a process with `CAP_NET_ADMIN` in the
/// first user namespace -- the machine's, not the socket's network
/// namespace's (`sockopt_capable`).
///
/// # Errors
///
/// [`Errno::INVAL`] for more than an `int` holds; [`Errno::PERM`] for a
/// process without the capability; what else the kernel answered.
pub fn set_socket_send_buffer_size_forced(socket: impl AsFd, size: usize) -> Result<(), Errno> {
    let size = libc::c_int::try_from(size).map_err(|_| Errno::INVAL)?;
    raw::net::setsockopt(
        socket.as_fd(),
        libc::SOL_SOCKET,
        libc::SO_SNDBUFFORCE,
        &size,
    )
}

/// `getsockopt(SO_SNDBUF)`: the most the socket's sent records not yet read
/// hold, as the kernel keeps it -- twice what was asked, its bookkeeping
/// counted in.
///
/// # Errors
///
/// What the kernel answered.
pub fn socket_send_buffer_size(socket: impl AsFd) -> Result<usize, Errno> {
    let size: libc::c_int =
        raw::net::getsockopt(socket.as_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF)?;
    usize::try_from(size).map_err(|_| Errno::INVAL)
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

/// `setsockopt(TCP_NODELAY)`: whether a TCP socket sends what it is
/// given at once, rather than holding a small segment back while one is
/// unacknowledged (Nagle's algorithm, RFC 9293 section 3.7.4): a server that writes each
/// answer whole sets it.
///
/// # Errors
///
/// What the kernel answered: `ENOPROTOOPT` for a socket that is no TCP's.
pub fn set_tcp_nodelay(socket: impl AsFd, immediate: bool) -> Result<(), Errno> {
    raw::net::setsockopt(
        socket.as_fd(),
        libc::IPPROTO_TCP,
        libc::TCP_NODELAY,
        &flag(immediate),
    )
}

/// `getsockopt(TCP_NODELAY)`: whether a TCP socket sends at once.
///
/// # Errors
///
/// What the kernel answered.
pub fn tcp_nodelay(socket: impl AsFd) -> Result<bool, Errno> {
    let set: libc::c_int =
        raw::net::getsockopt(socket.as_fd(), libc::IPPROTO_TCP, libc::TCP_NODELAY)?;
    Ok(set != 0)
}

/// `setsockopt(TCP_NOTSENT_LOWAT)`: the bytes a TCP socket holds of what
/// it was given and has not sent yet, past which a send takes nothing more
/// than fills the segment it is building and the socket is not writable
/// (tcp(7); `tcp_stream_memory_free`), whatever its send buffer has grown
/// to -- so that what a peer stops reading waits in its sender, not in the
/// kernel. A listening socket's value is its connections' from their
/// accept.
///
/// # Errors
///
/// What the kernel answered: `ENOPROTOOPT` for a socket that is no TCP's.
pub fn set_tcp_notsent_lowat(socket: impl AsFd, bytes: u32) -> Result<(), Errno> {
    raw::net::setsockopt(
        socket.as_fd(),
        libc::IPPROTO_TCP,
        libc::TCP_NOTSENT_LOWAT,
        // The kernel keeps an `unsigned int`: `u32::MAX`, no bound, too.
        &libc::c_int::from_ne_bytes(bytes.to_ne_bytes()),
    )
}

/// `getsockopt(TCP_NOTSENT_LOWAT)`: the unsent bytes past which a TCP
/// socket takes no more, as [`set_tcp_notsent_lowat`] set them; nought
/// where none were, `net.ipv4.tcp_notsent_lowat` holding then (`u32::MAX`,
/// no bound, by default).
///
/// # Errors
///
/// What the kernel answered.
pub fn tcp_notsent_lowat(socket: impl AsFd) -> Result<u32, Errno> {
    let bytes: libc::c_int =
        raw::net::getsockopt(socket.as_fd(), libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT)?;
    // The kernel keeps an `unsigned int` and hands it back as it is.
    Ok(u32::from_ne_bytes(bytes.to_ne_bytes()))
}

/// The bytes a TCP socket holds that it was given and has not sent yet
/// (`getsockopt(TCP_INFO)`'s `tcpi_notsent_bytes`, tcp(7)): what its peer
/// has not made room for, as the kernel counts it now.
///
/// # Errors
///
/// What the kernel answered: `EOPNOTSUPP` for a socket that is no TCP's;
/// [`Errno::NOPROTOOPT`] where a kernel older than 4.6 says no such count.
pub fn tcp_unsent_bytes(socket: impl AsFd) -> Result<u32, Errno> {
    let mut info = [0_u8; std::mem::size_of::<libc::tcp_info>()];
    let length =
        raw::net::getsockopt_bytes(socket.as_fd(), libc::IPPROTO_TCP, libc::TCP_INFO, &mut info)?;
    let at = std::mem::offset_of!(libc::tcp_info, tcpi_notsent_bytes);
    info.get(at..at + 4)
        .filter(|_| length >= at + 4)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(u32::from_ne_bytes)
        .ok_or(Errno::NOPROTOOPT)
}

/// The bytes a TCP socket has received from its peer, all told
/// (`getsockopt(TCP_INFO)`'s `tcpi_bytes_received`, tcp(7)): nought where
/// the peer sent nothing -- what is still told once a reset ended the
/// connection, the socket kept open.
///
/// # Errors
///
/// What the kernel answered: `EOPNOTSUPP` for a socket that is no TCP's;
/// [`Errno::NOPROTOOPT`] where a kernel older than 4.1 says no such count.
pub fn tcp_received_bytes(socket: impl AsFd) -> Result<u64, Errno> {
    let mut info = [0_u8; std::mem::size_of::<libc::tcp_info>()];
    let length =
        raw::net::getsockopt_bytes(socket.as_fd(), libc::IPPROTO_TCP, libc::TCP_INFO, &mut info)?;
    let at = std::mem::offset_of!(libc::tcp_info, tcpi_bytes_received);
    info.get(at..at + 8)
        .filter(|_| length >= at + 8)
        .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
        .map(u64::from_ne_bytes)
        .ok_or(Errno::NOPROTOOPT)
}

/// The longest name of a congestion control (`TCP_CA_NAME_MAX` less its
/// NUL).
const LONGEST_CONGESTION_CONTROL: usize = 15;

/// `setsockopt(TCP_CONGESTION)`: the congestion control of this one TCP
/// socket, by its name -- `bbr`, `cubic` -- whatever the machine's
/// default (`net.ipv4.tcp_congestion_control`), so that no machine-wide
/// setting changes for one service. A process without `CAP_NET_ADMIN`
/// may name only those `net.ipv4.tcp_allowed_congestion_control` lists.
///
/// # Errors
///
/// [`Errno::NOENT`] for a name no congestion control of the kernel has --
/// none, longer than 15 bytes, or with a NUL among them -- and for one
/// whose module is not loaded where the process may not load it;
/// [`Errno::PERM`] for one the process may not choose.
pub fn set_tcp_congestion(socket: impl AsFd, name: &str) -> Result<(), Errno> {
    if name.is_empty() || name.len() > LONGEST_CONGESTION_CONTROL || name.contains('\0') {
        return Err(Errno::NOENT);
    }
    raw::net::setsockopt_bytes(
        socket.as_fd(),
        libc::IPPROTO_TCP,
        libc::TCP_CONGESTION,
        name.as_bytes(),
    )
}

/// `getsockopt(TCP_CONGESTION)`: the name of a TCP socket's congestion
/// control.
///
/// # Errors
///
/// What the kernel answered; [`Errno::INVAL`] for a name that is no text.
pub fn tcp_congestion(socket: impl AsFd) -> Result<String, Errno> {
    let mut name = [0_u8; LONGEST_CONGESTION_CONTROL + 1];
    let length = raw::net::getsockopt_bytes(
        socket.as_fd(),
        libc::IPPROTO_TCP,
        libc::TCP_CONGESTION,
        &mut name,
    )?;
    let name = &name[..length];
    let name = name.split(|&byte| byte == 0).next().unwrap_or(name);
    String::from_utf8(name.to_vec()).map_err(|_| Errno::INVAL)
}

/// `setsockopt(TCP_QUICKACK)`: whether a TCP socket acknowledges what
/// arrives at once (`true`) or holds its acknowledgement back for data to
/// carry it (`false`, the kernel's "pingpong" mode). Held back before a
/// connect, it holds the last segment of the handshake too, for up to the
/// kernel's longest delay of an acknowledgement (200 ms): what the client
/// sends within it rides in that segment, so that the server's kernel has
/// it before its program can accept the connection
/// (`tcp_rcv_synsent_state_process`). The kernel may leave the mode of
/// itself later; it is no lasting setting (tcp(7)).
///
/// # Errors
///
/// What the kernel answered: `ENOPROTOOPT` for a socket that is no TCP's.
pub fn set_tcp_quickack(socket: impl AsFd, at_once: bool) -> Result<(), Errno> {
    raw::net::setsockopt(
        socket.as_fd(),
        libc::IPPROTO_TCP,
        libc::TCP_QUICKACK,
        &flag(at_once),
    )
}

/// A TCP connection's state, as `TCP_INFO` says it: the kernel's numbers of
/// `include/net/tcp_states.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpState(u8);

impl TcpState {
    /// `TCP_ESTABLISHED`: both ends hold the connection.
    pub const ESTABLISHED: Self = Self(1);
    /// `TCP_CLOSE`: the connection is over -- reset, or both ends closed
    /// and acknowledged -- or was never made.
    pub const CLOSE: Self = Self(7);
    /// `TCP_CLOSE_WAIT`: the peer closed its end, and this end holds the
    /// connection still.
    pub const CLOSE_WAIT: Self = Self(8);

    /// The kernel's number of the state.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        self.0
    }
}

/// What `TCP_INFO` says of a TCP connection that this module reads: its
/// state and the kernel's counts of what it sent and what was
/// acknowledged. The counts outlive the connection: a socket reset or
/// closed still says them, until it is connected again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpInfo {
    /// `tcpi_state`.
    pub state: TcpState,
    /// `tcpi_bytes_acked` (RFC 4898's `tcpEStatsAppHCThruOctetsAcked`): how
    /// far the peer's acknowledgements reached past the first sequence
    /// number the socket sent, the SYN's one among them -- a connection
    /// made and nothing acknowledged since counts 1. The acknowledgement
    /// field of a reset is never taken (RFC 9293 section 3.10.7.4), so a
    /// reset adds nothing to it.
    pub bytes_acked: u64,
    /// `tcpi_segs_out`: how many segments the socket sent, retransmissions
    /// and bare acknowledgements among them.
    pub segments_out: u32,
    /// `tcpi_total_retrans`: how many of them were sent again.
    pub retransmitted: u32,
}

/// The bytes of `struct tcp_info` the kernel writes as far as
/// [`TcpInfo`]'s last field, `tcpi_segs_out`: Linux 4.2's and every later
/// one's, whose fields are only ever added at its end.
const TCP_INFO_READ: usize = 140;

/// Where each field [`TcpInfo`] reads lies in `struct tcp_info`
/// (`include/uapi/linux/tcp.h`): eight bytes of `__u8`s, `__u32`s from 8,
/// the first `__u64` at 104, aligned.
const TCPI_STATE: usize = 0;
/// `tcpi_total_retrans`.
const TCPI_TOTAL_RETRANS: usize = 100;
/// `tcpi_bytes_acked`.
const TCPI_BYTES_ACKED: usize = 120;
/// `tcpi_segs_out`.
const TCPI_SEGS_OUT: usize = 136;

impl TcpInfo {
    /// The fields of a `struct tcp_info` the kernel wrote as `written`, in
    /// the machine's own order of bytes; none where it wrote less than
    /// [`TCP_INFO_READ`].
    fn read(written: &[u8]) -> Option<Self> {
        let field = |at: usize, length: usize| written.get(at..at + length);
        let word = |at: usize| {
            field(at, 4)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u32::from_ne_bytes)
        };
        Some(Self {
            state: TcpState(*written.get(TCPI_STATE)?),
            bytes_acked: field(TCPI_BYTES_ACKED, 8)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u64::from_ne_bytes)?,
            segments_out: word(TCPI_SEGS_OUT)?,
            retransmitted: word(TCPI_TOTAL_RETRANS)?,
        })
    }
}

/// `getsockopt(TCP_INFO)`: a TCP socket's state and counts, as the kernel
/// keeps them at the moment of the call.
///
/// # Errors
///
/// What the kernel answered: `EOPNOTSUPP` for a socket that is no TCP's;
/// [`Errno::INVAL`] where it wrote less than [`TcpInfo`] reads, a kernel
/// before Linux 4.2.
pub fn tcp_info(socket: impl AsFd) -> Result<TcpInfo, Errno> {
    let mut written = [0_u8; TCP_INFO_READ];
    let length = raw::net::getsockopt_bytes(
        socket.as_fd(),
        libc::IPPROTO_TCP,
        libc::TCP_INFO,
        &mut written,
    )?;
    written
        .get(..length)
        .and_then(TcpInfo::read)
        .ok_or(Errno::INVAL)
}

/// `setsockopt(UDP_GRO)`: whether a UDP socket may be handed datagrams of
/// one sender joined into one buffer, each of the size a control message
/// says ([`super::datagrams`]).
///
/// # Errors
///
/// What the kernel answered: `EOPNOTSUPP` for a socket of a family that
/// has no such options, `ENOPROTOOPT` for one of IP's that is no UDP's.
pub fn set_udp_gro(socket: impl AsFd, joined: bool) -> Result<(), Errno> {
    raw::net::setsockopt(socket.as_fd(), libc::SOL_UDP, libc::UDP_GRO, &flag(joined))
}

/// `setsockopt(IP_RECVTOS)`: whether each IPv4 datagram received comes
/// with its type of service, the two bits of ECN among it
/// ([`super::datagrams::Datagram::ecn`]).
///
/// # Errors
///
/// What the kernel answered.
pub fn set_ip_recvtos(socket: impl AsFd, told: bool) -> Result<(), Errno> {
    raw::net::setsockopt(
        socket.as_fd(),
        libc::IPPROTO_IP,
        libc::IP_RECVTOS,
        &flag(told),
    )
}

/// `setsockopt(IPV6_RECVTCLASS)`: whether each IPv6 datagram received
/// comes with its traffic class, the two bits of ECN among it.
///
/// # Errors
///
/// What the kernel answered: `ENOPROTOOPT` for a socket that is no IPv6
/// one.
pub fn set_ipv6_recvtclass(socket: impl AsFd, told: bool) -> Result<(), Errno> {
    raw::net::setsockopt(
        socket.as_fd(),
        libc::IPPROTO_IPV6,
        libc::IPV6_RECVTCLASS,
        &flag(told),
    )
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

/// `setsockopt(SO_TIMESTAMPNS)`: whether each datagram received carries
/// the moment the kernel received it, by the wall clock in nanoseconds --
/// the control message [`recvmsg`](super::recvmsg) reads as
/// [`Received::time`](super::Received::time). The kernel takes the time
/// as the datagram leaves the card's driver, before any wait for this
/// process, which is what a measurement of a network's delay needs.
///
/// # Errors
///
/// What the kernel answered.
pub fn set_socket_timestampns(socket: impl AsFd, stamped: bool) -> Result<(), Errno> {
    raw::net::setsockopt(
        socket.as_fd(),
        libc::SOL_SOCKET,
        libc::SO_TIMESTAMPNS,
        &flag(stamped),
    )
}

bitflags! {
    /// What `SO_TIMESTAMPING` asks the kernel to report of what a socket
    /// sends, on its error queue (the kernel's networking documentation,
    /// "timestamping"): a report there makes the socket ready for
    /// `POLLERR`, which is how a caller is told the moment has come.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct Timestamping: u32 {
        /// `SOF_TIMESTAMPING_TX_ACK`: a report when the peer has
        /// acknowledged every byte of a send, TCP's alone -- of its last
        /// byte, so of all of it.
        const TX_ACK = libc::SOF_TIMESTAMPING_TX_ACK;
        /// `SOF_TIMESTAMPING_SOFTWARE`: each report carries the kernel's
        /// own time of it.
        const SOFTWARE = libc::SOF_TIMESTAMPING_SOFTWARE;
        /// `SOF_TIMESTAMPING_OPT_TSONLY`: a report carries no copy of what
        /// was sent -- which a process without `CAP_NET_RAW` is otherwise
        /// refused its reports for, `net.core.tstamp_allow_data` 0.
        const OPT_TSONLY = libc::SOF_TIMESTAMPING_OPT_TSONLY;
    }
}

/// `setsockopt(SO_TIMESTAMPING)`: the reports the kernel makes of what the
/// socket sends, as `asked` names them; none for nothing asked.
///
/// # Errors
///
/// What the kernel answered.
pub fn set_socket_timestamping(socket: impl AsFd, asked: Timestamping) -> Result<(), Errno> {
    raw::net::setsockopt(
        socket.as_fd(),
        libc::SOL_SOCKET,
        libc::SO_TIMESTAMPING,
        &asked.bits().cast_signed(),
    )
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

/// `getsockopt(SO_PROTOCOL)`: the socket's protocol within its family --
/// a netlink socket's family of the kernel's, `NETLINK_NETFILTER` among
/// them -- or none where it was made with the family's own, nought.
///
/// # Errors
///
/// What the kernel answered: `ENOTSOCK` for a descriptor of no socket.
pub fn socket_protocol(socket: impl AsFd) -> Result<Option<Protocol>, Errno> {
    let protocol: libc::c_int =
        raw::net::getsockopt(socket.as_fd(), libc::SOL_SOCKET, libc::SO_PROTOCOL)?;
    Ok((protocol != 0).then(|| Protocol::of(protocol)))
}

/// `getsockopt(SO_ERROR)`: the error the socket holds, cleared as it is
/// read -- how a connection begun without waiting (`EINPROGRESS`) says,
/// once the socket is writable, whether it was made: nothing where it was.
///
/// # Errors
///
/// What the kernel answered: `ENOTSOCK` for a descriptor of no socket.
pub fn socket_error(socket: impl AsFd) -> Result<Option<Errno>, Errno> {
    let held: libc::c_int = raw::net::getsockopt(socket.as_fd(), libc::SOL_SOCKET, libc::SO_ERROR)?;
    Ok((held != 0).then(|| Errno::new(held).unwrap_or(Errno::IO)))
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

/// What `SO_PEERCRED` answered, or an `SCM_CREDENTIALS` message says,
/// read: a socket with no peer the kernel says as user and group -1
/// (`cred_to_ucred`), which no process holds, and which is refused; the
/// kernel never writes -1 in a message (`from_kuid_munged`), and it is
/// refused there alike. A user the reader's user namespace does not map is
/// said in both as the overflow user (`overflowuid`, `proc_sys_kernel(5)`),
/// and kept.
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

    /// A bound no test outlives, handed to the code under test so that
    /// only the event it waits for ends its wait.
    const CENTURY: Duration = Duration::from_hours(100 * 365 * 24);

    /// State transition, oracle unix(7) and connect(2): a connect to a
    /// listener whose queue is full waits in connect(2) -- as
    /// `proc_pid_syscall(5)` says, never in a pause of its own -- and the
    /// accept of the connection before it, made only then, wakes it: its
    /// bound a century, so that nothing but the accept ends the wait, and
    /// the test receives its end within an answer's time. It is then the
    /// listener's next connection and carries no timeout, and a connect to
    /// a socket nothing listens on is refused at once (`ECONNREFUSED`, as a
    /// client that waits for its server reads it).
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_connect_to_a_full_queue_is_woken_by_an_accept() {
        let answer = atomos_testkit::timeout::Timeout::Answer.duration();
        let (address, listener) = listening("woken", 0);
        let _queued =
            super::connect_unix_stream_within(&address, answer).expect("one waits in the queue");
        let closed = address;
        let (named, name) = std::sync::mpsc::channel();
        let (told, ended) = std::sync::mpsc::channel();
        let connecting = std::thread::spawn(move || {
            named
                .send(crate::thread::gettid().expect("its ID"))
                .expect("the test listens");
            told.send(super::connect_unix_stream_within(&address, CENTURY))
                .expect("the test listens");
        });
        let task = atomos_testkit::blocked::Task::of_this_process(
            name.recv_timeout(answer).expect("named"),
        );
        let connect = "connect"
            .parse::<crate::seccomp::SystemCall>()
            .expect("a call of the kernel's table")
            .number();
        let waiting = task.until(answer, |now| {
            matches!(now, atomos_testkit::blocked::Call::In { number, .. } if number == connect)
        });
        assert!(
            waiting.is_ok(),
            "the connect waits in connect(2): {waiting:?}"
        );
        let first = crate::net::accept(&listener).expect("the first accepted");
        let socket = ended
            .recv_timeout(answer)
            .expect("woken by the accept, never by its bound")
            .expect("connected once the queue had room");
        assert_eq!(super::socket_timeout(&socket, Timeout::Send), Ok(None));
        connecting.join().expect("the connect ended");
        let next = crate::net::accept(&listener).expect("the woken connect, next in the queue");
        drop((first, next));
        drop(listener);
        assert_eq!(
            super::connect_unix_stream_within(&closed, answer).map(drop),
            Err(Errno::CONNREFUSED)
        );
    }

    #[test]
    fn a_tcp_socket_sends_at_once_where_it_is_told_to() {
        let socket =
            crate::net::socket(AddressFamily::INET, SocketType::STREAM, None).expect("a socket");
        assert_eq!(super::tcp_nodelay(&socket), Ok(false));
        super::set_tcp_nodelay(&socket, true).expect("set");
        assert_eq!(super::tcp_nodelay(&socket), Ok(true));
        let datagram =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("a socket");
        assert_eq!(
            super::set_tcp_nodelay(&datagram, true),
            Err(Errno::NOPROTOOPT)
        );
    }

    #[test]
    fn a_tcp_socket_s_congestion_control_is_its_own_and_read_back() {
        // `reno` is built into every kernel and allowed to every process
        // (tcp(7)), whatever the machine's default.
        let socket =
            crate::net::socket(AddressFamily::INET, SocketType::STREAM, None).expect("a socket");
        super::set_tcp_congestion(&socket, "reno").expect("set");
        assert_eq!(super::tcp_congestion(&socket).as_deref(), Ok("reno"));
        let other =
            crate::net::socket(AddressFamily::INET, SocketType::STREAM, None).expect("a socket");
        let default = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control")
            .expect("the machine's default");
        assert_eq!(super::tcp_congestion(&other).as_deref(), Ok(default.trim()));
        for unknown in ["", "no-such-control", "sixteen-bytes-xx", "re\0no"] {
            assert_eq!(
                super::set_tcp_congestion(&socket, unknown),
                Err(Errno::NOENT),
                "{unknown:?}"
            );
        }
        assert_eq!(super::tcp_congestion(&socket).as_deref(), Ok("reno"));
    }

    /// `socket` ready for `events` within the bound of an answer, or a
    /// failed test.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
    )]
    fn ready_for(socket: &impl std::os::fd::AsFd, events: PollFlags) -> PollFlags {
        let within = Timespec::from(atomos_testkit::timeout::Timeout::Answer.duration());
        let mut asked = [PollFd::new(socket, events)];
        assert_eq!(
            crate::event::poll(&mut asked, Some(&within)),
            Ok(1),
            "not ready for {events:?}"
        );
        asked[0].revents()
    }

    /// The line a client sends in the tests of what TCP acknowledges.
    const LINE: &[u8] = b"atomos-reached\r\n";

    /// A client socket that returns at once, its acknowledgement held back
    /// (`TCP_QUICKACK` 0) or not as `held` says and its reports `told`,
    /// connected to `at`, and [`LINE`] sent once it is.
    fn sent_once_connected(
        at: SocketAddrV4,
        (held, told): (bool, super::Timestamping),
    ) -> std::os::fd::OwnedFd {
        let client = crate::net::socket_waiting(
            AddressFamily::INET,
            SocketType::STREAM,
            None,
            crate::net::Waiting::Returns,
        )
        .expect("a socket");
        super::set_tcp_quickack(&client, !held).expect("asked");
        super::set_socket_timestamping(&client, told).expect("asked");
        let connecting = crate::net::connect(&client, &at);
        assert!(
            matches!(connecting, Ok(()) | Err(Errno::INPROGRESS)),
            "{connecting:?}"
        );
        assert!(ready_for(&client, PollFlags::OUT).contains(PollFlags::OUT));
        assert_eq!(crate::net::send(&client, LINE), Ok(LINE.len()));
        client
    }

    /// Verifies: what a client sends rides the handshake's last segment
    /// where its acknowledgement is held back, and that the peer's
    /// acknowledgement of it is reported as it arrives and counted.
    /// Technique: decision table of the acknowledgement held back or not.
    /// Oracle: tcp(7) (`TCP_QUICKACK`), the kernel's timestamping
    /// document (`SOF_TIMESTAMPING_TX_ACK`, reported as `POLLERR`), RFC 4898
    /// (`tcpEStatsAppHCThruOctetsAcked`, the SYN's one beside the line's).
    #[test]
    fn a_line_sent_rides_a_held_handshake_and_its_acknowledgement_is_told_and_counted() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let at = crate::net::getsockname(&listener)
            .and_then(SocketAddrV4::try_from)
            .expect("its address");
        // Held back, the handshake's last segment carries the line: the SYN
        // and it, two segments; at once, a bare acknowledgement between. A
        // test held up past the 200 ms the kernel holds the acknowledgement
        // back sends it alone, held or not: as a client does, a connection
        // is asked again then, three at most.
        for (held, segments) in [(true, 2), (false, 3)] {
            let acknowledged = super::Timestamping::TX_ACK
                | super::Timestamping::SOFTWARE
                | super::Timestamping::OPT_TSONLY;
            let client = (0..3)
                .map(|_| sent_once_connected(at, (held, acknowledged)))
                .find(|client| {
                    let sent = super::tcp_info(client).expect("its counts");
                    sent.segments_out - sent.retransmitted == segments
                })
                .expect("a connection of three that sent as many segments as it should");
            assert!(ready_for(&client, PollFlags::empty()).contains(PollFlags::ERROR));
            let acknowledged = super::tcp_info(&client).expect("its counts");
            assert_eq!(
                (acknowledged.state, acknowledged.bytes_acked),
                (super::TcpState::ESTABLISHED, 1 + 16),
                "{held}"
            );
        }
    }

    /// Verifies: a connection the peer reset is closed and still says its
    /// counts. Technique: state transition, the listener closed with the
    /// connection not accepted, which the kernel resets. Oracle: RFC 9293
    /// section 3.10.4 (a connection aborted is reset), RFC 4898 (the
    /// counts of the connection's life).
    #[test]
    fn a_reset_connection_is_closed_and_still_says_its_counts() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let at = crate::net::getsockname(&listener)
            .and_then(SocketAddrV4::try_from)
            .expect("its address");
        // Nothing reported: the socket is ready for an error at the reset
        // alone.
        let client = sent_once_connected(at, (true, super::Timestamping::empty()));
        let sent = super::tcp_info(&client).expect("its counts");
        drop(listener);
        assert!(ready_for(&client, PollFlags::empty()).contains(PollFlags::HUP));
        let ended = super::tcp_info(&client).expect("its counts");
        assert_eq!(
            (ended.state, ended.segments_out),
            (super::TcpState::CLOSE, sent.segments_out)
        );
        assert_eq!(super::TcpState::CLOSE.as_raw(), 7);
        assert_eq!(super::TcpState::CLOSE_WAIT.as_raw(), 8);
    }

    /// Verifies: `TCP_INFO` is TCP's alone, and its structure is read at
    /// the kernel's places. Technique: equivalence partitions -- another
    /// protocol's socket, a structure written whole, one written short.
    /// Oracle: `include/uapi/linux/tcp.h` (the fields' places); a UDP
    /// socket answers an option of TCP's level `EOPNOTSUPP`
    /// (`udp_getsockopt`).
    #[test]
    fn tcp_s_counts_are_read_at_the_kernel_s_places_and_only_of_tcp() {
        let datagram =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("a socket");
        assert_eq!(super::tcp_info(&datagram), Err(Errno::OPNOTSUPP));
        let mut written = [0_u8; super::TCP_INFO_READ];
        written[0] = 1;
        written[100..104].copy_from_slice(&3_u32.to_ne_bytes());
        written[120..128].copy_from_slice(&17_u64.to_ne_bytes());
        written[136..140].copy_from_slice(&5_u32.to_ne_bytes());
        assert_eq!(
            super::TcpInfo::read(&written),
            Some(super::TcpInfo {
                state: super::TcpState::ESTABLISHED,
                bytes_acked: 17,
                segments_out: 5,
                retransmitted: 3,
            })
        );
        assert_eq!(super::TcpInfo::read(&written[..139]), None);
        assert_eq!(super::TcpInfo::read(&[]), None);
    }

    /// The most a segment a socket builds holds on the loopback: its
    /// device's `gso_max_size`, 64 KiB.
    const SEGMENT: u32 = 64 << 10;

    /// A connection on the loopback, its two ends -- the one accepted
    /// from `listener` first -- neither waiting.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn accepted(listener: &std::net::TcpListener) -> (std::net::TcpStream, std::net::TcpStream) {
        let address = listener.local_addr().expect("its address");
        let theirs = std::net::TcpStream::connect(address).expect("connected");
        let (ours, _) = listener.accept().expect("accepted");
        ours.set_nonblocking(true).expect("not waiting");
        theirs.set_nonblocking(true).expect("not waiting");
        (ours, theirs)
    }

    /// The bytes `socket` takes until it takes no more, its peer reading
    /// nothing.
    fn filled(socket: &mut std::net::TcpStream) -> usize {
        use std::io::Write as _;
        let chunk = vec![7_u8; 1 << 16];
        let mut taken = 0;
        while let Ok(count) = socket.write(&chunk) {
            taken += count;
        }
        taken
    }

    /// Verifies: decision 0381 as amended 2026-12-31 (`TCP_NOTSENT_LOWAT`
    /// and `TCP_INFO`'s unsent count for every user). Technique: boundary,
    /// a peer that reads nothing. Oracle: specification, tcp(7).
    ///
    /// A listener's bound on what a socket holds unsent is its accepted
    /// connections' from their accept, read back as it was set; a
    /// connection whose peer reads nothing holds at most that bound and
    /// one segment unsent, and one with no bound what its send buffer
    /// takes, more -- the kernel's count of its unsent bytes says both.
    /// A socket of UDP has neither.
    #[test]
    fn a_tcp_socket_holds_at_most_its_bound_and_a_segment_unsent_and_says_how_much() {
        let bound = 16 << 10;
        let listener =
            std::net::TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bound");
        // None set: the machine's `net.ipv4.tcp_notsent_lowat` holds.
        assert_eq!(super::tcp_notsent_lowat(&listener), Ok(0));
        super::set_tcp_notsent_lowat(&listener, bound).expect("set");
        let (mut ours, _theirs) = accepted(&listener);
        assert_eq!(super::tcp_notsent_lowat(&ours), Ok(bound));
        assert_eq!(super::tcp_unsent_bytes(&ours), Ok(0));
        let taken = filled(&mut ours);
        let unsent = super::tcp_unsent_bytes(&ours).expect("counted");
        assert!(
            unsent > 0 && unsent <= bound + SEGMENT,
            "{unsent} of {taken} unsent"
        );
        // No bound: what the send buffer takes, past the bound and its
        // segment.
        super::set_tcp_notsent_lowat(&listener, u32::MAX).expect("set");
        let (mut ours, _theirs) = accepted(&listener);
        let taken = filled(&mut ours);
        let unsent = super::tcp_unsent_bytes(&ours).expect("counted");
        assert!(unsent > bound + SEGMENT, "{unsent} of {taken} unsent");
        let udp = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bound");
        assert_eq!(
            super::set_tcp_notsent_lowat(&udp, bound),
            Err(Errno::NOPROTOOPT)
        );
        assert!(super::tcp_unsent_bytes(&udp).is_err());
    }

    /// Technique: boundary -- nothing sent, then five bytes. Oracle:
    /// specification, tcp(7) (`TCP_INFO`'s `tcpi_bytes_received`).
    ///
    /// A connection its peer sent nothing on has received nought; once the
    /// peer sends five bytes and they are read, five. A socket of UDP has
    /// no such count.
    #[test]
    fn a_tcp_socket_says_the_bytes_its_peer_sent_it() {
        use std::io::{Read as _, Write as _};
        let listener =
            std::net::TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let (mut ours, mut theirs) = accepted(&listener);
        assert_eq!(super::tcp_received_bytes(&ours), Ok(0));
        theirs.set_nonblocking(false).expect("waiting");
        ours.set_nonblocking(false).expect("waiting");
        theirs.write_all(b"hello").expect("sent");
        let mut read = [0_u8; 5];
        ours.read_exact(&mut read).expect("read");
        assert_eq!(super::tcp_received_bytes(&ours), Ok(5));
        let udp = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bound");
        assert!(super::tcp_received_bytes(&udp).is_err());
    }

    #[test]
    fn a_udp_socket_takes_its_offload_and_its_codepoints_and_another_refuses_them() {
        let udp = crate::net::socket(AddressFamily::INET6, SocketType::DGRAM, None).expect("made");
        super::set_udp_gro(&udp, true).expect("joined");
        super::set_ip_recvtos(&udp, true).expect("told");
        super::set_ipv6_recvtclass(&udp, true).expect("told");
        let unix = crate::net::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("made");
        assert_eq!(super::set_udp_gro(&unix, true), Err(Errno::OPNOTSUPP));
    }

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

    /// Whether this process holds `CAP_NET_ADMIN` (12) in the first user
    /// namespace: effective, and in the namespace that maps every user as
    /// itself.
    fn administers_the_machine() -> bool {
        let status = std::fs::read_to_string("/proc/self/status").expect("its status");
        let effective = status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:"))
            .map(|bits| u64::from_str_radix(bits.trim(), 16).expect("hexadecimal"))
            .expect("its effective capabilities");
        let map = std::fs::read_to_string("/proc/self/uid_map").expect("its users' map");
        effective & 1 << 12 != 0
            && map.split_whitespace().collect::<Vec<_>>() == ["0", "0", "4294967295"]
    }

    /// A buffer asked beyond the system's ceiling is forced only by
    /// `CAP_NET_ADMIN` of the first user namespace -- kept at twice where
    /// the process holds it, refused and left as it was where it does
    /// not --; asked within it, a receive queue is kept at twice and read
    /// back.
    #[test]
    fn a_buffer_is_forced_beyond_the_ceiling_only_by_the_machine_s_administrator() {
        let socket =
            crate::net::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("a socket");
        super::set_socket_recv_buffer_size(&socket, 4096).expect("set");
        assert_eq!(super::socket_recv_buffer_size(&socket), Ok(8192));
        super::set_socket_send_buffer_size(&socket, 4096).expect("set");
        let forced = [
            super::set_socket_recv_buffer_size_forced(&socket, 1 << 24),
            super::set_socket_send_buffer_size_forced(&socket, 1 << 24),
        ];
        let kept = [
            super::socket_recv_buffer_size(&socket),
            super::socket_send_buffer_size(&socket),
        ];
        if administers_the_machine() {
            assert_eq!(forced, [Ok(()), Ok(())]);
            assert_eq!(kept, [Ok(1 << 25), Ok(1 << 25)]);
        } else {
            assert_eq!(forced, [Err(Errno::PERM), Err(Errno::PERM)]);
            assert_eq!(kept, [Ok(8192), Ok(8192)]);
        }
        assert_eq!(
            super::set_socket_recv_buffer_size_forced(&socket, usize::MAX),
            Err(Errno::INVAL)
        );
        assert_eq!(
            super::set_socket_send_buffer_size_forced(&socket, usize::MAX),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn a_send_buffer_is_kept_and_read_back_at_twice_what_is_asked_and_never_below_the_least() {
        let socket =
            crate::net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("a socket");
        let kept = |socket: &std::os::fd::OwnedFd| {
            super::socket_send_buffer_size(socket).expect("read back")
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
    fn a_quiet_connection_s_probes_and_its_user_timeout_are_kept_as_set_rounded_up() {
        // Oracle: tcp(7) -- the kernel keeps a keepalive's times in whole
        // seconds and the user timeout in milliseconds, and reads back what
        // it keeps. Boundaries: a fraction rounds up, never down to none;
        // none at all is refused; more than an `int` is refused before the
        // kernel is asked.
        let socket =
            crate::net::socket(AddressFamily::INET, SocketType::STREAM, None).expect("made");
        assert_eq!(super::socket_keepalive(&socket), Ok(false));
        assert_eq!(super::tcp_user_timeout(&socket), Ok(None));
        super::set_socket_keepalive(&socket, true).expect("set");
        super::set_tcp_keepalive_idle(&socket, Duration::from_millis(1200)).expect("set");
        super::set_tcp_keepalive_interval(&socket, Duration::from_secs(1)).expect("set");
        super::set_tcp_user_timeout(&socket, Some(Duration::from_micros(8_000_500))).expect("set");
        assert_eq!(super::socket_keepalive(&socket), Ok(true));
        assert_eq!(
            super::tcp_keepalive_idle(&socket),
            Ok(Duration::from_secs(2))
        );
        assert_eq!(
            super::tcp_keepalive_interval(&socket),
            Ok(Duration::from_secs(1))
        );
        assert_eq!(
            super::tcp_user_timeout(&socket),
            Ok(Some(Duration::from_millis(8001)))
        );
        super::set_tcp_user_timeout(&socket, None).expect("the kernel's own again");
        assert_eq!(super::tcp_user_timeout(&socket), Ok(None));
        super::set_socket_keepalive(&socket, false).expect("set");
        assert_eq!(super::socket_keepalive(&socket), Ok(false));
        for refused in [Duration::ZERO, Duration::from_secs(u64::MAX), Duration::MAX] {
            assert_eq!(
                super::set_tcp_keepalive_idle(&socket, refused),
                Err(Errno::INVAL)
            );
            assert_eq!(
                super::set_tcp_keepalive_interval(&socket, refused),
                Err(Errno::INVAL)
            );
            assert_eq!(
                super::set_tcp_user_timeout(&socket, Some(refused)),
                Err(Errno::INVAL)
            );
        }
        // The kernel's own most of a keepalive's times.
        assert_eq!(
            super::set_tcp_keepalive_idle(&socket, Duration::from_secs(32_768)),
            Err(Errno::INVAL)
        );
        // Not a TCP socket: no TCP option.
        let datagrams =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        assert!(super::set_tcp_keepalive_idle(&datagrams, Duration::from_secs(1)).is_err());
        assert!(super::tcp_user_timeout(&datagrams).is_err());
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
        assert_eq!(super::set_ipv6_v6only(&four, true), Err(Errno::NOPROTOOPT));
        assert_eq!(super::socket_domain(&socket), Ok(AddressFamily::INET6));
    }

    /// The index of the card a socket is bound to, as the kernel keeps it
    /// (`SO_BINDTOIFINDEX`); nought for none.
    fn bound_index(socket: &std::os::fd::OwnedFd) -> libc::c_int {
        crate::raw::net::getsockopt(
            std::os::fd::AsFd::as_fd(socket),
            libc::SOL_SOCKET,
            libc::SO_BINDTOIFINDEX,
        )
        .expect("read back")
    }

    /// Verifies: REQ-SYSCALL-1. Technique: partition. Oracle: observation.
    #[test]
    fn a_name_no_card_has_is_refused_before_the_kernel_is_asked() {
        let socket =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        for (name, why) in [
            ("", "no name"),
            ("l\0o", "a NUL"),
            ("abcdefghijklmnop", "sixteen bytes"),
            ("atomos-none", "no such card"),
        ] {
            assert_eq!(
                super::set_socket_bindtodevice(&socket, Some(name)),
                Err(Errno::NODEV),
                "{why}"
            );
        }
        assert_eq!(bound_index(&socket), 0, "no refused name bound the socket");
        // A first binding needs no privilege (Linux 5.7), read back as the
        // card's index. That a second binding, or none, needs CAP_NET_RAW
        // is the processes test program's
        // `a_second_binding_needs_cap_net_raw`.
        let loopback =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        assert_eq!(
            super::set_socket_bindtodevice(&loopback, Some("lo")),
            Ok(())
        );
        assert_eq!(bound_index(&loopback), 1);
        let pipe = std::io::pipe().expect("a pipe").0;
        assert_eq!(
            super::set_socket_bindtodevice(&pipe, Some("lo")),
            Err(Errno::NOTSOCK)
        );
    }

    /// Verifies: REQ-SYSCALL-1. Technique: state-transition. Oracle: observation.
    #[test]
    fn a_socket_may_broadcast_once_it_is_set_to_and_not_after() {
        let socket =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        let broadcasts = || -> libc::c_int {
            crate::raw::net::getsockopt(
                std::os::fd::AsFd::as_fd(&socket),
                libc::SOL_SOCKET,
                libc::SO_BROADCAST,
            )
            .expect("read back")
        };
        assert_eq!(broadcasts(), 0);
        super::set_socket_broadcast(&socket, true).expect("set");
        assert_eq!(broadcasts(), 1);
        super::set_socket_broadcast(&socket, false).expect("set");
        assert_eq!(broadcasts(), 0);
        for (ours, theirs) in [
            (libc::SO_BROADCAST, linux_raw_sys::net::SO_BROADCAST),
            (libc::SO_BINDTODEVICE, linux_raw_sys::net::SO_BINDTODEVICE),
            (libc::SO_BINDTOIFINDEX, linux_raw_sys::net::SO_BINDTOIFINDEX),
        ] {
            assert_eq!(ours.cast_unsigned(), theirs);
        }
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
        assert_eq!(super::socket_peercred(&pipe).map(drop), Err(Errno::NOTSOCK));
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

    /// Verifies: REQ-SYSCALL-2. Technique: partition. Oracle: specification.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "its tests send datagrams through the socket filter they judge (ci/raw-datagram-senders.tsv)"
    )]
    fn a_filter_drops_what_it_does_not_keep_before_the_reader_wakes() {
        use crate::net::filter::{Filter, Instruction, Size};
        use crate::net::{RecvFlags, SocketAddrUnix};
        let directory = atomos_testkit::shallow::directory("syscall-sockopt")
            .expect("a directory of the test's own");
        let path = SocketAddrUnix::new(directory.path().join("socket")).expect("short");
        let reader =
            crate::net::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("a socket");
        crate::net::bind(&reader, &path).expect("bound");
        super::set_socket_passcred(&reader, true).expect("credentials asked for");
        // Kept: a message whose first four bytes are "keep"; dropped: any
        // other.
        let program = Filter::new(&[
            Instruction::load(Size::Word, 0),
            Instruction::jump_if_equal(u32::from_be_bytes(*b"keep"), 0, 1),
            Instruction::accept(),
            Instruction::reject(),
        ])
        .expect("a filter");
        crate::net::filter::attach_and_lock(&reader, &program).expect("attached");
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
        // Without asking, no credentials come.
        super::set_socket_passcred(&reader, false).expect("credentials no longer asked for");
        crate::net::sendto(&writer, b"keep it", &path).expect("sent");
        let plain = crate::net::recvmsg(&reader, &mut buffer, RecvFlags::DONTWAIT).expect("came");
        assert_eq!(plain.credentials, None);
        assert_eq!(
            libc::SO_PASSCRED.cast_unsigned(),
            linux_raw_sys::net::SO_PASSCRED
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
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
    )]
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
        assert_eq!(
            read(&sender, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL),
            Ok(255)
        );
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
            Err(Errno::ADDRNOTAVAIL)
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
    fn an_ipv6_multicast_s_card_and_hop_limit_are_set_as_the_kernel_reads_them() {
        let socket =
            crate::net::socket(AddressFamily::INET6, SocketType::DGRAM, None).expect("made");
        let card = || read(&socket, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_IF);
        assert_eq!(card(), Ok(0), "the routes'");
        super::set_ipv6_multicast_if(&socket, 1).expect("the loopback");
        assert_eq!(card(), Ok(1));
        super::set_ipv6_multicast_if(&socket, 0).expect("the routes'");
        assert_eq!(card(), Ok(0));
        assert_eq!(
            super::set_ipv6_multicast_if(&socket, ABSENT),
            Err(Errno::NODEV)
        );
        assert_eq!(
            super::set_ipv6_multicast_if(&socket, u32::MAX),
            Err(Errno::INVAL)
        );
        let hops = || read(&socket, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS);
        assert_eq!(hops(), Ok(1), "the default");
        super::set_ipv6_multicast_hops(&socket, 255).expect("set");
        assert_eq!(hops(), Ok(255));
        assert_eq!(
            super::set_ipv6_multicast_hops(&socket, 256),
            Err(Errno::INVAL)
        );
        assert_eq!(
            super::set_ipv6_multicast_hops(&socket, u32::MAX),
            Err(Errno::INVAL)
        );
    }

    /// An option of `level` and `name` of `socket`, an `int`, as the kernel
    /// says it: what a set option is read back by, the oracle of the
    /// setters' tests (getsockopt(2)).
    fn read(socket: impl std::os::fd::AsFd, level: i32, name: i32) -> Result<i32, Errno> {
        crate::raw::net::getsockopt::<libc::c_int>(socket.as_fd(), level, name)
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
        let not_a_socket = Errno::NOTSOCK;
        assert_eq!(super::socket_type(&pipe), Err(not_a_socket));
        assert_eq!(super::socket_is_listening(&pipe), Err(not_a_socket));
        assert_eq!(super::socket_error(&pipe), Err(not_a_socket));
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
    )]
    fn a_connection_begun_without_waiting_says_its_end_once_and_then_nothing() {
        // Requirement: a connection begun without waiting says, once the
        // socket is writable, whether it was made. Technique: one to a
        // loopback port bound and held by the test but listened on by
        // nothing -- refused at once by the kernel, and no other test's --
        // and one to a listener. Oracle: ECONNREFUSED, read once; nothing
        // for the one made.
        let begun = |address: std::net::SocketAddr| {
            let socket =
                super::super::socket(AddressFamily::INET, SocketType::STREAM, None).expect("made");
            crate::fs::fcntl_setfl(&socket, crate::fs::OFlags::NONBLOCK).expect("not waiting");
            assert_eq!(
                super::super::connect(&socket, &address),
                Err(Errno::INPROGRESS)
            );
            let mut waited = [PollFd::new(&socket, PollFlags::OUT)];
            crate::event::poll(&mut waited, None).expect("answered");
            socket
        };
        let held =
            super::super::socket(AddressFamily::INET, SocketType::STREAM, None).expect("made");
        super::super::bind(&held, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let closed = super::super::getsockname(&held)
            .and_then(std::net::SocketAddr::try_from)
            .expect("its address");
        let refused = begun(closed);
        assert_eq!(super::socket_error(&refused), Ok(Some(Errno::CONNREFUSED)));
        assert_eq!(super::socket_error(&refused), Ok(None));
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let made = begun(listener.local_addr().expect("its address"));
        assert_eq!(super::socket_error(&made), Ok(None));
    }

    /// A listener of the test's own on a Unix stream socket of an abstract
    /// name, `name` and the process's ID, taking `backlog` connections
    /// waiting: its address, and the listener, held by the test.
    fn listening(name: &str, backlog: i32) -> (crate::net::SocketAddrUnix, std::os::fd::OwnedFd) {
        let name = format!("atomos-syscall-{name}-{}", std::process::id());
        let address =
            crate::net::SocketAddrUnix::new_abstract_name(name.as_bytes()).expect("short");
        let listener =
            crate::net::socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("made");
        crate::net::bind(&listener, &address).expect("bound");
        crate::net::listen(&listener, backlog).expect("listening");
        (address, listener)
    }

    /// Verifies: REQ-SYSCALL-117. Technique: boundary, fault-injection. Oracle: specification.
    ///
    /// A listener whose queue of connections stays full holds a connect no
    /// longer than it is given. Inputs: a listener with a backlog of none,
    /// one client already waiting in it; 100 ms, once alone and once with
    /// signals interrupting the wait at 20 ms and 50 ms; and no time at
    /// all. Against Linux's `unix_stream_connect` (`net/unix/af_unix.c`),
    /// which waits for room for the socket's send timeout and then answers
    /// `EAGAIN`, and signal(7), by which a connect with a timeout that a
    /// signal ends answers `EINTR` and is not restarted.
    #[test]
    fn a_connect_to_a_full_queue_ends_when_its_time_is_up() {
        let answer = atomos_testkit::timeout::Timeout::Answer.duration();
        let (address, _listener) = listening("full-queue", 0);
        let _waiting =
            super::connect_unix_stream_within(&address, answer).expect("one waits in the queue");
        let given = Duration::from_millis(100);
        let started = std::time::Instant::now();
        let full = super::connect_unix_stream_within(&address, given);
        let took = started.elapsed();
        assert_eq!(full.err(), Some(Errno::TIMEDOUT));
        assert!(took >= given && took < answer, "{took:?}");
        // Interrupted twice: made again with what is left, never longer in
        // all.
        let sender = crate::event::tests::signalled_at(vec![
            Duration::from_millis(20),
            Duration::from_millis(50),
        ]);
        let started = std::time::Instant::now();
        let interrupted = super::connect_unix_stream_within(&address, given);
        let took = started.elapsed();
        sender.join().expect("the sender ended well");
        assert_eq!(interrupted.err(), Some(Errno::TIMEDOUT));
        assert!(took >= given && took < answer, "{took:?}");
        // No time at all: not tried.
        assert_eq!(
            super::connect_unix_stream_within(&address, Duration::ZERO).err(),
            Some(Errno::TIMEDOUT)
        );
    }

    /// Verifies: REQ-SYSCALL-117. Technique: state-transition, partition. Oracle: observation.
    ///
    /// A stream connected within a time is handed out with neither of its
    /// timeouts set, as the kernel reads them back (`socket_timeout`); a
    /// connect that fails answers what the kernel answered: nothing at a
    /// path, nothing listening at an abstract name.
    #[test]
    fn a_stream_connected_within_a_time_is_handed_out_with_no_timeout() {
        let answer = atomos_testkit::timeout::Timeout::Answer.duration();
        let (address, _listener) = listening("handed-out", 1);
        let stream = super::connect_unix_stream_within(&address, answer).expect("connected");
        assert_eq!(super::socket_timeout(&stream, Timeout::Send), Ok(None));
        assert_eq!(super::socket_timeout(&stream, Timeout::Recv), Ok(None));

        let directory = atomos_testkit::shallow::directory("syscall-sockopt")
            .expect("a directory of the test's own");
        let nowhere =
            crate::net::SocketAddrUnix::new(directory.path().join("none")).expect("short");
        assert_eq!(
            super::connect_unix_stream_within(&nowhere, answer).err(),
            Some(Errno::NOENT)
        );
        let name = format!("atomos-syscall-unheard-{}", std::process::id());
        let unheard =
            crate::net::SocketAddrUnix::new_abstract_name(name.as_bytes()).expect("short");
        assert_eq!(
            super::connect_unix_stream_within(&unheard, answer).err(),
            Some(Errno::CONNREFUSED)
        );
    }

    /// Verifies: REQ-SYSCALL-117. Technique: fault-injection. Oracle: observation.
    ///
    /// The breaker of the stream handed out with no timeout: a connect
    /// bounded as `connect_unix_stream_within` bounds it, its timeout left
    /// set, is read back with that timeout -- so the reading back the
    /// function is held to tells a stream handed out with its timeout from
    /// one without.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the breaker: a connect's timeout left set, read back and never read or written through (CONTRIBUTING.md §5d rule 38)"
    )]
    fn a_connect_that_leaves_its_timeout_set_is_told_by_it() {
        let (address, _listener) = listening("left-set", 1);
        let left = crate::net::socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("made");
        super::set_socket_timeout(&left, Timeout::Send, Some(Duration::from_secs(3))).expect("set");
        crate::net::connect(&left, &address).expect("connected");
        assert_eq!(
            super::socket_timeout(&left, Timeout::Send),
            Ok(Some(Duration::from_secs(3)))
        );
    }

    /// Verifies: REQ-SYSCALL-1. Technique: partition, a socket of a
    /// family's protocol, one of the family's own and no socket. Oracle:
    /// observation.
    /// A netlink socket of netfilter's says its protocol, a Unix stream
    /// socket none, and a descriptor of no socket is refused.
    #[test]
    fn a_socket_says_its_protocol_and_one_of_the_family_s_own_none() {
        let netfilter = crate::net::netlink::socket(
            crate::net::netlink::NETFILTER,
            crate::net::Waiting::Returns,
        )
        .expect("made");
        assert_eq!(
            super::socket_protocol(&netfilter),
            Ok(Some(crate::net::netlink::NETFILTER))
        );
        let (stream, _other) = UnixStream::pair().expect("a pair");
        assert_eq!(super::socket_protocol(&stream), Ok(None));
        let file = std::fs::File::open("/dev/null").expect("opened");
        assert_eq!(super::socket_protocol(&file), Err(Errno::NOTSOCK));
    }
}
