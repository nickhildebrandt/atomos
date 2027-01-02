// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/net/send_recv.rs`,
//! `src/net/send_recv/mod.rs`, `src/net/socket.rs`, `src/net/socketpair.rs`,
//! `src/net/types.rs`; every socket closed on exec and the packet socket are
//! atomos's own.
//!
//! Sockets: made, bound, connected, listened and accepted on, sent and
//! received on -- with descriptors beside the bytes, over a Unix socket
//! (`message`), and the moment the kernel received a datagram --; their
//! addresses, options and protocols; and a host's addresses, as the C
//! library's resolver gives them (`netdb`).
//!
//! Every socket made here is closed when the process executes a program
//! (`SOCK_CLOEXEC`), as the standard library's are: rustix's `socket` left
//! that out unless asked, and no socket of atomos's is ever meant to be
//! inherited by a program it starts.

mod address;
pub mod alg;
pub mod datagrams;
pub mod filter;
pub(crate) mod message;
pub mod netdb;
pub mod netdevice;
pub mod netlink;
pub mod packet;
pub mod sockopt;
mod unread;

use std::os::fd::{AsFd, OwnedFd};

use atomos_syscall_process::Errno;
use bitflags::bitflags;

use crate::raw;

pub(crate) use address::LONGEST;
pub(crate) use address::SocketAddrAlg;
pub use address::{
    SocketAddrAny, SocketAddrLink, SocketAddrPppoe, SocketAddrUnix, SocketAddrVsock, SocketAddress,
};
pub use message::{
    ControlMessages, MAX_DESCRIPTORS, Received, SendFlags, recvmsg, send_vectored, sendmsg,
    sendmsg_to,
};
pub use unread::{IN_FLIGHT_BOUND, UNREAD_DESCRIPTORS, Unread, unread};

/// A socket's address family, `AF_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AddressFamily(u16);

impl AddressFamily {
    /// `AF_UNIX`: a socket on this machine, by a path or an abstract name.
    pub const UNIX: Self = Self::of(libc::AF_UNIX);
    /// `AF_INET`: IPv4.
    pub const INET: Self = Self::of(libc::AF_INET);
    /// `AF_INET6`: IPv6.
    pub const INET6: Self = Self::of(libc::AF_INET6);
    /// `AF_NETLINK`: the kernel's own sockets.
    pub const NETLINK: Self = Self::of(libc::AF_NETLINK);
    /// `AF_PACKET`: frames of a network card.
    pub const PACKET: Self = Self::of(libc::AF_PACKET);
    /// `AF_ALG`: the kernel's crypto API, which `alg` alone opens.
    pub(crate) const ALG: Self = Self::of(libc::AF_ALG);
    /// `AF_PPPOX`: a PPP session over another network's frames -- PPPoE's,
    /// whose protocol, `PX_PROTO_OE`, is the family's own, nought.
    pub const PPPOX: Self = Self::of(libc::AF_PPPOX);
    /// `AF_VSOCK`: a connection between a virtual machine and its host
    /// (vsock(7)), each end named by its machine's context ID and a port.
    pub const VSOCK: Self = Self::of(libc::AF_VSOCK);

    /// The family of the C library's number.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "every AF_* is a `sa_family_t`, 16 bits, the C library declares as an int"
    )]
    const fn of(family: libc::c_int) -> Self {
        Self(family.cast_unsigned() as u16)
    }

    /// The family the kernel wrote.
    pub(crate) const fn from_raw(family: u16) -> Self {
        Self(family)
    }

    /// The number itself.
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }
}

/// A socket's type, `SOCK_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketType(i32);

impl SocketType {
    /// `SOCK_STREAM`: a connection's stream of bytes.
    pub const STREAM: Self = Self(libc::SOCK_STREAM);
    /// `SOCK_DGRAM`: datagrams.
    pub const DGRAM: Self = Self(libc::SOCK_DGRAM);
    /// `SOCK_RAW`: what the protocol below carries, whole.
    pub const RAW: Self = Self(libc::SOCK_RAW);
    /// `SOCK_SEQPACKET`: a connection's records, each kept whole.
    pub const SEQPACKET: Self = Self(libc::SOCK_SEQPACKET);

    /// The type the kernel wrote.
    pub(crate) const fn from_raw(kind: i32) -> Self {
        Self(kind)
    }
}

/// A protocol of a family (`IPPROTO_*`, `ETH_P_*`, `NETLINK_*`): never
/// nought, which is "the family's own" and is said as `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Protocol(u32);

impl Protocol {
    /// The protocol of the C library's number.
    const fn of(protocol: libc::c_int) -> Self {
        Self(protocol.cast_unsigned())
    }

    /// The number itself, as `socket(2)` takes it.
    #[must_use]
    pub const fn as_raw(self) -> u32 {
        self.0
    }
}

/// IP's own protocols.
pub mod ipproto {
    use super::Protocol;

    /// `IPPROTO_RAW`: datagrams whose IP header the sender writes.
    pub const RAW: Protocol = Protocol::of(libc::IPPROTO_RAW);
}

/// The protocols of a packet socket, `ETH_P_*`, in the network's order as
/// packet(7) takes them.
pub mod eth {
    use super::Protocol;

    /// `ETH_P_IP`: IPv4's frames.
    pub const IP: Protocol = network_order(libc::ETH_P_IP);
    /// `ETH_P_ARP`: ARP's frames (RFC 826), an address probed among them
    /// (RFC 5227).
    pub const ARP: Protocol = network_order(libc::ETH_P_ARP);
    /// `ETH_P_ALL`: every frame.
    pub const ALL: Protocol = network_order(libc::ETH_P_ALL);
    /// `ETH_P_PPP_DISC`: PPPoE's discovery frames (RFC 2516).
    pub const PPP_DISC: Protocol = network_order(libc::ETH_P_PPP_DISC);
    /// `ETH_P_PPP_SES`: PPPoE's session frames (RFC 2516).
    pub const PPP_SES: Protocol = network_order(libc::ETH_P_PPP_SES);
    /// `ETH_P_LLDP`: LLDP's frames (IEEE 802.1AB), a link's neighbours
    /// announcing themselves.
    pub const LLDP: Protocol = network_order(libc::ETH_P_LLDP);

    /// An `ETH_P_*`, a 16-bit number, in the network's order.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "every ETH_P_* is a 16-bit number the C library declares as an int"
    )]
    pub(super) const fn network_order(protocol: libc::c_int) -> Protocol {
        Protocol((protocol.cast_unsigned() as u16).to_be() as u32)
    }
}

bitflags! {
    /// `MSG_*` of a receive.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct RecvFlags: u32 {
        /// `MSG_DONTWAIT`: this receive does not wait.
        const DONTWAIT = libc::MSG_DONTWAIT.cast_unsigned();
        /// `MSG_TRUNC`: the length of the whole datagram said, however much
        /// of it the buffer took.
        const TRUNC = libc::MSG_TRUNC.cast_unsigned();
        /// `MSG_PEEK`: what came is read and left to be read again.
        const PEEK = libc::MSG_PEEK.cast_unsigned();
    }
}

/// Whether a socket's calls wait for what they ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Waiting {
    /// They wait, as socket(2) makes a socket.
    Blocks,
    /// `SOCK_NONBLOCK`: a call that would wait answers [`Errno::AGAIN`]
    /// instead -- a socket read from as an event loop says it is ready.
    Returns,
}

impl Waiting {
    /// The bits `socket(2)`'s type takes for it.
    const fn bits(self) -> libc::c_int {
        match self {
            Self::Blocks => 0,
            Self::Returns => libc::SOCK_NONBLOCK,
        }
    }
}

/// `socket(2)`: a socket, closed when the process executes a program.
///
/// # Errors
///
/// What the kernel answered: `EAFNOSUPPORT` for a family it has not, [`Errno::PERM`] for a raw socket
/// without `CAP_NET_RAW`.
pub fn socket(
    family: AddressFamily,
    kind: SocketType,
    protocol: Option<Protocol>,
) -> Result<OwnedFd, Errno> {
    socket_waiting(family, kind, protocol, Waiting::Blocks)
}

/// `socket(2)`: a socket as [`socket`] makes one, its calls waiting as
/// `waiting` says -- [`Waiting::Returns`] for an event loop's listener or
/// datagram socket.
///
/// # Errors
///
/// As [`socket`].
pub fn socket_waiting(
    family: AddressFamily,
    kind: SocketType,
    protocol: Option<Protocol>,
    waiting: Waiting,
) -> Result<OwnedFd, Errno> {
    raw::net::socket(
        i32::from(family.0),
        kind.0 | libc::SOCK_CLOEXEC | waiting.bits(),
        protocol.map_or(0, |protocol| protocol.0.cast_signed()),
    )
}

/// `socketpair(2)`: two sockets of a Unix family connected to each other,
/// each closed when the process executes a program -- a parent's end and
/// the end it hands a helper.
///
/// # Errors
///
/// What the kernel answered: `EOPNOTSUPP` for a family that has no pairs.
pub fn socketpair(
    family: AddressFamily,
    kind: SocketType,
    protocol: Option<Protocol>,
) -> Result<(OwnedFd, OwnedFd), Errno> {
    socketpair_waiting(family, kind, protocol, Waiting::Blocks)
}

/// `socketpair(2)`: two sockets as [`socketpair`] makes them, their calls
/// waiting as `waiting` says -- [`Waiting::Returns`] for an event loop's
/// end, made so at its creation: no `fcntl` after, a call a confined
/// program's filter may refuse.
///
/// # Errors
///
/// As [`socketpair`].
pub fn socketpair_waiting(
    family: AddressFamily,
    kind: SocketType,
    protocol: Option<Protocol>,
    waiting: Waiting,
) -> Result<(OwnedFd, OwnedFd), Errno> {
    raw::net::socketpair(
        i32::from(family.0),
        kind.0 | libc::SOCK_CLOEXEC | waiting.bits(),
        protocol.map_or(0, |protocol| protocol.0.cast_signed()),
    )
}

/// `bind(2)`: the socket given its address.
///
/// # Errors
///
/// What the kernel answered: [`Errno::ADDRINUSE`]
/// for one taken.
pub fn bind(socket: impl AsFd, address: &impl SocketAddress) -> Result<(), Errno> {
    raw::net::bind(socket.as_fd(), address.encoded().bytes())
}

/// `connect(2)`: the socket connected to an address.
///
/// # Errors
///
/// What the kernel answered: `ECONNREFUSED` where nothing listens there.
pub fn connect(socket: impl AsFd, address: &impl SocketAddress) -> Result<(), Errno> {
    raw::net::connect(socket.as_fd(), address.encoded().bytes())
}

/// `listen(2)`: the socket made to take connections, `backlog` of them
/// waiting at most.
///
/// # Errors
///
/// What the kernel answered.
pub fn listen(socket: impl AsFd, backlog: i32) -> Result<(), Errno> {
    raw::net::listen(socket.as_fd(), backlog)
}

/// `shutdown(2)` of the socket's reading: what its peer sent before is
/// still read, and then its end; what the peer sends after is refused
/// (`EPIPE`, on a Unix stream). It is the socket's, not the descriptor's:
/// every copy of the descriptor reads no more.
///
/// # Errors
///
/// What the kernel answered: `ENOTSOCK` where it is no socket.
pub fn shutdown_reading(socket: impl AsFd) -> Result<(), Errno> {
    raw::net::shutdown(socket.as_fd(), libc::SHUT_RD)
}

/// `ioctl(SIOCOUTQ)`: what `socket` wrote that its peer has not taken
/// yet. For a Unix stream socket it is the memory of the writes the peer
/// has not read whole (unix(7); `unix_outq_len`, `net/unix/af_unix.c`):
/// nought once the peer has read everything written.
///
/// # Errors
///
/// What the kernel answered: `ENOTTY` for a descriptor no socket.
pub fn ioctl_siocoutq(socket: impl AsFd) -> Result<u32, Errno> {
    raw::fs::ioctl_int(socket.as_fd(), raw::fs::IntRequest::Unsent)
}

/// `accept4(2)`: the next connection taken, closed when the process
/// executes a program.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for a socket that does not
/// listen.
pub fn accept(socket: impl AsFd) -> Result<OwnedFd, Errno> {
    raw::net::accept4(socket.as_fd(), libc::SOCK_CLOEXEC)
}

/// `accept4(2)`: the next connection taken, with its peer's address, closed
/// when the process executes a program, its calls waiting as `waiting`
/// says -- [`Waiting::Returns`] for an event loop's connection, which
/// needs no `fcntl` after. The address is the one the kernel wrote at the
/// connection: for a vsock connection the context ID the host's kernel gave
/// the peer's machine ([`SocketAddrVsock::cid`]), which no peer says of
/// itself.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for a socket that does not
/// listen, [`Errno::AGAIN`] where the socket does not wait and no
/// connection is there, `ECONNABORTED` for one the peer reset
/// before it was taken, `EMFILE` where the process has as many descriptors
/// as it may -- the connection is left waiting.
pub fn accept_from(socket: impl AsFd, waiting: Waiting) -> Result<(OwnedFd, SocketAddrAny), Errno> {
    let mut bytes = [0_u8; LONGEST];
    let (connection, length) = raw::net::accept4_from(
        socket.as_fd(),
        libc::SOCK_CLOEXEC | waiting.bits(),
        &mut bytes,
    )?;
    Ok((connection, SocketAddrAny::written(bytes, length)))
}

/// `getsockname(2)`: the address the socket is bound to.
///
/// # Errors
///
/// What the kernel answered.
pub fn getsockname(socket: impl AsFd) -> Result<SocketAddrAny, Errno> {
    let mut bytes = [0_u8; LONGEST];
    let length = raw::net::getsockname(socket.as_fd(), &mut bytes)?;
    Ok(SocketAddrAny::written(bytes, length))
}

/// `sendto(2)`: `data` sent to `address`; how much was.
///
/// # Errors
///
/// What the kernel answered: [`Errno::NOBUFS`] where a netlink socket's
/// queue is full.
pub fn sendto(
    socket: impl AsFd,
    data: &[u8],
    address: &impl SocketAddress,
) -> Result<usize, Errno> {
    raw::net::sendto(socket.as_fd(), data, address.encoded().bytes())
}

/// `send(2)`: `data` sent to where the socket is connected or bound --
/// a packet socket's whole frame out of the card it is bound to, naming no
/// other; a stream's bytes, or one record of a `SOCK_SEQPACKET` socket,
/// kept whole; how much was. A peer gone is said as `EPIPE`, never by
/// `SIGPIPE`.
///
/// # Errors
///
/// What the kernel answered: `ENXIO` for a packet socket bound to no card,
/// `EDESTADDRREQ` for a datagram socket connected nowhere, `EPIPE` where
/// the peer has closed its end.
pub fn send(socket: impl AsFd, data: &[u8]) -> Result<usize, Errno> {
    raw::net::send(socket.as_fd(), data)
}

/// `socket(AF_PACKET)` that hears no frame, its filter attached and locked
/// ([`filter::attach_and_lock`]), then bound to `link`'s protocol and card:
/// from its first frame on it hears only that protocol on that card, and
/// of it only what the filter keeps. A packet socket made with its protocol
/// hears every card's frames of it until it is bound, and keeps them
/// queued; made with none, it hears nothing until the bind, so that no
/// frame of another card is ever in its queue. Its calls wait as `waiting`
/// says; it is closed when the process executes a program.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] without `CAP_NET_RAW`,
/// [`Errno::NODEV`] for no card of `link`'s index, and
/// `ESOCKTNOSUPPORT` for a kind no packet socket is (one is
/// [`SocketType::RAW`], whose frames are whole, or
/// [`SocketType::DGRAM`], whose frames start past their link's header).
///
/// A card that is down takes the bind, and the socket's first receive
/// answers `ENETDOWN` instead of a frame. What the socket is from then on
/// is its holder's to keep: a later `bind` moves it to another card, and a
/// `sendto` or `sendmsg` naming another card's address sends there -- a
/// holder that must not, such as an engine, is kept from both by its
/// seccomp filter (roadmap M21.6), which lets it `send` alone: `sendto`
/// with no address.
pub fn packet_socket(
    kind: SocketType,
    link: &SocketAddrLink,
    filter: &filter::Filter,
    waiting: Waiting,
) -> Result<OwnedFd, Errno> {
    let socket = raw::net::socket(
        libc::AF_PACKET,
        kind.0 | libc::SOCK_CLOEXEC | waiting.bits(),
        0,
    )?;
    filter::attach_and_lock(&socket, filter)?;
    bind(&socket, link)?;
    Ok(socket)
}

/// `recv(2)`: what came, up to the buffer's length: how many bytes were
/// put in the buffer, and the count the kernel returned, its full length --
/// with [`RecvFlags::TRUNC`], on a datagram or a record socket, the whole
/// datagram's or record's, more than the buffer where it cut it; otherwise
/// the first. [`recvmsg`]'s [`Received`] says the same pair as `length`
/// and `full_length`.
///
/// # Errors
///
/// What the kernel answered: [`Errno::AGAIN`] where nothing came and the
/// receive does not wait.
pub fn recv(
    socket: impl AsFd,
    buffer: &mut [u8],
    flags: RecvFlags,
) -> Result<(usize, usize), Errno> {
    let (came, _) = raw::net::recvfrom(socket.as_fd(), buffer, flags.bits().cast_signed(), None)?;
    Ok((came.min(buffer.len()), came))
}

/// `recvfrom(2)`: [`recv`], and the address it came from, where the
/// family has one.
///
/// # Errors
///
/// What the kernel answered.
pub fn recvfrom(
    socket: impl AsFd,
    buffer: &mut [u8],
    flags: RecvFlags,
) -> Result<(usize, usize, Option<SocketAddrAny>), Errno> {
    let mut bytes = [0_u8; LONGEST];
    let (came, length) = raw::net::recvfrom(
        socket.as_fd(),
        buffer,
        flags.bits().cast_signed(),
        Some(&mut bytes),
    )?;
    let from = (length > 0).then(|| SocketAddrAny::written(bytes, length));
    Ok((came.min(buffer.len()), came, from))
}

/// Which way of a socket [`shutdown`] ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Shutdown {
    /// `SHUT_RD`: nothing more is received -- a listening socket accepts
    /// no more, and an accept waiting on it ends with [`Errno::INVAL`].
    Read,
    /// `SHUT_WR`: nothing more is sent; the peer reads the end of the
    /// stream.
    Write,
    /// `SHUT_RDWR`: both.
    Both,
}

impl Shutdown {
    /// The number `shutdown(2)` takes.
    const fn raw(self) -> i32 {
        match self {
            Self::Read => libc::SHUT_RD,
            Self::Write => libc::SHUT_WR,
            Self::Both => libc::SHUT_RDWR,
        }
    }
}

/// `shutdown(2)`: one way of a socket ended, or both, for every descriptor
/// of it -- unlike a close, which ends nothing while another descriptor or
/// a thread's call still holds the socket.
///
/// # Errors
///
/// What the kernel answered: `ENOTCONN` for a socket neither connected nor
/// listening.
pub fn shutdown(socket: impl AsFd, how: Shutdown) -> Result<(), Errno> {
    raw::net::shutdown(socket.as_fd(), how.raw())
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::unix::net::UnixStream;

    use atomos_syscall_process::Errno;
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::netlink::SocketAddrNetlink;
    use super::{
        AddressFamily, Received, RecvFlags, Shutdown, SocketAddrAlg, SocketAddrUnix,
        SocketAddrVsock, SocketAddress as _, SocketType, Waiting, eth, ipproto, sockopt,
    };
    use crate::time::{ClockId, Timespec};

    /// State transitions, oracle unix(7): a Unix stream socket's writes
    /// count as unsent until its peer has read them, part read is still
    /// unsent, and once the peer has read all, nothing is; a descriptor no
    /// socket refuses the request.
    #[test]
    fn what_a_unix_stream_wrote_is_unsent_until_its_peer_has_read_it() {
        let (mut ours, mut theirs) = UnixStream::pair().expect("a pair");
        assert_eq!(super::ioctl_siocoutq(&ours), Ok(0));
        ours.write_all(b"ten bytes!").expect("written");
        assert!(super::ioctl_siocoutq(&ours).expect("asked") > 0);
        let mut read = [0_u8; 10];
        theirs.read_exact(&mut read[..4]).expect("part read");
        assert!(super::ioctl_siocoutq(&ours).expect("asked") > 0);
        theirs.read_exact(&mut read[4..]).expect("the rest read");
        assert_eq!(&read, b"ten bytes!");
        assert_eq!(super::ioctl_siocoutq(&ours), Ok(0));
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        assert_eq!(super::ioctl_siocoutq(&reader), Err(Errno::NOTTY));
    }

    /// A control message as the kernel writes one on x86-64: its length,
    /// which counts the 16 bytes of its header, its level, its type, then
    /// its data, padded to the next multiple of eight.
    fn control_message(level: i32, kind: i32, data: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(16 + data.len()).to_ne_bytes());
        bytes.extend_from_slice(&level.to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(data);
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        bytes
    }

    /// A `struct timespec`'s bytes.
    fn timespec(seconds: i64, nanoseconds: i64) -> Vec<u8> {
        [seconds.to_ne_bytes(), nanoseconds.to_ne_bytes()].concat()
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_listener_that_does_not_wait_accepts_with_the_peer_s_address_or_answers_again() {
        let listener = super::socket_waiting(
            AddressFamily::INET,
            SocketType::STREAM,
            None,
            Waiting::Returns,
        )
        .expect("made");
        super::bind(&listener, &SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("bound");
        super::listen(&listener, 4).expect("listening");
        // Nothing queued: the accept does not wait.
        assert_eq!(
            super::accept_from(&listener, Waiting::Returns).map(|_| ()),
            Err(Errno::AGAIN)
        );
        let address = SocketAddr::try_from(super::getsockname(&listener).expect("its address"))
            .expect("IPv4");
        let mut client = std::net::TcpStream::connect(address).expect("connected");
        let (accepted, peer) = super::accept_from(&listener, Waiting::Returns).expect("accepted");
        assert_eq!(
            SocketAddr::try_from(peer).expect("IPv4"),
            client.local_addr().expect("the client's address")
        );
        // The connection does not wait either: nothing to read yet.
        let mut room = [0; 4];
        assert_eq!(crate::io::read(&accepted, &mut room), Err(Errno::AGAIN));
        client.write_all(b"ping").expect("written");
        let mut accepted = std::fs::File::from(accepted);
        accepted.read_exact(&mut room).expect("read");
        assert_eq!(&room, b"ping");
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "its tests send the datagrams, netlink requests and frames the module's calls are judged by (ci/raw-datagram-senders.tsv)"
    )]
    fn a_datagram_carries_the_moment_the_kernel_received_it() {
        for (family, receiving, sending) in [
            (
                AddressFamily::INET,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            ),
            (
                AddressFamily::INET6,
                SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
            ),
        ] {
            let receiver = super::socket(family, SocketType::DGRAM, None).expect("made");
            super::bind(&receiver, &receiving).expect("bound");
            sockopt::set_socket_timestampns(&receiver, true).expect("asked");
            let at = SocketAddr::try_from(super::getsockname(&receiver).expect("its address"))
                .expect("IP");
            let sender = super::socket(family, SocketType::DGRAM, None).expect("made");
            super::bind(&sender, &sending).expect("bound");
            let before = crate::time::clock_gettime(ClockId::Realtime).expect("read");
            assert_eq!(super::sendto(&sender, b"stamped", &at), Ok(7));
            let mut buffer = [0_u8; 48];
            let message =
                super::recvmsg(&receiver, &mut buffer, RecvFlags::empty()).expect("received");
            let after = crate::time::clock_gettime(ClockId::Realtime).expect("read");
            assert_eq!((message.length, message.full_length), (7, 7));
            assert_eq!(&buffer[..7], b"stamped");
            assert_eq!(
                message.from.map(SocketAddr::try_from),
                Some(Ok(SocketAddr::try_from(
                    super::getsockname(&sender).expect("its address")
                )
                .expect("IP")))
            );
            let time = message.time.expect("stamped");
            assert!(
                before <= time && time <= after,
                "{before:?} {time:?} {after:?}"
            );
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "its tests send the datagrams, netlink requests and frames the module's calls are judged by (ci/raw-datagram-senders.tsv)"
    )]
    fn a_socket_not_asked_for_the_moment_says_none_and_a_cut_datagram_is_said() {
        let receiver = super::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        super::bind(&receiver, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let at = super::getsockname(&receiver).expect("its address");
        let sender = super::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        let datagram = b"longer than the eight bytes the buffer takes";
        super::sendto(&sender, datagram, &at).expect("sent");
        let mut buffer = [0_u8; 8];
        let message = super::recvmsg(&receiver, &mut buffer, RecvFlags::TRUNC).expect("received");
        assert_eq!(
            (message.length, message.full_length, message.time),
            (8, datagram.len(), None)
        );
        assert_eq!(&buffer, b"longer t");
        // Asked, then no longer: none again.
        sockopt::set_socket_timestampns(&receiver, true).expect("asked");
        sockopt::set_socket_timestampns(&receiver, false).expect("unasked");
        super::sendto(&sender, b"x", &at).expect("sent");
        assert_eq!(
            super::recvmsg(&receiver, &mut buffer, RecvFlags::empty()).map(|got| got.time),
            Ok(None)
        );
        assert_eq!(
            super::recvmsg(&receiver, &mut buffer, RecvFlags::DONTWAIT).map(|got| got.length),
            Err(Errno::AGAIN)
        );
    }

    /// Technique: scenario. Oracle: unix(7), "Autobind feature": a
    /// datagram socket bound by its family alone is given an abstract name
    /// of five hexadecimal digits by the kernel, which a server it sends
    /// to answers -- and a socket connected to that server takes no
    /// datagram of a third socket's (`EPERM`), whatever address it names.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "its tests send the datagrams, netlink requests and frames the module's calls are judged by (ci/raw-datagram-senders.tsv)"
    )]
    fn a_socket_bound_by_its_family_alone_is_named_by_the_kernel_and_answered_there() {
        let name = format!("atomos-syscall-autobind-{}", std::process::id());
        let server_address = SocketAddrUnix::new_abstract_name(name.as_bytes()).expect("short");
        let server = super::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("made");
        super::bind(&server, &server_address).expect("bound");
        let client = super::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("made");
        super::bind(&client, &SocketAddrUnix::autobind()).expect("named by the kernel");
        super::connect(&client, &server_address).expect("connected");
        let named = super::getsockname(&client).expect("its name");
        let encoded = named.encoded();
        let bytes = encoded.bytes();
        assert_eq!(bytes.len(), 2 + 1 + 5, "{bytes:?}");
        assert_eq!(bytes[2], 0, "an abstract name");
        assert!(bytes[3..].iter().all(u8::is_ascii_hexdigit), "{bytes:?}");
        assert_eq!(super::send(&client, b"PING"), Ok(4));
        let mut buffer = [0_u8; 16];
        let (length, _, from) =
            super::recvfrom(&server, &mut buffer, RecvFlags::empty()).expect("received");
        assert_eq!(&buffer[..length], b"PING");
        let from = from.expect("an address to answer to");
        assert_eq!(from, named);
        assert_eq!(super::sendto(&server, b"PONG", &from), Ok(4));
        assert_eq!(
            super::recv(&client, &mut buffer, RecvFlags::empty()),
            Ok((4, 4))
        );
        assert_eq!(&buffer[..4], b"PONG");
        let stranger = super::socket(AddressFamily::UNIX, SocketType::DGRAM, None).expect("made");
        assert_eq!(
            super::sendto(&stranger, b"forged", &named),
            Err(Errno::PERM),
            "a connected datagram socket takes its peer's alone"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn records_of_a_sequenced_socket_are_sent_and_received_whole() {
        // The time service's steerer is asked over such a socket: a
        // listener, a connection accepted, each record received as one,
        // one longer than the buffer said cut, and its peer known.
        let name = format!("atomos-syscall-records-{}", std::process::id());
        let address = SocketAddrUnix::new_abstract_name(name.as_bytes()).expect("short");
        let listener =
            super::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("made");
        super::bind(&listener, &address).expect("bound");
        super::listen(&listener, 1).expect("listening");
        let client = super::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("made");
        super::connect(&client, &address).expect("connected");
        let accepted = super::accept(&listener).expect("accepted");
        assert_eq!(super::send(&client, b"first"), Ok(5));
        assert_eq!(super::send(&client, b"second record"), Ok(13));
        let mut buffer = [0_u8; 8];
        assert_eq!(
            super::recv(&accepted, &mut buffer, RecvFlags::TRUNC),
            Ok((5, 5))
        );
        assert_eq!(&buffer[..5], b"first");
        let received: Received =
            super::recvmsg(&accepted, &mut buffer, RecvFlags::TRUNC).expect("received");
        assert_eq!((received.length, received.full_length), (8, 13));
        assert_eq!(
            sockopt::socket_peercred(&accepted).map(|peer| peer.uid),
            Ok(crate::process::geteuid())
        );
        // A peer gone is an error, not a signal. Shut down, not only
        // closed: a child another test forks in this process holds a copy
        // of every descriptor until it execs, and a copy would keep the
        // peer alive; shutting down acts on the socket itself.
        super::shutdown(&accepted, Shutdown::Both).expect("shut down");
        drop(accepted);
        assert_eq!(super::send(&client, b"late"), Err(Errno::PIPE));
    }

    /// Verifies: REQ-SYSCALL-106. Technique: scenario. Oracle: observation.
    /// The kernel says the peer's address: the one its socket is bound to.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_connection_accepted_with_its_address_names_the_peer_s_own() {
        let listener = super::socket(AddressFamily::INET, SocketType::STREAM, None).expect("made");
        super::bind(&listener, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bound");
        super::listen(&listener, 1).expect("listening");
        let at = super::getsockname(&listener).expect("its address");
        let client = super::socket(AddressFamily::INET, SocketType::STREAM, None).expect("made");
        super::connect(&client, &at).expect("connected");
        let (accepted, from) = super::accept_from(&listener, Waiting::Blocks).expect("accepted");
        assert_eq!(
            SocketAddrV4::try_from(from),
            SocketAddrV4::try_from(super::getsockname(&client).expect("its address"))
        );
        assert_eq!(super::send(&client, b"one"), Ok(3));
        let mut buffer = [0_u8; 3];
        assert_eq!(
            super::recv(&accepted, &mut buffer, RecvFlags::empty()),
            Ok((3, 3))
        );
        // A socket that does not listen accepts nothing, with or without
        // the address asked for.
        let lone = super::socket(AddressFamily::INET, SocketType::STREAM, None).expect("made");
        assert_eq!(
            super::accept_from(&lone, Waiting::Blocks).map(drop),
            Err(Errno::INVAL)
        );
    }

    /// Verifies: REQ-SYSCALL-106. Technique: boundary. Oracle: observation.
    /// The kernel, against vsock(7): a port below 1024 is bound only with
    /// `CAP_NET_BIND_SERVICE`, and `VMADDR_PORT_ANY` is one it chooses
    /// above them.
    /// Any port above the reserved ones is chosen for a socket bound to
    /// none; that port 1023 is refused without the capability is the
    /// `processes` target's
    /// `a_vsock_port_below_1024_is_refused_without_the_capability`.
    #[test]
    fn a_vsock_socket_bound_to_any_port_gets_one_above_the_reserved_ones() {
        let chosen = super::socket(AddressFamily::VSOCK, SocketType::STREAM, None).expect("made");
        super::bind(
            &chosen,
            &SocketAddrVsock::new(SocketAddrVsock::ANY_CID, SocketAddrVsock::ANY_PORT),
        )
        .expect("bound");
        let bound = SocketAddrVsock::try_from(super::getsockname(&chosen).expect("its address"))
            .expect("a vsock address");
        assert_eq!(bound.cid(), SocketAddrVsock::ANY_CID);
        assert!(
            (1024..SocketAddrVsock::ANY_PORT).contains(&bound.port()),
            "{bound:?}"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_listener_shut_ends_an_accept_and_a_stream_shut_for_writing_ends_its_peer_s_reading() {
        // A listener of each kind the time service and its tests use, an
        // accept on another thread: shut for reading, the accept ends with
        // `EINVAL`, whether it was already waiting or came after.
        let name = format!("atomos-syscall-shut-{}", std::process::id());
        let unix = SocketAddrUnix::new_abstract_name(name.as_bytes()).expect("short");
        let sequenced =
            super::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("made");
        super::bind(&sequenced, &unix).expect("bound");
        let streamed = super::socket(AddressFamily::INET, SocketType::STREAM, None).expect("made");
        super::bind(&streamed, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bound");
        for (listener, how) in [(&sequenced, Shutdown::Read), (&streamed, Shutdown::Both)] {
            super::listen(listener, 1).expect("listening");
            std::thread::scope(|scope| {
                let accepting = scope.spawn(|| super::accept(listener).map(drop));
                super::shutdown(listener, how).expect("shut");
                assert_eq!(accepting.join().expect("ended"), Err(Errno::INVAL));
            });
        }
        // A connection shut for writing: its peer reads the end, and may
        // still write back.
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
        super::shutdown(&ours, Shutdown::Write).expect("shut");
        let mut buffer = [0_u8; 4];
        assert_eq!(
            super::recv(&theirs, &mut buffer, RecvFlags::empty()),
            Ok((0, 0))
        );
        assert_eq!(super::send(&theirs, b"back"), Ok(4));
        assert_eq!(
            super::recv(&ours, &mut buffer, RecvFlags::empty()),
            Ok((4, 4))
        );
        // A socket neither connected nor listening has nothing to shut.
        let lone = super::socket(AddressFamily::INET, SocketType::STREAM, None).expect("made");
        assert_eq!(super::shutdown(&lone, Shutdown::Read), Err(Errno::NOTCONN));
    }

    #[test]
    fn the_moment_is_read_past_other_messages_and_never_past_the_buffer() {
        let stamp = control_message(libc::SOL_SOCKET, libc::SCM_TIMESTAMPNS, &timespec(17, 42));
        assert_eq!(
            super::message::ControlMessages::of(&stamp).time,
            Some(Timespec {
                tv_sec: 17,
                tv_nsec: 42
            })
        );
        // Another level's message first, its data not a multiple of eight.
        let other = control_message(libc::IPPROTO_IP, libc::IP_TTL, &64_i32.to_ne_bytes());
        assert_eq!(other.len(), 24);
        let both = [other.clone(), stamp.clone()].concat();
        assert_eq!(
            super::message::ControlMessages::of(&both)
                .time
                .map(|time| time.tv_sec),
            Some(17)
        );
        // The socket level's other messages are not the moment.
        let rights = control_message(libc::SOL_SOCKET, libc::SCM_RIGHTS, &3_i32.to_ne_bytes());
        assert_eq!(super::message::ControlMessages::of(&rights).time, None);
        // None, a header cut short, a length shorter than its header, one
        // longer than what is left, a moment's data cut short.
        assert_eq!(super::message::ControlMessages::of(&[]).time, None);
        assert_eq!(super::message::ControlMessages::of(&stamp[..10]).time, None);
        let mut short = stamp.clone();
        short[..8].copy_from_slice(&8_usize.to_ne_bytes());
        assert_eq!(super::message::ControlMessages::of(&short).time, None);
        assert_eq!(super::message::ControlMessages::of(&stamp[..31]).time, None);
        let mut cut = stamp.clone();
        cut[..8].copy_from_slice(&24_usize.to_ne_bytes());
        assert_eq!(super::message::ControlMessages::of(&cut[..24]).time, None);
        // A last message whose padding the buffer does not hold ends it.
        assert_eq!(super::message::ControlMessages::of(&other[..20]).time, None);
        let mut unpadded = other.clone();
        unpadded[..8].copy_from_slice(&20_usize.to_ne_bytes());
        assert_eq!(
            super::message::ControlMessages::of(&unpadded[..20]).time,
            None
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_control_messages_are_read_without_a_panic_and_a_moment_after_them_is_found(
            noise in proptest::collection::vec(any::<u8>(), 0..96),
            seconds in any::<i64>(),
            nanoseconds in 0_i64..1_000_000_000,
        ) {
            let _ = super::message::ControlMessages::of(&noise).time;
            let level = control_message(libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT, &noise);
            let stamp = control_message(
                libc::SOL_SOCKET,
                libc::SCM_TIMESTAMPNS,
                &timespec(seconds, nanoseconds),
            );
            prop_assert_eq!(
                super::message::ControlMessages::of(&[level, stamp].concat()).time,
                Some(Timespec { tv_sec: seconds, tv_nsec: nanoseconds })
            );
        }
    }

    #[test]
    fn a_socket_whose_reading_is_shut_reads_what_was_sent_and_refuses_more() {
        let (mut reading, mut peer) = std::os::unix::net::UnixStream::pair().expect("a pair");
        peer.write_all(b"before").expect("sent");
        super::shutdown_reading(&reading).expect("shut");
        let refused = peer.write_all(b"after").expect_err("refused");
        assert_eq!(refused.kind(), std::io::ErrorKind::BrokenPipe);
        let mut read = Vec::new();
        reading.read_to_end(&mut read).expect("read to its end");
        assert_eq!(read, b"before");
        // No socket: a pipe's end.
        let (end, _other) = std::io::pipe().expect("a pipe");
        assert_eq!(super::shutdown_reading(&end), Err(Errno::NOTSOCK));
    }

    #[test]
    fn a_pair_of_records_keeps_each_record_whole_and_closes_on_execution() {
        use crate::io::{FdFlags, fcntl_getfd};
        use crate::net::{SendFlags, sendmsg};

        let (one, other) =
            super::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None).expect("made");
        for end in [&one, &other] {
            assert!(
                fcntl_getfd(end)
                    .expect("its flags")
                    .contains(FdFlags::CLOEXEC)
            );
        }
        assert_eq!(sendmsg(&one, b"first", &[], SendFlags::NOSIGNAL), Ok(5));
        assert_eq!(sendmsg(&one, b"second", &[], SendFlags::NOSIGNAL), Ok(6));
        let mut buffer = [0_u8; 3];
        // A record longer than the buffer is cut, and says how long it was.
        assert_eq!(
            super::recv(&other, &mut buffer, RecvFlags::TRUNC),
            Ok((3, 5))
        );
        let mut buffer = [0_u8; 16];
        assert_eq!(
            super::recv(&other, &mut buffer, RecvFlags::TRUNC),
            Ok((6, 6))
        );
        assert_eq!(&buffer[..6], b"second");
        // Whether a dropped end closes the other is not asked here: a
        // process another test forks at the time holds both ends until it
        // executes its program (section 5d, rule 36).
        assert_eq!(
            super::socketpair(AddressFamily::INET, SocketType::STREAM, None).map(drop),
            Err(Errno::OPNOTSUPP)
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "its tests send the datagrams, netlink requests and frames the module's calls are judged by (ci/raw-datagram-senders.tsv)"
    )]
    fn a_datagram_is_sent_to_a_bound_socket_and_received_with_its_sender() {
        let receiver = super::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        super::bind(&receiver, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let at = SocketAddrV4::try_from(super::getsockname(&receiver).expect("its address"))
            .expect("IPv4");
        assert_ne!(at.port(), 0);
        let sender = super::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        super::bind(&sender, &SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("bound");
        assert_eq!(super::sendto(&sender, b"datagram", &at), Ok(8));
        let mut buffer = [0_u8; 4];
        let (put, came, from) =
            super::recvfrom(&receiver, &mut buffer, RecvFlags::TRUNC).expect("received");
        assert_eq!((put, came, &buffer), (4, 8, b"data"));
        assert_eq!(
            from.map(SocketAddr::try_from),
            Some(Ok(SocketAddr::try_from(
                super::getsockname(&sender).expect("its address")
            )
            .expect("IP")))
        );
        assert_eq!(
            super::recv(&receiver, &mut buffer, RecvFlags::DONTWAIT),
            Err(Errno::AGAIN)
        );
        super::sendto(&sender, b"ab", &at).expect("sent");
        assert_eq!(
            super::recv(&receiver, &mut buffer, RecvFlags::empty()),
            Ok((2, 2))
        );
    }

    /// Technique: differential -- rustix 1.1.7's own test,
    /// `net_recv_uninit_trunc` (`tests/net/recv_trunc.rs`), ported to
    /// [`super::recv`]. Oracle: rustix 1.1.7's recorded result:
    /// "Hello, World!!!" into five bytes gives "Hello" and 15 with
    /// `MSG_TRUNC`, "Hello" and 5 without.
    #[test]
    fn rustix_s_recv_trunc_case_gives_rustix_s_values() {
        let (sender, receiver) = std::os::unix::net::UnixDatagram::pair().expect("a pair");
        let request = b"Hello, World!!!";
        let mut response = [0_u8; 5];
        sender.send(request).expect("sent");
        assert_eq!(
            super::recv(&receiver, &mut response, RecvFlags::TRUNC),
            Ok((5, 15))
        );
        assert_eq!(&response, b"Hello");
        sender.send(request).expect("sent");
        assert_eq!(
            super::recv(&receiver, &mut response, RecvFlags::empty()),
            Ok((5, 5))
        );
        assert_eq!(&response, b"Hello");
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_socket_made_or_accepted_not_blocking_answers_at_once_with_nothing_to_read() {
        use crate::fs::{OFlags, fcntl_getfl};
        use crate::io::{FdFlags, fcntl_getfd};

        let mut buffer = [0_u8; 1];
        let (one, _other) = super::socketpair_waiting(
            AddressFamily::UNIX,
            SocketType::STREAM,
            None,
            Waiting::Returns,
        )
        .expect("made");
        assert!(
            fcntl_getfl(&one)
                .expect("its status")
                .contains(OFlags::NONBLOCK)
        );
        assert_eq!(
            super::recv(&one, &mut buffer, RecvFlags::empty()),
            Err(Errno::AGAIN)
        );
        let listener = super::socket_waiting(
            AddressFamily::INET,
            SocketType::STREAM,
            None,
            Waiting::Returns,
        )
        .expect("made");
        super::bind(&listener, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bound");
        super::listen(&listener, 4).expect("listening");
        // Nobody has connected: the listener answers at once.
        assert_eq!(
            super::accept_from(&listener, Waiting::Returns).map(drop),
            Err(Errno::AGAIN)
        );
        let at = SocketAddrV4::try_from(super::getsockname(&listener).expect("its address"))
            .expect("IPv4");
        let client = super::socket(AddressFamily::INET, SocketType::STREAM, None).expect("made");
        super::connect(&client, &at).expect("connected");
        let (accepted, _) = super::accept_from(&listener, Waiting::Returns).expect("accepted");
        assert!(
            fcntl_getfl(&accepted)
                .expect("its status")
                .contains(OFlags::NONBLOCK)
        );
        assert!(
            fcntl_getfd(&accepted)
                .expect("its flags")
                .contains(FdFlags::CLOEXEC)
        );
        assert_eq!(
            super::recv(&accepted, &mut buffer, RecvFlags::empty()),
            Err(Errno::AGAIN)
        );
        // A connection taken as `accept` takes it blocks.
        let second = super::socket(AddressFamily::INET, SocketType::STREAM, None).expect("made");
        super::connect(&second, &at).expect("connected");
        // A blocking connect to the loopback has finished its handshake when
        // it returns: the connection waits, and is taken at once.
        let blocking = super::accept(&listener).expect("accepted");
        assert!(
            !fcntl_getfl(&blocking)
                .expect("its status")
                .contains(OFlags::NONBLOCK)
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_stream_is_listened_for_connected_to_and_accepted() {
        let listener = super::socket(AddressFamily::INET6, SocketType::STREAM, None).expect("made");
        super::bind(&listener, &SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0)).expect("bound");
        super::listen(&listener, 4).expect("listening");
        let at = SocketAddrV6::try_from(super::getsockname(&listener).expect("its address"))
            .expect("IPv6");
        let client = super::socket(AddressFamily::INET6, SocketType::STREAM, None).expect("made");
        super::connect(&client, &at).expect("connected");
        let mut accepted = std::fs::File::from(super::accept(&listener).expect("accepted"));
        std::fs::File::from(client)
            .write_all(b"x")
            .expect("written");
        let mut byte = [0_u8; 1];
        accepted.read_exact(&mut byte).expect("read");
        assert_eq!(&byte, b"x");
        let unlistened =
            super::socket(AddressFamily::INET, SocketType::STREAM, None).expect("made");
        assert_eq!(super::accept(&unlistened).map(drop), Err(Errno::INVAL));
        // A port nobody listens on, held so: the IPv4 port of the IPv6
        // listener's number is nobody's to say -- the kernel gave that
        // number with no look at IPv4's sockets, which another test's server
        // may hold (sockopt's tests, measurement 0123).
        let (_held, refusing) = atomos_testkit::listening::refusing();
        assert_eq!(
            super::connect(&unlistened, &refusing),
            Err(Errno::CONNREFUSED)
        );
    }

    #[test]
    fn a_unix_socket_is_bound_by_its_path_and_by_an_abstract_name() {
        let directory = atomos_testkit::shallow::directory("syscall-net")
            .expect("a directory of the test's own");
        let path = directory.path().join("socket");
        let listener = super::socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("made");
        super::bind(&listener, &SocketAddrUnix::new(&path).expect("short")).expect("bound");
        super::listen(&listener, 1).expect("listening");
        assert!(path.exists());
        let client = super::socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("made");
        super::connect(&client, &SocketAddrUnix::new(&path).expect("short")).expect("connected");
        let named = super::socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("made");
        let name = format!("atomos-syscall-{}", std::process::id());
        super::bind(
            &named,
            &SocketAddrUnix::new_abstract_name(name.as_bytes()).expect("short"),
        )
        .expect("bound");
        let again = super::socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("made");
        assert_eq!(
            super::bind(
                &again,
                &SocketAddrUnix::new_abstract_name(name.as_bytes()).expect("short")
            ),
            Err(Errno::ADDRINUSE)
        );
        assert_eq!(
            super::getsockname(&named).expect("its address").family(),
            Some(AddressFamily::UNIX)
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "its tests send the datagrams, netlink requests and frames the module's calls are judged by (ci/raw-datagram-senders.tsv)"
    )]
    fn the_kernel_answers_over_netlink() {
        // NETLINK_ROUTE's request for the links, RTM_GETLINK with a dump:
        // the loopback is among the answers.
        let socket = super::socket(AddressFamily::NETLINK, SocketType::RAW, None).expect("made");
        super::bind(&socket, &SocketAddrNetlink::new(0, 0)).expect("bound");
        let mut request = Vec::new();
        request.extend_from_slice(&32_u32.to_ne_bytes());
        request.extend_from_slice(&libc::RTM_GETLINK.to_ne_bytes());
        request.extend_from_slice(
            &u16::try_from(libc::NLM_F_REQUEST | libc::NLM_F_DUMP)
                .expect("small")
                .to_ne_bytes(),
        );
        request.extend_from_slice(&[0; 8]);
        request.extend_from_slice(&[0; 16]);
        assert_eq!(
            super::sendto(&socket, &request, &SocketAddrNetlink::new(0, 0)),
            Ok(32)
        );
        let mut answer = vec![0_u8; 65536];
        let (put, _) = super::recv(&socket, &mut answer, RecvFlags::empty()).expect("answered");
        assert!(answer[..put].windows(3).any(|window| window == b"lo\0"));
        let diagnostics = super::socket(
            AddressFamily::NETLINK,
            SocketType::RAW,
            Some(super::netlink::SOCK_DIAG),
        );
        assert!(diagnostics.is_ok());
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn the_kernel_s_crypto_api_hashes_what_it_is_sent() {
        // FIPS 180-2's first example (FIPS 180-4 prints none).
        let socket = super::socket(AddressFamily::ALG, SocketType::SEQPACKET, None).expect("made");
        super::bind(
            &socket,
            &SocketAddrAlg::new("hash", "sha256").expect("short"),
        )
        .expect("bound");
        let mut hasher = std::fs::File::from(super::accept(&socket).expect("accepted"));
        hasher.write_all(b"abc").expect("written");
        let mut digest = [0_u8; 32];
        hasher.read_exact(&mut digest).expect("read");
        assert_eq!(digest[..4], [0xba, 0x78, 0x16, 0xbf]);
        let unknown = super::socket(AddressFamily::ALG, SocketType::SEQPACKET, None).expect("made");
        assert_eq!(
            super::bind(
                &unknown,
                &SocketAddrAlg::new("hash", "no such hash").expect("short")
            ),
            Err(Errno::NOENT)
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn every_socket_and_every_connection_is_closed_on_exec() {
        // No call here makes a descriptor a program it starts inherits.
        let closed = |file: &std::os::fd::OwnedFd| {
            crate::io::fcntl_getfd(file)
                .is_ok_and(|flags| flags.contains(crate::io::FdFlags::CLOEXEC))
        };
        let listener = super::socket(AddressFamily::INET, SocketType::STREAM, None).expect("made");
        assert!(closed(&listener));
        super::bind(&listener, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).expect("bound");
        super::listen(&listener, 1).expect("listening");
        let at = super::getsockname(&listener).expect("its address");
        let client = super::socket(AddressFamily::INET, SocketType::STREAM, None).expect("made");
        super::connect(&client, &at).expect("connected");
        let accepted = super::accept(&listener).expect("accepted");
        assert!(closed(&client) && closed(&accepted));
    }

    #[test]
    fn every_constant_is_the_kernel_s() {
        use linux_raw_sys::general as kernel;
        use linux_raw_sys::if_ether as ether;
        use linux_raw_sys::net;
        for (ours, theirs) in [
            (AddressFamily::UNIX, net::AF_UNIX),
            (AddressFamily::INET, net::AF_INET),
            (AddressFamily::INET6, net::AF_INET6),
            (AddressFamily::NETLINK, net::AF_NETLINK),
            (AddressFamily::PACKET, net::AF_PACKET),
            (AddressFamily::ALG, net::AF_ALG),
            (AddressFamily::PPPOX, net::AF_PPPOX),
        ] {
            assert_eq!(u32::from(ours.raw()), theirs);
        }
        for (ours, theirs) in [
            (SocketType::STREAM, net::SOCK_STREAM),
            (SocketType::DGRAM, net::SOCK_DGRAM),
            (SocketType::RAW, net::SOCK_RAW),
            (SocketType::SEQPACKET, net::SOCK_SEQPACKET),
        ] {
            assert_eq!(ours.0.cast_unsigned(), theirs);
        }
        assert_eq!(libc::SOCK_CLOEXEC.cast_unsigned(), kernel::O_CLOEXEC);
        assert_eq!(RecvFlags::DONTWAIT.bits(), net::MSG_DONTWAIT);
        assert_eq!(RecvFlags::TRUNC.bits(), net::MSG_TRUNC);
        assert_eq!(RecvFlags::PEEK.bits(), net::MSG_PEEK);
        assert_eq!(libc::SO_TIMESTAMPNS.cast_unsigned(), net::SO_TIMESTAMPNS);
        for (ours, theirs) in [
            (Shutdown::Read, net::SHUT_RD),
            (Shutdown::Write, net::SHUT_WR),
            (Shutdown::Both, net::SHUT_RDWR),
        ] {
            assert_eq!(ours.raw().cast_unsigned(), theirs);
        }
        assert_eq!(libc::SCM_TIMESTAMPNS.cast_unsigned(), net::SCM_TIMESTAMPNS);
        assert_eq!(std::mem::size_of::<libc::cmsghdr>(), 16);
        assert_eq!(libc::SOCK_NONBLOCK.cast_unsigned(), kernel::O_NONBLOCK);
        assert_eq!(ipproto::RAW.as_raw(), net::IPPROTO_RAW as u32);
        assert_eq!(
            eth::IP.as_raw(),
            u32::from(u16::try_from(ether::ETH_P_IP).expect("small").to_be())
        );
        for (ours, theirs) in [
            (eth::ARP, ether::ETH_P_ARP),
            (eth::ALL, ether::ETH_P_ALL),
            (eth::PPP_DISC, ether::ETH_P_PPP_DISC),
            (eth::PPP_SES, ether::ETH_P_PPP_SES),
            (eth::LLDP, ether::ETH_P_LLDP),
        ] {
            assert_eq!(
                ours.as_raw(),
                u32::from(u16::try_from(theirs).expect("small").to_be())
            );
        }
    }

    #[test]
    fn the_constants_are_made_as_at_run_time() {
        // The constructors run where the constants are made, at compile
        // time; asked again here, they give what the constants hold.
        assert_eq!(AddressFamily::of(libc::AF_NETLINK), AddressFamily::NETLINK);
        assert_eq!(super::Protocol::of(libc::IPPROTO_RAW), ipproto::RAW);
        assert_eq!(eth::network_order(libc::ETH_P_ALL), eth::ALL);
    }
}
