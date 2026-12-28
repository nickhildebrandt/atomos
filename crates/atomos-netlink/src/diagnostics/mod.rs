// SPDX-License-Identifier: Apache-2.0

//! The sockets' diagnostics (`NETLINK_SOCK_DIAG`, `sock_diag(7)`), as the
//! kernel says them: every socket of a network namespace, of every family a
//! socket can claim an address or a name in -- TCP, UDP and raw sockets of
//! IPv4 and IPv6, Unix sockets, packet sockets --, read whole, each with
//! what the kernel says of it (decision 0312 §4; roadmap M3.170).
//!
//! - [`Asked`] names one dump -- a family and, of the internet's, a
//!   transport --, is framed as its request, and reads each message of its
//!   answer as a [`KernelSocket`] ([`Asked::socket`]); [`Asked::EVERY`] is
//!   the whole namespace.
//! - [`InetRequest`] asks the internet's sockets of one family and protocol
//!   in the states asked, a dump of those its identity's ports and
//!   addresses match, or the one socket it names (`struct
//!   inet_diag_req_v2`): the test kit's proof of a port and its lookup of
//!   one connection (`atomos_testkit::sockets`).
//! - [`Diagnosis`] is one message of an answer, of the family its first
//!   byte names: `struct inet_diag_msg`, `struct unix_diag_msg` or `struct
//!   packet_diag_msg` (`linux/inet_diag.h`, `linux/unix_diag.h`,
//!   `linux/packet_diag.h`), then its attributes, kept as the kernel wrote
//!   them.
//!
//! **What the kernel says, and what it does not.** Of an internet socket:
//! its addresses and ports, its state, the device it is bound to
//! (`idiag_if`, `SO_BINDTODEVICE`'s), whether an IPv6 socket takes IPv6
//! alone (`INET_DIAG_SKV6ONLY`), the control group it was made in
//! (`INET_DIAG_CGROUP_ID`, the cgroup v2 directory's inode), its user and
//! its inode. The transport is not in the answer: it is what was asked. Of
//! a raw socket the kernel gives its protocol as its local port
//! (`inet_create`: `inet_sport` is the protocol of a raw socket). Of a Unix
//! socket: its type, its state, its name -- a path or an abstract name, or
//! none --, its peer and its user; of a packet socket: its type, its
//! protocol, the device it is bound to and its user. Neither a Unix nor a
//! packet socket's answer carries a control group.
//!
//! **Read whole or refused** (REQ-NETLINK-4): a message shorter than its
//! family's header, of a family the diagnostics have no reader of, or with
//! an attribute that overruns it or a value of another size than the
//! kernel writes refuses the answer; an attribute no reader of atomos knows
//! is kept, never an error. A socket's ports and addresses are in network
//! byte order, every other number in the host's.
//!
//! **No I/O here** (0312 §1): the socket and how it waits are the caller's.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::attributes::{self, Malformed};
use crate::{Buffer, Payload, Readable, family};

/// `SOCK_DIAG_BY_FAMILY`: the type of a request for the sockets of a
/// family, and of each socket's message in the answer.
pub const BY_FAMILY: u16 = 20;

/// `INET_DIAG_NOCOOKIE`: no one socket asked for by its cookie.
pub const NO_COOKIE: [u8; 8] = [0xff; 8];

/// The transport protocols whose internet sockets the kernel diagnoses
/// (`IPPROTO_*`, `linux/in.h`), an [`InetRequest::protocol`].
pub mod protocol {
    /// TCP.
    pub const TCP: u8 = 6;
    /// UDP.
    pub const UDP: u8 = 17;
    /// `IPPROTO_RAW`: the internet's raw sockets (`raw_diag`).
    pub const RAW: u8 = 255;
}

/// `TCP_LISTEN` (`include/net/tcp_states.h`): a listener, of TCP or of the
/// Unix family; its bit, `1 << LISTEN`, asks for listeners.
pub const LISTEN: u8 = 10;
/// `TCP_CLOSE`: a datagram, raw or Unix datagram socket not connected.
pub const CLOSE: u8 = 7;

/// The size of `struct inet_diag_sockid`.
const SOCKET_ID: usize = 48;
/// The size of `struct inet_diag_msg`.
const INET_MESSAGE: usize = 72;
/// The size of `struct unix_diag_msg` and of `struct packet_diag_msg`.
const UNIX_MESSAGE: usize = 16;
const PACKET_MESSAGE: usize = 16;

/// `INET_DIAG_SKV6ONLY`: whether an IPv6 socket takes IPv6 alone, a byte.
const V6_ONLY: u16 = 11;
/// `INET_DIAG_CGROUP_ID`: the control group a socket was made in, a `u64`
/// in the host's order.
const CGROUP: u16 = 21;
/// `UNIX_DIAG_NAME`, `UNIX_DIAG_PEER` and `UNIX_DIAG_UID`
/// (`linux/unix_diag.h`).
const UNIX_NAME: u16 = 0;
const UNIX_PEER: u16 = 2;
const UNIX_UID: u16 = 7;
/// `UDIAG_SHOW_NAME`, `UDIAG_SHOW_PEER` and `UDIAG_SHOW_UID`, which ask for
/// them: no flag asks for `UNIX_DIAG_SHUTDOWN`, so from it on a flag's bit
/// is not its attribute's number.
const SHOW_NAME: u32 = 0x1;
const SHOW_PEER: u32 = 0x4;
const SHOW_UID: u32 = 0x40;
/// `PACKET_SHOW_INFO` (`linux/packet_diag.h`): a packet socket's
/// `packet_diag_info`, which says its device, and its user.
const SHOW_INFO: u32 = 0x1;
/// `PACKET_DIAG_INFO` and `PACKET_DIAG_UID`.
const PACKET_INFO: u16 = 0;
const PACKET_UID: u16 = 5;
/// The size of `struct packet_diag_info`: the device, then five words.
const PACKET_INFO_SIZE: usize = 24;

/// A socket's identity (`struct inet_diag_sockid`): its two ends, the link
/// it is bound to and the kernel's cookie for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketId {
    /// Its own port.
    pub source_port: u16,
    /// Its peer's port, nought for none.
    pub destination_port: u16,
    /// Its own address.
    pub source: IpAddr,
    /// Its peer's address.
    pub destination: IpAddr,
    /// The index of the link it is bound to, nought for none.
    pub interface: u32,
    /// The kernel's cookie for it, or [`NO_COOKIE`].
    pub cookie: [u8; 8],
}

impl SocketId {
    /// No one socket: every port and address unspecified, of the family of
    /// `unspecified`, no link and no cookie.
    #[must_use]
    pub fn any(unspecified: IpAddr) -> Self {
        Self {
            source_port: 0,
            destination_port: 0,
            source: unspecified,
            destination: unspecified,
            interface: 0,
            cookie: NO_COOKIE,
        }
    }

    /// Its bytes, appended to `bytes`: the ports and addresses in network
    /// byte order, an IPv4 address in the first four of sixteen bytes.
    fn write(&self, bytes: &mut Buffer) {
        bytes.extend_from_slice(&self.source_port.to_be_bytes());
        bytes.extend_from_slice(&self.destination_port.to_be_bytes());
        for address in [self.source, self.destination] {
            let mut sixteen = [0; 16];
            match address {
                IpAddr::V4(address) => sixteen[..4].copy_from_slice(&address.octets()),
                IpAddr::V6(address) => sixteen.copy_from_slice(&address.octets()),
            }
            bytes.extend_from_slice(&sixteen);
        }
        bytes.extend_from_slice(&self.interface.to_ne_bytes());
        bytes.extend_from_slice(&self.cookie);
    }

    /// The ends `bytes` -- a `struct inet_diag_sockid` -- say of a socket
    /// of IPv6 where `six`, else of IPv4, whose addresses are the first
    /// four bytes of each sixteen; and the link it is bound to.
    fn ends(six: bool, bytes: &[u8; SOCKET_ID]) -> (SocketAddr, SocketAddr, u32) {
        let address = |at: usize| {
            let mut sixteen = [0; 16];
            sixteen.copy_from_slice(&bytes[at..at + 16]);
            if six {
                IpAddr::V6(Ipv6Addr::from(sixteen))
            } else {
                IpAddr::V4(Ipv4Addr::new(
                    sixteen[0], sixteen[1], sixteen[2], sixteen[3],
                ))
            }
        };
        (
            SocketAddr::new(address(4), u16::from_be_bytes([bytes[0], bytes[1]])),
            SocketAddr::new(address(20), u16::from_be_bytes([bytes[2], bytes[3]])),
            u32::from_ne_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]),
        )
    }
}

/// A request for the internet sockets of a family and a protocol, in the
/// states asked (`struct inet_diag_req_v2`): framed as a dump, every such
/// socket that matches its identity's ports and addresses where they are
/// not nought; framed alone, the one socket its identity names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InetRequest {
    /// The family (`sdiag_family`, [`family::INET`] or [`family::INET6`]).
    pub family: u8,
    /// The protocol (`sdiag_protocol`, [`protocol`]).
    pub protocol: u8,
    /// The extensions asked beside each socket (`idiag_ext`), a bit each.
    pub extensions: u8,
    /// The states asked (`idiag_states`), a bit each by the states'
    /// numbers ([`LISTEN`], [`CLOSE`]).
    pub states: u32,
    /// The socket's identity (`id`).
    pub id: SocketId,
}

impl Payload for InetRequest {
    fn message_type(&self) -> u16 {
        BY_FAMILY
    }

    fn write(&self, bytes: &mut Buffer) {
        bytes.extend_from_slice(&[self.family, self.protocol, self.extensions, 0]);
        bytes.extend_from_slice(&self.states.to_ne_bytes());
        self.id.write(bytes);
    }
}

/// The internet's families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

/// An internet socket's transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Transport {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// A raw socket, of the IP protocol it carries (`IPPROTO_RAW` asked:
    /// the kernel names the protocol as the local port).
    Raw,
}

/// One dump of the sockets' diagnostics: a family's sockets, every one in
/// every state. It is its own request, framed as a dump
/// ([`crate::flags::DUMP`]): every state, no socket named by its port,
/// address, device or cookie; of a Unix socket its name, peer and user
/// asked for; of a packet socket its device and user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Asked {
    /// The internet's sockets of one family and transport.
    Inet(Family, Transport),
    /// The Unix family's.
    Unix,
    /// The packet family's.
    Packet,
}

impl Asked {
    /// Every socket of a network namespace a socket can claim an address or
    /// a name in: TCP, UDP and raw of both of the internet's families, Unix
    /// and packet sockets.
    pub const EVERY: [Self; 8] = [
        Self::Inet(Family::V4, Transport::Tcp),
        Self::Inet(Family::V6, Transport::Tcp),
        Self::Inet(Family::V4, Transport::Udp),
        Self::Inet(Family::V6, Transport::Udp),
        Self::Inet(Family::V4, Transport::Raw),
        Self::Inet(Family::V6, Transport::Raw),
        Self::Unix,
        Self::Packet,
    ];

    /// The socket one message of this dump's answer says, of the family
    /// asked: none for a message of another family, which the kernel does
    /// not send in answer to it.
    #[must_use]
    pub fn socket(self, message: &Diagnosis) -> Option<KernelSocket> {
        match (self, message) {
            (Self::Inet(_, transport), Diagnosis::Inet { socket, .. }) => {
                Some(KernelSocket::Inet(transport, socket.clone()))
            }
            (Self::Unix, Diagnosis::Unix { socket, .. }) => {
                Some(KernelSocket::Unix(socket.clone()))
            }
            (Self::Packet, Diagnosis::Packet { socket, .. }) => {
                Some(KernelSocket::Packet(socket.clone()))
            }
            _ => None,
        }
    }
}

impl Payload for Asked {
    fn message_type(&self) -> u16 {
        BY_FAMILY
    }

    fn write(&self, bytes: &mut Buffer) {
        match *self {
            Self::Inet(asked, transport) => {
                let (family, unspecified) = match asked {
                    Family::V4 => (family::INET, IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                    Family::V6 => (family::INET6, IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                };
                let protocol = match transport {
                    Transport::Tcp => protocol::TCP,
                    Transport::Udp => protocol::UDP,
                    Transport::Raw => protocol::RAW,
                };
                InetRequest {
                    family,
                    protocol,
                    extensions: 0,
                    states: u32::MAX,
                    id: SocketId::any(unspecified),
                }
                .write(bytes);
            }
            // `struct unix_diag_req`: the family, no protocol, padding,
            // every state, no inode, what is shown, no cookie.
            Self::Unix => {
                bytes.extend_from_slice(&[family::UNIX, 0, 0, 0]);
                bytes.extend_from_slice(&u32::MAX.to_ne_bytes());
                bytes.extend_from_slice(&0_u32.to_ne_bytes());
                bytes.extend_from_slice(&(SHOW_NAME | SHOW_PEER | SHOW_UID).to_ne_bytes());
                bytes.extend_from_slice(&NO_COOKIE);
            }
            // `struct packet_diag_req`: the family, no protocol -- the
            // kernel refuses one --, padding, no inode, what is shown, no
            // cookie.
            Self::Packet => {
                bytes.extend_from_slice(&[family::PACKET, 0, 0, 0]);
                bytes.extend_from_slice(&0_u32.to_ne_bytes());
                bytes.extend_from_slice(&SHOW_INFO.to_ne_bytes());
                bytes.extend_from_slice(&NO_COOKIE);
            }
        }
    }
}

/// A socket, as the kernel's diagnostics say it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelSocket {
    /// An internet socket, of the transport asked.
    Inet(Transport, InetSocket),
    /// A Unix socket.
    Unix(UnixSocket),
    /// A packet socket.
    Packet(PacketSocket),
}

impl KernelSocket {
    /// Its inode: what a descriptor of it links to, `socket:[inode]`; 0 for
    /// one no file holds -- a connection the kernel keeps after its close
    /// (`TIME_WAIT`), or one being accepted.
    #[must_use]
    pub fn inode(&self) -> u32 {
        match self {
            Self::Inet(_, socket) => socket.inode,
            Self::Unix(socket) => socket.inode,
            Self::Packet(socket) => socket.inode,
        }
    }
}

/// An internet socket (`struct inet_diag_msg`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InetSocket {
    /// Its local address and port -- of a raw socket, its protocol.
    pub local: SocketAddr,
    /// Its remote address and port: unspecified, port 0, where it has none.
    pub remote: SocketAddr,
    /// Its state, a `TCP_*` of the kernel's ([`state_name`]): a datagram
    /// or raw socket is `TCP_CLOSE` unless it is connected.
    pub state: u8,
    /// The device it is bound to (`SO_BINDTODEVICE`), 0 for none.
    pub device: u32,
    /// Whether it is an IPv6 socket that takes no IPv4 (`IPV6_V6ONLY`). Of
    /// a socket of IPv4, or of one the kernel did not say it of, false.
    pub v6only: bool,
    /// The control group it was made in: the inode of its directory in
    /// the cgroup v2 file system, where the kernel said one.
    pub cgroup: Option<u64>,
    /// Its user.
    pub uid: u32,
    /// Its inode, 0 for one no file holds.
    pub inode: u32,
}

/// The state of an internet socket, as the kernel names it
/// (`include/net/tcp_states.h`): `LISTEN`, `ESTABLISHED`, ...; `UNKNOWN`
/// for a number it has none for.
#[must_use]
pub const fn state_name(state: u8) -> &'static str {
    match state {
        1 => "ESTABLISHED",
        2 => "SYN_SENT",
        3 => "SYN_RECV",
        4 => "FIN_WAIT1",
        5 => "FIN_WAIT2",
        6 => "TIME_WAIT",
        7 => "CLOSE",
        8 => "CLOSE_WAIT",
        9 => "LAST_ACK",
        10 => "LISTEN",
        11 => "CLOSING",
        12 => "NEW_SYN_RECV",
        13 => "BOUND_INACTIVE",
        _ => "UNKNOWN",
    }
}

/// A Unix socket (`struct unix_diag_msg`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixSocket {
    /// Its type: `SOCK_STREAM`, `SOCK_DGRAM` or `SOCK_SEQPACKET`.
    pub kind: u8,
    /// Its state: `TCP_LISTEN`, `TCP_ESTABLISHED`, or `TCP_CLOSE` for one
    /// neither listening nor connected.
    pub state: u8,
    /// Its name, where it has one: a connection a listener accepted is
    /// said by the listener's.
    pub name: Option<UnixName>,
    /// Its peer's inode, where it is connected.
    pub peer: Option<u32>,
    /// Its user, where the kernel said it.
    pub uid: Option<u32>,
    /// Its inode.
    pub inode: u32,
}

/// A Unix socket's name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnixName {
    /// A path in the file system, its bytes up to its NUL.
    Path(Vec<u8>),
    /// A name in the abstract namespace, its bytes after the leading NUL.
    Abstract(Vec<u8>),
}

/// A packet socket (`struct packet_diag_msg`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketSocket {
    /// Its type: `SOCK_RAW` or `SOCK_DGRAM`.
    pub kind: u8,
    /// The protocol it receives, an `ETH_P_*` in the host's order
    /// (`ntohs(po->num)`); 0 for none yet.
    pub protocol: u16,
    /// The device it is bound to, 0 for every device; none where the kernel
    /// did not say.
    pub device: Option<u32>,
    /// Its user, where the kernel said it.
    pub uid: Option<u32>,
    /// Its inode.
    pub inode: u32,
}

/// A message of the kernel's answer to a request of the sockets'
/// diagnostics: one socket, of the family the message's first byte names,
/// and the attributes after its header as the kernel wrote them -- those
/// read into the socket and any other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Diagnosis {
    /// An internet socket (`AF_INET`, `AF_INET6`).
    Inet {
        /// What the kernel said of it.
        socket: InetSocket,
        /// Its attributes.
        attributes: Vec<u8>,
    },
    /// A Unix socket (`AF_UNIX`).
    Unix {
        /// What the kernel said of it.
        socket: UnixSocket,
        /// Its attributes.
        attributes: Vec<u8>,
    },
    /// A packet socket (`AF_PACKET`).
    Packet {
        /// What the kernel said of it.
        socket: PacketSocket,
        /// Its attributes.
        attributes: Vec<u8>,
    },
}

impl Readable for Diagnosis {
    fn read(message_type: u16, payload: &[u8]) -> Result<Self, Malformed> {
        if message_type != BY_FAMILY {
            return Err(Malformed);
        }
        // A socket of any other family -- of none, `AF_UNSPEC`, among them
        // -- is no answer the diagnostics give (REQ-NETLINK-8).
        match *payload.first().ok_or(Malformed)? {
            family::INET => inet(false, payload),
            family::INET6 => inet(true, payload),
            family::UNIX => unix(payload),
            family::PACKET => packet(payload),
            _ => Err(Malformed),
        }
    }
}

/// A number of the host's order at `at` of `bytes`, which hold it.
fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// `struct inet_diag_msg`, then its attributes.
fn inet(six: bool, payload: &[u8]) -> Result<Diagnosis, Malformed> {
    let (message, attributes) = payload.split_at_checked(INET_MESSAGE).ok_or(Malformed)?;
    let mut id = [0; SOCKET_ID];
    id.copy_from_slice(&message[4..4 + SOCKET_ID]);
    let (local, remote, device) = SocketId::ends(six, &id);
    let mut socket = InetSocket {
        local,
        remote,
        state: message[1],
        device,
        v6only: false,
        cgroup: None,
        uid: word(message, 64),
        inode: word(message, 68),
    };
    for attribute in attributes::read(attributes)? {
        match attribute.kind {
            // Said of an IPv6 socket alone: an IPv4 socket takes no IPv6.
            V6_ONLY => socket.v6only = attribute.u8()? != 0 && six,
            CGROUP => {
                let value = <[u8; 8]>::try_from(attribute.value).map_err(|_| Malformed)?;
                socket.cgroup = Some(u64::from_ne_bytes(value));
            }
            _ => {}
        }
    }
    Ok(Diagnosis::Inet {
        socket,
        attributes: attributes.to_vec(),
    })
}

/// `struct unix_diag_msg` -- the family, the type, the state, padding, the
/// inode, the cookie -- then its attributes.
fn unix(payload: &[u8]) -> Result<Diagnosis, Malformed> {
    let (message, attributes) = payload.split_at_checked(UNIX_MESSAGE).ok_or(Malformed)?;
    let mut socket = UnixSocket {
        kind: message[1],
        state: message[2],
        name: None,
        peer: None,
        uid: None,
        inode: word(message, 4),
    };
    for attribute in attributes::read(attributes)? {
        match attribute.kind {
            // `sk_diag_dump_name`: an abstract name after its leading NUL,
            // a path as it was bound, its NUL with it where the binder
            // counted it.
            UNIX_NAME => {
                socket.name = Some(match attribute.value.split_first() {
                    Some((0, name)) => UnixName::Abstract(name.to_vec()),
                    _ => UnixName::Path(
                        attribute
                            .value
                            .split(|byte| *byte == 0)
                            .next()
                            .unwrap_or_default()
                            .to_vec(),
                    ),
                });
            }
            UNIX_PEER => socket.peer = Some(attribute.u32()?),
            UNIX_UID => socket.uid = Some(attribute.u32()?),
            _ => {}
        }
    }
    Ok(Diagnosis::Unix {
        socket,
        attributes: attributes.to_vec(),
    })
}

/// `struct packet_diag_msg` -- the family, the type, the protocol, the
/// inode, the cookie -- then its attributes.
fn packet(payload: &[u8]) -> Result<Diagnosis, Malformed> {
    let (message, attributes) = payload.split_at_checked(PACKET_MESSAGE).ok_or(Malformed)?;
    let mut socket = PacketSocket {
        kind: message[1],
        protocol: u16::from_ne_bytes([message[2], message[3]]),
        device: None,
        uid: None,
        inode: word(message, 4),
    };
    for attribute in attributes::read(attributes)? {
        match attribute.kind {
            PACKET_INFO => {
                if attribute.value.len() != PACKET_INFO_SIZE {
                    return Err(Malformed);
                }
                socket.device = Some(word(attribute.value, 0));
            }
            PACKET_UID => socket.uid = Some(attribute.u32()?),
            _ => {}
        }
    }
    Ok(Diagnosis::Packet {
        socket,
        attributes: attributes.to_vec(),
    })
}

#[cfg(test)]
mod tests;
