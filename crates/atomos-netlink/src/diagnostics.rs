// SPDX-License-Identifier: Apache-2.0

//! The sockets' diagnostics (`NETLINK_SOCK_DIAG`, `sock_diag(7)`), as the
//! kernel says them: every socket of a network namespace, of every family a
//! socket can claim an address or a name in -- TCP, UDP and raw sockets of
//! IPv4 and IPv6, Unix sockets, packet sockets --, read whole, each with
//! what the kernel says of it (decision 0312 §4; roadmap M3.170).
//!
//! - [`Diagnostics`] is the family's message: the internet's and the Unix
//!   family's are `netlink-packet-sock-diag`'s (0312 §4); the packet
//!   family's (`packet_diag`, `linux/packet_diag.h`), which no maintained crate
//!   reads, is this module's own ([`PacketRequest`], [`PacketResponse`]), as
//!   0312 lets a family no crate has be its reader's.
//! - [`Asked`] names one dump -- a family and, of the internet's, a
//!   transport --, frames its request ([`Asked::request`]) and reads each
//!   message of its answer as a [`KernelSocket`] ([`Asked::socket`]);
//!   [`Asked::EVERY`] is the whole namespace.
//! - [`inet`], [`unix`] and [`packet`] read one message of each family:
//!   the facts the kernel gives, whole; which of them matter is each
//!   reader's to choose (0312 §3).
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
//! **No I/O here** (0312 §1): the socket and how it waits are the caller's.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use netlink_packet_core::{
    DecodeError, NetlinkDeserializable, NetlinkHeader, NetlinkSerializable, Nla as _, NlasIterator,
};
use netlink_packet_sock_diag::constants::{
    AF_INET, AF_INET6, AF_PACKET, IPPROTO_TCP, IPPROTO_UDP, SOCK_DIAG_BY_FAMILY,
};
use netlink_packet_sock_diag::inet::nlas::Nla as InetNla;
use netlink_packet_sock_diag::inet::{
    ExtensionFlags, InetRequest, InetResponse, SocketId, StateFlags,
};
use netlink_packet_sock_diag::unix::nlas::{Nla as UnixNla, UnixDiagName};
use netlink_packet_sock_diag::unix::{
    ShowFlags, StateFlags as UnixStates, UnixRequest, UnixResponse,
};

use crate::SockDiagMessage;

/// `IPPROTO_RAW`: the internet's raw sockets asked (`raw_diag`).
const IPPROTO_RAW: u8 = 255;
/// `INET_DIAG_NOCOOKIE`: no one socket asked for by its cookie.
const NO_COOKIE: [u8; 8] = [0xff; 8];
/// `INET_DIAG_CGROUP_ID` (`linux/inet_diag.h`): the control group a socket
/// was made in, a `u64` in the host's order.
const INET_DIAG_CGROUP_ID: u16 = 21;
/// `UNIX_DIAG_UID` (`linux/unix_diag.h`): a Unix socket's user, a `u32`.
const UNIX_DIAG_UID: u16 = 7;
/// `UDIAG_SHOW_UID`, which asks for [`UNIX_DIAG_UID`]: no flag asks for
/// `UNIX_DIAG_SHUTDOWN`, so from it on a flag's bit is not its attribute's
/// number.
const UDIAG_SHOW_UID: u32 = 0x40;
/// `PACKET_SHOW_INFO` (`linux/packet_diag.h`): a packet socket's
/// `packet_diag_info`, which says its device.
const PACKET_SHOW_INFO: u32 = 1;
/// `PACKET_DIAG_INFO`: the attribute [`PACKET_SHOW_INFO`] asks for.
const PACKET_DIAG_INFO: u16 = 0;
/// `PACKET_DIAG_UID`: a packet socket's user, a `u32`, said with
/// [`PACKET_SHOW_INFO`].
const PACKET_DIAG_UID: u16 = 5;
/// The length of `packet_diag_req`: the family, the protocol, padding, the
/// inode, what is shown and the cookie's two words.
const PACKET_REQUEST: usize = 20;
/// The length of `packet_diag_msg`: the family, the type, the protocol, the
/// inode and the cookie's two words.
const PACKET_HEADER: usize = 16;

/// A message of the sockets' diagnostics, of any of its socket families.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Diagnostics {
    /// One of the internet's or the Unix family's, `netlink-packet-sock-diag`'s.
    Socket(SockDiagMessage),
    /// A request of the packet family's sockets.
    PacketRequest(PacketRequest),
    /// A packet socket, as the kernel says it.
    PacketResponse(PacketResponse),
}

/// `packet_diag_req`: a dump of every packet socket, with what `show`
/// asks for. The kernel dumps them only whole (`NLM_F_DUMP`), and refuses
/// a request that names a protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketRequest {
    /// `pdiag_show`: the `PACKET_SHOW_*` attributes asked for.
    pub show: u32,
}

/// `packet_diag_msg` and the attributes read of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketResponse {
    /// `pdiag_type`: `SOCK_RAW` or `SOCK_DGRAM`.
    pub kind: u8,
    /// `pdiag_num`: the protocol it receives, an `ETH_P_*` in the host's
    /// order (`ntohs(po->num)`); 0 for none yet.
    pub protocol: u16,
    /// `pdiag_ino`.
    pub inode: u32,
    /// `pdi_index` of `PACKET_DIAG_INFO`, where it was said: the device it
    /// is bound to, 0 for every device.
    pub device: Option<u32>,
    /// `PACKET_DIAG_UID`, where it was said.
    pub uid: Option<u32>,
}

impl NetlinkSerializable for Diagnostics {
    fn message_type(&self) -> u16 {
        SOCK_DIAG_BY_FAMILY
    }

    fn buffer_len(&self) -> usize {
        match self {
            Self::Socket(message) => NetlinkSerializable::buffer_len(message),
            Self::PacketRequest(_) => PACKET_REQUEST,
            Self::PacketResponse(response) => {
                PACKET_HEADER
                    + response.device.map_or(0, |_| 4 + 24)
                    + response.uid.map_or(0, |_| 4 + 4)
            }
        }
    }

    fn serialize(&self, buffer: &mut [u8]) {
        match self {
            Self::Socket(message) => message.serialize(buffer),
            // packet_diag_req: the family, no protocol, padding, no inode,
            // what is shown, and no cookie.
            Self::PacketRequest(request) => {
                buffer[..4].copy_from_slice(&[AF_PACKET, 0, 0, 0]);
                buffer[4..8].copy_from_slice(&0u32.to_ne_bytes());
                buffer[8..12].copy_from_slice(&request.show.to_ne_bytes());
                buffer[12..20].copy_from_slice(&NO_COOKIE);
            }
            // packet_diag_msg and its attributes, as the kernel writes
            // them: what a test frames to read back.
            Self::PacketResponse(response) => {
                buffer[0] = AF_PACKET;
                buffer[1] = response.kind;
                buffer[2..4].copy_from_slice(&response.protocol.to_ne_bytes());
                buffer[4..8].copy_from_slice(&response.inode.to_ne_bytes());
                buffer[8..16].copy_from_slice(&NO_COOKIE);
                let mut at = PACKET_HEADER;
                let mut attribute = |kind: u16, value: &[u8]| {
                    let length = u16::try_from(4 + value.len()).unwrap_or(u16::MAX);
                    buffer[at..at + 2].copy_from_slice(&length.to_ne_bytes());
                    buffer[at + 2..at + 4].copy_from_slice(&kind.to_ne_bytes());
                    buffer[at + 4..at + 4 + value.len()].copy_from_slice(value);
                    at += 4 + value.len();
                };
                if let Some(device) = response.device {
                    let mut info = [0u8; 24];
                    info[..4].copy_from_slice(&device.to_ne_bytes());
                    attribute(PACKET_DIAG_INFO, &info);
                }
                if let Some(uid) = response.uid {
                    attribute(PACKET_DIAG_UID, &uid.to_ne_bytes());
                }
            }
        }
    }
}

impl NetlinkDeserializable for Diagnostics {
    type Error = DecodeError;

    /// A message of the family whose first byte names it: the packet
    /// family's read here, every other by `netlink-packet-sock-diag`, which
    /// refuses a family it does not read.
    fn deserialize(header: &NetlinkHeader, payload: &[u8]) -> Result<Self, DecodeError> {
        if header.message_type != SOCK_DIAG_BY_FAMILY || payload.first() != Some(&AF_PACKET) {
            return SockDiagMessage::deserialize(header, payload).map(Self::Socket);
        }
        packet_response(payload).map(Self::PacketResponse)
    }
}

/// `packet_diag_msg`, then its attributes, each within the message.
fn packet_response(payload: &[u8]) -> Result<PacketResponse, DecodeError> {
    let (head, attributes) = payload
        .split_at_checked(PACKET_HEADER)
        .ok_or_else(|| DecodeError::from("a packet socket's message without its header"))?;
    let word = |bytes: &[u8]| -> Result<u32, DecodeError> {
        bytes
            .get(..4)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u32::from_ne_bytes)
            .ok_or_else(|| DecodeError::from("a packet socket's attribute too short"))
    };
    let mut response = PacketResponse {
        kind: head[1],
        protocol: u16::from_ne_bytes([head[2], head[3]]),
        inode: word(&head[4..8])?,
        device: None,
        uid: None,
    };
    for attribute in NlasIterator::new(attributes) {
        let attribute = attribute?;
        match attribute.kind() {
            PACKET_DIAG_INFO => response.device = Some(word(attribute.value())?),
            PACKET_DIAG_UID => response.uid = Some(word(attribute.value())?),
            _ => {}
        }
    }
    Ok(response)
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
/// every state.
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

    /// Its request, to be framed as a dump (`NLM_F_DUMP`): every state, no
    /// socket named by its port, address, device or cookie; of a Unix
    /// socket its name, peer and user asked for; of a packet socket its
    /// device.
    #[must_use]
    pub fn request(self) -> Diagnostics {
        match self {
            Self::Inet(family, transport) => {
                let (family, unspecified) = match family {
                    Family::V4 => (AF_INET, IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                    Family::V6 => (AF_INET6, IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                };
                let protocol = match transport {
                    Transport::Tcp => IPPROTO_TCP,
                    Transport::Udp => IPPROTO_UDP,
                    Transport::Raw => IPPROTO_RAW,
                };
                Diagnostics::Socket(SockDiagMessage::InetRequest(InetRequest {
                    family,
                    protocol,
                    extensions: ExtensionFlags::empty(),
                    states: StateFlags::from_bits_retain(u32::MAX),
                    socket_id: SocketId {
                        source_port: 0,
                        destination_port: 0,
                        source_address: unspecified,
                        destination_address: unspecified,
                        interface_id: 0,
                        cookie: NO_COOKIE,
                    },
                }))
            }
            Self::Unix => Diagnostics::Socket(SockDiagMessage::UnixRequest(UnixRequest {
                state_flags: UnixStates::from_bits_retain(u32::MAX),
                inode: 0,
                show_flags: ShowFlags::from_bits_retain(
                    (ShowFlags::NAME | ShowFlags::PEER).bits() | UDIAG_SHOW_UID,
                ),
                cookie: NO_COOKIE,
            })),
            Self::Packet => Diagnostics::PacketRequest(PacketRequest {
                show: PACKET_SHOW_INFO,
            }),
        }
    }

    /// The socket one message of this dump's answer says, of the family
    /// asked: none for a message of another family, which the kernel does
    /// not send in answer to it.
    #[must_use]
    pub fn socket(self, message: &Diagnostics) -> Option<KernelSocket> {
        match (self, message) {
            (Self::Inet(_, transport), Diagnostics::Socket(SockDiagMessage::InetResponse(r))) => {
                Some(KernelSocket::Inet(transport, inet(r)))
            }
            (Self::Unix, Diagnostics::Socket(SockDiagMessage::UnixResponse(response))) => {
                Some(KernelSocket::Unix(unix(response)))
            }
            (Self::Packet, Diagnostics::PacketResponse(response)) => {
                Some(KernelSocket::Packet(packet(response)))
            }
            _ => None,
        }
    }
}

/// The request that asks for the one TCP socket whose local address is
/// `local` and whose remote one is `remote`, in any state: framed without
/// `NLM_F_DUMP`, the kernel answers with that socket's message alone, or
/// refuses with `ENOENT` where it has none (`inet_diag_find_one_icsk`) --
/// or, where no connection is there, with a listener bound to `local`,
/// whose remote address is unspecified, which a caller tells apart by it.
#[must_use]
pub fn exact(local: SocketAddr, remote: SocketAddr) -> InetRequest {
    InetRequest {
        family: if local.is_ipv4() { AF_INET } else { AF_INET6 },
        protocol: IPPROTO_TCP,
        extensions: ExtensionFlags::empty(),
        states: StateFlags::from_bits_retain(u32::MAX),
        socket_id: SocketId {
            source_port: local.port(),
            destination_port: remote.port(),
            source_address: local.ip(),
            destination_address: remote.ip(),
            interface_id: 0,
            cookie: NO_COOKIE,
        },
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

/// An internet socket (`inet_diag_msg`).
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

/// `TCP_LISTEN`.
pub const LISTEN: u8 = 10;
/// `TCP_CLOSE`: a datagram, raw or Unix datagram socket not connected.
pub const CLOSE: u8 = 7;

/// A Unix socket (`unix_diag_msg`).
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
    /// A path in the file system, its bytes.
    Path(Vec<u8>),
    /// A name in the abstract namespace, its bytes after the leading NUL.
    Abstract(Vec<u8>),
}

/// A packet socket (`packet_diag_msg`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketSocket {
    /// Its type: `SOCK_RAW` or `SOCK_DGRAM`.
    pub kind: u8,
    /// The protocol it receives, an `ETH_P_*`; 0 for none yet.
    pub protocol: u16,
    /// The device it is bound to, 0 for every device; none where the kernel
    /// did not say.
    pub device: Option<u32>,
    /// Its user, where the kernel said it.
    pub uid: Option<u32>,
    /// Its inode.
    pub inode: u32,
}

/// What the kernel says of an internet socket: every fact of its
/// `inet_diag_msg` and of the attributes it adds unasked.
#[must_use]
pub fn inet(response: &InetResponse) -> InetSocket {
    let id = &response.header.socket_id;
    let mut socket = InetSocket {
        local: SocketAddr::new(id.source_address, id.source_port),
        remote: SocketAddr::new(id.destination_address, id.destination_port),
        state: response.header.state,
        device: id.interface_id,
        v6only: false,
        cgroup: None,
        uid: response.header.uid,
        inode: response.header.inode,
    };
    for attribute in &response.nlas {
        match attribute {
            // Said of an IPv6 socket alone: an IPv4 socket takes no IPv6.
            InetNla::SkV6Only(only) => socket.v6only = *only && id.source_address.is_ipv6(),
            InetNla::Other(other) if other.kind() == INET_DIAG_CGROUP_ID => {
                socket.cgroup =
                    value(other).and_then(|bytes| bytes.try_into().ok().map(u64::from_ne_bytes));
            }
            _ => {}
        }
    }
    socket
}

/// The value of an attribute no crate type reads: its bytes, where it has
/// at most eight.
fn value(attribute: &netlink_packet_core::DefaultNla) -> Option<Vec<u8>> {
    let length = attribute.value_len();
    (length <= 8).then(|| {
        let mut bytes = vec![0; length];
        attribute.emit_value(&mut bytes);
        bytes
    })
}

/// What the kernel says of a Unix socket.
#[must_use]
pub fn unix(response: &UnixResponse) -> UnixSocket {
    let mut socket = UnixSocket {
        kind: response.header.kind,
        state: response.header.state,
        name: None,
        peer: None,
        uid: None,
        inode: response.header.inode,
    };
    for attribute in &response.nlas {
        match attribute {
            UnixNla::Name(UnixDiagName::Pathname(path)) => {
                socket.name = Some(UnixName::Path(path.as_encoded_bytes().to_vec()));
            }
            UnixNla::Name(UnixDiagName::Abstract(name)) => {
                socket.name = Some(UnixName::Abstract(name.clone()));
            }
            UnixNla::Peer(peer) => socket.peer = Some(*peer),
            UnixNla::Other(other) if other.kind() == UNIX_DIAG_UID => {
                socket.uid =
                    value(other).and_then(|bytes| bytes.try_into().ok().map(u32::from_ne_bytes));
            }
            _ => {}
        }
    }
    socket
}

/// What the kernel says of a packet socket.
#[must_use]
pub fn packet(response: &PacketResponse) -> PacketSocket {
    PacketSocket {
        kind: response.kind,
        protocol: response.protocol,
        device: response.device,
        uid: response.uid,
        inode: response.inode,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr};

    use netlink_packet_core::{NLM_F_DUMP, NLM_F_MULTIPART, NetlinkSerializable as _};
    use proptest::prelude::{any, proptest};

    use super::{
        Asked, Diagnostics, Family, InetSocket, KernelSocket, PacketResponse, PacketSocket,
        Transport, UnixName, UnixSocket, exact, state_name,
    };
    use crate::{Error, Heard, Requests};

    /// A netlink message of the sockets' diagnostics (`SOCK_DIAG_BY_FAMILY`)
    /// of request 1, part of a dump, with `payload`, padded to four as the
    /// next one starts: netlink(7)'s `nlmsghdr`, in the host's order.
    fn message(payload: &[u8]) -> Vec<u8> {
        let length = u32::try_from(16 + payload.len()).expect("short");
        let mut bytes = Vec::new();
        bytes.extend(length.to_ne_bytes());
        bytes.extend(20u16.to_ne_bytes());
        bytes.extend(NLM_F_MULTIPART.to_ne_bytes());
        bytes.extend(1u32.to_ne_bytes());
        bytes.extend(0u32.to_ne_bytes());
        bytes.extend(payload);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes
    }

    #[test]
    fn an_exact_question_names_one_connection_s_ends_in_the_kernel_s_order() {
        // inet_diag_req_v2 after the netlink header: IPv4, TCP, no
        // extension, every state; the socket's own port then its peer's,
        // in the network's order; its own address then its peer's, each in
        // sixteen bytes; no device; no cookie. Technique: equivalence
        // partitioning, IPv4 and IPv6. Oracle: `linux/inet_diag.h`.
        let request = crate::Requests::default().framed(
            crate::SockDiagMessage::InetRequest(exact(
                "127.0.0.1:8853".parse().expect("an address"),
                "127.0.0.1:40000".parse().expect("an address"),
            )),
            netlink_packet_core::NLM_F_ACK,
        );
        let body = request.bytes().get(16..).expect("a body");
        let mut expected = vec![2, 6, 0, 0, 0xff, 0xff, 0xff, 0xff];
        expected.extend(8853u16.to_be_bytes());
        expected.extend(40_000u16.to_be_bytes());
        for _ in 0..2 {
            expected.extend([127, 0, 0, 1]);
            expected.extend([0; 12]);
        }
        expected.extend([0; 4]);
        expected.extend([0xff; 8]);
        assert_eq!(body, expected.as_slice());
        let six = crate::Requests::default().framed(
            crate::SockDiagMessage::InetRequest(exact(
                "[::1]:8853".parse().expect("an address"),
                "[::1]:40000".parse().expect("an address"),
            )),
            netlink_packet_core::NLM_F_ACK,
        );
        assert_eq!(six.bytes().get(16..18), Some([10, 6].as_slice()));
    }

    /// An attribute, `nlattr`, padded to four.
    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(u16::try_from(4 + value.len()).expect("short").to_ne_bytes());
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(value);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes
    }

    /// `inet_diag_msg` as `sock_diag(7)` lays it out: the family, state,
    /// timer and retransmits; the socket's id -- the ports and addresses in
    /// the network's order, the device and the cookie --; then expiry, the
    /// queues, the user and the inode; then `attributes`.
    fn inet_message(
        state: u8,
        (local, remote): (SocketAddr, SocketAddr),
        (device, uid, inode): (u32, u32, u32),
        attributes: &[Vec<u8>],
    ) -> Vec<u8> {
        let family: u8 = if local.is_ipv4() { 2 } else { 10 };
        let mut payload = vec![family, state, 0, 0];
        payload.extend(local.port().to_be_bytes());
        payload.extend(remote.port().to_be_bytes());
        for address in [local.ip(), remote.ip()] {
            let mut octets = [0u8; 16];
            match address {
                IpAddr::V4(address) => octets[..4].copy_from_slice(&address.octets()),
                IpAddr::V6(address) => octets.copy_from_slice(&address.octets()),
            }
            payload.extend(octets);
        }
        payload.extend(device.to_ne_bytes());
        payload.extend([0xff; 8]);
        for word in [0u32, 0, 0, uid, inode] {
            payload.extend(word.to_ne_bytes());
        }
        for attribute in attributes {
            payload.extend(attribute);
        }
        message(&payload)
    }

    /// `unix_diag_msg`: the family, the type, the state, padding, the inode
    /// and the cookie; then `attributes`.
    fn unix_message(kind: u8, state: u8, inode: u32, attributes: &[Vec<u8>]) -> Vec<u8> {
        let mut payload = vec![1, kind, state, 0];
        payload.extend(inode.to_ne_bytes());
        payload.extend([0xff; 8]);
        for attribute in attributes {
            payload.extend(attribute);
        }
        message(&payload)
    }

    /// `packet_diag_msg`: the family, the type, the protocol in the host's
    /// order, the inode and the cookie; then `attributes`.
    fn packet_message(kind: u8, protocol: u16, inode: u32, attributes: &[Vec<u8>]) -> Vec<u8> {
        let mut payload = vec![17, kind];
        payload.extend(protocol.to_ne_bytes());
        payload.extend(inode.to_ne_bytes());
        payload.extend([0xff; 8]);
        for attribute in attributes {
            payload.extend(attribute);
        }
        message(&payload)
    }

    /// The sockets `asked`'s answer reads `datagram` as, request 1's, and
    /// what was heard.
    fn read(asked: Asked, datagram: &[u8]) -> (Result<Heard, Error>, Vec<KernelSocket>) {
        let mut answer = Requests::default()
            .framed(asked.request(), NLM_F_DUMP)
            .answer();
        let mut found = Vec::new();
        let heard = answer.read(datagram, |message: Diagnostics| {
            found.extend(asked.socket(&message));
        });
        (heard, found)
    }

    fn address(text: &str) -> SocketAddr {
        text.parse().expect("an address")
    }

    /// The bytes `asked`'s request is framed as, after the netlink header.
    fn requested(asked: Asked) -> Vec<u8> {
        let request = asked.request();
        let mut bytes = vec![0; request.buffer_len()];
        request.serialize(&mut bytes);
        assert_eq!(request.message_type(), 20, "SOCK_DIAG_BY_FAMILY");
        bytes
    }

    /// Verifies: REQ-NETLINK-10. Technique: partition. Oracle: specification.
    #[test]
    fn each_dump_asks_its_family_every_state_and_no_one_socket() {
        // Specification: sock_diag(7)'s `inet_diag_req_v2` -- family,
        // protocol, extensions, padding, the states, then a socket id of
        // nought but a cookie of `INET_DIAG_NOCOOKIE`; `unix_diag_req` --
        // family, protocol, padding, the states, the inode, what is shown,
        // the cookie --; linux/packet_diag.h's `packet_diag_req`.
        let cases = [
            (Asked::Inet(Family::V4, Transport::Tcp), 2, 6),
            (Asked::Inet(Family::V6, Transport::Tcp), 10, 6),
            (Asked::Inet(Family::V4, Transport::Udp), 2, 17),
            (Asked::Inet(Family::V6, Transport::Udp), 10, 17),
            (Asked::Inet(Family::V4, Transport::Raw), 2, 255),
            (Asked::Inet(Family::V6, Transport::Raw), 10, 255),
        ];
        for (asked, family, protocol) in cases {
            let bytes = requested(asked);
            assert_eq!(bytes.len(), 56, "{asked:?}");
            assert_eq!(bytes[..4], [family, protocol, 0, 0], "{asked:?}");
            assert_eq!(bytes[4..8], u32::MAX.to_ne_bytes(), "every state");
            assert_eq!(bytes[8..48], [0; 40], "no port, address or device");
            assert_eq!(bytes[48..56], [0xff; 8], "no cookie");
        }
        let unix = requested(Asked::Unix);
        assert_eq!(unix.len(), 24);
        assert_eq!(unix[..4], [1, 0, 0, 0]);
        assert_eq!(unix[4..8], u32::MAX.to_ne_bytes(), "every state");
        assert_eq!(unix[8..12], 0u32.to_ne_bytes(), "no inode");
        // UDIAG_SHOW_NAME, UDIAG_SHOW_PEER and UDIAG_SHOW_UID.
        assert_eq!(unix[12..16], (0x01u32 | 0x04 | 0x40).to_ne_bytes());
        let packet = requested(Asked::Packet);
        assert_eq!(packet.len(), 20);
        assert_eq!(
            packet[..8],
            [17, 0, 0, 0, 0, 0, 0, 0],
            "no protocol, no inode"
        );
        assert_eq!(packet[8..12], 1u32.to_ne_bytes(), "PACKET_SHOW_INFO");
        assert_eq!(packet[12..20], [0xff; 8], "no cookie");
        assert_eq!(Asked::EVERY.len(), 8);
        for (at, asked) in Asked::EVERY.iter().enumerate() {
            assert!(!Asked::EVERY[at + 1..].contains(asked), "each dump once");
        }
    }

    /// Verifies: REQ-NETLINK-10. Technique: partition. Oracle: specification.
    #[test]
    fn an_internet_socket_is_read_with_every_fact_the_kernel_said() {
        // A listener of IPv6 alone, bound to device 3, made in control
        // group 4242; the cgroup's attribute as `nla_put_u64_64bit` writes
        // it, with the padding attribute (`INET_DIAG_PAD`) before it.
        let listener = inet_message(
            10,
            (address("[::]:22"), address("[::]:0")),
            (3, 0, 77),
            &[
                attribute(11, &[1]),
                attribute(14, &[]),
                attribute(21, &4242u64.to_ne_bytes()),
            ],
        );
        let (heard, found) = read(Asked::Inet(Family::V6, Transport::Tcp), &listener);
        assert_eq!(heard.expect("read"), Heard::Continues);
        assert_eq!(
            found,
            [KernelSocket::Inet(
                Transport::Tcp,
                InetSocket {
                    local: address("[::]:22"),
                    remote: address("[::]:0"),
                    state: 10,
                    device: 3,
                    v6only: true,
                    cgroup: Some(4242),
                    uid: 0,
                    inode: 77,
                }
            )]
        );
        // A connection of IPv4's, of user 1000, said without either
        // attribute; one said IPv6's alone is not, being IPv4's; a control
        // group said in a length no `u64` has is not said.
        let connection = inet_message(
            1,
            (address("192.0.2.1:40000"), address("198.51.100.7:443")),
            (0, 1000, 78),
            &[attribute(11, &[1]), attribute(21, &[1, 2, 3])],
        );
        let (_, found) = read(Asked::Inet(Family::V4, Transport::Udp), &connection);
        let KernelSocket::Inet(transport, socket) = &found[0] else {
            panic!("an internet socket: {found:?}");
        };
        assert_eq!(*transport, Transport::Udp, "the transport asked");
        assert_eq!(socket.remote, address("198.51.100.7:443"));
        assert_eq!((socket.state, socket.uid, socket.inode), (1, 1000, 78));
        assert!(!socket.v6only);
        assert_eq!(socket.cgroup, None);
    }

    /// Verifies: REQ-NETLINK-10. Technique: partition. Oracle: specification.
    #[test]
    fn a_unix_socket_is_read_with_its_name_its_peer_and_its_user() {
        // A path is said with its NUL, an abstract name after its leading
        // one (`sk_diag_dump_name`).
        let path = unix_message(
            1,
            10,
            5,
            &[
                attribute(0, b"/run/dbus/system_bus_socket\0"),
                attribute(7, &0u32.to_ne_bytes()),
            ],
        );
        let mut datagram = path;
        datagram.extend(unix_message(
            2,
            1,
            6,
            &[
                attribute(0, b"\0/org/atomos/x"),
                attribute(2, &5u32.to_ne_bytes()),
            ],
        ));
        datagram.extend(unix_message(5, 7, 7, &[]));
        let (_, found) = read(Asked::Unix, &datagram);
        assert_eq!(
            found,
            [
                KernelSocket::Unix(UnixSocket {
                    kind: 1,
                    state: 10,
                    name: Some(UnixName::Path(b"/run/dbus/system_bus_socket".to_vec())),
                    peer: None,
                    uid: Some(0),
                    inode: 5,
                }),
                KernelSocket::Unix(UnixSocket {
                    kind: 2,
                    state: 1,
                    name: Some(UnixName::Abstract(b"/org/atomos/x".to_vec())),
                    peer: Some(5),
                    uid: None,
                    inode: 6,
                }),
                KernelSocket::Unix(UnixSocket {
                    kind: 5,
                    state: 7,
                    name: None,
                    peer: None,
                    uid: None,
                    inode: 7,
                }),
            ]
        );
        assert_eq!(found[2].inode(), 7);
    }

    /// Verifies: REQ-NETLINK-10. Technique: partition. Oracle: specification.
    #[test]
    fn a_packet_socket_is_read_with_its_device_and_its_user() {
        // linux/packet_diag.h: `packet_diag_info` (its device first, then
        // five more words), the user; an attribute of no kind read here
        // (`PACKET_DIAG_MCLIST`) passed over.
        let mut info = 2u32.to_ne_bytes().to_vec();
        info.resize(24, 0);
        let mut datagram = packet_message(
            3,
            0x0800,
            9,
            &[
                attribute(0, &info),
                attribute(1, &[1, 2, 3, 4]),
                attribute(5, &0u32.to_ne_bytes()),
            ],
        );
        datagram.extend(packet_message(2, 3, 10, &[]));
        let (heard, found) = read(Asked::Packet, &datagram);
        assert_eq!(heard.expect("read"), Heard::Continues);
        assert_eq!(
            found,
            [
                KernelSocket::Packet(PacketSocket {
                    kind: 3,
                    protocol: 0x0800,
                    device: Some(2),
                    uid: Some(0),
                    inode: 9,
                }),
                KernelSocket::Packet(PacketSocket {
                    kind: 2,
                    protocol: 3,
                    device: None,
                    uid: None,
                    inode: 10,
                }),
            ]
        );
    }

    /// Verifies: REQ-NETLINK-4, REQ-NETLINK-10. Technique: boundary. Oracle: specification.
    #[test]
    fn a_packet_socket_cut_short_or_a_family_unread_refuses_the_answer() {
        // A header one byte short of `packet_diag_msg`; an attribute too
        // short for its word; a family the diagnostics have no reader of
        // (`AF_NETLINK`).
        let mut short = vec![17, 3];
        short.resize(15, 0);
        let short_info = packet_message(3, 3, 1, &[attribute(0, &[1, 2])]);
        let mut netlink = vec![16, 3];
        netlink.resize(16, 0);
        for datagram in [message(&short), short_info, message(&netlink)] {
            let (heard, found) = read(Asked::Packet, &datagram);
            assert!(matches!(heard, Err(Error::Undecodable)), "{datagram:?}");
            assert_eq!(found, Vec::new());
        }
    }

    /// Verifies: REQ-NETLINK-10. Technique: partition. Oracle: specification.
    #[test]
    fn a_message_of_another_family_than_asked_is_no_socket_of_the_dump() {
        let unix = unix_message(1, 10, 5, &[]);
        let (heard, found) = read(Asked::Inet(Family::V4, Transport::Tcp), &unix);
        assert_eq!(heard.expect("read"), Heard::Continues);
        assert_eq!(found, Vec::new());
        let inet = inet_message(
            10,
            (address("0.0.0.0:22"), address("0.0.0.0:0")),
            (0, 0, 1),
            &[],
        );
        assert_eq!(read(Asked::Unix, &inet).1, Vec::new());
        assert_eq!(read(Asked::Packet, &inet).1, Vec::new());
        let packet = packet_message(3, 3, 1, &[]);
        assert_eq!(read(Asked::Unix, &packet).1, Vec::new());
    }

    /// Verifies: REQ-NETLINK-10. Technique: boundary. Oracle: specification.
    #[test]
    fn every_state_the_kernel_has_is_named_and_none_other() {
        // include/net/tcp_states.h, from TCP_ESTABLISHED (1) to
        // TCP_BOUND_INACTIVE (13); nought and fourteen are none of them.
        let named: Vec<&str> = (0..=14).map(state_name).collect();
        assert_eq!(
            named,
            [
                "UNKNOWN",
                "ESTABLISHED",
                "SYN_SENT",
                "SYN_RECV",
                "FIN_WAIT1",
                "FIN_WAIT2",
                "TIME_WAIT",
                "CLOSE",
                "CLOSE_WAIT",
                "LAST_ACK",
                "LISTEN",
                "CLOSING",
                "NEW_SYN_RECV",
                "BOUND_INACTIVE",
                "UNKNOWN",
            ]
        );
        assert_eq!(state_name(super::LISTEN), "LISTEN");
        assert_eq!(state_name(super::CLOSE), "CLOSE");
    }

    /// Verifies: REQ-NETLINK-10. Technique: example (the property test's
    /// unit twin, which coverage runs where it skips property tests).
    /// Oracle: relation -- a packet socket written as the kernel writes it
    /// is read back as it was written, its inode among the rest.
    #[test]
    fn a_packet_socket_bound_with_its_user_is_read_back_as_it_was_written() {
        for (device, uid) in [(Some(3), Some(1000)), (None, None)] {
            let written = PacketResponse {
                kind: 3,
                protocol: 0x0003,
                inode: 4242,
                device,
                uid,
            };
            let framed = Diagnostics::PacketResponse(written.clone());
            let mut payload = vec![0; framed.buffer_len()];
            framed.serialize(&mut payload);
            let (heard, found) = read(Asked::Packet, &message(&payload));
            assert_eq!(heard.expect("read"), Heard::Continues);
            assert_eq!(found, vec![KernelSocket::Packet(super::packet(&written))]);
            assert_eq!(found[0].inode(), 4242);
        }
        let unix = KernelSocket::Unix(super::UnixSocket {
            kind: 1,
            state: super::LISTEN,
            name: None,
            peer: None,
            uid: None,
            inode: 7,
        });
        assert_eq!(unix.inode(), 7);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NETLINK-10. Technique: property. Oracle: relation.
        /// Property: a packet socket written as the kernel writes it is
        /// read back as it was written.
        #[test]
        fn a_packet_socket_written_is_read_back(
            kind in any::<u8>(),
            protocol in any::<u16>(),
            inode in any::<u32>(),
            device in proptest::option::of(any::<u32>()),
            uid in proptest::option::of(any::<u32>()),
        ) {
            let written = PacketResponse { kind, protocol, inode, device, uid };
            let framed = Diagnostics::PacketResponse(written.clone());
            let mut payload = vec![0; framed.buffer_len()];
            framed.serialize(&mut payload);
            let (heard, found) = read(Asked::Packet, &message(&payload));
            proptest::prop_assert_eq!(heard.expect("read"), Heard::Continues);
            proptest::prop_assert_eq!(
                found,
                vec![KernelSocket::Packet(super::packet(&written))]
            );
        }

        /// Verifies: REQ-NETLINK-4. Technique: property. Oracle: invariant.
        /// Property: any bytes are read or refused by every dump, never a
        /// panic.
        #[test]
        fn any_bytes_are_read_or_refused_by_every_dump(
            bytes in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            for asked in Asked::EVERY {
                let _ = read(asked, &bytes);
            }
        }
    }
}
