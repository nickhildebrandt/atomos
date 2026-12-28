// SPDX-License-Identifier: Apache-2.0

//! The sockets' diagnostics (`NETLINK_SOCK_DIAG`, `sock_diag(7)`), as the
//! kernel says them: every socket of a network namespace, of every family a
//! socket can claim an address or a name in -- TCP, UDP and raw sockets of
//! IPv4 and IPv6, Unix sockets, packet sockets --, read whole, each with
//! what the kernel says of it (decision 0312 §4 as amended 2026-12-29;
//! roadmap M3.170, M3.328).
//!
//! - [`Diagnostics`] is the family's message, every family's this
//!   module's own, laid out as `linux/inet_diag.h`, `linux/unix_diag.h` and
//!   `linux/packet_diag.h` say: the requests [`InetRequest`],
//!   [`UnixRequest`] and [`PacketRequest`], and the kernel's word of a
//!   socket, [`InetResponse`], [`UnixResponse`] and [`PacketResponse`],
//!   their attributes read by [`crate::attributes`]; an internet socket's
//!   two ends are of one family by their type ([`Ends`]).
//! - [`Asked`] names one dump -- a family and, of the internet's, a
//!   transport --, frames its request ([`Asked::request`]) and reads each
//!   message of its answer as a [`KernelSocket`] ([`Asked::socket`]);
//!   [`Asked::EVERY`] is the whole namespace. [`InetRequest`] asks for the
//!   internet's sockets of one transport at given ends, in given states:
//!   the test harness's lookup of one connection and its dump of a port.
//! - [`inet`], [`unix`] and [`packet`] read one message of each family:
//!   the facts the kernel gives; which of them matter is each reader's to
//!   choose (0312 §3).
//!
//! **What the kernel says, and what it does not.** Of an internet socket:
//! its addresses and ports, its state, the device it is bound to
//! (`idiag_if`, `SO_BINDTODEVICE`'s), whether an IPv6 socket takes IPv6
//! alone (`INET_DIAG_SKV6ONLY`), the control group it was made in
//! (`INET_DIAG_CGROUP_ID`, the cgroup v2 directory's inode), its user and
//! its inode; its timer, retransmissions and queues, which no reader asks,
//! are passed over. The transport is not in the answer: it is what was
//! asked. Of a raw socket the kernel gives its protocol as its local port
//! (`inet_create`: `inet_sport` is the protocol of a raw socket). Of a Unix
//! socket: its type, its state, its name -- a path or an abstract name, or
//! none --, its peer and its user; of a packet socket: its type, its
//! protocol, the device it is bound to and its user. Neither a Unix nor a
//! packet socket's answer carries a control group.
//!
//! **Read whole or refused**, as every message of this crate: a message
//! shorter than its family's header, of a family no reader here reads, or
//! with an attribute read here in a size its type does not have, refuses
//! the answer ([`crate::Error::Undecodable`]); an attribute of a kind not
//! read here is passed over.
//!
//! **No I/O here** (0312 §1): the socket and how it waits are the caller's.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use netlink_packet_core::{DecodeError, NetlinkDeserializable, NetlinkHeader, NetlinkSerializable};

use crate::attributes::{self, Malformed};

/// `SOCK_DIAG_BY_FAMILY`: the one message type of the sockets'
/// diagnostics, a request's and an answer's.
const SOCK_DIAG_BY_FAMILY: u16 = 20;
/// `AF_UNIX`.
const AF_UNIX: u8 = 1;
/// `AF_INET`.
const AF_INET: u8 = 2;
/// `AF_INET6`.
const AF_INET6: u8 = 10;
/// `AF_PACKET`.
const AF_PACKET: u8 = 17;
/// `IPPROTO_TCP`.
const IPPROTO_TCP: u8 = 6;
/// `IPPROTO_UDP`.
const IPPROTO_UDP: u8 = 17;
/// `IPPROTO_RAW`: the internet's raw sockets asked (`raw_diag`).
const IPPROTO_RAW: u8 = 255;
/// `INET_DIAG_NOCOOKIE`: no one socket asked for by its cookie.
const NO_COOKIE: [u8; 8] = [0xff; 8];
/// The length of `inet_diag_req_v2`: the family, the protocol, the
/// extensions, padding, the states and the socket's id.
const INET_REQUEST: usize = 56;
/// The length of `inet_diag_msg`: the family, the state, the timer, the
/// retransmissions, the socket's id, the expiry, the two queues, the user
/// and the inode.
const INET_HEADER: usize = 72;
/// `INET_DIAG_SKV6ONLY` (`linux/inet_diag.h`): whether an IPv6 socket takes
/// IPv6 alone, a `u8`.
const INET_DIAG_SKV6ONLY: u16 = 11;
/// `INET_DIAG_CGROUP_ID` (`linux/inet_diag.h`): the control group a socket
/// was made in, a `u64` in the host's order.
const INET_DIAG_CGROUP_ID: u16 = 21;
/// The length of `unix_diag_req`: the family, the protocol, padding, the
/// states, the inode, what is shown and the cookie.
const UNIX_REQUEST: usize = 24;
/// The length of `unix_diag_msg`: the family, the type, the state,
/// padding, the inode and the cookie.
const UNIX_HEADER: usize = 16;
/// `UNIX_DIAG_NAME` (`linux/unix_diag.h`): a Unix socket's name, a path
/// with its NUL or an abstract name after its leading one.
const UNIX_DIAG_NAME: u16 = 0;
/// `UNIX_DIAG_PEER`: the inode of a connected Unix socket's peer, a `u32`.
const UNIX_DIAG_PEER: u16 = 2;
/// `UNIX_DIAG_UID`: a Unix socket's user, a `u32`.
const UNIX_DIAG_UID: u16 = 7;
/// `UDIAG_SHOW_NAME`, which asks for [`UNIX_DIAG_NAME`].
const UDIAG_SHOW_NAME: u32 = 0x01;
/// `UDIAG_SHOW_PEER`, which asks for [`UNIX_DIAG_PEER`].
const UDIAG_SHOW_PEER: u32 = 0x04;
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
/// The length of `packet_diag_info`, whose first word is the device.
const PACKET_INFO: usize = 24;

/// A message of the sockets' diagnostics, of any of its socket families.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Diagnostics {
    /// A request of the internet's sockets.
    InetRequest(InetRequest),
    /// An internet socket, as the kernel says it.
    InetResponse(InetResponse),
    /// A request of the Unix family's sockets.
    UnixRequest(UnixRequest),
    /// A Unix socket, as the kernel says it.
    UnixResponse(UnixResponse),
    /// A request of the packet family's sockets.
    PacketRequest(PacketRequest),
    /// A packet socket, as the kernel says it.
    PacketResponse(PacketResponse),
}

/// An internet socket's two ends, `inet_diag_sockid`'s ports and
/// addresses: of one family, as the message's one family byte says them.
/// A scope of an IPv6 address is not said: the device is the message's
/// own field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ends {
    /// IPv4's: the local end, then the remote.
    V4(SocketAddrV4, SocketAddrV4),
    /// IPv6's: the local end, then the remote.
    V6(SocketAddrV6, SocketAddrV6),
}

impl Ends {
    /// The ends `local` and `remote`, where they are of one family; none
    /// where they are not, which no socket has.
    #[must_use]
    pub const fn of(local: SocketAddr, remote: SocketAddr) -> Option<Self> {
        match (local, remote) {
            (SocketAddr::V4(local), SocketAddr::V4(remote)) => Some(Self::V4(local, remote)),
            (SocketAddr::V6(local), SocketAddr::V6(remote)) => Some(Self::V6(local, remote)),
            _ => None,
        }
    }

    /// The local end.
    #[must_use]
    pub const fn local(self) -> SocketAddr {
        match self {
            Self::V4(local, _) => SocketAddr::V4(local),
            Self::V6(local, _) => SocketAddr::V6(local),
        }
    }

    /// The remote end.
    #[must_use]
    pub const fn remote(self) -> SocketAddr {
        match self {
            Self::V4(_, remote) => SocketAddr::V4(remote),
            Self::V6(_, remote) => SocketAddr::V6(remote),
        }
    }

    /// The family byte, `AF_INET` or `AF_INET6`.
    const fn family(self) -> u8 {
        match self {
            Self::V4(..) => AF_INET,
            Self::V6(..) => AF_INET6,
        }
    }
}

/// `inet_diag_req_v2`: the internet's sockets of one transport, of the
/// family of `ends`, in the states `states` names, on any device, no socket
/// named by its cookie, no extension asked for. A dump (`NLM_F_DUMP`) is
/// narrowed by the ends' ports alone, port nought matching any, as the
/// kernel's dumps read no address without a filter's bytecode; an exact
/// lookup names one socket by both ends, ports and addresses as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InetRequest {
    /// `sdiag_protocol`: the transport asked.
    pub transport: Transport,
    /// `idiag_states`: a bit for each `TCP_*` state asked, `1 << state`.
    pub states: u32,
    /// `id.idiag_src`, `id.idiag_sport`, `id.idiag_dst` and
    /// `id.idiag_dport`.
    pub ends: Ends,
}

/// `inet_diag_msg` and the attributes read of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InetResponse {
    /// `idiag_state`, a `TCP_*` of the kernel's ([`state_name`]).
    pub state: u8,
    /// `id.idiag_src`, `id.idiag_sport`, `id.idiag_dst` and
    /// `id.idiag_dport`.
    pub ends: Ends,
    /// `id.idiag_if`: the device it is bound to, 0 for none.
    pub device: u32,
    /// `idiag_uid`.
    pub uid: u32,
    /// `idiag_inode`.
    pub inode: u32,
    /// `INET_DIAG_SKV6ONLY`, where it was said.
    pub v6only: Option<bool>,
    /// `INET_DIAG_CGROUP_ID`, where it was said.
    pub cgroup: Option<u64>,
}

/// `unix_diag_req`: a dump of every Unix socket in every state, with what
/// `show` asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnixRequest {
    /// `udiag_show`: the `UDIAG_SHOW_*` attributes asked for.
    pub show: u32,
}

/// `unix_diag_msg` and the attributes read of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixResponse {
    /// `udiag_type`.
    pub kind: u8,
    /// `udiag_state`.
    pub state: u8,
    /// `udiag_ino`.
    pub inode: u32,
    /// `UNIX_DIAG_NAME`, where it was said.
    pub name: Option<UnixName>,
    /// `UNIX_DIAG_PEER`, where it was said.
    pub peer: Option<u32>,
    /// `UNIX_DIAG_UID`, where it was said.
    pub uid: Option<u32>,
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

/// The length an attribute holding `value` takes, its padding counted.
fn attribute_len(value: usize) -> usize {
    (4 + value).next_multiple_of(4)
}

/// `bytes`' attribute of `kind` holding `value`, written at `at`, its
/// padding zeroed; where the next one starts. Written in place, as
/// `NetlinkSerializable` writes into the buffer it was told the length of
/// and cannot fail -- [`crate::attributes::Writer`] builds a buffer of its
/// own and refuses an overlong value. A value longer than an attribute's
/// length can say (65,531 bytes; no name the kernel says is longer than
/// `sun_path`'s 108) is written with the length nought, which every
/// reader refuses ([`crate::attributes::read`]): never read as a shorter
/// value.
fn put(bytes: &mut [u8], at: usize, kind: u16, value: &[u8]) -> usize {
    let length = u16::try_from(4 + value.len()).unwrap_or(0);
    bytes[at..at + 2].copy_from_slice(&length.to_ne_bytes());
    bytes[at + 2..at + 4].copy_from_slice(&kind.to_ne_bytes());
    bytes[at + 4..at + 4 + value.len()].copy_from_slice(value);
    let next = at + attribute_len(value.len());
    bytes[at + 4 + value.len()..next].fill(0);
    next
}

/// An address's sixteen bytes in `inet_diag_sockid`: an IPv4 address in the
/// first four, in the network's order.
fn octets(address: IpAddr) -> [u8; 16] {
    let mut octets = [0u8; 16];
    match address {
        IpAddr::V4(address) => octets[..4].copy_from_slice(&address.octets()),
        IpAddr::V6(address) => octets = address.octets(),
    }
    octets
}

/// `inet_diag_sockid` of `ends`, at `bytes`' first 48: the ports and
/// addresses in the network's order, the device, the cookie.
fn socket_id(bytes: &mut [u8], ends: Ends, device: u32) {
    let (local, remote) = (ends.local(), ends.remote());
    bytes[0..2].copy_from_slice(&local.port().to_be_bytes());
    bytes[2..4].copy_from_slice(&remote.port().to_be_bytes());
    bytes[4..20].copy_from_slice(&octets(local.ip()));
    bytes[20..36].copy_from_slice(&octets(remote.ip()));
    bytes[36..40].copy_from_slice(&device.to_ne_bytes());
    bytes[40..48].copy_from_slice(&NO_COOKIE);
}

impl Transport {
    /// Its `IPPROTO_*`.
    const fn protocol(self) -> u8 {
        match self {
            Self::Tcp => IPPROTO_TCP,
            Self::Udp => IPPROTO_UDP,
            Self::Raw => IPPROTO_RAW,
        }
    }
}

impl InetResponse {
    /// The attributes it carries, written after its header.
    fn attributes_len(&self) -> usize {
        self.v6only.map_or(0, |_| attribute_len(1)) + self.cgroup.map_or(0, |_| attribute_len(8))
    }
}

impl UnixResponse {
    /// Its name as `UNIX_DIAG_NAME` holds it: a path with its NUL, an
    /// abstract name after a leading one.
    fn name_value(&self) -> Option<Vec<u8>> {
        self.name.as_ref().map(|name| match name {
            UnixName::Path(path) => [path.as_slice(), &[0]].concat(),
            UnixName::Abstract(name) => [&[0], name.as_slice()].concat(),
        })
    }
}

impl NetlinkSerializable for Diagnostics {
    fn message_type(&self) -> u16 {
        SOCK_DIAG_BY_FAMILY
    }

    fn buffer_len(&self) -> usize {
        match self {
            Self::InetRequest(_) => INET_REQUEST,
            Self::InetResponse(response) => INET_HEADER + response.attributes_len(),
            Self::UnixRequest(_) => UNIX_REQUEST,
            Self::UnixResponse(response) => {
                UNIX_HEADER
                    + response
                        .name_value()
                        .map_or(0, |name| attribute_len(name.len()))
                    + response.peer.map_or(0, |_| attribute_len(4))
                    + response.uid.map_or(0, |_| attribute_len(4))
            }
            Self::PacketRequest(_) => PACKET_REQUEST,
            Self::PacketResponse(response) => {
                PACKET_HEADER
                    + response.device.map_or(0, |_| attribute_len(PACKET_INFO))
                    + response.uid.map_or(0, |_| attribute_len(4))
            }
        }
    }

    fn serialize(&self, buffer: &mut [u8]) {
        match self {
            // inet_diag_req_v2: the family, the protocol, no extension,
            // padding, the states, the socket's id on no device.
            Self::InetRequest(request) => {
                buffer[..4].copy_from_slice(&[
                    request.ends.family(),
                    request.transport.protocol(),
                    0,
                    0,
                ]);
                buffer[4..8].copy_from_slice(&request.states.to_ne_bytes());
                socket_id(&mut buffer[8..56], request.ends, 0);
            }
            // inet_diag_msg and its attributes, as the kernel writes them:
            // what a test frames to read back.
            Self::InetResponse(response) => {
                buffer[..4].copy_from_slice(&[response.ends.family(), response.state, 0, 0]);
                socket_id(&mut buffer[4..52], response.ends, response.device);
                buffer[52..64].fill(0);
                buffer[64..68].copy_from_slice(&response.uid.to_ne_bytes());
                buffer[68..72].copy_from_slice(&response.inode.to_ne_bytes());
                let mut at = INET_HEADER;
                if let Some(only) = response.v6only {
                    at = put(buffer, at, INET_DIAG_SKV6ONLY, &[u8::from(only)]);
                }
                if let Some(cgroup) = response.cgroup {
                    put(buffer, at, INET_DIAG_CGROUP_ID, &cgroup.to_ne_bytes());
                }
            }
            // unix_diag_req: the family, no protocol, padding, every state,
            // no inode, what is shown, and no cookie.
            Self::UnixRequest(request) => {
                buffer[..4].copy_from_slice(&[AF_UNIX, 0, 0, 0]);
                buffer[4..8].copy_from_slice(&u32::MAX.to_ne_bytes());
                buffer[8..12].copy_from_slice(&0u32.to_ne_bytes());
                buffer[12..16].copy_from_slice(&request.show.to_ne_bytes());
                buffer[16..24].copy_from_slice(&NO_COOKIE);
            }
            // unix_diag_msg and its attributes, as the kernel writes them.
            Self::UnixResponse(response) => {
                buffer[..4].copy_from_slice(&[AF_UNIX, response.kind, response.state, 0]);
                buffer[4..8].copy_from_slice(&response.inode.to_ne_bytes());
                buffer[8..16].copy_from_slice(&NO_COOKIE);
                let mut at = UNIX_HEADER;
                if let Some(name) = response.name_value() {
                    at = put(buffer, at, UNIX_DIAG_NAME, &name);
                }
                if let Some(peer) = response.peer {
                    at = put(buffer, at, UNIX_DIAG_PEER, &peer.to_ne_bytes());
                }
                if let Some(uid) = response.uid {
                    put(buffer, at, UNIX_DIAG_UID, &uid.to_ne_bytes());
                }
            }
            // packet_diag_req: the family, no protocol, padding, no inode,
            // what is shown, and no cookie.
            Self::PacketRequest(request) => {
                buffer[..4].copy_from_slice(&[AF_PACKET, 0, 0, 0]);
                buffer[4..8].copy_from_slice(&0u32.to_ne_bytes());
                buffer[8..12].copy_from_slice(&request.show.to_ne_bytes());
                buffer[12..20].copy_from_slice(&NO_COOKIE);
            }
            // packet_diag_msg and its attributes, as the kernel writes them.
            Self::PacketResponse(response) => {
                buffer[0] = AF_PACKET;
                buffer[1] = response.kind;
                buffer[2..4].copy_from_slice(&response.protocol.to_ne_bytes());
                buffer[4..8].copy_from_slice(&response.inode.to_ne_bytes());
                buffer[8..16].copy_from_slice(&NO_COOKIE);
                let mut at = PACKET_HEADER;
                if let Some(device) = response.device {
                    let mut info = [0u8; PACKET_INFO];
                    info[..4].copy_from_slice(&device.to_ne_bytes());
                    at = put(buffer, at, PACKET_DIAG_INFO, &info);
                }
                if let Some(uid) = response.uid {
                    put(buffer, at, PACKET_DIAG_UID, &uid.to_ne_bytes());
                }
            }
        }
    }
}

impl NetlinkDeserializable for Diagnostics {
    type Error = DecodeError;

    /// The kernel's word of a socket, of the family its first byte names:
    /// an internet, a Unix or a packet socket's; any other refused.
    fn deserialize(header: &NetlinkHeader, payload: &[u8]) -> Result<Self, DecodeError> {
        if header.message_type != SOCK_DIAG_BY_FAMILY {
            return Err(DecodeError::from(
                "a message of the sockets' diagnostics of another type than SOCK_DIAG_BY_FAMILY",
            ));
        }
        match payload.first() {
            Some(&(AF_INET | AF_INET6)) => inet_response(payload).map(Self::InetResponse),
            Some(&AF_UNIX) => unix_response(payload).map(Self::UnixResponse),
            Some(&AF_PACKET) => packet_response(payload).map(Self::PacketResponse),
            _ => Err(DecodeError::from(
                "a socket of a family the sockets' diagnostics have no reader of",
            )),
        }
    }
}

/// Attributes read as no attributes of their kind.
fn malformed(_: Malformed) -> DecodeError {
    DecodeError::from("a socket's attribute that cannot be read as its kind")
}

/// A word in the host's order at `bytes`' `at`, which holds it.
fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// The ends of `inet_diag_msg`'s `inet_diag_sockid`, at `head`'s 4 to 40,
/// of `family`: the ports, then the addresses' sixteen bytes each, in the
/// network's order; an IPv4 address the first four of its sixteen.
fn ends(head: &[u8], family: u8) -> Ends {
    let port = |at: usize| u16::from_be_bytes([head[at], head[at + 1]]);
    let (local, remote) = (port(4), port(6));
    let sixteen = |at: usize| {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&head[at..at + 16]);
        octets
    };
    let (source, destination) = (sixteen(8), sixteen(24));
    if family == AF_INET {
        let four = |octets: [u8; 16]| Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
        Ends::V4(
            SocketAddrV4::new(four(source), local),
            SocketAddrV4::new(four(destination), remote),
        )
    } else {
        Ends::V6(
            SocketAddrV6::new(Ipv6Addr::from(source), local, 0, 0),
            SocketAddrV6::new(Ipv6Addr::from(destination), remote, 0, 0),
        )
    }
}

/// `inet_diag_msg`, then its attributes, each within the message.
fn inet_response(payload: &[u8]) -> Result<InetResponse, DecodeError> {
    let (head, attributes) = payload
        .split_at_checked(INET_HEADER)
        .ok_or_else(|| DecodeError::from("an internet socket's message without its header"))?;
    let family = head[0];
    let mut response = InetResponse {
        state: head[1],
        ends: ends(head, family),
        device: word(head, 40),
        uid: word(head, 64),
        inode: word(head, 68),
        v6only: None,
        cgroup: None,
    };
    for attribute in attributes::read(attributes).map_err(malformed)? {
        match attribute.kind {
            INET_DIAG_SKV6ONLY => {
                response.v6only = Some(attribute.u8().map_err(malformed)? != 0);
            }
            INET_DIAG_CGROUP_ID => {
                let bytes =
                    <[u8; 8]>::try_from(attribute.value).map_err(|_| malformed(Malformed))?;
                response.cgroup = Some(u64::from_ne_bytes(bytes));
            }
            _ => {}
        }
    }
    Ok(response)
}

/// `unix_diag_msg`, then its attributes, each within the message.
fn unix_response(payload: &[u8]) -> Result<UnixResponse, DecodeError> {
    let (head, attributes) = payload
        .split_at_checked(UNIX_HEADER)
        .ok_or_else(|| DecodeError::from("a Unix socket's message without its header"))?;
    let mut response = UnixResponse {
        kind: head[1],
        state: head[2],
        inode: word(head, 4),
        name: None,
        peer: None,
        uid: None,
    };
    for attribute in attributes::read(attributes).map_err(malformed)? {
        match attribute.kind {
            UNIX_DIAG_NAME => response.name = Some(unix_name(attribute.value)?),
            UNIX_DIAG_PEER => response.peer = Some(attribute.u32().map_err(malformed)?),
            UNIX_DIAG_UID => response.uid = Some(attribute.u32().map_err(malformed)?),
            _ => {}
        }
    }
    Ok(response)
}

/// A Unix socket's name as `UNIX_DIAG_NAME` says it (`sk_diag_dump_name`):
/// an abstract name after its leading NUL, else a path ended by its one
/// NUL.
fn unix_name(value: &[u8]) -> Result<UnixName, DecodeError> {
    if let Some((0, name)) = value.split_first() {
        return Ok(UnixName::Abstract(name.to_vec()));
    }
    match value.split_last() {
        Some((0, path)) if !path.contains(&0) => Ok(UnixName::Path(path.to_vec())),
        _ => Err(DecodeError::from(
            "a Unix socket's path without its one NUL at its end",
        )),
    }
}

/// `packet_diag_msg`, then its attributes, each within the message.
fn packet_response(payload: &[u8]) -> Result<PacketResponse, DecodeError> {
    let (head, attributes) = payload
        .split_at_checked(PACKET_HEADER)
        .ok_or_else(|| DecodeError::from("a packet socket's message without its header"))?;
    let mut response = PacketResponse {
        kind: head[1],
        protocol: u16::from_ne_bytes([head[2], head[3]]),
        inode: word(head, 4),
        device: None,
        uid: None,
    };
    for attribute in attributes::read(attributes).map_err(malformed)? {
        match attribute.kind {
            // `packet_diag_info`, its device the first of its words.
            PACKET_DIAG_INFO => {
                let info = attribute
                    .value
                    .get(..4)
                    .filter(|_| attribute.value.len() >= PACKET_INFO)
                    .ok_or_else(|| malformed(Malformed))?;
                response.device = Some(attributes::u32_of(info).map_err(malformed)?);
            }
            PACKET_DIAG_UID => response.uid = Some(attribute.u32().map_err(malformed)?),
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

impl Family {
    /// The family of `address`.
    #[must_use]
    pub const fn of(address: SocketAddr) -> Self {
        match address {
            SocketAddr::V4(_) => Self::V4,
            SocketAddr::V6(_) => Self::V6,
        }
    }

    /// Both ends unspecified, the local one at `port` and the remote at
    /// port nought: in a dump, the sockets bound to `port`, or to any port
    /// where it is nought.
    #[must_use]
    pub const fn any(self, port: u16) -> Ends {
        match self {
            Self::V4 => Ends::V4(
                SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port),
                SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
            ),
            Self::V6 => Ends::V6(
                SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0),
                SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0),
            ),
        }
    }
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
    pub const fn request(self) -> Diagnostics {
        match self {
            Self::Inet(family, transport) => Diagnostics::InetRequest(InetRequest {
                transport,
                states: u32::MAX,
                ends: family.any(0),
            }),
            Self::Unix => Diagnostics::UnixRequest(UnixRequest {
                show: UDIAG_SHOW_NAME | UDIAG_SHOW_PEER | UDIAG_SHOW_UID,
            }),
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
            (Self::Inet(_, transport), Diagnostics::InetResponse(response)) => {
                Some(KernelSocket::Inet(transport, inet(response)))
            }
            (Self::Unix, Diagnostics::UnixResponse(response)) => {
                Some(KernelSocket::Unix(unix(response)))
            }
            (Self::Packet, Diagnostics::PacketResponse(response)) => {
                Some(KernelSocket::Packet(packet(response)))
            }
            _ => None,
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

/// `TCP_ESTABLISHED`: a connection, both ends having agreed it.
pub const ESTABLISHED: u8 = 1;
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
/// `inet_diag_msg` a reader asks and of the attributes it adds unasked;
/// `v6only` said of an IPv6 socket alone, as an IPv4 socket takes no IPv6.
#[must_use]
pub fn inet(response: &InetResponse) -> InetSocket {
    InetSocket {
        local: response.ends.local(),
        remote: response.ends.remote(),
        state: response.state,
        device: response.device,
        v6only: response.v6only == Some(true) && matches!(response.ends, Ends::V6(..)),
        cgroup: response.cgroup,
        uid: response.uid,
        inode: response.inode,
    }
}

/// What the kernel says of a Unix socket.
#[must_use]
pub fn unix(response: &UnixResponse) -> UnixSocket {
    UnixSocket {
        kind: response.kind,
        state: response.state,
        name: response.name.clone(),
        peer: response.peer,
        uid: response.uid,
        inode: response.inode,
    }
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
    use std::net::{IpAddr, Ipv6Addr, SocketAddr};

    use netlink_packet_core::{
        NLM_F_DUMP, NLM_F_MULTIPART, NetlinkDeserializable as _, NetlinkHeader,
        NetlinkSerializable as _,
    };
    use proptest::prelude::{any, proptest};
    use proptest::strategy::Strategy as _;

    use super::{
        AF_INET, AF_INET6, AF_PACKET, AF_UNIX, Asked, Diagnostics, Ends, Family, IPPROTO_RAW,
        IPPROTO_TCP, IPPROTO_UDP, InetRequest, InetResponse, InetSocket, KernelSocket,
        PacketResponse, PacketSocket, Transport, UnixName, UnixResponse, UnixSocket, state_name,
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
        assert_eq!(found[0].inode(), 77);
        // A connection of IPv4's, of user 1000, said without a control
        // group; one said IPv6's alone is not, being IPv4's.
        let connection = inet_message(
            1,
            (address("192.0.2.1:40000"), address("198.51.100.7:443")),
            (0, 1000, 78),
            &[attribute(11, &[1])],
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
        // An attribute of no kind read here (`UNIX_DIAG_SHUTDOWN`), passed
        // over.
        datagram.extend(unix_message(5, 7, 7, &[attribute(6, &[0])]));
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
        // `packet_diag_info` one byte short of its 24.
        let cut_info = packet_message(3, 3, 1, &[attribute(0, &[0; 23])]);
        let mut netlink = vec![16, 3];
        netlink.resize(16, 0);
        for datagram in [message(&short), short_info, cut_info, message(&netlink)] {
            let (heard, found) = read(Asked::Packet, &datagram);
            assert!(matches!(heard, Err(Error::Undecodable)), "{datagram:?}");
            assert_eq!(found, Vec::new());
        }
    }

    /// Verifies: REQ-NETLINK-4, REQ-NETLINK-10. Technique: boundary. Oracle: specification.
    #[test]
    fn an_internet_or_unix_socket_cut_short_or_said_in_a_wrong_size_refuses_the_answer() {
        // `inet_diag_msg` one byte short of its 72; `unix_diag_msg` one
        // short of its 16; `INET_DIAG_SKV6ONLY` of a word, not a byte; a
        // control group of three bytes, no `u64`; an attribute that reaches
        // past its message; a Unix socket's peer of two bytes; a path
        // without its NUL, and one with a NUL inside.
        let ends = (address("[::]:22"), address("[::]:0"));
        let whole = inet_message(10, ends, (0, 0, 1), &[]);
        let mut cut = whole[16..].to_vec();
        cut.truncate(71);
        let unix_cut = unix_message(1, 10, 5, &[])[16..31].to_vec();
        let mut overlong = whole[16..].to_vec();
        overlong.extend([8, 0, 11, 0, 1]);
        let inet_cases = [
            message(&cut),
            inet_message(10, ends, (0, 0, 1), &[attribute(11, &1u32.to_ne_bytes())]),
            inet_message(10, ends, (0, 0, 1), &[attribute(21, &[1, 2, 3])]),
            message(&overlong),
        ];
        for datagram in inet_cases {
            let (heard, found) = read(Asked::Inet(Family::V6, Transport::Tcp), &datagram);
            assert!(matches!(heard, Err(Error::Undecodable)), "{datagram:?}");
            assert_eq!(found, Vec::new());
        }
        let unix_cases = [
            message(&unix_cut),
            unix_message(1, 1, 5, &[attribute(2, &[1, 2])]),
            unix_message(1, 10, 5, &[attribute(0, b"/run/x")]),
            unix_message(1, 10, 5, &[attribute(0, b"/run\0x\0")]),
        ];
        for datagram in unix_cases {
            let (heard, found) = read(Asked::Unix, &datagram);
            assert!(matches!(heard, Err(Error::Undecodable)), "{datagram:?}");
            assert_eq!(found, Vec::new());
        }
        // A message of another type than `SOCK_DIAG_BY_FAMILY`, and one
        // with no family at all.
        let mut header = NetlinkHeader::default();
        header.message_type = 16;
        assert!(Diagnostics::deserialize(&header, &whole[16..]).is_err());
        header.message_type = 20;
        assert!(Diagnostics::deserialize(&header, &[]).is_err());
        assert!(Diagnostics::deserialize(&header, &whole[16..]).is_ok());
    }

    /// Verifies: REQ-NETLINK-1. Technique: partition. Oracle: specification.
    #[test]
    fn an_internet_request_names_its_transport_its_states_and_its_ends_in_network_order() {
        // `inet_diag_req_v2`: the local end's family, the transport, no
        // extension; the states by their bits; the ports and addresses in
        // the network's order, an IPv4 address in the first four of its
        // sixteen bytes; no device; `INET_DIAG_NOCOOKIE`.
        let four = Diagnostics::InetRequest(InetRequest {
            transport: Transport::Tcp,
            states: 1 << super::LISTEN,
            ends: Ends::of(address("127.0.0.1:4660"), address("10.0.0.2:80")).expect("IPv4's"),
        });
        let mut bytes = vec![0; four.buffer_len()];
        four.serialize(&mut bytes);
        assert_eq!(bytes.len(), 56);
        assert_eq!(bytes[..4], [2, 6, 0, 0], "AF_INET, TCP, no extension");
        assert_eq!(bytes[4..8], (1u32 << 10).to_ne_bytes(), "listening");
        assert_eq!(bytes[8..12], [0x12, 0x34, 0, 80], "the ports");
        assert_eq!(
            bytes[12..28],
            [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(bytes[28..32], [10, 0, 0, 2]);
        assert_eq!(bytes[44..48], [0; 4], "no device");
        assert_eq!(bytes[48..56], [0xff; 8], "no cookie");
        let six = Diagnostics::InetRequest(InetRequest {
            transport: Transport::Udp,
            states: 1 << super::CLOSE,
            ends: Ends::of(
                SocketAddr::from((Ipv6Addr::LOCALHOST, 443)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, 8443)),
            )
            .expect("IPv6's"),
        });
        let mut bytes = vec![0x55; six.buffer_len()];
        six.serialize(&mut bytes);
        assert_eq!(bytes[..4], [10, 17, 0, 0], "AF_INET6, UDP");
        assert_eq!(bytes[4..8], (1u32 << 7).to_ne_bytes(), "unconnected");
        assert_eq!(bytes[8..12], [0x01, 0xbb, 0x20, 0xfb], "443 and 8443");
        assert_eq!(bytes[12..28], Ipv6Addr::LOCALHOST.octets());
        assert_eq!(bytes[28..44], Ipv6Addr::LOCALHOST.octets());
        assert_eq!(bytes[44..48], [0; 4], "no device");
        assert_eq!(bytes[48..56], [0xff; 8], "no cookie");
        // Ends of two families are no socket's; a dump's ends are both
        // unspecified, the local one at the port asked.
        let mixed = Ends::of(address("127.0.0.1:1"), address("[::1]:2"));
        assert_eq!(mixed, None);
        assert_eq!(Ends::of(address("[::1]:1"), address("127.0.0.1:2")), None);
        let any = Family::V4.any(80);
        assert_eq!(
            (any.local(), any.remote()),
            (address("0.0.0.0:80"), address("0.0.0.0:0"))
        );
        let any = Family::V6.any(0);
        assert_eq!(
            (any.local(), any.remote()),
            (address("[::]:0"), address("[::]:0"))
        );
        assert_eq!(Family::of(address("[::1]:1")), Family::V6);
        assert_eq!(Family::of(address("127.0.0.1:1")), Family::V4);
    }

    /// Verifies: REQ-NETLINK-1. Technique: boundary. Oracle: specification
    /// -- the C library's numbers.
    #[test]
    fn the_numbers_are_the_c_library_s() {
        let number = |value: i32| u8::try_from(value).expect("a byte");
        assert_eq!(AF_UNIX, number(libc::AF_UNIX));
        assert_eq!(AF_INET, number(libc::AF_INET));
        assert_eq!(AF_INET6, number(libc::AF_INET6));
        assert_eq!(AF_PACKET, number(libc::AF_PACKET));
        assert_eq!(IPPROTO_TCP, number(libc::IPPROTO_TCP));
        assert_eq!(IPPROTO_UDP, number(libc::IPPROTO_UDP));
        assert_eq!(IPPROTO_RAW, number(libc::IPPROTO_RAW));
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

    /// `written` framed as the kernel writes it, then read by `asked`'s
    /// dump: what was heard, and the sockets read. The message is read back
    /// whole as it was written, every field the reader keeps compared.
    fn round_trip(asked: Asked, written: &Diagnostics) -> (Heard, Vec<KernelSocket>) {
        let mut payload = vec![0x55; written.buffer_len()];
        written.serialize(&mut payload);
        let mut header = NetlinkHeader::default();
        header.message_type = 20;
        assert_eq!(
            Diagnostics::deserialize(&header, &payload).ok().as_ref(),
            Some(written)
        );
        let (heard, found) = read(asked, &message(&payload));
        (heard.expect("read"), found)
    }

    /// Verifies: REQ-NETLINK-10. Technique: example (the property tests'
    /// unit twin). Oracle: relation -- an internet and a Unix socket
    /// written as the kernel writes them are read back as they were
    /// written.
    #[test]
    fn an_internet_and_a_unix_socket_written_are_read_back_as_they_were_written() {
        for (v6only, cgroup) in [(Some(true), Some(4242)), (Some(false), None), (None, None)] {
            let written = InetResponse {
                state: 1,
                ends: Ends::of(address("[2001:db8::1]:443"), address("[2001:db8::2]:40000"))
                    .expect("IPv6's"),
                device: 2,
                uid: 1000,
                inode: 99,
                v6only,
                cgroup,
            };
            let asked = Asked::Inet(Family::V6, Transport::Tcp);
            let (heard, found) = round_trip(asked, &Diagnostics::InetResponse(written));
            assert_eq!(heard, Heard::Continues);
            assert_eq!(
                found,
                [KernelSocket::Inet(Transport::Tcp, super::inet(&written))]
            );
        }
        for name in [
            Some(UnixName::Path(b"/run/a".to_vec())),
            Some(UnixName::Abstract(b"b\0c".to_vec())),
            None,
        ] {
            let written = UnixResponse {
                kind: 5,
                state: 1,
                inode: 8,
                name,
                peer: Some(9),
                uid: Some(0),
            };
            let (heard, found) =
                round_trip(Asked::Unix, &Diagnostics::UnixResponse(written.clone()));
            assert_eq!(heard, Heard::Continues);
            assert_eq!(found, [KernelSocket::Unix(super::unix(&written))]);
        }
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

        /// Verifies: REQ-NETLINK-10. Technique: property. Oracle: relation.
        /// Property: an internet socket written as the kernel writes it --
        /// of either family, in any state, with any ends, device, user,
        /// inode and attributes -- is read back as it was written.
        #[test]
        fn an_internet_socket_written_is_read_back(
            v6 in any::<bool>(),
            state in any::<u8>(),
            ends in any::<([u8; 16], u16, [u8; 16], u16)>(),
            (device, uid, inode) in any::<(u32, u32, u32)>(),
            v6only in proptest::option::of(any::<bool>()),
            cgroup in proptest::option::of(any::<u64>()),
        ) {
            let end = |octets: [u8; 16], port: u16| {
                if v6 {
                    SocketAddr::from((octets, port))
                } else {
                    SocketAddr::from(([octets[0], octets[1], octets[2], octets[3]], port))
                }
            };
            let written = InetResponse {
                state,
                ends: Ends::of(end(ends.0, ends.1), end(ends.2, ends.3)).expect("one family"),
                device,
                uid,
                inode,
                v6only,
                cgroup,
            };
            let family = if v6 { Family::V6 } else { Family::V4 };
            let asked = Asked::Inet(family, Transport::Udp);
            let (heard, found) = round_trip(asked, &Diagnostics::InetResponse(written));
            proptest::prop_assert_eq!(heard, Heard::Continues);
            proptest::prop_assert_eq!(
                found,
                vec![KernelSocket::Inet(Transport::Udp, super::inet(&written))]
            );
        }

        /// Verifies: REQ-NETLINK-10. Technique: property. Oracle: relation.
        /// Property: a Unix socket written as the kernel writes it -- a path
        /// of no NUL, an abstract name of any bytes, or none -- is read
        /// back as it was written.
        #[test]
        fn a_unix_socket_written_is_read_back(
            (kind, state, inode) in any::<(u8, u8, u32)>(),
            name in proptest::option::of(proptest::prop_oneof![
                proptest::collection::vec(1u8.., 1..108).prop_map(UnixName::Path),
                proptest::collection::vec(any::<u8>(), 0..108).prop_map(UnixName::Abstract),
            ]),
            peer in proptest::option::of(any::<u32>()),
            uid in proptest::option::of(any::<u32>()),
        ) {
            let written = UnixResponse { kind, state, inode, name, peer, uid };
            let (heard, found) = round_trip(Asked::Unix, &Diagnostics::UnixResponse(written.clone()));
            proptest::prop_assert_eq!(heard, Heard::Continues);
            proptest::prop_assert_eq!(found, vec![KernelSocket::Unix(super::unix(&written))]);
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
