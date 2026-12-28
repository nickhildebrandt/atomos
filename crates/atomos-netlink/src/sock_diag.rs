// SPDX-License-Identifier: Apache-2.0

//! The sockets' diagnostics (`NETLINK_SOCK_DIAG`, `sock_diag(7)`,
//! `linux/sock_diag.h` and `linux/inet_diag.h`), read and written by
//! atomos (decision 0312, point 4, amended 2026-12-28: a payload of this
//! leaf, about 120 lines of its own): the request for the internet's
//! sockets,
//! `inet_diag_req_v2`, and the kernel's answer, `inet_diag_msg` with the
//! one attribute atomos reads of it, `INET_DIAG_SKV6ONLY`.
//!
//! A message of the family is `SOCK_DIAG_BY_FAMILY` (20) both ways, its
//! payload led by the socket's family: `inet_diag_req_v2` asked of
//! `AF_INET` or `AF_INET6`, `inet_diag_msg` answered for one of them, and
//! `unix_diag_msg` for `AF_UNIX`, which no request of the internet's is
//! answered with and which is read only so far as to say it is one.
//!
//! **The layouts are the kernel's text** (`include/uapi/linux/inet_diag.h`):
//!
//! ```text
//! struct inet_diag_sockid {            struct inet_diag_req_v2 {
//!     __be16 idiag_sport;                  __u8  sdiag_family;
//!     __be16 idiag_dport;                  __u8  sdiag_protocol;
//!     __be32 idiag_src[4];                 __u8  idiag_ext;
//!     __be32 idiag_dst[4];                 __u8  pad;
//!     __u32  idiag_if;                     __u32 idiag_states;
//!     __u32  idiag_cookie[2];              struct inet_diag_sockid id;
//! };                    48 bytes       };                    56 bytes
//!
//! struct inet_diag_msg {
//!     __u8 idiag_family, idiag_state, idiag_timer, idiag_retrans;
//!     struct inet_diag_sockid id;
//!     __u32 idiag_expires, idiag_rqueue, idiag_wqueue, idiag_uid, idiag_inode;
//! };                                                         72 bytes
//! ```
//!
//! The ports and addresses are in network byte order, every other number
//! in the host's; an IPv4 address fills the first four bytes of its
//! sixteen. The attributes follow `inet_diag_msg` and are read whole or
//! refused ([`attributes::read`]).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netlink_packet_core::{NetlinkDeserializable, NetlinkHeader, NetlinkSerializable};

use crate::attributes::{self, Malformed};

/// `SOCK_DIAG_BY_FAMILY`: the one message type of the family, asked and
/// answered.
pub const BY_FAMILY: u16 = 20;

/// `AF_UNIX`: a family a socket is said of, the local machine's.
pub const UNIX: u8 = 1;
/// `AF_INET`.
pub const INET: u8 = 2;
/// `AF_INET6`.
pub const INET6: u8 = 10;

/// `IPPROTO_TCP`: a transport a request asks for.
pub const TCP: u8 = 6;
/// `IPPROTO_UDP`.
pub const UDP: u8 = 17;

/// `TCP_LISTEN`: a socket waiting for connections.
pub const LISTEN: u8 = 10;
/// `TCP_CLOSE`: the state the kernel gives a datagram socket that is not
/// connected.
pub const CLOSE: u8 = 7;

/// `idiag_states` asking for every state.
pub const EVERY_STATE: u32 = u32::MAX;

/// `INET_DIAG_NOCOOKIE`: no one socket named by its cookie.
pub const NO_COOKIE: [u8; 8] = [0xff; 8];

/// `INET_DIAG_SKV6ONLY`: whether an IPv6 socket takes no IPv4.
const V6ONLY: u16 = 11;

/// The size of `struct inet_diag_sockid`.
const SOCKET_ID: usize = 48;
/// The size of `struct inet_diag_req_v2`.
const REQUEST: usize = 8 + SOCKET_ID;
/// The size of `struct inet_diag_msg`.
const DESCRIBED: usize = 4 + SOCKET_ID + 20;
/// The size of `struct unix_diag_msg`.
const UNIX_DESCRIBED: usize = 16;

/// `idiag_states`' bit for the socket state `state`: what a request asks
/// for the sockets in it by.
#[must_use]
pub fn in_state(state: u8) -> u32 {
    1_u32.checked_shl(u32::from(state)).unwrap_or_default()
}

/// A socket of the internet's, named by its ends (`struct
/// inet_diag_sockid`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketId {
    /// Its own port.
    pub source_port: u16,
    /// Its peer's port, nought for none.
    pub destination_port: u16,
    /// Its own address.
    pub source_address: IpAddr,
    /// Its peer's address.
    pub destination_address: IpAddr,
    /// The interface it is bound to, nought for any.
    pub interface: u32,
    /// The kernel's cookie of it, [`NO_COOKIE`] in a request for none.
    pub cookie: [u8; 8],
}

impl SocketId {
    /// Its 48 bytes, as the kernel reads them.
    fn written(&self) -> [u8; SOCKET_ID] {
        let mut bytes = [0; SOCKET_ID];
        bytes[0..2].copy_from_slice(&self.source_port.to_be_bytes());
        bytes[2..4].copy_from_slice(&self.destination_port.to_be_bytes());
        bytes[4..20].copy_from_slice(&sixteen(self.source_address));
        bytes[20..36].copy_from_slice(&sixteen(self.destination_address));
        bytes[36..40].copy_from_slice(&self.interface.to_ne_bytes());
        bytes[40..48].copy_from_slice(&self.cookie);
        bytes
    }

    /// The socket the 48 `bytes` name, its addresses of `family`.
    fn read(family: u8, bytes: &[u8]) -> Self {
        let address = |at: usize| {
            let mut octets = [0; 16];
            octets.copy_from_slice(&bytes[at..at + 16]);
            if family == INET {
                IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))
            } else {
                IpAddr::V6(Ipv6Addr::from(octets))
            }
        };
        let mut cookie = [0; 8];
        cookie.copy_from_slice(&bytes[40..48]);
        Self {
            source_port: u16::from_be_bytes([bytes[0], bytes[1]]),
            destination_port: u16::from_be_bytes([bytes[2], bytes[3]]),
            source_address: address(4),
            destination_address: address(20),
            interface: u32::from_ne_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]),
            cookie,
        }
    }
}

/// `address` in the sixteen bytes of an `idiag_src` or `idiag_dst`: an
/// IPv4 address in the first four.
fn sixteen(address: IpAddr) -> [u8; 16] {
    match address {
        IpAddr::V4(address) => {
            let mut bytes = [0; 16];
            bytes[..4].copy_from_slice(&address.octets());
            bytes
        }
        IpAddr::V6(address) => address.octets(),
    }
}

/// The request for the internet's sockets (`struct inet_diag_req_v2`):
/// those of one family and transport, in the states asked, at the ends
/// named -- a dump filtered by them, or the lookup of one socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InetRequest {
    /// [`INET`] or [`INET6`].
    pub family: u8,
    /// [`TCP`] or [`UDP`].
    pub protocol: u8,
    /// The extensions asked for, `idiag_ext`'s bits.
    pub extensions: u8,
    /// The states asked for, a bit each ([`in_state`]).
    pub states: u32,
    /// The ends asked about.
    pub id: SocketId,
}

impl NetlinkSerializable for InetRequest {
    fn message_type(&self) -> u16 {
        BY_FAMILY
    }

    fn buffer_len(&self) -> usize {
        REQUEST
    }

    fn serialize(&self, buffer: &mut [u8]) {
        buffer[0..4].copy_from_slice(&[self.family, self.protocol, self.extensions, 0]);
        buffer[4..8].copy_from_slice(&self.states.to_ne_bytes());
        buffer[8..REQUEST].copy_from_slice(&self.id.written());
    }
}

/// A socket of the internet's, as the kernel says it (`struct
/// inet_diag_msg` and its attribute `INET_DIAG_SKV6ONLY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InetSocket {
    /// [`INET`] or [`INET6`].
    pub family: u8,
    /// Its state, `TCP_*`'s number.
    pub state: u8,
    /// Its ends.
    pub id: SocketId,
    /// The bytes waiting to be read, or a listener's queue of connections.
    pub receive_queue: u32,
    /// The bytes waiting to be sent, or a listener's backlog.
    pub send_queue: u32,
    /// The user that owns it.
    pub uid: u32,
    /// Its inode, nought for a socket no file holds.
    pub inode: u32,
    /// Whether an IPv6 socket takes no IPv4, where the kernel said it: of
    /// a socket in `LISTEN` or `CLOSE` alone.
    pub v6only: Option<bool>,
}

/// A socket the kernel's diagnostics say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Diagnosis {
    /// One of the internet's.
    Inet(InetSocket),
    /// A Unix socket (`struct unix_diag_msg`, whole): read only so far as
    /// to say it is one, as no caller asks more of it.
    Unix,
}

impl NetlinkDeserializable for Diagnosis {
    type Error = Malformed;

    fn deserialize(header: &NetlinkHeader, payload: &[u8]) -> Result<Self, Malformed> {
        if header.message_type != BY_FAMILY {
            return Err(Malformed);
        }
        match payload.first() {
            Some(&UNIX) if payload.len() >= UNIX_DESCRIBED => Ok(Self::Unix),
            Some(&family) if family == INET || family == INET6 => {
                let (fixed, rest) = payload.split_at_checked(DESCRIBED).ok_or(Malformed)?;
                let number = |at: usize| {
                    u32::from_ne_bytes([fixed[at], fixed[at + 1], fixed[at + 2], fixed[at + 3]])
                };
                let mut v6only = None;
                for attribute in attributes::read(rest)? {
                    if attribute.kind == V6ONLY {
                        v6only = Some(attribute.u8()? != 0);
                    }
                }
                Ok(Self::Inet(InetSocket {
                    family,
                    state: fixed[1],
                    id: SocketId::read(family, &fixed[4..4 + SOCKET_ID]),
                    receive_queue: number(56),
                    send_queue: number(60),
                    uid: number(64),
                    inode: number(68),
                    v6only,
                }))
            }
            _ => Err(Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use netlink_packet_core::{
        DoneMessage, NLM_F_DUMP, NLM_F_MULTIPART, NetlinkDeserializable, NetlinkHeader,
        NetlinkMessage, NetlinkPayload,
    };
    use proptest::prelude::{any, proptest};

    use super::{
        BY_FAMILY, CLOSE, Diagnosis, EVERY_STATE, INET, INET6, InetRequest, InetSocket, LISTEN,
        NO_COOKIE, SocketId, TCP, UDP, UNIX, in_state, sixteen,
    };
    use crate::attributes::{Malformed, Writer};
    use crate::{Heard, Requests};

    fn header(message_type: u16) -> NetlinkHeader {
        let mut header = NetlinkHeader::default();
        header.message_type = message_type;
        header
    }

    /// An `inet_diag_msg` as `inet_sk_diag_fill` writes it, byte by byte
    /// after `linux/inet_diag.h`: the family, state, timer and
    /// retransmissions; the ports (8080, 443) and the addresses in network
    /// order, interface 7 and a cookie; the expiry, the two queues, the
    /// user and the inode in the host's order.
    fn described(family: u8, state: u8, ends: (IpAddr, IpAddr), inode: u32) -> Vec<u8> {
        let mut bytes = vec![family, state, 1, 2];
        bytes.extend([0x1f, 0x90, 0x01, 0xbb]);
        bytes.extend(sixteen(ends.0));
        bytes.extend(sixteen(ends.1));
        bytes.extend(7_u32.to_ne_bytes());
        bytes.extend([1, 2, 3, 4, 5, 6, 7, 8]);
        for number in [9_u32, 10, 11, 1000, inode] {
            bytes.extend(number.to_ne_bytes());
        }
        assert_eq!(bytes.len(), 72, "sizeof(struct inet_diag_msg)");
        bytes
    }

    /// The socket [`described`] writes, as read.
    fn socket(family: u8, state: u8, ends: (IpAddr, IpAddr), inode: u32) -> InetSocket {
        InetSocket {
            family,
            state,
            id: SocketId {
                source_port: 8080,
                destination_port: 443,
                source_address: ends.0,
                destination_address: ends.1,
                interface: 7,
                cookie: [1, 2, 3, 4, 5, 6, 7, 8],
            },
            receive_queue: 10,
            send_queue: 11,
            uid: 1000,
            inode,
            v6only: None,
        }
    }

    fn attributes(write: impl FnOnce(&mut Writer)) -> Vec<u8> {
        let mut writer = Writer::new();
        write(&mut writer);
        writer.bytes().expect("written")
    }

    /// Verifies: REQ-NETLINK-1. Technique: partition. Oracle: specification.
    /// `inet_diag_req_v2` as `linux/inet_diag.h` lays it out, framed as a
    /// request of `SOCK_DIAG_BY_FAMILY`: an IPv4 address in the first four
    /// of its sixteen bytes.
    #[test]
    fn a_request_is_written_as_the_kernel_lays_inet_diag_req_v2_out() {
        let asked = InetRequest {
            family: INET6,
            protocol: UDP,
            extensions: 0x10,
            states: in_state(CLOSE),
            id: SocketId {
                source_port: 0x1234,
                destination_port: 80,
                source_address: IpAddr::V6(Ipv6Addr::LOCALHOST),
                destination_address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                interface: 3,
                cookie: NO_COOKIE,
            },
        };
        let request = Requests::default().framed(asked, NLM_F_DUMP);
        let bytes = request.bytes();
        assert_eq!(bytes.len(), 16 + 56, "nlmsghdr and inet_diag_req_v2");
        assert_eq!(bytes[4..6], 20_u16.to_ne_bytes(), "SOCK_DIAG_BY_FAMILY");
        assert_eq!(
            bytes[16..20],
            [10, 17, 0x10, 0],
            "AF_INET6, UDP, the extensions"
        );
        assert_eq!(bytes[20..24], (1_u32 << 7).to_ne_bytes(), "TCP_CLOSE");
        assert_eq!(
            bytes[24..28],
            [0x12, 0x34, 0, 80],
            "the ports, in network order"
        );
        assert_eq!(bytes[28..44], Ipv6Addr::LOCALHOST.octets());
        assert_eq!(bytes[44..48], [10, 0, 0, 2]);
        assert_eq!(bytes[48..60], [0; 12]);
        assert_eq!(bytes[60..64], 3_u32.to_ne_bytes(), "the interface");
        assert_eq!(bytes[64..72], [0xff; 8], "INET_DIAG_NOCOOKIE");
    }

    /// Verifies: REQ-NETLINK-1. Technique: boundary. Oracle: specification.
    /// The numbers are the C library's and `linux/inet_diag.h`'s; a state
    /// is asked for by its bit, and no state has one past the 32nd.
    #[test]
    fn the_numbers_are_the_kernel_s() {
        let number = |value: i32| u8::try_from(value).expect("a byte");
        assert_eq!(UNIX, number(libc::AF_UNIX));
        assert_eq!(INET, number(libc::AF_INET));
        assert_eq!(INET6, number(libc::AF_INET6));
        assert_eq!(TCP, number(libc::IPPROTO_TCP));
        assert_eq!(UDP, number(libc::IPPROTO_UDP));
        assert_eq!((BY_FAMILY, LISTEN, CLOSE), (20, 10, 7));
        assert_eq!(in_state(LISTEN), 1 << 10);
        assert_eq!(in_state(0), 1);
        assert_eq!(in_state(31), 1 << 31);
        assert_eq!(in_state(32), 0);
        assert_eq!(EVERY_STATE.count_ones(), 32);
    }

    /// Verifies: REQ-NETLINK-2. Technique: partition. Oracle: specification.
    /// A socket of IPv4 and one of IPv6, each with its ends, queues, user
    /// and inode; `INET_DIAG_SKV6ONLY` read where the kernel adds it, and
    /// an attribute of another kind passed over.
    #[test]
    fn an_internet_socket_is_read_with_its_ends_and_whether_it_is_ipv6_s_alone() {
        let four = (
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        );
        assert_eq!(
            Diagnosis::deserialize(&header(20), &described(2, LISTEN, four, 4711)),
            Ok(Diagnosis::Inet(socket(INET, LISTEN, four, 4711)))
        );
        let six = (
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        );
        for (said, v6only) in [(1, true), (0, false)] {
            let payload = [
                described(10, CLOSE, six, 4712),
                attributes(|writer| {
                    // INET_DIAG_SHUTDOWN, then INET_DIAG_SKV6ONLY.
                    writer.u8(8, 3).u8(11, said);
                }),
            ]
            .concat();
            assert_eq!(
                Diagnosis::deserialize(&header(20), &payload),
                Ok(Diagnosis::Inet(InetSocket {
                    v6only: Some(v6only),
                    ..socket(INET6, CLOSE, six, 4712)
                }))
            );
        }
    }

    /// Verifies: REQ-NETLINK-2. Technique: partition. Oracle: specification.
    /// `unix_diag_msg`, sixteen bytes: a Unix socket, its fields unread;
    /// one byte fewer is malformed.
    #[test]
    fn a_unix_socket_is_read_as_one() {
        let mut payload = vec![UNIX, 1, LISTEN, 0];
        payload.extend(4710_u32.to_ne_bytes());
        payload.extend([0; 8]);
        assert_eq!(
            Diagnosis::deserialize(&header(20), &payload),
            Ok(Diagnosis::Unix)
        );
        assert_eq!(
            Diagnosis::deserialize(&header(20), &payload[..15]),
            Err(Malformed)
        );
    }

    /// Verifies: REQ-NETLINK-4. Technique: partition. Oracle: specification.
    /// What is no socket of the family is malformed: another message type,
    /// a family the diagnostics say none of, no payload, an `inet_diag_msg`
    /// cut short, an attribute that reaches past the message, and a
    /// `INET_DIAG_SKV6ONLY` of no single byte.
    #[test]
    fn what_is_no_socket_is_malformed() {
        let four = (
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        );
        let whole = described(2, LISTEN, four, 1);
        assert_eq!(Diagnosis::deserialize(&header(16), &whole), Err(Malformed));
        assert_eq!(
            Diagnosis::deserialize(&header(20), &described(0, LISTEN, four, 1)),
            Err(Malformed)
        );
        assert_eq!(Diagnosis::deserialize(&header(20), &[]), Err(Malformed));
        assert_eq!(
            Diagnosis::deserialize(&header(20), &whole[..71]),
            Err(Malformed)
        );
        let overlong = [whole.clone(), vec![8, 0, 11, 0, 1]].concat();
        assert_eq!(
            Diagnosis::deserialize(&header(20), &overlong),
            Err(Malformed)
        );
        let wide = [
            whole,
            attributes(|writer| {
                writer.u32(11, 1);
            }),
        ]
        .concat();
        assert_eq!(Diagnosis::deserialize(&header(20), &wide), Err(Malformed));
    }

    /// Verifies: REQ-NETLINK-2. Technique: scenario. Oracle: specification.
    /// A dump's answer, read by the one reader: a socket of its sequence,
    /// then its end.
    #[test]
    fn a_dump_of_the_family_is_read_by_the_one_reader() {
        let asked = InetRequest {
            family: INET,
            protocol: TCP,
            extensions: 0,
            states: in_state(LISTEN),
            id: SocketId {
                source_port: 8080,
                destination_port: 0,
                source_address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                destination_address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                interface: 0,
                cookie: NO_COOKIE,
            },
        };
        let request = Requests::default().framed(asked, NLM_F_DUMP);
        let ends = (
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        );
        let payload = described(2, LISTEN, ends, 4711);
        let mut datagram = Vec::new();
        datagram.extend(
            u32::try_from(16 + payload.len())
                .expect("short")
                .to_ne_bytes(),
        );
        datagram.extend(20_u16.to_ne_bytes());
        datagram.extend(NLM_F_MULTIPART.to_ne_bytes());
        datagram.extend(request.sequence().to_ne_bytes());
        datagram.extend(0_u32.to_ne_bytes());
        datagram.extend(payload);
        let mut answer = request.answer();
        let mut read = Vec::new();
        let heard = answer.read(&datagram, |diagnosis: Diagnosis| read.push(diagnosis));
        assert_eq!(heard.expect("read"), Heard::Continues);
        assert_eq!(read, [Diagnosis::Inet(socket(INET, LISTEN, ends, 4711))]);
        let mut end = header(0);
        end.sequence_number = request.sequence();
        end.flags = NLM_F_MULTIPART;
        let mut done =
            NetlinkMessage::<InetRequest>::new(end, NetlinkPayload::Done(DoneMessage::default()));
        done.finalize();
        let mut bytes = vec![0; done.buffer_len()];
        done.serialize(&mut bytes);
        assert_eq!(
            answer.read(&bytes, |_: Diagnosis| {}).expect("read"),
            Heard::Dumped
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NETLINK-4. Technique: property. Oracle: invariant.
        /// Property: any bytes are read as a socket or refused, never a
        /// panic.
        #[test]
        fn any_bytes_are_read_as_a_socket_or_refused(
            bytes in proptest::collection::vec(any::<u8>(), 0..160),
        ) {
            let _ = Diagnosis::deserialize(&header(20), &bytes);
        }

        /// Verifies: REQ-NETLINK-2. Technique: property. Oracle: round
        /// trip. Property: every socket of the internet's the kernel
        /// describes -- of either family, in any state, with any ends and
        /// inode -- is read as it wrote it, its addresses of its family.
        #[test]
        fn a_socket_the_kernel_describes_is_read_as_it_wrote_it(
            v6 in any::<bool>(),
            state in any::<u8>(),
            ends in any::<([u8; 16], [u8; 16])>(),
            inode in any::<u32>(),
        ) {
            let family = if v6 { INET6 } else { INET };
            let end = |octets: [u8; 16]| {
                if v6 {
                    IpAddr::from(octets)
                } else {
                    IpAddr::from([octets[0], octets[1], octets[2], octets[3]])
                }
            };
            let ends = (end(ends.0), end(ends.1));
            proptest::prop_assert_eq!(
                Diagnosis::deserialize(&header(20), &described(family, state, ends, inode)),
                Ok(Diagnosis::Inet(socket(family, state, ends, inode)))
            );
        }
    }
}
