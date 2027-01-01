// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! rustix has no `recvmmsg(2)`, and its `sendmmsg(2)` carries no segment size
//! or ECN in its control data (decision 0125).
//!
//! Datagrams received and sent many to a call -- `recvmmsg(2)` and
//! `sendmmsg(2)` -- with UDP's segmentation offload both ways and the two
//! bits of Explicit Congestion Notification: what a QUIC endpoint reads and
//! writes its packets with.
//!
//! - **Segmentation offload** (udp(7)): a send that carries a segment size
//!   ([`Outgoing::segment`], `UDP_SEGMENT`) hands the kernel one buffer of
//!   many datagrams of that size, the last one shorter or not, which it
//!   cuts into datagrams below the socket -- in the card, where it can. A
//!   socket that asks for receive offload ([`super::sockopt::set_udp_gro`],
//!   `UDP_GRO`) may be handed datagrams of one sender joined into one
//!   buffer, each the size [`Datagram::segment`] says but the last, and is
//!   never handed more than that one buffer holds.
//! - **ECN** (RFC 3168 section 5): the two low bits of IPv4's type of
//!   service and of IPv6's traffic class, sent by a control message of each
//!   datagram ([`Outgoing::ecn`]) and received where the socket asks
//!   ([`super::sockopt::set_ip_recvtos`],
//!   [`super::sockopt::set_ipv6_recvtclass`]).
//!
//! Neither call waits (`MSG_DONTWAIT`): an event loop calls them once its
//! socket is ready, and again until the kernel answers [`Errno::AGAIN`].
//! The control data is written and read here, by safe code, in the layout
//! `cmsg(3)` gives it (`net::message`).

use std::net::SocketAddr;
use std::os::fd::AsFd;

use atomos_syscall_process::Errno;

use super::message::{ALIGNMENT, HEADER, each_message, space};
use super::packet::Tag;
use super::{LONGEST, SocketAddrAny, SocketAddress};
use crate::raw;
use crate::raw::net::Told;

/// The most datagrams one [`recvmmsg`] or [`sendmmsg`] takes.
pub const MOST: usize = raw::net::MOST_MESSAGES;

/// The control data a datagram received makes room for: one `int`'s
/// message each of the segment size and the traffic class, with a third's
/// room to spare -- or, on a packet socket, the kernel's auxiliary data of
/// a frame, which is longer --, cut by the kernel (`MSG_CTRUNC`) rather
/// than overrun.
const CONTROL_ROOM: usize = {
    let datagram = 3 * space(std::mem::size_of::<libc::c_int>());
    let frame = space(super::packet::AUXILIARY);
    if datagram > frame { datagram } else { frame }
};

/// The control data one datagram sent carries at the most: its segment
/// size, a `u16`, and its traffic class, an `int`.
const CONTROL_SENT: usize =
    space(std::mem::size_of::<u16>()) + space(std::mem::size_of::<libc::c_int>());

/// A datagram's codepoint of Explicit Congestion Notification (RFC 3168
/// section 5): the two low bits of its IPv4 type of service or IPv6 traffic
/// class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Ecn {
    /// `00`, Not-ECT: its sender does not take part.
    #[default]
    NotCapable,
    /// `01`, ECT(1): its sender takes part (L4S, RFC 9331).
    CapableOne,
    /// `10`, ECT(0): its sender takes part.
    CapableZero,
    /// `11`, CE: a router on its path met congestion.
    Congested,
}

impl Ecn {
    /// The codepoint of the two low bits of `bits`.
    #[must_use]
    pub const fn of(bits: u8) -> Self {
        match bits & 0b11 {
            0b00 => Self::NotCapable,
            0b01 => Self::CapableOne,
            0b10 => Self::CapableZero,
            _ => Self::Congested,
        }
    }

    /// Its two bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        match self {
            Self::NotCapable => 0b00,
            Self::CapableOne => 0b01,
            Self::CapableZero => 0b10,
            Self::Congested => 0b11,
        }
    }
}

/// Room for the datagrams one [`recvmmsg`] takes in, reused from one
/// receive to the next: as many slots as it was made with, each of the
/// same size, and what the last receive put in them.
#[derive(Debug)]
pub struct Room {
    data: Vec<u8>,
    size: usize,
    addresses: Vec<[u8; LONGEST]>,
    control: Vec<u8>,
    told: Vec<Told>,
    received: usize,
}

impl Room {
    /// Room for `count` datagrams -- at least one, at most [`MOST`] -- of
    /// `size` bytes each, at least one: 65,535 where the socket takes
    /// datagrams joined by receive offload, which may be that long.
    #[must_use]
    pub fn new(count: usize, size: usize) -> Self {
        let count = count.clamp(1, MOST);
        let size = size.max(1);
        Self {
            data: vec![0; count * size],
            size,
            addresses: vec![[0; LONGEST]; count],
            control: vec![0; count * CONTROL_ROOM],
            told: vec![Told::default(); count],
            received: 0,
        }
    }

    /// The datagrams the last receive put in, in the order they came.
    pub fn received(&self) -> impl Iterator<Item = Datagram<'_>> {
        self.data
            .chunks_exact(self.size)
            .zip(&self.addresses)
            .zip(self.control.as_chunks::<CONTROL_ROOM>().0)
            .zip(&self.told)
            .take(self.received)
            .map(|(((data, address), control), told)| {
                let mut said = Said::default();
                each_message(&control[..told.control], |level, kind, data| {
                    said.read(level, kind, data);
                });
                Datagram {
                    bytes: &data[..told.length],
                    from: (told.address > 0)
                        .then(|| SocketAddrAny::written(*address, told.address)),
                    segment: said.segment,
                    ecn: said.ecn,
                    tag: said.tag,
                    cut: told.cut(),
                }
            })
    }
}

/// One datagram a receive put in its [`Room`] -- or, with receive offload,
/// several of one sender joined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Datagram<'a> {
    /// What it carried, as far as its slot held it.
    pub bytes: &'a [u8],
    /// Its sender.
    pub from: Option<SocketAddrAny>,
    /// Where the kernel joined datagrams of one sender into these bytes
    /// (`UDP_GRO`): the size of each, the last one shorter or not.
    pub segment: Option<usize>,
    /// Its ECN codepoint, where the socket asked for its traffic class;
    /// [`Ecn::NotCapable`] where it did not.
    pub ecn: Ecn,
    /// The 802.1Q tag the card or the kernel took off a frame a packet
    /// socket received, where the socket asked for its auxiliary data
    /// ([`super::packet::set_packet_auxdata`]) and the frame had one.
    pub tag: Option<Tag>,
    /// Whether it was longer than its slot, and cut (`MSG_TRUNC`).
    pub cut: bool,
}

/// What a received datagram's control data said.
#[derive(Debug, Default)]
struct Said {
    segment: Option<usize>,
    ecn: Ecn,
    tag: Option<Tag>,
}

impl Said {
    /// One control message taken in: the segment size of `UDP_GRO`, the
    /// type of service of `IP_TOS` (a byte), the traffic class of
    /// `IPV6_TCLASS` (an `int`) or a frame's 802.1Q tag in the auxiliary
    /// data of `PACKET_AUXDATA`; any other passed over.
    fn read(&mut self, level: libc::c_int, kind: libc::c_int, data: &[u8]) {
        match (level, kind) {
            (libc::SOL_UDP, libc::UDP_GRO) => {
                self.segment = integer(data).and_then(|size| usize::try_from(size).ok());
            }
            (libc::IPPROTO_IP, libc::IP_TOS) => {
                self.ecn = data.first().map_or(self.ecn, |&bits| Ecn::of(bits));
            }
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => {
                self.ecn = integer(data).map_or(self.ecn, |class| Ecn::of(class.to_ne_bytes()[0]));
            }
            (libc::SOL_PACKET, libc::PACKET_AUXDATA) => {
                self.tag = super::packet::auxiliary_tag(data);
            }
            _ => {}
        }
    }
}

/// The `int` a control message's data begins with, where it holds one.
fn integer(data: &[u8]) -> Option<libc::c_int> {
    data.first_chunk::<4>()
        .map(|bytes| libc::c_int::from_ne_bytes(*bytes))
}

/// `recvmmsg(2)`, not waiting: as many datagrams as are queued, up to the
/// room's slots, put in `room` ([`Room::received`]); how many.
///
/// # Errors
///
/// What the kernel answered: [`Errno::AGAIN`] where none is queued. The
/// room then holds none.
pub fn recvmmsg(socket: impl AsFd, room: &mut Room) -> Result<usize, Errno> {
    room.received = 0;
    let received = raw::net::recvmmsg(
        socket.as_fd(),
        &mut room.data,
        room.size,
        &mut room.addresses,
        &mut room.control,
        CONTROL_ROOM,
        &mut room.told,
    )?;
    room.received = received;
    Ok(received)
}

/// One datagram, or with a segment size several, a [`sendmmsg`] sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outgoing<'a> {
    /// What it carries: one datagram, or several of [`Outgoing::segment`]'s
    /// size each, the last one shorter or not.
    pub bytes: &'a [u8],
    /// Where it goes.
    pub to: SocketAddr,
    /// Where `bytes` are several datagrams: the size of each but the last
    /// (`UDP_SEGMENT`). The kernel takes a bounded number of segments of
    /// one send (`UDP_MAX_SEGMENTS`, which newer kernels raised from 64 to
    /// 128), and
    /// 65,507 bytes in all.
    pub segment: Option<u16>,
    /// Its ECN codepoint, sent as its traffic class's two low bits: none
    /// sent for [`Ecn::NotCapable`], which is the socket's own.
    pub ecn: Ecn,
}

/// `sendmmsg(2)`, not waiting: `datagrams` sent in their order, up to
/// [`MOST`] of them; how many went -- fewer where the socket's room ran
/// out, the rest the caller's to send once it is ready again.
///
/// # Errors
///
/// What the kernel answered for the first: [`Errno::AGAIN`] where the
/// socket has no room, `EINVAL` for more segments than the kernel cuts
/// one datagram into, `EMSGSIZE` for a segment past a datagram's size,
/// `EIO` where the card cannot cut segments and the kernel has no
/// fallback. An error after the first is answered as the count of those
/// sent before it.
pub fn sendmmsg(socket: impl AsFd, datagrams: &[Outgoing<'_>]) -> Result<usize, Errno> {
    let datagrams = &datagrams[..datagrams.len().min(MOST)];
    let addresses: Vec<_> = datagrams
        .iter()
        .map(|datagram| datagram.to.encoded())
        .collect();
    let mut control = vec![0_u8; datagrams.len() * CONTROL_SENT];
    let lengths: Vec<usize> = datagrams
        .iter()
        .zip(control.as_chunks_mut::<CONTROL_SENT>().0)
        .map(|(datagram, room)| written(datagram, room))
        .collect();
    let messages: Vec<raw::net::Outgoing<'_>> = datagrams
        .iter()
        .zip(&addresses)
        .zip(control.as_chunks::<CONTROL_SENT>().0.iter().zip(&lengths))
        .map(
            |((datagram, address), (room, &length))| raw::net::Outgoing {
                data: datagram.bytes,
                address: address.bytes(),
                control: &room[..length],
            },
        )
        .collect();
    raw::net::sendmmsg(socket.as_fd(), &messages)
}

/// The control data of `datagram` written into `room`: its segment size,
/// then its traffic class where it carries a codepoint, as `IP_TOS` to an
/// IPv4 address and `IPV6_TCLASS` to an IPv6 one; how many bytes.
fn written(datagram: &Outgoing<'_>, room: &mut [u8]) -> usize {
    let mut at = 0;
    if let Some(segment) = datagram.segment {
        at += message(
            &mut room[at..],
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            &segment.to_ne_bytes(),
        );
    }
    if datagram.ecn != Ecn::NotCapable {
        let class = libc::c_int::from(datagram.ecn.bits()).to_ne_bytes();
        let (level, kind) = match datagram.to {
            SocketAddr::V4(_) => (libc::IPPROTO_IP, libc::IP_TOS),
            SocketAddr::V6(_) => (libc::IPPROTO_IPV6, libc::IPV6_TCLASS),
        };
        at += message(&mut room[at..], level, kind, &class);
    }
    at
}

/// One control message of `level`, `kind` and `data` written at the start
/// of `room`, which has its room (`cmsg(3)`'s layout): how many bytes it
/// takes, its padding included.
fn message(room: &mut [u8], level: libc::c_int, kind: libc::c_int, data: &[u8]) -> usize {
    let length = HEADER + data.len();
    room[..ALIGNMENT].copy_from_slice(&length.to_ne_bytes());
    room[ALIGNMENT..ALIGNMENT + 4].copy_from_slice(&level.to_ne_bytes());
    room[ALIGNMENT + 4..ALIGNMENT + 8].copy_from_slice(&kind.to_ne_bytes());
    room[HEADER..length].copy_from_slice(data);
    space(data.len())
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::fd::OwnedFd;

    use atomos_syscall_process::Errno;
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{Datagram, Ecn, MOST, Outgoing, Room, Said};
    use crate::event::{PollFd, PollFlags};
    use crate::net::{AddressFamily, SocketType, Waiting, sockopt};
    use crate::raw::net::{Told, recvmmsg};

    /// A datagram socket of the loopback's of `family`, bound to a port of
    /// its own, not waiting; and its address.
    fn bound(family: AddressFamily) -> (OwnedFd, SocketAddr) {
        let socket = crate::net::socket_waiting(family, SocketType::DGRAM, None, Waiting::Returns)
            .expect("made");
        let any = if family == AddressFamily::INET {
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
        } else {
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0))
        };
        crate::net::bind(&socket, &any).expect("bound");
        let at = SocketAddr::try_from(crate::net::getsockname(&socket).expect("its address"))
            .expect("IP");
        (socket, at)
    }

    /// Waits until `socket` has something to read, half a minute at the
    /// most: the loopback hands every datagram of a send over within the
    /// send, so that one readable means all of them came.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
    )]
    fn readable(socket: &OwnedFd) {
        let mut fds = [PollFd::new(socket, PollFlags::IN)];
        let within = crate::time::Timespec {
            tv_sec: 30,
            tv_nsec: 0,
        };
        assert_eq!(crate::event::poll(&mut fds, Some(&within)), Ok(1));
    }

    /// Every datagram `room` holds, as owned bytes with what was said of
    /// them.
    fn taken(room: &Room) -> Vec<(Vec<u8>, Option<usize>, Ecn, bool)> {
        room.received()
            .map(
                |Datagram {
                     bytes,
                     segment,
                     ecn,
                     cut,
                     ..
                 }| (bytes.to_vec(), segment, ecn, cut),
            )
            .collect()
    }

    #[test]
    fn datagrams_are_sent_and_received_many_to_a_call_with_their_codepoints() {
        for family in [AddressFamily::INET, AddressFamily::INET6] {
            let (receiver, at) = bound(family);
            if family == AddressFamily::INET {
                sockopt::set_ip_recvtos(&receiver, true).expect("asked");
            } else {
                sockopt::set_ipv6_recvtclass(&receiver, true).expect("asked");
            }
            let (sender, from) = bound(family);
            let codepoints = [
                Ecn::NotCapable,
                Ecn::CapableOne,
                Ecn::CapableZero,
                Ecn::Congested,
            ];
            let payloads: Vec<Vec<u8>> =
                (0..4_u8).map(|at| vec![at; 10 + usize::from(at)]).collect();
            let outgoing: Vec<Outgoing<'_>> = payloads
                .iter()
                .zip(codepoints)
                .map(|(bytes, ecn)| Outgoing {
                    bytes,
                    to: at,
                    segment: None,
                    ecn,
                })
                .collect();
            assert_eq!(super::sendmmsg(&sender, &outgoing), Ok(4));
            readable(&receiver);
            let mut room = Room::new(8, 64);
            assert_eq!(super::recvmmsg(&receiver, &mut room), Ok(4));
            assert_eq!(
                taken(&room),
                payloads
                    .iter()
                    .zip(codepoints)
                    .map(|(bytes, ecn)| (bytes.clone(), None, ecn, false))
                    .collect::<Vec<_>>()
            );
            assert!(
                room.received()
                    .all(|datagram| datagram.from.map(SocketAddr::try_from) == Some(Ok(from)))
            );
            // Nothing more queued: the call says so, and the room is empty.
            assert_eq!(super::recvmmsg(&receiver, &mut room), Err(Errno::AGAIN));
            assert_eq!(room.received().count(), 0);
        }
    }

    #[test]
    fn a_datagram_longer_than_its_slot_is_cut_and_said_so() {
        let (receiver, at) = bound(AddressFamily::INET);
        let (sender, _) = bound(AddressFamily::INET);
        let long = [7_u8; 100];
        let outgoing = Outgoing {
            bytes: &long,
            to: at,
            segment: None,
            ecn: Ecn::NotCapable,
        };
        assert_eq!(super::sendmmsg(&sender, &[outgoing]), Ok(1));
        readable(&receiver);
        let mut room = Room::new(1, 40);
        assert_eq!(super::recvmmsg(&receiver, &mut room), Ok(1));
        // The codepoint was not asked for: the socket's own is said.
        assert_eq!(taken(&room), [(vec![7; 40], None, Ecn::NotCapable, true)]);
    }

    #[test]
    fn segments_sent_as_one_buffer_arrive_as_datagrams_or_joined_with_their_size() {
        // Without receive offload each segment is a datagram of its own;
        // with it, the kernel may hand them joined, with their size said.
        // Either way the bytes are the sender's, segment by segment.
        let bytes: Vec<u8> = (0..2_500_u32).map(|at| (at % 251) as u8).collect();
        for joined in [false, true] {
            let (receiver, at) = bound(AddressFamily::INET);
            sockopt::set_udp_gro(&receiver, joined).expect("asked");
            let (sender, _) = bound(AddressFamily::INET);
            let outgoing = Outgoing {
                bytes: &bytes,
                to: at,
                segment: Some(1_000),
                ecn: Ecn::NotCapable,
            };
            assert_eq!(super::sendmmsg(&sender, &[outgoing]), Ok(1));
            let mut room = Room::new(MOST, 65_535);
            let mut segments = Vec::new();
            while segments.iter().map(Vec::len).sum::<usize>() < bytes.len() {
                readable(&receiver);
                super::recvmmsg(&receiver, &mut room).expect("received");
                for datagram in room.received() {
                    assert!(!datagram.cut);
                    let size = datagram.segment.unwrap_or(datagram.bytes.len());
                    segments.extend(datagram.bytes.chunks(size).map(<[u8]>::to_vec));
                }
            }
            assert_eq!(
                segments.iter().map(Vec::len).collect::<Vec<_>>(),
                [1_000, 1_000, 500]
            );
            assert_eq!(segments.concat(), bytes);
        }
    }

    #[test]
    fn segments_past_the_kernel_s_bound_are_refused() {
        let (_receiver, at) = bound(AddressFamily::INET);
        let (sender, _) = bound(AddressFamily::INET);
        // A thousand segments of one byte: more than any kernel's bound.
        let bytes = [0_u8; 1_000];
        let outgoing = Outgoing {
            bytes: &bytes,
            to: at,
            segment: Some(1),
            ecn: Ecn::NotCapable,
        };
        assert_eq!(super::sendmmsg(&sender, &[outgoing]), Err(Errno::INVAL));
    }

    #[test]
    fn a_room_has_at_least_one_slot_and_at_most_the_call_s() {
        assert_eq!(Room::new(0, 0).told.len(), 1);
        assert_eq!(Room::new(1_000, 8).told.len(), MOST);
    }

    #[test]
    fn each_codepoint_is_its_two_bits_and_a_control_message_of_another_kind_says_nothing() {
        for bits in 0..=0b11 {
            assert_eq!(Ecn::of(bits).bits(), bits);
        }
        let mut said = Said::default();
        said.read(libc::SOL_SOCKET, libc::SCM_RIGHTS, &3_i32.to_ne_bytes());
        said.read(libc::IPPROTO_IP, libc::IP_TOS, &[]);
        assert_eq!((said.segment, said.ecn), (None, Ecn::NotCapable));
        said.read(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, &3_i32.to_ne_bytes());
        assert_eq!(said.ecn, Ecn::Congested);
    }

    #[test]
    fn a_receive_into_rooms_of_nought_bytes_is_refused_and_into_no_slot_takes_nothing() {
        let (socket, _) = bound(AddressFamily::INET);
        let socket = std::os::fd::AsFd::as_fd(&socket);
        let mut addresses = [[0; crate::net::LONGEST]; 1];
        let mut told = [Told::default(); 1];
        let mut data = [0; 8];
        let mut control = [0; 8];
        let nought = recvmmsg(
            socket,
            &mut data,
            0,
            &mut addresses,
            &mut control,
            8,
            &mut told,
        );
        assert_eq!(nought, Err(Errno::INVAL));
        let none = recvmmsg(
            socket,
            &mut data,
            8,
            &mut addresses,
            &mut control,
            8,
            &mut [],
        );
        assert_eq!(none, Ok(0));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_codepoint_is_its_two_low_bits(bits in any::<u8>()) {
            prop_assert_eq!(Ecn::of(bits).bits(), bits & 0b11);
            prop_assert_eq!(Ecn::of(Ecn::of(bits).bits()), Ecn::of(bits));
        }
    }
}
