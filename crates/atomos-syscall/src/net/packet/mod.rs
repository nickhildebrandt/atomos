// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A packet socket's own options, packet(7): what a reader of a copy of a
//! network's traffic -- the intrusion detection engine's capture (roadmap
//! M5.256) -- sets and asks on the sockets it is handed.
//!
//! - **Fanout** ([`set_packet_fanout`], `PACKET_FANOUT`): sockets of one
//!   group on one card share its frames, each frame handed to one of them
//!   by the hash of its flow, so that every frame of a flow -- both its
//!   directions, the kernel's hash being symmetric -- reaches the same
//!   reader. The fragments of a datagram meet at one socket too: without
//!   the kernel's defragmentation (`PACKET_FANOUT_FLAG_DEFRAG`, which this
//!   module does not set), the kernel's flow dissector stops at a fragment
//!   -- the first one as well, `FLOW_DISSECTOR_F_PARSE_1ST_FRAG` not being
//!   asked -- and hashes it by its addresses and its protocol alone, the
//!   same for every fragment of a datagram. A reader is so handed every
//!   fragment as it came and joins them itself, as the target would; the
//!   datagram's fragments may reach another socket than the flow's
//!   packets that are not fragments, whose hash covers their ports.
//! - **Statistics** ([`packet_statistics`], `PACKET_STATISTICS`): the
//!   frames the socket was handed and the frames it lost because its queue
//!   was full, each since the last time they were asked -- the kernel sets
//!   both to nought when it answers.
//! - **Auxiliary data** ([`set_packet_auxdata`], `PACKET_AUXDATA`): each
//!   frame received with what the kernel knows of it beside its bytes --
//!   the IEEE 802.1Q tag the card or the kernel took off it among it, which
//!   [`super::datagrams::Datagram::tag`] gives back, so that a frame read
//!   from a card that strips tags says the virtual network it came on.
//! - **The way a frame came** ([`PacketType`], `sll_pkttype` of the
//!   sender's address a receive writes): to this machine, to a broadcast
//!   or multicast group, to another machine, or sent by this machine
//!   itself -- which a reader of a copy tells its own frames from a
//!   neighbour's by.

use std::os::fd::AsFd;

use atomos_syscall_process::Errno;

use crate::raw;

/// A group of packet sockets that share a card's frames (`PACKET_FANOUT`),
/// and how the kernel hands each frame to one of them.
///
/// A group's number is a network namespace's: every socket of that
/// namespace that joins it with the same mode shares the frames of the
/// card the first was bound to. Called outside this crate by
/// atomos-intrusion-detection's test `capture`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fanout {
    group: u16,
}

impl Fanout {
    /// The group `group`, each frame handed by the hash of its flow
    /// (`PACKET_FANOUT_HASH`): its addresses and ports, symmetric, so that
    /// both directions of a flow reach one socket; a fragment's by its
    /// addresses and protocol, so that a datagram's fragments reach one
    /// socket, each as it came. The kernel's defragmentation before the
    /// hash is never asked: it hands the joined datagram instead of its
    /// fragments, as the kernel joins them, and nothing of a datagram it
    /// gives up -- since Linux 4.19 one whose fragments overlap --, so a
    /// reader joining them by its target's policy would see neither.
    /// Called outside this crate by atomos-intrusion-detection's test
    /// `capture`.
    #[must_use]
    pub const fn by_flow(group: u16) -> Self {
        Self { group }
    }

    /// The option's value: the group's number in its low 16 bits, the mode
    /// in the high 16 and no flag (packet(7)).
    fn value(self) -> libc::c_int {
        ((libc::PACKET_FANOUT_HASH << 16) | u32::from(self.group)).cast_signed()
    }
}

/// `setsockopt(PACKET_FANOUT)`: the packet socket joins `fanout`'s group,
/// from then on handed only its share of the card's frames. A socket joins
/// one group for its life; it must be bound to its card first. Called
/// outside this crate by atomos-intrusion-detection's test `capture`.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for a socket that is not
/// bound, or one in a group already; `EALREADY` where the group
/// exists with another mode or on another card; `ENOPROTOOPT` for a socket
/// that is no packet socket.
pub fn set_packet_fanout(socket: impl AsFd, fanout: Fanout) -> Result<(), Errno> {
    raw::net::setsockopt(
        socket.as_fd(),
        libc::SOL_PACKET,
        libc::PACKET_FANOUT,
        &fanout.value(),
    )
}

/// `setsockopt(PACKET_AUXDATA)`: whether each frame received comes with
/// the kernel's auxiliary data -- the 802.1Q tag taken off it among it
/// ([`super::datagrams::Datagram::tag`]).
///
/// # Errors
///
/// What the kernel answered: `ENOPROTOOPT` for a socket that is no packet
/// socket.
pub fn set_packet_auxdata(socket: impl AsFd, told: bool) -> Result<(), Errno> {
    raw::net::setsockopt(
        socket.as_fd(),
        libc::SOL_PACKET,
        libc::PACKET_AUXDATA,
        &libc::c_int::from(told),
    )
}

/// What a packet socket was handed and lost (`struct tpacket_stats`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Statistics {
    /// Frames the socket was handed, those it lost among them
    /// (`tp_packets`).
    pub packets: u32,
    /// Frames it lost because its queue was full (`tp_drops`).
    pub drops: u32,
}

impl Statistics {
    /// The structure's two `unsigned int`s as the kernel wrote them, in
    /// the machine's order; `None` where it wrote fewer than both.
    fn read(bytes: &[u8]) -> Option<Self> {
        let (packets, rest) = bytes.split_first_chunk::<4>()?;
        let drops = rest.first_chunk::<4>()?;
        Some(Self {
            packets: u32::from_ne_bytes(*packets),
            drops: u32::from_ne_bytes(*drops),
        })
    }
}

/// `getsockopt(PACKET_STATISTICS)`: what the packet socket was handed and
/// lost since the last time this was asked -- the kernel sets both counts
/// to nought as it answers, so that a reader adds each answer to its own
/// totals.
///
/// # Errors
///
/// What the kernel answered: `EOPNOTSUPP` for a socket that is no packet
/// socket; [`Errno::INVAL`] where it answered fewer bytes than the
/// structure has.
pub fn packet_statistics(socket: impl AsFd) -> Result<Statistics, Errno> {
    let mut bytes = [0_u8; 8];
    let written = raw::net::getsockopt_bytes(
        socket.as_fd(),
        libc::SOL_PACKET,
        libc::PACKET_STATISTICS,
        &mut bytes,
    )?;
    bytes
        .get(..written)
        .and_then(Statistics::read)
        .ok_or(Errno::INVAL)
}

/// An IEEE 802.1Q tag the card or the kernel took off a frame: its
/// protocol's identifier (`0x8100` for 802.1Q, `0x88a8` for 802.1ad's
/// outer tag) and its tag control information -- the priority, the drop
/// eligibility and the twelve bits of the virtual network's number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tag {
    /// The tag's protocol identifier (TPID).
    pub protocol: u16,
    /// Its tag control information (TCI).
    pub control: u16,
}

impl Tag {
    /// The virtual network's number: the low twelve bits of the control.
    #[must_use]
    pub const fn network(self) -> u16 {
        self.control & 0x0fff
    }
}

/// The 802.1Q tag of a frame, read from the kernel's auxiliary data
/// (`struct tpacket_auxdata`): its status, lengths and offsets, then the
/// tag's control and protocol, each in the machine's order. `None` where
/// the kernel took no tag off (`TP_STATUS_VLAN_VALID` clear) or wrote less
/// than the structure; a tag whose protocol the kernel does not say
/// (`TP_STATUS_VLAN_TPID_VALID` clear, older kernels) is 802.1Q's.
pub(crate) fn auxiliary_tag(data: &[u8]) -> Option<Tag> {
    let status = u32::from_ne_bytes(*data.first_chunk::<4>()?);
    // tp_status, tp_len, tp_snaplen (three u32), tp_mac, tp_net (two u16):
    // the tag's control at byte 16, its protocol at 18.
    let control = u16::from_ne_bytes(*data.get(16..)?.first_chunk::<2>()?);
    let protocol = u16::from_ne_bytes(*data.get(18..)?.first_chunk::<2>()?);
    if status & libc::TP_STATUS_VLAN_VALID == 0 {
        return None;
    }
    let protocol = if status & libc::TP_STATUS_VLAN_TPID_VALID == 0 {
        0x8100
    } else {
        protocol
    };
    Some(Tag { protocol, control })
}

/// The bytes of `struct tpacket_auxdata`, which a control message of
/// `PACKET_AUXDATA` carries.
pub(crate) const AUXILIARY: usize = 20;

/// How a frame a packet socket received came by its card
/// (`sll_pkttype` of the sender's `struct sockaddr_ll`, packet(7)), as
/// the kernel decides it -- never what the frame says of itself: a frame
/// this machine sent is [`PacketType::Outgoing`] whatever addresses it
/// carries, which is what tells a machine's own frames from a neighbour's
/// that forges its addresses ([`super::SocketAddrAny::packet_type`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PacketType {
    /// To this machine's own hardware address (`PACKET_HOST`).
    Host,
    /// To the broadcast address (`PACKET_BROADCAST`).
    Broadcast,
    /// To a multicast address (`PACKET_MULTICAST`).
    Multicast,
    /// To another machine's address, seen by a card that hears it
    /// (`PACKET_OTHERHOST`).
    OtherHost,
    /// Sent by this machine (`PACKET_OUTGOING`).
    Outgoing,
    /// Another the kernel names by its number (`PACKET_LOOPBACK`,
    /// `PACKET_USER`, `PACKET_KERNEL`, or one a later kernel adds).
    Other(u8),
}

impl PacketType {
    /// The type the kernel numbers `number`.
    #[must_use]
    pub(crate) const fn of(number: u8) -> Self {
        match number {
            libc::PACKET_HOST => Self::Host,
            libc::PACKET_BROADCAST => Self::Broadcast,
            libc::PACKET_MULTICAST => Self::Multicast,
            libc::PACKET_OTHERHOST => Self::OtherHost,
            libc::PACKET_OUTGOING => Self::Outgoing,
            other => Self::Other(other),
        }
    }
}

#[cfg(test)]
mod tests;
