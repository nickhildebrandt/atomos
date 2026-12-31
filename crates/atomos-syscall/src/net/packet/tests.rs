// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The tests of the packet socket's options: the fanout's value, the
//! statistics and the tag read from their structures. Each option asked
//! of the kernel in a network of the test's own, as packet(7) says it
//! answers, is a test of the processes test program's
//! (`tests/processes/packet.rs`), each in a process of its own.

use super::{Fanout, PacketType, Statistics, Tag, auxiliary_tag};
use crate::net::SocketAddrAny;

/// `struct tpacket_auxdata` as the kernel writes it: `status`, the
/// frame's lengths and offsets nought, then `control` and `protocol`.
fn auxiliary(status: u32, control: u16, protocol: u16) -> Vec<u8> {
    [
        &status.to_ne_bytes()[..],
        &[0; 12],
        &control.to_ne_bytes(),
        &protocol.to_ne_bytes(),
    ]
    .concat()
}

/// Verifies: REQ-SYSCALL-114. Technique: partition. Oracle: specification.
#[test]
fn a_fanout_s_value_is_its_group_below_its_mode_and_flags() {
    assert_eq!(Fanout::by_flow(7).value(), 7);
    assert_eq!(Fanout::by_flow(7).group(), 7);
    // `PACKET_FANOUT_HASH` is mode nought, and no flag is set: not the
    // kernel's defragmentation (0x8000 in the high half).
    assert_eq!(Fanout::by_flow(0xbeef).value().cast_unsigned(), 0xbeef);
}

/// Verifies: REQ-SYSCALL-114. Technique: partition, boundary. Oracle:
/// specification.
#[test]
fn a_tag_is_read_where_the_kernel_says_it_took_one_off_and_its_protocol_where_it_says_it() {
    let both = libc::TP_STATUS_VLAN_VALID | libc::TP_STATUS_VLAN_TPID_VALID;
    let tag = auxiliary_tag(&auxiliary(both, 0x2064, 0x88a8)).expect("a tag");
    assert_eq!(
        tag,
        Tag {
            protocol: 0x88a8,
            control: 0x2064
        }
    );
    assert_eq!(tag.network(), 0x064);
    assert_eq!(
        auxiliary_tag(&auxiliary(libc::TP_STATUS_VLAN_VALID, 5, 0)),
        Some(Tag {
            protocol: 0x8100,
            control: 5
        })
    );
    assert_eq!(auxiliary_tag(&auxiliary(0, 5, 0x8100)), None);
    let whole = auxiliary(both, 5, 0x8100);
    assert_eq!(whole.len(), super::AUXILIARY);
    for short in 0..whole.len() {
        assert_eq!(auxiliary_tag(&whole[..short]), None, "{short} bytes");
    }
}

/// Verifies: REQ-SYSCALL-114. Technique: boundary. Oracle: specification.
#[test]
fn the_statistics_are_two_counts_and_fewer_bytes_are_none() {
    let bytes = [&5_u32.to_ne_bytes()[..], &2_u32.to_ne_bytes()].concat();
    assert_eq!(
        Statistics::read(&bytes),
        Some(Statistics {
            packets: 5,
            drops: 2
        })
    );
    for short in 0..bytes.len() {
        assert_eq!(Statistics::read(&bytes[..short]), None);
    }
}

/// Verifies: REQ-SYSCALL-126. Technique: partition. Oracle: packet(7)
/// and `<linux/if_packet.h>`: `sll_pkttype` numbers a frame's way by its
/// card, `PACKET_OUTGOING` the frames this machine sent.
#[test]
fn each_packet_type_is_the_kernel_s_number_and_any_other_is_kept() {
    for (number, kind) in [
        (0, PacketType::Host),
        (1, PacketType::Broadcast),
        (2, PacketType::Multicast),
        (3, PacketType::OtherHost),
        (4, PacketType::Outgoing),
        (5, PacketType::Other(5)),
        (7, PacketType::Other(7)),
        (u8::MAX, PacketType::Other(u8::MAX)),
    ] {
        assert_eq!(PacketType::of(number), kind, "{number}");
    }
}

/// Verifies: REQ-SYSCALL-126. Technique: partition, boundary. Oracle:
/// packet(7): `struct sockaddr_ll` holds the family, the protocol, the
/// card's index and the hardware type before `sll_pkttype`, its eleventh
/// byte.
#[test]
fn a_packet_address_says_its_type_and_any_other_or_a_short_one_says_none() {
    let family = u16::try_from(libc::AF_PACKET)
        .expect("a family")
        .to_ne_bytes();
    let link = |kind: u8| {
        [
            &family[..],
            &0x0003_u16.to_be_bytes(),
            &7_u32.to_ne_bytes(),
            &1_u16.to_ne_bytes(),
            &[kind, 6],
            &[2, 0, 0, 0, 0, 1, 0, 0],
        ]
        .concat()
    };
    let outgoing = SocketAddrAny::read(&link(4)).expect("an address");
    assert_eq!(outgoing.packet_type(), Some(PacketType::Outgoing));
    let heard = SocketAddrAny::read(&link(1)).expect("an address");
    assert_eq!(heard.packet_type(), Some(PacketType::Broadcast));
    // Cut before its type: none.
    let short = SocketAddrAny::read(&link(4)[..10]).expect("an address");
    assert_eq!(short.packet_type(), None);
    // An address of another family: none, whatever its eleventh byte.
    let mut other = link(4);
    other[..2].copy_from_slice(
        &u16::try_from(libc::AF_INET)
            .expect("a family")
            .to_ne_bytes(),
    );
    let other = SocketAddrAny::read(&other).expect("an address");
    assert_eq!(other.packet_type(), None);
}
