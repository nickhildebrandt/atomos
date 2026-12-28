// SPDX-License-Identifier: Apache-2.0

//! The tests of the packet socket's options: the fanout's value, the
//! statistics and the tag read from their structures, and each option
//! asked of the kernel in a network of the test's own, as packet(7)
//! says it answers.

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;

use atomos_syscall_process::Errno;
use atomos_syscall_process::netdevice::name_to_index;
use atomos_syscall_process::thread::{UnshareFlags, unshare};

use super::{Fanout, Statistics, Tag, auxiliary_tag};
use crate::event::{PollFd, PollFlags};
use crate::net::datagrams::{Room, recvmmsg};
use crate::net::{AddressFamily, SocketAddrLink, SocketType, Waiting, eth, filter};
use crate::time::Timespec;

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

/// An Ethernet frame of IPv4 (RFC 791) carrying UDP (RFC 768) from
/// 192.0.2.1 port `from` to 192.0.2.2 port 9, `tag` an 802.1Q tag's
/// control inserted after the addresses where there is one; its payload
/// the frame's own mark, `mark`. No checksum: the capture reads it as it
/// is.
fn datagram(from: u16, mark: u32, tag: Option<u16>) -> Vec<u8> {
    let mut frame = vec![0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1];
    if let Some(control) = tag {
        frame.extend_from_slice(&[0x81, 0x00]);
        frame.extend_from_slice(&control.to_be_bytes());
    }
    frame.extend_from_slice(&[0x08, 0x00]);
    let payload = mark.to_be_bytes();
    let total = u16::try_from(20 + 8 + payload.len()).expect("short");
    frame.extend_from_slice(&[0x45, 0, total.to_be_bytes()[0], total.to_be_bytes()[1]]);
    frame.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2]);
    frame.extend_from_slice(&from.to_be_bytes());
    frame.extend_from_slice(&9_u16.to_be_bytes());
    frame.extend_from_slice(
        &u16::try_from(8 + payload.len())
            .expect("short")
            .to_be_bytes(),
    );
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&payload);
    frame
}

/// The mark of a frame `datagram` made -- its last four bytes -- where
/// it is one of the test's: a frame of IPv4 to port 9 of that length,
/// whether its tag is in it or was taken off.
fn mark(frame: &[u8]) -> Option<u32> {
    let untagged = frame.len() == 14 + 32 && frame[12..14] == [0x08, 0x00];
    let tagged = frame.len() == 18 + 32 && frame[16..18] == [0x08, 0x00];
    (untagged || tagged).then(|| {
        let last = frame.last_chunk::<4>().copied().unwrap_or_default();
        u32::from_be_bytes(last)
    })
}

/// A packet socket of whole frames on the card `card`, hearing all of
/// them, not waiting.
fn capture(card: &str) -> OwnedFd {
    let probe = crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
    let index = name_to_index(&probe, card).expect("a card");
    let everything = filter::Filter::new(&[filter::Instruction::accept()]).expect("a filter");
    crate::net::packet_socket(
        SocketType::RAW,
        &SocketAddrLink::new(eth::ALL, index, [0; 6]),
        &everything,
        Waiting::Returns,
    )
    .expect("a packet socket")
}

/// Every frame of the test's the sockets `sockets` hear until `count` of
/// them came, within the bound of an answer: each frame's mark, the
/// index of the socket that heard it and its tag.
fn heard(sockets: &[&OwnedFd], count: usize) -> Vec<(u32, usize, Option<Tag>)> {
    heard_by(sockets, count, mark)
}

/// [`heard`], the test's frames known and marked by `marked`.
fn heard_by(
    sockets: &[&OwnedFd],
    count: usize,
    marked: fn(&[u8]) -> Option<u32>,
) -> Vec<(u32, usize, Option<Tag>)> {
    let deadline = std::time::Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
    let mut room = Room::new(64, 2048);
    let mut frames = Vec::new();
    while frames.len() < count {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        assert!(!left.is_zero(), "{} of {count} frames heard", frames.len());
        let mut ready: Vec<PollFd<'_>> = sockets
            .iter()
            .map(|socket| PollFd::new(*socket, PollFlags::IN))
            .collect();
        let within = Timespec::from(left);
        crate::event::poll(&mut ready, Some(&within)).expect("polled");
        for (index, socket) in sockets.iter().enumerate() {
            while recvmmsg(socket, &mut room).is_ok_and(|came| came > 0) {
                frames.extend(
                    room.received().filter_map(|frame| {
                        marked(frame.bytes).map(|mark| (mark, index, frame.tag))
                    }),
                );
            }
        }
    }
    frames
}

/// Verifies: REQ-SYSCALL-114. Technique: scenario. Oracle: observation.
#[test]
fn a_fanout_by_flow_hands_every_frame_of_a_flow_to_one_socket_and_the_statistics_count_them() {
    // A wire a0 to a1 in a network of the test's own: 16 flows of four
    // frames each leave by a0; two sockets on a1 in one group share them,
    // each flow's frames all at one of them, and the two sockets'
    // statistics count every frame each was handed, then nought.
    let status = crate::raw::process::forked(|| {
        assert!(
            crate::thread::in_namespaces() && unshare(UnshareFlags::NEWNET).is_ok(),
            "a network of the test's own"
        );
        crate::net::netlink::tests::wire::made("a0", "a1");
        let unbound =
            crate::net::socket(AddressFamily::PACKET, SocketType::RAW, None).expect("made");
        assert_eq!(
            super::set_packet_fanout(&unbound, Fanout::by_flow(1)),
            Err(Errno::INVAL)
        );
        let sockets = [capture("a1"), capture("a1")];
        for socket in &sockets {
            super::set_packet_fanout(socket, Fanout::by_flow(1)).expect("joined");
            assert_eq!(super::packet_statistics(socket), Ok(Statistics::default()));
        }
        let sender = capture("a0");
        let mut sent = 0;
        for round in 0..4_u32 {
            for flow in 0..16_u16 {
                let frame = datagram(1000 + flow, round << 16 | u32::from(flow), None);
                assert_eq!(crate::net::send(&sender, &frame), Ok(frame.len()));
                sent += 1;
            }
        }
        let frames = heard(&[&sockets[0], &sockets[1]], sent);
        let mut socket_of = BTreeMap::new();
        for (mark, index, tag) in frames {
            assert_eq!(tag, None);
            let flow = mark & 0xffff;
            assert_eq!(
                *socket_of.entry(flow).or_insert(index),
                index,
                "flow {flow}"
            );
        }
        assert_eq!(socket_of.len(), 16);
        // Each socket heard the test's frames and the card's own, which a
        // fresh card sends (IPv6's router solicitations among them).
        let mut handed = 0;
        for socket in &sockets {
            let statistics = super::packet_statistics(socket).expect("asked");
            assert_eq!(statistics.drops, 0);
            handed += statistics.packets;
            assert_eq!(super::packet_statistics(socket), Ok(Statistics::default()));
        }
        assert!(
            handed >= sent.try_into().expect("few"),
            "{handed} of {sent}"
        );
        true
    });
    assert_eq!(status, 0);
}

/// An Ethernet frame of an IPv4 fragment (RFC 791) from 192.0.2.`source`
/// to 192.0.2.2 of UDP's datagram `identification`, its data `data` at
/// `offset`, more following where `more`. No checksum.
fn fragment(source: u8, identification: u16, offset: u16, more: bool, data: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00];
    let total = u16::try_from(20 + data.len()).expect("short");
    let field = (offset / 8) | if more { 0x2000 } else { 0 };
    frame.extend_from_slice(&[0x45, 0]);
    frame.extend_from_slice(&total.to_be_bytes());
    frame.extend_from_slice(&identification.to_be_bytes());
    frame.extend_from_slice(&field.to_be_bytes());
    frame.extend_from_slice(&[64, 17, 0, 0, 192, 0, 2, source, 192, 0, 2, 2]);
    frame.extend_from_slice(data);
    frame
}

/// The mark of a frame [`fragment`] made: its datagram's identification
/// above its fragment field.
fn fragment_mark(frame: &[u8]) -> Option<u32> {
    let ip = frame.get(14..34)?;
    let ours =
        frame.get(12..14) == Some(&[0x08, 0x00]) && ip[9] == 17 && ip[16..20] == [192, 0, 2, 2];
    let field = u16::from_be_bytes([ip[6], ip[7]]);
    (ours && field & 0x3fff != 0)
        .then(|| (u32::from(u16::from_be_bytes([ip[4], ip[5]])) << 16) | u32::from(field))
}

/// Verifies: REQ-SYSCALL-114. Technique: scenario. Oracle: observation.
/// Without the kernel's defragmentation every fragment is handed as it
/// came, and all fragments of one datagram -- the first with its ports,
/// the others without -- reach one socket of the group; datagrams of
/// sixteen sources spread over the group's four sockets (all sixteen at
/// one would come once in about a thousand million runs).
#[test]
fn a_fanout_by_flow_hands_a_datagram_s_fragments_each_as_it_came_to_one_socket() {
    let status = crate::raw::process::forked(|| {
        assert!(
            crate::thread::in_namespaces() && unshare(UnshareFlags::NEWNET).is_ok(),
            "a network of the test's own"
        );
        crate::net::netlink::tests::wire::made("a0", "a1");
        let sockets = [capture("a1"), capture("a1"), capture("a1"), capture("a1")];
        for socket in &sockets {
            super::set_packet_fanout(socket, Fanout::by_flow(2)).expect("joined");
        }
        let sender = capture("a0");
        let mut sent = 0;
        // Each datagram's three fragments sent with the others' between.
        for offset in [0_u16, 8, 16] {
            for source in 1..=16_u8 {
                let identification = 100 + u16::from(source);
                let data: Vec<u8> = match offset {
                    // UDP's header from port 1000 + source to 9, its length
                    // that of 16 bytes of data.
                    0 => [
                        &(1000 + u16::from(source)).to_be_bytes()[..],
                        &9_u16.to_be_bytes(),
                        &24_u16.to_be_bytes(),
                        &[0, 0],
                    ]
                    .concat(),
                    _ => vec![source; 8],
                };
                let frame = fragment(source, identification, offset, offset < 16, &data);
                assert_eq!(crate::net::send(&sender, &frame), Ok(frame.len()));
                sent += 1;
            }
        }
        let socket_refs = [&sockets[0], &sockets[1], &sockets[2], &sockets[3]];
        let frames = heard_by(&socket_refs, sent, fragment_mark);
        assert_eq!(frames.len(), sent, "each fragment heard once, as it came");
        let marks: std::collections::BTreeSet<u32> = frames.iter().map(|frame| frame.0).collect();
        assert_eq!(marks.len(), sent, "no fragment heard twice");
        let mut socket_of = BTreeMap::new();
        for (mark, index, _) in frames {
            let identification = mark >> 16;
            assert_eq!(
                *socket_of.entry(identification).or_insert(index),
                index,
                "datagram {identification}"
            );
        }
        assert_eq!(socket_of.len(), 16);
        let used: std::collections::BTreeSet<usize> = socket_of.values().copied().collect();
        assert!(used.len() > 1, "every datagram at socket {used:?}");
        true
    });
    assert_eq!(status, 0);
}

/// Verifies: REQ-SYSCALL-114. Technique: scenario. Oracle: observation.
#[test]
fn a_frame_s_tag_the_kernel_took_off_is_given_back_where_the_auxiliary_data_is_asked() {
    // A frame with an 802.1Q tag leaves by a0; the kernel takes the tag off
    // as a1 receives it. A socket on a1 that asked for the auxiliary data
    // hears the frame without its tag and the tag beside it; one that did
    // not hears the frame alone.
    let status = crate::raw::process::forked(|| {
        assert!(
            crate::thread::in_namespaces() && unshare(UnshareFlags::NEWNET).is_ok(),
            "a network of the test's own"
        );
        crate::net::netlink::tests::wire::made("a0", "a1");
        let told = capture("a1");
        super::set_packet_auxdata(&told, true).expect("asked");
        let untold = capture("a1");
        let sender = capture("a0");
        let frame = datagram(1, 7, Some(0x2064));
        assert_eq!(crate::net::send(&sender, &frame), Ok(frame.len()));
        let tag = Some(Tag {
            protocol: 0x8100,
            control: 0x2064,
        });
        assert_eq!(heard(&[&told], 1), vec![(7, 0, tag)]);
        assert_eq!(heard(&[&untold], 1), vec![(7, 0, None)]);
        let datagram_socket =
            crate::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("made");
        assert_eq!(
            super::set_packet_auxdata(&datagram_socket, true),
            Err(Errno::from_raw_os_error(libc::ENOPROTOOPT))
        );
        assert_eq!(
            super::packet_statistics(&datagram_socket),
            Err(Errno::from_raw_os_error(libc::EOPNOTSUPP))
        );
        true
    });
    assert_eq!(status, 0);
}
