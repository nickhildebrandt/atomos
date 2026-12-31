// SPDX-License-Identifier: MIT OR Apache-2.0

//! `atomos_syscall::net::packet` in a process of its own, on a wire of a
//! network of the child's: a group of packet sockets on one card sharing
//! its frames by their flow -- every frame of a flow, and every fragment of
//! a datagram as it came, at one socket of the group -- each socket's
//! statistics counting what it was handed; and the 802.1Q tag the kernel
//! took off a frame given back beside it where the auxiliary data is asked
//! (REQ-SYSCALL-114).

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;

use atomos_error::said;
use atomos_interface_name::InterfaceName;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::datagrams::{Room, recvmmsg};
use atomos_syscall::net::filter::{Filter, Instruction};
use atomos_syscall::net::packet::{
    Fanout, Statistics, Tag, packet_statistics, set_packet_auxdata, set_packet_fanout,
};
use atomos_syscall::net::{
    AddressFamily, SocketAddrLink, SocketType, Waiting, eth, packet_socket, send, socket,
};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::netdevice::name_to_index;
use atomos_syscall_process::thread::{UnshareFlags, unshare};
use atomos_test_harness::Failed;
use atomos_testkit::timeout::Timeout;

use crate::thread::in_namespaces;
use crate::{Part, Start, Test, check, ran, wire};

/// The topic's tests.
pub(crate) const TESTS: &[Test] = &[
    Test {
        name: "a_fanout_by_flow_hands_every_frame_of_a_flow_to_one_socket_and_the_statistics_count_them",
        body:
            a_fanout_by_flow_hands_every_frame_of_a_flow_to_one_socket_and_the_statistics_count_them,
    },
    Test {
        name: "a_fanout_by_flow_hands_a_datagram_s_fragments_each_as_it_came_to_one_socket",
        body: a_fanout_by_flow_hands_a_datagram_s_fragments_each_as_it_came_to_one_socket,
    },
    Test {
        name: "a_frame_s_tag_the_kernel_took_off_is_given_back_where_the_auxiliary_data_is_asked",
        body: a_frame_s_tag_the_kernel_took_off_is_given_back_where_the_auxiliary_data_is_asked,
    },
];

/// The topic's child parts.
pub(crate) const PARTS: &[Part] = &[
    Part {
        name: "flows_fanned_out",
        run: flows_fanned_out,
    },
    Part {
        name: "fragments_fanned_out",
        run: fragments_fanned_out,
    },
    Part {
        name: "tag_given_back",
        run: tag_given_back,
    },
];

/// The child in namespaces of its own, a network among them, and a wire
/// a0 to a1 in it; why not, where it is not.
fn on_a_wire_of_its_own() -> Result<(), String> {
    in_namespaces()?;
    unshare(UnshareFlags::NEWNET)
        .map_err(|error| format!("a network of its own: {}", said(&error)))?;
    wire::made("a0", "a1")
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
    // 20 bytes of IPv4's header, 8 of UDP's and the mark's 4.
    let total: u16 = 32;
    frame.extend_from_slice(&[0x45, 0, total.to_be_bytes()[0], total.to_be_bytes()[1]]);
    frame.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2]);
    frame.extend_from_slice(&from.to_be_bytes());
    frame.extend_from_slice(&9_u16.to_be_bytes());
    frame.extend_from_slice(&12_u16.to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&payload);
    frame
}

/// The mark of a frame [`datagram`] made -- its last four bytes -- where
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

/// An Ethernet frame of an IPv4 fragment (RFC 791) from 192.0.2.`source`
/// to 192.0.2.2 of UDP's datagram `identification`, its data `data` at
/// `offset`, more following where `more`. No checksum.
fn fragment(source: u8, identification: u16, offset: u16, more: bool, data: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00];
    let total = u16::try_from(20 + data.len()).unwrap_or(u16::MAX);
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

/// A packet socket of whole frames on the card `card`, hearing all of
/// them, not waiting; why not, where it was not made.
fn capture(card: &str) -> Result<OwnedFd, String> {
    let probe = socket(AddressFamily::INET, SocketType::DGRAM, None)
        .map_err(|error| format!("a probe: {}", said(&error)))?;
    let name = InterfaceName::read(card.as_bytes())
        .map_err(|error| format!("no card's name {card:?}: {}", said(&error)))?;
    let index = name_to_index(&probe, &name)
        .map_err(|error| format!("no card {card}: {}", said(&error)))?;
    let everything = Filter::new(&[Instruction::accept()])
        .map_err(|error| format!("a filter: {}", said(&error)))?;
    packet_socket(
        SocketType::RAW,
        &SocketAddrLink::new(eth::ALL, index, [0; 6]),
        &everything,
        Waiting::Returns,
    )
    .map_err(|error| format!("a packet socket on {card}: {}", said(&error)))
}

/// `frame` sent whole by `sender`; why not, where it was not.
fn sent_whole(sender: &OwnedFd, frame: &[u8]) -> Result<(), String> {
    let sent = send(sender, frame);
    check(sent == Ok(frame.len()), || {
        format!("a frame of {} bytes sent: {sent:?}", frame.len())
    })
}

/// Every frame of the test's the sockets `sockets` hear until `count` of
/// them came, within the bound of an answer, each known and marked by
/// `marked`: each frame's mark, the index of the socket that heard it and
/// its tag; why not, where they did not all come.
#[expect(
    clippy::disallowed_methods,
    reason = "a test of atomos-syscall's own, over the poll(2) it owns (ci/owners.tsv, decision 0149)"
)]
fn heard_by(
    sockets: &[&OwnedFd],
    count: usize,
    marked: fn(&[u8]) -> Option<u32>,
) -> Result<Vec<(u32, usize, Option<Tag>)>, String> {
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    let mut room = Room::new(64, 2048);
    let mut frames = Vec::new();
    while frames.len() < count {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        check(!left.is_zero(), || {
            format!("{} of {count} frames heard", frames.len())
        })?;
        let mut ready: Vec<PollFd<'_>> = sockets
            .iter()
            .map(|socket| PollFd::new(*socket, PollFlags::IN))
            .collect();
        poll(&mut ready, Some(&Timespec::from(left)))
            .map_err(|error| format!("the sockets waited on: {}", said(&error)))?;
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
    Ok(frames)
}

/// Verifies: REQ-SYSCALL-114. Technique: scenario. Oracle: observation.
fn a_fanout_by_flow_hands_every_frame_of_a_flow_to_one_socket_and_the_statistics_count_them()
-> Result<(), Failed> {
    // A wire a0 to a1 in a network of the test's own: 16 flows of four
    // frames each leave by a0; two sockets on a1 in one group share them,
    // each flow's frames all at one of them, and the two sockets'
    // statistics count every frame each was handed, then nought.
    ran("flows_fanned_out", Start::bare())?.passed()
}

fn flows_fanned_out() -> Result<(), String> {
    on_a_wire_of_its_own()?;
    let unbound = socket(AddressFamily::PACKET, SocketType::RAW, None)
        .map_err(|error| format!("a packet socket: {}", said(&error)))?;
    let refused = set_packet_fanout(&unbound, Fanout::by_flow(1));
    check(refused == Err(Errno::INVAL), || {
        format!("a socket bound to no card joined a group: {refused:?}")
    })?;
    let sockets = [capture("a1")?, capture("a1")?];
    for socket in &sockets {
        set_packet_fanout(socket, Fanout::by_flow(1))
            .map_err(|error| format!("the group joined: {}", said(&error)))?;
        let fresh = packet_statistics(socket);
        check(fresh == Ok(Statistics::default()), || {
            format!("a fresh socket's statistics: {fresh:?}")
        })?;
    }
    let sender = capture("a0")?;
    let mut sent = 0_usize;
    for round in 0..4_u32 {
        for flow in 0..16_u16 {
            sent_whole(
                &sender,
                &datagram(1000 + flow, round << 16 | u32::from(flow), None),
            )?;
            sent += 1;
        }
    }
    let mut socket_of = BTreeMap::new();
    for (mark, index, tag) in heard_by(&[&sockets[0], &sockets[1]], sent, mark)? {
        check(tag.is_none(), || {
            format!("frame {mark} told a tag: {tag:?}")
        })?;
        let flow = mark & 0xffff;
        let first = *socket_of.entry(flow).or_insert(index);
        check(first == index, || {
            format!("flow {flow} heard at sockets {first} and {index}")
        })?;
    }
    check(socket_of.len() == 16, || {
        format!("{} of 16 flows heard", socket_of.len())
    })?;
    // Each socket heard the test's frames and the card's own, which a
    // fresh card sends (IPv6's router solicitations among them).
    let mut handed = 0_usize;
    for socket in &sockets {
        let statistics = packet_statistics(socket)
            .map_err(|error| format!("the statistics: {}", said(&error)))?;
        check(statistics.drops == 0, || {
            format!("{} frames dropped", statistics.drops)
        })?;
        handed += usize::try_from(statistics.packets).unwrap_or(usize::MAX);
        let again = packet_statistics(socket);
        check(again == Ok(Statistics::default()), || {
            format!("the statistics read again: {again:?}")
        })?;
    }
    check(handed >= sent, || {
        format!("{handed} of {sent} frames handed")
    })
}

/// Verifies: REQ-SYSCALL-114. Technique: scenario. Oracle: observation.
/// Without the kernel's defragmentation every fragment is handed as it
/// came, and all fragments of one datagram -- the first with its ports,
/// the others without -- reach one socket of the group; datagrams of
/// sixteen sources spread over the group's four sockets (all sixteen at
/// one would come once in about a thousand million runs).
fn a_fanout_by_flow_hands_a_datagram_s_fragments_each_as_it_came_to_one_socket()
-> Result<(), Failed> {
    ran("fragments_fanned_out", Start::bare())?.passed()
}

fn fragments_fanned_out() -> Result<(), String> {
    on_a_wire_of_its_own()?;
    let sockets = [
        capture("a1")?,
        capture("a1")?,
        capture("a1")?,
        capture("a1")?,
    ];
    for socket in &sockets {
        set_packet_fanout(socket, Fanout::by_flow(2))
            .map_err(|error| format!("the group joined: {}", said(&error)))?;
    }
    let sender = capture("a0")?;
    let mut sent = 0_usize;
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
            sent_whole(
                &sender,
                &fragment(source, identification, offset, offset < 16, &data),
            )?;
            sent += 1;
        }
    }
    let frames = heard_by(
        &[&sockets[0], &sockets[1], &sockets[2], &sockets[3]],
        sent,
        fragment_mark,
    )?;
    check(frames.len() == sent, || {
        format!(
            "{} fragments heard of {sent}, each to be heard once",
            frames.len()
        )
    })?;
    let marks: BTreeSet<u32> = frames.iter().map(|frame| frame.0).collect();
    check(marks.len() == sent, || {
        format!(
            "{} fragments told apart of {sent}: one heard twice",
            marks.len()
        )
    })?;
    let mut socket_of = BTreeMap::new();
    for (mark, index, _) in frames {
        let identification = mark >> 16;
        let first = *socket_of.entry(identification).or_insert(index);
        check(first == index, || {
            format!("datagram {identification} heard at sockets {first} and {index}")
        })?;
    }
    check(socket_of.len() == 16, || {
        format!("{} of 16 datagrams heard", socket_of.len())
    })?;
    let used: BTreeSet<usize> = socket_of.values().copied().collect();
    check(used.len() > 1, || {
        format!("every datagram at socket {used:?}")
    })
}

/// Verifies: REQ-SYSCALL-114. Technique: scenario. Oracle: observation.
fn a_frame_s_tag_the_kernel_took_off_is_given_back_where_the_auxiliary_data_is_asked()
-> Result<(), Failed> {
    // A frame with an 802.1Q tag leaves by a0; the kernel takes the tag off
    // as a1 receives it. A socket on a1 that asked for the auxiliary data
    // hears the frame without its tag and the tag beside it; one that did
    // not hears the frame alone.
    ran("tag_given_back", Start::bare())?.passed()
}

fn tag_given_back() -> Result<(), String> {
    on_a_wire_of_its_own()?;
    let told = capture("a1")?;
    set_packet_auxdata(&told, true)
        .map_err(|error| format!("the auxiliary data asked: {}", said(&error)))?;
    let untold = capture("a1")?;
    let sender = capture("a0")?;
    sent_whole(&sender, &datagram(1, 7, Some(0x2064)))?;
    let tag = Some(Tag {
        protocol: 0x8100,
        control: 0x2064,
    });
    let with = heard_by(&[&told], 1, mark)?;
    check(with == [(7, 0, tag)], || {
        format!("heard where the auxiliary data was asked: {with:?}")
    })?;
    let without = heard_by(&[&untold], 1, mark)?;
    check(without == [(7, 0, None)], || {
        format!("heard where it was not: {without:?}")
    })?;
    let datagram_socket = socket(AddressFamily::INET, SocketType::DGRAM, None)
        .map_err(|error| format!("a datagram socket: {}", said(&error)))?;
    let auxiliary = set_packet_auxdata(&datagram_socket, true);
    check(auxiliary == Err(Errno::NOPROTOOPT), || {
        format!("the auxiliary data asked of a datagram socket: {auxiliary:?}")
    })?;
    let statistics = packet_statistics(&datagram_socket);
    check(statistics == Err(Errno::OPNOTSUPP), || {
        format!("a datagram socket's statistics: {statistics:?}")
    })
}
