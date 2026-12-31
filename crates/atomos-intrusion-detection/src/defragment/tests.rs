// SPDX-License-Identifier: Apache-2.0

//! The defragmenter's unit tests: every policy over each shape of
//! overlap for both versions, the bounds of memory, time and fragments,
//! each event and the joined datagram's header. A module of its own,
//! beside the defragmenter whose private state it reads.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use atomos_budget::{Budget, Limits};

use super::{DefragmentCounters, DefragmentLimits, Defragmenter, UnsaidDiscards};
use crate::decode::{Family, Fragment, Ip, Transport, datagram};
use crate::event::{DecodeEvent, Events};
use crate::network::NetworkId;
use crate::policy::Policy;
use crate::{Moment, SECOND};

/// A budget that refuses nothing the tests ask.
fn ample() -> Budget {
    Budget::new(Limits::UNLIMITED)
}

/// A defragmenter of the default limits.
fn defragmenter() -> Defragmenter {
    Defragmenter::new(DefragmentLimits::default(), &ample())
}

/// A fragment the tests lay: its version, datagram, protocol, place,
/// whether more follow, and its data.
#[derive(Debug, Clone)]
struct Piece {
    family: Family,
    identification: u32,
    protocol: u8,
    offset: u16,
    more: bool,
    data: Vec<u8>,
}

impl Piece {
    /// A fragment of IPv4's datagram 7 of UDP.
    fn v4(offset: u16, more: bool, data: &[u8]) -> Self {
        Self {
            family: Family::V4,
            identification: 7,
            protocol: 17,
            offset,
            more,
            data: data.to_vec(),
        }
    }

    /// A fragment of IPv6's datagram 7 of UDP.
    fn v6(offset: u16, more: bool, data: &[u8]) -> Self {
        Self {
            family: Family::V6,
            ..Self::v4(offset, more, data)
        }
    }

    /// The fragment's header as its packet carries it: IPv4's twenty
    /// bytes from 192.0.2.1 to 192.0.2.2, its checksum right; IPv6's
    /// fixed header from `2001:db8::1` to `2001:db8::2` naming the fragment
    /// header.
    fn header(&self) -> Vec<u8> {
        match self.family {
            Family::V4 => {
                let mut header = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, self.protocol, 0, 0];
                header.extend_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
                let total = u16::try_from(20 + self.data.len()).expect("short");
                header[2..4].copy_from_slice(&total.to_be_bytes());
                let id = u16::try_from(self.identification & 0xffff).expect("16 bits");
                header[4..6].copy_from_slice(&id.to_be_bytes());
                let flags = (self.offset / 8) | if self.more { 0x2000 } else { 0 } | 0x4000;
                header[6..8].copy_from_slice(&flags.to_be_bytes());
                let checksum = atomos_packet::checksum::checksum(&header);
                header[10..12].copy_from_slice(&checksum.to_be_bytes());
                header
            }
            Family::V6 => {
                let mut header = vec![0x60, 0, 0, 0, 0, 0, 44, 64];
                header.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
                header.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets());
                header
            }
        }
    }

    /// The fragment laid on `defragmenter` by `policy` at `now`: what it
    /// gave out and what it said.
    fn lay(
        &self,
        defragmenter: &mut Defragmenter,
        policy: Policy,
        now: Moment,
    ) -> (Option<Vec<u8>>, Events) {
        self.lay_under(&self.header(), defragmenter, policy, now)
    }

    /// [`Piece::lay`] under the header `header`, which the fragment's
    /// packet carries instead of its own.
    fn lay_under(
        &self,
        header: &[u8],
        defragmenter: &mut Defragmenter,
        policy: Policy,
        now: Moment,
    ) -> (Option<Vec<u8>>, Events) {
        let (source, destination) = match self.family {
            Family::V4 => (
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            ),
            Family::V6 => (
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
            ),
        };
        let ip = Ip {
            family: self.family,
            source,
            destination,
            protocol: self.protocol,
            hop_limit: 64,
            header,
            payload: &self.data,
            fragment: Some(Fragment {
                identification: self.identification,
                offset: self.offset,
                more: self.more,
                protocol: self.protocol,
                protocol_at: if self.family == Family::V4 { 9 } else { 6 },
            }),
        };
        let mut events = Events::NONE;
        let joined = defragmenter.insert(NetworkId(0), &ip, policy, now, &mut events);
        (joined, events)
    }
}

/// A UDP datagram's bytes: its header from port 1000 to port 53 and
/// `data`, its checksum nought.
fn udp(data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(8 + data.len()).expect("short");
    [
        &[0x03, 0xe8, 0, 53][..],
        &length.to_be_bytes(),
        &[0, 0],
        data,
    ]
    .concat()
}

/// The data of a joined datagram of `version`, read whole: it decodes
/// with no event, as UDP, and its data is given back.
#[track_caller]
fn read_whole(joined: &[u8], family: Family) -> Vec<u8> {
    let mut events = Events::NONE;
    let (ip, transport) = datagram(joined, family, &mut events);
    assert_eq!(
        events,
        Events::NONE,
        "{:?}",
        events.iter().collect::<Vec<_>>()
    );
    let ip = ip.expect("a packet");
    assert_eq!(ip.fragment, None);
    let Transport::Udp(udp) = transport else {
        panic!("UDP, not {transport:?}");
    };
    assert_eq!((udp.source_port, udp.destination_port), (1000, 53));
    ip.payload.to_vec()
}

/// Verifies: REQ-IDS-17. Technique: scenario. Oracle: specification.
#[test]
fn a_datagram_cut_in_three_is_joined_in_any_order_and_reads_whole() {
    let whole = udp(&(0..40).collect::<Vec<u8>>());
    for family in [Family::V4, Family::V6] {
        let make = |offset: usize, more| {
            let end = if more { offset + 16 } else { whole.len() };
            let data = &whole[offset..end];
            let offset = u16::try_from(offset).expect("small");
            match family {
                Family::V4 => Piece::v4(offset, more, data),
                Family::V6 => Piece::v6(offset, more, data),
            }
        };
        let pieces = [make(0, true), make(16, true), make(32, false)];
        for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0], [2, 0, 1]] {
            let mut defragmenter = defragmenter();
            let mut out = None;
            for (step, index) in order.into_iter().enumerate() {
                let (joined, events) =
                    pieces[index].lay(&mut defragmenter, Policy::Linux, Moment(0));
                assert_eq!(events, Events::NONE);
                assert_eq!(joined.is_some(), step == 2, "{order:?} step {step}");
                out = out.or(joined);
            }
            let joined = out.expect("joined");
            assert_eq!(read_whole(&joined, family), whole);
            let counters = defragmenter.counters();
            assert_eq!(
                counters,
                DefragmentCounters {
                    fragments: 3,
                    joined: 1,
                    ..DefragmentCounters::default()
                }
            );
        }
    }
}

/// Verifies: REQ-IDS-17. Technique: scenario. Oracle: specification.
#[test]
fn a_joined_ipv4_datagram_keeps_its_first_fragment_s_flags_and_sums_right() {
    let whole = udp(&[9; 24]);
    let mut defragmenter = defragmenter();
    let first = Piece::v4(0, true, &whole[..16]);
    let last = Piece::v4(16, false, &whole[16..]);
    assert_eq!(first.lay(&mut defragmenter, Policy::Bsd, Moment(0)).0, None);
    let joined = last
        .lay(&mut defragmenter, Policy::Bsd, Moment(0))
        .0
        .expect("joined");
    assert_eq!(atomos_packet::checksum::checksum(&joined[..20]), 0);
    assert_eq!(
        u16::from_be_bytes([joined[6], joined[7]]),
        0x4000,
        "DF kept"
    );
    assert_eq!(
        usize::from(u16::from_be_bytes([joined[2], joined[3]])),
        joined.len()
    );
    assert_eq!(read_whole(&joined, Family::V4), whole);
}

/// The newer fragment's ranges of the overlap shapes against an original
/// of the places 16 to 32, as `policy::tests` names them.
const SHAPES: [(u16, u16); 8] = [
    (8, 24),
    (8, 32),
    (8, 40),
    (16, 24),
    (16, 32),
    (16, 40),
    (24, 28),
    (24, 40),
];

/// For each policy but Linux's, whether the newer fragment's bytes are
/// read in each of [`SHAPES`] (the decision table of `policy::tests`).
const WINS: [(Policy, [bool; 8]); 6] = [
    (Policy::First, [false; 8]),
    (Policy::Last, [true; 8]),
    (
        Policy::Bsd,
        [true, true, true, false, false, false, false, false],
    ),
    (
        Policy::BsdRight,
        [false, false, true, false, false, true, false, true],
    ),
    (
        Policy::Windows,
        [false, false, true, false, false, false, false, false],
    ),
    (
        Policy::Solaris,
        [false, true, true, false, false, false, false, false],
    ),
];

/// Verifies: REQ-IDS-17. Technique: decision-table. Oracle: specification.
#[test]
fn each_policy_joins_each_overlap_shape_as_its_definition_says_in_both_versions() {
    // The original holds 16 to 32 with `o`, the newer fragment its shape
    // with `n`, then fragments of `f` fill the holes up to the last at 48.
    let end = 48;
    for family in [Family::V4, Family::V6] {
        for (policy, wins) in WINS {
            for ((first, past), wins) in SHAPES.into_iter().zip(wins) {
                let make = |offset: u16, past: u16, byte: u8| {
                    let more = past != end;
                    let data = vec![byte; usize::from(past - offset)];
                    match family {
                        Family::V4 => Piece::v4(offset, more, &data),
                        Family::V6 => Piece::v6(offset, more, &data),
                    }
                };
                let mut defragmenter = defragmenter();
                let mut said = Events::NONE;
                for piece in [make(16, 32, b'o'), make(first, past, b'n')] {
                    let (joined, events) = piece.lay(&mut defragmenter, policy, Moment(0));
                    assert_eq!(joined, None);
                    said = said.union(events);
                }
                assert!(said.contains(match family {
                    Family::V4 => DecodeEvent::Ipv4FragmentOverlap,
                    Family::V6 => DecodeEvent::Ipv6FragmentOverlap,
                }));
                let mut expected = vec![b'f'; usize::from(end)];
                let mut held = [false; 48];
                for (from, to, byte) in [(16, 32, b'o'), (first, past, b'n')] {
                    for place in from..to {
                        let place = usize::from(place);
                        if !held[place] || (byte == b'n' && wins) {
                            expected[place] = byte;
                        }
                        held[place] = true;
                    }
                }
                let holes: Vec<usize> = (0..48).filter(|place| !held[*place]).collect();
                let mut joined = None;
                for run in holes.chunk_by(|one, other| one + 1 == *other) {
                    let from = u16::try_from(run[0]).expect("small");
                    let to = u16::try_from(run[run.len() - 1] + 1).expect("small");
                    joined = joined.or(make(from, to, b'f')
                        .lay(&mut defragmenter, policy, Moment(0))
                        .0);
                }
                let joined = joined.expect("whole");
                let header = if family == Family::V4 { 20 } else { 40 };
                assert_eq!(
                    joined[header..],
                    expected[..],
                    "{policy} {family:?} newer {first}..{past}"
                );
            }
        }
    }
}

/// Verifies: REQ-IDS-17. Technique: scenario. Oracle: specification.
#[test]
fn a_fragment_sent_twice_is_said_the_same_and_one_with_other_bytes_an_overlap() {
    let mut defragmenter = defragmenter();
    let first = Piece::v4(0, true, &[1; 16]);
    assert_eq!(
        first.lay(&mut defragmenter, Policy::First, Moment(0)).1,
        Events::NONE
    );
    // Suricata says an overlap whatever its bytes: the version's word,
    // and the block's own beside it where the bytes agree.
    let (_, again) = first.lay(&mut defragmenter, Policy::First, Moment(0));
    assert_eq!(
        again.iter().collect::<Vec<_>>(),
        [
            DecodeEvent::Ipv4FragmentOverlap,
            DecodeEvent::FragmentOverlapSame
        ]
    );
    let (_, other) = Piece::v4(0, true, &[2; 16]).lay(&mut defragmenter, Policy::First, Moment(0));
    assert_eq!(
        other.iter().collect::<Vec<_>>(),
        [DecodeEvent::Ipv4FragmentOverlap]
    );
    assert_eq!(defragmenter.counters().overlaps, 2);
}

/// Verifies: REQ-IDS-17. Technique: partition. Oracle: specification.
#[test]
fn a_fragment_s_shape_is_said_unaligned_tiny_or_too_large() {
    let mut defragmenter = defragmenter();
    let said = |piece: Piece, defragmenter: &mut Defragmenter| {
        piece
            .lay(defragmenter, Policy::Bsd, Moment(0))
            .1
            .iter()
            .collect::<Vec<_>>()
    };
    assert_eq!(
        said(Piece::v4(64, true, &[0; 12]), &mut defragmenter),
        [DecodeEvent::FragmentNotAligned]
    );
    assert_eq!(
        said(Piece::v6(64, true, &[0; 12]), &mut defragmenter),
        [DecodeEvent::Ipv6FragmentInvalidLength]
    );
    // A first fragment of UDP that does not hold its eight bytes of header,
    // and one of TCP at the eighth byte, over its flags (RFC 1858).
    assert_eq!(
        said(Piece::v4(0, true, &[0; 4]), &mut defragmenter),
        [DecodeEvent::FragmentNotAligned, DecodeEvent::FragmentTiny]
    );
    let tcp = Piece {
        protocol: 6,
        identification: 8,
        ..Piece::v4(8, true, &[0; 16])
    };
    assert_eq!(
        said(tcp.clone(), &mut defragmenter),
        [DecodeEvent::FragmentTiny]
    );
    let short_tcp = Piece {
        offset: 0,
        data: vec![0; 8],
        ..tcp
    };
    assert_eq!(
        said(short_tcp, &mut defragmenter),
        [DecodeEvent::FragmentTiny]
    );
    let icmp = Piece {
        protocol: 1,
        identification: 9,
        ..Piece::v4(0, false, &[0; 8])
    };
    assert_eq!(said(icmp, &mut defragmenter), []);
    let other = Piece {
        protocol: 47,
        identification: 10,
        ..Piece::v4(0, true, &[0; 8])
    };
    assert_eq!(said(other, &mut defragmenter), []);
    // IPv4's header and data past 65,535 bytes, and IPv6's payload.
    assert_eq!(
        said(Piece::v4(65_512, false, &[0; 8]), &mut defragmenter),
        [DecodeEvent::Ipv4FragmentTooLarge]
    );
    assert_eq!(
        said(Piece::v4(65_504, false, &[0; 8]), &mut defragmenter),
        []
    );
    assert_eq!(
        said(Piece::v6(65_528, false, &[0; 8]), &mut defragmenter),
        [DecodeEvent::Ipv6FragmentTooLarge]
    );
    assert_eq!(defragmenter.counters().refused, 2);
}

/// Verifies: REQ-IDS-17. Technique: boundary. Oracle: specification.
/// The joined datagram carries its first fragment's header: one forty
/// bytes longer than its fragments' -- IPv4's of sixty bytes, IPv6's with
/// forty of extension headers -- over data that fragments carried to
/// 65,512 makes a datagram past 65,535 bytes, said by its version and
/// given up in either order, though each fragment alone fits under its own
/// header.
#[test]
fn a_datagram_too_long_under_its_first_fragment_s_header_is_said_and_given_up() {
    for (family, event) in [
        (Family::V4, DecodeEvent::Ipv4FragmentTooLarge),
        (Family::V6, DecodeEvent::Ipv6FragmentTooLarge),
    ] {
        let piece = |offset, more, data: &[u8]| Piece {
            family,
            ..Piece::v4(offset, more, data)
        };
        let first = piece(0, true, &[1; 8]);
        let mut long_header = first.header();
        if family == Family::V4 {
            // Fifteen words, as its first byte says.
            long_header[0] = 0x4f;
        }
        long_header.resize(long_header.len() + 40, 1);
        let far = piece(65_504, false, &[2; 8]);
        for first_first in [true, false] {
            let mut defragmenter = defragmenter();
            let said = if first_first {
                assert_eq!(
                    first.lay_under(&long_header, &mut defragmenter, Policy::Bsd, Moment(0)),
                    (None, Events::NONE)
                );
                far.lay(&mut defragmenter, Policy::Bsd, Moment(0)).1
            } else {
                assert_eq!(
                    far.lay(&mut defragmenter, Policy::Bsd, Moment(0)).1,
                    Events::NONE
                );
                first
                    .lay_under(&long_header, &mut defragmenter, Policy::Bsd, Moment(0))
                    .1
            };
            assert_eq!(
                said.iter().collect::<Vec<_>>(),
                [event],
                "{family:?}, first fragment first: {first_first}"
            );
            let counters = defragmenter.counters();
            assert_eq!(
                (counters.refused, counters.datagrams, counters.held_bytes),
                (1, 0, 0),
                "{family:?}"
            );
        }
    }
}

/// Verifies: REQ-IDS-17. Technique: scenario. Oracle: specification.
#[test]
fn a_second_end_and_bytes_past_the_end_are_said_and_not_laid() {
    let mut defragmenter = defragmenter();
    let end = |piece: Piece, defragmenter: &mut Defragmenter| {
        piece.lay(defragmenter, Policy::Last, Moment(0))
    };
    assert_eq!(
        end(Piece::v4(16, false, &[2; 8]), &mut defragmenter).1,
        Events::NONE
    );
    let overlapped_after = vec![
        DecodeEvent::Ipv4FragmentOverlap,
        DecodeEvent::FragmentAfterLast,
    ];
    let (joined, said) = end(Piece::v4(16, false, &[3; 16]), &mut defragmenter);
    assert_eq!(
        (joined, said.iter().collect::<Vec<_>>()),
        (None, overlapped_after.clone())
    );
    let (joined, said) = end(Piece::v4(8, true, &[4; 24]), &mut defragmenter);
    assert_eq!(
        (joined, said.iter().collect::<Vec<_>>()),
        (None, overlapped_after)
    );
    // Bytes held past where a later last fragment says the datagram ends.
    let mut other = Defragmenter::new(DefragmentLimits::default(), &ample());
    assert_eq!(
        end(Piece::v4(16, true, &[2; 16]), &mut other).1,
        Events::NONE
    );
    let (_, said) = end(Piece::v4(0, false, &[1; 16]), &mut other);
    assert_eq!(
        said.iter().collect::<Vec<_>>(),
        [DecodeEvent::FragmentAfterLast]
    );
    // The first datagram is whole, at its first end, once its first
    // fragment comes: the newest bytes of every place, by Last.
    let (joined, _) = end(Piece::v4(0, true, &[1; 8]), &mut defragmenter);
    let joined = joined.expect("whole");
    assert_eq!(joined[20..], [&[1; 8][..], &[4; 16]].concat()[..]);
}

/// Verifies: REQ-IDS-17. Technique: boundary. Oracle: specification.
#[test]
fn a_last_fragment_without_data_makes_its_datagram_whole() {
    let mut defragmenter = defragmenter();
    let whole = udp(&[5; 8]);
    assert_eq!(
        Piece::v4(0, true, &whole)
            .lay(&mut defragmenter, Policy::Bsd, Moment(0))
            .0,
        None
    );
    let joined = Piece::v4(16, false, &[])
        .lay(&mut defragmenter, Policy::Bsd, Moment(0))
        .0
        .expect("whole");
    assert_eq!(read_whole(&joined, Family::V4), whole);
    assert_eq!(defragmenter.counters().held_bytes, 0);
}

/// Verifies: REQ-IDS-17. Technique: boundary. Oracle: specification.
#[test]
fn a_datagram_waits_its_timeout_and_no_longer() {
    let limits = DefragmentLimits {
        ipv4_timeout: 60 * SECOND,
        ..DefragmentLimits::default()
    };
    let mut defragmenter = Defragmenter::new(limits, &ample());
    let first = Piece::v4(0, true, &[1; 16]);
    let last = Piece::v4(16, false, &[2; 8]);
    assert_eq!(
        first.lay(&mut defragmenter, Policy::Linux, Moment(0)).0,
        None
    );
    assert_eq!(defragmenter.expire(Moment(60 * SECOND)), 0);
    assert_eq!(defragmenter.expire(Moment(60 * SECOND + 1)), 1);
    assert_eq!(defragmenter.counters().timed_out, 1);
    assert_eq!(defragmenter.counters().datagrams, 0);
    assert_eq!(defragmenter.counters().held_bytes, 0);
    // A fragment of a datagram whose time ran out begins it again, said.
    assert_eq!(
        first.lay(&mut defragmenter, Policy::Linux, Moment(0)).0,
        None
    );
    let (joined, said) = last.lay(&mut defragmenter, Policy::Linux, Moment(61 * SECOND));
    assert_eq!(
        (joined, said.iter().collect::<Vec<_>>()),
        (None, vec![DecodeEvent::FragmentTimeout])
    );
    assert_eq!(defragmenter.counters().timed_out, 2);
    assert!(
        first
            .lay(&mut defragmenter, Policy::Linux, Moment(61 * SECOND))
            .0
            .is_some()
    );
}

/// Verifies: REQ-IDS-17. Technique: boundary. Oracle: specification.
/// The default target's waits, Linux's: an IPv4 datagram thirty seconds
/// (`net.ipv4.ipfrag_time`), an IPv6 one sixty (`net.ipv6.ip6frag_time`),
/// each given up in the order its wait ends, not the order it came.
#[test]
fn each_version_waits_the_default_target_s_time_and_the_first_to_end_goes_first() {
    let limits = DefragmentLimits::default();
    assert_eq!(
        (limits.ipv4_timeout, limits.ipv6_timeout),
        (30 * SECOND, 60 * SECOND)
    );
    assert_eq!(limits.timeout(Family::V4), 30 * SECOND);
    assert_eq!(limits.timeout(Family::V6), 60 * SECOND);
    let mut defragmenter = defragmenter();
    // IPv6's datagram comes first, IPv4's ten seconds later: IPv4's wait
    // ends first, at 40 s, IPv6's at 60 s.
    Piece::v6(0, true, &[1; 16]).lay(&mut defragmenter, Policy::Linux, Moment(0));
    Piece::v4(0, true, &[1; 16]).lay(&mut defragmenter, Policy::Linux, Moment(10 * SECOND));
    assert_eq!(defragmenter.expire(Moment(40 * SECOND)), 0);
    assert_eq!(defragmenter.expire(Moment(40 * SECOND + 1)), 1);
    assert_eq!(defragmenter.counters().datagrams, 1);
    // IPv6's still joins until its own wait ends.
    let joined = Piece::v6(16, false, &[2; 8])
        .lay(&mut defragmenter, Policy::Linux, Moment(60 * SECOND))
        .0;
    assert!(joined.is_some());
    // An IPv4 datagram resent after thirty seconds begins anew, as the
    // target begins it: the old bytes are not joined with the new.
    let (_, said) =
        Piece::v4(16, false, &[3; 8]).lay(&mut defragmenter, Policy::Linux, Moment(100 * SECOND));
    assert_eq!(said, Events::NONE);
    let (joined, said) = Piece::v4(16, false, &[4; 8]).lay(
        &mut defragmenter,
        Policy::Linux,
        Moment(130 * SECOND + 1),
    );
    assert_eq!(
        (joined, said.iter().collect::<Vec<_>>()),
        (None, vec![DecodeEvent::FragmentTimeout])
    );
}

/// Verifies: REQ-IDS-17. Technique: boundary. Oracle: specification.
/// A datagram holds the bytes that came, not its extent: one fragment of
/// eight bytes far out holds what one at the start holds.
#[test]
fn a_fragment_far_out_holds_its_own_bytes_and_not_the_places_before_it() {
    let near = held_by(&Piece::v4(8, true, &[0; 8]));
    let far = held_by(&Piece::v4(65_000, true, &[0; 8]));
    assert_eq!(far, near);
    assert!(far < 1024, "{far} bytes for eight");
    let far_v6 = held_by(&Piece::v6(65_000, true, &[0; 8]));
    assert!(far_v6 < 1024, "{far_v6} bytes for eight");
    // Fragments far apart and overlapping cost their bytes and runs too.
    let mut defragmenter = defragmenter();
    for offset in [0_u16, 8_000, 16_000, 32_000, 64_000, 32_000] {
        Piece::v4(offset, true, &[1; 64]).lay(&mut defragmenter, Policy::Linux, Moment(0));
    }
    assert!(defragmenter.counters().held_bytes < 4096);
}

/// Novak's pattern of overlapping fragments (Novak, "Target-Based
/// Fragmentation Reassembly", Sourcefire, 2005), in the order sent: each
/// fragment's number, the place of its first byte and its length, both in
/// bytes. Every byte a fragment carries is its number; every fragment but
/// the last sent says more follow, and that one ends the datagram at 192.
/// The places, lengths and order are atomos's earlier record of the
/// pattern, not yet read against the paper itself (sourcerewrite1 had no
/// way to fetch it).
const NOVAK: [(u8, u16, usize); 17] = [
    (1, 0, 24),
    (2, 32, 16),
    (3, 48, 24),
    (4, 80, 8),
    (5, 104, 16),
    (6, 120, 24),
    (7, 144, 16),
    (8, 160, 16),
    (9, 176, 8),
    (10, 8, 32),
    (11, 48, 24),
    (12, 72, 24),
    (13, 96, 24),
    (14, 128, 8),
    (15, 152, 8),
    (16, 160, 8),
    (17, 176, 16),
];

/// The policies atomos joins as Suricata 8.0.9 does, each with the word of
/// the Suricata target whose rows in the fixture it is held to.
///
/// Suricata 8.0.9 has no word `first`; its `hpux11` target (`hpux11`,
/// `macos` and `old-solaris` join alike) keeps the bytes that came first
/// everywhere, which is first's definition, so First is held to that row.
///
/// Last is not here: Suricata has no target that keeps the newer bytes
/// everywhere, so Last is held to its definition on the same pattern
/// (`last_joins_novak_s_pattern_as_its_definition_says_in_both_versions`).
/// bsd-right is not here either: Suricata 8.0.9's `bsd-right`
/// row differs from atomos's rule (the newer winning where it ends after
/// the original) at units 6 to 8, 10, 16, 19 and 20, a finding of
/// sourcerewrite1 reported to the coordinator. Until it is ruled, it is
/// held to atomos's definition, as Last is besides, by
/// `each_policy_joins_each_overlap_shape_as_its_definition_says_in_both_versions`
/// above and by `tests/defragment.rs`'s
/// `any_cut_of_any_datagram_is_joined_as_its_policy_s_definition_joins_it`.
/// Linux's own rules are held to the kernel itself by the `linux_` tests
/// (REQ-IDS-22), not to Suricata.
const AS_SURICATA: [(Policy, &str); 4] = [
    (Policy::Bsd, "bsd"),
    (Policy::Windows, "windows"),
    (Policy::Solaris, "solaris"),
    (Policy::First, "hpux11"),
];

/// What Suricata 8.0.9 did with Novak's pattern, as
/// `tests/fixtures/novak/suricata-8.0.9.txt` records it.
#[derive(Debug, Default)]
struct SuricataRun {
    /// The fragments it was sent, in their order: number, place, length and
    /// whether more follow.
    sent: Vec<(u8, u16, usize, bool)>,
    /// For a policy's word and a version, the number of the fragment whose
    /// bytes each eight bytes of the joined payload hold.
    joined: BTreeMap<(String, Family), Vec<u8>>,
    /// For a policy's word and a version, whether it said an overlap.
    overlapped: BTreeMap<(String, Family), bool>,
}

/// One line of the fixture that is no comment.
enum Line {
    Fragment(u8, u16, usize, bool),
    Joined(String, Family, Vec<u8>),
    Overlap(String, Family, bool),
}

/// The value `word` names among `names`, if it names one.
fn named<T: Copy>(word: &str, names: &[(&str, T)]) -> Option<T> {
    names
        .iter()
        .find(|(name, _)| *name == word)
        .map(|(_, value)| *value)
}

impl Line {
    /// The line `text` is, or `None` where it is none of the three.
    fn read(text: &str) -> Option<Self> {
        let words: Vec<&str> = text.split_ascii_whitespace().collect();
        let family = |word: &str| named(word, &[("ipv4", Family::V4), ("ipv6", Family::V6)]);
        match *words.as_slice() {
            ["fragment", number, offset, length, more] => Some(Self::Fragment(
                number.parse().ok()?,
                offset.parse().ok()?,
                length.parse().ok()?,
                named(more, &[("1", true), ("0", false)])?,
            )),
            ["joined", word, version, ref units @ ..] if !units.is_empty() => Some(Self::Joined(
                word.to_owned(),
                family(version)?,
                units
                    .iter()
                    .map(|unit| unit.parse().ok())
                    .collect::<Option<_>>()?,
            )),
            ["overlap", word, version, said] => Some(Self::Overlap(
                word.to_owned(),
                family(version)?,
                named(said, &[("yes", true), ("no", false)])?,
            )),
            _ => None,
        }
    }
}

impl SuricataRun {
    /// The run `text` records, its lines of `#` comments and blank lines
    /// passed over. A line of no record, or a second row of one policy's
    /// word and version, fails the test, naming its line.
    fn read(text: &str) -> Self {
        let mut run = Self::default();
        for (index, text) in text.lines().enumerate() {
            let place = index + 1;
            if text.trim().is_empty() || text.starts_with('#') {
                continue;
            }
            let line = Line::read(text)
                .unwrap_or_else(|| panic!("line {place} of the fixture is malformed: {text:?}"));
            let new = match line {
                Line::Fragment(number, offset, length, more) => {
                    run.sent.push((number, offset, length, more));
                    true
                }
                Line::Joined(word, family, units) => {
                    run.joined.insert((word, family), units).is_none()
                }
                Line::Overlap(word, family, said) => {
                    run.overlapped.insert((word, family), said).is_none()
                }
            };
            assert!(
                new,
                "line {place} of the fixture repeats a row of its word and version"
            );
        }
        run
    }
}

/// Verifies: REQ-IDS-17. Technique: decision-table. Oracle: reference
/// implementation (Suricata 8.0.9 run on the pattern, its joined payloads
/// kept in tests/fixtures/novak/suricata-8.0.9.txt).
/// Each policy of [`AS_SURICATA`] joins Novak's seventeen fragments, in
/// both versions, into the payload its Suricata target joined, whole at the
/// last fragment sent, and says an overlap where Suricata did.
#[test]
fn each_policy_joins_novak_s_pattern_as_suricata_joins_it_in_both_versions() {
    let run = SuricataRun::read(include_str!(
        "../../tests/fixtures/novak/suricata-8.0.9.txt"
    ));
    let pattern: Vec<(u8, u16, usize, bool)> = NOVAK
        .into_iter()
        .enumerate()
        .map(|(index, (number, offset, length))| (number, offset, length, index + 1 < NOVAK.len()))
        .collect();
    assert_eq!(run.sent, pattern, "the fixture's fragments are Novak's");
    for (policy, word) in AS_SURICATA {
        for family in [Family::V4, Family::V6] {
            let row = (word.to_owned(), family);
            let units = run
                .joined
                .get(&row)
                .unwrap_or_else(|| panic!("the fixture holds no joined row of {word} {family:?}"));
            let overlapped =
                run.overlapped.get(&row).copied().unwrap_or_else(|| {
                    panic!("the fixture holds no overlap row of {word} {family:?}")
                });
            joins_novak_s_pattern(policy, word, family, units, overlapped);
        }
    }
}

/// Novak's pattern laid in its order by `policy` for `family`: nothing is
/// joined before its last fragment, that one joins the payload whose eight
/// bytes each hold the fragment `units` names in turn, an overlap is said
/// where `overlapped`, and nothing is held after. `word` names the oracle
/// whose row it is: a Suricata target's word, or the policy's definition.
#[track_caller]
fn joins_novak_s_pattern(
    policy: Policy,
    word: &str,
    family: Family,
    units: &[u8],
    overlapped: bool,
) {
    let mut defragmenter = defragmenter();
    let mut said = Events::NONE;
    let mut whole = None;
    for (index, (number, offset, length)) in NOVAK.into_iter().enumerate() {
        let last = index + 1 == NOVAK.len();
        let (joined, events) = of(family, offset, !last, &vec![number; length]).lay(
            &mut defragmenter,
            policy,
            Moment(0),
        );
        assert_eq!(
            joined.is_some(),
            last,
            "{policy} as {word}, {family:?}: fragment {number}"
        );
        said = said.union(events);
        whole = whole.or(joined);
    }
    assert_eq!(
        said.contains(overlap(family)),
        overlapped,
        "{policy} as {word}, {family:?}: overlap said"
    );
    let expected: Vec<u8> = units.iter().flat_map(|unit| [*unit; 8]).collect();
    let header = if family == Family::V4 { 20 } else { 40 };
    assert_eq!(
        whole.expect("whole")[header..],
        expected[..],
        "{policy} as {word}, {family:?}: joins {units:?}"
    );
    assert_eq!(
        defragmenter.counters().held_bytes,
        0,
        "{policy} as {word}, {family:?}: bytes held after"
    );
}

/// Verifies: REQ-IDS-17. Technique: decision-table. Oracle: specification
/// (last's definition: the newer bytes win wherever two fragments hold a
/// place). Suricata 8.0.9 has no target that keeps the newer bytes
/// everywhere, so Last joins Novak's pattern, in both versions, into what
/// its definition makes of it: each eight bytes those of the fragment sent
/// last of the ones that hold them.
#[test]
fn last_joins_novak_s_pattern_as_its_definition_says_in_both_versions() {
    let units: Vec<u8> = (0..192_usize / 8)
        .map(|unit| {
            let place = unit * 8;
            NOVAK
                .iter()
                .rev()
                .find(|(_, offset, length)| {
                    let first = usize::from(*offset);
                    first <= place && place < first + length
                })
                .map(|(number, _, _)| *number)
                .expect("the pattern holds every place of its datagram")
        })
        .collect();
    for family in [Family::V4, Family::V6] {
        joins_novak_s_pattern(Policy::Last, "its definition", family, &units, true);
    }
}

/// Verifies: REQ-IDS-17. Technique: partition. Oracle: specification.
/// RFC 7112: an IPv6 first fragment holds the whole chain of extension
/// headers and the transport's header; one whose destination options
/// leave the TCP header to the second fragment is tiny.
#[test]
fn an_ipv6_first_fragment_that_leaves_its_transport_header_past_its_chain_is_tiny() {
    let options = [6, 0, 1, 4, 0, 0, 0, 0];
    let said = |data: Vec<u8>, identification| {
        let piece = Piece {
            protocol: 60,
            identification,
            ..Piece::v6(0, true, &data)
        };
        let mut defragmenter = defragmenter();
        piece
            .lay(&mut defragmenter, Policy::Linux, Moment(0))
            .1
            .iter()
            .collect::<Vec<_>>()
    };
    // Destination options and twelve bytes of TCP's twenty.
    assert_eq!(
        said([&options[..], &[0; 8]].concat(), 1),
        [DecodeEvent::FragmentTiny]
    );
    // Its whole header: not tiny.
    assert_eq!(said([&options[..], &[0; 24]].concat(), 2), []);
    // The chain itself cut: tiny.
    assert_eq!(
        said(vec![6, 1, 0, 0, 0, 0, 0, 0], 3),
        [DecodeEvent::FragmentTiny]
    );
}

/// The bytes one datagram of `piece` holds once it is laid.
fn held_by(piece: &Piece) -> u64 {
    let mut probe = defragmenter();
    piece.lay(&mut probe, Policy::Linux, Moment(0));
    probe.counters().held_bytes
}

/// A fragment of datagram `identification`, 400 bytes.
fn large(identification: u32) -> Piece {
    Piece {
        identification,
        ..Piece::v4(0, true, &[7; 400])
    }
}

/// Verifies: REQ-IDS-17. Technique: boundary. Oracle: specification.
#[test]
fn a_full_bound_gives_up_the_datagrams_past_their_time_then_the_oldest_and_says_so() {
    let one = held_by(&large(1));
    let limits = DefragmentLimits {
        memory: 2 * one + one / 2,
        ipv4_timeout: 10 * SECOND,
        ..DefragmentLimits::default()
    };
    let mut defragmenter = Defragmenter::new(limits, &ample());
    assert_eq!(
        large(1).lay(&mut defragmenter, Policy::Linux, Moment(0)).1,
        Events::NONE
    );
    assert_eq!(
        large(2)
            .lay(&mut defragmenter, Policy::Linux, Moment(SECOND))
            .1,
        Events::NONE
    );
    let (_, said) = large(3).lay(&mut defragmenter, Policy::Linux, Moment(2 * SECOND));
    assert_eq!(
        said.iter().collect::<Vec<_>>(),
        [DecodeEvent::FragmentTimeout]
    );
    let counters = defragmenter.counters();
    assert_eq!((counters.given_up_for_memory, counters.datagrams), (1, 2));
    assert!(counters.held_bytes <= limits.memory);
    // Datagram 2's time has run out at 12 s: it goes first, said by the
    // fragment that needed its room and counted as timed out.
    let (_, said) = large(4).lay(&mut defragmenter, Policy::Linux, Moment(12 * SECOND));
    assert_eq!(
        said.iter().collect::<Vec<_>>(),
        [DecodeEvent::FragmentTimeout]
    );
    let counters = defragmenter.counters();
    assert_eq!((counters.timed_out, counters.given_up_for_memory), (1, 1));
    assert_eq!(counters.datagrams, 2);
}

/// Verifies: REQ-IDS-17. Technique: boundary. Oracle: specification.
#[test]
fn a_fragment_that_finds_no_room_even_alone_gives_up_its_own_datagram() {
    // Room for a datagram's own cost, not for the bytes of its fragment.
    let small = held_by(&Piece::v4(0, true, &[1; 8]));
    let limits = DefragmentLimits {
        memory: small,
        ..DefragmentLimits::default()
    };
    // Linux's own rules and every other policy's alike.
    for policy in [Policy::Linux, Policy::First] {
        let mut defragmenter = Defragmenter::new(limits, &ample());
        let (joined, said) = large(1).lay(&mut defragmenter, policy, Moment(0));
        assert_eq!(
            (joined, said.iter().collect::<Vec<_>>()),
            (None, vec![DecodeEvent::FragmentTimeout]),
            "{policy:?}"
        );
        assert_eq!(defragmenter.counters().given_up_for_memory, 1);
        assert_eq!(defragmenter.counters().held_bytes, 0);
    }
    // An account above that refuses even a datagram's own cost.
    let poor = Budget::new(Limits {
        bytes: 16,
        work: u64::MAX,
    });
    let mut refused = Defragmenter::new(DefragmentLimits::default(), &poor);
    let (joined, said) = large(1).lay(&mut refused, Policy::Linux, Moment(0));
    assert_eq!(
        (joined, said.iter().collect::<Vec<_>>()),
        (None, vec![DecodeEvent::FragmentTimeout])
    );
    assert_eq!(refused.counters().datagrams, 0);
    assert_eq!(poor.drawn(atomos_budget::Resource::Bytes), 0);
}

/// Verifies: REQ-IDS-17. Technique: boundary. Oracle: specification.
#[test]
fn a_datagram_of_more_fragments_than_allowed_is_given_up_as_refused() {
    let limits = DefragmentLimits {
        most_fragments: 2,
        ..DefragmentLimits::default()
    };
    // Linux's own rules and every other policy's alike.
    for policy in [Policy::Linux, Policy::First] {
        let mut defragmenter = Defragmenter::new(limits, &ample());
        for offset in [0, 8] {
            assert_eq!(
                Piece::v4(offset, true, &[1; 8])
                    .lay(&mut defragmenter, policy, Moment(0))
                    .0,
                None
            );
        }
        assert_eq!(
            Piece::v4(16, false, &[1; 8])
                .lay(&mut defragmenter, policy, Moment(0))
                .0,
            None
        );
        let counters = defragmenter.counters();
        assert_eq!(
            (counters.refused, counters.datagrams, counters.held_bytes),
            (1, 0, 0),
            "{policy:?}"
        );
    }
    // A defragmenter of no fragment at all refuses every one.
    let mut none = Defragmenter::new(
        DefragmentLimits {
            most_fragments: 0,
            ..DefragmentLimits::default()
        },
        &ample(),
    );
    Piece::v4(0, true, &[1; 8]).lay(&mut none, Policy::Linux, Moment(0));
    assert_eq!(none.counters().refused, 1);
}

/// Verifies: REQ-IDS-17. Technique: partition. Oracle: specification.
#[test]
fn a_packet_that_is_no_fragment_is_passed_over() {
    let header = Piece::v4(0, false, &[]).header();
    let ip = Ip {
        family: Family::V4,
        source: IpAddr::V4(Ipv4Addr::LOCALHOST),
        destination: IpAddr::V4(Ipv4Addr::LOCALHOST),
        protocol: 17,
        hop_limit: 1,
        header: &header,
        payload: &[],
        fragment: None,
    };
    let mut events = Events::NONE;
    let mut defragmenter = defragmenter();
    assert_eq!(
        defragmenter.insert(NetworkId(0), &ip, Policy::Linux, Moment(0), &mut events),
        None
    );
    assert_eq!(defragmenter.counters(), DefragmentCounters::default());
    assert_eq!(DefragmentLimits::default().most_fragments, 256);
}

/// Verifies: REQ-IDS-17. Technique: partition. Oracle: specification.
#[test]
fn datagrams_of_other_networks_addresses_or_identifications_are_apart() {
    let mut defragmenter = defragmenter();
    let first = Piece::v4(0, true, &udp(&[1; 8]));
    let header = first.header();
    let ip = || Ip {
        family: Family::V4,
        source: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        destination: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        protocol: 17,
        hop_limit: 64,
        header: &header,
        payload: &first.data,
        fragment: Some(Fragment {
            identification: 7,
            offset: 0,
            more: true,
            protocol: 17,
            protocol_at: 9,
        }),
    };
    let mut events = Events::NONE;
    for network in [0, 1] {
        assert_eq!(
            defragmenter.insert(
                NetworkId(network),
                &ip(),
                Policy::Linux,
                Moment(0),
                &mut events
            ),
            None
        );
    }
    let other = Piece {
        identification: 8,
        ..first.clone()
    };
    other.lay(&mut defragmenter, Policy::Linux, Moment(0));
    assert_eq!(defragmenter.counters().datagrams, 3);
    assert_eq!(events, Events::NONE);
}

/// Verifies: REQ-IDS-17. Technique: partition. Oracle: specification.
/// IPv6 joins by its addresses and identification alone (RFC 8200
/// section 4.5): fragments after the first that name another protocol
/// join its datagram, the protocol the first fragment's. IPv4 keys by
/// the protocol too (RFC 791), so there the same fragments stay apart.
#[test]
fn ipv6_joins_fragments_of_any_protocol_by_the_first_s_and_ipv4_keeps_them_apart() {
    let whole = udp(&(0..24).collect::<Vec<u8>>());
    for family in [Family::V6, Family::V4] {
        let make = |offset: usize, more, protocol| {
            let end = if more { offset + 16 } else { whole.len() };
            let offset = u16::try_from(offset).expect("small");
            let piece = match family {
                Family::V4 => Piece::v4(offset, more, &whole[offset.into()..end]),
                Family::V6 => Piece::v6(offset, more, &whole[offset.into()..end]),
            };
            Piece { protocol, ..piece }
        };
        let mut defragmenter = defragmenter();
        let (first, _) = make(0, true, 17).lay(&mut defragmenter, Policy::Linux, Moment(0));
        let (last, _) = make(16, false, 6).lay(&mut defragmenter, Policy::Linux, Moment(0));
        assert_eq!(first, None);
        match family {
            Family::V6 => {
                let joined = last.expect("joined");
                assert_eq!(joined[6], 17, "the first fragment's protocol");
                assert_eq!(read_whole(&joined, family), whole);
            }
            Family::V4 => {
                assert_eq!(last, None);
                assert_eq!(defragmenter.counters().datagrams, 2);
            }
        }
    }
}

/// `piece` laid on `defragmenter` by Linux's rules at `now`: what it gave
/// out and the events it said, in their order.
fn as_linux(
    piece: &Piece,
    defragmenter: &mut Defragmenter,
    now: Moment,
) -> (Option<Vec<u8>>, Vec<DecodeEvent>) {
    let (joined, said) = piece.lay(defragmenter, Policy::Linux, now);
    (joined, said.iter().collect())
}

/// A piece of `family`'s datagram 7 of UDP.
fn of(family: Family, offset: u16, more: bool, data: &[u8]) -> Piece {
    match family {
        Family::V4 => Piece::v4(offset, more, data),
        Family::V6 => Piece::v6(offset, more, data),
    }
}

/// The overlap event of `family`.
const fn overlap(family: Family) -> DecodeEvent {
    match family {
        Family::V4 => DecodeEvent::Ipv4FragmentOverlap,
        Family::V6 => DecodeEvent::Ipv6FragmentOverlap,
    }
}

/// Verifies: REQ-IDS-17. Technique: decision-table. Oracle: reference
/// implementation (Linux 7.3.10's `inet_frag_queue_insert`).
/// Against an original of the places 16 to 40, a newer fragment of each
/// shape of [`SHAPES`], its places multiples of eight as Linux lays them:
/// within the original's run it is ignored and the original's bytes stay;
/// over it otherwise the datagram is discarded whole, said, and a resent
/// datagram joins anew. In both versions.
#[test]
fn linux_discards_a_datagram_at_an_overlap_and_ignores_a_fragment_within_one_run() {
    // Before, at or inside the original; before its end, at it or after.
    let shapes: [((u16, u16), bool); 8] = [
        ((8, 24), false),
        ((8, 40), false),
        ((8, 48), false),
        ((16, 24), true),
        ((16, 40), true),
        ((16, 48), false),
        ((24, 32), true),
        ((24, 48), false),
    ];
    for family in [Family::V4, Family::V6] {
        for ((first, past), within) in shapes {
            let make = |offset: u16, past: u16, byte: u8| {
                of(
                    family,
                    offset,
                    past != 56,
                    &vec![byte; usize::from(past - offset)],
                )
            };
            let mut defragmenter = defragmenter();
            assert_eq!(
                as_linux(&make(16, 40, b'o'), &mut defragmenter, Moment(0)),
                (None, vec![])
            );
            let (joined, said) = as_linux(&make(first, past, b'n'), &mut defragmenter, Moment(0));
            assert_eq!(joined, None);
            let counters = defragmenter.counters();
            if within {
                assert_eq!(said, [overlap(family)], "{family:?} {first}..{past}");
                assert_eq!((counters.duplicates, counters.discarded), (1, 0));
                // The rest joins it, the original's bytes kept.
                as_linux(&make(0, 16, b'f'), &mut defragmenter, Moment(0));
                let (joined, _) = as_linux(&make(40, 56, b'f'), &mut defragmenter, Moment(0));
                let joined = joined.expect("whole");
                let header = if family == Family::V4 { 20 } else { 40 };
                assert_eq!(&joined[header + 16..header + 40], &[b'o'; 24]);
            } else {
                assert_eq!(
                    said,
                    [overlap(family), DecodeEvent::FragmentDiscarded],
                    "{family:?} {first}..{past}"
                );
                assert_eq!(
                    (
                        counters.discarded,
                        counters.datagrams,
                        counters.held_bytes,
                        counters.overlaps
                    ),
                    (1, 0, 0, 1)
                );
                // A fragment after the discard begins the datagram anew.
                for (offset, past) in [(0, 16), (16, 40)] {
                    assert_eq!(
                        as_linux(&make(offset, past, b'f'), &mut defragmenter, Moment(0)).0,
                        None
                    );
                }
                assert!(
                    as_linux(&make(40, 56, b'f'), &mut defragmenter, Moment(0))
                        .0
                        .is_some()
                );
            }
        }
    }
}

/// Verifies: REQ-IDS-17. Technique: scenario. Oracle: reference
/// implementation (Linux 7.3.10's `inet_frag_queue_insert`).
/// A run is the fragments that came one after the other at the far end:
/// an exact duplicate is ignored whatever came between, a fragment with
/// other bytes within one run is ignored and the first bytes stay, and one
/// over two runs -- places two fragments hold that came apart -- discards
/// its datagram though every place it lays is held.
#[test]
fn linux_s_runs_are_the_fragments_that_came_one_after_the_other() {
    for family in [Family::V4, Family::V6] {
        // 0..16 then 16..32: one run. 8..24 within it is ignored.
        let mut defragmenter = defragmenter();
        as_linux(&of(family, 0, true, &[1; 16]), &mut defragmenter, Moment(0));
        as_linux(
            &of(family, 16, true, &[2; 16]),
            &mut defragmenter,
            Moment(0),
        );
        let (_, said) = as_linux(&of(family, 8, true, &[3; 16]), &mut defragmenter, Moment(0));
        assert_eq!(said, [overlap(family)]);
        let (_, said) = as_linux(&of(family, 0, true, &[1; 16]), &mut defragmenter, Moment(0));
        assert_eq!(said, [overlap(family), DecodeEvent::FragmentOverlapSame]);
        let (joined, said) = as_linux(
            &of(family, 32, false, &[4; 8]),
            &mut defragmenter,
            Moment(0),
        );
        assert_eq!(said, []);
        let header = if family == Family::V4 { 20 } else { 40 };
        assert_eq!(
            joined.expect("whole")[header..],
            [&[1; 16][..], &[2; 16], &[4; 8]].concat()[..]
        );
        assert_eq!(defragmenter.counters().duplicates, 2);
        // 16..32 then 0..16: two runs, the second before the first. 8..24
        // lies over both and discards the datagram.
        let mut defragmenter = self::defragmenter();
        as_linux(
            &of(family, 16, true, &[2; 16]),
            &mut defragmenter,
            Moment(0),
        );
        as_linux(&of(family, 0, true, &[1; 16]), &mut defragmenter, Moment(0));
        let (_, said) = as_linux(&of(family, 8, true, &[1; 16]), &mut defragmenter, Moment(0));
        assert_eq!(
            said,
            [
                overlap(family),
                DecodeEvent::FragmentOverlapSame,
                DecodeEvent::FragmentDiscarded
            ]
        );
        assert_eq!(defragmenter.counters().discarded, 1);
    }
}

/// Verifies: REQ-IDS-17. Technique: partition. Oracle: reference
/// implementation (Linux 7.3.10's `ip_frag_queue` and `ip6_frag_queue`).
/// The ends: a second last fragment of another end, a last one short of
/// bytes held, a fragment past the end said, and a fragment of no byte
/// each discard the datagram; a second last fragment of the same end is a
/// duplicate.
#[test]
fn linux_discards_a_datagram_whose_ends_disagree_or_whose_fragment_holds_nothing() {
    for family in [Family::V4, Family::V6] {
        let discarded_by = |earlier: &[Piece], piece: Piece| {
            let mut defragmenter = defragmenter();
            for laid in earlier {
                assert_eq!(as_linux(laid, &mut defragmenter, Moment(0)).0, None);
            }
            let said = as_linux(&piece, &mut defragmenter, Moment(0)).1;
            (said, defragmenter.counters().discarded)
        };
        let after = vec![
            DecodeEvent::FragmentAfterLast,
            DecodeEvent::FragmentDiscarded,
        ];
        let last = of(family, 16, false, &[2; 16]);
        assert_eq!(
            discarded_by(std::slice::from_ref(&last), of(family, 16, false, &[2; 8])),
            (after.clone(), 1)
        );
        assert_eq!(
            discarded_by(std::slice::from_ref(&last), of(family, 32, true, &[3; 8])),
            (after.clone(), 1)
        );
        assert_eq!(
            discarded_by(
                &[of(family, 16, true, &[2; 16])],
                of(family, 0, false, &[1; 8])
            ),
            (after, 1)
        );
        assert_eq!(
            discarded_by(std::slice::from_ref(&last), last.clone()),
            (vec![overlap(family), DecodeEvent::FragmentOverlapSame], 0)
        );
        assert_eq!(
            discarded_by(&[of(family, 0, true, &[1; 16])], of(family, 16, false, &[])),
            (vec![DecodeEvent::FragmentDiscarded], 1)
        );
    }
}

/// Verifies: REQ-IDS-17. Technique: boundary. Oracle: reference
/// implementation (Linux 7.3.10's `ip_frag_queue` and `ip6_frag_queue`).
/// A fragment that is not the last and not a multiple of eight bytes:
/// IPv4's is cut to one, and a first fragment of four bytes cut to none
/// discards its datagram; IPv6's discards it; and an IPv6 fragment past
/// 65,535 bytes discards it.
#[test]
fn linux_cuts_an_unaligned_ipv4_fragment_and_discards_an_unaligned_ipv6_one() {
    let mut defragmenter = defragmenter();
    let (_, said) = as_linux(&Piece::v4(0, true, &[1; 20]), &mut defragmenter, Moment(0));
    assert_eq!(said, [DecodeEvent::FragmentNotAligned]);
    let (joined, _) = as_linux(&Piece::v4(16, false, &[2; 8]), &mut defragmenter, Moment(0));
    assert_eq!(
        joined.expect("whole")[20..],
        [&[1; 16][..], &[2; 8]].concat()[..]
    );
    let (_, said) = as_linux(&Piece::v4(0, true, &[0; 4]), &mut defragmenter, Moment(0));
    assert_eq!(
        said,
        [
            DecodeEvent::FragmentNotAligned,
            DecodeEvent::FragmentTiny,
            DecodeEvent::FragmentDiscarded
        ]
    );
    let (_, said) = as_linux(&Piece::v6(0, true, &[1; 20]), &mut defragmenter, Moment(0));
    assert_eq!(
        said,
        [
            DecodeEvent::Ipv6FragmentInvalidLength,
            DecodeEvent::FragmentDiscarded
        ]
    );
    let (_, said) = as_linux(
        &Piece::v6(65_528, false, &[0; 16]),
        &mut defragmenter,
        Moment(0),
    );
    assert_eq!(
        said,
        [
            DecodeEvent::Ipv6FragmentTooLarge,
            DecodeEvent::FragmentDiscarded
        ]
    );
    assert_eq!(defragmenter.counters().discarded, 3);
}

/// Verifies: REQ-IDS-17. Technique: boundary. Oracle: reference
/// implementation (Linux 7.3.10's `ip_frag_reasm` and `ip6_frag_reasm`).
/// Linux takes every fragment of a datagram too long under its first
/// fragment's header, and discards it once whole; and one whose
/// fragments' ECN marks mix "not ECN-capable" with another, where marks
/// of ECN-capable fragments and congestion join.
#[test]
fn linux_discards_a_whole_datagram_too_long_or_of_mixed_ecn_marks() {
    for (family, event) in [
        (Family::V4, DecodeEvent::Ipv4FragmentTooLarge),
        (Family::V6, DecodeEvent::Ipv6FragmentTooLarge),
    ] {
        let first = of(family, 0, true, &[1; 8]);
        let mut long_header = first.header();
        if family == Family::V4 {
            long_header[0] = 0x4f;
        }
        long_header.resize(long_header.len() + 40, 1);
        let mut defragmenter = defragmenter();
        assert_eq!(
            first.lay_under(&long_header, &mut defragmenter, Policy::Linux, Moment(0)),
            (None, Events::NONE)
        );
        for offset in (8..65_504).step_by(8_192) {
            let length = (65_504 - offset).min(8_192);
            let piece = of(family, offset, true, &vec![2; usize::from(length)]);
            assert_eq!(
                as_linux(&piece, &mut defragmenter, Moment(0)),
                (None, vec![])
            );
        }
        let (joined, said) = as_linux(
            &of(family, 65_504, false, &[3; 8]),
            &mut defragmenter,
            Moment(0),
        );
        assert_eq!(joined, None);
        assert_eq!(said, [event, DecodeEvent::FragmentDiscarded], "{family:?}");
        let counters = defragmenter.counters();
        assert_eq!((counters.discarded, counters.held_bytes), (1, 0));
    }
    // ECN in IPv4's second byte, IPv6's traffic class.
    for family in [Family::V4, Family::V6] {
        let marked = |piece: &Piece, ecn: u8| {
            let mut header = piece.header();
            match family {
                Family::V4 => header[1] = ecn,
                Family::V6 => header[1] = ecn << 4,
            }
            header
        };
        for (marks, joins) in [
            ([0, 0], true),
            ([2, 3], true),
            ([1, 2], true),
            ([0, 3], false),
            ([0, 2], false),
        ] {
            let mut defragmenter = defragmenter();
            let whole = udp(&[5; 8]);
            let first = of(family, 0, true, &whole[..8]);
            let last = of(family, 8, false, &whole[8..]);
            first.lay_under(
                &marked(&first, marks[0]),
                &mut defragmenter,
                Policy::Linux,
                Moment(0),
            );
            let (joined, said) = last.lay_under(
                &marked(&last, marks[1]),
                &mut defragmenter,
                Policy::Linux,
                Moment(0),
            );
            assert_eq!(joined.is_some(), joins, "{family:?} {marks:?}");
            let discarded: Events = [DecodeEvent::FragmentDiscarded].into_iter().collect();
            assert_eq!(said == discarded, !joins, "{family:?} {marks:?}");
        }
    }
}

/// No record of discards unsaid.
const NOTHING_UNSAID: [UnsaidDiscards; 0] = [];

/// A datagram of `source` on `network` discarded by Linux's rules at
/// `now` -- its last fragment holds no byte --: whether that was said.
fn discard(defragmenter: &mut Defragmenter, network: u16, source: u8, now: Moment) -> bool {
    let first = Piece::v4(0, true, &[1; 16]);
    let header = first.header();
    let mut said = Events::NONE;
    for (offset, more, payload) in [(0, true, &[1_u8; 16][..]), (16, false, &[][..])] {
        let ip = Ip {
            family: Family::V4,
            source: IpAddr::V4(Ipv4Addr::new(198, 51, 100, source)),
            destination: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            protocol: 17,
            hop_limit: 64,
            header: &header,
            payload,
            fragment: Some(Fragment {
                identification: 7,
                offset,
                more,
                protocol: 17,
                protocol_at: 9,
            }),
        };
        defragmenter.insert(NetworkId(network), &ip, Policy::Linux, now, &mut said);
    }
    said.contains(DecodeEvent::FragmentDiscarded)
}

/// Verifies: REQ-IDS-17. Technique: boundary. Oracle: specification.
/// A source's discards are said at most [`DefragmentLimits::discards_said`]
/// a second, the rest counted; a source past the kept ones is counted
/// while every one kept discarded in this second, and said once one kept
/// has not.
#[test]
fn a_source_s_discards_are_said_within_its_bound_and_every_one_counted() {
    let limits = DefragmentLimits {
        discards_said: 2,
        discarding_sources: 1,
        ..DefragmentLimits::default()
    };
    let mut defragmenter = Defragmenter::new(limits, &ample());
    let said: Vec<bool> = (0..3)
        .map(|_| discard(&mut defragmenter, 0, 1, Moment(0)))
        .collect();
    assert_eq!(said, [true, true, false]);
    assert!(!discard(&mut defragmenter, 0, 2, Moment(0)));
    assert!(discard(&mut defragmenter, 0, 2, Moment(SECOND)));
    assert!(!discard(&mut defragmenter, 0, 1, Moment(SECOND)));
    let counters = defragmenter.counters();
    assert_eq!((counters.discarded, counters.discards_unsaid), (6, 3));
}

/// Verifies: REQ-IDS-22. Technique: partition. Oracle: specification.
/// Each network watched keeps its sources in a room of its own, an equal
/// share of the sources kept, and the networks not watched share one
/// more: one network's room full, another network's source is said all
/// the same, and what went unsaid is said once for each room, with its
/// count; a defragmenter that said nothing unsaid says nothing.
#[test]
fn each_network_keeps_its_sources_in_a_share_of_its_own() {
    let limits = DefragmentLimits {
        discarding_sources: 4,
        ..DefragmentLimits::default()
    };
    let mut defragmenter = Defragmenter::new(limits, &ample()).watching(2);
    assert_eq!(defragmenter.unsaid_discards(Moment(0)), NOTHING_UNSAID);
    let said: Vec<bool> = [(0, 1), (0, 2), (0, 3), (1, 1), (7, 1), (7, 2), (9, 3)]
        .into_iter()
        .map(|(network, source)| discard(&mut defragmenter, network, source, Moment(0)))
        .collect();
    assert_eq!(said, [true, true, false, true, true, true, false]);
    assert_eq!(
        defragmenter.unsaid_discards(Moment(0)),
        [
            UnsaidDiscards {
                network: NetworkId(0),
                discards: 1,
            },
            UnsaidDiscards {
                network: NetworkId(2),
                discards: 1,
            },
        ]
    );
    assert_eq!(defragmenter.unsaid_discards(Moment(SECOND)), NOTHING_UNSAID);
    assert_eq!(defragmenter.counters().discards_unsaid, 2);
    // The rooms together keep no more sources than one room of every
    // network did, and one share more.
    let kept: usize = defragmenter
        .rooms
        .iter()
        .map(|room| room.sources.len())
        .sum();
    assert_eq!((defragmenter.rooms.len(), kept), (3, 5));
    // One network watched, or none, keeps the whole room.
    for networks in [0, 1] {
        let defragmenter = Defragmenter::new(limits, &ample()).watching(networks);
        assert_eq!((defragmenter.rooms.len(), defragmenter.share), (2, 4));
    }
}

/// Verifies: REQ-IDS-22. Technique: partition. Oracle: specification
/// (held to the kernel itself in `tests/kernel.rs`).
/// A packet that crossed a fragment header past another is refused as
/// Linux refuses it: its datagram discarded, said and counted, nothing
/// laid; a fragment among them counted as handed, a whole datagram behind
/// an atomic fragment header not.
#[test]
fn a_fragment_header_past_another_is_refused_as_linux_refuses_it() {
    let piece = Piece::v6(16, false, &[9; 8]);
    let header = piece.header();
    let ip = Ip {
        family: Family::V6,
        source: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        destination: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
        protocol: 17,
        hop_limit: 64,
        header: &header,
        payload: &piece.data,
        fragment: Some(Fragment {
            identification: 7,
            offset: 16,
            more: false,
            protocol: 17,
            protocol_at: 6,
        }),
    };
    let mut defragmenter = defragmenter();
    for (packet, fragments) in [
        (ip, 1),
        (
            Ip {
                fragment: None,
                ..ip
            },
            1,
        ),
    ] {
        let mut said = Events::NONE;
        defragmenter.refuse_as_linux(NetworkId(0), &packet, Moment(0), &mut said);
        assert_eq!(
            said.iter().collect::<Vec<_>>(),
            [DecodeEvent::FragmentDiscarded]
        );
        assert_eq!(defragmenter.counters().fragments, fragments);
    }
    let counters = defragmenter.counters();
    assert_eq!(
        (counters.discarded, counters.datagrams, counters.held_bytes),
        (2, 0, 0)
    );
}

/// Verifies: REQ-IDS-17. Technique: scenario. Oracle: reference
/// implementation (Linux 7.3.10's `inet_frag_queue_insert`).
/// Novak's pattern, which every other target joins its own way, is
/// discarded by Linux at its tenth fragment, the first over places held;
/// the seven after it begin the datagram anew, which never becomes whole.
#[test]
fn novak_s_pattern_is_discarded_by_linux_at_its_first_overlap() {
    for family in [Family::V4, Family::V6] {
        let mut defragmenter = defragmenter();
        for (index, (letter, offset, length)) in NOVAK.into_iter().enumerate() {
            let more = index + 1 < NOVAK.len();
            let (joined, said) = as_linux(
                &of(family, offset, more, &vec![letter; length]),
                &mut defragmenter,
                Moment(0),
            );
            assert_eq!(joined, None);
            assert_eq!(
                said.contains(&DecodeEvent::FragmentDiscarded),
                index == 9,
                "{family:?} {index}"
            );
        }
        let counters = defragmenter.counters();
        assert_eq!(
            (counters.discarded, counters.datagrams),
            (1, 1),
            "{family:?}"
        );
    }
}
