// SPDX-License-Identifier: Apache-2.0

//! The packet path whole: frames decoded and counted, fragments joined by
//! the policy of their destination and followed as the datagram they make,
//! flows given up once idle, and the bounds of a path held to its memory.

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_intrusion_detection::decode::Transport;
use atomos_intrusion_detection::defragment::DefragmentLimits;
use atomos_intrusion_detection::engine::{Engine, Limits};
use atomos_intrusion_detection::event::DecodeEvent;
use atomos_intrusion_detection::flow::{FlowLimits, Timeouts};
use atomos_intrusion_detection::network::{Network, NetworkId, Networks};
use atomos_intrusion_detection::policy::Policy;
use atomos_intrusion_detection::{Moment, SECOND};

/// The destination whose fragments the household joins as the last says.
const LAST: [u8; 4] = [198, 51, 100, 7];
/// A destination of the household's default policy, Linux's.
const DEFAULT: [u8; 4] = [203, 0, 113, 7];

/// An engine of one network, the household, which joins the fragments
/// to 198.51.100.0/24 as the last says and the others as Linux does.
fn household_engine() -> (Engine, NetworkId) {
    let mut networks = Networks::new();
    let household = networks
        .add(
            Network::new(
                "household",
                vec!["192.168.1.0/24".parse().expect("a prefix")],
            )
            .with_policy("198.51.100.0/24".parse().expect("a prefix"), Policy::Last),
        )
        .expect("room");
    let engine = Engine::new(
        networks,
        Limits::within(32 << 20),
        &Budget::new(BudgetLimits::UNLIMITED),
    )
    .expect("made");
    (engine, household)
}

/// A frame of IPv4 from 192.168.1.10 to `destination`, of protocol 17,
/// identified as `identification`, at `offset` bytes with more to follow
/// where `more`, carrying `payload`.
fn ipv4(
    destination: [u8; 4],
    identification: u16,
    offset: u16,
    more: bool,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
    let total = u16::try_from(20 + payload.len()).expect("short");
    let fragment = (offset / 8) | if more { 0x2000 } else { 0 };
    let mut header = vec![0x45, 0];
    header.extend_from_slice(&total.to_be_bytes());
    header.extend_from_slice(&identification.to_be_bytes());
    header.extend_from_slice(&fragment.to_be_bytes());
    header.extend_from_slice(&[64, 17, 0, 0, 192, 168, 1, 10]);
    header.extend_from_slice(&destination);
    let checksum = atomos_intrusion_detection::decode::internet_checksum(&header);
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(payload);
    frame
}

/// A UDP header from port 1000 to 53 of a datagram of `data` bytes, its
/// checksum left out.
fn udp(data: usize) -> Vec<u8> {
    let mut header = 1000_u16.to_be_bytes().to_vec();
    header.extend_from_slice(&53_u16.to_be_bytes());
    header.extend_from_slice(&u16::try_from(8 + data).expect("short").to_be_bytes());
    header.extend_from_slice(&[0, 0]);
    header
}

/// The UDP data of each packet the engine followed of `frames`, read on
/// `network` a millisecond apart.
fn followed(engine: &mut Engine, network: NetworkId, frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut data = Vec::new();
    for (place, frame) in (0..).zip(frames) {
        engine.observe(
            network,
            frame,
            None,
            Moment(place * SECOND / 1000),
            |observed| {
                assert!(observed.flow.is_some(), "followed in a flow");
                if let Transport::Udp(udp) = observed.packet.transport {
                    data.push(udp.payload.to_vec());
                }
            },
        );
    }
    data
}

/// The three fragments of a datagram to `destination`: its first sixteen
/// bytes (the UDP header and `a` eight times), `b` eight times over the
/// last eight of them, and `c` eight times after.
fn overlapping(destination: [u8; 4]) -> Vec<Vec<u8>> {
    let mut first = udp(16);
    first.extend_from_slice(b"aaaaaaaa");
    vec![
        ipv4(destination, 9, 0, true, &first),
        ipv4(destination, 9, 8, true, b"bbbbbbbb"),
        ipv4(destination, 9, 16, false, b"cccccccc"),
    ]
}

/// Verifies: REQ-IDS-16. Technique: boundary. Oracle: specification.
#[test]
fn a_path_s_memory_is_four_fifths_flows_and_one_fifth_fragments() {
    let limits = Limits::within(100 << 20);
    assert_eq!(limits.fragments.memory, 20 << 20);
    assert_eq!(limits.flows, FlowLimits::of(80 << 20));
    assert_eq!(
        limits.fragments,
        DefragmentLimits {
            memory: 20 << 20,
            ..DefragmentLimits::default()
        }
    );
    assert_eq!(Limits::within(0).fragments.memory, 0);
    assert_eq!(Limits::within(4).fragments.memory, 0);
    assert_eq!(Limits::within(5).fragments.memory, 1);
}

/// Verifies: REQ-IDS-16. Technique: scenario. Oracle: specification.
#[test]
fn a_frame_is_decoded_counted_and_followed_and_one_that_is_no_ip_is_counted_apart() {
    let (mut engine, household) = household_engine();
    let mut datagram = udp(4);
    datagram.extend_from_slice(b"ping");
    let frame = ipv4(DEFAULT, 1, 0, false, &datagram);
    assert_eq!(
        followed(&mut engine, household, &[frame.clone(), frame]),
        vec![b"ping".to_vec(); 2]
    );
    let mut arp = vec![0xff; 6];
    arp.extend_from_slice(&[2, 0, 0, 0, 0, 1, 0x08, 0x06]);
    arp.extend_from_slice(&[0; 28]);
    engine.frame(household, &arp, None, Moment(SECOND));
    let counters = engine.counters();
    assert_eq!(
        (
            counters.frames,
            counters.ipv4,
            counters.udp,
            counters.not_ip,
            counters.fragments
        ),
        (3, 2, 2, 1, 0)
    );
    assert_eq!(counters.bytes, 2 * (14 + 20 + 12) + 42);
    assert_eq!(engine.flows().len(), 1);
    assert_eq!(engine.flows().counters().created, 1);
}

/// Verifies: REQ-IDS-16. Technique: partition. Oracle: specification.
/// Each packet followed is counted by its transport: a TCP segment, a UDP
/// datagram, an ICMP message, and a packet of another protocol (GRE's).
#[test]
fn each_packet_followed_is_counted_by_its_transport() {
    let (mut engine, household) = household_engine();
    let tcp = [
        0x9c, 0x40, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
    ];
    let icmp = [8, 0, 0, 0, 0, 1, 0, 1];
    let gre = [0, 0, 0x08, 0x00];
    let frames = [
        of_protocol(6, &tcp),
        ipv4(DEFAULT, 1, 0, false, &udp(0)),
        of_protocol(1, &icmp),
        of_protocol(47, &gre),
    ];
    for (place, frame) in (1..).zip(&frames) {
        engine.frame(household, frame, None, Moment(place * SECOND));
    }
    let counters = engine.counters();
    assert_eq!(
        (counters.tcp, counters.udp, counters.icmp, counters.other),
        (1, 1, 1, 1)
    );
}

/// [`ipv4`]'s whole packet to the default policy's destination, of
/// `protocol`, carrying `payload`, its checksum made again.
fn of_protocol(protocol: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = ipv4(DEFAULT, 1, 0, false, payload);
    frame[23] = protocol;
    frame[24..26].fill(0);
    let checksum = atomos_intrusion_detection::decode::internet_checksum(&frame[14..34]);
    frame[24..26].copy_from_slice(&checksum.to_be_bytes());
    frame
}

/// Verifies: REQ-IDS-17. Technique: scenario. Oracle: specification.
/// The household's fragments to 198.51.100.7 are joined as the last says,
/// those to 203.0.113.7 as Linux does: the same three fragments make two
/// datagrams, and each overlap is said.
#[test]
fn fragments_are_joined_by_their_destination_s_policy_and_followed_as_their_datagram() {
    let (mut engine, household) = household_engine();
    assert_eq!(
        followed(&mut engine, household, &overlapping(LAST)),
        vec![b"bbbbbbbbcccccccc".to_vec()]
    );
    assert_eq!(
        followed(&mut engine, household, &overlapping(DEFAULT)),
        vec![b"aaaaaaaacccccccc".to_vec()]
    );
    let counters = engine.counters();
    assert_eq!(
        (
            counters.frames,
            counters.fragments,
            counters.joined,
            counters.udp
        ),
        (6, 6, 2, 2)
    );
    assert_eq!(counters.event(DecodeEvent::Ipv4FragmentOverlap), 2);
    assert_eq!(engine.defragmenter().counters().datagrams, 0);
    assert_eq!(engine.flows().len(), 2);
}

/// Verifies: REQ-IDS-16, REQ-IDS-17. Technique: boundary. Oracle:
/// specification. A new UDP flow is given up once idle its timeout, a
/// datagram once it waited past its time -- as Suricata's flows and
/// trackers are -- and neither a nanosecond before.
#[test]
fn idle_flows_and_waiting_datagrams_are_given_up_at_their_timeouts() {
    let (mut engine, household) = household_engine();
    let mut datagram = udp(4);
    datagram.extend_from_slice(b"ping");
    engine.frame(
        household,
        &ipv4(DEFAULT, 1, 0, false, &datagram),
        None,
        Moment(0),
    );
    engine.frame(household, &overlapping(LAST)[0], None, Moment(0));
    let idle = Timeouts::NORMAL.udp.new;
    engine.expire(Moment(idle - 1));
    assert_eq!(engine.flows().len(), 1);
    engine.expire(Moment(idle));
    assert_eq!(engine.flows().len(), 0);
    assert_eq!(engine.flows().counters().expired, 1);
    let waited = DefragmentLimits::default().ipv4_timeout;
    engine.expire(Moment(waited));
    assert_eq!(engine.defragmenter().counters().datagrams, 1);
    assert_eq!(engine.counters().event(DecodeEvent::FragmentTimeout), 0);
    engine.expire(Moment(waited + 1));
    assert_eq!(engine.defragmenter().counters().datagrams, 0);
    assert_eq!(engine.defragmenter().counters().timed_out, 1);
    // Given up by the clock, with no fragment to carry it, it is counted
    // as said all the same.
    assert_eq!(engine.counters().event(DecodeEvent::FragmentTimeout), 1);
}

/// Verifies: REQ-IDS-16. Technique: partition. Oracle: specification.
/// A frame of a network the engine was not given is followed as any.
#[test]
fn a_frame_of_a_network_not_watched_is_joined_by_the_default_policy() {
    let (mut engine, _) = household_engine();
    assert_eq!(
        followed(&mut engine, NetworkId(9), &overlapping(LAST)),
        vec![b"aaaaaaaacccccccc".to_vec()]
    );
}
