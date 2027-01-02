// SPDX-License-Identifier: Apache-2.0

//! The packet path whole: frames decoded and counted, fragments joined by
//! the policy of their destination and followed as the datagram they make,
//! flows given up once idle, and the bounds of a path held to its memory.

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_intrusion_detection::decode::Transport;
use atomos_intrusion_detection::defragment::{DefragmentLimits, UnsaidDiscards};
use atomos_intrusion_detection::engine::{Carried, Engine, Limits};
use atomos_intrusion_detection::event::DecodeEvent;
use atomos_intrusion_detection::flow::{FlowLimits, Timeouts};
use atomos_intrusion_detection::network::{Network, NetworkId, Networks};
use atomos_intrusion_detection::policy::Policy;
use atomos_intrusion_detection::{Moment, SECOND};
use proptest::collection::vec;
use proptest::prelude::{any, prop_assert_eq, proptest};
use proptest::sample::select;
use proptest::strategy::{Just, Strategy};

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
    ipv4_from(
        [192, 168, 1, 10],
        destination,
        identification,
        (offset, more),
        payload,
    )
}

/// [`ipv4`]'s frame from `source`, its fragment at `offset`, more to follow
/// where `more`.
fn ipv4_from(
    source: [u8; 4],
    destination: [u8; 4],
    identification: u16,
    (offset, more): (u16, bool),
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
    let total = u16::try_from(20 + payload.len()).expect("short");
    let fragment = (offset / 8) | if more { 0x2000 } else { 0 };
    let mut header = vec![0x45, 0];
    header.extend_from_slice(&total.to_be_bytes());
    header.extend_from_slice(&identification.to_be_bytes());
    header.extend_from_slice(&fragment.to_be_bytes());
    header.extend_from_slice(&[64, 17, 0, 0]);
    header.extend_from_slice(&source);
    header.extend_from_slice(&destination);
    let checksum = atomos_packet::checksum::checksum(&header);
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
                if observed.carried == Carried::Fragment {
                    return;
                }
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
    let checksum = atomos_packet::checksum::checksum(&frame[14..34]);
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

/// Verifies: REQ-IDS-16, REQ-IDS-39. Technique: scenario. Oracle:
/// specification (RFC 791 section 2.3: a fragment carries its datagram's
/// header; the first, at offset nought, its transport's header): each
/// fragment's frame is handed on as it came, before it is joined, read no
/// further than its network layer and in no flow -- so that a reader of
/// the first fragment's ports judges it unjoined --, and the datagram the
/// last completes is handed on joined, in its flow; a whole frame comes
/// whole.
#[test]
fn a_fragment_is_handed_on_as_it_came_and_its_datagram_once_joined() {
    let (mut engine, household) = household_engine();
    let mut seen = Vec::new();
    let mut whole = udp(4);
    whole.extend_from_slice(b"ping");
    let frames = [overlapping(LAST), vec![ipv4(DEFAULT, 1, 0, false, &whole)]].concat();
    for frame in &frames {
        engine.observe(household, frame, None, Moment(0), |observed| {
            let ip = observed.packet.ip.expect("an IP packet");
            seen.push((
                observed.carried,
                ip.fragment.map(|fragment| fragment.offset),
                observed.packet.transport == Transport::None,
                observed.flow.is_some(),
            ));
        });
    }
    assert_eq!(
        seen,
        [
            (Carried::Fragment, Some(0), true, false),
            (Carried::Fragment, Some(8), true, false),
            (Carried::Fragment, Some(16), true, false),
            (Carried::Joined, None, false, true),
            (Carried::Whole, None, false, true),
        ]
    );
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

/// The household's destination of IPv6 whose fragments are joined as the
/// first says.
const FIRST_V6: [u16; 8] = [0x2001, 0xdb8, 2, 0, 0, 0, 0, 7];
/// A destination of IPv6 of the household's default policy, Linux's.
const DEFAULT_V6: [u16; 8] = [0x2001, 0xdb8, 3, 0, 0, 0, 0, 7];

/// An engine of one network, the household, which joins the fragments
/// to `2001:db8:2::/48` as the first says and the others as Linux does.
fn engine_of_ipv6() -> (Engine, NetworkId) {
    let mut networks = Networks::new();
    let household = networks
        .add(
            Network::new(
                "household",
                vec!["2001:db8:1::/48".parse().expect("a prefix")],
            )
            .with_policy("2001:db8:2::/48".parse().expect("a prefix"), Policy::First),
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

/// The frame of IPv6 from `2001:db8:1::10` to `destination` whose payload,
/// `payload`, begins with a fragment header.
fn ipv6(destination: [u16; 8], payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![
        2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x86, 0xdd, 0x60, 0, 0, 0,
    ];
    frame.extend_from_slice(&u16::try_from(payload.len()).expect("short").to_be_bytes());
    frame.extend_from_slice(&[44, 64]);
    for segment in [0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x10]
        .into_iter()
        .chain(destination)
    {
        frame.extend_from_slice(&u16::to_be_bytes(segment));
    }
    frame.extend_from_slice(payload);
    frame
}

/// The IPv6 fragment header of datagram `identification` at `offset`,
/// more following where `more`, the header `next` after it.
fn fragment_header(next: u8, identification: u32, offset: u16, more: bool) -> Vec<u8> {
    let mut header = vec![next, 0];
    header.extend_from_slice(&(offset | u16::from(more)).to_be_bytes());
    header.extend_from_slice(&identification.to_be_bytes());
    header
}

/// The frames to `destination` of the IPv6 datagram whose payload,
/// `payload`, is of the header `next`, its fragmentation nested `layers`
/// deep: the datagram cut in two at its sixteenth byte, the first of the
/// two -- its fragment header and its data -- cut in two again as the
/// datagram of the layer above it, and so on; the tails of the inner layers
/// first, the outermost layer's two fragments last.
fn nested(destination: [u16; 8], layers: u32, next: u8, payload: &[u8]) -> Vec<Vec<u8>> {
    let (mut next, mut payload) = (next, payload.to_vec());
    let mut frames = Vec::new();
    for layer in 0..layers {
        let identification = 0x0100 + layer;
        let tail = [
            &fragment_header(next, identification, 16, false)[..],
            &payload[16..],
        ]
        .concat();
        frames.push(ipv6(destination, &tail));
        payload = [
            &fragment_header(next, identification, 0, true)[..],
            &payload[..16],
        ]
        .concat();
        next = 44;
    }
    frames.push(ipv6(destination, &payload));
    let last = frames.len() - 1;
    frames.swap(last - 1, last);
    frames
}

/// The UDP datagram from port 1000 to 53 that carries a pattern only its
/// whole holds: `attack` cut at the datagram's sixteenth byte, the data's
/// eighth.
fn carrying_a_pattern() -> Vec<u8> {
    let mut datagram = udp(14);
    datagram.extend_from_slice(b"slip-attack-in");
    datagram
}

/// Verifies: REQ-IDS-17. Technique: scenario. Oracle: specification.
/// The attack of a nested fragmentation: a datagram whose first fragment
/// is itself cut into fragments, so that the bytes a rule must see -- the
/// pattern `attack`, over the cut -- are whole only in the doubly joined
/// datagram. Its destination joins as the first says: the engine joins
/// the inner fragment again and follows the whole inner datagram.
#[test]
fn a_fragment_inside_a_joined_datagram_is_joined_again_and_its_whole_followed() {
    let (mut engine, household) = engine_of_ipv6();
    let datagram = carrying_a_pattern();
    let frames = nested(FIRST_V6, 2, 17, &datagram);
    assert_eq!(
        followed(&mut engine, household, &frames),
        vec![b"slip-attack-in".to_vec()]
    );
    let counters = engine.counters();
    assert_eq!(
        (
            counters.frames,
            counters.fragments,
            counters.joined,
            counters.udp
        ),
        (3, 4, 2, 1)
    );
    assert_eq!(counters.event(DecodeEvent::Ipv6DuplicateFragment), 1);
    assert_eq!(engine.defragmenter().counters().datagrams, 0);
}

/// Verifies: REQ-IDS-12, REQ-IDS-17. Technique: boundary. Oracle:
/// specification. Each depth of nested fragmentation up to
/// [`Limits::FRAGMENT_LAYERS`] is joined whole and followed, each nested
/// fragment header said; one layer past it is said by its own event and
/// never followed.
#[test]
fn each_layer_of_fragmentation_up_to_the_bound_is_joined_and_one_past_it_is_said() {
    let datagram = carrying_a_pattern();
    for layers in 1..=u32::from(Limits::FRAGMENT_LAYERS) {
        let (mut engine, household) = engine_of_ipv6();
        let frames = nested(FIRST_V6, layers, 17, &datagram);
        assert_eq!(
            followed(&mut engine, household, &frames),
            vec![b"slip-attack-in".to_vec()],
            "{layers} layers"
        );
        let counters = engine.counters();
        assert_eq!(counters.joined, u64::from(layers));
        assert_eq!(
            counters.event(DecodeEvent::Ipv6DuplicateFragment),
            u64::from(layers - 1)
        );
        assert_eq!(counters.event(DecodeEvent::FragmentNestedTooDeep), 0);
    }
    let (mut engine, household) = engine_of_ipv6();
    let past = u32::from(Limits::FRAGMENT_LAYERS) + 1;
    let frames = nested(FIRST_V6, past, 17, &datagram);
    assert_eq!(
        followed(&mut engine, household, &frames),
        Vec::<Vec<u8>>::new()
    );
    let counters = engine.counters();
    assert_eq!(counters.event(DecodeEvent::FragmentNestedTooDeep), 1);
    assert_eq!(
        counters.event(DecodeEvent::Ipv6DuplicateFragment),
        u64::from(Limits::FRAGMENT_LAYERS)
    );
    assert_eq!(counters.joined, u64::from(Limits::FRAGMENT_LAYERS));
    assert_eq!((counters.udp, counters.other), (0, 0));
    // The innermost tail waits for a first fragment that never comes.
    assert_eq!(engine.defragmenter().counters().datagrams, 1);
}

/// Verifies: REQ-IDS-22. Technique: scenario. Oracle: specification
/// (held to the kernel itself in `tests/kernel.rs`: it refuses a datagram
/// it joined that is a fragment again). A destination of Linux's policy: the
/// datagram whose joined data is a fragment again is discarded as Linux
/// discards it, said, and nothing followed; the inner tail waits.
#[test]
fn a_destination_joined_as_linux_discards_a_datagram_that_is_a_fragment_again() {
    let (mut engine, household) = engine_of_ipv6();
    let frames = nested(DEFAULT_V6, 2, 17, &carrying_a_pattern());
    assert_eq!(
        followed(&mut engine, household, &frames),
        Vec::<Vec<u8>>::new()
    );
    let counters = engine.counters();
    assert_eq!(counters.event(DecodeEvent::FragmentDiscarded), 1);
    assert_eq!(counters.event(DecodeEvent::Ipv6DuplicateFragment), 1);
    assert_eq!((counters.fragments, counters.joined), (4, 1));
    let defragmenter = engine.defragmenter().counters();
    assert_eq!(
        (
            defragmenter.fragments,
            defragmenter.discarded,
            defragmenter.datagrams
        ),
        (4, 1, 1)
    );
}

/// Verifies: REQ-IDS-17. Technique: boundary. Oracle: specification.
/// An inner fragment waits as a fragment that came on its own waits:
/// given up once its version's wait has passed, and said.
#[test]
fn a_fragment_inside_a_joined_datagram_waits_its_version_s_time_and_no_longer() {
    let (mut engine, household) = engine_of_ipv6();
    let frames = nested(FIRST_V6, 2, 17, &carrying_a_pattern());
    // The outer layer alone: its datagram, the inner first fragment, waits
    // for the inner tail.
    followed(&mut engine, household, &frames[1..]);
    assert_eq!(engine.defragmenter().counters().datagrams, 1);
    // Its wait counted from its own coming, the outer tail's moment.
    let came = SECOND / 1000;
    let waited = DefragmentLimits::default().ipv6_timeout;
    engine.expire(Moment(came + waited));
    assert_eq!(engine.defragmenter().counters().datagrams, 1);
    engine.expire(Moment(came + waited + 1));
    assert_eq!(engine.defragmenter().counters().datagrams, 0);
    assert_eq!(engine.counters().event(DecodeEvent::FragmentTimeout), 1);
}

/// No record of discards unsaid.
const NOTHING_UNSAID: [UnsaidDiscards; 0] = [];

/// The two frames from `source` of a datagram the default policy, Linux's,
/// discards: its last fragment holds no byte.
fn discarded_by_linux(source: [u8; 4]) -> [Vec<u8>; 2] {
    [
        ipv4_from(source, DEFAULT, 5, (0, true), &[1; 16]),
        ipv4_from(source, DEFAULT, 5, (16, false), &[]),
    ]
}

/// The events said of `frames`, each read on `network` at `now`.
fn said(
    engine: &mut Engine,
    network: NetworkId,
    frames: &[Vec<u8>],
    now: Moment,
) -> Vec<DecodeEvent> {
    let before = engine.counters().events;
    for frame in frames {
        engine.frame(network, frame, None, now);
    }
    DecodeEvent::ALL
        .into_iter()
        .filter(|event| engine.counters().event(*event) > before[*event as usize])
        .collect()
}

/// An engine of two networks, the household and the guests, each joining
/// by Linux's rules.
fn two_networks() -> (Engine, NetworkId, NetworkId) {
    let mut networks = Networks::new();
    let mut add = |name: &str, home: &str| {
        networks
            .add(Network::new(name, vec![home.parse().expect("a prefix")]))
            .expect("room")
    };
    let household = add("household", "192.168.1.0/24");
    let guests = add("guests", "192.168.2.0/24");
    let engine = Engine::new(
        networks,
        Limits::within(32 << 20),
        &Budget::new(BudgetLimits::UNLIMITED),
    )
    .expect("made");
    (engine, household, guests)
}

/// Verifies: REQ-IDS-22. Technique: scenario. Oracle: specification.
/// The attack of spoofed sources: a sender on the guests' network floods
/// discards from as many made-up sources as the defragmenter keeps, and
/// three more, within one second; a real source on the household's network
/// then has a datagram discarded in the same second. Its discard is said,
/// for the guests' sources fill the guests' share alone, half of the
/// sources kept with two networks watched.
#[test]
fn spoofed_sources_on_one_network_never_silence_another_network_s_discards() {
    let (mut engine, household, guests) = two_networks();
    let most = DefragmentLimits::default().discarding_sources;
    let now = Moment(SECOND / 2);
    for index in 0..u32::from(most) + 3 {
        let [_, _, high, low] = index.to_be_bytes();
        said(
            &mut engine,
            guests,
            &discarded_by_linux([10, 0, high, low]),
            now,
        );
    }
    assert_eq!(
        said(
            &mut engine,
            household,
            &discarded_by_linux([192, 168, 1, 66]),
            now
        ),
        [DecodeEvent::FragmentDiscarded]
    );
    // The guests' sources past their share went unsaid on their own, and
    // that is said once, with their count.
    let unsaid = engine.defragmenter().counters().discards_unsaid;
    assert_eq!(unsaid, u64::from(most - most / 2) + 3);
    assert_eq!(
        engine.expire(now),
        [UnsaidDiscards {
            network: guests,
            discards: unsaid,
        }]
    );
    assert_eq!(
        engine.counters().event(DecodeEvent::FragmentDiscardsUnsaid),
        1
    );
}

/// Verifies: REQ-IDS-12, REQ-IDS-22. Technique: boundary. Oracle:
/// specification. What went unsaid is said once a second at most for each
/// network, with the count of the discards since its last record -- the
/// growth of the defragmenter's count --, and an interval with nothing
/// unsaid says nothing.
#[test]
fn discards_unsaid_are_said_once_a_second_with_their_count_and_nothing_else_is() {
    let (mut engine, household, guests) = two_networks();
    let flood = |engine: &mut Engine, network: NetworkId, times: usize, now: Moment| {
        for _ in 0..times {
            said(engine, network, &discarded_by_linux([10, 0, 0, 1]), now);
        }
    };
    assert_eq!(engine.expire(Moment(0)), NOTHING_UNSAID);
    // Eight said of one source in a second, the rest not.
    let said_a_second = DefragmentLimits::default().discards_said as usize;
    flood(&mut engine, guests, said_a_second, Moment(0));
    assert_eq!(engine.expire(Moment(0)), NOTHING_UNSAID);
    flood(&mut engine, guests, 5, Moment(0));
    flood(&mut engine, household, said_a_second + 2, Moment(0));
    let before = engine.defragmenter().counters().discards_unsaid;
    assert_eq!(before, 7);
    let first = engine.expire(Moment(1));
    assert_eq!(
        first,
        [
            UnsaidDiscards {
                network: household,
                discards: 2,
            },
            UnsaidDiscards {
                network: guests,
                discards: 5,
            },
        ]
    );
    // More unsaid in the same second waits for the next.
    flood(&mut engine, guests, 4, Moment(SECOND - 1));
    assert_eq!(engine.expire(Moment(SECOND - 1)), NOTHING_UNSAID);
    let second = engine.expire(Moment(SECOND));
    assert_eq!(
        second,
        [UnsaidDiscards {
            network: guests,
            discards: 4,
        }]
    );
    let counted: u64 = first
        .iter()
        .chain(&second)
        .map(|unsaid| unsaid.discards)
        .sum();
    assert_eq!(counted, engine.defragmenter().counters().discards_unsaid);
    assert_eq!(
        engine.counters().event(DecodeEvent::FragmentDiscardsUnsaid),
        3
    );
    assert_eq!(engine.expire(Moment(2 * SECOND)), NOTHING_UNSAID);
}

/// A piece of an inner datagram: its first place, the place past its
/// last, and whether its bytes are other than the datagram's.
type Piece = (usize, usize, bool);

/// An inner datagram's bytes -- whole blocks of eight and a tail -- and
/// pieces of it at multiples of eight, as IPv6 places fragments: a cut
/// that covers it and pieces more anywhere in it, some with other bytes,
/// all in any order.
fn inner_cuts() -> impl Strategy<Value = (Vec<u8>, Vec<Piece>)> {
    (2_usize..24, 1_usize..9).prop_flat_map(|(blocks, tail)| {
        let length = 8 * blocks + tail;
        (
            vec(any::<u8>(), length),
            vec(1..=blocks, 0..6),
            vec((0..blocks, 1..6_usize, any::<bool>()), 0..6),
        )
            .prop_flat_map(move |(data, mut points, extras)| {
                points.push(0);
                points.sort_unstable();
                points.dedup();
                let mut pieces: Vec<Piece> = points
                    .iter()
                    .zip(points.iter().skip(1).map(|point| 8 * point).chain([length]))
                    .map(|(start, past)| (8 * start, past, false))
                    .collect();
                pieces.extend(extras.into_iter().map(|(start, size, other)| {
                    (8 * start, (8 * (start + size)).min(length), other)
                }));
                (Just(data), Just(pieces).prop_shuffle())
            })
    })
}

/// The IP payload of each packet `engine` followed of `frames` on
/// `network`, a millisecond apart.
fn payloads(engine: &mut Engine, network: NetworkId, frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut followed = Vec::new();
    for (place, frame) in (0..).zip(frames) {
        engine.observe(
            network,
            frame,
            None,
            Moment(place * SECOND / 1000),
            |observed| {
                if observed.carried != Carried::Fragment {
                    followed.extend(observed.packet.ip.map(|ip| ip.payload.to_vec()));
                }
            },
        );
    }
    followed
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-IDS-17. Technique: property. Oracle: relation (the
    /// same cut joined in one layer, whose equality with the policy's
    /// definition `tests/defragment.rs` holds).
    /// For any cut of an inner datagram of GRE, each piece sent inside a
    /// fragmentation of its own -- its fragment header and data cut again
    /// at a multiple of eight -- or on its own, what the engine follows is
    /// what it follows of the same pieces each sent on its own, for every
    /// policy but Linux's, whose kernel refuses a fragment inside a joined
    /// datagram (the scenario above).
    #[test]
    fn any_cut_of_an_inner_datagram_is_joined_as_the_same_cut_in_one_layer(
        (data, pieces) in inner_cuts(),
        wrapped in vec((any::<bool>(), any::<u8>()), 12),
        policy in select(
            Policy::ALL.into_iter().filter(|policy| *policy != Policy::Linux).collect::<Vec<_>>()
        ),
    ) {
        let mut networks = Networks::new();
        let household = networks
            .add(
                Network::new("household", vec!["2001:db8:1::/48".parse().expect("a prefix")])
                    .with_policy("2001:db8:2::/48".parse().expect("a prefix"), policy),
            )
            .expect("room");
        let mut plain = Vec::new();
        let mut layered = Vec::new();
        for (index, (&(offset, past, other), &(wrap, cut))) in
            (0_u32..).zip(pieces.iter().zip(wrapped.iter().cycle()))
        {
            let bytes: Vec<u8> = data[offset..past]
                .iter()
                .map(|byte| if other { byte ^ 0x5a } else { *byte })
                .collect();
            let place = u16::try_from(offset).expect("short");
            let content = [
                &fragment_header(47, 0x77, place, past != data.len())[..],
                &bytes,
            ]
            .concat();
            plain.push(ipv6(FIRST_V6, &content));
            if wrap {
                let outer = 0x1000 + index;
                let at = 8 * (1 + usize::from(cut) % ((content.len() - 1) / 8));
                let at_place = u16::try_from(at).expect("short");
                layered.push(ipv6(
                    FIRST_V6,
                    &[&fragment_header(44, outer, 0, true)[..], &content[..at]].concat(),
                ));
                layered.push(ipv6(
                    FIRST_V6,
                    &[&fragment_header(44, outer, at_place, false)[..], &content[at..]].concat(),
                ));
            } else {
                layered.push(ipv6(FIRST_V6, &content));
            }
        }
        let engine = || {
            Engine::new(networks.clone(), Limits::within(1 << 20), &Budget::new(BudgetLimits::UNLIMITED))
                .expect("made")
        };
        let one_layer = payloads(&mut engine(), household, &plain);
        let mut two = engine();
        prop_assert_eq!(payloads(&mut two, household, &layered), one_layer);
        prop_assert_eq!(two.counters().event(DecodeEvent::FragmentNestedTooDeep), 0);
    }
}

/// Verifies: REQ-IDS-17, REQ-IDS-22. Technique: decision-table. Oracle:
/// specification (held to the kernel itself in `tests/kernel.rs`).
/// An atomic fragment header past another -- inside a joined datagram, or
/// before a fragment header in one packet --: a destination of Linux's
/// policy discards the datagram as Linux does and follows nothing; one of
/// another policy follows the whole datagram, the second fragment header
/// said.
#[test]
fn an_atomic_fragment_header_past_another_is_refused_by_linux_and_whole_to_another() {
    let datagram = carrying_a_pattern();
    // The datagram behind an atomic header, cut in two as datagram 9.
    let atomic = [&fragment_header(17, 0x0200, 0, false)[..], &datagram].concat();
    let inside = |destination| {
        vec![
            ipv6(
                destination,
                &[&fragment_header(44, 9, 0, true)[..], &atomic[..16]].concat(),
            ),
            ipv6(
                destination,
                &[&fragment_header(44, 9, 16, false)[..], &atomic[16..]].concat(),
            ),
        ]
    };
    // The datagram cut in two as datagram 10, its first fragment behind an
    // atomic header.
    let before = |destination| {
        vec![
            ipv6(
                destination,
                &[
                    &fragment_header(44, 0x0300, 0, false)[..],
                    &fragment_header(17, 10, 0, true),
                    &datagram[..16],
                ]
                .concat(),
            ),
            ipv6(
                destination,
                &[&fragment_header(17, 10, 16, false)[..], &datagram[16..]].concat(),
            ),
        ]
    };
    for (frames, name) in [
        (inside(DEFAULT_V6), "inside"),
        (before(DEFAULT_V6), "before"),
    ] {
        let (mut engine, household) = engine_of_ipv6();
        assert_eq!(
            followed(&mut engine, household, &frames),
            Vec::<Vec<u8>>::new(),
            "{name}"
        );
        let counters = engine.counters();
        assert_eq!(counters.event(DecodeEvent::FragmentDiscarded), 1, "{name}");
        assert_eq!(
            counters.event(DecodeEvent::Ipv6DuplicateFragment),
            1,
            "{name}"
        );
        assert_eq!(engine.defragmenter().counters().discarded, 1, "{name}");
    }
    // Said of each packet that held two: the joined datagram, and before
    // it the first fragment that held both.
    for (frames, name, seconds) in [
        (inside(FIRST_V6), "inside", 1),
        (before(FIRST_V6), "before", 2),
    ] {
        let (mut engine, household) = engine_of_ipv6();
        assert_eq!(
            followed(&mut engine, household, &frames),
            vec![b"slip-attack-in".to_vec()],
            "{name}"
        );
        let counters = engine.counters();
        assert_eq!(
            counters.event(DecodeEvent::Ipv6DuplicateFragment),
            seconds,
            "{name}"
        );
        assert_eq!(engine.defragmenter().counters().discarded, 0, "{name}");
    }
}
