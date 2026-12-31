// SPDX-License-Identifier: Apache-2.0

//! The packet path's budget (roadmap M5.256): decoding, defragmentation and
//! flows no slower on one core than the study's prototype, which decoded
//! and followed 7,916,150 packets in 1.29 to 1.33 s of one core -- six
//! million packets a second, 166 ns a packet (the ownids study's report,
//! section 5.2).
//!
//! The corpus is the test's own, made in each run: 4,096 flows of sixteen
//! packets each, sent one packet of each flow in turn, so that every flow
//! is open at once -- seven in ten of them TCP over IPv4 (a handshake whose
//! segments carry the maximum segment size, the window scale, selective
//! acknowledgments permitted and timestamps, data and acknowledgments with
//! timestamps, and both ends' FIN), one in seven UDP, one in thirteen TCP
//! over IPv6, a few each of ICMP echoes and of TCP in an 802.1Q tag, and
//! one in 256 UDP datagrams of two fragments each: fragments four in a
//! thousand packets, above the share of a network not attacked. Each run
//! times one pass over it in a new engine, through the engine's own entry,
//! [`Engine::frame`]; the engine is made before the clock is read.
//!
//! The defragmenter is the slowest step of the path, about two
//! microseconds a fragment on a build machine's core (the 1,600 bytes of a
//! datagram laid, reserved and handed out again), so a corpus of fragments
//! alone would hold it to a rate the prototype, which joined none, was
//! never measured at.
//!
//! Its counter is the processor time of the one thread that does the work
//! (§5d rule 45), judged as every absolute budget is
//! (`atomos_testkit_programs::budget`): the least of nine runs alone on their core,
//! strictly on the machine reserved for the budgets. Its breaker is in the
//! test: a pass with work of twice the budget laid into its span is counted
//! at twice the budget or more, and fails as the budget would.

use std::ops::Range;
use std::time::Duration;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_intrusion_detection::Moment;
use atomos_intrusion_detection::engine::{Engine, Limits};
use atomos_intrusion_detection::network::{Network, NetworkId, Networks};
use atomos_testkit_programs::budget::held::{self, Count, Held};
use atomos_testkit_programs::budget::{Absolute, Broken, Statistic};

/// The flows of the corpus.
const FLOWS: u16 = 4096;
/// The packets of each flow.
const ROUNDS: u16 = 16;
/// The packets of the corpus.
const PACKETS: u64 = FLOWS as u64 * ROUNDS as u64;
/// The prototype's rate: six million packets a second.
const RATE: u64 = 6_000_000;

/// The pass's absolute budget: the corpus at the prototype's rate.
const PASS: Absolute = Absolute {
    test: "the_packet_path_keeps_the_prototype_s_rate_on_one_core",
    what: "a pass of the packet path over the corpus",
    limit: Duration::from_nanos(PACKETS * 1_000_000_000 / RATE),
    statistic: Statistic::Least,
    count: Count { alone: 9, most: 27 },
};

/// The frames of the corpus, laid end to end.
struct Corpus {
    bytes: Vec<u8>,
    frames: Vec<Range<usize>>,
}

impl Corpus {
    /// Every flow's packet of each round in turn.
    fn made() -> Self {
        let mut corpus = Self {
            bytes: Vec::new(),
            frames: Vec::new(),
        };
        for round in 0..ROUNDS {
            for flow in 0..FLOWS {
                let start = corpus.bytes.len();
                write_packet(&mut corpus.bytes, flow, round);
                corpus.frames.push(start..corpus.bytes.len());
            }
        }
        corpus
    }

    /// The frames, each with the moment it was read: a microsecond apart.
    fn each(&self) -> impl Iterator<Item = (&[u8], Moment)> {
        (0..)
            .zip(&self.frames)
            .map(|(place, range)| (&self.bytes[range.clone()], Moment(place * 1000)))
    }
}

/// What a flow carries, by its number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Tcp,
    Udp,
    TcpOverIpv6,
    Echo,
    TaggedTcp,
    Fragmented,
}

impl Kind {
    /// The kind of flow `flow`: of each 256, 180 TCP, 36 UDP, 20 TCP over
    /// IPv6, 8 echoes, 11 tagged and 1 fragmented.
    const fn of(flow: u16) -> Self {
        match flow % 256 {
            0..180 => Self::Tcp,
            180..216 => Self::Udp,
            216..236 => Self::TcpOverIpv6,
            236..244 => Self::Echo,
            244..255 => Self::TaggedTcp,
            _ => Self::Fragmented,
        }
    }
}

/// Flow `flow`'s packet of `round`, written to `out`.
fn write_packet(out: &mut Vec<u8>, flow: u16, round: u16) {
    let upward = round % 2 == 0;
    let [high, low] = flow.to_be_bytes();
    let client = [192, 168, high, low];
    let server = [198, 51, 100, low];
    let (source, destination) = if upward {
        (client, server)
    } else {
        (server, client)
    };
    match Kind::of(flow) {
        Kind::Tcp | Kind::TaggedTcp => {
            let segment = segment(flow, round);
            write_ethernet(out, Kind::of(flow) == Kind::TaggedTcp, 0x0800);
            write_ipv4(out, source, destination, 6, (round, 0, false), &segment);
        }
        Kind::Udp => {
            let datagram = datagram(flow, upward, &[0x5a; 64]);
            write_ethernet(out, false, 0x0800);
            write_ipv4(out, source, destination, 17, (round, 0, false), &datagram);
        }
        Kind::TcpOverIpv6 => {
            let segment = segment(flow, round);
            write_ethernet(out, false, 0x86dd);
            write_ipv6(out, flow, upward, &segment);
        }
        Kind::Echo => {
            let mut echo = vec![
                if upward { 8 } else { 0 },
                0,
                0,
                0,
                high,
                low,
                0,
                round.to_be_bytes()[1],
            ];
            echo.extend_from_slice(&[0x61; 56]);
            write_ethernet(out, false, 0x0800);
            write_ipv4(out, source, destination, 1, (round, 0, false), &echo);
        }
        Kind::Fragmented => {
            // Eight datagrams of 1,600 bytes, each in two fragments.
            let datagram = datagram(flow, true, &[0x5a; 1592]);
            let (first, second) = datagram.split_at(1208);
            let identification = round / 2;
            write_ethernet(out, false, 0x0800);
            if round % 2 == 0 {
                write_ipv4(out, client, server, 17, (identification, 0, true), first);
            } else {
                write_ipv4(
                    out,
                    client,
                    server,
                    17,
                    (identification, 1208, false),
                    second,
                );
            }
        }
    }
}

/// An Ethernet header of `ethertype`, in a VLAN tag where `tagged`.
fn write_ethernet(out: &mut Vec<u8>, tagged: bool, ethertype: u16) {
    out.extend_from_slice(&[2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1]);
    if tagged {
        out.extend_from_slice(&[0x81, 0x00, 0x00, 0x64]);
    }
    out.extend_from_slice(&ethertype.to_be_bytes());
}

/// An IPv4 packet of `protocol` carrying `payload`, its identification,
/// fragment offset and more fragments given.
fn write_ipv4(
    out: &mut Vec<u8>,
    source: [u8; 4],
    destination: [u8; 4],
    protocol: u8,
    (identification, offset, more): (u16, u16, bool),
    payload: &[u8],
) {
    let total = u16::try_from(20 + payload.len()).expect("a packet's length");
    let fragment = (offset / 8) | if more { 0x2000 } else { 0 };
    let mut header = vec![0x45, 0];
    header.extend_from_slice(&total.to_be_bytes());
    header.extend_from_slice(&identification.to_be_bytes());
    header.extend_from_slice(&fragment.to_be_bytes());
    header.extend_from_slice(&[64, protocol, 0, 0]);
    header.extend_from_slice(&source);
    header.extend_from_slice(&destination);
    let checksum = atomos_packet::checksum::checksum(&header);
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
}

/// An IPv6 packet of TCP between flow `flow`'s two ends carrying
/// `payload`.
fn write_ipv6(out: &mut Vec<u8>, flow: u16, upward: bool, payload: &[u8]) {
    let [high, low] = flow.to_be_bytes();
    let client = [
        0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, high, low,
    ];
    let server = [0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, low];
    let (source, destination) = if upward {
        (client, server)
    } else {
        (server, client)
    };
    out.extend_from_slice(&[0x60, 0, 0, 0]);
    out.extend_from_slice(
        &u16::try_from(payload.len())
            .expect("a payload's length")
            .to_be_bytes(),
    );
    out.extend_from_slice(&[6, 64]);
    out.extend_from_slice(&source);
    out.extend_from_slice(&destination);
    out.extend_from_slice(payload);
}

/// A UDP datagram of flow `flow` carrying `data`, from the client where
/// `upward`.
fn datagram(flow: u16, upward: bool, data: &[u8]) -> Vec<u8> {
    let (client, server) = (1024 + flow, 53_u16);
    let (source, destination) = if upward {
        (client, server)
    } else {
        (server, client)
    };
    let mut datagram = source.to_be_bytes().to_vec();
    datagram.extend_from_slice(&destination.to_be_bytes());
    datagram.extend_from_slice(
        &u16::try_from(8 + data.len())
            .expect("a datagram's length")
            .to_be_bytes(),
    );
    datagram.extend_from_slice(&[0, 0]);
    datagram.extend_from_slice(data);
    datagram
}

/// Flow `flow`'s TCP segment of `round`: SYN, SYN and ACK, ACK, data and
/// acknowledgments in turn, then each end's FIN.
fn segment(flow: u16, round: u16) -> Vec<u8> {
    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;
    const FIN: u8 = 0x01;
    const PUSH: u8 = 0x08;
    let upward = round % 2 == 0;
    let (client, server) = (1024 + flow, 443_u16);
    let (source, destination) = if upward {
        (client, server)
    } else {
        (server, client)
    };
    let (flags, data) = match round {
        0 => (SYN, 0),
        1 => (SYN | ACK, 0),
        14 | 15 => (FIN | ACK, 0),
        _ if upward => (PUSH | ACK, 512),
        _ => (ACK, 0),
    };
    let mut options = Vec::new();
    if flags & SYN != 0 {
        // The maximum segment size, selective acknowledgments permitted,
        // a timestamp, and the window scale.
        options.extend_from_slice(&[2, 4, 0x05, 0xb4, 4, 2, 8, 10]);
        options.extend_from_slice(&u32::from(round).to_be_bytes());
        options.extend_from_slice(&[0; 4]);
        options.extend_from_slice(&[1, 3, 3, 7]);
    } else {
        options.extend_from_slice(&[1, 1, 8, 10]);
        options.extend_from_slice(&u32::from(round).to_be_bytes());
        options.extend_from_slice(&u32::from(round - 1).to_be_bytes());
    }
    let offset = u8::try_from((20 + options.len()) / 4).expect("a header's length") << 4;
    let mut segment = source.to_be_bytes().to_vec();
    segment.extend_from_slice(&destination.to_be_bytes());
    segment.extend_from_slice(&u32::from(round).to_be_bytes());
    segment.extend_from_slice(&u32::from(round).to_be_bytes());
    segment.extend_from_slice(&[offset, flags, 0xff, 0xff, 0, 0, 0, 0]);
    segment.extend_from_slice(&options);
    segment.resize(segment.len() + data, 0x41);
    segment
}

/// A new engine of one network, as the capture makes one for a router of
/// the household class: 64 MiB.
fn router_engine() -> (Engine, NetworkId) {
    let mut networks = Networks::new();
    let household = networks
        .add(Network::new(
            "household",
            vec!["192.168.0.0/16".parse().expect("a prefix")],
        ))
        .expect("room");
    let engine = Engine::new(
        networks,
        Limits::within(64 << 20),
        &Budget::new(BudgetLimits::UNLIMITED),
    )
    .expect("made");
    (engine, household)
}

/// The processor time of one pass over `corpus` in a new engine, its span
/// worked on until `laid` is used where the pass took less; the engine's
/// counts asserted after.
fn pass(corpus: &Corpus, laid: Duration) -> u64 {
    let (mut engine, household) = router_engine();
    let started = held::thread_time();
    for (frame, moment) in corpus.each() {
        engine.frame(household, frame, None, moment);
    }
    while held::thread_time() < started + laid {}
    let took = held::thread_time().saturating_sub(started);
    let counters = engine.counters();
    assert_eq!(counters.frames, PACKETS);
    assert_eq!(counters.joined, u64::from(FLOWS / 256 * ROUNDS / 2));
    assert_eq!(counters.not_ip, 0);
    assert_eq!(counters.events.iter().sum::<u64>(), 0, "{counters:?}");
    assert_eq!(engine.flows().counters().created, u64::from(FLOWS));
    u64::try_from(took.as_nanos()).unwrap_or(u64::MAX)
}

/// Verifies: REQ-IDS-21. Technique: measured comparison. Oracle: budget.
#[test]
#[cfg_attr(
    coverage,
    ignore = "a performance budget: judged in a build not measured for coverage"
)]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_packet_path_keeps_the_prototype_s_rate_on_one_core() {
    let since = held::counts();
    let runs = PASS.runs(since, Corpus::made, |corpus| pass(corpus, Duration::ZERO));
    let judged = PASS
        .judged(&runs)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    eprintln!("{judged}");
    // The breaker: twice the budget's work laid into the span is counted,
    // and fails as the budget's runs would.
    let broken = pass(&Corpus::made(), 2 * PASS.limit);
    assert!(
        broken >= 2 * PASS.nanoseconds(),
        "a pass that worked twice its budget counted {broken} ns"
    );
    assert!(matches!(
        PASS.judged_where(
            &[Held {
                value: broken,
                alone: true
            }; 9],
            true
        ),
        Err(Broken::Over { .. })
    ));
}
