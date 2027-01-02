// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IDS-16, REQ-IDS-17, REQ-IDS-22. Technique: property.
//! Oracle: invariant.
//!
//! The intrusion detection engine's packet path driven by the input
//! (roadmap M5.256; section 7: every parser boundary, the defragmenter and
//! the flow table with their memory bounds as oracles): a sequence of
//! records, each a frame of any bytes, a fragment of IPv4 or IPv6 made from
//! the record's fields -- its datagram, offset, flag, protocol and bytes,
//! so that overlaps, gaps, tiny and late fragments reach the defragmenter
//! far more often than random bytes make them; an IPv6 one whose data
//! begins with a fragment header, so that a joined datagram is a fragment
//! again --, or a step of the clock.
//! Two networks share one table, each network's destinations joined by a
//! policy of their own.
//!
//! What holds after every record: the flow table never above its capacity,
//! its counts adding up (every flow made is active, expired, pruned or
//! evicted), the defragmenter's bytes -- an inner fragment's among them --
//! within its bound, the engine's counts of frames equal to the frames
//! handed, a fragment handed on only as it came and never followed, every
//! other packet no fragment, no frame making more joins than the layers of
//! fragmentation joined, and the discards the records say went unsaid never
//! more than were counted. After the last record, a clock a second on says
//! every one. Never a panic.
//!
//! The frames are anyone's on a served network. Its seed holds a query,
//! three overlapping IPv4 fragments, an IPv6 datagram of two and a clock
//! step.
//!
//! Checksums: a fragment's IPv4 header checksum is recomputed by
//! `checksummed` as its header is written, so that what is joined
//! is read as a target reads it; a raw frame's is whatever the input
//! says, read and said where it does not add up, never refused.

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_intrusion_detection::defragment::UnsaidDiscards;
use atomos_intrusion_detection::engine::{Carried, Engine, Limits, Observed};
use atomos_intrusion_detection::network::{Network, NetworkId, Networks};
use atomos_intrusion_detection::policy::Policy;
use atomos_intrusion_detection::{Moment, SECOND};

/// The memory the path is held to: small, so that the bounds are met.
const MEMORY: u64 = 256 << 10;

/// The engine, made once.
fn prepare() -> (Networks, Limits) {
    let mut networks = Networks::new();
    let prefix = |text: &str| text.parse().ok();
    let household = Network::new("household", prefix("192.168.1.0/24").into_iter().collect());
    let household = match prefix("198.51.100.0/24") {
        Some(destinations) => household.with_policy(destinations, Policy::Bsd),
        None => household,
    };
    let guests = Network::new("guests", prefix("2001:db8::/32").into_iter().collect());
    let guests = match prefix("2001:db8::/32") {
        Some(destinations) => guests.with_policy(destinations, Policy::First),
        None => guests,
    };
    let _ = networks.add(household);
    let _ = networks.add(guests);
    let mut limits = Limits::within(MEMORY);
    limits.fragments.ipv4_timeout = 2_000_000_000;
    limits.fragments.ipv6_timeout = 2_000_000_000;
    (networks, limits)
}

/// `header`'s IPv4 checksum set to the one that adds up over it.
fn checksummed(header: &mut [u8]) {
    header[10..12].copy_from_slice(&[0, 0]);
    let checksum = atomos_packet::checksum::checksum(header);
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
}

/// A frame of an IPv4 or IPv6 fragment from the record's fields.
fn fragment(fields: &[u8; 5], data: &[u8]) -> Vec<u8> {
    let identification = u16::from(fields[0] & 3);
    let offset = u16::from(fields[1]) * 8;
    let more = fields[2] & 1 == 1;
    // A fragment header (44) as the data's first header: a fragment inside
    // the datagram its fragments join.
    let protocol = [6, 17, 1, 47, 44, 44, 17, 6][usize::from(fields[2] >> 1 & 7)];
    let six = fields[3] & 1 == 1;
    let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
    if six {
        frame.extend_from_slice(&[0x86, 0xdd]);
        let length = u16::try_from(8 + data.len()).unwrap_or(u16::MAX);
        frame.extend_from_slice(&[0x60, 0, 0, 0]);
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(&[44, 64]);
        frame.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        frame.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let field = offset | u16::from(more);
        frame.extend_from_slice(&[protocol, 0]);
        frame.extend_from_slice(&field.to_be_bytes());
        frame.extend_from_slice(&u32::from(identification).to_be_bytes());
    } else {
        frame.extend_from_slice(&[0x08, 0x00]);
        let total = u16::try_from(20 + data.len()).unwrap_or(u16::MAX);
        let field = (offset / 8) | if more { 0x2000 } else { 0 };
        let mut header = vec![0x45, 0];
        header.extend_from_slice(&total.to_be_bytes());
        header.extend_from_slice(&identification.to_be_bytes());
        header.extend_from_slice(&field.to_be_bytes());
        header.extend_from_slice(&[64, protocol, 0, 0, 192, 168, 1, 10, 198, 51, 100, 7]);
        checksummed(&mut header);
        frame.extend_from_slice(&header);
    }
    frame.extend_from_slice(data);
    frame
}

/// One run: the records of the input, each checked after it is taken.
fn exercise(prepared: &(Networks, Limits), data: &[u8]) {
    let budget = Budget::new(BudgetLimits {
        bytes: MEMORY,
        work: u64::MAX,
    });
    let (networks, limits) = prepared;
    let Ok(mut engine) = Engine::new(networks.clone(), *limits, &budget) else {
        return;
    };
    let mut now = Moment(0);
    let mut handed = 0_u64;
    let mut unsaid = 0_u64;
    let whole = |observed: Observed<'_>| {
        let fragment = observed.packet.ip.is_some_and(|ip| ip.fragment.is_some());
        assert_eq!(fragment, observed.carried == Carried::Fragment);
        assert!(!fragment || observed.flow.is_none());
    };
    let mut rest = data;
    while let Some((&kind, tail)) = rest.split_first() {
        let joined = engine.counters().joined;
        let network = NetworkId(u16::from(kind >> 7));
        match kind & 3 {
            0 => {
                let Some((&length, tail)) = tail.split_first() else {
                    break;
                };
                let (frame, tail) = tail.split_at(usize::from(length).min(tail.len()));
                engine.observe(network, frame, None, now, whole);
                handed += 1;
                rest = tail;
            }
            1 => {
                let Some((fields, tail)) = tail.split_first_chunk::<5>() else {
                    break;
                };
                let length = usize::from(fields[4]) % 64;
                let (bytes, tail) = tail.split_at(length.min(tail.len()));
                engine.observe(network, &fragment(fields, bytes), None, now, whole);
                handed += 1;
                rest = tail;
            }
            _ => {
                let Some((&step, tail)) = tail.split_first() else {
                    break;
                };
                now = now.after(u64::from(step) * 100_000_000);
                unsaid += said(&engine.expire(now));
                rest = tail;
            }
        }
        let flows = engine.flows().counters();
        assert!(engine.flows().len() <= engine.flows().capacity());
        assert_eq!(
            flows.created,
            flows.active + flows.expired + flows.pruned + flows.evicted
        );
        assert!(engine.defragmenter().counters().held_bytes <= limits.fragments.memory);
        assert_eq!(engine.counters().frames, handed);
        assert!(unsaid <= engine.defragmenter().counters().discards_unsaid);
        assert!(engine.counters().joined - joined <= u64::from(Limits::FRAGMENT_LAYERS));
    }
    unsaid += said(&engine.expire(now.after(SECOND)));
    assert_eq!(unsaid, engine.defragmenter().counters().discards_unsaid);
}

/// The discards `records` say went unsaid.
fn said(records: &[UnsaidDiscards]) -> u64 {
    records.iter().map(|record| record.discards).sum()
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1), the
/// networks and limits made once.
fn main() {
    atomos_fuzz::run_with(prepare, exercise);
}
