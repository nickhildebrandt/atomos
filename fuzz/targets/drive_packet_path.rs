// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IDS-16, REQ-IDS-17. Technique: property. Oracle:
//! invariant.
//!
//! The intrusion detection engine's packet path driven by the input
//! (roadmap M5.256; section 7: every parser boundary, the defragmenter and
//! the flow table with their memory bounds as oracles): a sequence of
//! records, each a frame of any bytes, a fragment of IPv4 or IPv6 made from
//! the record's fields -- its datagram, offset, flag, protocol and bytes,
//! so that overlaps, gaps, tiny and late fragments reach the defragmenter
//! far more often than random bytes make them --, or a step of the clock.
//! Two networks share one table, each network's destinations joined by a
//! policy of their own.
//!
//! What holds after every record: the flow table never above its capacity,
//! its counts adding up (every flow made is active, expired, pruned or
//! evicted), the defragmenter's bytes within its bound, and the engine's
//! counts of frames equal to the frames handed. Never a panic.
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
use atomos_intrusion_detection::Moment;
use atomos_intrusion_detection::engine::{Engine, Limits};
use atomos_intrusion_detection::network::{Network, NetworkId, Networks};
use atomos_intrusion_detection::policy::Policy;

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
    let protocol = [6, 17, 1, 47][usize::from(fields[2] >> 1 & 3)];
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
    let mut rest = data;
    while let Some((&kind, tail)) = rest.split_first() {
        let network = NetworkId(u16::from(kind >> 7));
        match kind & 3 {
            0 => {
                let Some((&length, tail)) = tail.split_first() else {
                    break;
                };
                let (frame, tail) = tail.split_at(usize::from(length).min(tail.len()));
                engine.frame(network, frame, None, now);
                handed += 1;
                rest = tail;
            }
            1 => {
                let Some((fields, tail)) = tail.split_first_chunk::<5>() else {
                    break;
                };
                let length = usize::from(fields[4]) % 64;
                let (bytes, tail) = tail.split_at(length.min(tail.len()));
                engine.frame(network, &fragment(fields, bytes), None, now);
                handed += 1;
                rest = tail;
            }
            _ => {
                let Some((&step, tail)) = tail.split_first() else {
                    break;
                };
                now = now.after(u64::from(step) * 100_000_000);
                engine.expire(now);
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
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1), the
/// networks and limits made once.
fn main() {
    atomos_fuzz::run_with(prepare, exercise);
}
