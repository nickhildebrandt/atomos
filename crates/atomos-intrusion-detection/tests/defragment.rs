// SPDX-License-Identifier: Apache-2.0

//! The defragmenter held to its policies' definition over any cut of any
//! datagram: fragments overlapping, reordered, sent twice and sent again
//! with other bytes are joined, byte by byte, as a naive model of the
//! policy's definition joins them in the order they came -- Linux's by a
//! model of the kernel's own rules, its runs, its ends and its discards --;
//! its memory never passes its bound; and no fragment, however it is made,
//! panics it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use atomos_budget::{Budget, Limits};
use atomos_intrusion_detection::Moment;
use atomos_intrusion_detection::decode::{Family, Fragment, Ip};
use atomos_intrusion_detection::defragment::{DefragmentLimits, Defragmenter};
use atomos_intrusion_detection::event::Events;
use atomos_intrusion_detection::network::NetworkId;
use atomos_intrusion_detection::policy::Policy;
use proptest::collection::vec;
use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};
use proptest::sample::select;
use proptest::strategy::{Just, Strategy};

/// A fragment of the tests': its first place, the place past its last,
/// whether its bytes are the datagram's or others.
type Cut = (usize, usize, bool);

/// The header of a fragment of `version`: IPv4's twenty bytes, IPv6's
/// forty, each of GRE (47), whose data no transport reads.
fn header(family: Family) -> Vec<u8> {
    match family {
        Family::V4 => {
            let mut header = vec![0x45, 0, 0, 20, 0, 1, 0x20, 0, 64, 47, 0, 0];
            header.extend_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
            header
        }
        Family::V6 => {
            let mut header = vec![0x60, 0, 0, 0, 0, 0, 44, 64];
            header.extend_from_slice(&[0x20, 1, 0x0d, 0xb8]);
            header.extend_from_slice(&[0; 11]);
            header.push(1);
            header.extend_from_slice(&[0x20, 1, 0x0d, 0xb8]);
            header.extend_from_slice(&[0; 11]);
            header.push(2);
            header
        }
    }
}

/// The fragment of `version` and datagram `identification` with `data` at
/// `offset`, laid on `defragmenter` by `policy` at `now`.
#[expect(
    clippy::too_many_arguments,
    reason = "a fragment's every field, each its own"
)]
fn lay(
    defragmenter: &mut Defragmenter,
    family: Family,
    identification: u32,
    offset: u16,
    more: bool,
    data: &[u8],
    policy: Policy,
    now: Moment,
) -> Option<Vec<u8>> {
    let header = header(family);
    let (source, destination) = match family {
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
        family,
        source,
        destination,
        protocol: 47,
        hop_limit: 64,
        header: &header,
        payload: data,
        fragment: Some(Fragment {
            identification,
            offset,
            more,
            protocol: 47,
            protocol_at: if family == Family::V4 { 9 } else { 6 },
        }),
    };
    let mut events = Events::NONE;
    defragmenter.insert(NetworkId(0), &ip, policy, now, &mut events)
}

/// The naive model: each fragment of `cuts`, in their order, laid byte by
/// byte over a datagram of `data`'s length by `policy`'s definition --
/// a byte no fragment holds is taken, a byte one holds is the newer's
/// where the policy says so of the holder's range and the newer's --:
/// the datagram's bytes and the fragment after which it was whole (every
/// byte held, its last fragment and its first come).
fn model(data: &[u8], cuts: &[Cut], policy: Policy) -> Option<(usize, Vec<u8>)> {
    let mut bytes = vec![0_u8; data.len()];
    let mut holders: Vec<Option<(u32, u32)>> = vec![None; data.len()];
    let (mut first, mut last) = (false, false);
    for (step, &(offset, past, other)) in cuts.iter().enumerate() {
        let range = (to_u32(offset), to_u32(past));
        for place in offset..past {
            let byte = data[place] ^ if other { 0x5a } else { 0 };
            let taken = match holders[place] {
                None => true,
                Some(original) => policy.newer_wins(original, range),
            };
            if taken {
                bytes[place] = byte;
                holders[place] = Some(range);
            }
        }
        first |= offset == 0;
        last |= past == data.len();
        if first && last && holders.iter().all(Option::is_some) {
            return Some((step, bytes));
        }
    }
    None
}

/// A place as the policies take it.
/// The model of Linux's rules (Linux 7.3.10's `ip_frag_queue`,
/// `ip6_frag_queue` and `inet_frag_queue_insert`, restated over a list of
/// runs): each fragment of `cuts`, in their order, over a datagram of
/// `data`'s length of `family` -- an IPv4 fragment that is not the last
/// cut to a multiple of eight, an IPv6 one not a multiple discarding; ends
/// that disagree, a fragment of no byte and one over places held but
/// within no one run discarding; one within a run ignored --, a discard
/// beginning the datagram anew: its bytes and the fragment after which it
/// was whole, or `None`.
fn linux_model(data: &[u8], cuts: &[Cut], family: Family) -> Option<(usize, Vec<u8>)> {
    /// A datagram as Linux holds it.
    #[derive(Default)]
    struct Queue {
        runs: Vec<(usize, usize)>,
        last_run: Option<usize>,
        tail: Option<usize>,
        length: usize,
        last_in: bool,
        first_in: bool,
        meat: usize,
        bytes: Vec<u8>,
    }
    let mut queue = Queue::default();
    for (step, &(offset, past, other)) in cuts.iter().enumerate() {
        let more = past != data.len();
        let mut end = past;
        let fresh = || Queue::default();
        if more {
            if end % 8 != 0 {
                if family == Family::V6 {
                    queue = fresh();
                    continue;
                }
                end -= end % 8;
            }
            if end > queue.length {
                if queue.last_in {
                    queue = fresh();
                    continue;
                }
                queue.length = end;
            }
        } else {
            if end < queue.length || (queue.last_in && end != queue.length) {
                queue = fresh();
                continue;
            }
            queue.last_in = true;
            queue.length = end;
        }
        if end <= offset {
            queue = fresh();
            continue;
        }
        match queue.tail {
            None => {
                queue.runs.push((offset, end));
                queue.last_run = Some(queue.runs.len() - 1);
                queue.tail = Some(end);
            }
            Some(tail) if tail < end => {
                if offset < tail {
                    queue = fresh();
                    continue;
                }
                if offset == tail {
                    let last = queue.last_run.expect("a run at the tail");
                    queue.runs[last].1 = end;
                } else {
                    queue.runs.push((offset, end));
                    queue.last_run = Some(queue.runs.len() - 1);
                }
                queue.tail = Some(end);
            }
            Some(_) => {
                let met = queue
                    .runs
                    .iter()
                    .find(|(start, run_end)| *start < end && *run_end > offset);
                match met {
                    Some(&(start, run_end)) if offset >= start && end <= run_end => continue,
                    Some(_) => {
                        queue = fresh();
                        continue;
                    }
                    None => queue.runs.push((offset, end)),
                }
            }
        }
        if queue.bytes.len() < end {
            queue.bytes.resize(end, 0);
        }
        for place in offset..end {
            queue.bytes[place] = data[place] ^ if other { 0x5a } else { 0 };
        }
        queue.meat += end - offset;
        queue.first_in |= offset == 0;
        if queue.first_in && queue.last_in && queue.meat == queue.length {
            queue.bytes.truncate(queue.length);
            return Some((step, queue.bytes));
        }
    }
    None
}

fn to_u32(place: usize) -> u32 {
    u32::try_from(place).expect("a datagram's place")
}

/// A datagram's bytes and fragments of it: a cut of it into pieces that
/// cover it, and pieces more anywhere in it, some with other bytes, all
/// in any order.
fn datagrams() -> impl Strategy<Value = (Vec<u8>, Vec<Cut>)> {
    vec(any::<u8>(), 1..600).prop_flat_map(|data| {
        let length = data.len();
        let cuts = vec(1..length.max(2), 0..8);
        let extras = vec((0..length, 1..200_usize, any::<bool>()), 0..12);
        (Just(data), cuts, extras).prop_flat_map(move |(data, mut points, extras)| {
            points.retain(|point| *point < length);
            points.push(0);
            points.push(length);
            points.sort_unstable();
            points.dedup();
            let mut cuts: Vec<Cut> = points
                .windows(2)
                .map(|pair| (pair[0], pair[1], false))
                .collect();
            cuts.extend(
                extras
                    .into_iter()
                    .map(|(offset, size, other)| (offset, (offset + size).min(length), other)),
            );
            (Just(data), Just(cuts).prop_shuffle())
        })
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-IDS-17. Technique: property. Oracle: model.
    #[test]
    fn any_cut_of_any_datagram_is_joined_as_its_policy_s_definition_joins_it(
        (data, cuts) in datagrams(),
        policy in select(Policy::ALL.to_vec()),
        family in select(vec![Family::V4, Family::V6]),
    ) {
        let expected = if policy == Policy::Linux {
            linux_model(&data, &cuts, family)
        } else {
            model(&data, &cuts, policy)
        };
        let mut defragmenter = Defragmenter::new(
            DefragmentLimits::default(),
            &Budget::new(Limits::UNLIMITED),
        );
        let mut joined = None;
        for (step, &(offset, past, other)) in cuts.iter().enumerate() {
            let bytes: Vec<u8> = data[offset..past]
                .iter()
                .map(|byte| byte ^ if other { 0x5a } else { 0 })
                .collect();
            let more = past != data.len();
            let offset = u16::try_from(offset).expect("short");
            if let Some(out) = lay(&mut defragmenter, family, 1, offset, more, &bytes, policy, Moment(0)) {
                joined = Some((step, out));
                break;
            }
        }
        let header = if family == Family::V4 { 20 } else { 40 };
        let joined = joined.map(|(step, out)| (step, out[header..].to_vec()));
        // A datagram joined is forgotten; Linux's discard may leave the
        // fragments after it a datagram that never becomes whole.
        if joined.is_some() || policy != Policy::Linux {
            prop_assert_eq!(defragmenter.counters().held_bytes, 0);
        }
        prop_assert_eq!(joined, expected);
    }

    /// Verifies: REQ-IDS-17. Technique: property. Oracle: relation.
    #[test]
    fn the_memory_held_never_passes_the_bound(
        memory in 0_u64..20_000,
        fragments in vec((0_u32..6, 0_u16..2_000, 0_usize..700, any::<bool>(), 0_u64..5), 1..60),
    ) {
        let limits = DefragmentLimits {
            memory,
            ipv4_timeout: 2_000_000_000,
            ..DefragmentLimits::default()
        };
        let mut defragmenter = Defragmenter::new(limits, &Budget::new(Limits::UNLIMITED));
        let mut now = Moment(0);
        for (identification, offset, length, more, seconds) in fragments {
            now = now.after(seconds * 1_000_000_000);
            let data = vec![0x11; length];
            lay(&mut defragmenter, Family::V4, identification, offset, more, &data, Policy::Linux, now);
            let counters = defragmenter.counters();
            prop_assert!(counters.held_bytes <= memory, "{} above {memory}", counters.held_bytes);
        }
    }

    /// Verifies: REQ-IDS-17. Technique: property. Oracle: crash.
    #[test]
    fn no_fragment_however_made_panics_the_defragmenter(
        fragments in vec(
            (
                select(vec![Family::V4, Family::V6]),
                vec(any::<u8>(), 0..80),
                vec(any::<u8>(), 0..300),
                any::<u16>(),
                any::<bool>(),
                any::<u8>(),
                any::<u16>(),
                0_u32..3,
            ),
            1..30,
        ),
        policy in select(Policy::ALL.to_vec()),
    ) {
        let mut defragmenter = Defragmenter::new(
            DefragmentLimits { memory: 1 << 20, ..DefragmentLimits::default() },
            &Budget::new(Limits::UNLIMITED),
        );
        for (family, header, payload, offset, more, protocol, protocol_at, identification) in fragments {
            let ip = Ip {
                family,
                source: IpAddr::V4(Ipv4Addr::LOCALHOST),
                destination: IpAddr::V4(Ipv4Addr::LOCALHOST),
                protocol,
                hop_limit: 0,
                header: &header,
                payload: &payload,
                fragment: Some(Fragment { identification, offset, more, protocol, protocol_at }),
            };
            let mut events = Events::NONE;
            if let Some(joined) = defragmenter.insert(NetworkId(0), &ip, policy, Moment(0), &mut events) {
                prop_assert!(joined.len() >= header.len());
            }
        }
        prop_assert!(defragmenter.counters().held_bytes <= 1 << 20);
    }
}
