// SPDX-License-Identifier: Apache-2.0

//! The flow table's unit tests: the key of both directions, the states
//! and their timeouts, the capacity the memory holds, and emergency's
//! pruning and eviction, each counted. A module of its own, beside the
//! table whose lists it reads.

use std::net::IpAddr;

use atomos_budget::{Budget, Exhausted, Limits, Resource};

use super::{
    Direction, Endpoint, FlowCounters, FlowId, FlowKey, FlowLimits, FlowState, FlowTable,
    Lifetimes, Timeouts, buckets, capacity_of, cost,
};
use crate::decode::{Family, Ip, Packet, Tags, Tcp, TcpFlags, TcpOptions, Transport, Udp};
use crate::event::Events;
use crate::network::NetworkId;
use crate::{Moment, SECOND};

/// Twenty bytes of header, as an IPv4 packet's.
const HEADER: [u8; 20] = [0; 20];
/// A payload of ten bytes.
const PAYLOAD: [u8; 10] = [0; 10];

fn address(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

fn ip(protocol: u8, source: &str, destination: &str) -> Ip<'static> {
    Ip {
        family: Family::V4,
        source: address(source),
        destination: address(destination),
        protocol,
        hop_limit: 64,
        header: &HEADER,
        payload: &PAYLOAD,
        fragment: None,
    }
}

/// A TCP segment from `source`:`from` to `destination`:`to` with `flags`.
fn tcp(source: &str, from: u16, destination: &str, to: u16, flags: u16) -> Packet<'static> {
    Packet {
        source: [0; 6],
        tags: Tags::NONE,
        ethertype: 0x0800,
        ip: Some(ip(6, source, destination)),
        transport: Transport::Tcp(Tcp {
            source_port: from,
            destination_port: to,
            sequence: 0,
            acknowledgment: 0,
            flags: TcpFlags(flags),
            window: 0,
            urgent: 0,
            options: TcpOptions::default(),
            payload: &[],
        }),
        events: Events::NONE,
    }
}

/// A UDP datagram from `source`:`from` to `destination`:`to`.
fn udp(source: &str, from: u16, destination: &str, to: u16) -> Packet<'static> {
    Packet {
        source: [0; 6],
        transport: Transport::Udp(Udp {
            source_port: from,
            destination_port: to,
            payload: &[],
        }),
        ip: Some(ip(17, source, destination)),
        ..tcp(source, from, destination, to, 0)
    }
}

/// A packet of the protocol `protocol` and no ports.
fn portless(protocol: u8, source: &str, destination: &str) -> Packet<'static> {
    Packet {
        source: [0; 6],
        transport: Transport::Other(&[]),
        ip: Some(ip(protocol, source, destination)),
        ..tcp(source, 0, destination, 0, 0)
    }
}

fn budget() -> Budget {
    Budget::new(Limits::UNLIMITED)
}

/// A table of room for exactly `flows` flows.
fn table(flows: u64) -> FlowTable {
    let table = FlowTable::new(FlowLimits::of(cost(flows)), &budget()).expect("made");
    assert_eq!(table.capacity() as u64, flows);
    table
}

const NETWORK: NetworkId = NetworkId(0);

fn at(seconds: u64) -> Moment {
    Moment(seconds * SECOND)
}

/// Verifies: REQ-IDS-16. Technique: boundary. Oracle: specification.
#[test]
fn the_capacity_is_the_most_flows_the_memory_holds_by_the_cost_of_slab_and_index() {
    assert_eq!(buckets(0), 0);
    assert_eq!(buckets(1), 4);
    assert_eq!(buckets(3), 4);
    assert_eq!(buckets(4), 8);
    assert_eq!(buckets(7), 8);
    assert_eq!(buckets(8), 16);
    assert_eq!(buckets(14), 16);
    assert_eq!(buckets(15), 32);
    for flows in [1, 2, 3, 7, 100, 4_000, 1 << 20] {
        assert_eq!(capacity_of(cost(flows)), flows, "{flows}");
        assert!(cost(capacity_of(cost(flows) - 1)) < cost(flows));
    }
    assert_eq!(capacity_of(0), 0);
    assert!(cost(2) > cost(1));
}

/// Verifies: REQ-IDS-16. Technique: boundary. Oracle: specification.
#[test]
fn a_table_reserves_its_whole_memory_and_is_refused_where_the_budget_or_the_memory_cannot_hold_it()
{
    let budget = Budget::new(Limits {
        bytes: cost(10),
        work: u64::MAX,
    });
    let table = FlowTable::new(FlowLimits::of(cost(10)), &budget).expect("made");
    assert_eq!(budget.drawn(Resource::Bytes), cost(10));
    assert_eq!(
        FlowTable::new(FlowLimits::of(cost(1)), &budget).map(drop),
        Err(Exhausted {
            resource: Resource::Bytes,
            asked: cost(1),
            available: 0
        })
    );
    drop(table);
    assert_eq!(budget.drawn(Resource::Bytes), 0);
    assert_eq!(
        FlowTable::new(FlowLimits::of(cost(1) - 1), &budget).map(drop),
        Err(Exhausted {
            resource: Resource::Bytes,
            asked: cost(1),
            available: cost(1) - 1
        })
    );
}

/// Verifies: REQ-IDS-16. Technique: scenario. Oracle: specification.
#[test]
fn both_directions_of_a_flow_are_one_flow_its_first_sender_the_client() {
    let mut flows = table(8);
    assert!(flows.is_empty());
    let first = flows
        .follow(
            NETWORK,
            &tcp("10.0.0.9", 40_000, "10.0.0.1", 80, TcpFlags::SYN),
            at(1),
        )
        .expect("followed");
    assert!(first.created);
    assert_eq!(first.direction, Direction::ToServer);
    let answer = flows
        .follow(
            NETWORK,
            &tcp(
                "10.0.0.1",
                80,
                "10.0.0.9",
                40_000,
                TcpFlags::SYN | TcpFlags::ACK,
            ),
            at(2),
        )
        .expect("followed");
    assert_eq!((answer.id, answer.created), (first.id, false));
    assert_eq!(answer.direction, Direction::ToClient);
    let flow = flows.get(first.id).expect("a flow");
    let client = Endpoint {
        address: address("10.0.0.9"),
        port: 40_000,
    };
    let server = Endpoint {
        address: address("10.0.0.1"),
        port: 80,
    };
    assert_eq!((flow.client(), flow.server()), (client, server));
    assert_eq!(flow.key().low, server);
    assert_eq!(flow.network(), NETWORK);
    assert_eq!((flow.first_seen(), flow.last_seen()), (at(1), at(2)));
    assert_eq!(flow.packets(Direction::ToServer), 1);
    assert_eq!(flow.packets(Direction::ToClient), 1);
    assert_eq!(flow.bytes(Direction::ToServer), 30);
    assert_eq!(flow.bytes(Direction::ToClient), 30);
    assert_eq!(flow.state(), FlowState::Established);
    assert_eq!(flows.len(), 1);
    // The client is the higher endpoint here, the lower in the other case.
    let lower = flows
        .follow(NETWORK, &tcp("10.0.0.1", 1, "10.0.0.9", 2, 0), at(3))
        .expect("followed");
    let flow = flows.get(lower.id).expect("a flow");
    assert_eq!(flow.client().port, 1);
    assert_eq!(flow.server().port, 2);
}

/// Verifies: REQ-IDS-16. Technique: equivalence partitioning. Oracle:
/// specification.
#[test]
fn the_same_tuple_on_two_networks_or_two_virtual_networks_is_two_flows() {
    let mut flows = table(8);
    let packet = udp("10.0.0.9", 5353, "10.0.0.1", 53);
    let one = flows
        .follow(NetworkId(0), &packet, at(1))
        .expect("followed");
    let other = flows
        .follow(NetworkId(1), &packet, at(1))
        .expect("followed");
    assert!(one.created && other.created);
    assert_ne!(one.id, other.id);
    let frame = [
        &[
            2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x81, 0x00, 0x00, 0x07, 0x08, 0x00,
        ][..],
        &[
            0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 9, 10, 0, 0, 1,
        ],
        &[0x14, 0xe9, 0, 53, 0, 8, 0, 0],
    ]
    .concat();
    let tagged = crate::decode::read(&frame, None);
    assert_eq!(tagged.tags.ids(), [7]);
    let third = flows
        .follow(NetworkId(0), &tagged, at(1))
        .expect("followed");
    assert!(third.created);
    assert_eq!(flows.len(), 3);
    assert_eq!(
        flows.follow(NetworkId(0), &packet, at(2)).map(|f| f.id),
        Some(one.id)
    );
}

/// Verifies: REQ-IDS-16. Technique: equivalence partitioning. Oracle:
/// specification.
#[test]
fn a_packet_without_ip_has_no_flow_and_one_without_ports_is_keyed_by_its_addresses() {
    let mut flows = table(8);
    let mut nothing = udp("10.0.0.9", 1, "10.0.0.1", 2);
    nothing.ip = None;
    assert_eq!(flows.follow(NETWORK, &nothing, at(1)), None);
    let ping = portless(1, "10.0.0.9", "10.0.0.1");
    let echo = portless(1, "10.0.0.1", "10.0.0.9");
    let one = flows.follow(NETWORK, &ping, at(1)).expect("followed");
    let back = flows.follow(NETWORK, &echo, at(2)).expect("followed");
    assert_eq!((one.id, back.direction), (back.id, Direction::ToClient));
    let flow = flows.get(one.id).expect("a flow");
    assert_eq!((flow.client().port, flow.server().port), (0, 0));
    assert_eq!(flow.state(), FlowState::Established);
    assert_eq!(flows.get(FlowId(7)), None);
    assert_eq!(flows.get(FlowId(u32::MAX)), None);
}

/// Verifies: REQ-IDS-16. Technique: state transition. Oracle:
/// specification.
#[test]
fn tcp_closes_on_a_reset_or_a_finish_both_ways_and_stays_closed() {
    let mut flows = table(8);
    let state = |flows: &FlowTable, id| flows.get(id).map(super::Flow::state);
    let reset = flows
        .follow(
            NETWORK,
            &tcp("10.0.0.9", 1, "10.0.0.1", 2, TcpFlags::SYN),
            at(1),
        )
        .expect("followed")
        .id;
    assert_eq!(state(&flows, reset), Some(FlowState::New));
    flows.follow(
        NETWORK,
        &tcp("10.0.0.1", 2, "10.0.0.9", 1, TcpFlags::RST),
        at(1),
    );
    assert_eq!(state(&flows, reset), Some(FlowState::Closed));
    flows.follow(
        NETWORK,
        &tcp("10.0.0.9", 1, "10.0.0.1", 2, TcpFlags::SYN),
        at(2),
    );
    assert_eq!(state(&flows, reset), Some(FlowState::Closed));

    let finished = flows
        .follow(
            NETWORK,
            &tcp("10.0.0.9", 3, "10.0.0.1", 4, TcpFlags::ACK),
            at(1),
        )
        .expect("followed")
        .id;
    flows.follow(
        NETWORK,
        &tcp("10.0.0.1", 4, "10.0.0.9", 3, TcpFlags::ACK),
        at(1),
    );
    assert_eq!(state(&flows, finished), Some(FlowState::Established));
    let fin = TcpFlags::FIN | TcpFlags::ACK;
    flows.follow(NETWORK, &tcp("10.0.0.9", 3, "10.0.0.1", 4, fin), at(1));
    flows.follow(NETWORK, &tcp("10.0.0.9", 3, "10.0.0.1", 4, fin), at(1));
    assert_eq!(state(&flows, finished), Some(FlowState::Established));
    flows.follow(NETWORK, &tcp("10.0.0.1", 4, "10.0.0.9", 3, fin), at(1));
    assert_eq!(state(&flows, finished), Some(FlowState::Closed));
    // UDP's flags are none: a datagram never closes its flow.
    let datagrams = flows
        .follow(NETWORK, &udp("10.0.0.9", 5, "10.0.0.1", 6), at(1))
        .expect("followed")
        .id;
    flows.follow(NETWORK, &udp("10.0.0.1", 6, "10.0.0.9", 5), at(1));
    assert_eq!(state(&flows, datagrams), Some(FlowState::Established));
}

/// Verifies: REQ-IDS-16. Technique: boundary. Oracle: specification.
#[test]
fn each_flow_expires_by_its_protocol_s_and_state_s_timeout_and_not_before() {
    let mut flows = table(16);
    let syn = TcpFlags::SYN;
    // One flow of each class and state, every one last seen at second 0.
    let tcp_new = flows.follow(NETWORK, &tcp("10.0.0.9", 1, "10.0.0.1", 1, syn), at(0));
    let tcp_established = flows.follow(NETWORK, &tcp("10.0.0.9", 2, "10.0.0.1", 2, 0), at(0));
    flows.follow(NETWORK, &tcp("10.0.0.1", 2, "10.0.0.9", 2, 0), at(0));
    let tcp_closed = flows.follow(
        NETWORK,
        &tcp("10.0.0.9", 3, "10.0.0.1", 3, TcpFlags::RST),
        at(0),
    );
    let udp_new = flows.follow(NETWORK, &udp("10.0.0.9", 4, "10.0.0.1", 4), at(0));
    let icmp_new = flows.follow(NETWORK, &portless(58, "10.0.0.9", "10.0.0.1"), at(0));
    let other_new = flows.follow(NETWORK, &portless(47, "10.0.0.9", "10.0.0.1"), at(0));
    let ids: Vec<FlowId> = [
        tcp_new,
        tcp_established,
        tcp_closed,
        udp_new,
        icmp_new,
        other_new,
    ]
    .into_iter()
    .map(|followed| followed.expect("followed").id)
    .collect();
    assert_eq!(flows.len(), 6);
    assert_eq!(flows.expire(Moment(30 * SECOND - 1)), 0);
    // UDP's, ICMP's and the other protocol's new flows expire at 30 s.
    assert_eq!(flows.expire(at(30)), 3);
    for id in &ids[3..] {
        assert_eq!(flows.get(*id), None);
    }
    assert_eq!(flows.expire(Moment(60 * SECOND - 1)), 0);
    // TCP's new and closed flows at a minute.
    assert_eq!(flows.expire(at(60)), 2);
    assert!(flows.get(ids[1]).is_some());
    assert_eq!(flows.expire(Moment(600 * SECOND - 1)), 0);
    assert_eq!(flows.expire(at(600)), 1);
    assert!(flows.is_empty());
    let counters = flows.counters();
    assert_eq!(
        (counters.created, counters.expired, counters.active),
        (6, 6, 0)
    );
    assert_eq!(counters.peak, 6);
    assert_eq!(counters.emergencies, 0);
}

/// Verifies: REQ-IDS-16. Technique: scenario. Oracle: specification.
#[test]
fn a_packet_moves_its_flow_to_the_newest_end_so_the_idlest_expires_first() {
    let mut flows = table(8);
    let first = flows
        .follow(NETWORK, &udp("10.0.0.9", 1, "10.0.0.1", 1), at(0))
        .expect("f")
        .id;
    let second = flows
        .follow(NETWORK, &udp("10.0.0.9", 2, "10.0.0.1", 2), at(5))
        .expect("f")
        .id;
    let third = flows
        .follow(NETWORK, &udp("10.0.0.9", 3, "10.0.0.1", 3), at(10))
        .expect("f")
        .id;
    // The second, between the others on its list, is seen again: taken
    // out of the middle.
    flows.follow(NETWORK, &udp("10.0.0.9", 2, "10.0.0.1", 2), at(20));
    // And the newest seen again: taken off the newest end.
    flows.follow(NETWORK, &udp("10.0.0.9", 2, "10.0.0.1", 2), at(21));
    assert_eq!(flows.expire(at(30)), 1);
    assert_eq!(flows.get(first), None);
    assert_eq!(flows.expire(at(40)), 1);
    assert_eq!(flows.get(third), None);
    assert!(flows.get(second).is_some());
    assert_eq!(flows.expire(at(51)), 1);
    assert!(flows.is_empty());
    // A slot freed is given to the next flow.
    let again = flows
        .follow(NETWORK, &udp("10.0.0.9", 9, "10.0.0.1", 9), at(60))
        .expect("f");
    assert!(again.id.0 < 3);
}

/// Verifies: REQ-IDS-16. Technique: boundary. Oracle: specification.
#[test]
fn a_full_table_prunes_by_the_emergency_timeouts_and_counts_it() {
    let mut flows = table(4);
    for port in 0..4 {
        flows.follow(NETWORK, &udp("10.0.0.9", port, "10.0.0.1", 1), at(0));
    }
    flows.follow(NETWORK, &udp("10.0.0.9", 0, "10.0.0.1", 1), at(5));
    assert_eq!(flows.counters().emergencies, 0);
    // At second 10 the three flows idle since 0 are past the emergency
    // timeout of a new flow; the one seen at 5 is not.
    let fifth = flows
        .follow(NETWORK, &udp("10.0.0.9", 9, "10.0.0.1", 1), at(10))
        .expect("f");
    assert!(fifth.created);
    assert_eq!(flows.len(), 2);
    assert_eq!(
        flows.counters(),
        FlowCounters {
            created: 5,
            expired: 0,
            pruned: 3,
            evicted: 0,
            emergencies: 1,
            active: 2,
            peak: 4,
        }
    );
    // In emergency the table expires by the emergency timeouts, and
    // leaves it once below seven tenths of its capacity.
    assert_eq!(flows.expire(at(15)), 1);
    assert_eq!(flows.counters().pruned, 4);
    assert_eq!(flows.len(), 1);
    // Out of emergency, the normal timeouts again: the new flow seen at
    // second 10 outlives the emergency's ten seconds.
    assert_eq!(flows.expire(at(20)), 0);
    assert_eq!(flows.len(), 1);
}

/// Verifies: REQ-IDS-16. Technique: boundary. Oracle: specification.
#[test]
fn a_full_table_with_nothing_idle_evicts_its_idlest_flow_and_counts_it() {
    let mut flows = table(3);
    let established = |flows: &mut FlowTable, port, second| {
        flows.follow(
            NETWORK,
            &tcp("10.0.0.9", port, "10.0.0.1", 1, 0),
            at(second),
        );
        flows.follow(
            NETWORK,
            &tcp("10.0.0.1", 1, "10.0.0.9", port, 0),
            at(second),
        );
    };
    established(&mut flows, 2, 1);
    established(&mut flows, 1, 2);
    let new = flows
        .follow(NETWORK, &udp("10.0.0.9", 3, "10.0.0.1", 1), at(3))
        .expect("f");
    let fourth = flows
        .follow(NETWORK, &udp("10.0.0.9", 4, "10.0.0.1", 1), at(4))
        .expect("f");
    assert!(fourth.created);
    // The established flow seen last at second 1 was the idlest.
    let ports: Vec<u16> = (0..4)
        .filter_map(|slot| flows.get(FlowId(slot)))
        .map(|flow| flow.client().port)
        .collect();
    assert_eq!(ports.len(), 3);
    assert!(!ports.contains(&2) && ports.contains(&1));
    assert!(flows.get(new.id).is_some());
    let counters = flows.counters();
    assert_eq!(
        (counters.evicted, counters.pruned, counters.emergencies),
        (1, 0, 1)
    );
    // A second flow in the same emergency is not a second emergency.
    flows.follow(NETWORK, &udp("10.0.0.9", 5, "10.0.0.1", 1), at(5));
    assert_eq!(flows.counters().emergencies, 1);
    assert_eq!(flows.counters().evicted, 2);
    // Still full: the table stays in emergency until it holds less, and a
    // flow made room for then is no second emergency.
    assert_eq!(flows.expire(at(6)), 0);
    flows.follow(NETWORK, &udp("10.0.0.9", 6, "10.0.0.1", 1), at(7));
    assert_eq!(flows.counters().emergencies, 1);
    assert_eq!(flows.counters().evicted, 3);
}

/// Verifies: REQ-IDS-16. Technique: equivalence partitioning. Oracle:
/// specification.
#[test]
fn the_timeouts_are_in_seconds_and_suricata_s_defaults() {
    assert_eq!(
        Lifetimes::seconds(1, 2, 3),
        Lifetimes {
            new: SECOND,
            established: 2 * SECOND,
            closed: 3 * SECOND
        }
    );
    assert_eq!(Lifetimes::seconds(u64::MAX, 0, 0).new, u64::MAX);
    assert_eq!(Timeouts::NORMAL.tcp, Lifetimes::seconds(60, 600, 60));
    // Suricata 8.0.2's `suricata.yaml.in`, `flow-timeouts`: TCP's
    // `emergency-new` 5, `emergency-established` 100, `emergency-closed`
    // 10; UDP's and ICMP's 10 and 100.
    assert_eq!(Timeouts::EMERGENCY.tcp, Lifetimes::seconds(5, 100, 10));
    assert_eq!(
        (
            Timeouts::EMERGENCY.udp.new,
            Timeouts::EMERGENCY.udp.established
        ),
        (10 * SECOND, 100 * SECOND)
    );
    assert_eq!(Timeouts::EMERGENCY.icmp, Timeouts::EMERGENCY.udp);
    let limits = FlowLimits::of(7);
    assert_eq!(
        (limits.memory, limits.timeouts, limits.emergency),
        (7, Timeouts::NORMAL, Timeouts::EMERGENCY)
    );
    assert_eq!(Direction::ToServer.index(), 0);
    assert_eq!(Direction::ToClient.index(), 1);
}

/// Verifies: REQ-IDS-16. Technique: equivalence partitioning. Oracle:
/// specification.
#[test]
fn a_key_orders_its_endpoints_and_says_which_way_the_packet_went() {
    let one = Endpoint {
        address: address("10.0.0.1"),
        port: 9,
    };
    let two = Endpoint {
        address: address("10.0.0.1"),
        port: 10,
    };
    let (key, downward) = FlowKey::of(NETWORK, Tags::NONE, 17, two, one);
    assert!(downward);
    assert_eq!((key.low, key.high), (one, two));
    let (same, upward) = FlowKey::of(NETWORK, Tags::NONE, 17, one, two);
    assert!(!upward);
    assert_eq!(same, key);
}
