// SPDX-License-Identifier: Apache-2.0

//! The flow table's properties over random packet sequences: it never
//! holds more than its capacity, every flow it began is held, expired,
//! pruned or evicted, and where nothing is removed each flow's counts are
//! a plain model's.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use atomos_budget::{Budget, Limits};
use atomos_intrusion_detection::Moment;
use atomos_intrusion_detection::decode::{
    Family, Ip, Packet, Tags, Tcp, TcpFlags, TcpOptions, Transport, Udp,
};
use atomos_intrusion_detection::event::Events;
use atomos_intrusion_detection::flow::{Direction, FlowLimits, FlowTable, cost};
use atomos_intrusion_detection::network::NetworkId;
use proptest::prelude::*;

/// One packet of a sequence: its network, its endpoints' numbers, its
/// ports, whether it is TCP, its TCP flags and how many seconds after the
/// one before it came.
#[derive(Debug, Clone, Copy)]
struct Step {
    network: u16,
    source: u8,
    destination: u8,
    ports: (u16, u16),
    tcp: bool,
    flags: u16,
    later: u64,
}

fn step() -> impl Strategy<Value = Step> {
    (
        0..2_u16,
        0..4_u8,
        0..4_u8,
        (0..3_u16, 0..3_u16),
        any::<bool>(),
        prop::sample::select(vec![
            0,
            TcpFlags::SYN,
            TcpFlags::FIN,
            TcpFlags::RST,
            TcpFlags::ACK,
        ]),
        0..40_u64,
    )
        .prop_map(
            |(network, source, destination, ports, tcp, flags, later)| Step {
                network,
                source,
                destination,
                ports,
                tcp,
                flags,
                later,
            },
        )
}

const HEADER: [u8; 20] = [0; 20];

/// An endpoint of the model: an address and a port.
type End = (IpAddr, u16);

/// A flow's key in the model: its network, whether it is TCP, and its
/// endpoints, the lower first.
type ModelKey = (u16, bool, End, End);

fn address(number: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, number))
}

/// The packet of `step`.
fn packet(step: Step) -> Packet<'static> {
    let transport = if step.tcp {
        Transport::Tcp(Tcp {
            source_port: step.ports.0,
            destination_port: step.ports.1,
            sequence: 0,
            acknowledgment: 0,
            flags: TcpFlags(step.flags),
            window: 0,
            urgent: 0,
            options: TcpOptions::default(),
            payload: &[],
        })
    } else {
        Transport::Udp(Udp {
            source_port: step.ports.0,
            destination_port: step.ports.1,
            payload: &[],
        })
    };
    Packet {
        source: [0; 6],
        tags: Tags::NONE,
        ethertype: 0x0800,
        ip: Some(Ip {
            family: Family::V4,
            source: address(step.source),
            destination: address(step.destination),
            protocol: if step.tcp { 6 } else { 17 },
            hop_limit: 64,
            header: &HEADER,
            payload: &[],
            fragment: None,
        }),
        transport,
        events: Events::NONE,
    }
}

fn table(flows: u64) -> FlowTable {
    FlowTable::new(FlowLimits::of(cost(flows)), &Budget::new(Limits::UNLIMITED)).expect("made")
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-IDS-16. Technique: property-based (invariant). Oracle:
    /// invariant (the table holds at most its capacity, and every flow
    /// begun is held, expired, pruned or evicted).
    #[test]
    fn no_sequence_of_packets_overfills_the_table_or_loses_a_flow_uncounted(
        steps in prop::collection::vec(step(), 1..300),
        sweeps in prop::collection::vec(any::<bool>(), 300),
    ) {
        let mut flows = table(8);
        let mut now = Moment(0);
        for (step, sweep) in steps.iter().zip(&sweeps) {
            now = now.after(step.later * 1_000_000_000);
            prop_assert!(flows.follow(NetworkId(step.network), &packet(*step), now).is_some());
            if *sweep {
                flows.expire(now);
            }
            let counters = flows.counters();
            prop_assert!(flows.len() <= flows.capacity());
            prop_assert_eq!(counters.active, flows.len() as u64);
            prop_assert_eq!(
                counters.created,
                counters.active + counters.expired + counters.pruned + counters.evicted
            );
            prop_assert!(counters.peak >= counters.active);
            prop_assert!(counters.peak <= flows.capacity() as u64);
        }
    }

    /// Verifies: REQ-IDS-16. Technique: property-based (model). Oracle:
    /// model (a map of each flow's normal key to its client and its
    /// counts by direction).
    #[test]
    fn where_nothing_is_removed_each_flow_counts_what_a_plain_model_counts(
        steps in prop::collection::vec(step(), 1..200),
    ) {
        let mut flows = table(512);
        let mut model: BTreeMap<ModelKey, (End, [u64; 2])> = BTreeMap::new();
        for step in &steps {
            let source = (address(step.source), step.ports.0);
            let destination = (address(step.destination), step.ports.1);
            let key = (step.network, step.tcp, source.min(destination), source.max(destination));
            let (client, counts) = model.entry(key).or_insert((source, [0; 2]));
            let index = usize::from(*client != source);
            counts[index] += 1;
            let followed = flows
                .follow(NetworkId(step.network), &packet(*step), Moment(0))
                .expect("followed");
            let flow = flows.get(followed.id).expect("a flow");
            prop_assert_eq!(followed.direction.index(), index);
            prop_assert_eq!((flow.client().address, flow.client().port), *client);
            prop_assert_eq!(flow.packets(Direction::ToServer), counts[0]);
            prop_assert_eq!(flow.packets(Direction::ToClient), counts[1]);
        }
        prop_assert_eq!(flows.len(), model.len());
        prop_assert_eq!(flows.counters().created, model.len() as u64);
    }
}
