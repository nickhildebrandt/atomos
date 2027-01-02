// SPDX-License-Identifier: Apache-2.0

//! The packet path whole: a frame decoded, a fragment joined into its
//! datagram as its destination joins it -- a fragment found inside a
//! joined datagram joined in turn, up to [`Limits::FRAGMENT_LAYERS`] --,
//! and the packet followed in its flow -- each step counted, each anomaly
//! counted by its event.
//!
//! What follows a packet -- the TCP stream, the application protocols and
//! the rules (roadmap M5.257-M5.259) -- is handed each packet with its flow
//! by [`Engine::observe`]; [`Engine::frame`] follows without a hand-over.

use std::net::IpAddr;

use atomos_budget::{Budget, Exhausted};
use atomos_syscall::net::packet::Tag;

use crate::Moment;
use crate::decode::{self, Family, Packet, Transport};
use crate::defragment::{DefragmentLimits, Defragmenter, UnsaidDiscards};
use crate::event::{DecodeEvent, Events};
use crate::flow::{FlowLimits, FlowTable, Followed};
use crate::network::{NetworkId, Networks};
use crate::policy::Policy;

/// The bounds of an engine's packet path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The flow table's.
    pub flows: FlowLimits,
    /// The defragmenter's.
    pub fragments: DefragmentLimits,
}

impl Limits {
    /// The most layers of fragmentation joined: a fragment, a fragment
    /// inside the datagram its fragments joined, and one inside that --
    /// two joins again. A sender puts no fragment header twice in one
    /// datagram (RFC 8200 section 4.1) and the decoder follows no tunnel,
    /// so a layer past the first is made to slip bytes past an inspector
    /// whose target joins it; the bound holds the work one fragment can
    /// cause to three joins of at most 65,535 bytes each, and a fragment
    /// past it is said ([`DecodeEvent::FragmentNestedTooDeep`]), never
    /// followed.
    pub const FRAGMENT_LAYERS: u8 = 3;

    /// The bounds of a packet path held to `memory` bytes -- the engine's
    /// part of the image's hardware record (Q-505) once roadmap M5.261
    /// derives it, its caller's until then --: four fifths for the
    /// flows, one fifth for the fragments waiting for their datagrams, as
    /// Suricata's memory caps of a router's class weigh the two (256 MiB
    /// and 64 MiB, research/suricata.md section 3.4), each with its
    /// default timeouts.
    #[must_use]
    pub fn within(memory: u64) -> Self {
        let fragments = memory / 5;
        Self {
            flows: FlowLimits::of(memory - fragments),
            fragments: DefragmentLimits {
                memory: fragments,
                ..DefragmentLimits::default()
            },
        }
    }
}

/// What the packet path has counted since its start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counters {
    /// Frames taken in.
    pub frames: u64,
    /// Their bytes.
    pub bytes: u64,
    /// Frames that held no IP packet that reads.
    pub not_ip: u64,
    /// IPv4 packets, fragments among them.
    pub ipv4: u64,
    /// IPv6 packets, fragments among them.
    pub ipv6: u64,
    /// Fragments, those found inside a joined datagram among them.
    pub fragments: u64,
    /// Datagrams joined from their fragments.
    pub joined: u64,
    /// TCP segments followed.
    pub tcp: u64,
    /// UDP datagrams followed.
    pub udp: u64,
    /// ICMP and ICMP for IPv6 messages followed.
    pub icmp: u64,
    /// Packets of another transport followed.
    pub other: u64,
    /// Each event, by its place in [`DecodeEvent::ALL`].
    pub events: [u64; DecodeEvent::ALL.len()],
}

impl Default for Counters {
    /// Nought of everything.
    fn default() -> Self {
        Self {
            frames: 0,
            bytes: 0,
            not_ip: 0,
            ipv4: 0,
            ipv6: 0,
            fragments: 0,
            joined: 0,
            tcp: 0,
            udp: 0,
            icmp: 0,
            other: 0,
            events: [0; DecodeEvent::ALL.len()],
        }
    }
}

impl Counters {
    /// How often `event` was said.
    #[must_use]
    pub fn event(&self, event: DecodeEvent) -> u64 {
        self.events[event as usize]
    }

    /// `events` counted.
    fn count(&mut self, events: Events) {
        for event in events.iter() {
            self.events[event as usize] += 1;
        }
    }

    /// A packet of `transport` counted.
    fn transport(&mut self, transport: &Transport<'_>) {
        match transport {
            Transport::Tcp(_) => self.tcp += 1,
            Transport::Udp(_) => self.udp += 1,
            Transport::Icmp(_) => self.icmp += 1,
            Transport::Other(_) | Transport::None => self.other += 1,
        }
    }
}

/// How a packet handed on came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carried {
    /// Whole, in one frame.
    Whole,
    /// A fragment of a datagram, in one frame, read no further than its
    /// network layer: handed on as it came, before it is joined, and
    /// followed in no flow.
    Fragment,
    /// A datagram joined from its fragments, which no frame carried whole.
    Joined,
}

/// A packet the path has followed, as it is handed on.
#[derive(Debug, Clone, Copy)]
pub struct Observed<'a> {
    /// The network it came on.
    pub network: NetworkId,
    /// The packet: a frame read, or a datagram joined from its fragments.
    pub packet: &'a Packet<'a>,
    /// How it came.
    pub carried: Carried,
    /// Its flow, where it has one: never a fragment's.
    pub flow: Option<Followed>,
}

/// The packet path of every network.
#[derive(Debug)]
pub struct Engine {
    networks: Networks,
    flows: FlowTable,
    defragmenter: Defragmenter,
    counters: Counters,
}

impl Engine {
    /// The path of `networks` held to `limits`, its memory reserved of
    /// `budget`.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] where the budget cannot hold the flow table.
    pub fn new(networks: Networks, limits: Limits, budget: &Budget) -> Result<Self, Exhausted> {
        let watched = networks.len();
        Ok(Self {
            networks,
            flows: FlowTable::new(limits.flows, budget)?,
            defragmenter: Defragmenter::new(limits.fragments, budget).watching(watched),
            counters: Counters::default(),
        })
    }

    /// The networks it watches.
    #[must_use]
    pub const fn networks(&self) -> &Networks {
        &self.networks
    }

    /// Its flow table.
    #[must_use]
    pub const fn flows(&self) -> &FlowTable {
        &self.flows
    }

    /// Its defragmenter.
    #[must_use]
    pub const fn defragmenter(&self) -> &Defragmenter {
        &self.defragmenter
    }

    /// What it counted.
    #[must_use]
    pub const fn counters(&self) -> &Counters {
        &self.counters
    }

    /// The frame `bytes` with the tag `tag`, read on `network` at `now`,
    /// decoded, joined and followed.
    pub fn frame(&mut self, network: NetworkId, bytes: &[u8], tag: Option<Tag>, now: Moment) {
        self.observe(network, bytes, tag, now, |_| {});
    }

    /// [`Engine::frame`], each packet followed -- the frame's own, or the
    /// datagram its fragment completed, a fragment inside that joined in
    /// turn -- handed to `visit` with its flow; a fragment's frame handed
    /// to it too, as it came, before the datagram it completes.
    pub fn observe(
        &mut self,
        network: NetworkId,
        bytes: &[u8],
        tag: Option<Tag>,
        now: Moment,
        mut visit: impl FnMut(Observed<'_>),
    ) {
        self.counters.frames += 1;
        self.counters.bytes += bytes.len() as u64;
        let mut packet = decode::read(bytes, tag);
        let Some(ip) = packet.ip else {
            self.counters.not_ip += 1;
            self.counters.count(packet.events);
            return;
        };
        match ip.family {
            Family::V4 => self.counters.ipv4 += 1,
            Family::V6 => self.counters.ipv6 += 1,
        }
        if ip.fragment.is_none() {
            self.follow(network, &packet, Carried::Whole, now, &mut visit);
            return;
        }
        self.counters.fragments += 1;
        visit(Observed {
            network,
            packet: &packet,
            carried: Carried::Fragment,
            flow: None,
        });
        let policy = self.policy(network, ip.destination);
        // A fragment header after an atomic one in the same packet, which
        // Linux refuses as it refuses one inside a joined datagram.
        let joined =
            if policy == Policy::Linux && packet.events.contains(DecodeEvent::Ipv6AtomicFragment) {
                self.defragmenter
                    .refuse_as_linux(network, &ip, now, &mut packet.events);
                None
            } else {
                self.defragmenter
                    .insert(network, &ip, policy, now, &mut packet.events)
            };
        self.counters.count(packet.events);
        if let Some(joined) = joined {
            self.follow_joined(network, &packet, ip.family, joined, now, &mut visit);
        }
    }

    /// `packet`, read on `network` at `now` and `carried` so, counted,
    /// followed in its flow and handed to `visit`.
    fn follow(
        &mut self,
        network: NetworkId,
        packet: &Packet<'_>,
        carried: Carried,
        now: Moment,
        visit: &mut impl FnMut(Observed<'_>),
    ) {
        self.counters.count(packet.events);
        self.counters.transport(&packet.transport);
        let flow = self.flows.follow(network, packet, now);
        visit(Observed {
            network,
            packet,
            carried,
            flow,
        });
    }

    /// The datagram `joined` of `family`, joined from fragments `frame`
    /// held, on `network` at `now`, followed and handed to `visit` -- where
    /// it holds a fragment header again, joined in turn up to
    /// [`Limits::FRAGMENT_LAYERS`], the datagram that completes followed;
    /// for a destination joined as Linux joins, discarded as Linux
    /// discards it.
    fn follow_joined(
        &mut self,
        network: NetworkId,
        frame: &Packet<'_>,
        family: Family,
        mut joined: Vec<u8>,
        now: Moment,
        visit: &mut impl FnMut(Observed<'_>),
    ) {
        let mut layers = 1;
        loop {
            self.counters.joined += 1;
            let mut events = Events::NONE;
            let (ip, transport) = decode::datagram(&joined, family, &mut events);
            // A fragment header inside a joined datagram -- a fragment's, or
            // an atomic one -- is only IPv6's, whose joined data begins past
            // the fragment header taken off (IPv4's joined header has its
            // fragment fields cleared): the datagram as sent held a second.
            let crossed = ip.filter(|ip| {
                ip.fragment.is_some() || events.contains(DecodeEvent::Ipv6AtomicFragment)
            });
            if let Some(inner) = crossed {
                events.insert(DecodeEvent::Ipv6DuplicateFragment);
                if self.policy(network, inner.destination) == Policy::Linux {
                    self.counters.fragments += u64::from(inner.fragment.is_some());
                    self.defragmenter
                        .refuse_as_linux(network, &inner, now, &mut events);
                    self.counters.count(events);
                    return;
                }
            }
            // No fragment, or behind an atomic fragment header: whole.
            let Some(inner) = ip.filter(|ip| ip.fragment.is_some()) else {
                let whole = Packet {
                    source: frame.source,
                    tags: frame.tags,
                    ethertype: frame.ethertype,
                    ip,
                    transport,
                    events,
                };
                self.follow(network, &whole, Carried::Joined, now, visit);
                return;
            };
            self.counters.fragments += 1;
            if layers == Limits::FRAGMENT_LAYERS {
                events.insert(DecodeEvent::FragmentNestedTooDeep);
                self.counters.count(events);
                return;
            }
            let policy = self.policy(network, inner.destination);
            let again = self
                .defragmenter
                .insert(network, &inner, policy, now, &mut events);
            self.counters.count(events);
            let Some(again) = again else {
                return;
            };
            joined = again;
            layers += 1;
        }
    }

    /// The policy `network` joins the fragments to `destination` by: the
    /// default's where the network is not watched.
    fn policy(&self, network: NetworkId, destination: IpAddr) -> Policy {
        self.networks
            .get(network)
            .map_or_else(Policy::default, |watched| watched.policy(destination))
    }

    /// The flows and datagrams idle past their timeouts at `now` given up,
    /// each datagram counted as said ([`DecodeEvent::FragmentTimeout`]),
    /// as one given up while a fragment came is; and each network's
    /// discards that went unsaid since its last record said by one
    /// ([`DecodeEvent::FragmentDiscardsUnsaid`]), once a second at most:
    /// the records said, in the order of their networks.
    pub fn expire(&mut self, now: Moment) -> Vec<UnsaidDiscards> {
        self.flows.expire(now);
        let given_up = self.defragmenter.expire(now) as u64;
        self.counters.events[DecodeEvent::FragmentTimeout as usize] += given_up;
        let unsaid = self.defragmenter.unsaid_discards(now);
        self.counters.events[DecodeEvent::FragmentDiscardsUnsaid as usize] += unsaid.len() as u64;
        unsaid
    }
}
