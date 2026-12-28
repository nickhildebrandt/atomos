// SPDX-License-Identifier: Apache-2.0

//! One table of flows for every network the engine watches (strand C
//! section 2 of the study ownids): a flow is keyed by the network its
//! frames came on, their virtual networks' tags, the transport protocol and
//! its two endpoints, so that the same five-tuple seen on two networks is
//! two flows -- each judged by its own network's `HOME_NET`, as a tenant per
//! network would judge it -- at the memory of one table.
//!
//! **Memory.** The table is held to a bound in bytes: at its making it
//! computes how many flows the bound holds ([`FlowTable::capacity`]) and
//! reserves all of it from the engine's [`Budget`], so that a flood finds
//! the bound, never the budget of another part. It allocates as flows come,
//! never past what it reserved: the slab grows by at most its length and
//! never past the capacity, and the index -- std's `HashMap` -- grows as
//! std's table does, to at most the buckets [`cost`] counts. Allocated at
//! once, the index of a router's 51 MiB spread a few thousand flows over
//! 20 MiB, each first touch of a page a fault and each lookup a miss of
//! every cache: a pass over the packet path's corpus took twice its budget
//! (`tests/budgets.rs`). A flow costs its slot in the slab and its share of
//! the index: the index holds at most twice the capacity, so that the
//! tombstones of flows removed are rehashed in place once it is full
//! (std's table, hashbrown, rehashes in place while it holds at most half
//! its room, and otherwise grows); its buckets are the next power of two
//! above eight sevenths of that, each a key, a slot's number and a control
//! byte ([`cost`]). The index is keyed by std's `RandomState`, `SipHash`
//! under a key of the process's own, so that no sender can choose tuples
//! that fall into one bucket.
//!
//! **Expiry.** A flow idle its timeout or longer is expired, as
//! Suricata expires one. The timeout
//! is its protocol's and its state's ([`Timeouts`]): new until both
//! directions have carried a packet, established then, closed once TCP has
//! been reset or finished both ways. Each pair of protocol class and state
//! keeps its flows on a list of its own, ordered by when each was last
//! seen, so that [`FlowTable::expire`] walks each list from its idlest end
//! and stops at the first flow still within its timeout: its work is the
//! flows it expires.
//!
//! **Exhaustion is said, never silent.** A new flow that finds the table
//! full puts it into emergency ([`FlowCounters::emergencies`]): every
//! list is pruned by the shorter emergency timeouts
//! ([`FlowCounters::pruned`]), and if none was idle that long, the flow
//! idle the longest is evicted ([`FlowCounters::evicted`]). While in
//! emergency, [`FlowTable::expire`] prunes by the emergency timeouts; the
//! table leaves emergency once it holds less than seven tenths of its
//! capacity.

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::net::IpAddr;

use atomos_budget::{Budget, Exhausted, Reservation, Resource};

use crate::decode::{Packet, Tags, TcpFlags, Transport};
use crate::network::NetworkId;
use crate::{Moment, SECOND};

/// IP's protocol number of TCP.
const TCP: u8 = 6;
/// IP's protocol number of UDP.
const UDP: u8 = 17;
/// IP's protocol numbers of ICMP and `ICMPv6`.
const ICMP: [u8; 2] = [1, 58];

/// No slot: the end of a list.
const NONE: u32 = u32::MAX;

/// The share of its capacity below which a table leaves emergency, in
/// tenths.
const CALM_TENTHS: usize = 7;

/// One end of a flow: an address and a port, nought for a protocol
/// without ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Endpoint {
    /// The address.
    pub address: IpAddr,
    /// The port.
    pub port: u16,
}

/// What a flow is keyed by, the same for both its directions: its two
/// endpoints in their order, the lower first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FlowKey {
    /// The network its frames came on.
    pub network: NetworkId,
    /// The virtual networks it came on.
    pub tags: Tags,
    /// Its transport protocol: IP's protocol number.
    pub protocol: u8,
    /// The lower of its endpoints.
    pub low: Endpoint,
    /// The higher of its endpoints.
    pub high: Endpoint,
}

impl std::hash::Hash for FlowKey {
    /// The key hashed as one run of bytes: each packet's lookup hashes
    /// it, and a field at a time -- a dozen writes, each the hasher's own
    /// call -- took as long as the rest of following a packet.
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        // The network, three tags and their count, the protocol, the
        // versions of the two endpoints, then each endpoint's address and
        // port.
        let mut bytes = [0_u8; 47];
        bytes[0..2].copy_from_slice(&self.network.0.to_be_bytes());
        for (place, id) in self.tags.ids().iter().enumerate() {
            bytes[2 + 2 * place..4 + 2 * place].copy_from_slice(&id.to_be_bytes());
        }
        bytes[8] = u8::try_from(self.tags.ids().len()).unwrap_or(u8::MAX);
        bytes[9] = self.protocol;
        for (place, end) in [self.low, self.high].into_iter().enumerate() {
            let at = 11 + 18 * place;
            match end.address {
                IpAddr::V4(address) => bytes[at..at + 4].copy_from_slice(&address.octets()),
                IpAddr::V6(address) => {
                    bytes[10] |= 1 << place;
                    bytes[at..at + 16].copy_from_slice(&address.octets());
                }
            }
            bytes[at + 16..at + 18].copy_from_slice(&end.port.to_be_bytes());
        }
        state.write(&bytes);
    }
}

impl FlowKey {
    /// The key of a packet from `source` to `destination`, and whether the
    /// packet goes from the higher endpoint to the lower.
    #[must_use]
    pub fn of(
        network: NetworkId,
        tags: Tags,
        protocol: u8,
        source: Endpoint,
        destination: Endpoint,
    ) -> (Self, bool) {
        let downward = source > destination;
        let (low, high) = if downward {
            (destination, source)
        } else {
            (source, destination)
        };
        (
            Self {
                network,
                tags,
                protocol,
                low,
                high,
            },
            downward,
        )
    }
}

/// Which way a packet goes in its flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Direction {
    /// From the endpoint that sent the flow's first packet, its client.
    ToServer,
    /// Towards the client.
    ToClient,
}

impl Direction {
    /// Its index in a flow's counts: nought to the server, one to the
    /// client.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::ToServer => 0,
            Self::ToClient => 1,
        }
    }
}

/// A flow's state, which chooses its timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FlowState {
    /// Only one direction has carried a packet.
    New,
    /// Both directions have.
    Established,
    /// TCP reset it, or finished it both ways; it stays closed until it
    /// expires.
    Closed,
}

impl FlowState {
    /// Its place among a class's three lists.
    const fn index(self) -> usize {
        match self {
            Self::New => 0,
            Self::Established => 1,
            Self::Closed => 2,
        }
    }
}

/// The three timeouts of a protocol, by state, in nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Lifetimes {
    /// A new flow's.
    pub new: u64,
    /// An established flow's.
    pub established: u64,
    /// A closed flow's: only TCP closes a flow.
    pub closed: u64,
}

impl Lifetimes {
    /// Each in seconds.
    #[must_use]
    pub const fn seconds(new: u64, established: u64, closed: u64) -> Self {
        Self {
            new: new.saturating_mul(SECOND),
            established: established.saturating_mul(SECOND),
            closed: closed.saturating_mul(SECOND),
        }
    }

    /// The timeout of `state`.
    const fn of(self, state: FlowState) -> u64 {
        match state {
            FlowState::New => self.new,
            FlowState::Established => self.established,
            FlowState::Closed => self.closed,
        }
    }
}

/// The timeouts of every protocol class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Timeouts {
    /// TCP's.
    pub tcp: Lifetimes,
    /// UDP's.
    pub udp: Lifetimes,
    /// ICMP's and `ICMPv6`'s.
    pub icmp: Lifetimes,
    /// Every other protocol's.
    pub other: Lifetimes,
}

impl Timeouts {
    /// The timeouts of a table in its normal course: TCP's a minute while
    /// new or closed and ten while established, every other protocol's
    /// half a minute while new and five while established -- Suricata 8's
    /// documented defaults (its `flow-timeouts`), so that the comparison
    /// with it follows flows as long.
    pub const NORMAL: Self = Self {
        tcp: Lifetimes::seconds(60, 600, 60),
        udp: Lifetimes::seconds(30, 300, 30),
        icmp: Lifetimes::seconds(30, 300, 30),
        other: Lifetimes::seconds(30, 300, 30),
    };

    /// The timeouts of a table in emergency: TCP's five seconds while new,
    /// a hundred while established and ten once closed, every other
    /// protocol's ten while new and a hundred while established --
    /// Suricata 8's documented `emergency-*` defaults (`suricata.yaml`'s
    /// `flow-timeouts`).
    pub const EMERGENCY: Self = Self {
        tcp: Lifetimes::seconds(5, 100, 10),
        udp: Lifetimes::seconds(10, 100, 10),
        icmp: Lifetimes::seconds(10, 100, 10),
        other: Lifetimes::seconds(10, 100, 10),
    };

    /// The lifetimes of the protocol class `class`.
    const fn of(self, class: usize) -> Lifetimes {
        match class {
            0 => self.tcp,
            1 => self.udp,
            2 => self.icmp,
            _ => self.other,
        }
    }
}

/// What a table is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowLimits {
    /// The bytes it may hold: its slab and its index.
    pub memory: u64,
    /// Its timeouts in its normal course.
    pub timeouts: Timeouts,
    /// Its timeouts in emergency.
    pub emergency: Timeouts,
}

impl FlowLimits {
    /// A table of `memory` bytes with the default timeouts.
    #[must_use]
    pub const fn of(memory: u64) -> Self {
        Self {
            memory,
            timeouts: Timeouts::NORMAL,
            emergency: Timeouts::EMERGENCY,
        }
    }
}

/// A flow's number in its table: it names the flow until the flow is
/// removed, and a later flow may then be given it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlowId(pub u32);

/// A flow followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flow {
    key: FlowKey,
    client_is_high: bool,
    first_seen: Moment,
    last_seen: Moment,
    packets: [u64; 2],
    bytes: [u64; 2],
    state: FlowState,
    finished: [bool; 2],
}

impl Flow {
    /// Its key.
    #[must_use]
    pub const fn key(&self) -> &FlowKey {
        &self.key
    }

    /// The network it came on.
    #[must_use]
    pub const fn network(&self) -> NetworkId {
        self.key.network
    }

    /// The endpoint that sent its first packet.
    #[must_use]
    pub const fn client(&self) -> Endpoint {
        if self.client_is_high {
            self.key.high
        } else {
            self.key.low
        }
    }

    /// The other endpoint.
    #[must_use]
    pub const fn server(&self) -> Endpoint {
        if self.client_is_high {
            self.key.low
        } else {
            self.key.high
        }
    }

    /// When its first packet was seen.
    #[must_use]
    pub const fn first_seen(&self) -> Moment {
        self.first_seen
    }

    /// When its last packet was seen.
    #[must_use]
    pub const fn last_seen(&self) -> Moment {
        self.last_seen
    }

    /// The packets it carried in `direction`.
    #[must_use]
    pub const fn packets(&self, direction: Direction) -> u64 {
        self.packets[direction.index()]
    }

    /// The bytes of IP packets it carried in `direction`, their headers
    /// counted.
    #[must_use]
    pub const fn bytes(&self, direction: Direction) -> u64 {
        self.bytes[direction.index()]
    }

    /// Its state.
    #[must_use]
    pub const fn state(&self) -> FlowState {
        self.state
    }

    /// Its protocol class: TCP, UDP, ICMP or every other.
    const fn class(&self) -> usize {
        match self.key.protocol {
            TCP => 0,
            UDP => 1,
            protocol if protocol == ICMP[0] || protocol == ICMP[1] => 2,
            _ => 3,
        }
    }

    /// Its list: its class's three, its state's among them.
    const fn list(&self) -> usize {
        self.class() * 3 + self.state.index()
    }

    /// A packet of `bytes` bytes in `direction` at `now` taken in, TCP's
    /// `flags` where it is a segment, and the state it leads to.
    fn take(&mut self, direction: Direction, bytes: u64, flags: Option<TcpFlags>, now: Moment) {
        let index = direction.index();
        self.packets[index] += 1;
        self.bytes[index] = self.bytes[index].saturating_add(bytes);
        self.last_seen = now;
        if self.state == FlowState::Closed {
            return;
        }
        if let Some(flags) = flags {
            if flags.has(TcpFlags::RST) {
                self.state = FlowState::Closed;
                return;
            }
            if flags.has(TcpFlags::FIN) {
                self.finished[index] = true;
            }
            if self.finished == [true; 2] {
                self.state = FlowState::Closed;
                return;
            }
        }
        if self.packets[0] > 0 && self.packets[1] > 0 {
            self.state = FlowState::Established;
        }
    }
}

/// A packet followed into its flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Followed {
    /// Its flow.
    pub id: FlowId,
    /// Which way it goes.
    pub direction: Direction,
    /// Whether it began its flow.
    pub created: bool,
}

/// What a table did, since it was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FlowCounters {
    /// Flows begun.
    pub created: u64,
    /// Flows expired by their timeouts in the normal course.
    pub expired: u64,
    /// Flows pruned by the emergency timeouts.
    pub pruned: u64,
    /// Flows evicted, idle the longest, from a table full in emergency.
    pub evicted: u64,
    /// Times the table went into emergency.
    pub emergencies: u64,
    /// Flows it holds now.
    pub active: u64,
    /// The most it held at once.
    pub peak: u64,
}

/// A slot of the slab: a flow, or nothing, its neighbours on its list --
/// on the free list, its next free slot -- and its list's number.
///
/// A slot's number is always one of the slab's where the table names it
/// (on a list, in the index, at the head of the free list), so that the
/// table indexes its slab by it directly.
#[derive(Debug, Clone, Copy)]
struct Slot {
    flow: Option<Flow>,
    previous: u32,
    next: u32,
    list: usize,
}

/// The two ends of a list: its newest flow and its idlest.
#[derive(Debug, Clone, Copy)]
struct List {
    newest: u32,
    idlest: u32,
}

/// The number of lists: four protocol classes by three states.
const LISTS: usize = 12;

/// The buckets std's table gives an index made for `capacity` entries:
/// four or eight for the smallest, else the next power of two above eight
/// sevenths of it.
fn buckets(capacity: u64) -> u64 {
    match capacity {
        0 => 0,
        1..4 => 4,
        4..8 => 8,
        _ => capacity
            .saturating_mul(8)
            .div_ceil(7)
            .checked_next_power_of_two()
            .unwrap_or(u64::MAX),
    }
}

/// The bytes a table of `capacity` flows holds: its slab, and its index
/// sized for twice the capacity, each of its buckets a key, a slot's
/// number and a control byte.
#[must_use]
pub fn cost(capacity: u64) -> u64 {
    let slot = std::mem::size_of::<Slot>() as u64;
    let bucket = std::mem::size_of::<(FlowKey, u32)>() as u64 + 1;
    capacity
        .saturating_mul(slot)
        .saturating_add(buckets(capacity.saturating_mul(2)).saturating_mul(bucket))
}

/// The most flows `memory` bytes hold by [`cost`].
fn capacity_of(memory: u64) -> u64 {
    let (mut fits, mut over) = (0_u64, (memory / 8).saturating_add(1));
    while over - fits > 1 {
        let middle = fits + (over - fits) / 2;
        if cost(middle) <= memory {
            fits = middle;
        } else {
            over = middle;
        }
    }
    fits.min(u64::from(NONE - 1))
}

/// One table of flows for every network.
#[derive(Debug)]
pub struct FlowTable {
    limits: FlowLimits,
    slots: Vec<Slot>,
    index: HashMap<FlowKey, u32, RandomState>,
    lists: [List; LISTS],
    free: u32,
    capacity: usize,
    emergency: bool,
    counters: FlowCounters,
    _reservation: Reservation,
}

impl FlowTable {
    /// A table held to `limits`, its whole memory reserved from `budget`,
    /// allocated as flows come.
    ///
    /// # Errors
    ///
    /// [`Exhausted`] where `budget` cannot grant the memory, or where the
    /// memory holds no flow at all.
    pub fn new(limits: FlowLimits, budget: &Budget) -> Result<Self, Exhausted> {
        let capacity = capacity_of(limits.memory);
        if capacity == 0 {
            return Err(Exhausted {
                resource: Resource::Bytes,
                asked: cost(1),
                available: limits.memory,
            });
        }
        let reservation = budget.reserve(cost(capacity))?;
        let capacity = usize::try_from(capacity).unwrap_or(usize::MAX);
        Ok(Self {
            limits,
            slots: Vec::new(),
            index: HashMap::with_hasher(RandomState::new()),
            lists: [List {
                newest: NONE,
                idlest: NONE,
            }; LISTS],
            free: NONE,
            capacity,
            emergency: false,
            counters: FlowCounters::default(),
            _reservation: reservation,
        })
    }

    /// The most flows it holds.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// The flows it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Whether it is in emergency.
    #[must_use]
    pub const fn in_emergency(&self) -> bool {
        self.emergency
    }

    /// What it did.
    #[must_use]
    pub fn counters(&self) -> FlowCounters {
        FlowCounters {
            active: self.index.len() as u64,
            ..self.counters
        }
    }

    /// The flow `id` names, where it holds one there.
    #[must_use]
    pub fn get(&self, id: FlowId) -> Option<&Flow> {
        self.slots
            .get(usize::try_from(id.0).ok()?)
            .and_then(|slot| slot.flow.as_ref())
    }

    /// The flow of `packet`, which came on `network` at `now`, found or
    /// begun, and the packet taken into it; `None` where the packet holds
    /// no IP packet. `now` never goes back from one call to the next.
    pub fn follow(
        &mut self,
        network: NetworkId,
        packet: &Packet<'_>,
        now: Moment,
    ) -> Option<Followed> {
        let ip = packet.ip.as_ref()?;
        let (ports, flags) = match packet.transport {
            Transport::Tcp(tcp) => ((tcp.source_port, tcp.destination_port), Some(tcp.flags)),
            Transport::Udp(udp) => ((udp.source_port, udp.destination_port), None),
            _ => ((0, 0), None),
        };
        let (key, downward) = FlowKey::of(
            network,
            packet.tags,
            ip.protocol,
            Endpoint {
                address: ip.source,
                port: ports.0,
            },
            Endpoint {
                address: ip.destination,
                port: ports.1,
            },
        );
        let bytes = (ip.header.len() + ip.payload.len()) as u64;
        let (slot, created) = match self.index.get(&key) {
            Some(&slot) => {
                self.unlink(slot);
                (slot, false)
            }
            None => (self.begin(key, downward, now), true),
        };
        let flow = self.flow_mut(slot)?;
        let direction = if downward == flow.client_is_high {
            Direction::ToServer
        } else {
            Direction::ToClient
        };
        flow.take(direction, bytes, flags, now);
        let list = flow.list();
        self.push(slot, list);
        Some(Followed {
            id: FlowId(slot),
            direction,
            created,
        })
    }

    /// Every flow idle past its timeout at `now` removed -- the emergency
    /// timeouts while in emergency --; how many.
    pub fn expire(&mut self, now: Moment) -> usize {
        let removed = self.sweep(now, self.emergency);
        self.calm();
        removed
    }

    /// The flow at `slot`, mutable.
    fn flow_mut(&mut self, slot: u32) -> Option<&mut Flow> {
        self.slots
            .get_mut(usize::try_from(slot).ok()?)
            .and_then(|slot| slot.flow.as_mut())
    }

    /// A new flow of `key` begun at `now`, its client the higher endpoint
    /// where `downward`: its slot, made room for first where the table is
    /// full. Its slot is on no list.
    fn begin(&mut self, key: FlowKey, downward: bool, now: Moment) -> u32 {
        if self.index.len() >= self.capacity {
            self.make_room(now);
        }
        let flow = Flow {
            key,
            client_is_high: downward,
            first_seen: now,
            last_seen: now,
            packets: [0; 2],
            bytes: [0; 2],
            state: FlowState::New,
            finished: [false; 2],
        };
        let slot = if self.free == NONE {
            // Every slot holds a flow, fewer than the capacity: the slab
            // grows by its length, at least 16, never past the capacity.
            let length = self.slots.len();
            if length == self.slots.capacity() {
                let room = self.capacity.saturating_sub(length).max(1);
                self.slots.reserve_exact(length.max(16).min(room));
            }
            self.slots.push(Slot {
                flow: Some(flow),
                previous: NONE,
                next: NONE,
                list: 0,
            });
            u32::try_from(self.slots.len() - 1).unwrap_or(NONE)
        } else {
            let slot = self.free;
            let free = &mut self.slots[slot as usize];
            self.free = free.next;
            *free = Slot {
                flow: Some(flow),
                previous: NONE,
                next: NONE,
                list: 0,
            };
            slot
        };
        self.index.insert(key, slot);
        self.counters.created += 1;
        self.counters.peak = self.counters.peak.max(self.index.len() as u64);
        slot
    }

    /// Room made in a full table at `now`: emergency entered, every list
    /// pruned by the emergency timeouts, and the flow idle the longest
    /// evicted where none was.
    fn make_room(&mut self, now: Moment) {
        if !self.emergency {
            self.emergency = true;
            self.counters.emergencies += 1;
        }
        if self.sweep(now, true) > 0 {
            return;
        }
        let idlest = self
            .lists
            .iter()
            .filter_map(|list| {
                let flow = self.slots.get(list.idlest as usize)?.flow.as_ref()?;
                Some((flow.last_seen, list.idlest))
            })
            .min();
        let evicted = idlest.map(|(_, slot)| self.remove(slot));
        self.counters.evicted += u64::from(evicted.is_some());
    }

    /// Every flow idle past its timeout at `now` removed -- the emergency
    /// timeouts where `emergency`, and counted pruned then --; how many.
    fn sweep(&mut self, now: Moment, emergency: bool) -> usize {
        let timeouts = if emergency {
            self.limits.emergency
        } else {
            self.limits.timeouts
        };
        let mut removed = 0;
        for list in 0..LISTS {
            let timeout = timeouts.of(list / 3).of(match list % 3 {
                0 => FlowState::New,
                1 => FlowState::Established,
                _ => FlowState::Closed,
            });
            loop {
                let slot = self.lists[list].idlest;
                let Some(flow) = self
                    .slots
                    .get(slot as usize)
                    .and_then(|slot| slot.flow.as_ref())
                else {
                    break;
                };
                if now.since(flow.last_seen) < timeout {
                    break;
                }
                self.remove(slot);
                removed += 1;
            }
        }
        if emergency {
            self.counters.pruned += removed as u64;
        } else {
            self.counters.expired += removed as u64;
        }
        removed
    }

    /// Emergency left where the table holds less than seven tenths of its
    /// capacity.
    fn calm(&mut self) {
        if self.index.len() * 10 < self.capacity * CALM_TENTHS {
            self.emergency = false;
        }
    }

    /// The flow at `slot` taken off its list and out of the index, its
    /// slot freed.
    fn remove(&mut self, slot: u32) {
        self.unlink(slot);
        let entry = &mut self.slots[slot as usize];
        let key = entry.flow.take().map(|flow| flow.key);
        entry.next = self.free;
        self.free = slot;
        let _held = key.and_then(|key| self.index.remove(&key));
    }

    /// The flow at `slot` taken off its list.
    fn unlink(&mut self, slot: u32) {
        let Slot {
            previous,
            next,
            list,
            ..
        } = self.slots[slot as usize];
        match self.slots.get_mut(previous as usize) {
            Some(entry) => entry.next = next,
            None => self.lists[list].newest = next,
        }
        match self.slots.get_mut(next as usize) {
            Some(entry) => entry.previous = previous,
            None => self.lists[list].idlest = previous,
        }
    }

    /// The flow at `slot`, on no list, put at the newest end of `list`.
    fn push(&mut self, slot: u32, list: usize) {
        let newest = self.lists[list].newest;
        let entry = &mut self.slots[slot as usize];
        entry.previous = NONE;
        entry.next = newest;
        entry.list = list;
        match self.slots.get_mut(newest as usize) {
            Some(entry) => entry.previous = slot,
            None => self.lists[list].idlest = slot,
        }
        self.lists[list].newest = slot;
    }
}

#[cfg(test)]
mod tests;
