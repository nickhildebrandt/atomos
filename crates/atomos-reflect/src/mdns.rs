// SPDX-License-Identifier: Apache-2.0

//! Multicast DNS reflected (RFC 6762, DNS-SD RFC 6763): what a network's
//! responders announce passed into each network the table lets reach
//! them, record by record, and what a listening network asks passed to
//! the networks it reaches.
//!
//! **What is kept** of a response heard on an announcing network S, for a
//! listening network T (network-isolation research section 5.1):
//! - an SRV record where its target's address is one T may reach, and its
//!   port of the service's transport (`_tcp`, `_udp`) is allowed there;
//! - TXT and PTR records only where they belong to a kept SRV's instance; a
//!   service type's enumeration (`_services._dns-sd._udp`) only where an
//!   instance of the type is kept; an address's reverse name only where it
//!   names a kept target;
//! - an A record only for a kept target, and only an address T reaches;
//!   an NSEC record only for a kept instance or target;
//! - nothing else: no AAAA (atomos's networks are IPv4 alone, Q-570), no
//!   record of any other type.
//!
//! **Each record is its sender's.** A reach of one host -- a server's
//! address, all a network that keeps its clients apart lets its clients
//! reach -- admits only what that host says of itself: its records, and
//! their goodbyes, never another device's speaking for it (decision 0284).
//! A target's address is what the SRV's own sender said of it, in the
//! message or before ([`MOST_NAMES`] of them, each for as long as its TTL),
//! and a TXT, PTR or address record follows only an instance or a target
//! its own sender's SRV made. A sender's address on a link can be forged:
//! the isolation of the port it is on prevents that, not the reflector, so
//! REQ-NET-258 and REQ-NET-262 hold where that port keeps a device from
//! sending as another -- an atomos switch's isolated port, or behind a
//! foreign switch that switch's own guards (the protection matrix's C11,
//! `control-plane-at-the-switch`).
//!
//! **What is re-sent** keeps its TTL and its cache-flush bit (RFC 6762
//! sections 10 and 10.2): the listener's cache holds what the announcer's
//! would, and a flushed set is the allowed part of the announcer's -- but a
//! name a responder on T has claimed is never passed into T from another
//! network, so that no device elsewhere flushes T's own names (section 9's
//! conflict resolution, which probes are not passed for, never runs across
//! the reflector). A name is claimed by a unique record of a response on T,
//! or by a probe's authority record, for that record's TTL; at most
//! [`MOST_CLAIMED`] names of one network are remembered, and while one more
//! finds no room nothing is passed into T from elsewhere, as any name may be
//! claimed. A goodbye (TTL 0, section 10.1) passes where its record was
//! passed and from the sender that said it -- of a shared record, the last
//! of them -- so that a record gone from S goes from T; and when the
//! reflector stops it says goodbye to everything it passed
//! ([`Reflector::goodbyes`]), so that a record a changed table no longer
//! allows is gone at once rather than at its TTL's end.
//!
//! **Questions** heard on T go to each S that T reaches, as a plain query
//! of the reflector's own: the unicast-response bit cleared (the answers
//! come back multicast, to be filtered like any), no known answer (T's
//! records are not S's to see), and never a probe (a query with an
//! authority section names T's own names, which are not S's business). A
//! legacy query (a source port other than 5353, section 6.7) is
//! remembered for [`LEGACY_WINDOW`], and what is kept of the answers to it
//! is sent to its asker by unicast as section 6.7 asks: its identifier and
//! questions repeated, TTLs of at most [`LEGACY_TTL`], no cache-flush bit.
//!
//! **Within a network** that keeps its clients apart, a question is not
//! multicast back into it, where every other client would hear what was
//! asked: it goes by unicast to each host its pair reaches, from the
//! machine's own address with the unicast-response bit set (section 5.4),
//! and what is kept of their answers, which come back to that address
//! ([`Reflector::heard_directly`]), goes by unicast to the asker alone -- a
//! legacy one as section 6.7 asks, another as a unicast response (section
//! 6) -- and is remembered nowhere, so that no goodbye says it to the
//! others either.
//!
//! **Within the link's zones:** a record or a question whose name lies
//! beyond them ([`atomos_mdns::link::Link::holds`]: `local.`, the
//! link-local reverse zones, the reverse name of an address of the
//! machine's own or on a network it provides; sections 3 and 4) is not
//! passed on, as a record the pair does not allow is not, and a legacy
//! query that asks one is not answered, as its answer would repeat it
//! (section 6.7). So everything the reflector sends conforms as
//! [`atomos_mdns::link::conforming`] judges it -- the one judgement the
//! traffic classification asks of a machine's own multicast DNS
//! (`traffic:encrypted`), so that a gateway's reflection is never a
//! finding of its own run.
//!
//! **What is never reflected:** the reflector's own packets (it hears none,
//! as its multicast does not loop back, and ignores any from its own
//! addresses), a packet from beyond the network's link (section 11), a
//! response from a port other than 5353 (section 6), and a message not as
//! [`atomos_mdns::message::read`] reads one.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use atomos_dns::message::{
    CLASS_ANY, CLASS_IN, Data, Flag, Flags, MULTICAST_BIT, Message, Question, Record, TYPE_A,
    TYPE_ANY, TYPE_NSEC, TYPE_PTR, TYPE_SRV, TYPE_TXT,
};
use atomos_dns::name::Name;
use atomos_dns::writer::{Compression, Section, Writer};
use atomos_lookup::Lookup;
use atomos_mdns::link::Link;
use atomos_mdns::message::Malformed;

use crate::table::{Network, Pair, Port, Table, Transport};

/// Multicast DNS's port.
pub const PORT: u16 = 5353;

/// The group multicast DNS is spoken on over IPv4 (RFC 6762 section 3).
pub const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);

/// The longest datagram read: RFC 6762 section 17's 9,000 bytes, its
/// headers counted.
pub const LONGEST: usize = 9_000;

/// The most bytes of one message sent: what an Ethernet frame carries of
/// UDP over IPv4, so that a reflected message is not fragmented where its
/// records allow; a single record longer than this goes alone, up to
/// [`LONGEST`].
pub const DATAGRAM: usize = 1_472;

/// The most a datagram heard is multiplied by into each place it is passed
/// to -- a listening network, an asker, a host asked: what is sent there
/// for it is at most this many times its bytes, in at most this many times
/// the datagrams of [`DATAGRAM`] its bytes would fill. A record heard is
/// passed into a network once, its names compressed as its sender
/// compressed them (RFC 6762 section 18.14); what cutting a long message
/// into datagrams of [`DATAGRAM`] adds -- a header, and the names each
/// further datagram must state anew -- stays within as much again, so
/// that what any announcer says is passed whole, and no announcer, by how
/// it lays its names out, can make one datagram heard more than this.
pub const AMPLIFICATION: usize = 2;

/// How long after a record was multicast into a network it is not
/// multicast there again (RFC 6762 section 6: "MUST NOT ... until at least
/// one second has elapsed"): a repeat within it is withheld and counted.
pub const REPEATED_WITHIN: Duration = Duration::from_secs(1);

/// The longest TTL in a legacy unicast answer (RFC 6762 section 6.7).
pub const LEGACY_TTL: u32 = 10;

/// How long a legacy query waits for its answers: a responder answers
/// within 120 ms (section 6), and the asker of atomos's own (the scan
/// service) waits a second and a half.
pub const LEGACY_WINDOW: Duration = Duration::from_secs(2);

/// The most legacy queries one network has waiting; a new one takes the
/// place of the oldest.
pub const MOST_LEGACY: usize = 256;

/// The most questions of one query passed on: a browse asks a handful,
/// and a query of more is cut to these.
pub const MOST_QUESTIONS: usize = 32;

/// The most names an announcing network's addresses are remembered for.
pub const MOST_NAMES: usize = 1_024;

/// The most addresses remembered of one name.
pub const MOST_ADDRESSES: usize = 8;

/// The most names one network's responders are remembered to have claimed.
pub const MOST_CLAIMED: usize = 1_024;

/// The most senders one record passed is remembered of: a shared record,
/// a service type's pointer, is said by every device that offers the type.
pub const MOST_SAYERS: usize = 8;

/// The most records the reflector remembers having passed, every pair's
/// together; beyond them a record is not passed, so that no announcer can
/// grow the reflector's memory without bound. Each is at most a
/// [`DATAGRAM`] long, so that what is remembered stays within a few
/// megabytes however many pairs the table has.
pub const MOST_PASSED: usize = 4_096;

/// A datagram to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sent {
    /// To the group, out of a network's card.
    Multicast {
        /// The network it leaves by.
        network: String,
        /// The message.
        bytes: Vec<u8>,
    },
    /// To one asker, out of a network's card, from port 5353: an answer.
    Unicast {
        /// The network it leaves by.
        network: String,
        /// The asker.
        to: SocketAddrV4,
        /// The message.
        bytes: Vec<u8>,
    },
    /// To one host of a network, from the machine's own address on it, port
    /// 5353: a question of one of the network's clients, whose answer comes
    /// back to that address.
    Asked {
        /// The network it leaves by.
        network: String,
        /// The host.
        to: SocketAddrV4,
        /// The message.
        bytes: Vec<u8>,
    },
}

/// Why a datagram heard was not reflected at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ignored {
    /// From the machine's own address.
    Own,
    /// From beyond the network's link, or from no client's address.
    OffLink,
    /// No mDNS message.
    Malformed(Malformed),
    /// A response from a port other than 5353.
    Port,
    /// A probe: a query with an authority section.
    Probe,
    /// A query to the machine's own address, where only the answers to its
    /// own questions come.
    Misplaced,
    /// A network the table does not name.
    Unknown,
}

/// What a datagram heard came to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outcome {
    /// What to send.
    pub sent: Vec<Sent>,
    /// How many records were held back, not allowed where they would have
    /// gone or with no room left to remember them as multicast there
    /// (counted once for each pair).
    pub withheld: usize,
    /// How many records were not multicast into a network, as they were
    /// multicast there within [`REPEATED_WITHIN`].
    pub repeated: usize,
    /// How many records, or questions, were not sent to a place, as what
    /// went there for the datagram already came to [`AMPLIFICATION`] times
    /// it.
    pub amplified: usize,
    /// How many records, or questions, were not sent, as what was sent for
    /// the datagram already came to the bytes its sender's budget had left
    /// ([`Reflector::heard_within`]).
    pub over_bytes: usize,
}

/// What may be sent to one place for one datagram heard: bytes, and
/// datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Allowance {
    bytes: usize,
    datagrams: usize,
}

impl Allowance {
    /// [`AMPLIFICATION`] times a datagram heard of `length` bytes.
    #[must_use]
    pub fn of(length: usize) -> Self {
        Self {
            bytes: AMPLIFICATION * length,
            datagrams: AMPLIFICATION * length.div_ceil(DATAGRAM),
        }
    }

    /// No bound, for what the reflector says of itself: its goodbyes as it
    /// stops, which no datagram heard makes.
    #[must_use]
    pub const fn own() -> Self {
        Self {
            bytes: usize::MAX,
            datagrams: usize::MAX,
        }
    }
}

/// A record as a cache knows it: without its TTL and its cache-flush bit,
/// looked up by std's keyed hash and walked in the order [`Record`] has --
/// by its owner, its class and what it says -- so that a walk of a cache
/// is in one order on every run.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Key(Record);

impl Key {
    fn of(record: &Record) -> Self {
        let mut record = record.clone();
        record.ttl = 0;
        record.class = record.multicast_class();
        Self(record)
    }
}

/// The addresses one announcing network's devices said of names, by the
/// device and the name, each until its TTL ends.
type Learnt = Lookup<(Ipv4Addr, Name), Vec<(Ipv4Addr, Instant)>>;

/// One record passed: whether with its cache-flush bit, until when, and
/// who said it, each once.
#[derive(Debug, Clone)]
struct Held {
    flushed: bool,
    until: Instant,
    by: Vec<Ipv4Addr>,
}

/// What one pair has passed, until each record's TTL ends.
#[derive(Debug, Clone, Default)]
struct Passed {
    /// Each record passed, held once as its key.
    records: Lookup<Key, Held>,
    /// The instances whose SRV was passed, by their sender: their service
    /// type and target.
    instances: Lookup<(Ipv4Addr, Name), (Name, Name)>,
    /// How many records it may hold: [`MOST_PASSED`] less what the other
    /// pairs hold, set before each message it judges.
    ceiling: usize,
}

/// What a record is judged against: what its pair has passed, from whom.
trait Memory {
    /// Whether `by` passed the SRV of the instance `name`.
    fn has_instance(&self, by: Ipv4Addr, name: &Name) -> bool;
    /// Whether an SRV `by` passed names `name` its target.
    fn has_target(&self, by: Ipv4Addr, name: &Name) -> bool;
    /// Whether an SRV `by` passed is of the service type `name`.
    fn has_type(&self, by: Ipv4Addr, name: &Name) -> bool;
    /// Whether the goodbye of `record` from `by` is the last of its
    /// senders': where it is, the record goes from the listener. None where
    /// `by` never passed it.
    fn is_last_goodbye(&self, record: &Record, by: Ipv4Addr) -> Option<bool>;
    /// `record` remembered as passed from `by` until its TTL ends from
    /// `now`; whether it fitted.
    fn remember(&mut self, record: &Record, by: Ipv4Addr, now: Instant) -> bool;
}

impl Memory for Passed {
    fn has_instance(&self, by: Ipv4Addr, name: &Name) -> bool {
        self.instances.contains(&(by, name.clone()))
    }

    fn has_target(&self, by: Ipv4Addr, name: &Name) -> bool {
        self.instances
            .any(|(sender, _), (_, target)| *sender == by && target == name)
    }

    fn has_type(&self, by: Ipv4Addr, name: &Name) -> bool {
        self.instances
            .any(|(sender, _), (service, _)| *sender == by && service == name)
    }

    fn is_last_goodbye(&self, record: &Record, by: Ipv4Addr) -> Option<bool> {
        self.records
            .get(&Key::of(record))
            .filter(|held| held.by.contains(&by))
            .map(|held| held.by.len() == 1)
    }

    fn remember(&mut self, record: &Record, by: Ipv4Addr, now: Instant) -> bool {
        let key = Key::of(record);
        if !self.records.contains(&key) && self.records.len() >= self.ceiling {
            return false;
        }
        if !fits_alone(record) {
            return false;
        }
        let until = now + Duration::from_secs(u64::from(record.ttl));
        let held = self.records.entry(key).or_insert_with(|| Held {
            flushed: false,
            until,
            by: Vec::new(),
        });
        held.flushed = record.cache_flush();
        held.until = held.until.max(until);
        if !held.by.contains(&by) && held.by.len() < MOST_SAYERS {
            held.by.push(by);
        }
        if let Data::Service { target, .. } = &record.data
            && let Some(service) = record.name.parent()
        {
            self.instances
                .insert((by, record.name.clone()), (service, target.clone()));
        }
        true
    }
}

impl Passed {
    /// `by`'s saying of `record` gone: the record forgotten once none of its
    /// senders says it.
    fn release(&mut self, record: &Record, by: Ipv4Addr) {
        let key = Key::of(record);
        if let Some(held) = self.records.get_mut(&key) {
            held.by.retain(|sender| *sender != by);
            if held.by.is_empty() {
                self.records.remove(&key);
            }
        }
        if record.kind() == TYPE_SRV {
            self.rebuild_instances();
        }
    }

    fn expire(&mut self, now: Instant) {
        let before = self.records.len();
        self.records.retain(|_, held| held.until > now);
        if self.records.len() != before {
            self.rebuild_instances();
        }
    }

    /// The instances anew from the records, in the records' order: of two
    /// SRVs a sender says of one name, the later one's service and target.
    fn rebuild_instances(&mut self) {
        let mut instances = Lookup::new();
        for (Key(record), held) in self.records.sorted() {
            if let Data::Service { target, .. } = &record.data
                && let Some(service) = record.name.parent()
            {
                for by in &held.by {
                    instances.insert(
                        (*by, record.name.clone()),
                        (service.clone(), target.clone()),
                    );
                }
            }
        }
        self.instances = instances;
    }
}

/// What a pair has passed seen through what one message adds to it,
/// which is not the pair's to remember: a host's answer within its network
/// to askers it goes to alone. The pair's own is read, never copied, and
/// the message's few records are held beside it.
struct Overlay<'p> {
    passed: &'p Passed,
    added: Passed,
}

impl<'p> Overlay<'p> {
    fn over(passed: &'p Passed) -> Self {
        Self {
            passed,
            added: Passed {
                ceiling: usize::MAX,
                ..Passed::default()
            },
        }
    }
}

impl Memory for Overlay<'_> {
    fn has_instance(&self, by: Ipv4Addr, name: &Name) -> bool {
        self.added.has_instance(by, name) || self.passed.has_instance(by, name)
    }

    fn has_target(&self, by: Ipv4Addr, name: &Name) -> bool {
        self.added.has_target(by, name) || self.passed.has_target(by, name)
    }

    fn has_type(&self, by: Ipv4Addr, name: &Name) -> bool {
        self.added.has_type(by, name) || self.passed.has_type(by, name)
    }

    fn is_last_goodbye(&self, record: &Record, by: Ipv4Addr) -> Option<bool> {
        self.passed.is_last_goodbye(record, by)
    }

    fn remember(&mut self, record: &Record, by: Ipv4Addr, now: Instant) -> bool {
        let key = Key::of(record);
        let known = self.passed.records.contains(&key) || self.added.records.contains(&key);
        // As many as the pair may hold, every pair's set aside: what goes to
        // one asker takes no other pair's share.
        if !known && self.passed.records.len() + self.added.records.len() >= MOST_PASSED {
            return false;
        }
        self.added.remember(record, by, now)
    }
}

/// When each record was last multicast into each network, every network's
/// together at most [`MOST_PASSED`], each for [`REPEATED_WITHIN`].
#[derive(Debug, Default)]
struct Multicast {
    at: BTreeMap<String, Lookup<Key, Instant>>,
    held: usize,
}

impl Multicast {
    /// Whether `record` was multicast into `network` within
    /// [`REPEATED_WITHIN`] of `now`.
    fn is_recent(&self, network: &str, record: &Record, now: Instant) -> bool {
        self.at
            .get(network)
            .and_then(|records| records.get(&Key::of(record)))
            .is_some_and(|at| now.saturating_duration_since(*at) < REPEATED_WITHIN)
    }

    /// Of each of `sections`, the records that may be multicast into
    /// `network` at `now` -- none multicast there within
    /// [`REPEATED_WITHIN`], and as many new ones as there is room to
    /// remember -- how many may not as they were, and how many for want of
    /// room.
    fn admitted(
        &mut self,
        network: &str,
        sections: [&[Record]; 2],
        now: Instant,
    ) -> ([Vec<Record>; 2], usize, usize) {
        if self.held >= MOST_PASSED {
            self.expire(now);
        }
        let mut room = MOST_PASSED.saturating_sub(self.held);
        let known = self.at.get(network);
        let mut repeated = 0;
        let mut unroomed = 0;
        let admitted = sections.map(|records| {
            let mut admitted = Vec::with_capacity(records.len());
            for record in records {
                match known.and_then(|known| known.get(&Key::of(record))) {
                    Some(at) if now.saturating_duration_since(*at) < REPEATED_WITHIN => {
                        repeated += 1;
                    }
                    Some(_) => admitted.push(record.clone()),
                    None if room > 0 => {
                        room -= 1;
                        admitted.push(record.clone());
                    }
                    None => unroomed += 1,
                }
            }
            admitted
        });
        (admitted, repeated, unroomed)
    }

    /// `records` multicast into `network` at `now`: each admitted before.
    fn sent<'r>(&mut self, network: &str, records: impl Iterator<Item = &'r Record>, now: Instant) {
        let into = self.at.entry(network.to_owned()).or_default();
        for record in records {
            if into.insert(Key::of(record), now).is_none() {
                self.held += 1;
            }
        }
    }

    /// Forgets every record multicast longer than [`REPEATED_WITHIN`] ago.
    fn expire(&mut self, now: Instant) {
        for records in self.at.values_mut() {
            records.retain(|_, at| now.saturating_duration_since(*at) < REPEATED_WITHIN);
        }
        self.at.retain(|_, records| !records.is_empty());
        self.held = self.at.values().map(Lookup::len).sum();
    }
}

/// The names the responders of one network have claimed (RFC 6762 section
/// 8), each until its record's TTL ends.
#[derive(Debug, Default)]
struct Claims {
    names: Lookup<Name, Instant>,
    /// Until when a claim found no room: while it lasts, nothing from
    /// another network is passed into this one, as any name may be claimed.
    full_until: Option<Instant>,
}

impl Claims {
    /// `records`' names claimed: each with its TTL, a goodbye claiming
    /// nothing.
    fn claim<'r>(&mut self, records: impl Iterator<Item = &'r Record>, now: Instant) {
        for record in records.filter(|record| record.ttl > 0) {
            let until = now + Duration::from_secs(u64::from(record.ttl));
            if let Some(claimed) = self.names.get_mut(&record.name) {
                *claimed = (*claimed).max(until);
            } else if self.names.len() < MOST_CLAIMED {
                self.names.insert(record.name.clone(), until);
            } else {
                self.full_until = Some(self.full_until.map_or(until, |full| full.max(until)));
            }
        }
    }

    fn expire(&mut self, now: Instant) {
        self.names.retain(|_, until| *until > now);
        self.full_until = self.full_until.filter(|until| *until > now);
    }

    /// Whether `record`, from another network, is kept out of this one: its
    /// name claimed here, or a claim found no room. A goodbye is not: it
    /// takes only its own record from a cache.
    fn bar(&self, record: &Record) -> bool {
        record.ttl > 0 && (self.full_until.is_some() || self.names.contains(&record.name))
    }
}

/// A query waiting for its answers: a legacy one (section 6.7), or one
/// asked within a network.
#[derive(Debug, Clone)]
struct Legacy {
    asker: SocketAddrV4,
    id: u16,
    questions: Vec<Question>,
    until: Instant,
}

/// The reflector of multicast DNS: the table, and what it remembers.
#[derive(Debug)]
pub struct Reflector {
    table: Table,
    /// The machine's own addresses on the table's networks, its routers'
    /// among them, and each network as its address with its prefix: the
    /// link whose zones what is passed on lies within.
    own: Vec<Ipv4Addr>,
    networks: Vec<(Ipv4Addr, u8)>,
    /// The port multicast DNS is spoken on: [`PORT`] on a machine.
    port: u16,
    /// The addresses heard on each announcing network, by their sender and
    /// name.
    addresses: BTreeMap<String, Learnt>,
    /// What each pair passed, by the pair's place in the table.
    passed: Vec<Passed>,
    /// The names claimed on each listening network.
    claims: BTreeMap<String, Claims>,
    /// The legacy queries waiting on each listening network.
    legacy: BTreeMap<String, Vec<Legacy>>,
    /// The queries asked within each network, waiting for its hosts'
    /// answers.
    within: BTreeMap<String, Vec<Legacy>>,
    /// When each record was last multicast into each network.
    multicast: Multicast,
}

/// The name DNS-SD enumerates its service types under (RFC 6763 section
/// 9), its first three labels.
const ENUMERATION: [&[u8]; 3] = [b"_services", b"_dns-sd", b"_udp"];

impl Reflector {
    /// A reflector of `table`, multicast DNS spoken on `port` -- [`PORT`]
    /// on a machine -- remembering nothing.
    #[must_use]
    pub fn new(table: Table, port: u16) -> Self {
        let passed = table.pairs.iter().map(|_| Passed::default()).collect();
        let own = table
            .networks
            .iter()
            .flat_map(|network| std::iter::once(network.address).chain(network.routers.clone()))
            .collect();
        let networks = table
            .networks
            .iter()
            .map(|network| (network.address, network.prefix))
            .collect();
        Self {
            table,
            own,
            networks,
            port,
            addresses: BTreeMap::new(),
            passed,
            claims: BTreeMap::new(),
            legacy: BTreeMap::new(),
            within: BTreeMap::new(),
            multicast: Multicast::default(),
        }
    }

    /// What a datagram `datagram`, heard on `network`'s group from `from`
    /// at `now`, comes to.
    ///
    /// # Errors
    ///
    /// [`Ignored`]: why nothing of it is reflected.
    pub fn heard(
        &mut self,
        network: &str,
        from: SocketAddrV4,
        datagram: &[u8],
        now: Instant,
    ) -> Result<Outcome, Ignored> {
        self.heard_within(network, from, datagram, usize::MAX, now)
    }

    /// What `datagram`, heard on `network` from `from` at `now`, comes to,
    /// sending for it at most `most` bytes in all: what its sender's budget
    /// of bytes sent, and its network's, have left ([`crate::limit`]).
    /// What does not fit is left out before anything is remembered as
    /// multicast or said goodbye to, and counted
    /// ([`Outcome::over_bytes`]).
    ///
    /// # Errors
    ///
    /// [`Ignored`]: why nothing of it is reflected.
    pub fn heard_within(
        &mut self,
        network: &str,
        from: SocketAddrV4,
        datagram: &[u8],
        most: usize,
        now: Instant,
    ) -> Result<Outcome, Ignored> {
        let (heard_on, message) = self.admitted(network, from, datagram)?;
        let mut budget = most;
        if message.flags.has(Flag::Response) {
            if from.port() != self.port {
                return Err(Ignored::Port);
            }
            self.claimed(network, &message, now);
            let allowance = Allowance::of(datagram.len());
            Ok(self.answered(
                &heard_on,
                *from.ip(),
                &message,
                (allowance, &mut budget),
                now,
            ))
        } else {
            if !message.authorities.is_empty() {
                // A probe names what its sender is about to claim (section
                // 8.1): claimed from now, and never passed on.
                self.claims
                    .entry(network.to_owned())
                    .or_default()
                    .claim(message.authorities.iter(), now);
                return Err(Ignored::Probe);
            }
            let allowance = Allowance::of(datagram.len());
            Ok(self.asked(network, from, &message, (allowance, &mut budget), now))
        }
    }

    /// What a datagram heard at the machine's own address on `network`,
    /// from `from` at `now`, comes to: a host's answer to the questions
    /// asked within the network. Where it answers a question a host of the
    /// network asked to be answered by multicast -- from port 5353, its
    /// unicast-response bit clear (RFC 6762 sections 5.4 and 6) -- what is
    /// kept of it is multicast into the network and remembered as the pair
    /// passed it, as an announcement heard there is; to every other asker
    /// it answers, a legacy one or one that asked for a unicast answer, it
    /// goes by unicast, and is remembered nowhere.
    ///
    /// # Errors
    ///
    /// [`Ignored`]: why nothing of it is reflected.
    pub fn heard_directly(
        &mut self,
        network: &str,
        from: SocketAddrV4,
        datagram: &[u8],
        now: Instant,
    ) -> Result<Outcome, Ignored> {
        self.heard_directly_within(network, from, datagram, usize::MAX, now)
    }

    /// [`Reflector::heard_directly`], sending for `datagram` at most `most`
    /// bytes in all, as [`Reflector::heard_within`] does.
    ///
    /// # Errors
    ///
    /// [`Ignored`]: why nothing of it is reflected.
    pub fn heard_directly_within(
        &mut self,
        network: &str,
        from: SocketAddrV4,
        datagram: &[u8],
        most: usize,
        now: Instant,
    ) -> Result<Outcome, Ignored> {
        let mut budget = most;
        let (heard_on, message) = self.admitted(network, from, datagram)?;
        if !message.flags.has(Flag::Response) {
            return Err(Ignored::Misplaced);
        }
        if from.port() != self.port {
            return Err(Ignored::Port);
        }
        self.claimed(network, &message, now);
        let known = self.addresses.entry(network.to_owned()).or_default();
        learn(&heard_on, *from.ip(), known, &message, now);
        let mut outcome = Outcome::default();
        let Some(index) = self
            .table
            .pairs
            .iter()
            .position(|pair| pair.announcer == network && pair.listener == network)
        else {
            return Ok(outcome);
        };
        let allowance = Allowance::of(datagram.len());
        let link = Link {
            own: &self.own,
            networks: &self.networks,
        };
        let judged = Judged {
            pair: &self.table.pairs[index],
            announcer: &heard_on,
            sender: *from.ip(),
            claims: None,
            link,
            multicast: &self.multicast,
        };
        // Judged first against what the pair passed seen through what this
        // message adds: what goes to an asker alone is not the network's
        // to remember.
        let mut overlay = Overlay::over(&self.passed[index]);
        let (answers, additionals, withheld, _) = kept(&judged, &message, known, &mut overlay, now);
        let waiting = self.within.get(network).map_or(&[][..], Vec::as_slice);
        let (by_multicast, by_unicast): (Vec<&Legacy>, Vec<&Legacy>) =
            waiting.iter().partition(|query| {
                query.until > now
                    && query.asker.port() == self.port
                    && answers.iter().chain(&additionals).any(|record| {
                        answers_one(
                            record,
                            query
                                .questions
                                .iter()
                                .filter(|question| !question.unicast_response()),
                        )
                    })
            });
        let unicast = answers_to(
            &by_unicast,
            (network, self.port),
            (&answers, &additionals),
            (allowance, &mut budget),
            now,
        );
        outcome.sent = unicast.sent;
        outcome.amplified = unicast.amplified;
        outcome.over_bytes = unicast.over_bytes;
        outcome.withheld = withheld;
        if by_multicast.is_empty() {
            return Ok(outcome);
        }
        // A question asked to be answered by multicast is answered as an
        // announcement heard on the network is passed: remembered, so that
        // its goodbye passes too, and never again within the second.
        let others: usize = self
            .passed
            .iter()
            .enumerate()
            .filter(|(other, _)| *other != index)
            .map(|(_, passed)| passed.records.len())
            .sum();
        let passed = &mut self.passed[index];
        passed.ceiling = MOST_PASSED.saturating_sub(others);
        // Judged again against the pair's own table, whose room the other
        // pairs share: what it refuses is not multicast, and what this run
        // withholds holds all the first run withheld.
        let (answers, additionals, withheld, goodbyes) =
            kept(&judged, &message, known, passed, now);
        outcome.withheld = withheld;
        let multicast = multicast_into(
            &mut self.multicast,
            network,
            (&answers, &additionals),
            (allowance, &mut budget),
            now,
        );
        let sender = *from.ip();
        release(&self.multicast, network, passed, (&goodbyes, sender), now);
        outcome.sent.extend(multicast.sent);
        outcome.repeated += multicast.repeated;
        outcome.amplified += multicast.amplified;
        outcome.over_bytes += multicast.over_bytes;
        outcome.withheld += multicast.unroomed;
        Ok(outcome)
    }

    /// Forgets what has expired: addresses, records passed, claims, the
    /// queries waiting, the records multicast more than a second ago.
    pub fn expire(&mut self, now: Instant) {
        for names in self.addresses.values_mut() {
            names.retain(|_, addresses| {
                addresses.retain(|(_, until)| *until > now);
                !addresses.is_empty()
            });
        }
        for passed in &mut self.passed {
            passed.expire(now);
        }
        for claims in self.claims.values_mut() {
            claims.expire(now);
        }
        for waiting in self.legacy.values_mut().chain(self.within.values_mut()) {
            waiting.retain(|query| query.until > now);
        }
        self.multicast.expire(now);
    }

    /// A goodbye (TTL 0) for every record passed and not yet expired, into
    /// the network it was passed into, each forgotten as it is said: what
    /// the reflector says as it stops, at `now` -- but of a record it
    /// multicast there within [`REPEATED_WITHIN`], which it may not
    /// multicast again so soon (RFC 6762 section 6): that one stays passed,
    /// to be said goodbye to once the second has passed
    /// ([`Reflector::has_passed`]).
    pub fn goodbyes(&mut self, now: Instant) -> Vec<Sent> {
        let mut out = Vec::new();
        for (pair, passed) in self.table.pairs.iter().zip(&mut self.passed) {
            let multicast = &self.multicast;
            let recent = |record: &Record| multicast.is_recent(&pair.listener, record, now);
            let mut records: Vec<Record> = passed
                .records
                .sorted()
                .into_iter()
                .filter(|(Key(record), _)| !recent(record))
                .map(|(Key(record), held)| {
                    let mut record = record.clone();
                    if held.flushed {
                        record.class |= MULTICAST_BIT;
                    }
                    record
                })
                .collect();
            passed.records.retain(|Key(record), _| recent(record));
            passed.rebuild_instances();
            // By name and type, records of one name and type in the order
            // of their keys: the sort is stable.
            records.sort_by(|one, other| {
                (one.name.cmp(&other.name)).then(one.kind().cmp(&other.kind()))
            });
            let responses = responses(&records, &[], Allowance::own());
            self.multicast
                .sent(&pair.listener, responses.sent.iter().copied(), now);
            out.extend(
                responses
                    .datagrams
                    .into_iter()
                    .map(|bytes| Sent::Multicast {
                        network: pair.listener.clone(),
                        bytes,
                    }),
            );
        }
        out
    }

    /// Whether it still holds a record it passed, which a goodbye is yet to
    /// be said to.
    #[must_use]
    pub fn has_passed(&self) -> bool {
        self.passed.iter().any(|passed| !passed.records.is_empty())
    }

    /// The network called `network`, and the message `datagram` is, where
    /// it came from a client's address on it.
    fn admitted(
        &self,
        network: &str,
        from: SocketAddrV4,
        datagram: &[u8],
    ) -> Result<(Network, Message), Ignored> {
        let heard_on = self.table.network(network).ok_or(Ignored::Unknown)?.clone();
        if self.table.is_own(*from.ip()) {
            return Err(Ignored::Own);
        }
        if !heard_on.is_client_address(*from.ip()) {
            return Err(Ignored::OffLink);
        }
        let message = atomos_mdns::message::read(datagram).map_err(Ignored::Malformed)?;
        Ok((heard_on, message))
    }

    /// The names a response heard on `network` claims there: those of its
    /// unique records.
    fn claimed(&mut self, network: &str, message: &Message, now: Instant) {
        self.claims.entry(network.to_owned()).or_default().claim(
            message
                .answers
                .iter()
                .chain(&message.additionals)
                .filter(|record| record.cache_flush()),
            now,
        );
    }

    /// A response heard on `announcer` from `sender`: its addresses learnt,
    /// then what each pair it announces to keeps of it, multicast into the
    /// pair's listener -- but what was multicast there within the second --
    /// and sent to its legacy askers, each place within `allowance`, all
    /// within what is left of `budget`.
    fn answered(
        &mut self,
        announcer: &Network,
        sender: Ipv4Addr,
        message: &Message,
        (allowance, budget): (Allowance, &mut usize),
        now: Instant,
    ) -> Outcome {
        let Self {
            table,
            own,
            networks,
            addresses,
            passed,
            claims,
            legacy,
            port,
            multicast,
            ..
        } = self;
        let known = addresses.entry(announcer.name.clone()).or_default();
        learn(announcer, sender, known, message, now);
        let mut outcome = Outcome::default();
        let mut held: usize = passed.iter().map(|passed| passed.records.len()).sum();
        for (pair, passed) in table.pairs.iter().zip(passed.iter_mut()) {
            if pair.announcer != announcer.name {
                continue;
            }
            let others = held - passed.records.len();
            passed.ceiling = MOST_PASSED.saturating_sub(others);
            // A name claimed on the listener bars only what comes from
            // elsewhere: within a network, its own hosts are its responders.
            let judged = Judged {
                pair,
                announcer,
                sender,
                claims: (pair.listener != pair.announcer)
                    .then(|| claims.get(&pair.listener))
                    .flatten(),
                link: Link { own, networks },
                multicast,
            };
            let (answers, additionals, withheld, goodbyes) =
                kept(&judged, message, known, passed, now);
            outcome.withheld += withheld;
            let into = multicast_into(
                multicast,
                &pair.listener,
                (&answers, &additionals),
                (allowance, &mut *budget),
                now,
            );
            release(multicast, &pair.listener, passed, (&goodbyes, sender), now);
            held = others + passed.records.len();
            outcome.sent.extend(into.sent);
            outcome.repeated += into.repeated;
            outcome.amplified += into.amplified;
            outcome.over_bytes += into.over_bytes;
            outcome.withheld += into.unroomed;
            let waiting: Vec<&Legacy> = legacy
                .get(&pair.listener)
                .map_or(&[][..], Vec::as_slice)
                .iter()
                .collect();
            let unicast = answers_to(
                &waiting,
                (&pair.listener, *port),
                (&answers, &additionals),
                (allowance, &mut *budget),
                now,
            );
            outcome.sent.extend(unicast.sent);
            outcome.amplified += unicast.amplified;
            outcome.over_bytes += unicast.over_bytes;
        }
        outcome
    }

    /// A query heard on `network`: its questions within the link's zones
    /// passed to each network it reaches by multicast, to each host it
    /// reaches within its own network by unicast, each within `allowance`
    /// and all within what is left of `budget`, and remembered where its
    /// answers are to come back to it -- a legacy one only where it asks
    /// nothing beyond them, as its answer repeats what it asked.
    fn asked(
        &mut self,
        network: &str,
        from: SocketAddrV4,
        message: &Message,
        (allowance, budget): (Allowance, &mut usize),
        now: Instant,
    ) -> Outcome {
        let link = Link {
            own: &self.own,
            networks: &self.networks,
        };
        let questions: Vec<Question> = message
            .questions
            .iter()
            .filter(|question| {
                matches!(question.multicast_class(), CLASS_IN | CLASS_ANY)
                    && link.holds(&question.name)
            })
            .take(MOST_QUESTIONS)
            .map(|question| Question {
                name: question.name.clone(),
                kind: question.kind,
                class: question.multicast_class(),
            })
            .collect();
        let mut outcome = Outcome::default();
        let (within, elsewhere): (Vec<&Pair>, Vec<&Pair>) = self
            .table
            .announcers_of(network)
            .partition(|pair| pair.announcer == network);
        if questions.is_empty() {
            return outcome;
        }
        // Its answer repeats the questions as they were asked (section
        // 6.7), not as they were passed on: a legacy one is answered only
        // where none of them lies beyond the link's zones.
        let legacy = from.port() != self.port;
        let answerable = !legacy
            || message
                .questions
                .iter()
                .all(|question| link.holds(&question.name));
        let waiting = Legacy {
            asker: from,
            id: message.id,
            questions: message.questions.clone(),
            until: now + LEGACY_WINDOW,
        };
        if !elsewhere.is_empty() {
            let (bytes, left) = query(&questions, false, allowance);
            outcome.amplified += left * elsewhere.len();
            for pair in &elsewhere {
                let Some(bytes) = afforded(bytes.as_deref(), budget) else {
                    outcome.over_bytes += questions.len() - left;
                    continue;
                };
                outcome.sent.push(Sent::Multicast {
                    network: pair.announcer.clone(),
                    bytes,
                });
            }
            if legacy && answerable {
                wait(
                    self.legacy.entry(network.to_owned()).or_default(),
                    waiting.clone(),
                );
            }
        }
        let hosts: Vec<Ipv4Addr> = within.iter().flat_map(|pair| pair.hosts()).collect();
        if !hosts.is_empty() {
            let (bytes, left) = query(&questions, true, allowance);
            outcome.amplified += left * hosts.len();
            for host in &hosts {
                let Some(bytes) = afforded(bytes.as_deref(), budget) else {
                    outcome.over_bytes += questions.len() - left;
                    continue;
                };
                outcome.sent.push(Sent::Asked {
                    network: network.to_owned(),
                    to: SocketAddrV4::new(*host, self.port),
                    bytes,
                });
            }
            if answerable {
                wait(self.within.entry(network.to_owned()).or_default(), waiting);
            }
        }
        outcome
    }
}

/// The reflector's own query of `questions`, the unicast-response bit set
/// on each where `unicast` (RFC 6762 section 5.4), as many of them as
/// `allowance` holds in one datagram, and how many it did not hold. It
/// holds the first always: a question alone is at most 271 bytes with the
/// header (a name at most 255, RFC 1035 section 2.3.4), within [`DATAGRAM`],
/// and the allowance is twice the datagram heard, which held it.
fn query(questions: &[Question], unicast: bool, allowance: Allowance) -> (Option<Vec<u8>>, usize) {
    let asked: Vec<Question> = questions
        .iter()
        .map(|question| Question {
            class: if unicast {
                question.class | MULTICAST_BIT
            } else {
                question.class
            },
            ..question.clone()
        })
        .collect();
    let limit = allowance.bytes.min(DATAGRAM);
    let mut writer = Writer::new(0, Flags::default(), Compression::Multicast);
    let mut left = 0;
    for question in &asked {
        // At most 32 questions, far fewer than a header counts.
        if !writer.question_within(question, limit) {
            left += 1;
        }
    }
    // Held to DATAGRAM above, far below what a message holds.
    (writer.finish().ok(), left)
}

/// A copy of `bytes` where they are some and what is left of `budget`
/// holds them, taken from it.
fn afforded(bytes: Option<&[u8]>, budget: &mut usize) -> Option<Vec<u8>> {
    let bytes = bytes?;
    *budget = budget.checked_sub(bytes.len())?;
    Some(bytes.to_vec())
}

/// Each of `goodbyes`, said by `sender`, released from `passed` where it
/// passed into `listener` -- multicast there at `now` -- or was never to
/// pass, as another sender still says its record; one cut short by the
/// allowance or the budget stays passed, to be said again.
fn release(
    multicast: &Multicast,
    listener: &str,
    passed: &mut Passed,
    (goodbyes, sender): (&[(Record, bool)], Ipv4Addr),
    now: Instant,
) {
    for (record, passes) in goodbyes {
        if !passes || multicast.is_recent(listener, record, now) {
            passed.release(record, sender);
        }
    }
}

/// `query` waiting among `waiting`, which keeps at most [`MOST_LEGACY`]: a
/// new one takes the place of the oldest.
fn wait(waiting: &mut Vec<Legacy>, query: Legacy) {
    if waiting.len() >= MOST_LEGACY {
        waiting.remove(0);
    }
    waiting.push(query);
}

/// The goodbyes a message holds that release their sender's saying of a
/// record, each with whether it passes ([`release`]).
type Gone = Vec<(Record, bool)>;

/// What a record is judged for: the pair, its announcer, the record's
/// sender there, the names claimed on the listener that bar it, the link
/// whose zones its name must lie within, and when each record was last
/// multicast, which keeps a goodbye within the second from being released.
struct Judged<'j> {
    pair: &'j Pair,
    announcer: &'j Network,
    sender: Ipv4Addr,
    claims: Option<&'j Claims>,
    link: Link<'j>,
    multicast: &'j Multicast,
}

/// What was sent to one place or several for a datagram heard, and what
/// was not.
#[derive(Debug, Default)]
struct Delivered {
    sent: Vec<Sent>,
    /// Records not multicast as they were within the second.
    repeated: usize,
    /// Records past the allowance.
    amplified: usize,
    /// Records past what was left of the budget of bytes.
    over_bytes: usize,
    /// Records not multicast for want of room to remember them.
    unroomed: usize,
}

/// `answers` and `additionals`, kept for `listener`, multicast into it
/// within `allowance` and what is left of `budget` -- but those multicast
/// there within [`REPEATED_WITHIN`] -- and remembered as multicast at
/// `now`.
fn multicast_into(
    multicast: &mut Multicast,
    listener: &str,
    (answers, additionals): (&[Record], &[Record]),
    (allowance, budget): (Allowance, &mut usize),
    now: Instant,
) -> Delivered {
    let ([answers, additionals], repeated, unroomed) =
        multicast.admitted(listener, [answers, additionals], now);
    let budgeted = allowance.bytes > *budget;
    let held = Allowance {
        bytes: allowance.bytes.min(*budget),
        ..allowance
    };
    let responses = responses(&answers, &additionals, held);
    multicast.sent(listener, responses.sent.iter().copied(), now);
    let spent: usize = responses.datagrams.iter().map(Vec::len).sum();
    *budget = budget.saturating_sub(spent);
    let (amplified, over_bytes) = if budgeted {
        (0, responses.left)
    } else {
        (responses.left, 0)
    };
    Delivered {
        sent: responses
            .datagrams
            .into_iter()
            .map(|bytes| Sent::Multicast {
                network: listener.to_owned(),
                bytes,
            })
            .collect(),
        repeated,
        amplified,
        over_bytes,
        unroomed,
    }
}

/// The unicast answers for the queries `waiting` on `listener` that
/// `answers` and `additionals`, kept for it, answer, multicast DNS spoken
/// on `port`. A legacy asker's (a source port other than `port`) as RFC
/// 6762 section 6.7 asks: the query's identifier and questions repeated,
/// TTLs of at most [`LEGACY_TTL`], no cache-flush bit. Another's as a
/// unicast response (section 6): no question, its records as they are. Each
/// in one datagram of at most [`DATAGRAM`], its answers first, then what of
/// the rest it holds; what goes to one asker's host, its queries from any
/// port together, within `allowance`, and all within what is left of
/// `budget`. A legacy answer's names are written as unicast DNS writes
/// them: RFC 6762 section 18.14 forbids an SRV's target compressed in one.
fn answers_to(
    waiting: &[&Legacy],
    (listener, port): (&str, u16),
    (answers, additionals): (&[Record], &[Record]),
    (allowance, budget): (Allowance, &mut usize),
    now: Instant,
) -> Delivered {
    let mut delivered = Delivered::default();
    let mut spent: BTreeMap<Ipv4Addr, Allowance> = BTreeMap::new();
    for query in waiting.iter().filter(|query| query.until > now) {
        let (answering, rest): (Vec<&Record>, Vec<&Record>) = answers
            .iter()
            .chain(additionals)
            .partition(|record| answers_one(record, &query.questions));
        if answering.is_empty() {
            continue;
        }
        let left = spent.entry(*query.asker.ip()).or_insert(allowance);
        let legacy = query.asker.port() != port;
        let as_sent = |record: &&Record| {
            let mut record = (*record).clone();
            if legacy {
                record.ttl = record.ttl.min(LEGACY_TTL);
                record.class = record.multicast_class();
            }
            record
        };
        let answering: Vec<Record> = answering.iter().map(as_sent).collect();
        let rest: Vec<Record> = rest.iter().map(as_sent).collect();
        let questions = if legacy { &query.questions[..] } else { &[] };
        let id = if legacy { query.id } else { 0 };
        let compression = if legacy {
            Compression::Unicast
        } else {
            Compression::Multicast
        };
        let budgeted = left.bytes > *budget;
        let (bytes, unanswered) = answer(
            (id, compression),
            questions,
            (&answering, &rest),
            (left, &mut *budget),
        );
        if budgeted {
            delivered.over_bytes += unanswered;
        } else {
            delivered.amplified += unanswered;
        }
        delivered.sent.extend(bytes.map(|bytes| Sent::Unicast {
            network: listener.to_owned(),
            to: query.asker,
            bytes,
        }));
    }
    delivered
}

/// One unicast answer of `id` repeating `questions`, written by
/// `compression`: as many of `answering`, then of `rest`, as one datagram
/// of [`DATAGRAM`], what is `left` of an asker's allowance and what is left
/// of `budget` hold -- none where no answer fits -- and how many of
/// `answering` it did not hold. What it takes is taken from both.
fn answer(
    (id, compression): (u16, Compression),
    questions: &[Question],
    (answering, rest): (&[Record], &[Record]),
    (left, budget): (&mut Allowance, &mut usize),
) -> (Option<Vec<u8>>, usize) {
    let flags = Flags::default()
        .with(Flag::Response, true)
        .with(Flag::Authoritative, true);
    let limit = left.bytes.min(DATAGRAM).min(*budget);
    let mut writer = Writer::new(id, flags, compression);
    let asked = questions
        .iter()
        .all(|question| writer.question(question).is_ok());
    if left.datagrams == 0 || !asked || writer.size() > limit {
        return (None, answering.len());
    }
    let mut answered = 0;
    for (section, record) in answering
        .iter()
        .map(|record| (Section::Answer, record))
        .chain(rest.iter().map(|record| (Section::Additional, record)))
    {
        if writer.record_within(section, record, limit) && section == Section::Answer {
            answered += 1;
        }
    }
    if answered == 0 {
        return (None, answering.len());
    }
    // Held to DATAGRAM, far below what a message holds.
    let bytes = writer.finish().ok().inspect(|bytes| {
        left.bytes -= bytes.len();
        left.datagrams -= 1;
        *budget -= bytes.len();
    });
    (bytes, answering.len() - answered)
}

/// The addresses a response heard on `on` from `sender` says of names on
/// its link, remembered in `names` as that sender's for their TTL; a
/// goodbye forgets its address, and a record with the cache-flush bit every
/// other address of its name the sender said before this message -- the
/// others it says stay (RFC 6762 section 10.2: a flush keeps what came
/// within the last second, which a message's own records always did).
fn learn(on: &Network, sender: Ipv4Addr, names: &mut Learnt, message: &Message, now: Instant) {
    let mut said: Vec<(&Name, Ipv4Addr)> = Vec::new();
    for record in message.answers.iter().chain(&message.additionals) {
        let Data::Address4(address) = record.data else {
            continue;
        };
        if record.multicast_class() != CLASS_IN || !on.is_client_address(address) {
            continue;
        }
        let key = (sender, record.name.clone());
        if record.ttl == 0 {
            if let Some(addresses) = names.get_mut(&key) {
                addresses.retain(|(known, _)| *known != address);
            }
            continue;
        }
        if !names.contains(&key) && names.len() >= MOST_NAMES {
            continue;
        }
        let until = now + Duration::from_secs(u64::from(record.ttl));
        let addresses = names.entry(key).or_default();
        if record.cache_flush() {
            addresses
                .retain(|(known, _)| *known == address || said.contains(&(&record.name, *known)));
        }
        said.push((&record.name, address));
        if let Some(entry) = addresses.iter_mut().find(|(known, _)| *known == address) {
            entry.1 = until;
        } else if addresses.len() < MOST_ADDRESSES {
            addresses.push((address, until));
        }
    }
}

/// Whether `record` answers one of `questions`: its name asked, of its
/// type or of any.
fn answers_one<'q>(record: &Record, questions: impl IntoIterator<Item = &'q Question>) -> bool {
    questions.into_iter().any(|question| {
        question.name == record.name
            && (question.kind == TYPE_ANY || question.kind == record.kind())
    })
}

/// What `judged`'s pair keeps of `message`, heard on its announcer from
/// its sender: its answers and its additional records kept, how many were
/// withheld, and the goodbyes it holds that release their sender's saying
/// of a record ([`release`], once what is sent is known), each with whether
/// it passes. `known` is the announcer's addresses by sender and name, the
/// message's own among them.
fn kept<M: Memory>(
    judged: &Judged<'_>,
    message: &Message,
    known: &Learnt,
    passed: &mut M,
    now: Instant,
) -> (Vec<Record>, Vec<Record>, usize, Gone) {
    let Judged {
        pair,
        announcer,
        sender,
        claims,
        link,
        ..
    } = *judged;
    let addresses_of = |name: &Name| -> Vec<Ipv4Addr> {
        known
            .get(&(sender, name.clone()))
            .map_or_else(Vec::new, |addresses| {
                addresses.iter().map(|(address, _)| *address).collect()
            })
    };
    let mut goodbyes: Gone = Vec::new();
    // The SRV records first: they decide the instances and the targets the
    // other records are judged by.
    let mut keep = |record: &Record, (port, target): (&u16, &Name), passed: &mut M| -> bool {
        if record.ttl == 0 {
            return goodbye(judged, record, passed, &mut goodbyes, now);
        }
        let Some(transport) = transport_of(&record.name) else {
            return false;
        };
        let port = Port {
            transport,
            number: *port,
        };
        addresses_of(target)
            .into_iter()
            .any(|address| pair.allows(announcer, sender, address, port))
            && passed.remember(record, sender, now)
    };
    let sections = [&message.answers, &message.additionals];
    let mut decided: [Vec<Option<bool>>; 2] = [
        vec![None; message.answers.len()],
        vec![None; message.additionals.len()],
    ];
    for (section, records) in sections.iter().enumerate() {
        for (index, record) in records.iter().enumerate() {
            if claims.is_some_and(|claims| claims.bar(record)) || !link.holds(&record.name) {
                decided[section][index] = Some(false);
            } else if let Data::Service { port, target, .. } = &record.data
                && record.multicast_class() == CLASS_IN
            {
                decided[section][index] = Some(keep(record, (port, target), passed));
            }
        }
    }
    let mut out: [Vec<Record>; 2] = [Vec::new(), Vec::new()];
    let mut withheld = 0;
    // A record said twice in one message is passed once.
    let mut said: Vec<Key> = Vec::new();
    for (section, records) in sections.iter().enumerate() {
        for (index, record) in records.iter().enumerate() {
            let kept = decided[section][index]
                .unwrap_or_else(|| other_kept(judged, record, passed, &mut goodbyes, now));
            let key = Key::of(record);
            if !kept {
                withheld += 1;
            } else if !said.contains(&key) {
                said.push(key);
                out[section].push(record.clone());
            }
        }
    }
    let [answers, additionals] = out;
    (answers, additionals, withheld, goodbyes)
}

/// Whether the goodbye of `record` from `judged`'s sender passes: where
/// its record was passed from that sender, and no other sender still says
/// it. The sender's saying of it is released, from `gone`, once what is
/// sent is known ([`release`]) -- but where the record was multicast into
/// the listener within [`REPEATED_WITHIN`], when the goodbye may not be
/// multicast there (RFC 6762 section 6), or the goodbye is cut short by
/// what may be sent: then the record stays passed, so that its goodbye
/// said again after the second passes, and so does the reflector's own as
/// it stops.
fn goodbye<M: Memory>(
    judged: &Judged<'_>,
    record: &Record,
    passed: &M,
    gone: &mut Gone,
    now: Instant,
) -> bool {
    let last = passed.is_last_goodbye(record, judged.sender);
    if let Some(passes) = last
        && !judged
            .multicast
            .is_recent(&judged.pair.listener, record, now)
    {
        gone.push((record.clone(), passes));
    }
    last == Some(true)
}

/// Whether a record other than an SRV is kept for `judged`'s pair, given
/// what it has passed from the record's sender; a goodbye is kept where
/// [`goodbye`] says.
fn other_kept<M: Memory>(
    judged: &Judged<'_>,
    record: &Record,
    passed: &mut M,
    gone: &mut Gone,
    now: Instant,
) -> bool {
    let Judged {
        pair,
        announcer,
        sender,
        ..
    } = *judged;
    if record.multicast_class() != CLASS_IN {
        return false;
    }
    if record.ttl == 0 {
        return goodbye(judged, record, passed, gone, now);
    }
    let allowed = match (&record.data, record.kind()) {
        (Data::Text(_), TYPE_TXT) => passed.has_instance(sender, &record.name),
        (Data::Pointer(pointed), TYPE_PTR) => {
            passed.has_instance(sender, pointed)
                || (is_enumeration(&record.name) && passed.has_type(sender, pointed))
                || (is_reverse(&record.name) && passed.has_target(sender, pointed))
        }
        (Data::Address4(address), TYPE_A) => {
            passed.has_target(sender, &record.name) && pair.reaches(announcer, sender, *address)
        }
        (Data::Other { .. }, TYPE_NSEC) => {
            passed.has_instance(sender, &record.name) || passed.has_target(sender, &record.name)
        }
        _ => false,
    };
    allowed && passed.remember(record, sender, now)
}

/// The transport of a DNS-SD instance's service: its name's third label,
/// `_tcp` or `_udp` (RFC 6763 section 7).
fn transport_of(instance: &Name) -> Option<Transport> {
    let label = instance.labels().nth(2)?;
    if label.eq_ignore_ascii_case(b"_tcp") {
        Some(Transport::Tcp)
    } else if label.eq_ignore_ascii_case(b"_udp") {
        Some(Transport::Udp)
    } else {
        None
    }
}

/// Whether `name` is DNS-SD's enumeration of service types.
fn is_enumeration(name: &Name) -> bool {
    let labels: Vec<&[u8]> = name.labels().take(3).collect();
    labels.len() == 3
        && labels
            .iter()
            .zip(ENUMERATION)
            .all(|(label, expected)| label.eq_ignore_ascii_case(expected))
}

/// Whether `name` is an IPv4 address's reverse name, below `in-addr.arpa`.
fn is_reverse(name: &Name) -> bool {
    let labels: Vec<&[u8]> = name.labels().collect();
    labels.len() >= 2
        && labels[labels.len() - 2].eq_ignore_ascii_case(b"in-addr")
        && labels[labels.len() - 1].eq_ignore_ascii_case(b"arpa")
}

/// Whether `record`, written alone as the only answer of a message, fits
/// a datagram of [`DATAGRAM`].
fn fits_alone(record: &Record) -> bool {
    Writer::new(0, Flags::default(), Compression::Multicast).record_within(
        Section::Answer,
        record,
        DATAGRAM,
    )
}

/// Reflected responses, made record by record: each datagram as many
/// records, in order, as [`DATAGRAM`] holds written compressed, a record
/// longer than it alone; none past the allowance of the datagram heard.
struct Packer<'r> {
    flags: Flags,
    allowance: Allowance,
    done: Vec<Vec<u8>>,
    spent: usize,
    current: Writer<'r>,
    /// The records not sent: past the allowance, or longer than any
    /// message.
    left: usize,
}

impl<'r> Packer<'r> {
    fn new(allowance: Allowance) -> Self {
        let flags = Flags::default()
            .with(Flag::Response, true)
            .with(Flag::Authoritative, true);
        Self {
            flags,
            allowance,
            done: Vec::new(),
            spent: 0,
            current: Writer::new(0, flags, Compression::Multicast),
            left: 0,
        }
    }

    /// `record` sent next, in `section`, where it goes: in the datagram
    /// being made, or the next, within the allowance. Whether it went.
    fn push(&mut self, section: Section, record: &'r Record) -> bool {
        if self.within(section, record, DATAGRAM) {
            return true;
        }
        if self.current.counts() != [0; 4] {
            self.close();
            if self.within(section, record, DATAGRAM) {
                return true;
            }
        }
        // Longer than a datagram of DATAGRAM alone: sent alone, up to the
        // longest message read.
        if self.within(section, record, LONGEST) {
            self.close();
            return true;
        }
        self.left += 1;
        false
    }

    /// Whether `record`, written into the datagram being made, leaves it
    /// within `limit` and the allowance; where not, it is taken back.
    fn within(&mut self, section: Section, record: &'r Record, limit: usize) -> bool {
        let allowed = self.allowance.bytes.saturating_sub(self.spent);
        self.done.len() < self.allowance.datagrams
            && self
                .current
                .record_within(section, record, limit.min(allowed))
    }

    /// The datagram being made, done, and the next begun.
    fn close(&mut self) {
        let next = Writer::new(0, self.flags, Compression::Multicast);
        let current = std::mem::replace(&mut self.current, next);
        // Within LONGEST, which every datagram made is held to.
        let made = current
            .finish()
            .ok()
            .inspect(|bytes| self.spent += bytes.len());
        self.done.extend(made);
    }

    /// The datagrams made, and how many records were not sent.
    fn finish(mut self) -> (Vec<Vec<u8>>, usize) {
        if self.current.counts() != [0; 4] {
            self.close();
        }
        (self.done, self.left)
    }
}

/// Reflected responses: the datagrams, the records they hold, and how many
/// records were left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Responses<'r> {
    /// The datagrams, each a response.
    pub datagrams: Vec<Vec<u8>>,
    /// The records they hold, in order.
    pub sent: Vec<&'r Record>,
    /// How many records were left out: past the allowance, or longer than
    /// any message of [`LONGEST`].
    pub left: usize,
}

/// `answers` and `additionals` as reflected responses within `allowance`,
/// their names compressed as multicast DNS compresses them (RFC 6762
/// section 18.14): each message of as many records, in order, as
/// [`DATAGRAM`] holds, a record longer than it alone, and a record no
/// message of [`LONGEST`] holds, or past the allowance, left out.
#[must_use]
pub fn responses<'r>(
    answers: &'r [Record],
    additionals: &'r [Record],
    allowance: Allowance,
) -> Responses<'r> {
    let mut packer = Packer::new(allowance);
    let mut sent = Vec::new();
    let records = answers
        .iter()
        .map(|record| (Section::Answer, record))
        .chain(
            additionals
                .iter()
                .map(|record| (Section::Additional, record)),
        );
    for (section, record) in records {
        if packer.push(section, record) {
            sent.push(record);
        }
    }
    let (datagrams, left) = packer.finish();
    Responses {
        datagrams,
        sent,
        left,
    }
}
