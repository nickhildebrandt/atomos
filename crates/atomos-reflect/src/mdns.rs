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

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use atomos_dns::message::{
    CLASS_ANY, CLASS_IN, Data, Flag, Flags, MULTICAST_BIT, Message, Question, Record, TYPE_A,
    TYPE_ANY, TYPE_NSEC, TYPE_PTR, TYPE_SRV, TYPE_TXT,
};
use atomos_dns::name::Name;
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// What to send.
    pub sent: Vec<Sent>,
    /// How many records were held back, not allowed where they would have
    /// gone (counted once for each pair).
    pub withheld: usize,
}

/// A record as a cache knows it: without its TTL and its cache-flush bit.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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
type Learnt = HashMap<(Ipv4Addr, Name), Vec<(Ipv4Addr, Instant)>>;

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
    records: HashMap<Key, Held>,
    /// The instances whose SRV was passed, by their sender: their service
    /// type and target.
    instances: HashMap<(Ipv4Addr, Name), (Name, Name)>,
    /// How many records it may hold: [`MOST_PASSED`] less what the other
    /// pairs hold, set before each message it judges.
    ceiling: usize,
}

impl Passed {
    fn has_instance(&self, by: Ipv4Addr, name: &Name) -> bool {
        self.instances.contains_key(&(by, name.clone()))
    }

    fn has_target(&self, by: Ipv4Addr, name: &Name) -> bool {
        self.instances
            .iter()
            .any(|((sender, _), (_, target))| *sender == by && target == name)
    }

    fn has_type(&self, by: Ipv4Addr, name: &Name) -> bool {
        self.instances
            .iter()
            .any(|((sender, _), (service, _))| *sender == by && service == name)
    }

    /// Whether the goodbye of `record` from `by` is the last of its senders':
    /// where it is, the record goes from the listener.
    fn is_last_goodbye(&self, record: &Record, by: Ipv4Addr) -> Option<bool> {
        self.records
            .get(&Key::of(record))
            .filter(|held| held.by.contains(&by))
            .map(|held| held.by.len() == 1)
    }

    fn remember(&mut self, record: &Record, by: Ipv4Addr, now: Instant) -> bool {
        let key = Key::of(record);
        if !self.records.contains_key(&key) && self.records.len() >= self.ceiling {
            return false;
        }
        let alone = Message {
            answers: vec![record.clone()],
            ..Message::default()
        };
        if encoded_length(&alone) > DATAGRAM {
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

    /// `by`'s saying of `record` gone: the record forgotten once none of
    /// its senders says it.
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

    fn rebuild_instances(&mut self) {
        let mut instances = HashMap::new();
        for (Key(record), held) in &self.records {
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

/// The names the responders of one network have claimed (RFC 6762 section
/// 8), each until its record's TTL ends.
#[derive(Debug, Default)]
struct Claims {
    names: HashMap<Name, Instant>,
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
        record.ttl > 0 && (self.full_until.is_some() || self.names.contains_key(&record.name))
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
    addresses: HashMap<String, Learnt>,
    /// What each pair passed, by the pair's place in the table.
    passed: Vec<Passed>,
    /// The names claimed on each listening network.
    claims: HashMap<String, Claims>,
    /// The legacy queries waiting on each listening network.
    legacy: HashMap<String, Vec<Legacy>>,
    /// The queries asked within each network, waiting for its hosts'
    /// answers.
    within: HashMap<String, Vec<Legacy>>,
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
            addresses: HashMap::new(),
            passed,
            claims: HashMap::new(),
            legacy: HashMap::new(),
            within: HashMap::new(),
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
        let (heard_on, message) = self.admitted(network, from, datagram)?;
        if message.flags.has(Flag::Response) {
            if from.port() != self.port {
                return Err(Ignored::Port);
            }
            self.claimed(network, &message, now);
            Ok(self.answered(&heard_on, *from.ip(), &message, now))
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
            Ok(self.asked(network, from, &message, now))
        }
    }

    /// What a datagram heard at the machine's own address on `network`,
    /// from `from` at `now`, comes to: a host's answer to the questions
    /// asked within the network, what is kept of it sent by unicast to each
    /// asker it answers, and remembered nowhere.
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
        let mut outcome = Outcome {
            sent: Vec::new(),
            withheld: 0,
        };
        let Some(index) = self
            .table
            .pairs
            .iter()
            .position(|pair| pair.announcer == network && pair.listener == network)
        else {
            return Ok(outcome);
        };
        // Judged against what the pair passed, into a copy: what goes to
        // one asker is not the network's to remember.
        let mut passed = self.passed[index].clone();
        passed.ceiling = MOST_PASSED;
        let judged = Judged {
            pair: &self.table.pairs[index],
            announcer: &heard_on,
            sender: *from.ip(),
            claims: None,
            link: Link {
                own: &self.own,
                networks: &self.networks,
            },
        };
        let (answers, additionals, withheld) = kept(&judged, &message, known, &mut passed, now);
        outcome.withheld = withheld;
        outcome.sent = answers_to(
            self.within.get(network).map_or(&[][..], Vec::as_slice),
            (network, self.port),
            &answers,
            &additionals,
            now,
        );
        Ok(outcome)
    }

    /// Forgets what has expired: addresses, records passed, claims, the
    /// queries waiting.
    pub fn expire(&mut self, now: Instant) {
        for names in self.addresses.values_mut() {
            for addresses in names.values_mut() {
                addresses.retain(|(_, until)| *until > now);
            }
            names.retain(|_, addresses| !addresses.is_empty());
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
    }

    /// A goodbye (TTL 0) for every record passed and not yet expired, into
    /// the network it was passed into: what the reflector says as it stops.
    #[must_use]
    pub fn goodbyes(&self) -> Vec<Sent> {
        let mut out = Vec::new();
        for (pair, passed) in self.table.pairs.iter().zip(&self.passed) {
            let mut records: Vec<Record> = passed
                .records
                .iter()
                .map(|(Key(record), held)| {
                    let mut record = record.clone();
                    if held.flushed {
                        record.class |= MULTICAST_BIT;
                    }
                    record
                })
                .collect();
            records.sort_by(|one, other| {
                (one.name.cmp(&other.name)).then(one.kind().cmp(&other.kind()))
            });
            for bytes in responses(&records, &[]) {
                out.push(Sent::Multicast {
                    network: pair.listener.clone(),
                    bytes,
                });
            }
        }
        out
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
    /// then what each pair it announces to keeps of it.
    fn answered(
        &mut self,
        announcer: &Network,
        sender: Ipv4Addr,
        message: &Message,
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
            ..
        } = self;
        let known = addresses.entry(announcer.name.clone()).or_default();
        learn(announcer, sender, known, message, now);
        let mut outcome = Outcome {
            sent: Vec::new(),
            withheld: 0,
        };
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
            };
            let (answers, additionals, withheld) = kept(&judged, message, known, passed, now);
            held = others + passed.records.len();
            outcome.withheld += withheld;
            for bytes in responses(&answers, &additionals) {
                outcome.sent.push(Sent::Multicast {
                    network: pair.listener.clone(),
                    bytes,
                });
            }
            outcome.sent.extend(answers_to(
                legacy.get(&pair.listener).map_or(&[][..], Vec::as_slice),
                (&pair.listener, *port),
                &answers,
                &additionals,
                now,
            ));
        }
        outcome
    }

    /// A query heard on `network`: its questions within the link's zones
    /// passed to each network it reaches by multicast, to each host it
    /// reaches within its own network by unicast, and remembered where its
    /// answers are to come back to it -- a legacy one only where it asks
    /// nothing beyond them, as its answer repeats what it asked.
    fn asked(
        &mut self,
        network: &str,
        from: SocketAddrV4,
        message: &Message,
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
        let mut outcome = Outcome {
            sent: Vec::new(),
            withheld: 0,
        };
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
            let bytes = query(&questions, false);
            outcome
                .sent
                .extend(elsewhere.iter().map(|pair| Sent::Multicast {
                    network: pair.announcer.clone(),
                    bytes: bytes.clone(),
                }));
            if legacy && answerable {
                wait(
                    self.legacy.entry(network.to_owned()).or_default(),
                    waiting.clone(),
                );
            }
        }
        let hosts: Vec<Ipv4Addr> = within.iter().flat_map(|pair| pair.hosts()).collect();
        if !hosts.is_empty() {
            let bytes = query(&questions, true);
            outcome.sent.extend(hosts.iter().map(|host| Sent::Asked {
                network: network.to_owned(),
                to: SocketAddrV4::new(*host, self.port),
                bytes: bytes.clone(),
            }));
            if answerable {
                wait(self.within.entry(network.to_owned()).or_default(), waiting);
            }
        }
        outcome
    }
}

/// The reflector's own query of `questions`, the unicast-response bit set
/// on each where `unicast` (RFC 6762 section 5.4).
fn query(questions: &[Question], unicast: bool) -> Vec<u8> {
    let query = Message {
        questions: questions
            .iter()
            .map(|question| Question {
                class: if unicast {
                    question.class | MULTICAST_BIT
                } else {
                    question.class
                },
                ..question.clone()
            })
            .collect(),
        ..Message::default()
    };
    // A query of at most 32 questions of names of at most 255 bytes is far
    // below what a message holds, and is written.
    query.bytes().unwrap_or_default()
}

/// `query` waiting among `waiting`, which keeps at most [`MOST_LEGACY`]: a
/// new one takes the place of the oldest.
fn wait(waiting: &mut Vec<Legacy>, query: Legacy) {
    if waiting.len() >= MOST_LEGACY {
        waiting.remove(0);
    }
    waiting.push(query);
}

/// What a record is judged for: the pair, its announcer, the record's
/// sender there, the names claimed on the listener that bar it, and the
/// link whose zones its name must lie within.
struct Judged<'j> {
    pair: &'j Pair,
    announcer: &'j Network,
    sender: Ipv4Addr,
    claims: Option<&'j Claims>,
    link: Link<'j>,
}

/// The unicast answers for the queries `waiting` on `listener` that
/// `answers` and `additionals`, kept for it, answer, multicast DNS spoken
/// on `port`. A legacy asker's (a source port other than `port`) as RFC
/// 6762 section 6.7 asks: the query's identifier and questions repeated,
/// TTLs of at most [`LEGACY_TTL`], no cache-flush bit. Another's as a
/// unicast response (section 6): no question, its records as they are. Each
/// in one datagram of at most [`DATAGRAM`].
fn answers_to(
    waiting: &[Legacy],
    (listener, port): (&str, u16),
    answers: &[Record],
    additionals: &[Record],
    now: Instant,
) -> Vec<Sent> {
    let mut out = Vec::new();
    for query in waiting.iter().filter(|query| query.until > now) {
        let (answering, rest): (Vec<&Record>, Vec<&Record>) = answers
            .iter()
            .chain(additionals)
            .partition(|record| answers_one(record, &query.questions));
        if answering.is_empty() {
            continue;
        }
        let legacy = query.asker.port() != port;
        let as_sent = |record: &&Record| {
            let mut record = (*record).clone();
            if legacy {
                record.ttl = record.ttl.min(LEGACY_TTL);
                record.class = record.multicast_class();
            }
            record
        };
        let mut message = Message {
            id: if legacy { query.id } else { 0 },
            flags: Flags::default()
                .with(Flag::Response, true)
                .with(Flag::Authoritative, true),
            questions: if legacy {
                query.questions.clone()
            } else {
                Vec::new()
            },
            answers: answering.iter().map(as_sent).collect(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
        for record in rest.iter().map(as_sent) {
            message.additionals.push(record);
            if encoded_length(&message) > DATAGRAM {
                message.additionals.pop();
            }
        }
        while encoded_length(&message) > DATAGRAM && message.answers.len() > 1 {
            message.answers.pop();
        }
        out.extend(message.bytes().ok().map(|bytes| Sent::Unicast {
            network: listener.to_owned(),
            to: query.asker,
            bytes,
        }));
    }
    out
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
        if !names.contains_key(&key) && names.len() >= MOST_NAMES {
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
fn answers_one(record: &Record, questions: &[Question]) -> bool {
    questions.iter().any(|question| {
        question.name == record.name
            && (question.kind == TYPE_ANY || question.kind == record.kind())
    })
}

/// What `judged`'s pair keeps of `message`, heard on its announcer from
/// its sender: its answers and its additional records kept, and how many
/// were withheld. `known` is the announcer's addresses by sender and name,
/// the message's own among them.
fn kept(
    judged: &Judged<'_>,
    message: &Message,
    known: &Learnt,
    passed: &mut Passed,
    now: Instant,
) -> (Vec<Record>, Vec<Record>, usize) {
    let Judged {
        pair,
        announcer,
        sender,
        claims,
        link,
    } = *judged;
    let addresses_of = |name: &Name| -> Vec<Ipv4Addr> {
        known
            .get(&(sender, name.clone()))
            .map_or_else(Vec::new, |addresses| {
                addresses.iter().map(|(address, _)| *address).collect()
            })
    };
    let mut goodbyes: Vec<Record> = Vec::new();
    // The SRV records first: they decide the instances and the targets the
    // other records are judged by.
    let mut keep = |record: &Record, (port, target): (&u16, &Name), passed: &mut Passed| -> bool {
        if record.ttl == 0 {
            return goodbye(record, sender, passed, &mut goodbyes);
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
    for gone in &goodbyes {
        passed.release(gone, sender);
    }
    let [answers, additionals] = out;
    (answers, additionals, withheld)
}

/// Whether the goodbye of `record` from `sender` passes: where its record
/// was passed from that sender, and no other sender still says it. Either
/// way the sender's saying of it is released, in `gone`, once the whole
/// message is judged.
fn goodbye(record: &Record, sender: Ipv4Addr, passed: &Passed, gone: &mut Vec<Record>) -> bool {
    let last = passed.is_last_goodbye(record, sender);
    if last.is_some() {
        gone.push(record.clone());
    }
    last == Some(true)
}

/// Whether a record other than an SRV is kept for `judged`'s pair, given
/// what it has passed from the record's sender; a goodbye is kept where
/// [`goodbye`] says.
fn other_kept(
    judged: &Judged<'_>,
    record: &Record,
    passed: &mut Passed,
    gone: &mut Vec<Record>,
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
        return goodbye(record, sender, passed, gone);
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

/// How many bytes `message` is on the wire; past what any message holds
/// where it holds what none does.
fn encoded_length(message: &Message) -> usize {
    message.bytes().map_or(usize::MAX, |bytes| bytes.len())
}

/// `answers` and `additionals` as reflected responses: each message of as
/// many records, in order, as [`DATAGRAM`] holds, a record longer than it
/// alone, and a record no message of [`LONGEST`] holds left out.
#[must_use]
pub fn responses(answers: &[Record], additionals: &[Record]) -> Vec<Vec<u8>> {
    let flags = Flags::default()
        .with(Flag::Response, true)
        .with(Flag::Authoritative, true);
    let empty = Message {
        flags,
        ..Message::default()
    };
    let mut out = Vec::new();
    let mut current = empty.clone();
    let records = answers
        .iter()
        .map(|record| (true, record))
        .chain(additionals.iter().map(|record| (false, record)));
    for (answer, record) in records {
        let mut tried = current.clone();
        push(&mut tried, answer, record);
        if encoded_length(&tried) <= DATAGRAM {
            current = tried;
            continue;
        }
        if current != empty {
            out.extend(current.bytes().ok());
        }
        let mut alone = empty.clone();
        push(&mut alone, answer, record);
        if encoded_length(&alone) <= DATAGRAM {
            current = alone;
        } else {
            if encoded_length(&alone) <= LONGEST {
                out.extend(alone.bytes().ok());
            }
            current = empty.clone();
        }
    }
    if current != empty {
        out.extend(current.bytes().ok());
    }
    out
}

/// `record` added to `message`'s answers or additional records.
fn push(message: &mut Message, answer: bool, record: &Record) {
    if answer {
        message.answers.push(record.clone());
    } else {
        message.additionals.push(record.clone());
    }
}
