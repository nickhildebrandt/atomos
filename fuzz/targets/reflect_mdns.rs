// SPDX-License-Identifier: Apache-2.0

//! The multicast DNS reflector driven by what anyone on two networks sends
//! it (§7; decision 0284): a router providing `iot` (192.168.2.0/24) and
//! `lan` (192.168.1.0/24), a route from `lan` to `iot` narrowed to
//! `tcp/80` and `tcp/631` -- the pair iot -> lan -- and the server
//! 192.168.1.10 opening `tcp/22` and `tcp/445` to its own isolated network
//! -- the pair lan -> lan. The input is a run of datagrams, each heard on a
//! network's group or at the router's own address on it, from a source and
//! a port, a while after the one before, as its frame's first byte and the
//! top bit of its length say.
//!
//! The judge is the allowed set, written out here from the table's meaning
//! rather than asked of the crate (network-isolation research section 5.1,
//! RFC 6762, RFC 6763), whatever the datagrams:
//! - every SRV the reflector sends into a listener names a target with an
//!   address its sender told the reflector -- an A record of a response it
//!   heard on the announcer -- at which the pair allows the SRV's port of
//!   its transport;
//! - every A record it sends is an address the pair reaches, and a reach of
//!   one host passes only what the host itself says: nothing heard on `lan`
//!   from another client goes back into `lan`;
//! - no record with a TTL from `iot` goes into `lan` under a name a
//!   responder on `lan` claimed -- by a unique record of a response from
//!   port 5353, or a probe's authority -- while its TTL lasts;
//! - a response goes only into a listener of the network it was heard on,
//!   and a legacy answer only to an asker of that listener; a query only
//!   into a network the network it was heard on reaches, as a plain query
//!   of questions alone: by multicast into `iot`, and within `lan` to the
//!   server alone by unicast, every question asking for a unicast answer;
//! - what comes to the router's own address is only a host's answer, sent
//!   only to an asker whose question was asked within its network -- by
//!   unicast, or by multicast into that network where an asker there asked
//!   from port 5353 for a multicast answer (RFC 6762 sections 5.4 and 6);
//! - no record is multicast into a network within a second of its last
//!   multicast there (RFC 6762 section 6), the goodbyes said at the end
//!   among them;
//! - what one datagram heard makes the reflector send to one place -- a
//!   network, an asker, a host -- is at most `AMPLIFICATION` times its bytes,
//!   in at most as many times the datagrams of `DATAGRAM` they would fill;
//! - nothing heard from the router's own address, or from no client of the
//!   link, is sent anywhere;
//! - the goodbyes said at the end follow the same rules, TTL 0;
//! - and every datagram it sends conforms as the traffic classification
//!   judges a machine's own multicast DNS (`atomos_mdns::link::conforming`,
//!   `traffic:encrypted`): from port 5353, to the group or to its peer's
//!   port, every name within the link's zones.
//!
//! Checksums: none.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use atomos_dns::message::{Data, Flag, Message, Record};
use atomos_dns::name::Name;
use atomos_interface_name::InterfaceName;
use atomos_mdns::browse::PORT;
use atomos_mdns::link::{Datagram, Link, Way, conforming};
use atomos_reflect::mdns::{
    AMPLIFICATION, DATAGRAM, Ignored, LEGACY_TTL, REPEATED_WITHIN, Reflector, Sent,
};
use atomos_reflect::table::{Network, Pair, Port, Ports, Reach, Table, Transport};

/// The network of devices: the announcer of the route's pair.
const IOT: &str = "iot";
/// The network of clients: the route's listener, and its own server's.
const LAN: &str = "lan";

/// The router's own addresses.
const IOT_ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 2, 1);
const LAN_ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
/// The one server `lan`'s own clients may reach.
const SERVER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);

/// Where a datagram comes from, by three bits of its frame: two devices,
/// the server, a client, the router on each network, `iot`'s broadcast
/// and an address beyond both.
const SOURCES: [Ipv4Addr; 8] = [
    Ipv4Addr::new(192, 168, 2, 20),
    Ipv4Addr::new(192, 168, 2, 30),
    SERVER,
    Ipv4Addr::new(192, 168, 1, 50),
    LAN_ROUTER,
    IOT_ROUTER,
    Ipv4Addr::new(192, 168, 2, 255),
    Ipv4Addr::new(10, 0, 0, 5),
];

/// How long after the datagram before one comes, by three bits of its
/// frame: from at once to past an hour, across the legacy window and the
/// TTLs a responder gives.
const PAUSES: [Duration; 8] = [
    Duration::ZERO,
    Duration::from_millis(1),
    Duration::from_millis(100),
    Duration::from_secs(1),
    Duration::from_secs(3),
    Duration::from_secs(10),
    Duration::from_secs(120),
    Duration::from_secs(4_500),
];

/// The port a legacy asker sends from (RFC 6762 section 6.7): any but
/// 5353.
const LEGACY_PORT: u16 = 49_152;

/// `number` of TCP.
fn tcp(number: u16) -> Port {
    Port {
        transport: Transport::Tcp,
        number,
    }
}

/// The fixed table.
fn table() -> Table {
    let network = |name: &'static str, address: Ipv4Addr| Network {
        name: InterfaceName::new(name),
        address,
        prefix: 24,
        routers: Vec::new(),
    };
    Table {
        search_port: 61_900,
        networks: vec![network(IOT, IOT_ROUTER), network(LAN, LAN_ROUTER)],
        pairs: vec![
            Pair {
                announcer: IOT.to_owned(),
                listener: LAN.to_owned(),
                reach: vec![Reach {
                    host: None,
                    ports: Ports::Listed([tcp(80), tcp(631)].into()),
                }],
            },
            Pair {
                announcer: LAN.to_owned(),
                listener: LAN.to_owned(),
                reach: vec![Reach {
                    host: Some(SERVER),
                    ports: Ports::Listed([tcp(22), tcp(445)].into()),
                }],
            },
        ],
    }
}

/// Whether `sent` conforms as the traffic classification judges a
/// machine's own multicast DNS, on the link of the router's two networks.
fn conforms(sent: &Sent) {
    let (bytes, way) = match sent {
        Sent::Multicast { bytes, .. } => (bytes, Way::Group { from: PORT }),
        Sent::Unicast { to, bytes, .. } | Sent::Asked { to, bytes, .. } => (
            bytes,
            Way::Unicast {
                from: PORT,
                to: to.port(),
            },
        ),
    };
    let verdict = conforming(
        &Datagram {
            bytes,
            whole: true,
            way,
        },
        &Link {
            own: &[IOT_ROUTER, LAN_ROUTER],
            networks: &[(IOT_ROUTER, 24), (LAN_ROUTER, 24)],
        },
    );
    assert!(verdict.is_ok(), "{sent:?} does not conform: {verdict:?}");
}

/// Whether `address` is a client's on `network`: on its /24, neither the
/// network's address, nor its broadcast, nor the router's.
fn is_client(network: &str, address: Ipv4Addr) -> bool {
    let third = if network == IOT { 2 } else { 1 };
    let [a, b, c, d] = address.octets();
    [a, b, c] == [192, 168, third] && !matches!(d, 0 | 1 | 255)
}

/// Whether the pair from `announcer` into `listener` reaches `address` as
/// `sender` says it -- any sender where `sender` is `None`, not known: any
/// client of `iot` for the route, the server alone, of itself, within
/// `lan`.
fn reaches(announcer: &str, listener: &str, sender: Option<Ipv4Addr>, address: Ipv4Addr) -> bool {
    match (announcer, listener) {
        (IOT, LAN) => is_client(IOT, address),
        (LAN, LAN) => address == SERVER && sender.is_none_or(|sender| sender == SERVER),
        _ => false,
    }
}

/// Whether the pair from `announcer` into `listener` allows `port` at
/// `address` as `sender` says it.
fn allows(
    announcer: &str,
    listener: &str,
    sender: Option<Ipv4Addr>,
    address: Ipv4Addr,
    port: Port,
) -> bool {
    let ports: &[Port] = match (announcer, listener) {
        (IOT, LAN) => &[tcp(80), tcp(631)],
        (LAN, LAN) => &[tcp(22), tcp(445)],
        _ => &[],
    };
    reaches(announcer, listener, sender, address) && ports.contains(&port)
}

/// The transport an instance's name gives its service: its third label,
/// `_tcp` or `_udp` (RFC 6763 section 7).
fn transport(instance: &Name) -> Option<Transport> {
    let label = instance.labels().nth(2)?;
    if label.eq_ignore_ascii_case(b"_tcp") {
        Some(Transport::Tcp)
    } else if label.eq_ignore_ascii_case(b"_udp") {
        Some(Transport::Udp)
    } else {
        None
    }
}

/// The addresses each network's responses named, by name: each with the
/// sender that named it.
type Told = BTreeMap<&'static str, BTreeMap<Name, BTreeSet<(Ipv4Addr, Ipv4Addr)>>>;

/// The names each network's responders claimed, until when.
type Claimed = BTreeMap<&'static str, BTreeMap<Name, Instant>>;

/// What the judge remembers of the run, from the datagrams alone.
#[derive(Default)]
struct Model {
    told: Told,
    claimed: Claimed,
    /// Who asked a question within each network, by unicast to its hosts.
    asked_within: BTreeSet<(&'static str, SocketAddrV4)>,
    /// The networks within which an asker from port 5353 asked a question
    /// for a multicast answer: the unicast-response bit clear.
    asked_for_multicast: BTreeSet<&'static str>,
    /// When each record, without its TTL and cache-flush bit, was last
    /// multicast into each network.
    multicast: BTreeMap<(String, Record), Instant>,
}

impl Model {
    /// `message`'s records multicast into `network` at `now`, none of them
    /// within a second of its last multicast there.
    fn multicast(&mut self, network: &str, message: &Message, now: Instant) {
        for record in message.answers.iter().chain(&message.additionals) {
            let mut key = record.clone();
            key.ttl = 0;
            key.class = record.multicast_class();
            if let Some(last) = self.multicast.insert((network.to_owned(), key), now) {
                assert!(
                    now.saturating_duration_since(last) >= REPEATED_WITHIN,
                    "{record:?} multicast into {network} again within the second"
                );
            }
        }
    }
}

impl Model {
    /// `records`' names claimed on `network` at `now`, each for its TTL.
    fn claim<'r>(
        &mut self,
        network: &'static str,
        records: impl Iterator<Item = &'r Record>,
        now: Instant,
    ) {
        let names = self.claimed.entry(network).or_default();
        for record in records.filter(|record| record.ttl > 0) {
            let until = now + Duration::from_secs(u64::from(record.ttl));
            let claimed = names.entry(record.name.clone()).or_insert(until);
            *claimed = (*claimed).max(until);
        }
    }
}

/// Every record of `message`, sent at `now`, holds the allowed set of the
/// pair from `announcer` into `listener` as `sender` said it, given what
/// was told and claimed.
fn records_allowed(
    message: &Message,
    (announcer, listener): (&'static str, &str),
    sender: Ipv4Addr,
    model: &Model,
    now: Instant,
) {
    assert!(
        matches!((announcer, listener), (IOT, LAN) | (LAN, LAN)),
        "a response from {announcer} goes only into a listener of a pair: not {listener}"
    );
    assert!(
        message.authorities.is_empty(),
        "a response re-sent has no authority"
    );
    if announcer == listener {
        assert_eq!(sender, SERVER, "within {listener}, the server's own alone");
    }
    let claimed = model.claimed.get(listener);
    for record in message.answers.iter().chain(&message.additionals) {
        if announcer != listener && record.ttl > 0 {
            let until = claimed.and_then(|names| names.get(&record.name));
            assert!(
                until.is_none_or(|until| *until <= now),
                "{} from {announcer} into {listener}, where it is claimed",
                record.name
            );
        }
        assert!(
            holds(record, (announcer, listener), Some(sender), &model.told),
            "{record:?} from {sender} on {announcer} into {listener}"
        );
    }
}

/// One datagram heard, judged: on `network`'s group, or `directly` at the
/// router's own address on it.
#[allow(
    clippy::too_many_lines,
    reason = "one judge, one case of what is sent after another"
)]
fn judge(
    reflector: &mut Reflector,
    model: &mut Model,
    (network, directly): (&'static str, bool),
    from: SocketAddrV4,
    datagram: &[u8],
    now: Instant,
) {
    let outcome = if directly {
        reflector.heard_directly_within(network, from, datagram, usize::MAX, now)
    } else {
        reflector.heard(network, from, datagram, now)
    };
    if [LAN_ROUTER, IOT_ROUTER].contains(from.ip()) {
        assert_eq!(outcome, Err(Ignored::Own), "the router's own");
        return;
    }
    if !is_client(network, *from.ip()) {
        assert_eq!(outcome, Err(Ignored::OffLink), "no client of the link");
        return;
    }
    let Ok(heard) = atomos_mdns::message::read(datagram) else {
        assert!(outcome.is_err(), "what does not read is not reflected");
        return;
    };
    let response = heard.flags.has(Flag::Response);
    if response && from.port() == PORT {
        // What a responder claims: its unique records' names.
        model.claim(
            network,
            heard
                .answers
                .iter()
                .chain(&heard.additionals)
                .filter(|record| record.cache_flush()),
            now,
        );
    } else if !response && !directly {
        // A probe claims what its authority names.
        model.claim(network, heard.authorities.iter(), now);
    }
    let Ok(outcome) = outcome else {
        return;
    };
    assert!(response || !directly, "only an answer comes directly");
    if response {
        // What the reflector may learn: the addresses this response names.
        let names = model.told.entry(network).or_default();
        for record in heard
            .answers
            .iter()
            .chain(&heard.authorities)
            .chain(&heard.additionals)
        {
            if let Data::Address4(address) = record.data {
                names
                    .entry(record.name.clone())
                    .or_default()
                    .insert((*from.ip(), address));
            }
        }
    }
    amplified_at_most(&outcome.sent, datagram.len());
    for sent in &outcome.sent {
        conforms(sent);
        match sent {
            Sent::Multicast {
                network: into,
                bytes,
            } => {
                let message = atomos_dns::message::read(bytes).expect("what is sent reads");
                if directly {
                    assert!(
                        into == network && model.asked_for_multicast.contains(network),
                        "a host's answer multicast only where a multicast answer was asked"
                    );
                }
                if message.flags.has(Flag::Response) {
                    assert!(response, "a response comes only of a response");
                    model.multicast(into, &message, now);
                    records_allowed(&message, (network, into), *from.ip(), model, now);
                } else {
                    assert!(!response, "a query comes only of a query");
                    assert_eq!(network, LAN, "only lan reaches an announcer");
                    assert_eq!(into, IOT, "into iot, never back into lan by multicast");
                    assert!(
                        message.answers.is_empty()
                            && message.authorities.is_empty()
                            && message.additionals.is_empty(),
                        "a plain query: no known answer"
                    );
                    assert!(
                        message
                            .questions
                            .iter()
                            .all(|question| !question.unicast_response()),
                        "answers come back multicast"
                    );
                }
            }
            Sent::Unicast {
                network: into,
                to,
                bytes,
            } => {
                assert!(response, "an answer comes only of a response");
                assert!(is_client(into, *to.ip()), "to an asker on the listener");
                if directly {
                    assert!(
                        model.asked_within.contains(&(network, *to)),
                        "a host's answer only to an asker within {network}"
                    );
                } else {
                    assert_ne!(to.port(), PORT, "a legacy asker's port");
                }
                let message = atomos_dns::message::read(bytes).expect("what is sent reads");
                if to.port() != PORT {
                    for record in message.answers.iter().chain(&message.additionals) {
                        assert!(record.ttl <= LEGACY_TTL, "RFC 6762 section 6.7's TTL");
                        assert!(
                            !record.cache_flush(),
                            "no cache-flush bit in a legacy answer"
                        );
                    }
                }
                records_allowed(&message, (network, into), *from.ip(), model, now);
            }
            Sent::Asked {
                network: within,
                to,
                bytes,
            } => {
                assert!(!response && !directly, "a question comes only of a query");
                assert_eq!(
                    (network, within.as_str(), *to),
                    (LAN, LAN, SocketAddrV4::new(SERVER, PORT)),
                    "within lan, to the server alone"
                );
                model.asked_within.insert((network, from));
                if from.port() == PORT
                    && heard
                        .questions
                        .iter()
                        .any(|question| !question.unicast_response())
                {
                    model.asked_for_multicast.insert(network);
                }
                let message = atomos_dns::message::read(bytes).expect("what is sent reads");
                assert!(
                    !message.flags.has(Flag::Response)
                        && message.answers.is_empty()
                        && message.authorities.is_empty()
                        && message.additionals.is_empty(),
                    "a plain query: no known answer"
                );
                assert!(
                    message
                        .questions
                        .iter()
                        .all(|question| question.unicast_response()),
                    "its answer comes back to the router alone"
                );
            }
        }
    }
}

/// One run: the bytes as frames, each a byte that says where and when, two
/// that say how long, and the datagram.
fn exercise(data: &[u8]) {
    let mut reflector = Reflector::new(table(), PORT);
    let mut model = Model::default();
    let mut now = Instant::now();
    let mut rest = data;
    while let [how, high, low, after @ ..] = rest {
        let network = if how & 1 == 0 { IOT } else { LAN };
        let source = SOURCES[usize::from((how >> 1) & 7)];
        let port = if how & 0x10 == 0 { PORT } else { LEGACY_PORT };
        let pause = PAUSES[usize::from(how >> 5)];
        let directly = high & 0x80 != 0;
        let length = usize::from(u16::from_be_bytes([high & 0x7f, *low])).min(after.len());
        let (datagram, next) = after.split_at(length);
        rest = next;
        now += pause;
        if pause >= Duration::from_secs(1) {
            reflector.expire(now);
        }
        judge(
            &mut reflector,
            &mut model,
            (network, directly),
            SocketAddrV4::new(source, port),
            datagram,
            now,
        );
    }
    // Each goodbye once a second has passed since its record's multicast:
    // what may not go yet goes a second later.
    let mut at = now;
    loop {
        for sent in reflector.goodbyes(at) {
            conforms(&sent);
            let Sent::Multicast { network, bytes } = sent else {
                panic!("a goodbye is multicast");
            };
            assert_eq!(network, LAN, "goodbyes go into a listener");
            let message = atomos_dns::message::read(&bytes).expect("a goodbye reads");
            model.multicast(&network, &message, at);
            for record in message.answers.iter().chain(&message.additionals) {
                assert_eq!(record.ttl, 0, "a goodbye's TTL is 0");
                assert!(
                    holds(record, (IOT, LAN), None, &model.told)
                        || holds(record, (LAN, LAN), None, &model.told),
                    "a goodbye of {record:?}, allowed of neither pair"
                );
            }
        }
        if !reflector.has_passed() {
            break;
        }
        at += REPEATED_WITHIN;
    }
}

/// What `sent` for one datagram of `heard` bytes sends to each place, at
/// most `AMPLIFICATION` times its bytes, in at most as many times the
/// datagrams of `DATAGRAM` they fill.
fn amplified_at_most(sent: &[Sent], heard: usize) {
    let mut places: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for sent in sent {
        let (place, bytes) = match sent {
            Sent::Multicast { network, bytes } => (network.clone(), bytes),
            // A host is one place, whichever of its ports a datagram goes
            // to.
            Sent::Unicast { to, bytes, .. } | Sent::Asked { to, bytes, .. } => {
                (format!("host {}", to.ip()), bytes)
            }
        };
        let spent = places.entry(place).or_default();
        spent.0 += bytes.len();
        spent.1 += 1;
    }
    for (place, (bytes, datagrams)) in places {
        assert!(
            bytes <= AMPLIFICATION * heard && datagrams <= AMPLIFICATION * heard.div_ceil(DATAGRAM),
            "{bytes} bytes in {datagrams} datagrams to {place} for {heard} heard"
        );
    }
}

/// Whether `record`, sent into `listener`, is allowed of the pair from
/// `announcer` as `sender` said it -- any sender where it is `None` --
/// given what was told: an SRV's target at an address its sender told,
/// at which the pair allows its port.
fn holds(
    record: &Record,
    (announcer, listener): (&'static str, &str),
    sender: Option<Ipv4Addr>,
    told: &Told,
) -> bool {
    match &record.data {
        Data::Service { port, target, .. } => transport(&record.name).is_some_and(|transport| {
            told.get(announcer)
                .and_then(|names| names.get(target))
                .is_some_and(|addresses| {
                    addresses.iter().any(|(by, address)| {
                        sender.is_none_or(|sender| sender == *by)
                            && allows(
                                announcer,
                                listener,
                                Some(*by),
                                *address,
                                Port {
                                    transport,
                                    number: *port,
                                },
                            )
                    })
                })
        }),
        Data::Address4(address) => reaches(announcer, listener, sender, *address),
        _ => true,
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
