// SPDX-License-Identifier: Apache-2.0

//! The SSDP reflector driven by what anyone on two networks sends it (§7;
//! decision 0284): a router providing `iot` (192.168.2.0/24) and `lan`
//! (192.168.1.0/24), a route from `lan` to `iot` narrowed to `tcp/80` and
//! `tcp/631` -- the pair iot -> lan -- and the server 192.168.1.10 opening
//! `tcp/8080` to its own isolated network -- the pair lan -> lan. The input
//! is a run of datagrams, each heard on a network, on its group's socket or
//! its search port's, from a source, a while after the one before, as its
//! frame's first byte says.
//!
//! The judge is the allowed set, written out here from the table's meaning
//! rather than asked of the crate (network-isolation research sections 5.1
//! and 5.3, UDA 2.0), whatever the datagrams:
//! - every announcement passed into a listener is one of the network it
//!   was heard on, into a listener of a pair from there, its `LOCATION`'s
//!   address and TCP port allowed by the pair as its sender says it -- a
//!   reach of one host by the host alone; a byebye only where an
//!   announcement of its unique name from the same sender was passed into
//!   that listener;
//! - nothing sent names a part of an Internet Gateway Device, nor comes of
//!   a device that named one while it is remembered;
//! - a search heard on `lan` goes into `iot` as it came, and within `lan`
//!   to the server alone, as a unicast search for the same target; nothing
//!   heard on `iot` is searched anywhere;
//! - an answer goes only to a device that searched on the listener, its
//!   `LOCATION` allowed as for an announcement;
//! - nothing heard from the router's own address, or from no client of the
//!   link, is sent anywhere, and no announcement or search is passed into
//!   one network twice. An answer goes to an asker once for each of its
//!   searches it answers, as a device answers each search itself.
//!
//! Checksums: none.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use atomos_reflect::ssdp::{
    GATEWAY_TYPES, Ignored, Kind, MOST_DEVICES, Message, PORT, Reflector, Sent, Subtype, read,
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
/// frame: from at once to past a day, across a search's wait and the
/// lifetimes announcements give.
const PAUSES: [Duration; 8] = [
    Duration::ZERO,
    Duration::from_millis(1),
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(6),
    Duration::from_secs(120),
    Duration::from_secs(1_801),
    Duration::from_secs(86_401),
];

/// The port the reflector searches from.
const SEARCH_PORT: u16 = 61_900;

/// The longest an announcement is remembered: a day.
const LONGEST_REMEMBERED: Duration = Duration::from_secs(86_400);

/// How long an announcement is remembered where it says no `max-age`.
const REMEMBERED: Duration = Duration::from_secs(1_800);

/// `number` of TCP.
fn tcp(number: u16) -> Port {
    Port {
        transport: Transport::Tcp,
        number,
    }
}

/// The fixed table.
fn table() -> Table {
    let network = |name: &str, address: Ipv4Addr| Network {
        name: name.to_owned(),
        address,
        prefix: 24,
        routers: Vec::new(),
    };
    Table {
        search_port: SEARCH_PORT,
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
                    ports: Ports::Listed([tcp(8_080)].into()),
                }],
            },
        ],
    }
}

/// Whether `address` is a client's on `network`: on its /24, neither the
/// network's address, nor its broadcast, nor the router's.
fn is_client(network: &str, address: Ipv4Addr) -> bool {
    let third = if network == IOT { 2 } else { 1 };
    let [a, b, c, d] = address.octets();
    [a, b, c] == [192, 168, third] && !matches!(d, 0 | 1 | 255)
}

/// Whether the pair from `announcer` into `listener` allows TCP `port` at
/// `address`, as `sender` says it: any client of `iot` for the route, the
/// server alone, of itself, within `lan`.
fn allows(announcer: &str, listener: &str, sender: Ipv4Addr, at: SocketAddrV4) -> bool {
    match (announcer, listener) {
        (IOT, LAN) => is_client(IOT, *at.ip()) && [80, 631].contains(&at.port()),
        (LAN, LAN) => *at.ip() == SERVER && sender == SERVER && at.port() == 8_080,
        _ => false,
    }
}

/// Whether `message` names a part of an Internet Gateway Device in `NT`,
/// `ST` or `USN`, without regard to case.
fn names_a_gateway(message: &Message) -> bool {
    ["NT", "ST", "USN"].iter().any(|field| {
        message.field(field).is_some_and(|value| {
            let value = value.to_ascii_lowercase();
            GATEWAY_TYPES.iter().any(|part| value.contains(part))
        })
    })
}

/// How long `message` says it lasts: its `max-age`, at most a day; half an
/// hour where it says none.
fn lasting(message: &Message) -> Duration {
    message
        .field("CACHE-CONTROL")
        .and_then(|control| {
            control.split(',').find_map(|directive| {
                let (name, value) = directive.split_once('=')?;
                name.trim()
                    .eq_ignore_ascii_case("max-age")
                    .then(|| value.trim().parse::<u64>().ok())?
            })
        })
        .map_or(REMEMBERED, |seconds| {
            Duration::from_secs(seconds).min(LONGEST_REMEMBERED)
        })
}

/// What the judge remembers of the run, from the datagrams alone.
#[derive(Default)]
struct Model {
    /// The devices of each network that named a part of a gateway, by
    /// their UUID in lower case, until when.
    gateways: HashMap<&'static str, HashMap<String, Instant>>,
    /// Every UUID each network's messages named, which the reflector
    /// remembers at most [`MOST_DEVICES`] of.
    devices: HashMap<&'static str, HashSet<String>>,
    /// The announcements passed: into which listener, of which unique name,
    /// from which sender.
    passed: HashSet<(String, String, Ipv4Addr)>,
    /// Who searched on each network.
    askers: HashSet<(String, SocketAddrV4)>,
}

impl Model {
    /// What `message`, heard on `network` at `now`, tells of its device.
    fn learn(&mut self, network: &'static str, message: &Message, now: Instant) {
        let Some(uuid) = message.device().map(str::to_ascii_lowercase) else {
            return;
        };
        self.devices
            .entry(network)
            .or_default()
            .insert(uuid.clone());
        if names_a_gateway(message) {
            let until = now + lasting(message);
            let gateways = self.gateways.entry(network).or_default();
            let known = gateways.entry(uuid).or_insert(until);
            *known = (*known).max(until);
        }
    }

    /// Whether `message`, heard on `network`, comes of a device that named
    /// a gateway and that the reflector still remembers: while it has room
    /// for every device the run named, and until the device's time ends.
    fn of_a_gateway(&self, network: &str, message: &Message, now: Instant) -> bool {
        let remembered = self
            .devices
            .get(network)
            .is_none_or(|devices| devices.len() < MOST_DEVICES);
        remembered
            && message.device().is_some_and(|uuid| {
                self.gateways
                    .get(network)
                    .and_then(|gateways| gateways.get(&uuid.to_ascii_lowercase()))
                    .is_some_and(|until| *until > now)
            })
    }
}

/// What a sent message is, read: the reflector sends only what it read.
fn sent_message(bytes: &[u8]) -> Message {
    read(bytes).expect("what is sent reads")
}

/// One datagram heard, judged.
#[allow(
    clippy::too_many_lines,
    reason = "one judge, one case of what is sent after another"
)]
fn judge(
    reflector: &mut Reflector,
    model: &mut Model,
    (network, search): (&'static str, bool),
    from: SocketAddrV4,
    datagram: &[u8],
    now: Instant,
) {
    let outcome = if search {
        reflector.answered(network, from, datagram, now)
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
    let Ok(heard) = read(datagram) else {
        assert!(outcome.is_err(), "what does not read is not reflected");
        return;
    };
    model.learn(network, &heard, now);
    if heard.kind() == Kind::Search && !search {
        model.askers.insert((network.to_owned(), from));
    }
    let Ok(outcome) = outcome else {
        return;
    };
    let mut into = HashSet::new();
    for sent in &outcome.sent {
        match sent {
            Sent::Multicast {
                network: listener,
                bytes,
            } => {
                assert!(!search, "an announcement comes to the group");
                assert!(into.insert(("multicast", listener.clone())), "passed once");
                assert_eq!(bytes.as_slice(), heard.header(), "passed as it came");
                let message = sent_message(bytes);
                assert_eq!(message.kind(), Kind::Notify, "only an announcement");
                assert!(!names_a_gateway(&message), "never a gateway");
                assert!(
                    !model.of_a_gateway(network, &message, now),
                    "never of a gateway's device"
                );
                let unique = message.unique_name().unwrap_or_default().to_owned();
                if message.subtype() == Some(Subtype::Byebye) {
                    assert!(
                        model
                            .passed
                            .contains(&(listener.clone(), unique, *from.ip())),
                        "a byebye only where its sender's announcement went"
                    );
                } else {
                    let location = message
                        .location()
                        .expect("an announcement passed names one");
                    assert!(
                        allows(network, listener, *from.ip(), location.at),
                        "{:?} from {from} on {network} into {listener}",
                        location.at
                    );
                    model.passed.insert((listener.clone(), unique, *from.ip()));
                }
            }
            Sent::Search {
                network: announcer,
                bytes,
            } => {
                assert!(!search, "a search comes to the group");
                assert_eq!(
                    (network, announcer.as_str()),
                    (LAN, IOT),
                    "into the network lan reaches, never back into lan"
                );
                assert!(into.insert(("search", announcer.clone())), "searched once");
                assert_eq!(bytes.as_slice(), heard.header(), "passed as it came");
                assert_eq!(sent_message(bytes).kind(), Kind::Search);
            }
            Sent::Searched {
                network: within,
                to,
                bytes,
            } => {
                assert!(!search, "a search comes to the group");
                assert_eq!(
                    (network, within.as_str(), *to),
                    (LAN, LAN, SocketAddrV4::new(SERVER, PORT)),
                    "within lan, to the server alone"
                );
                let target = heard.field("ST").unwrap_or_default();
                assert_eq!(
                    String::from_utf8_lossy(bytes),
                    format!(
                        "M-SEARCH * HTTP/1.1\r\nHOST: {to}\r\nMAN: \"ssdp:discover\"\r\nST: \
                         {target}\r\n\r\n"
                    ),
                    "a unicast search for the same target"
                );
            }
            Sent::Unicast {
                network: listener,
                to,
                bytes,
            } => {
                assert!(search, "an answer comes to the search port");
                assert!(
                    model.askers.contains(&(listener.clone(), *to)),
                    "only to a device that searched on {listener}"
                );
                let message = sent_message(bytes);
                assert_eq!(message.kind(), Kind::Answer, "only an answer");
                assert!(!names_a_gateway(&message), "never a gateway");
                assert!(
                    !model.of_a_gateway(network, &message, now),
                    "never of a gateway's device"
                );
                let location = message.location().expect("an answer passed names one");
                assert!(
                    allows(network, listener, *from.ip(), location.at),
                    "{:?} from {from} on {network} to {to}",
                    location.at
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
        let search = how & 0x10 != 0;
        let pause = PAUSES[usize::from(how >> 5)];
        let length = usize::from(u16::from_be_bytes([*high, *low])).min(after.len());
        let (datagram, next) = after.split_at(length);
        rest = next;
        now += pause;
        if pause >= Duration::from_secs(1) {
            reflector.expire(now);
        }
        judge(
            &mut reflector,
            &mut model,
            (network, search),
            SocketAddrV4::new(source, PORT),
            datagram,
            now,
        );
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("reflect_ssdp: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
