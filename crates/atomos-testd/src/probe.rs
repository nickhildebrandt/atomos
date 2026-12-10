// SPDX-License-Identifier: Apache-2.0

//! The prober: the daemon on the machine at the other end of every wire
//! (Q-144, [the prober](../../../docs/planning/the-prober.md)).
//!
//! A machine cannot say whether a port of its own answers *from a network*,
//! or whether traffic crosses between two: those are questions asked from
//! the networks. So a second machine stands on each of them — one card on
//! each wire, each card in a network namespace of its own, so that every
//! probe leaves from exactly one network — and asks.
//!
//! It is the same daemon in a test image of its own, given three files
//! through QEMU's firmware configuration device: the claims of the machine
//! under test, its networks ([`crate::claim`]'s format, and the one
//! `docs/boot/testd.md` gives the networks), and the wires — which card is on
//! which network. Where it finds them it is a prober; where it does not, it
//! answers for its own machine and nothing else.
//!
//! On each network it stands for what the network is: a client where the
//! machine runs the network and hands out addresses, the network itself where
//! the machine joins one by DHCP — the rest of the world, on one the internet
//! reaches into, and the router that translates addresses out of the
//! network's own range, on one the internet is behind and does not reach into
//! (Q-330) — and a neighbour with an address of its own beside a static one.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::answer::{Answer, Running, output_within, start};
use crate::asked::Service;
use crate::claim::{Claim, unescape};

/// Where QEMU's firmware configuration device puts what it is given.
const HANDED: &str = "/sys/firmware/qemu_fw_cfg/by_name/opt/org.atomos";

/// Where the prober keeps what it writes while it runs.
const RUN: &str = "/run/atomos-probe";

/// The port a listener answers on in every namespace, for the question of
/// whether traffic crosses at all: the echo port, which nothing on either
/// machine serves.
const CROSSING: &str = "tcp/7";

/// What [`Prober::crossing`] sends for an echo rather than a connection: the
/// one way through the machine that is no port.
const ECHO: &str = "icmp";

/// How long the machine under test is given to take an address, or to hand
/// one out: it boots after the prober and may still be settling.
const ARRIVING: Duration = Duration::from_secs(180);

/// Where the prober stands on a network the machine dials by PPPoE: beyond
/// the provider `atomos test` stands in front of it, which hands the machine
/// [`DIALED`] and answers for it there -- the specification's addresses,
/// which the provider has too (docs/boot/testd.md).
const BEYOND: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 254);
const DIALED: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2);

/// Where the prober stands on a network the internet reaches into that it
/// hands the machine an address on: as an internet provider's network does,
/// with an address that
/// is nobody's private one -- which a provider of the domain keeps, and
/// would not keep a private one -- and the machine at [`LEASED`]: of the
/// range RFC 2544 sets aside for testing networks, which nothing on the
/// internet routes, apart from the documentation's the world's servers and
/// the provider a machine dials stand in.
const PROVIDING: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const LEASED: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 10);

/// The namespace the internet between the ways out it stands on is
/// ([`Prober::internet`]).
const INTERNET: &str = "internet";

/// How long the provider is waited for to hold the record a claim asks: what
/// a program that just started takes to learn its address and keep it.
const KEEPING: Duration = Duration::from_secs(15);

/// How long a claim that failed is asked again, as long as the daemon on the
/// machine asks its own: a service may bind its port a little after the
/// network is up, and a clock synchronise half a minute late.
const SETTLING: Duration = Duration::from_secs(60);

/// How long one probe may take.
const PATIENCE: Duration = Duration::from_secs(30);

/// A network the machine under test declares, as its test image says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Network {
    pub(crate) name: String,
    /// Whether the machine runs it, rather than joins it.
    pub(crate) provider: bool,
    pub(crate) address: Address,
    pub(crate) vlan: Option<u16>,
    /// What the internet is to it (Q-330).
    pub(crate) internet: Internet,
    /// The first and the last address it hands out, where it does.
    pub(crate) range: Option<(Ipv4Addr, Ipv4Addr)>,
    /// Its own range, where somebody else hands the machine an address out
    /// of one -- which the prober, standing for that somebody, hands out of
    /// -- as its first address and prefix length.
    pub(crate) subnet: Option<(Ipv4Addr, u8)>,
}

/// What the internet is to a network, as its configuration says (Q-330).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Internet {
    /// It is not behind it.
    None,
    /// It is behind it and does not reach in: the prober stands for the
    /// router that translates addresses, and the network is an inward one.
    Outbound,
    /// It reaches in: the prober stands for the internet itself.
    Exposed,
}

impl Network {
    /// Whether the internet reaches into it.
    pub(crate) fn exposed(&self) -> bool {
        self.internet == Internet::Exposed
    }

    /// Whether it is a way out: the internet behind it, reaching in or not.
    pub(crate) fn way_out(&self) -> bool {
        self.internet != Internet::None
    }
}

/// How the machine under test is addressed on a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Address {
    Dhcp,
    Pppoe,
    Static { address: Ipv4Addr, prefix: u8 },
}

/// One of the prober's cards, and the network its wire is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Wire {
    pub(crate) network: String,
    /// Its hardware address, in lower case.
    pub(crate) mac: String,
    /// Whether the network is carried on the wire tagged, under its VLAN id.
    pub(crate) tagged: bool,
}

/// How the prober stands on one network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stand {
    /// A client: it takes an address from the machine, which runs the
    /// network.
    Client,
    /// A client of another machine of the project, which runs the network
    /// the machine under test joins: it takes an address from that one, and
    /// finds the machine under test by its name, which that one's resolver
    /// answers (docs/planning/the-project-test-world.md).
    Leased,
    /// The network itself: it hands the machine `target` and is the way out,
    /// at `own`, both of a network of `prefix`.
    Server {
        own: Ipv4Addr,
        target: Ipv4Addr,
        prefix: u8,
    },
    /// A neighbour, with an address of its own beside the machine's static
    /// one.
    Beside { own: Ipv4Addr },
    /// The world beyond the provider the machine dials, at `own`, the
    /// machine at `target` on the provider's far side.
    Beyond { own: Ipv4Addr, target: Ipv4Addr },
    /// A device on a network of its own `WireGuard` makes, joined through its
    /// tunnel from the internet (Q-159).
    Peer,
    /// Not stood on, and why.
    Not(&'static str),
}

/// The prober on one network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Side {
    pub(crate) network: Network,
    /// The card it stands on -- none for a network of its own `WireGuard`
    /// makes, stood on through a device's tunnel instead.
    pub(crate) wire: Option<Wire>,
    /// The namespace its card is moved into.
    pub(crate) namespace: String,
    pub(crate) stand: Stand,
    /// The name the machine under test is found by, where another machine
    /// runs the network ([`Stand::Leased`]) -- or, for a class's device,
    /// whose name only it knows, its card's hardware address there.
    pub(crate) named: Option<String>,
    /// Another device of the class booted beside a class's device, by its
    /// card there: what it is to be told apart from.
    pub(crate) another: Option<String>,
}

/// A network another machine of the project runs, as `atomos test` hands
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Provided {
    pub(crate) network: String,
    /// How the machine under test is found there: the name it is answered
    /// by, or a class's device's card.
    pub(crate) found_by: String,
    /// Another device of its class beside it, by its card there.
    pub(crate) another: Option<String>,
}

impl Side {
    /// The machine under test's address on this network, where it is known
    /// before anything runs.
    pub(crate) fn target(&self) -> Option<Ipv4Addr> {
        match (self.stand, self.network.address) {
            (Stand::Server { target, .. } | Stand::Beyond { target, .. }, _) => Some(target),
            (Stand::Not(_), _) => None,
            (_, Address::Static { address, .. }) => Some(address),
            _ => None,
        }
    }

    /// The network's addresses, as a route names them.
    pub(crate) fn subnet(&self) -> Option<String> {
        match (self.stand, self.network.address) {
            (Stand::Server { own, prefix, .. }, _) => {
                Some(format!("{}/{prefix}", network_of(own, prefix)))
            }
            (Stand::Beyond { own, .. }, _) => Some(format!("{}/24", network_of(own, 24))),
            (Stand::Not(_), _) => None,
            (_, Address::Static { address, prefix }) => {
                Some(format!("{}/{prefix}", network_of(address, prefix)))
            }
            _ => None,
        }
    }
}

/// The networks, as the file a test image carries says them.
///
/// # Errors
///
/// The first line that is not one, by its number.
pub(crate) fn networks(text: &str) -> Result<Vec<Network>, String> {
    let mut out = Vec::new();
    for (index, line) in text.split('\n').enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<String> = line.split('\t').map(unescape).collect();
        let [
            name,
            role,
            address,
            vlan,
            internet,
            range,
            _socket,
            _tagged,
            subnet,
        ] = &fields[..]
        else {
            return Err(format!(
                "networks, line {}: {} field(s), and a network is nine",
                index + 1,
                fields.len()
            ));
        };
        let bad = |what: &str| format!("networks, line {}: {what}", index + 1);
        out.push(Network {
            name: name.clone(),
            provider: match role.as_str() {
                "provider" => true,
                "consumer" => false,
                other => return Err(bad(&format!("{other:?} is no role"))),
            },
            address: match address.as_str() {
                "dhcp" => Address::Dhcp,
                "pppoe" => Address::Pppoe,
                written => {
                    let (address, prefix) = written
                        .split_once('/')
                        .and_then(|(address, prefix)| {
                            Some((address.parse().ok()?, prefix.parse().ok()?))
                        })
                        .filter(|(_, prefix): &(Ipv4Addr, u8)| *prefix <= 32)
                        .ok_or_else(|| bad(&format!("{written:?} is no address")))?;
                    Address::Static { address, prefix }
                }
            },
            vlan: match vlan.as_str() {
                "-" => None,
                id => Some(
                    id.parse()
                        .map_err(|_| bad(&format!("{id:?} is no VLAN id")))?,
                ),
            },
            internet: match internet.as_str() {
                "-" => Internet::None,
                "outbound" => Internet::Outbound,
                "exposed" => Internet::Exposed,
                other => return Err(bad(&format!("{other:?} is not what the internet is"))),
            },
            range: match range.as_str() {
                "-" => None,
                written => Some(
                    written
                        .split_once('-')
                        .and_then(|(first, last)| Some((first.parse().ok()?, last.parse().ok()?)))
                        .ok_or_else(|| bad(&format!("{written:?} is no range")))?,
                ),
            },
            subnet: match subnet.as_str() {
                "-" => None,
                written => Some(
                    written
                        .split_once('/')
                        .and_then(|(first, prefix)| {
                            Some((first.parse().ok()?, prefix.parse().ok()?))
                        })
                        .filter(|(_, prefix): &(Ipv4Addr, u8)| (1..=30).contains(prefix))
                        .ok_or_else(|| bad(&format!("{written:?} is no network's range")))?,
                ),
            },
        });
    }
    Ok(out)
}

/// The wires: a line each, the network, the card's hardware address, and
/// `tagged` or `untagged`.
///
/// # Errors
///
/// The first line that is not one.
pub(crate) fn wires(text: &str) -> Result<Vec<Wire>, String> {
    let mut out = Vec::new();
    for (index, line) in text.split('\n').enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<String> = line.split('\t').map(unescape).collect();
        let [network, mac, how] = &fields[..] else {
            return Err(format!(
                "wires, line {}: {} field(s), and a wire is a network, a hardware address \
                 and whether it is tagged",
                index + 1,
                fields.len()
            ));
        };
        out.push(Wire {
            network: network.clone(),
            mac: mac.to_ascii_lowercase(),
            tagged: match how.as_str() {
                "tagged" => true,
                "untagged" => false,
                other => {
                    return Err(format!(
                        "wires, line {}: {other:?} is neither tagged nor untagged",
                        index + 1
                    ));
                }
            },
        });
    }
    Ok(out)
}

/// How the prober stands on each wire.
///
/// # Errors
///
/// A wire on a network the machine does not declare.
pub(crate) fn plan(
    networks: &[Network],
    wires: &[Wire],
    provided: &[Provided],
) -> Result<Vec<Side>, String> {
    wires
        .iter()
        .enumerate()
        .map(|(index, wire)| {
            let network = networks
                .iter()
                .find(|network| network.name == wire.network)
                .ok_or_else(|| {
                    format!(
                        "a wire is on {:?}, which the machine does not declare",
                        wire.network
                    )
                })?;
            let handed = provided
                .iter()
                .find(|handed| handed.network == network.name);
            let named = handed.map(|handed| handed.found_by.clone());
            Ok(Side {
                network: network.clone(),
                wire: Some(wire.clone()),
                namespace: format!("probe{index}"),
                stand: match (&named, network.provider, network.address) {
                    (Some(_), false, Address::Dhcp) => Stand::Leased,
                    _ => stand(network, index),
                },
                named,
                another: handed.and_then(|handed| handed.another.clone()),
            })
        })
        .collect()
}

/// On a way out the machine is on at a fixed address, the prober stands as
/// the world at the router that address leaves through (Q-275): where the
/// machine sends what is for anywhere else.
fn at_the_gateways(sides: &mut [Side], gateways: &[(String, Ipv4Addr)]) {
    for side in sides.iter_mut().filter(|side| side.network.way_out()) {
        if let (Address::Static { .. }, Some((_, gateway))) = (
            side.network.address,
            gateways
                .iter()
                .find(|(network, _)| *network == side.network.name),
        ) {
            side.stand = Stand::Beside { own: *gateway };
        }
    }
}

/// The networks another machine of the project runs, as `atomos test` hands
/// them: a network and the name the machine under test is answered by there
/// -- or, for a class's device, its card's hardware address there, and the
/// card of another device of its class beside it -- a line each.
///
/// # Errors
///
/// A line that is not two fields or three.
pub(crate) fn provided(text: &str) -> Result<Vec<Provided>, String> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .enumerate()
        .map(|(index, line)| {
            let fields: Vec<String> = line.split('\t').map(unescape).collect();
            match &fields[..] {
                [network, found_by, another @ ..] if another.len() <= 1 => Ok(Provided {
                    network: network.clone(),
                    found_by: found_by.clone(),
                    another: another.first().cloned(),
                }),
                _ => Err(format!(
                    "provided, line {}: {} field(s), and a network another machine runs is a \
                     network, a name or a card, and another device's card",
                    index + 1,
                    fields.len()
                )),
            }
        })
        .collect()
}

/// How the prober stands on a network: the `index`th wire.
fn stand(network: &Network, index: usize) -> Stand {
    match (network.provider, network.address) {
        (_, Address::Pppoe) => Stand::Beyond {
            own: BEYOND,
            target: DIALED,
        },
        (true, Address::Static { .. }) if network.range.is_some() => Stand::Client,
        (_, Address::Static { address, prefix }) => beside(address, prefix, network.range).map_or(
            Stand::Not("the network has no address beside the machine's"),
            |own| Stand::Beside { own },
        ),
        (false, Address::Dhcp) if network.exposed() => Stand::Server {
            own: PROVIDING,
            target: LEASED,
            prefix: 24,
        },
        // Out of the range the network says it has: the router of
        // somebody else's that the prober stands for hands out of it, and
        // the machine accepts its inward services from it alone (Q-330).
        (false, Address::Dhcp) if network.subnet.is_some() => {
            let (first, prefix) = network.subnet.unwrap_or((Ipv4Addr::UNSPECIFIED, 24));
            let base = u32::from(first);
            let hosts = (u32::MAX >> prefix).saturating_sub(1);
            Stand::Server {
                own: Ipv4Addr::from(base + 1),
                target: Ipv4Addr::from(base + hosts.min(10)),
                prefix,
            }
        }
        (false, Address::Dhcp) => {
            // A network of its own for each wire the prober runs, out of the
            // way of anything a configuration is likely to declare.
            let third = u8::try_from(index).map_or(255, |index| 100u8.saturating_add(index));
            Stand::Server {
                own: Ipv4Addr::new(10, third, 0, 1),
                target: Ipv4Addr::new(10, third, 0, 10),
                prefix: 24,
            }
        }
        (true, Address::Dhcp) => Stand::Not("a network the machine runs has an address of its own"),
    }
}

/// The address `name` is answered with by the router of the network in
/// `namespace` -- its provider, whose resolver answers the machines on it by
/// the names their leases carry -- asked until it answers, as the machine
/// under test takes its lease after the prober took its own.
fn looked_up(namespace: &str, name: &str) -> Option<Ipv4Addr> {
    let default = run(&["ip", "-n", namespace, "-4", "route", "show", "default"]).ok()?;
    let router = default
        .split_whitespace()
        .skip_while(|word| *word != "via")
        .nth(1)?
        .to_owned();
    let started = std::time::Instant::now();
    while started.elapsed() < ARRIVING {
        let asked = output_within(
            &[
                "ip", "netns", "exec", namespace, "busybox", "nslookup", name, &router,
            ],
            Duration::from_secs(10),
        );
        // Whatever its status: busybox asks for both kinds of address, and a
        // resolver that has no IPv6 one for the name fails the question it
        // answered.
        if let Some(found) = asked.ok().and_then(|ran| answered(&ran.printed, name)) {
            return Some(found);
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    None
}

/// The address of the card whose hardware address is `card`, on the network
/// in `namespace`: a class's device, whose name only it knows -- made at
/// boot from its machine ID (Q-273) -- found by its card, which the test
/// gave it. Asked by ARP of the whole network the prober took its lease on,
/// until it answers, as [`looked_up`] asks a name.
fn found_by_card(namespace: &str, card: &str) -> Option<Ipv4Addr> {
    let own = run(&[
        "ip", "-n", namespace, "-4", "-o", "address", "show", "scope", "global",
    ])
    .ok()?;
    let network = own
        .split_whitespace()
        .skip_while(|word| *word != "inet")
        .nth(1)?
        .to_owned();
    let started = std::time::Instant::now();
    while started.elapsed() < ARRIVING {
        let asked = output_within(
            &[
                "ip", "netns", "exec", namespace, "nmap", "-n", "-sn", &network,
            ],
            Duration::from_secs(60),
        );
        if let Some(found) = asked.ok().and_then(|ran| carded(&ran.printed, card)) {
            return Some(found);
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    None
}

/// The address nmap's ping scan found the card `card` at: the host it
/// reported last before the card's line.
fn carded(said: &str, card: &str) -> Option<Ipv4Addr> {
    let mut host = None;
    for line in said.lines() {
        if let Some(reported) = line.strip_prefix("Nmap scan report for ") {
            host = reported.trim().parse().ok();
        } else if let Some(address) = line.strip_prefix("MAC Address: ") {
            let named = address.split_whitespace().next().unwrap_or_default();
            if named.eq_ignore_ascii_case(card) {
                return host;
            }
        }
    }
    None
}

/// The name a resolver answered the address it was asked of with, as
/// busybox's `nslookup` prints a reverse answer: none where it found none.
fn reversed(said: &str) -> Option<String> {
    said.lines()
        .find_map(|line| Some(line.split_once("\tname = ")?.1.trim().to_owned()))
}

/// Whether what `atomos test` hands for a network another machine runs is a
/// card's hardware address -- a class's device's -- rather than a name, which
/// has no colon.
fn a_card(handed: &str) -> bool {
    let parts: Vec<&str> = handed.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|part| part.len() == 2 && part.chars().all(|digit| digit.is_ascii_hexdigit()))
}

/// The address a resolver answered `name` with, as busybox's `nslookup`
/// prints it: the `Address` after the `Name`, not the server's own.
fn answered(said: &str, name: &str) -> Option<Ipv4Addr> {
    said.lines()
        .skip_while(|line| {
            !line
                .strip_prefix("Name:")
                .is_some_and(|named| named.trim().starts_with(name))
        })
        .find_map(|line| line.strip_prefix("Address:")?.trim().parse().ok())
}

/// An address in the network `address`/`prefix` that is neither the
/// machine's nor one it hands out: the highest host address there is that is
/// free.
fn beside(address: Ipv4Addr, prefix: u8, range: Option<(Ipv4Addr, Ipv4Addr)>) -> Option<Ipv4Addr> {
    if prefix > 30 {
        return None;
    }
    let base = u32::from(network_of(address, prefix));
    let broadcast = base | (u32::MAX >> prefix);
    let handed = |candidate: u32| {
        range.is_some_and(|(first, last)| (u32::from(first)..=u32::from(last)).contains(&candidate))
    };
    (base + 1..broadcast)
        .rev()
        .find(|candidate| *candidate != u32::from(address) && !handed(*candidate))
        .map(Ipv4Addr::from)
}

/// The network an address with this prefix is in.
fn network_of(address: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    Ipv4Addr::from(u32::from(address) & mask)
}

/// What a probe of one port found, from what `nmap -oG -` printed.
///
/// `open` is open. `closed` -- something said no -- and `filtered` --
/// nothing said anything -- are both not reachable, and for UDP so is
/// `open|filtered`: a port that never answers a question in its own protocol
/// is not one a client can use.
pub(crate) fn open_in(greppable: &str, port: u16, protocol: &str) -> Result<bool, String> {
    let wanted = format!("{port}/");
    let found = greppable
        .lines()
        .filter_map(|line| line.split_once("Ports: ").map(|(_, ports)| ports))
        .flat_map(|ports| ports.split(", "))
        .find(|entry| entry.starts_with(&wanted) && entry.split('/').nth(2) == Some(protocol));
    match found.and_then(|entry| entry.split('/').nth(1)) {
        Some(state) => Ok(state == "open"),
        None => Err(format!(
            "nmap said nothing about {port}/{protocol}: {}",
            greppable.trim()
        )),
    }
}

/// What the world beyond the way out is to the machine.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Beyond {
    /// The resolvers it forwards to.
    pub(crate) resolvers: Vec<Ipv4Addr>,
    /// The time servers it keeps its clock from, by name or address.
    pub(crate) clocks: Vec<String>,
    /// The pages the project's tests ask it for over HTTPS, which the world
    /// serves as they are to be answered (M1.7).
    pub(crate) pages: Vec<crate::page::Stood>,
    /// The networks of its own `WireGuard` makes, which the world joins
    /// through the tunnel: no wire is on them, and the prober stands on each
    /// as a device does (Q-159).
    pub(crate) tunnels: Vec<Network>,
    /// Each way out the machine is on at a fixed address, with the
    /// provider's router it leaves through (Q-275): where the prober stands
    /// on it as the world.
    pub(crate) gateways: Vec<(String, Ipv4Addr)>,
}

/// What the world beyond the way out is to the machine: the resolvers
/// it forwards to, a line each, `resolver` and the address, and the time
/// servers it keeps its clock from, `clock` and the name or the address, and
/// the pages the project's tests ask it for, `page` and where it is and how
/// it is answered (M1.7). A `provider` line names the account a provider lets in, which the provider
/// in front of the network checks, and a `vault` line what its hypervisor or
/// its console hands it: neither is the prober's to stand for.
///
/// # Errors
///
/// The first line that is none of them.
pub(crate) fn world(text: &str) -> Result<Beyond, String> {
    let mut out = Beyond::default();
    for (index, line) in text.split('\n').enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<String> = line.split('\t').map(unescape).collect();
        match &fields[..] {
            [kind, address] if kind == "resolver" => out.resolvers.push(
                address
                    .parse()
                    .map_err(|_| format!("world, line {}: {address:?} is no address", index + 1))?,
            ),
            [kind, server] if kind == "clock" && !server.is_empty() => {
                out.clocks.push(server.clone());
            }
            [kind, page @ ..] if kind == "page" => {
                out.pages
                    .push(crate::page::Stood::read(page).ok_or_else(|| {
                        format!(
                            "world, line {}: a page is its host, port, path, status and what it \
                         holds",
                            index + 1
                        )
                    })?);
            }
            // Its port and the address set aside for the test's own device
            // are the test's, which hands the prober the device's line.
            [kind, name, written, _, _] if kind == "tunnel" => {
                let Some(Some((address, prefix))) =
                    written.split_once('/').map(|(address, prefix)| {
                        Some((
                            address.parse::<Ipv4Addr>().ok()?,
                            prefix.parse::<u8>().ok()?,
                        ))
                    })
                else {
                    return Err(format!(
                        "world, line {}: {written:?} is no address with a prefix",
                        index + 1
                    ));
                };
                out.tunnels.push(Network {
                    name: name.clone(),
                    provider: true,
                    address: Address::Static { address, prefix },
                    vlan: None,
                    internet: Internet::None,
                    range: None,
                    subnet: None,
                });
            }
            [kind, network, address] if kind == "gateway" => out.gateways.push((
                network.clone(),
                address
                    .parse()
                    .map_err(|_| format!("world, line {}: {address:?} is no address", index + 1))?,
            )),
            [kind, way]
                if kind == "vault" && matches!(way.as_str(), "hypervisor" | "passphrase") => {}
            [kind, _network, _account, _entry] if kind == "provider" => {}
            // The target the machine backs up to (V6): what the prober stands
            // for it with is handed apart, the key's public half among it.
            [kind, _to, _key] if kind == "backup" => {}
            // A name an operator's test asks for: the world's zone, signed
            // by the machine that runs the test, has it.
            [kind, _name, _address] if kind == "name" => {}
            // A file system it mounts: the disk a test stands in for it is
            // the machine's own, beside its system disk (M3.24).
            [kind, _by, _name, _subvolume, _path] if kind == "mount" => {}
            // The domain's provider: what it holds to comes from the test,
            // with the secret, as `provider`.
            [kind, _, _, _, _, _, _] if kind == "dyndns" => {}
            // A WLAN's access point: in the machine's own air, which the
            // machine's daemon stands for, and no wire of the prober's.
            [kind, _network, _ssid, _entry] if kind == "radio" => {}
            _ => {
                return Err(format!(
                    "world, line {}: a line is `resolver` and an address, `clock` and a time \
                     server, `page` and a page, `tunnel` and a network and its address, \
                     `provider` and its network, account and entry, `dyndns` and the domain's \
                     provider, `backup` and its target, `name` and a name a test asks for, \
                     `mount` and a file system it mounts, \
                     `radio` and a WLAN, or `vault` and how it opens",
                    index + 1
                ));
            }
        }
    }
    Ok(out)
}

/// Where the world's zone is that the prober was handed beside the rest:
/// signed by the machine that runs the test, and served as it is.
fn zone() -> String {
    Path::new(HANDED)
        .join("zone")
        .join("raw")
        .display()
        .to_string()
}

/// The world's zone, as the prober was handed it.
fn the_world_s_zone() -> Result<crate::dns::Zone, String> {
    std::fs::read_to_string(zone())
        .map_err(|error| format!("the world's zone: {error}"))
        .and_then(|text| crate::dns::Zone::read(&text))
}

/// Where the world has `host`: at the address it is written as, or at the
/// one `zone` gives the name.
fn where_the_world_has(zone: &crate::dns::Zone, host: &str) -> Option<Ipv4Addr> {
    host.parse().ok().or_else(|| zone.address_of(host))
}

/// `address` on the loopback of `namespace`: where a server the world
/// stands for answers, the prober being the way to it.
fn on_the_loopback(namespace: &str, address: Ipv4Addr) -> Result<(), String> {
    let address = format!("{address}/32");
    run(&[
        "ip", "-n", namespace, "addr", "replace", &address, "dev", "lo",
    ])
    .map(drop)
}

/// `certified`, a certificate and after it its key, PEM, written apart
/// into `directory`, which only root reads: the certificate's path and the
/// key's -- for `what`, which says it was handed none.
fn certified_apart(
    directory: &Path,
    certified: &str,
    what: &str,
) -> Result<(PathBuf, PathBuf), String> {
    let key_at = certified
        .find("-----BEGIN PRIVATE KEY-----")
        .ok_or_else(|| format!("{what} was handed no certificate and key"))?;
    std::fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    run(&["chmod", "0700", &directory.to_string_lossy()])?;
    let written = |name: &str, contents: &str| {
        let path = directory.join(name);
        std::fs::write(&path, contents).map_err(|error| format!("{}: {error}", path.display()))?;
        run(&["chmod", "0600", &path.to_string_lossy()]).map(|_| path)
    };
    Ok((
        written("certificate.pem", &certified[..key_at])?,
        written("key.pem", &certified[key_at..])?,
    ))
}

/// Where the world's `pages` are listened for: an address and a port each,
/// one listener for every page at the same place.
fn listened_at(
    pages: &[crate::page::Stood],
    zone: &crate::dns::Zone,
) -> Result<Vec<(Ipv4Addr, u16)>, String> {
    let mut places = Vec::new();
    for page in pages {
        let address = where_the_world_has(zone, &page.host)
            .ok_or_else(|| format!("the world has no address for the page's {}", page.host))?;
        if !places.contains(&(address, page.port)) {
            places.push((address, page.port));
        }
    }
    Ok(places)
}

/// What socat is told to serve the world's pages at `place` with: holding
/// the TLS with `certificate` and its `key`, and handing every request to
/// the daemon at `myself`, which answers it from the pages `served` holds.
fn page_server(
    (address, port): (Ipv4Addr, u16),
    (certificate, key): (&Path, &Path),
    (myself, served): (&Path, &Path),
) -> (String, String) {
    (
        format!(
            "OPENSSL-LISTEN:{port},bind={address},reuseaddr,fork,cert={},key={},verify=0",
            certificate.display(),
            key.display()
        ),
        format!("EXEC:{} serve-page {}", myself.display(), served.display()),
    )
}

/// What the prober is handed: the other machine's claims, its networks, its
/// world and the wires.
#[derive(Debug, Default)]
pub(crate) struct Handed {
    pub(crate) claims: String,
    pub(crate) networks: String,
    pub(crate) world: String,
    pub(crate) wires: String,
    /// The world's clock: the certificate for every time server the machine
    /// keeps time from, and its key.
    pub(crate) clock: String,
    /// The instance's root, as the operator gives it to the devices: from
    /// the keys directory (Q-198), and empty where the test had none.
    pub(crate) authority: String,
    /// The devices whose files the keys directory holds, which the prober
    /// joins as (Q-159): empty where it holds none.
    pub(crate) devices: String,
    /// What the provider of the machine's domain holds to, its secret among
    /// it (Q-135, Q-170): empty where the machine keeps no domain.
    pub(crate) provider: String,
    /// The SFTP target the machine backs up to, as the prober stands for it
    /// (V6): its host, port, account and directory, and the key it lets the
    /// machine in by; empty where the machine backs up nowhere.
    pub(crate) backup: String,
    /// The host key it answers with, as OpenSSH writes the private half.
    pub(crate) backup_host_key: String,
    /// The private halves of the SSH keys the build made the accounts, as
    /// the operator logs in with them (Q-159): an account and its key a
    /// line, the key escaped as the claims are; empty where it made none.
    pub(crate) logins: String,
    /// The certificates of the machine's PostgreSQL's clients, as the test
    /// issued them (Q-264): a client, its certificate and its key a line,
    /// each escaped as the claims are; empty where none connects.
    pub(crate) postgres: String,
    /// The claims the run leaves out (Q-187), a claim's id a line: empty
    /// where it leaves out none.
    pub(crate) left_out: String,
    /// The networks another machine of the project runs, each with the name
    /// the machine under test is answered by there: a network and a name a
    /// line, tab-separated; empty where the machine is tested alone.
    pub(crate) provided: String,
    /// That it asks no round of its own, only what it is asked on its line:
    /// the boot that breaks what the machine claims, which the first boot's
    /// round answered already.
    pub(crate) unasked: bool,
}

/// What the prober was handed, if it was handed anything. The world may be
/// left out, by a machine that expects nothing of it.
pub(crate) fn handed() -> Option<Handed> {
    // The device's driver is a module the kernel loads when it finds the
    // device; where nothing loaded it yet, asking costs nothing, and on a
    // machine without the device it finds nothing.
    if !Path::new(HANDED).exists() {
        let _ = output_within(&["modprobe", "qemu_fw_cfg"], PATIENCE);
    }
    let read = |name: &str| std::fs::read_to_string(Path::new(HANDED).join(name).join("raw")).ok();
    Some(Handed {
        claims: read("claims")?,
        networks: read("networks")?,
        world: read("world").unwrap_or_default(),
        wires: read("wires")?,
        clock: read("clock").unwrap_or_default(),
        authority: read("authority").unwrap_or_default(),
        devices: read("devices").unwrap_or_default(),
        provider: read("provider").unwrap_or_default(),
        backup: read("backup").unwrap_or_default(),
        backup_host_key: read("backup-host-key").unwrap_or_default(),
        logins: read("logins").unwrap_or_default(),
        postgres: read("postgres").unwrap_or_default(),
        left_out: read("left-out").unwrap_or_default(),
        provided: read("provided").unwrap_or_default(),
        unasked: read("unasked").is_some(),
    })
}

/// A device the prober joins as (Q-159): the network it joins and its name,
/// its address there and the machine's, its private half, the machine's
/// public half and the port it is reached on, and what goes through its
/// tunnel -- what the file the build handed it says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Device {
    network: String,
    name: String,
    own: Ipv4Addr,
    target: Ipv4Addr,
    private: String,
    server: String,
    port: u16,
    allowed: Vec<String>,
}

/// The devices as `atomos test` hands them, a line each -- the network, the
/// name, the address, the private half, the machine's public half, the port,
/// and what goes through the tunnel, comma-separated -- each at the address
/// the machine has on its network. A device on a network the machine has no
/// address of its own on is none the prober can stand where.
///
/// # Errors
///
/// A line that is not one, by its number.
pub(crate) fn devices(
    text: &str,
    networks: &[Network],
    tunnels: &[Network],
) -> Result<Vec<Device>, String> {
    let mut out = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let wrong = |why: &str| format!("devices, line {}: {why}", index + 1);
        let [network, name, own, private, server, port, allowed] =
            line.split('\t').collect::<Vec<_>>()[..]
        else {
            return Err(wrong("seven fields, separated by tabs"));
        };
        let Some(Address::Static {
            address: target, ..
        }) = networks
            .iter()
            .chain(tunnels)
            .find(|declared| declared.name == network)
            .map(|declared| declared.address)
        else {
            continue;
        };
        out.push(Device {
            network: network.to_owned(),
            name: name.to_owned(),
            own: own.parse().map_err(|_| wrong("an address that is none"))?,
            target,
            private: private.to_owned(),
            server: server.to_owned(),
            port: port.parse().map_err(|_| wrong("a port that is none"))?,
            allowed: allowed
                .split(',')
                .map(|cidr| cidr.trim().to_owned())
                .collect(),
        });
    }
    Ok(out)
}

/// Where the prober stands as a device (Q-159): its namespace, the tunnel's
/// interface that was moved there, where the machine is reached, and the
/// device.
#[derive(Debug, Clone)]
struct Joined {
    namespace: String,
    interface: String,
    endpoint: String,
    device: Device,
}

/// A server of the world's that a disturbance takes away and gives back
/// (Q-187): what it serves, the command that starts it, and it while it
/// runs.
#[derive(Debug)]
struct Served {
    service: Service,
    argv: Vec<String>,
    running: Option<Running>,
}

/// The prober on its wires, once they are up.
struct Prober {
    sides: Vec<Side>,
    /// The machine's address on each network it was handed one on, by name.
    targets: BTreeMap<String, Ipv4Addr>,
    /// Another device of a class's, beside the one under test, by the
    /// network it was found on.
    others: BTreeMap<String, Ipv4Addr>,
    /// The prober's own address on each network, by name.
    own: BTreeMap<String, Ipv4Addr>,
    /// Whether the machine handed the prober an address, on each network it
    /// runs.
    leased: BTreeMap<String, bool>,
    /// The port a route narrowed to ports is crossed on, by its two networks
    /// and the client of a group it is crossed as, if any: one it lets
    /// through, as a route open to every port is crossed on the echo port.
    narrowed: BTreeMap<(String, String, Option<String>), String>,
    /// The namespace the prober stands for a client of a group in, by the
    /// client's address.
    members: BTreeMap<String, String>,
    /// What runs for as long as the prober does: the listeners, the
    /// provider, the clock, each stopped when it is dropped.
    running: Vec<Running>,
    /// The DHCP servers and the resolvers, which a disturbance takes away
    /// and gives back.
    served: Vec<Served>,
    /// The instance's root, which the operator gives the devices, where the
    /// test was handed it (Q-198): what a server of the internal CA's is
    /// trusted by.
    instance_root: Option<PathBuf>,
    /// Where it stands as each device it was handed the file of (Q-159) --
    /// or why it stands as none: the machine is not reached from the
    /// internet through it.
    joined: Result<Vec<Joined>, String>,
    /// Where the provider the machine keeps its domain with keeps what it
    /// was told, and the machine's address as the world sees it (Q-135) --
    /// or why the prober stands for none.
    provided: Result<(PathBuf, Ipv4Addr), String>,
    /// The key each account logs in with, where the test was handed it, by
    /// the account's name (Q-159).
    logins: BTreeMap<String, PathBuf>,
    /// The certificate and key each client of the machine's PostgreSQL
    /// connects with, where the test was handed them, by the client's name
    /// (Q-264).
    clients: BTreeMap<String, (PathBuf, PathBuf)>,
}

/// Run `argv`, and say what went wrong if it did not work.
fn run(argv: &[&str]) -> Result<String, String> {
    let ran = output_within(argv, PATIENCE)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(format!("{}: {}", argv.join(" "), ran.said.trim()))
    }
}

/// Whether anything on the network in `namespace` offers an address, asked by
/// a client that takes none: on a network the prober stands on as a
/// neighbour, which the machine is to hand no address on.
fn offered(namespace: &str) -> bool {
    output_within(
        &[
            "ip",
            "netns",
            "exec",
            namespace,
            "busybox",
            "udhcpc",
            "-i",
            "wire",
            "-n",
            "-q",
            "-f",
            "-t",
            "3",
            "-T",
            "2",
            "-s",
            "/bin/true",
        ],
        Duration::from_secs(20),
    )
    .is_ok_and(|ran| ran.worked)
}

/// What a resolver answered: its status, whether it said the answer is
/// authenticated, and the addresses it gave.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Dug {
    pub(crate) status: String,
    pub(crate) authenticated: bool,
    pub(crate) addresses: Vec<Ipv4Addr>,
}

/// What `dig` said a resolver answered, where it answered at all: the status
/// in its header, its flags, and the addresses in the answer section -- the
/// signatures beside them are not addresses.
pub(crate) fn dug(said: &str) -> Option<Dug> {
    let status = said.lines().find_map(|line| {
        let rest = &line[line.find("status: ")? + "status: ".len()..];
        Some(rest.split(',').next()?.trim().to_owned())
    })?;
    let authenticated = said
        .lines()
        .find_map(|line| line.strip_prefix(";; flags:"))
        .and_then(|flags| flags.split(';').next())
        .is_some_and(|flags| flags.split_whitespace().any(|flag| flag == "ad"));
    let addresses = said
        .lines()
        .skip_while(|line| !line.starts_with(";; ANSWER SECTION:"))
        .skip(1)
        .take_while(|line| !line.trim().is_empty())
        .filter_map(
            |line| match line.split_whitespace().collect::<Vec<_>>()[..] {
                [_, _, "IN", "A", address] => address.parse().ok(),
                _ => None,
            },
        )
        .collect();
    Some(Dug {
        status,
        authenticated,
        addresses,
    })
}

/// Whether the resolver at `resolver`, asked from inside `namespace` on
/// `network`, answers `name` with an address -- `address` among them, and
/// authenticated where `dnssec` -- and whether it should. One that does not
/// answer at all answers nothing either way: a name that is not to resolve
/// is a resolver saying so.
fn resolved(
    (namespace, network): (&str, &str),
    resolver: Ipv4Addr,
    name: &str,
    (address, dnssec): (Option<&str>, bool),
    should: bool,
) -> Answer {
    let at = format!("@{resolver}");
    let argv = [
        "ip", "netns", "exec", namespace, "dig", "+time=2", "+tries=2", "+dnssec", &at, name, "A",
    ];
    let said = match output_within(&argv, PATIENCE) {
        Ok(ran) => ran.printed,
        Err(why) => return Answer::Failed(why),
    };
    let Some(answer) = dug(&said) else {
        return Answer::Failed(format!(
            "the resolver at {resolver} did not answer from {network}: {}",
            said.lines()
                .find(|line| line.starts_with(";;"))
                .unwrap_or("nothing came back")
        ));
    };
    let wanted: Option<Ipv4Addr> = address.and_then(|address| address.parse().ok());
    let found = answer.status == "NOERROR"
        && !answer.addresses.is_empty()
        && wanted.is_none_or(|wanted| answer.addresses.contains(&wanted));
    let given = if answer.addresses.is_empty() {
        format!("{} and no address", answer.status)
    } else {
        let addresses: Vec<String> = answer.addresses.iter().map(ToString::to_string).collect();
        addresses.join(", ")
    };
    match (should, found) {
        (true, true) if dnssec && !answer.authenticated => Answer::Failed(format!(
            "{name} is answered with {given} at {resolver} from {network}, and not as \
             authenticated"
        )),
        (true, true) | (false, false) => Answer::Ok,
        (true, false) => Answer::Failed(format!(
            "{name} is answered with {given} at {resolver} from {network}{}",
            wanted.map_or_else(String::new, |wanted| format!(", not {wanted}"))
        )),
        (false, true) => Answer::Failed(format!(
            "{name} is answered with {given} at {resolver} from {network}"
        )),
    }
}

/// How curl is asked for a page: its host at the address `resolve` says,
/// given `limit` seconds, trusting `roots` where it is over TLS -- the page
/// printed, and its status on a line of its own after it.
fn curl_asking<'a>(
    resolve: &'a str,
    limit: &'a str,
    roots: Option<&'a str>,
    url: &'a str,
) -> Vec<&'a str> {
    let mut argv = vec![
        "curl",
        "--silent",
        "--show-error",
        "--max-time",
        limit,
        "--resolve",
        resolve,
        "--output",
        "-",
        "--write-out",
        "\\n%{http_code}",
    ];
    if let Some(roots) = roots {
        argv.extend(["--cacert", roots]);
    }
    argv.push(url);
    argv
}

/// The UDP ports scanned beside those a test names: the ones a service
/// answers on that a scanner can tell answering -- the resolver, DHCP, TFTP,
/// the clock, `NetBIOS`, SNMP, IKE, syslog, RIP, `OpenVPN`, SSDP, `IPsec`
/// over NAT, SIP, mDNS, memcached, `WireGuard`'s default.
const UDP_SCANNED: [u16; 17] = [
    53, 67, 69, 123, 137, 138, 161, 500, 514, 520, 1194, 1900, 4500, 5060, 5353, 11211, 51820,
];

/// How long a scan of every port has: a machine that drops what it does not
/// answer is scanned at the rate given, and each port asked twice.
const SCANNING: Duration = Duration::from_mins(6);

/// How nmap is asked which ports answer: `scans` -- `-sT`, `-sU` -- of the
/// ports `spec` names at `target`, each asked twice, its findings in the form
/// a line each that the prober reads. Fifteen thousand a second: a machine
/// that drops what it does not answer leaves nearly every port to be asked
/// again, and the rate is the scan's time -- 14 s a network rather than 28 at
/// 5,000, finding the same (measurement 0060).
fn nmap_scanning<'a>(scans: &[&'a str], spec: &'a str, target: &'a str) -> Vec<&'a str> {
    let mut argv = vec!["nmap", "-n", "-Pn"];
    argv.extend(scans);
    argv.extend([
        "-p",
        spec,
        "--max-retries",
        "1",
        "--min-rate",
        "15000",
        "--host-timeout",
        "5m",
        "-oG",
        "-",
        target,
    ]);
    argv
}

/// How OpenSSL's client is asked whether a port speaks TLS at all: its
/// handshake, whatever the certificate -- naming a site nobody serves, so
/// that a server that serves sites by their names answers with its alert,
/// which is TLS all the same, rather than with nothing.
fn s_client_speaking(connect: &str) -> [&str; 7] {
    [
        "openssl",
        "s_client",
        "-connect",
        connect,
        "-servername",
        "atomos.invalid",
        "-brief",
    ]
}

/// A TLS server an audit names, as `tls` writes one: its name, its port --
/// 443 where none is written -- and how it is met: as a page on 443, with
/// its headers asked; as PostgreSQL on 5432, its protocol named; bare on any
/// other, the clock's key exchange on 4460 among them.
fn tls_target(target: &str) -> Option<(&str, u16, &'static str)> {
    let (name, port) = match target.rsplit_once(':') {
        Some((name, port)) => (name, port.parse::<u16>().ok().filter(|port| *port > 0)?),
        None => (target, 443),
    };
    let how = match port {
        443 => "page",
        5432 => "postgresql",
        _ => "bare",
    };
    Some((name, port, how))
}

/// What an audit answers, from whether it `should` find nothing and what it
/// found -- nothing, what it counts weak, or why it could not audit, which
/// fails either way -- of what was `asked`.
fn audit_answer(should: bool, found: Result<Option<String>, String>, asked: &str) -> Answer {
    match (should, found) {
        (true, Ok(None)) | (false, Ok(Some(_))) => Answer::Ok,
        (true, Ok(Some(found))) => Answer::Failed(found),
        (false, Ok(None)) => Answer::Failed(format!("the audit of {asked} found nothing")),
        (_, Err(why)) => Answer::Failed(why),
    }
}

/// What a port said to OpenSSL's client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Spoke {
    /// A handshake: it speaks TLS.
    Tls,
    /// A connection, and no handshake: it answers in the clear.
    Clear,
    /// A connection closed or reset before a word was said back: neither a
    /// handshake nor the clear, so evidence of neither.
    Closed,
    /// No connection at all.
    Nothing,
}

/// What a port spoke, from whether OpenSSL's client `worked` and what it
/// `said`: a handshake, or a TLS alert in place of one -- a server refusing
/// the name it was asked for -- or a connection it could not make, which it
/// says so, or one closed before anything came back, which OpenSSL calls an
/// end of file where it waited for a record, or reset, which it says as the
/// error its write met; or else the clear.
///
/// A handshake is what OpenSSL says it established, whatever came after:
/// chrony's key exchange completes TLS 1.3 with a client that offers no
/// `ntske/1` and closes at once, and whether the client sees that end of file
/// before it quits on its own is a race it reports by its exit code.
fn spoke(worked: bool, said: &str) -> Spoke {
    let established = said.contains("CONNECTION ESTABLISHED");
    let alerted = said.contains("SSL alert number");
    let unanswered = [
        "connect:errno",
        "Connection refused",
        "No route to host",
        "timed out",
    ]
    .iter()
    .any(|word| said.contains(word));
    let closed = [
        "unexpected eof while reading",
        "write:errno=104",
        "Connection reset by peer",
    ]
    .iter()
    .any(|word| said.contains(word));
    match (worked || established || alerted, unanswered, closed) {
        (true, _, _) => Spoke::Tls,
        (false, true, _) => Spoke::Nothing,
        (false, false, true) => Spoke::Closed,
        (false, false, false) => Spoke::Clear,
    }
}

/// The ports nmap's greppable output says are open, `tcp/22`, in order.
fn open_ports(greppable: &str) -> Vec<String> {
    let mut open: Vec<String> = greppable
        .lines()
        .filter_map(|line| line.split_once("Ports: ").map(|(_, ports)| ports))
        .flat_map(|ports| ports.split(", "))
        .filter_map(|entry| {
            let mut fields = entry.split('/');
            let (number, state, protocol) = (fields.next()?, fields.next()?, fields.next()?);
            (state == "open").then(|| format!("{protocol}/{}", number.trim()))
        })
        .collect();
    open.sort();
    open
}

/// Ports as a sentence names them: `none` for none.
fn said_of(ports: &[String]) -> String {
    if ports.is_empty() {
        "none".to_owned()
    } else {
        ports.join(", ")
    }
}

/// What the DHCP client runs once it is handed an address: says it, and
/// takes it for nothing -- the namespace keeps the address it has.
const HANDED_TO: &str = "#!/bin/sh\n[ \"$1\" = bound ] && echo \"handed $ip\"\nexit 0\n";

/// Whether an address is within `within`: `any`, or a run of addresses
/// `first-last`, as a test's `dhcp` is read (Q-331) -- none for what is
/// neither.
fn range_of(within: &str) -> Option<Box<dyn Fn(Ipv4Addr) -> bool>> {
    if within == "any" {
        return Some(Box::new(|_| true));
    }
    let (first, last) = within.split_once('-')?;
    let (first, last): (Ipv4Addr, Ipv4Addr) = (first.parse().ok()?, last.parse().ok()?);
    Some(Box::new(move |address| first <= address && address <= last))
}

/// What curl printed of a page, as the prober asks it to: the page, and its
/// status on a line of its own after it.
fn page_said(printed: &str) -> Option<(&str, u16)> {
    let (body, code) = printed.rsplit_once('\n')?;
    Some((body, code.trim().parse().ok()?))
}

/// Whether `address` answers an echo sent from inside `namespace`: three, a
/// second apart, each given two seconds -- one answer is enough.
fn echoed(namespace: &str, address: Ipv4Addr) -> bool {
    output_within(
        &[
            "ip",
            "netns",
            "exec",
            namespace,
            "busybox",
            "ping",
            "-c",
            "3",
            "-W",
            "2",
            &address.to_string(),
        ],
        Duration::from_secs(20),
    )
    .is_ok_and(|ran| ran.worked)
}

/// This daemon, as the program a namespace runs to serve DHCP or to listen.
pub(crate) fn itself() -> Result<String, String> {
    std::env::current_exe()
        .map(|path| path.to_string_lossy().into_owned())
        .map_err(|error| format!("where this daemon is: {error}"))
}

/// Listen at `address` on every one of `ports` until stopped -- each
/// `tcp/<port>` or `udp/<port>` -- taking each connection and closing it, and
/// sending each datagram back: what a probe asks is whether it gets an
/// answer, and a UDP port that never answers is not open to a scanner.
///
/// # Errors
///
/// A port that is not one, or could not be had.
pub(crate) fn listen(address: Ipv4Addr, ports: &[String]) -> Result<(), String> {
    let mut answering = Vec::new();
    for written in ports {
        let held = |error: std::io::Error| format!("{address}:{written}: {error}");
        match port(written) {
            Some(("tcp", number)) => {
                let listener = std::net::TcpListener::bind((address, number)).map_err(held)?;
                answering.push(std::thread::spawn(move || {
                    for connection in listener.incoming() {
                        drop(connection);
                    }
                }));
            }
            Some((_, number)) => {
                let socket = std::net::UdpSocket::bind((address, number)).map_err(held)?;
                answering.push(std::thread::spawn(move || {
                    let mut datagram = [0_u8; 2048];
                    while let Ok((length, sender)) = socket.recv_from(&mut datagram) {
                        let _ = socket.send_to(&datagram[..length], sender);
                    }
                }));
            }
            None => return Err(format!("{written:?} is no port")),
        }
    }
    for thread in answering {
        let _ = thread.join();
    }
    Ok(())
}

/// How many packets `namespace`'s wire has received, as the kernel counts
/// them: none where it cannot be asked.
fn received(namespace: &str) -> u64 {
    packets_received(
        &run(&["ip", "-n", namespace, "-s", "link", "show", "dev", "wire"]).unwrap_or_default(),
    )
}

/// The packets received, as `ip -s link show` says them: the second count
/// under its `RX:` heading.
fn packets_received(shown: &str) -> u64 {
    let mut lines = shown.lines();
    lines
        .by_ref()
        .find(|line| line.trim_start().starts_with("RX:"))
        .and_then(|_| lines.next())
        .and_then(|counts| counts.split_whitespace().nth(1))
        .and_then(|packets| packets.parse().ok())
        .unwrap_or(0)
}

/// Where the DHCP server the prober runs in `namespace` writes the address
/// once the machine has taken it.
fn leases(namespace: &str) -> PathBuf {
    PathBuf::from(RUN).join(format!("{namespace}.leases"))
}

/// The name the kernel gives the card with this hardware address.
fn card(mac: &str) -> Result<String, String> {
    let cards = std::fs::read_dir("/sys/class/net").map_err(|error| error.to_string())?;
    for card in cards.flatten() {
        let address = std::fs::read_to_string(card.path().join("address")).unwrap_or_default();
        if address.trim().eq_ignore_ascii_case(mac) {
            return Ok(card.file_name().to_string_lossy().into_owned());
        }
    }
    Err(format!("no card has the hardware address {mac}"))
}

/// The target's terms, as `atomos test` hands them (V6): `target`, the host,
/// the port, the account and the directory, and `allow`, the key it lets the
/// machine in by. None where it was handed none, or terms that are not.
fn target_terms(text: &str) -> Option<(String, u16, String, String, String)> {
    let mut target = None;
    let mut allowed = None;
    for line in text.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        match fields[..] {
            ["target", host, port, user, directory] => {
                target = Some((
                    host.to_owned(),
                    port.parse().ok()?,
                    user.to_owned(),
                    directory.to_owned(),
                ));
            }
            ["allow", key] => allowed = Some(key.to_owned()),
            _ => {}
        }
    }
    let (host, port, user, directory) = target?;
    Some((host, port, user, directory, allowed?))
}

/// What a DHCP client does with the address it is handed: put it on the card,
/// and the router it is told of as the way out.
const BOUND: &str = "#!/bin/sh\n\
    case \"$1\" in\n\
    bound|renew)\n\
    \tip addr flush dev \"$interface\"\n\
    \tip addr add \"$ip/$mask\" dev \"$interface\"\n\
    \t[ -n \"$router\" ] && ip route replace default via \"${router%% *}\" dev \"$interface\"\n\
    \t;;\n\
    esac\n\
    exit 0\n";

impl Prober {
    /// Stand on every wire: a namespace for each, the card in it, an address
    /// as the network gives one, routes to every other network through the
    /// machine, and a listener.
    fn up(
        sides: Vec<Side>,
        claims: &[Claim],
        beyond: &Beyond,
        (clock, authority, provider, logins, clients): (&str, &str, &str, &str, &str),
        (backup, backup_host_key): (&str, &str),
        devices: Vec<Device>,
    ) -> Result<Self, String> {
        std::fs::create_dir_all(RUN).map_err(|error| format!("{RUN}: {error}"))?;
        let bound = PathBuf::from(RUN).join("bound");
        std::fs::write(&bound, BOUND).map_err(|error| error.to_string())?;
        run(&["chmod", "0755", &bound.to_string_lossy()])?;

        let mut prober = Self {
            sides,
            targets: BTreeMap::new(),
            others: BTreeMap::new(),
            own: BTreeMap::new(),
            leased: BTreeMap::new(),
            narrowed: BTreeMap::new(),
            members: BTreeMap::new(),
            running: Vec::new(),
            served: Vec::new(),
            instance_root: None,
            joined: Ok(Vec::new()),
            provided: Err(
                "the test was handed no provider of the domain: `atomos test` stands for the one \
                 the machine's world names"
                    .to_owned(),
            ),
            logins: BTreeMap::new(),
            clients: BTreeMap::new(),
        };
        if !authority.is_empty() {
            let root = PathBuf::from(RUN).join("authority.pem");
            std::fs::write(&root, authority).map_err(|error| error.to_string())?;
            prober.instance_root = Some(root);
        }
        prober.logins = keys(logins)?;
        prober.clients = certificates(clients)?;
        // The networks it runs first, so that a machine that boots after it
        // finds its address waiting; then the ones it is a client on, which
        // wait for the machine.
        let order: Vec<usize> = (0..prober.sides.len())
            .filter(|index| {
                matches!(
                    prober.sides[*index].stand,
                    Stand::Server { .. } | Stand::Beside { .. } | Stand::Beyond { .. }
                )
            })
            .chain((0..prober.sides.len()).filter(|index| {
                matches!(prober.sides[*index].stand, Stand::Client | Stand::Leased)
            }))
            .collect();
        // The tagged first: a card a network arrives on untagged moves into
        // that network's namespace, and the other networks of its wire are
        // made on it while it is still where every card starts.
        let mut wiring = order.clone();
        wiring.sort_by_key(|index| {
            prober.sides[*index]
                .wire
                .as_ref()
                .is_none_or(|wire| !wire.tagged)
        });
        for index in &wiring {
            prober.wired(*index)?;
        }
        println!("TESTD probing: on every wire, waiting for the machine");
        for index in order {
            prober.addressed(index, &bound)?;
        }
        prober.internet()?;
        prober.worldly(&beyond.resolvers)?;
        prober.clocked(&beyond.clocks, clock)?;
        prober.paged(&beyond.pages, clock)?;
        prober.provide(provider, clock)?;
        prober.backed_up(backup, backup_host_key)?;
        prober.taken();
        prober.joining(devices, &beyond.tunnels)?;
        prober.routed()?;
        prober.membered(claims)?;
        prober.listening(claims)?;
        // The first port each crossing names, for each client it is asked as.
        for claim in claims.iter().filter(|claim| claim.kind == "forwards-port") {
            if let [from, to, written, member @ ..] = &claim.fields[..]
                && port(written).is_some()
            {
                prober
                    .narrowed
                    .entry((from.clone(), to.clone(), member.first().cloned()))
                    .or_insert_with(|| written.clone());
            }
        }
        Ok(prober)
    }

    /// A namespace for each client of a group the claims are asked as, on its
    /// network's wire: a card of its own beside the prober's -- with the
    /// client's hardware address where the group bound it to one -- the
    /// client's address, and every other network through the machine.
    fn membered(&mut self, claims: &[Claim]) -> Result<(), String> {
        for claim in claims {
            let (("routes", [from, _, ip, mac]) | ("forwards-port", [from, _, _, ip, mac])) =
                (claim.kind.as_str(), &claim.fields[..])
            else {
                continue;
            };
            // A network the prober does not stand on, or one with no
            // address of the machine's to route through: the claim says so
            // when it is asked.
            let Some(side) = self.side(from).cloned() else {
                continue;
            };
            let (Some(via), Address::Static { prefix, .. }) =
                (self.targets.get(from).copied(), side.network.address)
            else {
                continue;
            };
            // A client of a group stands on a wire, which a network of its
            // own has none of.
            if self.members.contains_key(ip) || matches!(side.stand, Stand::Not(_) | Stand::Peer) {
                continue;
            }
            let card = format!("member{}", self.members.len());
            let namespace = format!("{}-{card}", side.namespace);
            run(&[
                "ip",
                "-n",
                &side.namespace,
                "link",
                "add",
                "link",
                "wire",
                "name",
                &card,
                "type",
                "macvlan",
                "mode",
                "bridge",
            ])?;
            if mac != "-" {
                run(&[
                    "ip",
                    "-n",
                    &side.namespace,
                    "link",
                    "set",
                    &card,
                    "address",
                    mac,
                ])?;
            }
            run(&["ip", "netns", "add", &namespace])?;
            run(&[
                "ip",
                "-n",
                &side.namespace,
                "link",
                "set",
                &card,
                "netns",
                &namespace,
            ])?;
            run(&["ip", "-n", &namespace, "link", "set", &card, "name", "wire"])?;
            run(&["ip", "-n", &namespace, "link", "set", "lo", "up"])?;
            run(&["ip", "-n", &namespace, "link", "set", "wire", "up"])?;
            run(&[
                "ip",
                "-n",
                &namespace,
                "addr",
                "add",
                &format!("{ip}/{prefix}"),
                "dev",
                "wire",
            ])?;
            for other in &self.sides {
                if other.namespace == side.namespace {
                    continue;
                }
                if let Some(subnet) = other.subnet() {
                    run(&[
                        "ip",
                        "-n",
                        &namespace,
                        "route",
                        "replace",
                        &subnet,
                        "via",
                        &via.to_string(),
                    ])?;
                }
            }
            self.members.insert(ip.clone(), namespace);
        }
        Ok(())
    }

    /// The card in its namespace, up.
    fn wired(&self, index: usize) -> Result<(), String> {
        let side = &self.sides[index];
        let namespace = side.namespace.as_str();
        let wire = side
            .wire
            .as_ref()
            .ok_or("a network stood on through a tunnel has no card to wire")?;
        let mut device = card(&wire.mac)?;
        run(&["ip", "netns", "add", namespace])?;
        if let (true, Some(vlan)) = (wire.tagged, side.network.vlan) {
            run(&["ip", "link", "set", &device, "up"])?;
            let tagged = format!("vlan{vlan}");
            run(&[
                "ip",
                "link",
                "add",
                "link",
                &device,
                "name",
                &tagged,
                "type",
                "vlan",
                "id",
                &vlan.to_string(),
            ])?;
            device = tagged;
        }
        run(&["ip", "link", "set", &device, "netns", namespace])?;
        run(&[
            "ip", "-n", namespace, "link", "set", &device, "name", "wire",
        ])?;
        run(&["ip", "-n", namespace, "link", "set", "lo", "up"])?;
        run(&["ip", "-n", namespace, "link", "set", "wire", "up"])?;
        Ok(())
    }

    /// The world beyond the provider the machine dials, on `namespace`'s
    /// wire: the prober `own`, the machine `target` on the provider's far
    /// side, and the name server the provider hands out answering as the
    /// world does.
    fn beyond(
        &mut self,
        namespace: &str,
        name: String,
        own: Ipv4Addr,
        target: Ipv4Addr,
    ) -> Result<(), String> {
        run(&[
            "ip",
            "-n",
            namespace,
            "addr",
            "add",
            &format!("{own}/24"),
            "dev",
            "wire",
        ])?;
        self.serving(
            Service::Dns,
            &[
                "ip",
                "netns",
                "exec",
                namespace,
                &itself()?,
                "serve-dns",
                &own.to_string(),
                &zone(),
            ],
        )?;
        self.own.insert(name.clone(), own);
        self.targets.insert(name, target);
        Ok(())
    }

    /// The network a machine is handed an address on, served on
    /// `namespace`'s wire: the prober `own` on it, the DHCP server handing
    /// `target` out, of a network of `prefix`, and the resolver the network
    /// says to ask names of.
    fn serve(
        &mut self,
        namespace: &str,
        name: String,
        (own, target, prefix): (Ipv4Addr, Ipv4Addr, u8),
    ) -> Result<(), String> {
        run(&[
            "ip",
            "-n",
            namespace,
            "addr",
            "add",
            &format!("{own}/{prefix}"),
            "dev",
            "wire",
        ])?;
        // A client with no address yet hears only what is sent to
        // every address, and that has to go out on the wire.
        run(&[
            "ip",
            "-n",
            namespace,
            "route",
            "add",
            "255.255.255.255/32",
            "dev",
            "wire",
        ])?;
        self.serving(
            Service::Dhcp,
            &[
                "ip",
                "netns",
                "exec",
                namespace,
                &itself()?,
                "serve-dhcp",
                &own.to_string(),
                &target.to_string(),
                &prefix.to_string(),
                &leases(namespace).to_string_lossy(),
            ],
        )?;
        // And names, which the network says to ask of it: answered
        // as the world answers them.
        self.serving(
            Service::Dns,
            &[
                "ip",
                "netns",
                "exec",
                namespace,
                &itself()?,
                "serve-dns",
                &own.to_string(),
                &zone(),
            ],
        )?;
        self.own.insert(name.clone(), own);
        self.targets.insert(name, target);
        Ok(())
    }

    /// An address on the wire, from the network's DHCP server, waited for
    /// as the machine that runs the network boots: whether one came, kept
    /// with the address.
    fn lease(&mut self, namespace: &str, name: &str, bound: &Path) -> Result<bool, String> {
        let script = bound.to_string_lossy();
        let started = std::time::Instant::now();
        let leased = loop {
            let tried = output_within(
                &[
                    "ip", "netns", "exec", namespace, "busybox", "udhcpc", "-i", "wire", "-n",
                    "-q", "-f", "-t", "5", "-T", "3", "-s", &script,
                ],
                Duration::from_secs(40),
            );
            if tried.is_ok_and(|ran| ran.worked) {
                break true;
            }
            if started.elapsed() > ARRIVING {
                break false;
            }
        };
        self.leased.insert(name.to_owned(), leased);
        if leased {
            let shown = run(&[
                "ip", "-n", namespace, "-4", "-o", "addr", "show", "dev", "wire",
            ])?;
            if let Some(own) = shown
                .split_whitespace()
                .skip_while(|word| *word != "inet")
                .nth(1)
                .and_then(|address| address.split('/').next())
                .and_then(|address| address.parse().ok())
            {
                self.own.insert(name.to_owned(), own);
            }
        }
        Ok(leased)
    }

    /// An address on the wire, as the network gives one.
    fn addressed(&mut self, index: usize, bound: &Path) -> Result<(), String> {
        let side = self.sides[index].clone();
        let namespace = side.namespace.as_str();
        let name = side.network.name.clone();
        match side.stand {
            // A device's side is stood on once the tunnel is made.
            Stand::Not(_) | Stand::Peer => {}
            Stand::Beside { own } => {
                if let Address::Static { prefix, .. } = side.network.address {
                    run(&[
                        "ip",
                        "-n",
                        namespace,
                        "addr",
                        "add",
                        &format!("{own}/{prefix}"),
                        "dev",
                        "wire",
                    ])?;
                }
                self.own.insert(name.clone(), own);
                self.targets
                    .extend(side.target().map(|target| (name, target)));
            }
            Stand::Server {
                own,
                target,
                prefix,
            } => self.serve(namespace, name, (own, target, prefix))?,
            Stand::Beyond { own, target } => self.beyond(namespace, name, own, target)?,
            Stand::Client => {
                self.lease(namespace, &name, bound)?;
                self.targets
                    .extend(side.target().map(|target| (name, target)));
            }
            Stand::Leased => {
                if self.lease(namespace, &name, bound)?
                    && let Some(named) = &side.named
                    && let Some(target) = if a_card(named) {
                        found_by_card(namespace, named)
                    } else {
                        looked_up(namespace, named)
                    }
                {
                    if let Some(other) = side
                        .another
                        .as_deref()
                        .and_then(|another| found_by_card(namespace, another))
                    {
                        self.others.insert(name.clone(), other);
                    }
                    self.targets.insert(name, target);
                }
            }
        }
        Ok(())
    }

    /// The world beyond the machine's way out, where the prober is its
    /// network: the resolvers the machine forwards to, answering on their
    /// own addresses, which the machine reaches through the prober.
    fn worldly(&mut self, resolvers: &[Ipv4Addr]) -> Result<(), String> {
        let Some(namespace) = self
            .sides
            .iter()
            .find(|side| {
                side.network.way_out()
                    && matches!(side.stand, Stand::Server { .. } | Stand::Beyond { .. })
            })
            .map(|side| side.namespace.clone())
        else {
            return Ok(());
        };
        for resolver in resolvers {
            run(&[
                "ip",
                "-n",
                &namespace,
                "addr",
                "add",
                &format!("{resolver}/32"),
                "dev",
                "lo",
            ])?;
            self.serving(
                Service::Dns,
                &[
                    "ip",
                    "netns",
                    "exec",
                    &namespace,
                    &itself()?,
                    "serve-dns",
                    &resolver.to_string(),
                    &zone(),
                ],
            )?;
        }
        Ok(())
    }

    /// The world's clock, wherever the prober is the machine's way out -- on
    /// each network it hands the machine an address on, and beyond each
    /// provider it dials: the time servers the machine keeps time from,
    /// answering at their addresses -- the world's names' or their own --
    /// over NTS, with the certificate the run's world was handed. chronyd is
    /// the server, a namespace's own, which serves this machine's clock and
    /// sets none.
    fn clocked(&mut self, clocks: &[String], certified: &str) -> Result<(), String> {
        if clocks.is_empty() {
            return Ok(());
        }
        let zone = the_world_s_zone()?;
        let addresses = clocks
            .iter()
            .map(|clock| {
                where_the_world_has(&zone, clock)
                    .ok_or_else(|| format!("the world has no address for the time server {clock}"))
            })
            .collect::<Result<Vec<Ipv4Addr>, String>>()?;
        let directory = Path::new(RUN).join("clock");
        let (certificate, key) = certified_apart(&directory, certified, "the world's clock")?;
        let private = |path: &Path| run(&["chmod", "0700", &path.to_string_lossy()]);
        for namespace in self.worlds() {
            for address in &addresses {
                on_the_loopback(&namespace, *address)?;
            }
            let own = directory.join(&namespace);
            std::fs::create_dir_all(&own).map_err(|error| error.to_string())?;
            private(&own)?;
            let configuration = own.join("chrony.conf");
            std::fs::write(
                &configuration,
                format!(
                    "local stratum 1\nallow\nntsservercert {}\nntsserverkey {}\n\
                     ntsdumpdir {own}\npidfile {own}/chronyd.pid\n\
                     bindcmdaddress {own}/chronyd.sock\ncmdport 0\n",
                    certificate.display(),
                    key.display(),
                    own = own.display()
                ),
            )
            .map_err(|error| error.to_string())?;
            self.running.push(start(&[
                "ip",
                "netns",
                "exec",
                &namespace,
                "/usr/sbin/chronyd",
                "-d",
                "-x",
                "-u",
                "root",
                "-f",
                &configuration.to_string_lossy(),
                "-l",
                &own.join("chronyd.log").to_string_lossy(),
            ])?);
        }
        Ok(())
    }

    /// The pages the project's tests ask the machine for (M1.7), on every
    /// side the prober is the world on, at the address the world's zone
    /// gives each host or the one it is written as: socat holding the TLS
    /// with the certificate the world's clock is served with, for every
    /// address and port one listener, and this daemon answering behind it
    /// each page its request names, as the test asks it to be answered.
    fn paged(&mut self, pages: &[crate::page::Stood], certified: &str) -> Result<(), String> {
        if pages.is_empty() {
            return Ok(());
        }
        let places = listened_at(pages, &the_world_s_zone()?)?;
        let directory = Path::new(RUN).join("pages");
        let (certificate, key) = certified_apart(&directory, certified, "the world's pages")?;
        let served = directory.join("pages");
        std::fs::write(
            &served,
            pages
                .iter()
                .map(crate::page::Stood::line)
                .collect::<String>(),
        )
        .map_err(|error| format!("{}: {error}", served.display()))?;
        let myself =
            std::env::current_exe().map_err(|error| format!("the daemon's own path: {error}"))?;
        for namespace in self.worlds() {
            for &(address, port) in &places {
                on_the_loopback(&namespace, address)?;
                let (listening, answering) =
                    page_server((address, port), (&certificate, &key), (&myself, &served));
                self.running.push(start(&[
                    "ip", "netns", "exec", &namespace, "socat", &listening, &answering,
                ])?);
            }
        }
        Ok(())
    }

    /// The namespaces of the sides the prober is the world on: where it
    /// hands the machine its address on a way out, or stands beyond
    /// its provider or the router it goes out by.
    fn worlds(&self) -> Vec<String> {
        self.sides
            .iter()
            .filter(|side| matches!(side.stand, Stand::Server { .. } | Stand::Beyond { .. }))
            .map(|side| side.namespace.clone())
            .collect()
    }

    /// Where the prober is the machine's way to the internet: the namespace
    /// of the side of a network the internet is behind, where it hands the
    /// machine its address or stands beyond its provider, and the machine's
    /// address there.
    fn way_out(&self) -> Option<(String, Ipv4Addr)> {
        self.sides.iter().find_map(|side| {
            side.network
                .way_out()
                .then(|| side.target())
                .flatten()
                .filter(|_| matches!(side.stand, Stand::Server { .. } | Stand::Beyond { .. }))
                .map(|target| (side.namespace.clone(), target))
        })
    }

    /// Start a server of the world's, kept as one a disturbance takes away.
    fn serving(&mut self, service: Service, argv: &[&str]) -> Result<(), String> {
        self.served.push(Served {
            service,
            argv: argv.iter().map(|word| (*word).to_owned()).collect(),
            running: Some(start(argv)?),
        });
        Ok(())
    }

    /// Every server of `service` taken away, or given back -- started as it
    /// was, so that a DHCP server hands out from the leases it kept: how
    /// many there are.
    fn served(&mut self, service: Service, there: bool) -> Result<usize, String> {
        let mut count = 0;
        for served in self
            .served
            .iter_mut()
            .filter(|served| served.service == service)
        {
            count += 1;
            if !there {
                served.running = None;
            } else if served.running.is_none() {
                let argv: Vec<&str> = served.argv.iter().map(String::as_str).collect();
                served.running = Some(start(&argv)?);
            }
        }
        Ok(count)
    }

    /// The machine at `address` on `network` from now on: a session dialed
    /// again is handed the next address, as a provider's are. The world asks
    /// it there; on the exposed network the provider's record is held to it,
    /// each device that joins from the internet sends to it, as a device that
    /// reaches the machine by its name looks the name up again, and Let's
    /// Encrypt's stand-in validates its sites there.
    fn moved(&mut self, network: &str, address: Ipv4Addr) -> Result<(), String> {
        let side = self
            .sides
            .iter_mut()
            .find(|side| side.network.name == network)
            .ok_or_else(|| format!("the prober stands on no network {network}"))?;
        let Stand::Beyond { own, .. } = side.stand else {
            return Err(format!(
                "the machine's address on {network} is not one a provider hands it"
            ));
        };
        side.stand = Stand::Beyond {
            own,
            target: address,
        };
        let public = side.network.exposed();
        self.targets.insert(network.to_owned(), address);
        if !public {
            return Ok(());
        }
        if let Ok((_, target)) = &mut self.provided {
            *target = address;
        }
        if let Ok(joined) = &mut self.joined {
            for stood in joined.iter_mut() {
                stood.endpoint = format!("{address}:{}", stood.device.port);
                run(&[
                    "ip",
                    "netns",
                    "exec",
                    &stood.namespace,
                    "wg",
                    "set",
                    &stood.interface,
                    "peer",
                    &stood.device.server,
                    "endpoint",
                    &stood.endpoint,
                ])?;
            }
        }
        Ok(())
    }

    /// The provider the machine keeps its domain with (Q-135), on the side of
    /// the way out -- the machine's way to the internet -- at each
    /// host it is asked at, by the address the world's zone gives the name:
    /// dyndns2's update and the address `address_from` asks for over HTTPS,
    /// socat holding the TLS with the certificate the world's clock is
    /// served with, this daemon answering behind it; the zone's primary
    /// server for an RFC 2136 update, this daemon again. What it was told is
    /// kept in its directory, which the claim that the record is kept asks.
    fn provide(&mut self, handed: &str, certified: &str) -> Result<(), String> {
        if handed.is_empty() {
            return Ok(());
        }
        let terms = crate::provider::Terms::read(handed)?;
        let Some((namespace, target)) = self.way_out() else {
            self.provided = Err(
                "the machine keeps its domain with a provider on the internet, and the prober is \
                 not its way to it"
                    .to_owned(),
            );
            return Ok(());
        };
        let zone = the_world_s_zone()?;
        let directory = Path::new(RUN).join("provider");
        std::fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
        run(&["chmod", "0700", &directory.to_string_lossy()])?;
        let written = |name: &str, contents: &str| {
            let path = directory.join(name);
            std::fs::write(&path, contents)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            run(&["chmod", "0600", &path.to_string_lossy()]).map(|_| path)
        };
        written(crate::provider::TERMS, handed)?;
        let _ = std::fs::remove_file(directory.join(crate::provider::RECORD));
        let rfc2136 = matches!(terms.update, crate::provider::Update::Rfc2136 { .. });
        let myself = std::env::current_exe()
            .map_err(|error| format!("the daemon's own path: {error}"))?
            .to_string_lossy()
            .into_owned();
        // A host each, at its address, and a listener for each address and
        // port: one name asked for both at one place is one listener.
        let mut places: Vec<(Ipv4Addr, u16, bool, bool)> = Vec::new();
        for served in &terms.serves {
            let address = where_the_world_has(&zone, &served.host)
                .ok_or_else(|| format!("the world has no address for {}", served.host))?;
            match places
                .iter_mut()
                .find(|(at, port, ..)| (*at, *port) == (address, served.port))
            {
                Some(place) if served.update => place.2 = true,
                Some(place) => place.3 = true,
                None => places.push((address, served.port, served.update, !served.update)),
            }
        }
        for (address, port, update, asked) in places {
            on_the_loopback(&namespace, address)?;
            let argv: Vec<String> = if update && rfc2136 {
                vec![
                    myself.clone(),
                    "serve-update".to_owned(),
                    format!("{address}:{port}"),
                    directory.to_string_lossy().into_owned(),
                ]
            } else {
                let (certificate, key) =
                    certified_apart(&directory, certified, "the world's provider")?;
                vec![
                    "socat".to_owned(),
                    format!(
                        "OPENSSL-LISTEN:{port},bind={address},reuseaddr,fork,cert={},key={},\
                         verify=0",
                        certificate.display(),
                        key.display()
                    ),
                    format!(
                        "EXEC:{myself} serve-provider {}{}",
                        directory.display(),
                        if asked { " address" } else { "" }
                    ),
                ]
            };
            let mut within = vec!["ip", "netns", "exec", &namespace];
            within.extend(argv.iter().map(String::as_str));
            self.running.push(start(&within)?);
        }
        self.provided = Ok((directory, target));
        Ok(())
    }

    /// The SFTP target the machine backs up to (V6), on the side of its way
    /// out, at the address the world's zone gives its name or the one it is
    /// written as: Debian's sshd, which lets in the account the address names
    /// by the machine's key alone, and serves it SFTP and nothing else, into
    /// the directory the address names.
    fn backed_up(&mut self, handed: &str, host_key: &str) -> Result<(), String> {
        let Some((host, port, user, directory, allowed)) = target_terms(handed) else {
            return Ok(());
        };
        let Some((namespace, _)) = self.way_out() else {
            return Err(
                "the machine backs up to a target on the internet, and the prober is not its way \
                 to it"
                    .to_owned(),
            );
        };
        let address: Ipv4Addr = match host.parse() {
            Ok(address) => address,
            Err(_) => the_world_s_zone()?
                .address_of(&host)
                .ok_or_else(|| format!("the world has no address for {host}"))?,
        };
        on_the_loopback(&namespace, address)?;
        // The account, if it is not there yet, and the directory it writes.
        let _ = run(&[
            "useradd",
            "--system",
            "--no-create-home",
            "--home-dir",
            &directory,
            "--shell",
            "/usr/sbin/nologin",
            &user,
        ]);
        // No password, and not locked: sshd without PAM refuses an account
        // whose password is locked, `!`, a key or not.
        run(&["usermod", "--password", "*", &user])?;
        run(&["mkdir", "-p", &directory])?;
        run(&["chown", &format!("{user}:"), &directory])?;
        let held = Path::new(RUN).join("backup");
        std::fs::create_dir_all(&held).map_err(|error| error.to_string())?;
        std::fs::create_dir_all("/run/sshd").map_err(|error| error.to_string())?;
        let written = |name: &str, contents: &str, mode: &str| {
            let path = held.join(name);
            std::fs::write(&path, contents)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            run(&["chmod", mode, &path.to_string_lossy()]).map(|_| path)
        };
        let key = written("host_key", host_key, "0600")?;
        let authorized = written("authorized_keys", &format!("{allowed}\n"), "0644")?;
        let config = written(
            "sshd_config",
            &format!(
                "Port {port}\nListenAddress {address}\nHostKey {}\nAuthorizedKeysFile {}\n\
                 PasswordAuthentication no\nKbdInteractiveAuthentication no\n\
                 PermitRootLogin no\nUsePAM no\nStrictModes no\nPidFile {}\n\
                 Subsystem sftp internal-sftp\nForceCommand internal-sftp\n",
                key.display(),
                authorized.display(),
                held.join("sshd.pid").display()
            ),
            "0644",
        )?;
        let config = config.to_string_lossy().into_owned();
        self.running.push(start(&[
            "ip",
            "netns",
            "exec",
            &namespace,
            "/usr/sbin/sshd",
            "-D",
            "-e",
            "-f",
            &config,
        ])?);
        Ok(())
    }

    /// Stand as each device the test was handed the file of (Q-159): its
    /// tunnel's interface made on the side the internet is, where the machine
    /// is reached -- its key, the machine's and what goes through, as the file
    /// says, at the machine's address there rather than the name the file
    /// gives, which only the world's DNS could say -- and moved into a
    /// namespace of the device's own, with its address and its routes, so
    /// that what the device sends leaves through the tunnel as it would.
    fn joining(&mut self, devices: Vec<Device>, tunnels: &[Network]) -> Result<(), String> {
        if devices.is_empty() {
            return Ok(());
        }
        let Some((public, at)) = self.way_out() else {
            self.joined = Err(
                "a device joins from the internet, and the prober is not the machine's way to it"
                    .to_owned(),
            );
            return Ok(());
        };
        let mut joined = Vec::new();
        for (index, device) in devices.into_iter().enumerate() {
            let (namespace, interface) = tunnelled(&public, at, index, &device)?;
            joined.push(Joined {
                namespace,
                interface,
                endpoint: format!("{at}:{}", device.port),
                device,
            });
        }
        // A network of its own no wire is on is stood on as a device on it:
        // one whose tunnel is whole where there is one, as what a route
        // takes the network to it reaches -- so that what is asked from the
        // network is asked through the tunnel, as a device there asks it.
        for tunnel in tunnels {
            if self.side(&tunnel.name).is_some() {
                continue;
            }
            let on: Vec<&Joined> = joined
                .iter()
                .filter(|stood| stood.device.network == tunnel.name)
                .collect();
            let Some(stand_in) = on
                .iter()
                .find(|stood| stood.device.allowed.iter().any(|cidr| cidr == "0.0.0.0/0"))
                .or_else(|| on.first())
            else {
                continue;
            };
            self.own.insert(tunnel.name.clone(), stand_in.device.own);
            self.targets
                .insert(tunnel.name.clone(), stand_in.device.target);
            self.sides.push(Side {
                network: tunnel.clone(),
                wire: None,
                namespace: stand_in.namespace.clone(),
                stand: Stand::Peer,
                named: None,
                another: None,
            });
        }
        self.joined = Ok(joined);
        Ok(())
    }

    /// Wait until the machine has taken the address it is handed on every
    /// network the prober runs -- or until it has had long enough, and what
    /// is asked of it there fails saying it is not there.
    ///
    /// Beyond a provider, the machine's session is up when anything arrives:
    /// the provider puts nothing on the world's wire until the session
    /// carries something, and a machine asks the world for a name or the
    /// time within seconds of being on it.
    fn taken(&self) {
        let started = std::time::Instant::now();
        for side in &self.sides {
            let arrived = || match side.stand {
                Stand::Server { .. } => !std::fs::read_to_string(leases(&side.namespace))
                    .unwrap_or_default()
                    .trim()
                    .is_empty(),
                Stand::Beyond { .. } => received(&side.namespace) > 0,
                _ => true,
            };
            while started.elapsed() < ARRIVING && !arrived() {
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    }

    /// From every namespace, every other network through the machine.
    fn routed(&self) -> Result<(), String> {
        for side in &self.sides {
            let Some(via) = self.targets.get(&side.network.name) else {
                continue;
            };
            for other in &self.sides {
                // Two ways out are joined by the internet, not by the
                // machine on one of them ([`Self::internet`]).
                if other.namespace == side.namespace
                    || (side.network.way_out() && other.network.way_out())
                {
                    continue;
                }
                if let Some(subnet) = other.subnet() {
                    // Replaced rather than added: a lease may have put a
                    // route there already.
                    run(&[
                        "ip",
                        "-n",
                        &side.namespace,
                        "route",
                        "replace",
                        &subnet,
                        "via",
                        &via.to_string(),
                    ])?;
                }
            }
        }
        Ok(())
    }

    /// The internet between the ways out it stands on as the world
    /// -- each a provider's, as two sites of a project are on two (round 15,
    /// a link between sites): a namespace of its own with a bridge in it, a
    /// cable into it from each, every one forwarding, each routing the
    /// others' networks along it -- and everything else to the one the
    /// world's servers answer on, as one internet has one of each.
    fn internet(&self) -> Result<(), String> {
        let worlds: Vec<&Side> = self
            .sides
            .iter()
            .filter(|side| {
                side.network.way_out()
                    && matches!(
                        side.stand,
                        Stand::Server { .. } | Stand::Beside { .. } | Stand::Beyond { .. }
                    )
            })
            .collect();
        if worlds.len() < 2 {
            return Ok(());
        }
        // Out of the way of any network a configuration names: the shared
        // address space RFC 6598 keeps for a provider's own.
        let along = |index: usize| format!("100.64.0.{}", index + 1);
        run(&["ip", "netns", "add", INTERNET])?;
        run(&[
            "ip", "-n", INTERNET, "link", "add", "between", "type", "bridge",
        ])?;
        run(&["ip", "-n", INTERNET, "link", "set", "between", "up"])?;
        for (index, side) in worlds.iter().enumerate() {
            let (inside, outside) = (format!("inet{index}"), format!("from{index}"));
            run(&[
                "ip",
                "link",
                "add",
                &inside,
                "netns",
                &side.namespace,
                "type",
                "veth",
                "peer",
                "name",
                &outside,
                "netns",
                INTERNET,
            ])?;
            run(&[
                "ip", "-n", INTERNET, "link", "set", &outside, "master", "between", "up",
            ])?;
            run(&[
                "ip",
                "-n",
                &side.namespace,
                "addr",
                "add",
                &format!("{}/24", along(index)),
                "dev",
                &inside,
            ])?;
            run(&["ip", "-n", &side.namespace, "link", "set", &inside, "up"])?;
            run(&[
                "ip",
                "netns",
                "exec",
                &side.namespace,
                "sysctl",
                "-q",
                "-w",
                "net.ipv4.ip_forward=1",
            ])?;
        }
        let served = worlds
            .iter()
            .position(|side| matches!(side.stand, Stand::Server { .. } | Stand::Beyond { .. }));
        for (index, side) in worlds.iter().enumerate() {
            for (other, theirs) in worlds.iter().enumerate() {
                if let Some(subnet) = theirs.subnet().filter(|_| other != index) {
                    run(&[
                        "ip",
                        "-n",
                        &side.namespace,
                        "route",
                        "replace",
                        &subnet,
                        "via",
                        &along(other),
                    ])?;
                }
            }
            if let Some(served) = served.filter(|served| *served != index) {
                run(&[
                    "ip",
                    "-n",
                    &side.namespace,
                    "route",
                    "replace",
                    "default",
                    "via",
                    &along(served),
                ])?;
            }
        }
        Ok(())
    }

    /// A listener in every namespace: on the crossing port, and on every
    /// port a route forwards to its network.
    fn listening(&mut self, claims: &[Claim]) -> Result<(), String> {
        for side in self.sides.clone() {
            let Some(own) = self.own.get(&side.network.name).copied() else {
                continue;
            };
            let mut ports = vec![CROSSING.to_owned()];
            for claim in claims.iter().filter(|claim| claim.kind == "forwards-port") {
                if let [_, to, written, ..] = &claim.fields[..]
                    && *to == side.network.name
                    && port(written).is_some()
                    && !ports.contains(written)
                {
                    ports.push(written.clone());
                }
            }
            let mut listener = vec![
                "ip".to_owned(),
                "netns".to_owned(),
                "exec".to_owned(),
                side.namespace.clone(),
                itself()?,
                "listen".to_owned(),
                own.to_string(),
            ];
            listener.extend(ports);
            let listener: Vec<&str> = listener.iter().map(String::as_str).collect();
            self.running.push(start(&listener)?);
        }
        // A listener that is not listening yet is a route that looks closed.
        std::thread::sleep(Duration::from_secs(1));
        Ok(())
    }

    fn side(&self, network: &str) -> Option<&Side> {
        self.sides.iter().find(|side| side.network.name == network)
    }

    /// Where the prober stands as the device `name` of `network`, or why it
    /// does not.
    fn stood_as(&self, network: &str, name: &str) -> Result<&Joined, String> {
        self.joined
            .as_ref()
            .map_err(Clone::clone)?
            .iter()
            .find(|joined| joined.device.network == network && joined.device.name == name)
            .ok_or_else(|| {
                format!(
                    "the test was handed no file of {name:?} on {network:?}: `atomos test` hands \
                     those the build wrote into the keys directory (Q-159)"
                )
            })
    }

    /// An address of the world's, where the prober is the machine's way to
    /// the internet: its own there.
    fn world(&self) -> Option<Ipv4Addr> {
        self.sides
            .iter()
            .find(|side| {
                side.network.way_out()
                    && matches!(side.stand, Stand::Server { .. } | Stand::Beyond { .. })
            })
            .and_then(|side| self.own.get(&side.network.name).copied())
    }

    /// The instance's root, which a server of the internal CA's is trusted
    /// by -- or why the prober has none.
    fn instance_root(&self) -> Result<&Path, String> {
        self.instance_root.as_deref().ok_or_else(|| {
            "the test was handed no root of the instance's CA: `atomos test` hands the one in \
             the configuration's keys directory, and an image's with `--keys` (Q-198)"
                .to_owned()
        })
    }

    /// Where the prober stands on `network`, and the machine's address on
    /// `on` that it asks there -- or why it cannot ask from there.
    fn approach(&self, network: &str, on: &str) -> Result<(&Side, Ipv4Addr), String> {
        let Some(from) = self.side(network) else {
            return Err(format!("no wire is on {network}"));
        };
        if let Stand::Not(why) = from.stand {
            return Err(format!("{network}: {why}"));
        }
        let Some(address) = self.targets.get(on).copied() else {
            return Err(format!("the machine's address on {on} is not known"));
        };
        Ok((from, address))
    }

    /// Whether a TCP or UDP port answers at `address`, from inside
    /// `namespace` -- or, for [`ECHO`], an echo.
    fn reachable(namespace: &str, address: Ipv4Addr, port: &str) -> Result<bool, String> {
        if port == ECHO {
            return Ok(echoed(namespace, address));
        }
        let (protocol, number) = port
            .split_once('/')
            .and_then(|(protocol, number)| Some((protocol, number.parse::<u16>().ok()?)))
            .ok_or_else(|| format!("{port:?} is no port"))?;
        let scan = match protocol {
            "tcp" => "-sT",
            "udp" => "-sU",
            other => return Err(format!("{other:?} is no protocol")),
        };
        let printed = run(&[
            "ip",
            "netns",
            "exec",
            namespace,
            "nmap",
            "-n",
            "-Pn",
            scan,
            "-p",
            &number.to_string(),
            "--max-retries",
            "2",
            "--host-timeout",
            "20s",
            "-oG",
            "-",
            &address.to_string(),
        ])?;
        open_in(&printed, number, protocol)
    }

    /// The answer to one claim, if it is one of the prober's.
    fn answer(&self, claim: &Claim) -> Option<Answer> {
        self.answered(claim, false)
    }

    /// The answer to one claim, if it is one of the prober's -- asked
    /// `afresh` where it would otherwise be answered from what the prober
    /// learnt standing on the wires: whether the machine hands it an
    /// address, which a machine broken since may no longer do.
    fn answered(&self, claim: &Claim, afresh: bool) -> Option<Answer> {
        let fields: Vec<&str> = claim.fields.iter().map(String::as_str).collect();
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        Some(match (claim.kind.as_str(), &fields[..]) {
            (kind @ ("port-open" | "port-closed"), [network, port, on]) => {
                self.approached((network, on), port, kind == "port-open", afresh)
            }
            // An echo to the machine's own address on the network it is sent
            // from (Q-255).
            (kind @ ("echo-answered" | "echo-unanswered"), [network]) => {
                self.approached((network, network), ECHO, kind == "echo-answered", afresh)
            }
            // A route, as anybody on the network or as a client of a group:
            // on a port it lets through, or the echo port.
            ("routes", [from, to, member @ ..]) if member.len() != 1 => {
                let member = member.first().copied();
                let crossed = self
                    .narrowed
                    .get(&(
                        (*from).to_owned(),
                        (*to).to_owned(),
                        member.map(str::to_owned),
                    ))
                    .map_or(CROSSING, String::as_str);
                self.crossing(from, to, crossed, true, member)
            }
            // Nothing crosses at all -- tried on the echo port, which no
            // route open to some ports carries -- or not on this port, from
            // a host that is in none of the groups it is narrowed to.
            ("no-route", [from, to]) => self.crossing(from, to, CROSSING, false, None),
            ("ssh-audited", [network, on]) => match self.approach(network, on) {
                Ok((from, address)) => audited(&from.namespace, address),
                Err(why) => unasked(why),
            },
            (kind @ ("joined" | "joined-out"), [network, name]) => {
                self.as_device(network, name, kind == "joined-out")
            }
            ("logs-in", [network, account]) => self.as_the_operator(network, account),
            ("kept", [domain]) => match &self.provided {
                Ok((directory, target)) => kept(directory, domain, *target),
                Err(why) => unasked(why.clone()),
            },
            ("tls-audited", [network, name, on, port, how @ ("bare" | "postgresql")]) => {
                self.as_an_auditor((network, on), name, port, how)
            }
            ("postgres-connects", [network, name, on, port, role, database]) => {
                self.as_a_client_of_postgres((network, on), name, port, (role, database))
            }
            ("postgres-refused", [network, name, on, port, role, database]) => {
                match self.approach(network, on) {
                    Ok((from, address)) => {
                        postgres_refused(&from.namespace, (address, port), name, (role, database))
                    }
                    Err(why) => Answer::Failed(format!("not asked: {why}")),
                }
            }
            // A neighbour, asked for on the wire: answered by the machine,
            // or by nobody that is the machine.
            (kind @ ("answers-for" | "answers-not-for"), [network, address]) => {
                match self.approach(network, network) {
                    Ok((side, own)) => {
                        answering(&side.namespace, own, address, kind == "answers-for")
                    }
                    Err(why) => unasked(why),
                }
            }
            ("no-route" | "forwards-port", [from, to, written]) => {
                self.crossing(from, to, written, claim.kind == "forwards-port", None)
            }
            ("forwards-port", [from, to, written, member, _]) => {
                self.crossing(from, to, written, true, Some(member))
            }
            _ => return self.tested(&claim.kind, &fields),
        })
    }

    /// The answer to one of the kinds only the operator's tests ask
    /// (Q-186), if it is one: an echo, a name, a page, a certificate, the
    /// time and an address -- each, but the echo, turned round by its
    /// kind's other name.
    fn tested(&self, kind: &str, fields: &[&str]) -> Option<Answer> {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let (asked, should) = match kind.strip_suffix("-not") {
            Some(asked) => (asked, false),
            None => (kind, true),
        };
        Some(match (asked, fields) {
            // An echo, which crosses by a rule of its own.
            (kind @ ("echoed" | "not-echoed"), [from, to]) => {
                self.crossing(from, to, ECHO, kind == "echoed", None)
            }
            ("resolves", [network, on, name, address, how @ ("dnssec" | "plain")]) => {
                match self.approach(network, on) {
                    Ok((from, resolver)) => resolved(
                        (&from.namespace, network),
                        resolver,
                        name,
                        (
                            Some(*address).filter(|address| *address != "-"),
                            *how == "dnssec",
                        ),
                        should,
                    ),
                    Err(why) => unasked(why),
                }
            }
            ("http", [network, on, url, status, seconds, contains @ ..]) if contains.len() <= 1 => {
                let asked = (*status, *seconds, contains.first().copied());
                self.browsed((network, on), url, asked, should)
            }
            ("tls", [network, on, name, port]) => self.certified((network, on), name, port, should),
            (kind @ ("clocked" | "not-clocked"), [network, on]) => {
                self.timed(network, on, kind == "clocked")
            }
            (kind @ ("leased" | "not-leased"), [network, within]) => {
                self.handed(network, within, kind == "leased")
            }
            ("apart", [network]) => self.apart(network),
            ("exposed", [network, on, ports]) => self.scanned((network, on), ports, should),
            ("encrypted", [network, on, port]) => self.spoken((network, on), port, should),
            ("latency", [network, on, port, within]) => {
                self.waited((network, on), port, within, should)
            }
            ("audited", [network, on, target]) => self.audited_by((network, on), target, should),
            _ => return None,
        })
    }

    /// Whether `port` answers at the machine's address on `on`, asked from
    /// `network`, and whether it should -- asked `afresh` where DHCP's
    /// would otherwise be answered from the lease the prober took.
    fn approached(
        &self,
        (network, on): (&str, &str),
        port: &str,
        should: bool,
        afresh: bool,
    ) -> Answer {
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return Answer::Failed(format!("not asked: {why}")),
        };
        // DHCP is asked as a client asks: whether the machine handed the
        // prober an address on the network it runs.
        let reached = if port == "udp/67" && network == on {
            Ok(self
                .leased
                .get(network)
                .copied()
                .filter(|_| !afresh)
                .unwrap_or_else(|| offered(&from.namespace)))
        } else {
            Self::reachable(&from.namespace, address, port)
        };
        match reached {
            Ok(reached) if reached == should => Answer::Ok,
            Ok(reached) => Answer::Failed(format!(
                "{port} at {address} {} from {network}",
                if reached {
                    "answers"
                } else {
                    "does not answer"
                }
            )),
            Err(why) => Answer::Failed(why),
        }
    }

    /// The page `url`, asked from `network` as a browser there asks it --
    /// its host at the machine's address on `on`, given `seconds` --
    /// answered with `status` and holding `contains`, or, where not
    /// `should`, answered otherwise. One that is not answered at all is
    /// neither: a page that is to be answered otherwise is a server saying
    /// so.
    fn browsed(
        &self,
        (network, on): (&str, &str),
        url: &str,
        (status, seconds, contains): (&str, &str, Option<&str>),
        should: bool,
    ) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let (Some(page), Ok(status), Ok(seconds)) = (
            crate::page::Page::of(url),
            status.parse::<u16>(),
            seconds.parse::<u32>(),
        ) else {
            return unasked(format!(
                "{url:?}, {status:?} and {seconds:?} are no page, status and time"
            ));
        };
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return unasked(why),
        };
        let roots = match (page.https, self.roots()) {
            (false, _) => None,
            (true, Ok(roots)) => Some(roots),
            (true, Err(why)) => return unasked(why),
        };
        let (resolve, limit) = (
            format!("{}:{}:{address}", page.host, page.port),
            seconds.to_string(),
        );
        let mut argv = vec!["ip", "netns", "exec", &from.namespace];
        argv.extend(curl_asking(&resolve, &limit, roots.as_deref(), url));
        let asked = format!("{url} at {address} from {network}");
        let ran = match output_within(&argv, Duration::from_secs(u64::from(seconds) + 10)) {
            Ok(ran) if ran.worked => ran,
            Ok(ran) => {
                return Answer::Failed(format!(
                    "{asked} is not answered: {}",
                    ran.said
                        .lines()
                        .find(|line| line.starts_with("curl:"))
                        .unwrap_or("curl failed")
                ));
            }
            Err(why) => return Answer::Failed(why),
        };
        let Some((body, code)) = page_said(&ran.printed) else {
            return Answer::Failed(format!("{asked}: curl said no status"));
        };
        let holds = contains.is_none_or(|text| body.contains(text));
        let held = |text: Option<&str>| {
            text.map_or_else(String::new, |text| format!(", holding {text:?}"))
        };
        match (should, code == status && holds) {
            (true, true) | (false, false) => Answer::Ok,
            (true, false) if code == status => Answer::Failed(format!(
                "{asked} is answered with {code}, and not{}",
                held(contains)
            )),
            (true, false) => {
                Answer::Failed(format!("{asked} is answered with {code}, not {status}"))
            }
            (false, true) => {
                Answer::Failed(format!("{asked} is answered with {code}{}", held(contains)))
            }
        }
    }

    /// The certificate of `name` on `port` at the machine's address on
    /// `on`, asked from `network` as a client asks: trusted by the world's
    /// root or the instance's, for the name -- or, where not `should`,
    /// served and trusted by neither. One not served at all is neither.
    fn certified(
        &self,
        (network, on): (&str, &str),
        name: &str,
        port: &str,
        should: bool,
    ) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return unasked(why),
        };
        let roots = match self.roots() {
            Ok(roots) => roots,
            Err(why) => return unasked(why),
        };
        let connect = format!("{address}:{port}");
        let mut argv = vec!["ip", "netns", "exec", &from.namespace];
        argv.extend(s_client_asking(&connect, name, &roots));
        let asked = format!("{name} on {connect} from {network}");
        match output_within(&argv, PATIENCE) {
            Ok(ran) => certificate_answer(should, &ran.said, &asked),
            Err(why) => Answer::Failed(why),
        }
    }

    /// Whether the machine's clock, at its address on `on`, answers a time
    /// request sent from `network` -- this daemon asking it, in the
    /// network's namespace -- and whether it should.
    fn timed(&self, network: &str, on: &str, should: bool) -> Answer {
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return Answer::Failed(format!("not asked: {why}")),
        };
        let program = match itself() {
            Ok(program) => program,
            Err(why) => return Answer::Failed(why),
        };
        let at = address.to_string();
        let argv = [
            "ip",
            "netns",
            "exec",
            &from.namespace,
            &program,
            "ask-time",
            &at,
        ];
        match output_within(&argv, PATIENCE) {
            Ok(ran) if ran.worked == should => Answer::Ok,
            Ok(ran) if should => Answer::Failed(ran.said.trim().to_owned()),
            Ok(_) => Answer::Failed(format!(
                "the clock at {address} answers a time request from {network}"
            )),
            Err(why) => Answer::Failed(why),
        }
    }

    /// Whether a client on `network` is handed an address there within
    /// `within` -- `any`, a range or a network -- asked as a client asks,
    /// and whether it should be.
    /// Whether the machine under test and another device of its class on
    /// `network` are answered there as two: the router's name for each
    /// address asked of it, and neither none nor the same.
    fn apart(&self, network: &str) -> Answer {
        let Some(side) = self.side(network) else {
            return Answer::Failed(format!("not asked: no wire is on {network}"));
        };
        let (Some(target), Some(other)) = (self.targets.get(network), self.others.get(network))
        else {
            return Answer::Failed(format!(
                "not asked: the two devices were not both found on {network}"
            ));
        };
        let Some(router) = run(&[
            "ip",
            "-n",
            &side.namespace,
            "-4",
            "route",
            "show",
            "default",
        ])
        .ok()
        .and_then(|default| {
            default
                .split_whitespace()
                .skip_while(|word| *word != "via")
                .nth(1)
                .map(str::to_owned)
        }) else {
            return Answer::Failed(format!("not asked: no router on {network}"));
        };
        let named = |address: &Ipv4Addr| {
            output_within(
                &[
                    "ip",
                    "netns",
                    "exec",
                    &side.namespace,
                    "busybox",
                    "nslookup",
                    &address.to_string(),
                    &router,
                ],
                Duration::from_secs(10),
            )
            .ok()
            .and_then(|ran| reversed(&ran.printed))
        };
        match (named(target), named(other)) {
            (Some(one), Some(another)) if one != another => Answer::Ok,
            (Some(one), Some(_)) => Answer::Failed(format!(
                "{router} answers both devices, {target} and {other}, as {one}"
            )),
            (one, another) => Answer::Failed(format!(
                "{router} answers {target} as {} and {other} as {}: a name is one lease's, and \
                 the device that asked for it last took it",
                one.as_deref().unwrap_or("nothing"),
                another.as_deref().unwrap_or("nothing")
            )),
        }
    }

    fn handed(&self, network: &str, within: &str, should: bool) -> Answer {
        let Some(side) = self.side(network) else {
            return Answer::Failed(format!("not asked: no wire is on {network}"));
        };
        if let Stand::Not(why) = &side.stand {
            return Answer::Failed(format!("not asked: {network}: {why}"));
        }
        let Some(inside) = range_of(within) else {
            return Answer::Failed(format!("not asked: {within:?} is no range"));
        };
        let script = Path::new(RUN).join("handed.sh");
        let written = std::fs::write(&script, HANDED_TO).and_then(|()| {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
        });
        if let Err(error) = written {
            return Answer::Failed(format!("writing {}: {error}", script.display()));
        }
        let script = script.display().to_string();
        let argv = [
            "ip",
            "netns",
            "exec",
            &side.namespace,
            "busybox",
            "udhcpc",
            "-i",
            "wire",
            "-n",
            "-q",
            "-f",
            "-t",
            "3",
            "-T",
            "2",
            "-s",
            &script,
        ];
        let handed: Option<Ipv4Addr> =
            output_within(&argv, Duration::from_secs(20))
                .ok()
                .and_then(|ran| {
                    ran.printed
                        .lines()
                        .find_map(|line| line.strip_prefix("handed ")?.trim().parse().ok())
                });
        match (handed, should) {
            (Some(address), true) if inside(address) => Answer::Ok,
            (Some(address), false) if !inside(address) => Answer::Ok,
            (None, false) => Answer::Ok,
            (Some(address), _) => Answer::Failed(format!(
                "{network} hands a client {address}, {} {within}",
                if inside(address) {
                    "within"
                } else {
                    "not within"
                }
            )),
            (None, true) => {
                Answer::Failed(format!("nothing hands a client an address on {network}"))
            }
        }
    }

    /// Whether the ports that answer at the machine's address on `on`, asked
    /// from `network` -- every TCP port, and the UDP ones a scanner can tell
    /// -- are `ports` and no others, or, where not `should`, none of them.
    fn scanned(&self, (network, on): (&str, &str), ports: &str, should: bool) -> Answer {
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return Answer::Failed(format!("not asked: {why}")),
        };
        let listed: Vec<&str> = ports.split(',').filter(|port| *port != "-").collect();
        let mut udp: Vec<u16> = listed
            .iter()
            .filter_map(|port| port.strip_prefix("udp/")?.parse().ok())
            .chain(UDP_SCANNED)
            .collect();
        udp.sort_unstable();
        udp.dedup();
        let udp: Vec<String> = udp.iter().map(ToString::to_string).collect();
        let spec = format!("T:1-65535,U:{}", udp.join(","));
        let target = address.to_string();
        let mut argv = vec!["ip", "netns", "exec", &from.namespace];
        argv.extend(nmap_scanning(&["-sT", "-sU"], &spec, &target));
        let printed = match output_within(&argv, SCANNING) {
            Ok(ran) if ran.worked => ran.printed,
            Ok(ran) => return Answer::Failed(format!("nmap failed: {}", ran.said.trim())),
            Err(why) => return Answer::Failed(why),
        };
        let open = open_ports(&printed);
        let asked = format!("at {address} from {network}");
        if should {
            let mut wanted: Vec<String> = listed.iter().map(|port| (*port).to_owned()).collect();
            wanted.sort();
            if open == wanted {
                Answer::Ok
            } else {
                Answer::Failed(format!(
                    "{} answer {asked}, where {} are to",
                    said_of(&open),
                    said_of(&wanted)
                ))
            }
        } else {
            let answering: Vec<String> = listed
                .iter()
                .filter(|port| open.iter().any(|open| open == *port))
                .map(|port| (*port).to_owned())
                .collect();
            if answering.is_empty() {
                Answer::Ok
            } else {
                Answer::Failed(format!("{} answer {asked}", answering.join(", ")))
            }
        }
    }

    /// Whether the TCP port `port` at the machine's address on `on`, asked
    /// from `network`, speaks TLS -- whatever its certificate -- or, where
    /// not `should`, answers in the clear. One that does not answer at all
    /// is neither.
    fn spoken(&self, (network, on): (&str, &str), port: &str, should: bool) -> Answer {
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return Answer::Failed(format!("not asked: {why}")),
        };
        let Some(number) = port.strip_prefix("tcp/") else {
            return Answer::Failed(format!("not asked: {port:?} is no TCP port"));
        };
        let connect = format!("{address}:{number}");
        let mut argv = vec!["ip", "netns", "exec", &from.namespace];
        argv.extend(s_client_speaking(&connect));
        let ran = match output_within(&argv, PATIENCE) {
            Ok(ran) => ran,
            Err(why) => return Answer::Failed(why),
        };
        let asked = format!("{port} at {address} from {network}");
        // What OpenSSL's client said last, for whoever reads a failure: the
        // line that tells a plaintext reply from a closed connection.
        let heard = ran
            .said
            .lines()
            .map(str::trim)
            .rfind(|line| !line.is_empty())
            .unwrap_or("nothing")
            .chars()
            .take(160)
            .collect::<String>();
        match (should, spoke(ran.worked, &ran.said)) {
            (true, Spoke::Tls) | (false, Spoke::Clear) => Answer::Ok,
            (_, Spoke::Nothing) => Answer::Failed(format!("{asked} does not answer")),
            (_, Spoke::Closed) => Answer::Failed(format!(
                "{asked} closes or resets the connection before any handshake, with no alert: \
                 what it speaks is not seen (OpenSSL: {heard})"
            )),
            (true, Spoke::Clear) => {
                Answer::Failed(format!("{asked} answers in the clear (OpenSSL: {heard})"))
            }
            (false, Spoke::Tls) => Answer::Failed(format!("{asked} speaks TLS")),
        }
    }

    /// Whether a connection to `port` at the machine's address on `on`,
    /// made from `network`, is made `within` milliseconds -- the middle of
    /// five -- and whether it should be (Q-256): timed as this daemon again
    /// inside the namespace. One that is not made at all is neither.
    fn waited(
        &self,
        (network, on): (&str, &str),
        port: &str,
        within: &str,
        should: bool,
    ) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return unasked(why),
        };
        let (Some(number), Ok(within)) = (port.strip_prefix("tcp/"), within.parse::<u64>()) else {
            return unasked(format!("{port} within {within}ms is no TCP port and time"));
        };
        let program = match itself() {
            Ok(program) => program,
            Err(why) => return Answer::Failed(why),
        };
        let at = address.to_string();
        let argv = [
            "ip",
            "netns",
            "exec",
            &from.namespace,
            &program,
            "time-connections",
            &at,
            number,
        ];
        let ran = match output_within(&argv, PATIENCE) {
            Ok(ran) if ran.worked => ran,
            Ok(ran) => return Answer::Failed(ran.said.trim().to_owned()),
            Err(why) => return Answer::Failed(why),
        };
        let Ok(micros) = ran.said.trim().parse::<u64>() else {
            return Answer::Failed(format!("no time was said: {:?}", ran.said.trim()));
        };
        let asked = format!(
            "{port} at {address} from {network} answers in {}.{:03} ms",
            micros / 1000,
            micros % 1000
        );
        match (should, micros <= within * 1000) {
            (true, true) | (false, false) => Answer::Ok,
            (true, false) => Answer::Failed(format!("{asked}, over {within} ms")),
            (false, true) => Answer::Failed(format!("{asked}, within {within} ms")),
        }
    }

    /// Whether an auditor run from `network` against the machine's address
    /// on `on` -- `ssh-audit` for `ssh`, the TLS checker for a site by its
    /// name, on 443, trusting the roots the prober has (Q-249) -- finds
    /// nothing weak, or, where not `should`, finds something. One that could
    /// not audit is neither.
    fn audited_by(&self, (network, on): (&str, &str), target: &str, should: bool) -> Answer {
        let (from, address) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return Answer::Failed(format!("not asked: {why}")),
        };
        let found = match (target, tls_target(target)) {
            ("ssh", _) => ssh_found(&from.namespace, address),
            (_, Some((name, port, how))) => tls_found(
                &from.namespace,
                (address, port),
                name,
                self.roots().ok().as_deref().map(Path::new),
                how,
            )
            .map(|counted| (!counted.is_empty()).then(|| counted.join("; "))),
            (_, None) => Err(format!("not asked: {target:?} is no TLS server's name")),
        };
        audit_answer(
            should,
            found,
            &format!("{target} at {address} from {network}"),
        )
    }

    /// The roots a page over TLS is trusted by, in one file: the instance's,
    /// where the prober has it.
    fn roots(&self) -> Result<String, String> {
        let root = self
            .instance_root()
            .map_err(|why| format!("the prober has no root to trust a page over TLS by: {why}"))?;
        let bundle = std::fs::read_to_string(root)
            .map_err(|error| format!("reading {}: {error}", root.display()))?;
        let file = Path::new(RUN).join("page-roots.pem");
        std::fs::write(&file, bundle)
            .map_err(|error| format!("writing {}: {error}", file.display()))?;
        Ok(file.display().to_string())
    }

    /// The TLS server for `name` on `port` at the machine's address on `on`,
    /// audited from `network` by the instance's root, met as `how` says: its
    /// protocol named where it is `postgresql`. Without the root it is
    /// audited all the same, but for its chain.
    fn as_an_auditor(
        &self,
        (network, on): (&str, &str),
        name: &str,
        port: &str,
        how: &str,
    ) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let Ok(port) = port.parse::<u16>() else {
            return unasked(format!("{port:?} is no port"));
        };
        match self.approach(network, on) {
            Ok((from, address)) => tls_audited(
                &from.namespace,
                (address, port),
                name,
                self.instance_root().ok(),
                how,
            ),
            Err(why) => unasked(why),
        }
    }

    /// Whether the client `role` reaches `database` of the machine's
    /// PostgreSQL on `port` at its address on `on`, from `network`, with the
    /// certificate the test issued it, checking the server's for `name`
    /// against the instance's root (Q-264).
    fn as_a_client_of_postgres(
        &self,
        (network, on): (&str, &str),
        name: &str,
        port: &str,
        (role, database): (&str, &str),
    ) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let Some((certificate, key)) = self.clients.get(role) else {
            return unasked(format!(
                "the test was handed no certificate of the client {role}: `atomos test` issues \
                 one from its copy of the vault"
            ));
        };
        match (self.approach(network, on), self.instance_root()) {
            (Ok((from, address)), Ok(root)) => postgres_connects(
                &from.namespace,
                (address, port),
                name,
                (role, database),
                (root, certificate, key),
            ),
            (Err(why), _) | (Ok(_), Err(why)) => unasked(why),
        }
    }

    /// Whether `account` logs in from `network`, with the key the build made
    /// it, as the operator does.
    fn as_the_operator(&self, network: &str, account: &str) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        match (self.approach(network, network), self.logins.get(account)) {
            (Ok((from, address)), Some(key)) => logged_in(&from.namespace, address, account, key),
            (Err(why), _) => unasked(why),
            (_, None) => unasked(format!(
                "the test was handed no key of {account}'s: `atomos test` hands the one the build \
                 kept in the keys directory, ssh-{account}, and an image's with --keys"
            )),
        }
    }

    /// The device `name` of `network`, as the prober stands where it does:
    /// its handshake with the machine made, or, `out`, the world reached
    /// through its tunnel.
    fn as_device(&self, network: &str, name: &str, out: bool) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        match self.stood_as(network, name) {
            Ok(joined) if !out => handshaken(joined),
            Ok(joined) => match self.world() {
                Some(world) => match Self::reachable(&joined.namespace, world, CROSSING) {
                    Ok(true) => Answer::Ok,
                    Ok(false) => Answer::Failed(format!(
                        "{CROSSING} at {world}, the world's, does not answer through the tunnel"
                    )),
                    Err(why) => Answer::Failed(why),
                },
                None => unasked("the prober is not the world beyond the machine".to_owned()),
            },
            Err(why) => unasked(why),
        }
    }

    /// Whether a connection from `from` -- as the client of a group at
    /// `member`, where one is named -- to the prober's own address on `to`, at
    /// `port`, gets through the machine, and whether it should.
    fn crossing(
        &self,
        from: &str,
        to: &str,
        port: &str,
        should: bool,
        member: Option<&str>,
    ) -> Answer {
        let (Some(source), Some(own)) = (self.side(from), self.own.get(to)) else {
            return Answer::Failed(format!(
                "not asked: the prober stands on {from} and {to} not both"
            ));
        };
        let (namespace, sender) = match member {
            None => (source.namespace.as_str(), from.to_owned()),
            Some(member) => match self.members.get(member) {
                Some(namespace) => (namespace.as_str(), format!("{member} on {from}")),
                None => {
                    return Answer::Failed(format!(
                        "not asked: the prober could not stand for {member} on {from}"
                    ));
                }
            },
        };
        let sent = if port == ECHO {
            format!("an echo from {sender} to {own} on {to}")
        } else {
            format!("a connection from {sender} to {own} on {to}, port {port},")
        };
        match Self::reachable(namespace, *own, port) {
            Ok(crossed) if crossed == should => Answer::Ok,
            Ok(crossed) => Answer::Failed(format!(
                "{sent} {}",
                if crossed {
                    "got through"
                } else {
                    "did not get through"
                }
            )),
            Err(why) => Answer::Failed(why),
        }
    }
}

/// Whether the machine, at `own` on the wire in `namespace`, answers there
/// for `address` -- with the hardware address it answers for its own, as a
/// host on the wire would be told -- and whether it should.
fn answering(namespace: &str, own: Ipv4Addr, address: &str, should: bool) -> Answer {
    let machine = match neighbour(namespace, &own.to_string()) {
        Ok(Some(machine)) => machine,
        Ok(None) => {
            return Answer::Failed(format!(
                "nothing answers for the machine's own address {own}"
            ));
        }
        Err(why) => return Answer::Failed(why),
    };
    match neighbour(namespace, address) {
        Ok(Some(answered)) if answered == machine => {
            if should {
                Answer::Ok
            } else {
                Answer::Failed(format!("the machine answers for {address}, as {machine}"))
            }
        }
        Ok(answered) if should => Answer::Failed(match answered {
            Some(other) => {
                format!("{address} is answered by {other}, and the machine is {machine}")
            }
            None => format!("nothing answers for {address}"),
        }),
        Ok(_) => Answer::Ok,
        Err(why) => Answer::Failed(why),
    }
}

/// The hardware address that answers for `address` on the wire in
/// `namespace`, asked as a host there asks for a neighbour -- `arping`, the
/// first reply -- or None when nothing does. Patient enough for an answer the
/// kernel delays, as it delays one it gives for a neighbour (`proxy_delay`).
fn neighbour(namespace: &str, address: &str) -> Result<Option<String>, String> {
    let ran = output_within(
        &[
            "ip", "netns", "exec", namespace, "busybox", "arping", "-f", "-c", "3", "-w", "5",
            "-I", "wire", address,
        ],
        Duration::from_secs(20),
    )?;
    Ok(replied(&ran.printed))
}

/// The hardware address in the first reply `arping` printed: `Unicast reply
/// from 192.168.10.30 [52:54:0:0:30:2] 0.512ms`.
fn replied(printed: &str) -> Option<String> {
    printed.lines().find_map(|line| {
        let (_, after) = line.split_once(" reply from ")?;
        let (_, bracketed) = after.split_once('[')?;
        let (hardware, _) = bracketed.split_once(']')?;
        Some(hardware.to_ascii_lowercase())
    })
}

/// A port as a claim writes it -- `tcp/443`, `udp/5060` -- as its protocol
/// and its number.
fn port(written: &str) -> Option<(&str, u16)> {
    let (protocol, number) = written.split_once('/')?;
    if !matches!(protocol, "tcp" | "udp") {
        return None;
    }
    Some((protocol, number.parse().ok()?))
}

/// The keys the accounts log in with, as the test hands them -- an account
/// and its private half a line, escaped -- each written where only root
/// reads it, as `ssh` takes no key others can: by the account's name.
fn keys(handed: &str) -> Result<BTreeMap<String, PathBuf>, String> {
    let mut out = BTreeMap::new();
    if handed.trim().is_empty() {
        return Ok(out);
    }
    let directory = Path::new(RUN).join("logins");
    std::fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
    run(&["chmod", "0700", &directory.to_string_lossy()])?;
    for line in handed.lines().filter(|line| !line.is_empty()) {
        let Some((account, key)) = line.split_once('\t') else {
            return Err(format!("logins: {line:?} is no account and key"));
        };
        let file = directory.join(account);
        std::fs::write(&file, unescape(key)).map_err(|error| error.to_string())?;
        run(&["chmod", "0600", &file.to_string_lossy()])?;
        out.insert(account.to_owned(), file);
    }
    Ok(out)
}

/// The certificates the clients of the machine's PostgreSQL connect with,
/// as the test hands them -- a client, its certificate and its key a line,
/// escaped -- each written where only root reads it: by the client's name.
fn certificates(handed: &str) -> Result<BTreeMap<String, (PathBuf, PathBuf)>, String> {
    let mut out = BTreeMap::new();
    if handed.trim().is_empty() {
        return Ok(out);
    }
    let directory = Path::new(RUN).join("postgres");
    std::fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
    run(&["chmod", "0700", &directory.to_string_lossy()])?;
    for line in handed.lines().filter(|line| !line.is_empty()) {
        let [role, certificate, key] = line.split('\t').collect::<Vec<_>>()[..] else {
            return Err(format!(
                "postgres: {line:?} is no client, certificate and key"
            ));
        };
        let (at, keyed) = (
            directory.join(format!("{role}.crt")),
            directory.join(format!("{role}.key")),
        );
        std::fs::write(&at, unescape(certificate)).map_err(|error| error.to_string())?;
        std::fs::write(&keyed, unescape(key)).map_err(|error| error.to_string())?;
        run(&["chmod", "0600", &keyed.to_string_lossy()])?;
        out.insert(role.to_owned(), (at, keyed));
    }
    Ok(out)
}

/// How many connections a time is the middle of (Q-256): an odd number,
/// so that one is.
const TIMED: usize = 5;

/// How long one connection may take before it is none: past anything a
/// bound of a test's is.
const CONNECTED_WITHIN: Duration = Duration::from_secs(2);

/// `time-connections <address> <port>`: how long a TCP connection to the
/// address takes, in microseconds, the middle of [`TIMED`] -- said on a line
/// of its own -- or, where one is not made, why.
pub(crate) fn time_connections(arguments: &[String]) -> std::process::ExitCode {
    let [address, port] = arguments else {
        eprintln!("time-connections: <address> <port>");
        return std::process::ExitCode::FAILURE;
    };
    let (Ok(address), Ok(port)) = (address.parse::<Ipv4Addr>(), port.parse::<u16>()) else {
        eprintln!("time-connections: {address}:{port} is no address and port");
        return std::process::ExitCode::FAILURE;
    };
    match middle_of(std::net::SocketAddrV4::new(address, port)) {
        Ok(micros) => {
            println!("{micros}");
            std::process::ExitCode::SUCCESS
        }
        Err(why) => {
            println!("{why}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// The middle of [`TIMED`] connections to `at`, in microseconds -- each
/// closed before the next -- or why one was not made.
fn middle_of(at: std::net::SocketAddrV4) -> Result<u128, String> {
    let mut times = Vec::with_capacity(TIMED);
    for _ in 0..TIMED {
        let started = std::time::Instant::now();
        let connected = std::net::TcpStream::connect_timeout(&at.into(), CONNECTED_WITHIN)
            .map_err(|error| format!("no connection is made to {at}: {error}"))?;
        times.push(started.elapsed().as_micros());
        drop(connected);
    }
    times.sort_unstable();
    Ok(times[TIMED / 2])
}

/// Whether `account` logs in to the SSH server at `address` with the key in
/// `key`, from inside `namespace`, as the operator does: the server is asked
/// who it let in, and says the account. Its host key is not asked about:
/// that is what the machine's own claims ask of it.
fn logged_in(namespace: &str, address: Ipv4Addr, account: &str, key: &Path) -> Answer {
    let at = format!("{account}@{address}");
    let argv = [
        "ip",
        "netns",
        "exec",
        namespace,
        "ssh",
        "-n",
        "-i",
        &key.to_string_lossy(),
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "LogLevel=ERROR",
        &at,
        "id",
        "-un",
    ];
    match output_within(&argv, PATIENCE) {
        Ok(ran) if ran.worked && ran.printed.trim() == account => Answer::Ok,
        Ok(ran) => Answer::Failed(format!(
            "{account} did not log in at {address} with the key the build made: {}",
            ran.said.trim()
        )),
        Err(why) => Answer::Failed(why),
    }
}

/// How many new SSH connections the machine's firewall lets one client start
/// a minute, and how many at once: the firewall module's `SSH_PER_MINUTE` and
/// `SSH_BURST`, which its rule says as `30/minute burst 5 packets`. The prober
/// may not depend on the firewall module (CONTRIBUTING §5), so atomos-cli's
/// `ssh_limit` test holds these two to that module's.
const SSH_PER_MINUTE: u32 = 30;
const SSH_BURST: u32 = 5;

/// How long a client waits after an audit before it asks port 22 again: until
/// its bucket is full again, and two seconds more. A client's own claims are
/// asked one after another, but they all draw on its one bucket -- an audit,
/// which opens four connections, and the claim after it were six within two
/// seconds from one address, and the sixth was dropped, read as a port that
/// does not answer (QA, 2026-12-09).
const AUDIT_REFILL: Duration =
    Duration::from_secs((SSH_BURST * 60).div_ceil(SSH_PER_MINUTE) as u64 + 2);

/// What `ssh-audit` makes of the SSH server at `address`, asked from inside
/// `namespace` as a client meets it: held when it fails and warns about
/// nothing, which it says by its exit status. It then waits out
/// [`AUDIT_REFILL`], so that the client's next claim on port 22 finds the
/// connections the audit took given back.
fn audited(namespace: &str, address: Ipv4Addr) -> Answer {
    let target = address.to_string();
    let argv = [
        "ip",
        "netns",
        "exec",
        namespace,
        "ssh-audit",
        "--no-colors",
        "--batch",
        "--timeout=20",
        "--port=22",
        &target,
    ];
    match after_a_pause(output_within(&argv, PATIENCE), AUDIT_REFILL) {
        Ok(ran) if ran.worked => Answer::Ok,
        Ok(ran) => Answer::Failed(findings(&ran.said)),
        Err(why) => Answer::Failed(why),
    }
}

/// `value`, once `pause` has passed: what a probe that must not be followed
/// at once hands on.
fn after_a_pause<T>(value: T, pause: Duration) -> T {
    std::thread::sleep(pause);
    value
}

/// What `ssh-audit` finds of the SSH server at `address`, asked from inside
/// `namespace`: nothing, or what it marked -- or, where it marked nothing
/// and did not pass either, why it could not audit.
fn ssh_found(namespace: &str, address: Ipv4Addr) -> Result<Option<String>, String> {
    match audited(namespace, address) {
        Answer::Ok => Ok(None),
        Answer::Failed(found) if found.contains("[fail]") || found.contains("[warn]") => {
            Ok(Some(found))
        }
        Answer::Failed(why) => Err(why),
        other => Err(format!("ssh-audit: {}", other.detail())),
    }
}

/// The `index`th device's tunnel: its interface made in the namespace
/// `public`, where the machine is reached at `at`, as its file says, and moved
/// into a namespace of the device's own, with its address and its routes --
/// the namespace and the interface, by name.
fn tunnelled(
    public: &str,
    at: Ipv4Addr,
    index: usize,
    device: &Device,
) -> Result<(String, String), String> {
    let namespace = format!("device{index}");
    let interface = format!("join{index}");
    let key = Path::new(RUN).join(format!("{namespace}.key"));
    std::fs::write(&key, format!("{}\n", device.private))
        .map_err(|error| format!("{}: {error}", key.display()))?;
    run(&["chmod", "0600", &key.to_string_lossy()])?;
    run(&["ip", "netns", "add", &namespace])?;
    run(&["ip", "-n", &namespace, "link", "set", "lo", "up"])?;
    run(&[
        "ip",
        "-n",
        public,
        "link",
        "add",
        &interface,
        "type",
        "wireguard",
    ])?;
    run(&[
        "ip",
        "netns",
        "exec",
        public,
        "wg",
        "set",
        &interface,
        "private-key",
        &key.to_string_lossy(),
        "peer",
        &device.server,
        "endpoint",
        &format!("{at}:{}", device.port),
        // Everything, rather than what the file sends: the prober stands for
        // the network, and what reaches the machine is the machine's to let
        // through or not -- the file's own list is held to WireGuard's tools
        // where the build writes it.
        "allowed-ips",
        "0.0.0.0/0",
        "persistent-keepalive",
        "25",
    ])?;
    run(&[
        "ip", "-n", public, "link", "set", &interface, "netns", &namespace,
    ])?;
    let own = format!("{}/32", device.own);
    run(&[
        "ip", "-n", &namespace, "addr", "add", &own, "dev", &interface,
    ])?;
    run(&["ip", "-n", &namespace, "link", "set", &interface, "up"])?;
    for through in &device.allowed {
        let to = if through == "0.0.0.0/0" {
            "default"
        } else {
            through.as_str()
        };
        run(&[
            "ip", "-n", &namespace, "route", "add", to, "dev", &interface,
        ])?;
    }
    Ok((namespace, interface))
}

/// Whether the provider in `directory` holds `domain` at `target`, the
/// machine's address as the world sees it, and at nothing else: asked again
/// for a while, as a program that just started is still learning its address
/// and keeping it.
fn kept(directory: &Path, domain: &str, target: Ipv4Addr) -> Answer {
    let terms = std::fs::read_to_string(directory.join(crate::provider::TERMS))
        .map_err(|error| error.to_string())
        .and_then(|text| crate::provider::Terms::read(&text));
    match terms {
        Ok(terms) if terms.domain == domain.trim_end_matches('.').to_ascii_lowercase() => {}
        Ok(terms) => {
            return Answer::Failed(format!(
                "the provider keeps {}, and the claim is of {domain}",
                terms.domain
            ));
        }
        Err(why) => return Answer::Failed(why),
    }
    let started = std::time::Instant::now();
    loop {
        let held = crate::provider::record(directory);
        if held == [target] {
            return Answer::Ok;
        }
        if started.elapsed() >= KEEPING {
            return Answer::Failed(if held.is_empty() {
                format!("the provider was never told where {domain} is; the machine is at {target}")
            } else {
                format!(
                    "the provider holds {domain} at {}, and the machine is at {target}",
                    held.iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            });
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Whether the device's handshake with the machine is made, now: the
/// machine taken off the tunnel's interface and put back, which forgets the
/// handshake there was, something sent through it -- an echo, which the
/// machine's firewall answers no more than any ICMP -- and the time of the
/// last handshake asked of the interface for a few seconds, which is none
/// until the machine took the device's key and the device the machine's.
fn handshaken(joined: &Joined) -> Answer {
    let within = |argv: &[&str]| {
        let mut command = vec!["ip", "netns", "exec", &joined.namespace];
        command.extend_from_slice(argv);
        run(&command)
    };
    let interface = joined.interface.as_str();
    let server = joined.device.server.as_str();
    let again = within(&["wg", "set", interface, "peer", server, "remove"]).and_then(|_| {
        within(&[
            "wg",
            "set",
            interface,
            "peer",
            server,
            "endpoint",
            &joined.endpoint,
            "allowed-ips",
            "0.0.0.0/0",
            "persistent-keepalive",
            "25",
        ])
    });
    if let Err(why) = again {
        return Answer::Failed(why);
    }
    let target = joined.device.target.to_string();
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_secs(10) {
        let _ = within(&["busybox", "ping", "-c", "1", "-W", "1", &target]);
        if within(&["wg", "show", interface, "latest-handshakes"]).is_ok_and(|shown| {
            shown
                .split_whitespace()
                .nth(1)
                .is_some_and(|when| when != "0")
        }) {
            return Answer::Ok;
        }
    }
    Answer::Failed(format!(
        "no handshake is made with the machine, at {target} on the network"
    ))
}

/// How long the TLS checker is given for one server: a handful of
/// handshakes, each given ten seconds a step where the server keeps it
/// waiting -- well under a second where it answers.
const AUDITING: Duration = Duration::from_mins(3);

/// What the TLS checker finds of the server for `name` at `at`, asked from
/// inside `namespace` as a client meets it -- trusting `root`, the
/// instance's, where the prober holds it; met as `how` says, `page`,
/// `bare` or `postgresql` (Q-249, Q-264): held where it found nothing.
fn tls_audited(
    namespace: &str,
    at: (Ipv4Addr, u16),
    name: &str,
    root: Option<&Path>,
    how: &str,
) -> Answer {
    match tls_found(namespace, at, name, root, how) {
        Ok(found) if found.is_empty() => Answer::Ok,
        Ok(found) => Answer::Failed(found.join("; ")),
        Err(why) => Answer::Failed(why),
    }
}

/// What the TLS checker finds of the server for `name` at `at`, run inside
/// `namespace` as this daemon again (`audit-tls`): each finding -- none
/// where it found none -- or why it did not finish.
fn tls_found(
    namespace: &str,
    (address, port): (Ipv4Addr, u16),
    name: &str,
    root: Option<&Path>,
    how: &str,
) -> Result<Vec<String>, String> {
    let program = itself()?;
    let (address, port) = (address.to_string(), port.to_string());
    let root = root.map_or_else(|| "-".to_owned(), |root| root.display().to_string());
    let argv = [
        "ip",
        "netns",
        "exec",
        namespace,
        &program,
        "audit-tls",
        &address,
        &port,
        name,
        &root,
        how,
    ];
    let ran = output_within(&argv, AUDITING)?;
    checked(&ran.said, ran.worked)
}

/// What the TLS checker said, as findings: none where it `worked`, a line
/// each where it did not -- and where it said nothing, or not a finding,
/// why it did not finish.
fn checked(said: &str, worked: bool) -> Result<Vec<String>, String> {
    let lines: Vec<String> = said
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    match lines.first() {
        _ if worked => Ok(Vec::new()),
        None => Err("the TLS checker found something and said nothing".to_owned()),
        Some(line) if line.starts_with("audit-tls: ") => Err(line.clone()),
        Some(_) => Ok(lines),
    }
}

/// Whether the machine's PostgreSQL on `port` at `address`, asked from inside
/// `namespace` over its direct TLS for `name` -- for the database as the
/// role -- by a client that shows no certificate, refuses it (Q-264): asked
/// as this daemon again inside the namespace, with the TLS checker's
/// handshake.
fn postgres_refused(
    namespace: &str,
    (address, port): (Ipv4Addr, &str),
    name: &str,
    (role, database): (&str, &str),
) -> Answer {
    let program = match itself() {
        Ok(program) => program,
        Err(why) => return Answer::Failed(why),
    };
    let at = address.to_string();
    let argv = [
        "ip",
        "netns",
        "exec",
        namespace,
        &program,
        "refused-postgres",
        &at,
        port,
        name,
        role,
        database,
    ];
    match output_within(&argv, PATIENCE) {
        Ok(ran) if ran.worked => Answer::Ok,
        Ok(ran) => Answer::Failed(ran.said.trim().to_owned()),
        Err(why) => Answer::Failed(why),
    }
}

/// Whether the client `role` of the machine's PostgreSQL on `port` at
/// `address`, asked from inside `namespace` over its direct TLS for `name`
/// with its certificate and key, trusting `root`, is let into `database` as
/// itself (Q-264): asked as this daemon again inside the namespace.
fn postgres_connects(
    namespace: &str,
    (address, port): (Ipv4Addr, &str),
    name: &str,
    (role, database): (&str, &str),
    (root, certificate, key): (&Path, &Path, &Path),
) -> Answer {
    let program = match itself() {
        Ok(program) => program,
        Err(why) => return Answer::Failed(why),
    };
    let at = address.to_string();
    let (root, certificate, key) = (
        root.to_string_lossy(),
        certificate.to_string_lossy(),
        key.to_string_lossy(),
    );
    let argv = [
        "ip",
        "netns",
        "exec",
        namespace,
        &program,
        "connects-postgres",
        &at,
        port,
        name,
        role,
        database,
        &root,
        &certificate,
        &key,
    ];
    match output_within(&argv, PATIENCE) {
        Ok(ran) if ran.worked => Answer::Ok,
        Ok(ran) => Answer::Failed(ran.said.trim().to_owned()),
        Err(why) => Answer::Failed(why),
    }
}

/// How OpenSSL's client is asked for a certificate: connected at `connect`,
/// naming `name` as a browser does, held to that name and to `roots`, and
/// failing where it does not hold -- saying, briefly, the handshake it
/// established, which [`certificate_answer`] reads.
fn s_client_asking<'a>(connect: &'a str, name: &'a str, roots: &'a str) -> Vec<&'a str> {
    vec![
        "openssl",
        "s_client",
        "-connect",
        connect,
        "-servername",
        name,
        "-verify_hostname",
        name,
        "-verify_return_error",
        "-CAfile",
        roots,
        "-brief",
    ]
}

/// What a certificate `asked` answers, from whether OpenSSL's client, asked
/// as [`s_client_asking`] asks it, `said`: trusted by
/// the roots for the name -- or, where not `should`, served and refused for
/// one of them, as its verify error says. One not served at all is neither.
///
/// Trusted is a handshake OpenSSL says it established, whatever came after:
/// held to the roots and the name, its client completes no handshake with a
/// certificate they refuse. chrony's key exchange completes TLS 1.3 with a
/// client that offers no `ntske/1` and closes at once, without `close_notify`,
/// and whether the client sees that end of file before it quits on its own
/// is a race it reports by its exit code, as [`spoke`] meets it too -- so
/// the exit code says nothing either way: `-brief` prints the line on every
/// handshake it completes, and a client that exits well without it
/// completed none.
fn certificate_answer(should: bool, said: &str, asked: &str) -> Answer {
    // Read by whole lines, a refusal first: a server's certificate is
    // printed into the same output where it fails to verify (its subject on
    // OpenSSL's `depth=` line), so a subject that says CONNECTION
    // ESTABLISHED must not pass for the line OpenSSL writes itself.
    let refused = said
        .lines()
        .find(|line| line.starts_with("verify error:"))
        .map(str::trim);
    let trusted = refused.is_none() && said.lines().any(|line| line == "CONNECTION ESTABLISHED");
    match (should, trusted, refused) {
        (true, true, _) | (false, false, Some(_)) => Answer::Ok,
        (true, false, Some(why)) => Answer::Failed(format!("{asked}: {why}")),
        (false, true, _) => Answer::Failed(format!(
            "{asked} is served with a certificate the roots trust for the name"
        )),
        (_, false, None) => Answer::Failed(format!(
            "{asked} serves no certificate: {}",
            said.lines()
                .find(|line| line.contains("error") || line.contains("errno"))
                .unwrap_or("openssl's client failed")
                .trim()
        )),
    }
}

/// What an audit found, from what `ssh-audit --batch` said: every line it
/// marks as failed or warned about -- or, where it marked none, as when it
/// could not connect, the last thing it said.
pub(crate) fn findings(said: &str) -> String {
    let mut lines = said.lines().map(str::trim).filter(|line| !line.is_empty());
    let marked: Vec<&str> = lines
        .clone()
        .filter(|line| line.contains("[fail]") || line.contains("[warn]"))
        .collect();
    if marked.is_empty() {
        lines.next_back().map_or_else(
            || "ssh-audit found something and said nothing".to_owned(),
            |last| format!("ssh-audit: {last}"),
        )
    } else {
        marked.join("; ")
    }
}

/// What failed in `answers` asked again by `ask`, every `pause`, until it
/// holds or `until` has passed -- and at least once, whenever `until` is.
/// Each answer is handed to `tell` once, as soon as it is final: what did not
/// fail at once, what holds when asked again, and at the end what still
/// fails, as it last answered.
fn settled<C>(
    answers: &mut [(C, Answer)],
    until: std::time::Instant,
    pause: Duration,
    ask: impl Fn(&C) -> Option<Answer>,
    mut tell: impl FnMut(&C, &Answer),
) {
    let failed = |answer: &Answer| matches!(answer, Answer::Failed(_));
    for (claim, answer) in answers.iter() {
        if !failed(answer) {
            tell(claim, answer);
        }
    }
    let failing = |answers: &[(C, Answer)]| answers.iter().any(|(_, answer)| failed(answer));
    let mut asked_again = false;
    while (!asked_again || std::time::Instant::now() < until) && failing(answers) {
        asked_again = true;
        std::thread::sleep(pause);
        for (claim, answer) in answers.iter_mut() {
            if failed(answer)
                && let Some(again) = ask(claim)
            {
                *answer = again;
                if !failed(answer) {
                    tell(claim, answer);
                }
            }
        }
    }
    for (claim, answer) in answers.iter() {
        if failed(answer) {
            tell(claim, answer);
        }
    }
}

/// Who asks a claim beside the others, if anybody does: a client on a
/// network's wire asking the machine itself -- a port, an echo -- one thing
/// at a time as one client asks; or the scanner, which scans every port of
/// each network one network at a time, as one scan already sends all a
/// machine is sent at once.
///
/// Only what is asked of the machine itself: every limit its firewall puts
/// on what reaches it is a client's own -- an opening's, keyed on the
/// sender's address or card, and an echo's, on its address -- so one client
/// asking beside another is counted as when it asked alone. What crosses it
/// is not: a route's rate is the route's, and a group's the group's
/// together, and a probe dropped by one shared with a probe beside it would
/// be a route that held for the wrong reason. Those, and DHCP, whose client
/// takes the wire's address, are asked by nobody beside.
///
/// That rests on the firewall's guards (`guards` in the firewall module)
/// staying a client's own and an opening's: a limit on all of a sender's new
/// connections to the machine would let the scan from a network drop what
/// that network's client asks beside it -- a closed port held for the wrong
/// reason -- and would have to be met here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Asker<'a> {
    Client(&'a str),
    Scanner,
}

fn asker(claim: &Claim) -> Option<Asker<'_>> {
    match (claim.kind.as_str(), claim.fields.as_slice()) {
        ("exposed", [_, _, _]) => Some(Asker::Scanner),
        ("port-open" | "port-closed", [network, port, on])
            if !(port == "udp/67" && network == on) =>
        {
            Some(Asker::Client(network))
        }
        ("echo-answered" | "echo-unanswered", [network]) => Some(Asker::Client(network)),
        _ => None,
    }
}

/// The prober's answers to `claims`, in their order: what each [`Asker`]
/// asks, asked beside what the others ask -- each one thing at a time, and
/// so held to the rates the machine's firewall allows a client as before --
/// and then the rest, one by one. A port the firewall drops is a connection
/// waited for until it is given up, and the waits of four networks, one
/// after another and after the scans, were the round's longest part.
fn answered_beside_each_other(prober: &Prober, claims: &[&Claim]) -> Vec<Option<Answer>> {
    let mut by_asker: std::collections::BTreeMap<Asker<'_>, Vec<usize>> =
        std::collections::BTreeMap::new();
    for (index, claim) in claims.iter().enumerate() {
        if let Some(asker) = asker(claim) {
            by_asker.entry(asker).or_default().push(index);
        }
    }
    let mut answers: Vec<Option<Answer>> = vec![None; claims.len()];
    std::thread::scope(|scope| {
        let asking: Vec<_> = by_asker
            .values()
            .map(|indices| {
                scope.spawn(move || {
                    indices
                        .iter()
                        .map(|&index| (index, prober.answer(claims[index])))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        for asked in asking {
            // A thread that panicked is a panic of the round's, as it was
            // when the round asked on one.
            let asked = asked
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            for (index, answer) in asked {
                answers[index] = answer;
            }
        }
    });
    for (index, claim) in claims.iter().enumerate() {
        if asker(claim).is_none() {
            answers[index] = prober.answer(claim);
        }
    }
    answers
}

/// Every claim handed to the prober asked, again while it fails and the
/// machine settles, a line each and a summary. One that failed is asked
/// again at least once after the whole round, however long it took: the
/// scans of every port take longer than the machine is given, and a claim
/// asked as the round began was asked of a machine still coming up. Not the
/// operator's own tests, which this round would ask again while the machine
/// settles: each is asked once, on the line, when whoever runs both machines
/// has heard the machine answer for itself -- asked before, a test asked once
/// would be asked of a machine still coming up.
fn asked_round(prober: &Prober, claims: &[Claim]) {
    let started = std::time::Instant::now();
    let asked: Vec<&Claim> = claims.iter().filter(|claim| !claim.operators()).collect();
    let mut answers: Vec<(&Claim, Answer)> = asked
        .iter()
        .copied()
        .zip(answered_beside_each_other(prober, &asked))
        .filter_map(|(claim, answer)| answer.map(|answer| (claim, answer)))
        .collect();
    // Each line said as soon as the claim's answer is final, so that whoever
    // watches sees every claim as it is answered.
    settled(
        &mut answers,
        started + SETTLING,
        Duration::from_secs(3),
        |claim| prober.answer(claim),
        |claim, answer| {
            let detail = answer.detail();
            let separator = if detail.is_empty() { "" } else { "\t" };
            println!(
                "TESTD probed {} {} [{}]{separator}{detail}",
                answer.word(),
                claim.id,
                claim.origin
            );
        },
    );

    let failed = answers
        .iter()
        .filter(|(_, answer)| matches!(answer, Answer::Failed(_)))
        .count();
    println!(
        "TESTD probed summary {} answered, {failed} failed",
        answers.len() - failed
    );
}

/// What became of a disturbance's `gone` or `back`: the word and the
/// service, and after a tab why nothing was done.
fn said_served(word: &str, service: Service, done: Result<usize, String>) {
    let service = service.word();
    match done {
        Ok(0) => println!("TESTD probed {word} {service}\tthe prober serves none"),
        Ok(_) => println!("TESTD probed {word} {service}"),
        Err(why) => println!("TESTD probed {word} {service}\t{why}"),
    }
}

/// Stand on the wires and answer every claim that is asked from a network,
/// printing each answer as the daemon prints its own, after `probed` -- and
/// then stay there, the world the machine asks, until stopped: asked again on
/// its line, where it has one. False where it could not stand on them.
pub(crate) fn run_handed(handed: &Handed) -> bool {
    let (mut claims, _) = crate::claim::read(&handed.claims);
    crate::claim::leave_out(&mut claims, &handed.left_out);
    let prober = networks(&handed.networks)
        .and_then(|networks| Ok((networks, wires(&handed.wires)?, world(&handed.world)?)))
        .and_then(|(networks, wires, beyond)| {
            let mut sides = plan(&networks, &wires, &provided(&handed.provided)?)?;
            at_the_gateways(&mut sides, &beyond.gateways);
            Ok((networks, sides, beyond))
        })
        .and_then(|(networks, sides, beyond)| {
            let devices = devices(&handed.devices, &networks, &beyond.tunnels)?;
            Prober::up(
                sides,
                &claims,
                &beyond,
                (
                    &handed.clock,
                    &handed.authority,
                    &handed.provider,
                    &handed.logins,
                    &handed.postgres,
                ),
                (&handed.backup, &handed.backup_host_key),
                devices,
            )
        });
    let mut prober = match prober {
        Ok(prober) => prober,
        Err(why) => {
            println!("TESTD probed nothing\t{why}");
            return false;
        }
    };

    if handed.unasked {
        println!("TESTD probed summary 0 answered, 0 failed");
    } else {
        asked_round(&prober, &claims);
    }
    // Asked on its line, where it has one: a round of its own -- the machine
    // after something was done to it -- and one claim at a time, once each
    // and afresh: what the machine broke, asked while it is broken, and
    // asked again once it is mended (docs/boot/testd.md, "Asked on its
    // line").
    let mut rounds = 1;
    crate::asked::serve(|command| {
        let id = match command {
            crate::asked::Command::Round => {
                rounds += 1;
                println!("TESTD probed round {rounds}");
                asked_round(&prober, &claims);
                return;
            }
            crate::asked::Command::At(network, address) => {
                match prober.moved(&network, address) {
                    Ok(()) => println!("TESTD probed at {network} {address}"),
                    Err(why) => println!("TESTD probed at {network} {address}\t{why}"),
                }
                return;
            }
            crate::asked::Command::Gone(service) => {
                said_served("gone", service, prober.served(service, false));
                return;
            }
            crate::asked::Command::Back(service) => {
                said_served("back", service, prober.served(service, true));
                return;
            }
            // The world's clock set to the machine's, which the long run
            // raced ahead (Q-266): what it asks of what the machine issued
            // is asked by the time the machine issued it by.
            crate::asked::Command::Clock(Some(seconds)) => {
                match run(&["date", "-u", "-s", &format!("@{seconds}")]) {
                    Ok(_) => println!("TESTD probed clock {seconds}"),
                    Err(why) => println!("TESTD probed clock {seconds}\t{why}"),
                }
                return;
            }
            crate::asked::Command::Ask(id) => id,
            _ => return,
        };
        match crate::claim::by_id(&claims, &id)
            .and_then(|claim| Some((claim, prober.answered(claim, true)?)))
        {
            Some((claim, answer)) => {
                let detail = answer.detail();
                let separator = if detail.is_empty() { "" } else { "\t" };
                println!(
                    "TESTD probed {} {} [{}]{separator}{detail}",
                    answer.word(),
                    claim.id,
                    claim.origin
                );
            }
            None => println!("TESTD probed failed {id} [-]\tnot asked: no claim of the prober's"),
        }
    });
    // And then it stays the world, whatever it was handed: the machine on
    // the other end of its wires still asks it for names, an address and the
    // time once the prober's own answers are given -- while its claims
    // settle, while a breaking run breaks and mends them, and with no claims
    // at all, for a machine booted to break what it claims (Q-239). It
    // serves what it serves until it is stopped; what it found is in its
    // summary above.
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_audit_waits_until_the_connections_it_took_are_given_back() {
        // One `ssh-audit --batch` run opens four connections, counted against
        // a server; the firewall gives one back every 60 / SSH_PER_MINUTE
        // seconds. The wait must outlast giving all of them back.
        const AUDIT_CONNECTIONS: u32 = 4;
        const BACK_EVERY: u32 = 60 / super::SSH_PER_MINUTE;
        const {
            assert!(
                AUDIT_CONNECTIONS < super::SSH_BURST,
                "an audit fits the burst"
            );
        };
        const {
            assert!(
                super::AUDIT_REFILL.as_secs() > (AUDIT_CONNECTIONS * BACK_EVERY) as u64,
                "the wait outlasts giving back what the audit took"
            );
        };
    }

    #[test]
    fn what_waits_is_handed_on_once_the_pause_has_passed() {
        let started = std::time::Instant::now();
        let pause = std::time::Duration::from_millis(20);
        assert_eq!(super::after_a_pause("answer", pause), "answer");
        assert!(started.elapsed() >= pause);
    }

    use std::net::Ipv4Addr;
    use std::path::Path;

    use super::{
        Address, Answer, HANDED_TO, Internet, Spoke, Stand, Wire, audit_answer, beside,
        certificate_answer, checked, curl_asking, devices, dug, findings, listen, networks,
        nmap_scanning, open_in, open_ports, page_said, plan, port, range_of, replied,
        s_client_asking, s_client_speaking, settled, spoke, tls_target, wires,
    };

    #[test]
    fn a_claim_that_failed_is_asked_again_after_the_round_however_long_it_took() {
        // The scans of every port take longer than the machine is given: a
        // claim asked as the round began, of a machine still coming up, is
        // asked again once the round is over even though its time has run
        // out -- and only what failed is.
        let asked = std::cell::RefCell::new(Vec::new());
        let mut told = Vec::new();
        let mut answers = vec![
            ("held", Answer::Ok),
            ("late", Answer::Failed("not yet".to_owned())),
        ];
        let past = std::time::Instant::now();
        settled(
            &mut answers,
            past,
            std::time::Duration::ZERO,
            |claim| {
                asked.borrow_mut().push(*claim);
                Some(Answer::Ok)
            },
            |claim, answer| told.push((*claim, answer.clone())),
        );
        assert_eq!(answers[1].1, Answer::Ok);
        assert_eq!(*asked.borrow(), ["late"]);
        // Each told once, as soon as it was final: the one that held at once
        // first.
        assert_eq!(told, [("held", Answer::Ok), ("late", Answer::Ok)]);

        // One that keeps failing past its time is asked again once, and
        // reported as it last answered.
        asked.borrow_mut().clear();
        told.clear();
        let mut answers = vec![("never", Answer::Failed("no".to_owned()))];
        settled(
            &mut answers,
            past,
            std::time::Duration::ZERO,
            |claim| {
                asked.borrow_mut().push(*claim);
                Some(Answer::Failed("still no".to_owned()))
            },
            |claim, answer| told.push((*claim, answer.clone())),
        );
        assert_eq!(answers[0].1, Answer::Failed("still no".to_owned()));
        assert_eq!(*asked.borrow(), ["never"]);
        assert_eq!(told, [("never", Answer::Failed("still no".to_owned()))]);
    }

    #[test]
    fn the_open_ports_are_read_from_what_nmap_greps() {
        let greppable = "# Nmap 7.95 scan\n\
            Host: 192.168.10.1 ()\tStatus: Up\n\
            Host: 192.168.10.1 ()\tPorts: 22/open/tcp//ssh///, 443/open/tcp//https///, \
            53/open/udp//domain///, 69/open|filtered/udp//tftp///, 23/closed/tcp//telnet///\t\
            Ignored State: filtered (65530)\n";
        assert_eq!(open_ports(greppable), ["tcp/22", "tcp/443", "udp/53"]);
        assert_eq!(
            open_ports("Host: 10.0.0.1 ()\tStatus: Up\n"),
            Vec::<String>::new()
        );
    }

    #[test]
    #[ignore = "an oracle: needs nmap, openssl and busybox, and the mechanism stage runs it"]
    fn the_ports_are_asked_as_nmap_and_openssl_answer() {
        // The prober's own arguments: nmap finds the port a server answers
        // on and not the one nothing does; OpenSSL's client tells TLS from
        // the clear, and both from nothing at all.
        let at = std::env::temp_dir().join(format!("atomos-spoken-{}", std::process::id()));
        std::fs::create_dir_all(&at).expect("a directory");
        let free = || {
            std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|listener| listener.local_addr())
                .expect("a free port")
                .port()
        };
        let (clear, tls, named) = (free(), free(), free());
        // Held for the whole test: nothing listens, and nothing takes it
        // before nmap's look.
        let (_held, nothing) = crate::tests::nobody_listens();
        let nothing = nothing.port();
        let (certificate, key) = self_signed(&at);
        let mut servers = [
            std::process::Command::new("busybox")
                .args(["httpd", "-f", "-p", &format!("127.0.0.1:{clear}"), "-h"])
                .arg(&at)
                .spawn()
                .expect("busybox's httpd runs"),
            std::process::Command::new("openssl")
                .args([
                    "s_server",
                    "-www",
                    "-accept",
                    &format!("127.0.0.1:{tls}"),
                    "-cert",
                ])
                .arg(&certificate)
                .arg("-key")
                .arg(&key)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("openssl's server runs"),
            // One that serves a site by its name and refuses any other, with
            // an alert.
            std::process::Command::new("openssl")
                .args(["s_server", "-www", "-accept", &format!("127.0.0.1:{named}")])
                .args(["-servername", "site.example", "-servername_fatal", "-cert"])
                .arg(&certificate)
                .arg("-key")
                .arg(&key)
                .arg("-cert2")
                .arg(&certificate)
                .arg("-key2")
                .arg(&key)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("openssl's server runs"),
        ];
        std::thread::sleep(std::time::Duration::from_millis(500));
        let spec = format!("T:{clear},{nothing}");
        let argv = nmap_scanning(&["-sT"], &spec, "127.0.0.1");
        let scanned = std::process::Command::new(argv[0])
            .args(&argv[1..])
            .output()
            .expect("nmap runs");
        let heard = [
            spoken_on(tls),
            spoken_on(named),
            spoken_on(clear),
            spoken_on(nothing),
        ];
        for server in &mut servers {
            let _ = server.kill();
            let _ = server.wait();
        }
        let _ = std::fs::remove_dir_all(&at);
        assert_eq!(
            open_ports(&String::from_utf8_lossy(&scanned.stdout)),
            [format!("tcp/{clear}")]
        );
        assert_eq!(
            heard,
            [Spoke::Tls, Spoke::Tls, Spoke::Clear, Spoke::Nothing]
        );
    }

    /// A certificate for `site.example`, signed by its own key, in `at`: the
    /// certificate's file and the key's.
    fn self_signed(at: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let (certificate, key) = (at.join("site.pem"), at.join("site.key"));
        let made = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
            ])
            .args(["-nodes", "-days", "1", "-subj", "/CN=site.example"])
            .arg("-keyout")
            .arg(&key)
            .arg("-out")
            .arg(&certificate)
            .output()
            .expect("openssl runs");
        assert!(made.status.success());
        (certificate, key)
    }

    /// What the prober's client hears on a port of this machine's loopback.
    fn spoken_on(port: u16) -> Spoke {
        let connect = format!("127.0.0.1:{port}");
        let argv = s_client_speaking(&connect);
        let out = std::process::Command::new(argv[0])
            .args(&argv[1..])
            .stdin(std::process::Stdio::null())
            .output()
            .expect("openssl's client runs");
        let said = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        spoke(out.status.success(), &said)
    }

    #[test]
    #[ignore = "an oracle: needs openssl's command, and the mechanism stage runs it"]
    fn a_server_that_closes_or_resets_the_hello_shows_nothing_of_what_it_speaks() {
        // Neither is the clear: a TLS server that will not go on may do
        // either, and so may one that speaks something else.
        let (port, server) = closing_after_the_hello();
        let after_the_hello = spoken_on(port);
        server.join().expect("the closing server ends");
        let (port, server) = resetting_the_hello();
        let with_it_unread = spoken_on(port);
        server.join().expect("the resetting server ends");
        assert_eq!(
            (after_the_hello, with_it_unread),
            (Spoke::Closed, Spoke::Closed)
        );
    }

    /// A server that takes one client and drops it with its hello unread,
    /// which the kernel answers with a reset: no evidence of either. Its
    /// port, and the thread it ends in.
    fn resetting_the_hello() -> (u16, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            use std::io::Read as _;
            let (mut stream, _) = listener.accept().expect("a client");
            // Some of it, never all: what is left unread at the close is
            // what makes it a reset.
            let mut some = [0; 16];
            stream.read_exact(&mut some).expect("the hello begins");
        });
        (port, thread)
    }

    /// A server that reads one client's hello and closes, saying nothing, as
    /// a TLS server that will not go on may: no evidence of either. Its port,
    /// and the thread it ends in.
    fn closing_after_the_hello() -> (u16, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            use std::io::Read as _;
            let (mut stream, _) = listener.accept().expect("a client");
            // The whole record, its length in its header: what is left unread
            // at the close is answered with a reset, which is another thing.
            let mut header = [0; 5];
            stream.read_exact(&mut header).expect("a record's header");
            let mut hello = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
            stream.read_exact(&mut hello).expect("the client's hello");
        });
        (port, thread)
    }

    #[test]
    fn an_audited_tls_server_is_met_as_its_port_says() {
        assert_eq!(
            tls_target("gw.example.org"),
            Some(("gw.example.org", 443, "page"))
        );
        assert_eq!(
            tls_target("gw.example.org:4460"),
            Some(("gw.example.org", 4460, "bare"))
        );
        assert_eq!(
            tls_target("db.example.org:5432"),
            Some(("db.example.org", 5432, "postgresql"))
        );
        for none in [
            "gw.example.org:0",
            "gw.example.org:ntske",
            "gw.example.org:70000",
        ] {
            assert_eq!(tls_target(none), None, "{none}");
        }
    }

    #[test]
    fn an_audit_holds_where_it_finds_what_it_should_and_fails_where_it_cannot_audit() {
        let asked = "gw:4460 at 10.0.0.1 from office";
        let weak = || Ok(Some("TLS 1.2 is agreed".to_owned()));
        assert_eq!(audit_answer(true, Ok(None), asked), Answer::Ok);
        assert_eq!(audit_answer(false, weak(), asked), Answer::Ok);
        assert_eq!(
            audit_answer(true, weak(), asked),
            Answer::Failed("TLS 1.2 is agreed".to_owned())
        );
        assert_eq!(
            audit_answer(false, Ok(None), asked),
            Answer::Failed(format!("the audit of {asked} found nothing"))
        );
        for should in [true, false] {
            assert_eq!(
                audit_answer(should, Err("not asked: no route".to_owned()), asked),
                Answer::Failed("not asked: no route".to_owned())
            );
        }
    }

    #[test]
    fn a_handshake_established_is_tls_however_the_connection_ends() {
        // What OpenSSL's client printed when chrony's key exchange completed
        // TLS 1.3 and closed at once, before the client quit on its own.
        let established_then_closed = "CONNECTION ESTABLISHED\n\
             Protocol version: TLSv1.3\n\
             Ciphersuite: TLS_AES_256_GCM_SHA384\n\
             40A7:error:0A000126:SSL routines::unexpected eof while reading:ssl/record/rec_layer_s3.c:692:\n";
        assert_eq!(spoke(false, established_then_closed), Spoke::Tls);
        // The same end of file with no handshake before it: no evidence.
        let closed = "40A7:error:0A000126:SSL routines::unexpected eof while reading:ssl/record/rec_layer_s3.c:692:\n";
        assert_eq!(spoke(false, closed), Spoke::Closed);
        // Nor a reset: a server that drops the hello unread is not the clear.
        assert_eq!(
            spoke(false, "Connecting to 127.0.0.1\nwrite:errno=104\n"),
            Spoke::Closed
        );
    }

    #[test]
    fn an_address_handed_out_is_within_any_or_a_run() {
        let at = |text: &str| text.parse::<std::net::Ipv4Addr>().expect("an address");
        let inside = |within: &str, address: &str| range_of(within).expect("a range")(at(address));
        assert!(inside("any", "10.0.0.1"));
        assert!(inside("192.168.10.100-192.168.10.200", "192.168.10.100"));
        assert!(inside("192.168.10.100-192.168.10.200", "192.168.10.200"));
        assert!(!inside("192.168.10.100-192.168.10.200", "192.168.10.99"));
        assert!(!inside("192.168.10.100-192.168.10.200", "192.168.10.201"));
        // A network's range is a test's former spelling, read as its run
        // before a claim is made of it: none reaches the prober.
        for none in ["some", "192.168.10.1-", "192.168.10.0/24", "192.168.10.0/x"] {
            assert!(range_of(none).is_none(), "{none}");
        }
    }

    #[test]
    fn the_dhcp_client_s_script_says_the_address_it_was_handed_and_takes_nothing() {
        let ran = |event: &str| {
            let out = std::process::Command::new("sh")
                .args(["-c", HANDED_TO, "sh", event])
                .env("ip", "192.168.10.123")
                .output()
                .expect("sh runs");
            assert!(out.status.success(), "{event}");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        assert_eq!(ran("bound"), "handed 192.168.10.123\n");
        assert_eq!(ran("deconfig"), "");
    }

    #[test]
    #[ignore = "an oracle: needs openssl's command, and the mechanism stage runs it"]
    fn the_certificate_is_asked_as_openssl_s_client_meets_it() {
        // The prober's own arguments, against OpenSSL's server: trusted by
        // the root that issued it, for its name -- and refused by another
        // root, and for another name, each saying why.
        let at = std::env::temp_dir().join(format!("atomos-certified-{}", std::process::id()));
        std::fs::create_dir_all(&at).expect("a directory");
        let made = |name: &str| {
            let (certificate, key) = (
                at.join(format!("{name}.pem")),
                at.join(format!("{name}.key")),
            );
            let status = std::process::Command::new("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                ])
                .args(["-nodes", "-days", "1", "-subj", &format!("/CN={name}")])
                .args(["-addext", &format!("subjectAltName=DNS:{name}")])
                .arg("-keyout")
                .arg(&key)
                .arg("-out")
                .arg(&certificate)
                .output()
                .expect("openssl runs")
                .status;
            assert!(status.success(), "{name}'s certificate");
            (certificate, key)
        };
        let (certificate, key) = made("wiki.example");
        let (other, _) = made("other.example");
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a free port")
            .port();
        let mut server = std::process::Command::new("openssl")
            .args([
                "s_server",
                "-www",
                "-accept",
                &format!("127.0.0.1:{port}"),
                "-cert",
            ])
            .arg(&certificate)
            .arg("-key")
            .arg(&key)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("openssl's server runs");
        let connect = format!("127.0.0.1:{port}");
        let asked = |name: &str, roots: &std::path::Path| {
            let roots = roots.display().to_string();
            let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                let argv = s_client_asking(&connect, name, &roots);
                let out = std::process::Command::new(argv[0])
                    .args(&argv[1..])
                    .stdin(std::process::Stdio::null())
                    .output()
                    .expect("openssl's client runs");
                let said = String::from_utf8_lossy(&out.stdout).into_owned()
                    + &String::from_utf8_lossy(&out.stderr);
                if !said.contains("Connection refused") || std::time::Instant::now() > until {
                    return (out.status.success(), said);
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        };
        let trusted = asked("wiki.example", &certificate);
        let by_another = asked("wiki.example", &other);
        let for_another = asked("other.example", &certificate);
        let _ = server.kill();
        let _ = server.wait();
        let _ = std::fs::remove_dir_all(&at);
        assert!(trusted.0, "{}", trusted.1);
        for (worked, said) in [by_another, for_another] {
            assert!(!worked && said.contains("verify error:"), "{said}");
        }
    }

    #[test]
    fn a_certificate_verified_in_a_handshake_holds_however_the_server_ends_the_connection() {
        // What OpenSSL's client said when chrony's key exchange completed
        // TLS 1.3 with it, the certificate verified for the name, and closed
        // at once without close_notify -- as it closes on a client that
        // offers no `ntske/1` -- before the client quit on its own: an end
        // of file, and exit status 1 (QA, 2026-12-10: `time:nts/lab` after a
        // reboot).
        let asked = "clock.example on 10.88.0.1:4460 from lab";
        let established_then_closed = "Connecting to 10.88.0.1\n\
             CONNECTION ESTABLISHED\n\
             Protocol version: TLSv1.3\n\
             Ciphersuite: TLS_AES_256_GCM_SHA384\n\
             Peer certificate: CN=clock\n\
             Hash used: SHA256\n\
             Signature type: ecdsa_secp256r1_sha256\n\
             Verification: OK\n\
             Verified peername: clock.example\n\
             Peer Temp Key: X25519, 253 bits\n\
             40E7:error:0A000126:SSL routines::unexpected eof while reading:../ssl/record/rec_layer_s3.c:698:\n";
        assert_eq!(
            certificate_answer(true, established_then_closed, asked),
            Answer::Ok
        );
        assert_eq!(
            certificate_answer(false, established_then_closed, asked),
            Answer::Failed(format!(
                "{asked} is served with a certificate the roots trust for the name"
            ))
        );
        // A certificate that fails to verify is printed where it fails, its
        // subject on OpenSSL's depth line: a subject that says CONNECTION
        // ESTABLISHED is not the line OpenSSL writes once a handshake is
        // through, and the refusal decides.
        let forged = "Connecting to 10.88.0.1\n\
             depth=0 CN=CONNECTION ESTABLISHED\n\
             verify error:num=20:unable to get local issuer certificate\n\
             40E7:error:0A000086:SSL routines::certificate verify failed:../ssl/statem/statem_clnt.c:2124:\n";
        assert_eq!(
            certificate_answer(true, forged, asked),
            Answer::Failed(format!(
                "{asked}: verify error:num=20:unable to get local issuer certificate"
            ))
        );
        assert_eq!(certificate_answer(false, forged, asked), Answer::Ok);
        // The same end of file with no handshake before it: no certificate.
        let closed = "Connecting to 10.88.0.1\n\
             40E7:error:0A000126:SSL routines::unexpected eof while reading:../ssl/record/rec_layer_s3.c:698:\n";
        for should in [true, false] {
            assert_eq!(
                certificate_answer(should, closed, asked),
                Answer::Failed(format!(
                    "{asked} serves no certificate: 40E7:error:0A000126:SSL routines::unexpected \
                     eof while reading:../ssl/record/rec_layer_s3.c:698:"
                ))
            );
        }
        // Refused for its root: the verify error says why.
        let refused = "Connecting to 10.88.0.1\n\
             verify error:num=20:unable to get local issuer certificate\n\
             40F7:error:0A000086:SSL routines:tls_post_process_server_certificate:certificate \
             verify failed:../ssl/statem/statem_clnt.c:2124:\n";
        assert_eq!(certificate_answer(false, refused, asked), Answer::Ok);
        assert_eq!(
            certificate_answer(true, refused, asked),
            Answer::Failed(format!(
                "{asked}: verify error:num=20:unable to get local issuer certificate"
            ))
        );
        // The client that quit first, as it did most of the time, said the
        // same line; one that ended well without it completed no handshake.
        assert_eq!(
            certificate_answer(
                true,
                "Connecting to 10.88.0.1\nCONNECTION ESTABLISHED\n",
                asked
            ),
            Answer::Ok
        );
        assert!(matches!(
            certificate_answer(true, "", asked),
            Answer::Failed(_)
        ));
    }

    #[test]
    #[ignore = "an oracle: needs openssl's command, and the mechanism stage runs it"]
    fn the_certificate_is_asked_and_trusted_however_soon_the_server_closes_after_the_handshake() {
        // The prober's own arguments and verdict, against a server that does
        // what chrony's key exchange does to a client that offers no
        // `ntske/1`: TLS 1.3 completed and the connection closed at once,
        // without close_notify. Whether OpenSSL's client sees that end of
        // file before it quits on its own is a race; asked this often, it
        // is lost at least once, and the certificate holds every time.
        const ASKED: usize = 20;
        let at = std::env::temp_dir().join(format!("atomos-closing-{}", std::process::id()));
        std::fs::create_dir_all(&at).expect("a directory");
        let (certificate, key) = self_signed(&at);
        let (port, server) = closing_after_the_handshake(&certificate, &key, ASKED);
        let (connect, roots) = (
            format!("127.0.0.1:{port}"),
            certificate.display().to_string(),
        );
        let answers: Vec<Answer> = (0..ASKED)
            .map(|_| {
                let argv = s_client_asking(&connect, "site.example", &roots);
                match crate::answer::output_within(&argv, std::time::Duration::from_secs(10)) {
                    Ok(ran) => certificate_answer(true, &ran.said, "site.example"),
                    Err(why) => Answer::Failed(why),
                }
            })
            .collect();
        server.join().expect("the closing server ends");
        let _ = std::fs::remove_dir_all(&at);
        let failed: Vec<&Answer> = answers
            .iter()
            .filter(|answer| **answer != Answer::Ok)
            .collect();
        assert!(failed.is_empty(), "{} of {ASKED}: {failed:?}", failed.len());
    }

    /// A TLS server that completes the handshake with each of `clients`,
    /// with `certificate` and `key`, and drops the connection at once: no
    /// ticket after it and no `close_notify`, as chrony's key exchange ends a
    /// connection with a client that offers no `ntske/1`. Its port, and the
    /// thread it ends in.
    fn closing_after_the_handshake(
        certificate: &Path,
        key: &Path,
        clients: usize,
    ) -> (u16, std::thread::JoinHandle<()>) {
        use openssl::ssl::{SslAcceptor, SslFiletype, SslMethod};
        let mut acceptor =
            SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).expect("a TLS 1.3 server");
        acceptor
            .set_certificate_chain_file(certificate)
            .expect("its certificate");
        acceptor
            .set_private_key_file(key, SslFiletype::PEM)
            .expect("its key");
        acceptor.set_num_tickets(0).expect("no tickets");
        let acceptor = acceptor.build();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let thread = std::thread::spawn(move || {
            for _ in 0..clients {
                let (stream, _) = listener.accept().expect("a client");
                // Dropped as soon as the client's Finished is read: the
                // stream is freed, never shut down.
                drop(acceptor.accept(stream));
            }
        });
        (port, thread)
    }

    #[test]
    fn what_curl_printed_is_the_page_and_its_status_after_it() {
        assert_eq!(
            page_said("<p>ok</p>\nsecond line\n200"),
            Some(("<p>ok</p>\nsecond line", 200))
        );
        assert_eq!(page_said("\n404"), Some(("", 404)));
        assert_eq!(page_said("no status"), None);
    }

    #[test]
    #[ignore = "an oracle: needs busybox's httpd and curl, and the mechanism stage runs it"]
    fn the_page_is_asked_as_curl_answers_it() {
        // The prober's own arguments, against a server: the host the URL
        // names asked at the address the test says, a page that is there
        // and one that is not, and a port nothing answers on.
        let root = std::env::temp_dir().join(format!("atomos-page-{}", std::process::id()));
        std::fs::create_dir_all(&root).expect("a directory");
        std::fs::write(root.join("index.html"), "a page of the operator's\n").expect("a page");
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a free port")
            .port();
        let mut server = std::process::Command::new("busybox")
            .args(["httpd", "-f", "-p", &format!("127.0.0.1:{port}"), "-h"])
            .arg(&root)
            .spawn()
            .expect("busybox's httpd runs");
        let resolve = format!("wiki.example:{port}:127.0.0.1");
        let asked = |url: &str| {
            let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                let argv = curl_asking(&resolve, "5", None, url);
                let out = std::process::Command::new(argv[0])
                    .args(&argv[1..])
                    .output()
                    .expect("curl runs");
                let printed = String::from_utf8_lossy(&out.stdout).into_owned();
                if out.status.success() || std::time::Instant::now() > until {
                    return (out.status.success(), printed);
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        };
        let (worked, there) = asked(&format!("http://wiki.example:{port}/"));
        let (_, missing) = asked(&format!("http://wiki.example:{port}/missing"));
        let _ = server.kill();
        let _ = server.wait();
        let (nobody, _) = asked(&format!("http://wiki.example:{port}/"));
        let _ = std::fs::remove_dir_all(&root);
        assert!(worked, "{there}");
        assert_eq!(page_said(&there), Some(("a page of the operator's\n", 200)));
        assert_eq!(page_said(&missing).map(|(_, status)| status), Some(404));
        assert!(!nobody, "nothing answers once the server is gone");
    }

    #[test]
    fn a_page_or_a_certificate_nobody_answers_fails_in_its_time() {
        // A server that takes the connection and says nothing -- the kernel
        // accepts for a listener that never does. curl gives up at the
        // limit it is handed and fails; OpenSSL's client waits on, and the
        // limit a probe is run under ends it, which the claim takes as
        // failed. Neither holds, and neither waits past its time.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = silent.local_addr().expect("its address").port();
        let resolve = format!("silent.example:{port}:127.0.0.1");
        let url = format!("http://silent.example:{port}/");
        let started = std::time::Instant::now();
        let paged = crate::answer::output_within(
            &curl_asking(&resolve, "1", None, &url),
            std::time::Duration::from_secs(20),
        );
        assert!(
            paged.as_ref().is_ok_and(|ran| !ran.worked),
            "curl, given a second: {:?}",
            paged.map(|ran| ran.said)
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        let connect = format!("127.0.0.1:{port}");
        let started = std::time::Instant::now();
        let certified = crate::answer::output_within(
            &s_client_asking(
                &connect,
                "silent.example",
                "/etc/ssl/certs/ca-certificates.crt",
            ),
            std::time::Duration::from_secs(1),
        );
        assert!(
            certified.is_err(),
            "openssl's client: {:?}",
            certified.map(|ran| ran.said)
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        drop(silent);
    }

    #[test]
    fn what_dig_says_is_read_for_its_status_its_flags_and_its_addresses_alone() {
        // The signature beside an address is no address, and the flags of
        // the EDNS line are not the header's.
        let said = "; <<>> DiG 9.20 <<>> +dnssec @192.168.10.1 wiki.example.org A\n\
            ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4242\n\
            ;; flags: qr rd ra ad; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1\n\
            \n\
            ;; OPT PSEUDOSECTION:\n\
            ; EDNS: version: 0, flags: do; udp: 1232\n\
            ;; QUESTION SECTION:\n\
            ;wiki.example.org.\t\tIN\tA\n\
            \n\
            ;; ANSWER SECTION:\n\
            wiki.example.org.\t3600\tIN\tA\t198.19.0.2\n\
            wiki.example.org.\t3600\tIN\tRRSIG\tA 15 3 3600 20261101000000 20261020000000 24709 . Ab==\n\
            \n\
            ;; Query time: 3 msec\n";
        let read = dug(said).expect("an answer");
        assert_eq!(read.status, "NOERROR");
        assert!(read.authenticated);
        assert_eq!(read.addresses, [std::net::Ipv4Addr::new(198, 19, 0, 2)]);
        let plain = said.replace("qr rd ra ad;", "qr rd ra;");
        assert!(!dug(&plain).expect("an answer").authenticated);
        let refused = dug(";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 1\n\
            ;; flags: qr rd ra; QUERY: 1, ANSWER: 0\n")
        .expect("an answer");
        assert_eq!(
            (refused.status.as_str(), refused.addresses.len()),
            ("NXDOMAIN", 0)
        );
        assert_eq!(
            dug(";; communications error to 192.168.10.1#53: timed out\n\
                ;; no servers could be reached\n"),
            None,
            "no answer at all"
        );
    }

    /// The networks of a router that joins the world by DHCP and runs one
    /// network, as its test image carries them.
    const ROUTER: &str = "uplink\tconsumer\tdhcp\t-\texposed\t-\t52:54:00:00:30:01\tuntagged\t-\n\
        private\tprovider\t192.168.10.1/24\t10\t-\t192.168.10.100-192.168.10.200\ttrunk\ttagged\t-\n\
        dmz\tprovider\t172.16.0.1/28\t20\t-\t-\tpci-0000:00:12.0\tuntagged\t-\n\
        office\tconsumer\t10.20.0.5/16\t-\t-\t-\t-\t-\t-\n\
        isp\tconsumer\tpppoe\t7\t-\t-\t-\t-\t-\n";

    #[test]
    fn the_networks_are_read_as_the_build_writes_them() {
        let read = networks(ROUTER).expect("read");
        assert_eq!(read.len(), 5);
        assert_eq!(read[0].address, Address::Dhcp);
        assert!(read[1].provider);
        assert_eq!(read[1].vlan, Some(10));
        assert_eq!(
            read[1].range,
            Some((
                Ipv4Addr::new(192, 168, 10, 100),
                Ipv4Addr::new(192, 168, 10, 200)
            ))
        );
        assert_eq!(read[4].address, Address::Pppoe);
        assert!(read[0].exposed() && read[0].way_out());
        assert!(!read[1].exposed() && !read[1].way_out());
        assert_eq!(read[0].subnet, None);
        // Behind somebody else's router, with the range it hands out of.
        let behind =
            networks("home\tconsumer\tdhcp\t-\toutbound\t-\t-\t-\t192.168.1.0/24\n").expect("read");
        assert_eq!(behind[0].internet, Internet::Outbound);
        assert!(behind[0].way_out() && !behind[0].exposed());
        assert_eq!(behind[0].subnet, Some((Ipv4Addr::new(192, 168, 1, 0), 24)));
        for bad in [
            "a\tprovider\t10.0.0.1/24\t-\t-\t-\t-\t-",
            "a\trouter\t10.0.0.1/24\t-\t-\t-\t-\t-\t-",
            "a\tprovider\t10.0.0.1/33\t-\t-\t-\t-\t-\t-",
            "a\tprovider\t10.0.0.1/24\tten\t-\t-\t-\t-\t-",
            "a\tprovider\t10.0.0.1/24\t-\t-\t10.0.0.5\t-\t-\t-",
            "a\tconsumer\tdhcp\t-\tpublic\t-\t-\t-\t-",
            "a\tconsumer\tdhcp\t-\toutbound\t-\t-\t-\t192.168.1.0",
            "a\tconsumer\tdhcp\t-\toutbound\t-\t-\t-\t192.168.1.0/31",
        ] {
            assert!(networks(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_world_s_pages_are_listened_for_where_it_has_each_once_a_place() {
        // As `atomos test` signs the world: the page's host among the
        // servers it stands for, at the next of RFC 2544's addresses.
        let world = atomos_engine::world::signed(
            std::time::SystemTime::now(),
            &["status.example.net".to_owned()],
        )
        .expect("signed");
        let zone = crate::dns::Zone::read(&world.zone).expect("read");
        let at = super::where_the_world_has(&zone, "status.example.net").expect("placed");
        assert_eq!(
            super::where_the_world_has(&zone, "203.0.113.7"),
            Some(Ipv4Addr::new(203, 0, 113, 7)),
            "an address is where it is written"
        );
        assert_eq!(super::where_the_world_has(&zone, "wiki.example.org"), None);
        let page = |host: &str, port: u16, path: &str| crate::page::Stood {
            host: host.to_owned(),
            port,
            path: path.to_owned(),
            status: 200,
            contains: String::new(),
        };
        assert_eq!(
            super::listened_at(
                &[
                    page("status.example.net", 443, "/"),
                    page("STATUS.example.net", 443, "/health"),
                    page("status.example.net", 8443, "/"),
                    page("203.0.113.7", 443, "/"),
                ],
                &zone
            ),
            Ok(vec![
                (at, 443),
                (at, 8443),
                (Ipv4Addr::new(203, 0, 113, 7), 443)
            ])
        );
        assert_eq!(
            super::listened_at(&[page("wiki.example.org", 443, "/")], &zone),
            Err("the world has no address for the page's wiki.example.org".to_owned())
        );
        assert_eq!(
            super::page_server(
                (at, 8443),
                (
                    Path::new("/run/p/certificate.pem"),
                    Path::new("/run/p/key.pem")
                ),
                (
                    Path::new("/usr/bin/atomos-testd"),
                    Path::new("/run/p/pages")
                )
            ),
            (
                format!(
                    "OPENSSL-LISTEN:8443,bind={at},reuseaddr,fork,cert=/run/p/certificate.pem,\
                     key=/run/p/key.pem,verify=0"
                ),
                "EXEC:/usr/bin/atomos-testd serve-page /run/p/pages".to_owned()
            )
        );
    }

    #[test]
    fn a_certificate_and_its_key_are_written_apart_for_root_alone() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = std::env::temp_dir()
            .join(format!("atomos-testd-certified-{}", std::process::id()))
            .join("pages");
        let certified = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n\
                         -----BEGIN PRIVATE KEY-----\nBB==\n-----END PRIVATE KEY-----\n";
        let (certificate, key) =
            super::certified_apart(&directory, certified, "the world's pages").expect("written");
        assert_eq!(
            std::fs::read_to_string(&certificate).expect("the certificate"),
            "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"
        );
        assert_eq!(
            std::fs::read_to_string(&key).expect("the key"),
            "-----BEGIN PRIVATE KEY-----\nBB==\n-----END PRIVATE KEY-----\n"
        );
        let mode =
            |path: &Path| std::fs::metadata(path).expect("there").permissions().mode() & 0o777;
        assert_eq!(
            [mode(&directory), mode(&certificate), mode(&key)],
            [0o700, 0o600, 0o600]
        );
        assert_eq!(
            super::certified_apart(&directory, "-----BEGIN CERTIFICATE-----\n", "the clock"),
            Err("the clock was handed no certificate and key".to_owned())
        );
        std::fs::remove_dir_all(directory.parent().expect("its parent")).expect("removed");
    }

    #[test]
    fn the_world_is_the_resolvers_and_what_the_vault_is_handed() {
        // The lines of docs/boot/testd.md, as they are written there.
        assert_eq!(
            super::world(
                "resolver\t9.9.9.9\nresolver\t149.112.112.112\nprovider\tuplink\t\
                 office@isp.example\tisp\nclock\tptbtime1.ptb.de\nclock\t10.0.0.123\n\
                 page\tstatus.example.net\t443\t/health\t200\tall well\n\
                 mount\tlabel\tatomos-work\t-\t/srv/work\n\
                 tunnel\tvpn\t10.99.0.1/24\t51820\t10.99.0.254\n\
                 dyndns\trfc2136\tns1.example.net\toffice.example.com\t\
                 office-update.example.net\ttsig\t-\nradio\tshop\tShop Floor\tshop_wifi\n\
                 gateway\tuplink\t198.51.100.1\n\
                 vault\thypervisor\n"
            )
            .expect("read"),
            super::Beyond {
                resolvers: vec![Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(149, 112, 112, 112)],
                clocks: vec!["ptbtime1.ptb.de".to_owned(), "10.0.0.123".to_owned()],
                pages: vec![crate::page::Stood {
                    host: "status.example.net".to_owned(),
                    port: 443,
                    path: "/health".to_owned(),
                    status: 200,
                    contains: "all well".to_owned(),
                }],
                tunnels: vec![super::Network {
                    name: "vpn".to_owned(),
                    provider: true,
                    address: Address::Static {
                        address: Ipv4Addr::new(10, 99, 0, 1),
                        prefix: 24,
                    },
                    vlan: None,
                    internet: Internet::None,
                    range: None,
                    subnet: None,
                }],
                gateways: vec![("uplink".to_owned(), Ipv4Addr::new(198, 51, 100, 1))],
            },
            "neither the vault, the domain's provider -- which comes with its secret, from \
             the test -- a disk stood in for a mount, which is the machine's own, nor a WLAN's \
             access point, which the machine's daemon stands for, is the prober's to stand for"
        );
        assert_eq!(super::world("").expect("nothing"), super::Beyond::default());
        assert!(super::world("resolver\tnine").is_err());
        assert!(super::world("clock").is_err());
        assert!(super::world("clock\t").is_err());
        assert!(super::world("gateway\tuplink\trouter").is_err());
        assert!(super::world("page\tstatus.example.net\t443\t/\tOK\t").is_err());
        assert!(super::world("time\t10.0.0.1").is_err());
        assert!(
            super::world("vault\ttpm").is_err(),
            "a TPM is nothing a test hands"
        );
    }

    #[test]
    fn a_wire_is_a_network_a_card_and_whether_it_is_tagged() {
        assert_eq!(
            wires("private\t52:54:00:AA:00:01\ttagged\n").expect("read"),
            [Wire {
                network: "private".to_owned(),
                mac: "52:54:00:aa:00:01".to_owned(),
                tagged: true
            }]
        );
        assert!(wires("private\t52:54:00:aa:00:01").is_err());
        assert!(wires("private\t52:54:00:aa:00:01\tmaybe").is_err());
    }

    #[test]
    fn the_prober_stands_on_each_network_as_the_network_is() {
        let networks = networks(ROUTER).expect("read");
        let wire = |network: &str| Wire {
            network: network.to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let sides = plan(
            &networks,
            &[
                wire("uplink"),
                wire("private"),
                wire("dmz"),
                wire("office"),
                wire("isp"),
            ],
            &[],
        )
        .expect("planned");
        // The world, on the exposed network the machine joins by DHCP: an
        // address nobody counts private, the machine handed the tenth.
        assert_eq!(
            sides[0].stand,
            Stand::Server {
                own: Ipv4Addr::new(198, 18, 0, 1),
                target: Ipv4Addr::new(198, 18, 0, 10),
                prefix: 24,
            }
        );
        assert_eq!(sides[0].target(), Some(Ipv4Addr::new(198, 18, 0, 10)));
        assert_eq!(sides[0].subnet().as_deref(), Some("198.18.0.0/24"));
        // And on one it joins by DHCP that is not the way out: a network of
        // its own, private as such a network is, one for each wire.
        let mut inner = networks[0].clone();
        inner.internet = Internet::None;
        assert_eq!(
            super::stand(&inner, 2),
            Stand::Server {
                own: Ipv4Addr::new(10, 102, 0, 1),
                target: Ipv4Addr::new(10, 102, 0, 10),
                prefix: 24,
            }
        );
        // On one the internet is behind and does not reach into: the router
        // of somebody else's, out of the range the network says it has --
        // the machine's tenth host, or its last where it has fewer.
        let mut behind = inner.clone();
        behind.internet = Internet::Outbound;
        behind.subnet = Some((Ipv4Addr::new(192, 168, 1, 0), 24));
        let stood = Stand::Server {
            own: Ipv4Addr::new(192, 168, 1, 1),
            target: Ipv4Addr::new(192, 168, 1, 10),
            prefix: 24,
        };
        assert_eq!(super::stand(&behind, 2), stood);
        behind.subnet = Some((Ipv4Addr::new(10, 0, 0, 8), 30));
        assert_eq!(
            super::stand(&behind, 2),
            Stand::Server {
                own: Ipv4Addr::new(10, 0, 0, 9),
                target: Ipv4Addr::new(10, 0, 0, 10),
                prefix: 30,
            }
        );
        let mut beside_it = sides[0].clone();
        beside_it.stand = stood;
        assert_eq!(beside_it.subnet().as_deref(), Some("192.168.1.0/24"));
        // A client where the machine hands out addresses.
        assert_eq!(sides[1].stand, Stand::Client);
        assert_eq!(sides[1].target(), Some(Ipv4Addr::new(192, 168, 10, 1)));
        assert_eq!(sides[1].subnet().as_deref(), Some("192.168.10.0/24"));
        // A neighbour where it does not: the highest address free.
        assert_eq!(
            sides[2].stand,
            Stand::Beside {
                own: Ipv4Addr::new(172, 16, 0, 14)
            }
        );
        assert_eq!(
            sides[3].stand,
            Stand::Beside {
                own: Ipv4Addr::new(10, 20, 255, 254)
            }
        );
        // Beyond the provider of a network the machine dials: the
        // specification's addresses, which the provider has too.
        assert_eq!(
            sides[4].stand,
            Stand::Beyond {
                own: Ipv4Addr::new(203, 0, 113, 254),
                target: Ipv4Addr::new(203, 0, 113, 2)
            }
        );
        assert_eq!(sides[4].target(), Some(Ipv4Addr::new(203, 0, 113, 2)));
        assert_eq!(sides[4].subnet().as_deref(), Some("203.0.113.0/24"));
        assert_ne!(sides[0].namespace, sides[1].namespace);
        // A wire on a network nobody declared is a mistake in the wiring.
        assert!(plan(&networks, &[wire("guests")], &[]).is_err());
    }

    #[test]
    fn at_a_fixed_public_address_the_prober_stands_at_the_router_it_leaves_through() {
        // Q-275: the world, where the machine sends what is for anywhere
        // else -- and only on a way out at a fixed address.
        let networks = networks(
            "uplink\tconsumer\t198.51.100.20/24\t-\texposed\t-\t-\t-\t-\n\
             lan\tconsumer\t192.168.10.5/24\t-\t-\t-\t-\t-\t-\n",
        )
        .expect("read");
        let wire = |network: &str| Wire {
            network: network.to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let mut sides = plan(&networks, &[wire("uplink"), wire("lan")], &[]).expect("planned");
        let gateways = [
            ("uplink".to_owned(), Ipv4Addr::new(198, 51, 100, 1)),
            ("lan".to_owned(), Ipv4Addr::new(192, 168, 10, 1)),
        ];
        super::at_the_gateways(&mut sides, &gateways);
        assert_eq!(
            sides[0].stand,
            Stand::Beside {
                own: Ipv4Addr::new(198, 51, 100, 1)
            }
        );
        assert_eq!(
            sides[1].stand,
            Stand::Beside {
                own: Ipv4Addr::new(192, 168, 10, 254)
            },
            "not the world's on a network that is not the way out"
        );
    }

    #[test]
    fn on_a_network_another_machine_runs_the_prober_takes_a_lease_and_finds_the_machine() {
        let networks = networks(ROUTER).expect("read");
        let wire = |network: &str| Wire {
            network: network.to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let provided = super::provided("uplink\trouter\noffice\trouter\n").expect("read");
        let sides = plan(&networks, &[wire("uplink"), wire("office")], &provided).expect("planned");
        // Joined by DHCP: a lease from the network's provider, which answers
        // the machine's name -- whose address nobody knows before.
        assert_eq!(sides[0].stand, Stand::Leased);
        assert_eq!(sides[0].named.as_deref(), Some("router"));
        assert_eq!(sides[0].target(), None);
        // At an address of its own: beside it, as alone.
        assert!(
            matches!(sides[1].stand, Stand::Beside { .. }),
            "{:?}",
            sides[1].stand
        );
        let alone = plan(&networks, &[wire("uplink")], &[]).expect("planned");
        assert!(matches!(alone[0].stand, Stand::Server { .. }));
        assert!(super::provided("uplink\n").is_err());
        // A class's device, by its card, with another beside it.
        let class = super::provided("lan\t52:54:00:7a:10:02\t52:54:00:7a:10:03\n").expect("read");
        assert_eq!(class[0].found_by, "52:54:00:7a:10:02");
        assert_eq!(class[0].another.as_deref(), Some("52:54:00:7a:10:03"));
        assert!(super::provided("lan\ta\tb\tc\n").is_err());
    }

    #[test]
    fn an_address_is_the_name_its_reverse_answer_carries() {
        // As Debian's busybox prints it -- and a lease that lost its name.
        let named = "Server:\t\t192.168.37.1\nAddress:\t192.168.37.1:53\n\n\
                     125.37.168.192.in-addr.arpa\tname = desk-387910aa\n\n";
        assert_eq!(super::reversed(named).as_deref(), Some("desk-387910aa"));
        let lost = "Server:\t\t192.168.37.1\nAddress:\t192.168.37.1:53\n\n\
                    ** server can't find 124.37.168.192.in-addr.arpa: NXDOMAIN\n\n";
        assert_eq!(super::reversed(lost), None);
    }

    #[test]
    fn a_name_is_the_address_its_resolver_answers_it_with() {
        // As Debian's busybox prints it, the IPv6 half refused after it.
        let said = "Server:\t\t192.168.10.1\nAddress:\t192.168.10.1:53\n\n\
                    Name:\trouter.lan.office.example.com\nAddress: 192.168.10.150\n\n\
                    ** server can't find router: REFUSED\n";
        assert_eq!(
            super::answered(said, "router"),
            Some(Ipv4Addr::new(192, 168, 10, 150))
        );
        assert_eq!(
            super::answered("** server can't find router: NXDOMAIN\n", "router"),
            None
        );
    }

    #[test]
    fn a_class_s_device_is_the_host_its_card_answered_the_ping_scan_from() {
        // As nmap's ping scan prints a network: the router, the device, and
        // the prober itself, which has no card line.
        let said = "Starting Nmap 7.95 ( https://nmap.org )\n\
                    Nmap scan report for 192.168.35.1\nHost is up (0.00030s latency).\n\
                    MAC Address: 52:54:00:00:35:01 (QEMU virtual NIC)\n\
                    Nmap scan report for 192.168.35.142\nHost is up (0.00041s latency).\n\
                    MAC Address: 52:54:00:7A:10:02 (QEMU virtual NIC)\n\
                    Nmap scan report for 192.168.35.150\nHost is up.\n\
                    Nmap done: 256 IP addresses (3 hosts up) scanned in 2.10 seconds\n";
        assert_eq!(
            super::carded(said, "52:54:00:7a:10:02"),
            Some(Ipv4Addr::new(192, 168, 35, 142))
        );
        assert_eq!(super::carded(said, "52:54:00:7a:10:03"), None);
        // Handed a card rather than a name: six pairs of hex digits.
        assert!(super::a_card("52:54:00:7a:10:02"));
        assert!(!super::a_card("desk"));
        assert!(!super::a_card("52:54:00:7a:10"));
        assert!(!super::a_card("52:54:00:7a:10:0g"));
    }

    #[test]
    fn what_each_network_asks_is_asked_beside_the_others_and_said_in_order() {
        // Ports and echoes of the machine itself, asked as a client on a
        // wire asks them, each wire's one at a time, and the scans one
        // network at a time beside them; routes, whose limits are shared,
        // DHCP, whose client takes the wire's address, and everything else
        // after, one by one -- and every answer in its claim's place, as one
        // by one would have put it.
        use super::Asker::{Client, Scanner};
        let prober = standing(Vec::new());
        let claim = |kind: &str, fields: &[&str]| crate::claim::Claim {
            id: format!("{kind}/{}", fields.join("/")),
            live: true,
            origin: "-".to_owned(),
            kind: kind.to_owned(),
            fields: fields.iter().map(|field| (*field).to_owned()).collect(),
        };
        let claims = [
            (
                claim("port-closed", &["office", "tcp/22", "office"]),
                Some(Client("office")),
            ),
            (
                claim("port-open", &["lab", "udp/123", "office"]),
                Some(Client("lab")),
            ),
            (claim("port-open", &["office", "udp/67", "office"]), None),
            (
                claim("port-open", &["lab", "udp/67", "office"]),
                Some(Client("lab")),
            ),
            (
                claim("echo-unanswered", &["external"]),
                Some(Client("external")),
            ),
            (claim("no-route", &["lab", "external"]), None),
            (claim("routes", &["office", "external"]), None),
            (
                claim("routes", &["office", "lab", "desk", "10.0.0.9"]),
                None,
            ),
            (claim("routes", &["office", "lab", "tcp/80"]), None),
            (
                claim("exposed", &["lab", "office", "tcp/22"]),
                Some(Scanner),
            ),
            (claim("exposed", &["office", "office", "-"]), Some(Scanner)),
            (claim("ssh-audited", &["office", "office"]), None),
        ];
        for (claim, asker) in &claims {
            assert_eq!(super::asker(claim), *asker, "{}", claim.id);
        }
        let asked: Vec<&crate::claim::Claim> = claims.iter().map(|(claim, _)| claim).collect();
        let one_by_one: Vec<_> = asked.iter().map(|claim| prober.answer(claim)).collect();
        assert_eq!(
            super::answered_beside_each_other(&prober, &asked),
            one_by_one
        );
    }

    /// A prober on `sides` that has started nothing.
    fn standing(sides: Vec<super::Side>) -> super::Prober {
        super::Prober {
            sides,
            targets: std::collections::BTreeMap::new(),
            others: std::collections::BTreeMap::new(),
            own: std::collections::BTreeMap::new(),
            leased: std::collections::BTreeMap::new(),
            narrowed: std::collections::BTreeMap::new(),
            members: std::collections::BTreeMap::new(),
            running: Vec::new(),
            served: Vec::new(),
            instance_root: None,
            joined: Ok(Vec::new()),
            provided: Err("none".to_owned()),
            logins: std::collections::BTreeMap::new(),
            clients: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn a_server_a_disturbance_takes_away_is_stopped_and_started_again_as_it_was() {
        // `sleep` standing in for a server: taken away, it is not left
        // running; given back, it is started again with what it was started
        // with -- a DHCP server's leases among it. The other service's are
        // another disturbance's.
        use crate::asked::Service;
        let mut prober = standing(Vec::new());
        prober
            .serving(Service::Dhcp, &["sleep", "60"])
            .expect("started");
        prober
            .serving(Service::Dns, &["sleep", "61"])
            .expect("started");
        let first = prober.served[0].running.as_ref().expect("running").id();
        assert_eq!(prober.served(Service::Dhcp, false), Ok(1));
        assert!(prober.served[0].running.is_none());
        assert!(
            !std::path::Path::new(&format!("/proc/{first}")).exists(),
            "the server is gone, not left running"
        );
        assert!(prober.served[1].running.is_some());
        assert_eq!(prober.served(Service::Dhcp, true), Ok(1));
        let again = prober.served[0].running.as_ref().expect("running").id();
        assert_ne!(again, first);
        assert_eq!(prober.served[0].argv, ["sleep", "60"]);
        // Given back while there, it is left as it is.
        assert_eq!(prober.served(Service::Dhcp, true), Ok(1));
        assert_eq!(
            prober.served[0].running.as_ref().expect("running").id(),
            again
        );
    }

    #[test]
    fn a_session_dialed_again_moves_the_machine_where_the_world_asks_it() {
        // A provider hands a session dialed again the next address: the
        // world asks the machine there from then on, and on the public
        // network the provider's record is held to it. Only an address a
        // provider hands out moves; the world's own DHCP server hands the
        // same one again.
        let networks = networks(ROUTER).expect("read");
        let wire = |network: &str| Wire {
            network: network.to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let mut sides = plan(&networks, &[wire("uplink"), wire("isp")], &[]).expect("planned");
        sides[1].network.internet = Internet::Exposed;
        let dialed = Ipv4Addr::new(203, 0, 113, 2);
        let mut prober = standing(sides);
        prober.targets.insert("isp".to_owned(), dialed);
        prober.provided = Ok((std::path::PathBuf::from("/nonexistent"), dialed));
        let next = Ipv4Addr::new(203, 0, 113, 3);
        prober.moved("isp", next).expect("moved");
        assert_eq!(prober.sides[1].target(), Some(next));
        assert_eq!(prober.targets.get("isp"), Some(&next));
        assert!(
            matches!(&prober.provided, Ok((_, at)) if *at == next),
            "the provider's record is held to the new address"
        );
        let refused = prober.moved("uplink", next).expect_err("refused");
        assert!(refused.contains("not one a provider hands it"), "{refused}");
        assert_eq!(
            prober.sides[0].target(),
            Some(Ipv4Addr::new(198, 18, 0, 10))
        );
        assert!(prober.moved("nowhere", next).is_err());
    }

    #[test]
    fn what_a_wire_received_is_the_kernel_s_count() {
        let shown = "4: wire@if5: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue\n    \
                     link/ether 52:54:00:00:31:01 brd ff:ff:ff:ff:ff:ff\n    \
                     RX:  bytes packets errors dropped  missed   mcast\n            \
                     1286      17      0       0       0       0\n    \
                     TX:  bytes packets errors dropped carrier collsns\n             \
                     866       9      0       0       0       0\n";
        assert_eq!(super::packets_received(shown), 17);
        assert_eq!(
            super::packets_received(""),
            0,
            "nothing said, nothing counted"
        );
    }

    #[test]
    fn a_neighbour_takes_neither_the_machine_s_address_nor_one_it_hands_out() {
        let machine = Ipv4Addr::new(192, 168, 1, 254);
        assert_eq!(
            beside(machine, 24, None),
            Some(Ipv4Addr::new(192, 168, 1, 253))
        );
        let range = Some((
            Ipv4Addr::new(192, 168, 1, 200),
            Ipv4Addr::new(192, 168, 1, 253),
        ));
        assert_eq!(
            beside(machine, 24, range),
            Some(Ipv4Addr::new(192, 168, 1, 199))
        );
        // Too small to stand beside.
        assert_eq!(beside(Ipv4Addr::new(10, 0, 0, 1), 31, None), None);
        assert_eq!(
            beside(Ipv4Addr::new(10, 0, 0, 1), 30, None),
            Some(Ipv4Addr::new(10, 0, 0, 2))
        );
    }

    #[test]
    fn a_listener_takes_a_connection_and_sends_a_datagram_back() {
        use std::time::{Duration, Instant};
        // Ports the loopback has free, given back for the listener to take --
        // and taken by another test meanwhile, now and then, the tests of
        // this binary running side by side. A listener that could not take
        // its ports says so at once, and is started again on others.
        let started = Instant::now();
        let answer = loop {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "no listener answered"
            );
            let tcp = std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|taken| taken.local_addr())
                .expect("a free port")
                .port();
            let udp = std::net::UdpSocket::bind("127.0.0.1:0")
                .and_then(|taken| taken.local_addr())
                .expect("a free port")
                .port();
            let ports = vec![format!("tcp/{tcp}"), format!("udp/{udp}")];
            let (told, heard) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = told.send(listen(Ipv4Addr::LOCALHOST, &ports));
            });
            if let Some(answer) = asked((tcp, udp), &heard) {
                break answer;
            }
        };
        assert_eq!(answer, b"atomos");
        assert!(listen(Ipv4Addr::LOCALHOST, &["sctp/9".to_owned()]).is_err());
    }

    /// A connection taken on `tcp`, and the datagram sent back from `udp` --
    /// sent again until it is, the datagram port being taken after the
    /// stream port -- or nothing, once the listener says it could not take
    /// them or five seconds have passed.
    fn asked(
        (tcp, udp): (u16, u16),
        heard: &std::sync::mpsc::Receiver<Result<(), String>>,
    ) -> Option<Vec<u8>> {
        use std::time::{Duration, Instant};
        let started = Instant::now();
        let asking = std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket");
        asking
            .set_read_timeout(Some(Duration::from_millis(200)))
            .expect("a timeout");
        let mut answer = [0_u8; 16];
        while started.elapsed() < Duration::from_secs(5) {
            if heard.try_recv().is_ok() {
                return None;
            }
            if std::net::TcpStream::connect(("127.0.0.1", tcp)).is_err() {
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            asking.send_to(b"atomos", ("127.0.0.1", udp)).expect("sent");
            if let Ok((length, _)) = asking.recv_from(&mut answer) {
                return Some(answer[..length].to_vec());
            }
        }
        None
    }

    #[test]
    fn a_port_is_its_protocol_and_its_number() {
        assert_eq!(port("tcp/443"), Some(("tcp", 443)));
        assert_eq!(port("udp/5060"), Some(("udp", 5060)));
        assert_eq!(port("sctp/9"), None);
        assert_eq!(port("tcp/https"), None);
        assert_eq!(port("tcp/70000"), None);
        assert_eq!(port("443"), None);
    }

    #[test]
    fn an_audit_says_what_it_warned_about_and_nothing_it_only_noted() {
        // As ssh-audit printed it, --batch --no-colors, for an sshd before
        // the cut: two key exchanges it warns about among what it notes.
        let said = "(gen) banner: SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4\n\
            (kex) sntrup761x25519-sha512@openssh.com -- [info] available since OpenSSH 8.5\n\
            (kex) curve25519-sha256 -- [warn] does not provide protection against \
            post-quantum attacks\n\
            \x20                       `- [info] available since OpenSSH 7.4, Dropbear SSH 2018.76\n\
            (kex) curve25519-sha256@libssh.org -- [warn] does not provide protection against \
            post-quantum attacks\n\
            (key) ssh-ed25519 -- [info] available since OpenSSH 6.5, Dropbear SSH 2020.79\n\
            (rec) -curve25519-sha256-- kex algorithm to remove \n";
        assert_eq!(
            findings(said),
            "(kex) curve25519-sha256 -- [warn] does not provide protection against post-quantum \
             attacks; (kex) curve25519-sha256@libssh.org -- [warn] does not provide protection \
             against post-quantum attacks"
        );
        assert!(
            findings("(key) ssh-rsa -- [fail] using broken SHA-1 hash algorithm\n")
                .contains("[fail]")
        );
        // One that marked nothing, as when it could not connect, says its last.
        assert_eq!(
            findings("\n(gen) banner: x\ncannot connect to 10.0.0.1 port 22\n\n"),
            "ssh-audit: cannot connect to 10.0.0.1 port 22"
        );
        assert_eq!(findings(""), "ssh-audit found something and said nothing");
    }

    #[test]
    fn what_the_tls_checker_says_is_a_finding_a_line_unless_it_could_not_ask() {
        assert_eq!(checked("", true), Ok(Vec::new()));
        assert_eq!(
            checked(
                "TLS 1.2 is agreed\n\nthe group ffdhe2048 is agreed\n",
                false
            ),
            Ok(vec![
                "TLS 1.2 is agreed".to_owned(),
                "the group ffdhe2048 is agreed".to_owned()
            ])
        );
        assert_eq!(
            checked("", false),
            Err("the TLS checker found something and said nothing".to_owned())
        );
        assert_eq!(
            checked("audit-tls: 10.0.0.1:x is no address and port\n", false),
            Err("audit-tls: 10.0.0.1:x is no address and port".to_owned())
        );
    }

    #[test]
    fn a_device_is_stood_as_at_its_network_s_address_of_the_machine_s() {
        // As `atomos test` hands it: the sensor on the VPN the machine runs
        // at 10.99.0.1, a tunnel of the world's, and a device on a network the
        // machine dials, which the prober cannot stand where.
        let networks =
            networks("external\tconsumer\tpppoe\t-\texposed\t-\t52:54:00:00:30:01\tuntagged\t-\n")
                .expect("networks");
        let tunnels = super::world("tunnel\tvpn\t10.99.0.1/24\t51820\t-\n")
            .expect("the world")
            .tunnels;
        let handed = "vpn\tsensor-hall\t10.99.0.2\tcHJpdmF0ZQ==\tc2VydmVy\t51820\t10.99.0.0/24, \
                      192.168.20.0/24\nexternal\tnobody\t203.0.113.9\tcA==\tcw==\t51820\t0.0.0.0/0\n";
        let stood = devices(handed, &networks, &tunnels).expect("read");
        assert_eq!(stood.len(), 1, "{stood:?}");
        assert_eq!(stood[0].name, "sensor-hall");
        assert_eq!(
            stood[0].target,
            "10.99.0.1"
                .parse::<std::net::Ipv4Addr>()
                .expect("an address")
        );
        assert_eq!(stood[0].allowed, ["10.99.0.0/24", "192.168.20.0/24"]);
        assert_eq!(stood[0].port, 51820);
        let refused = devices("vpn\tsensor-hall\n", &networks, &tunnels).expect_err("refused");
        assert!(
            super::world("tunnel\tvpn\tnowhere\t51820\t-\n")
                .expect_err("refused")
                .contains("no address with a prefix")
        );
        assert!(refused.contains("line 1"), "{refused}");
    }

    #[test]
    fn a_neighbour_is_the_hardware_address_of_the_first_reply() {
        // As busybox's arping printed it, asked from one namespace for a veth
        // in another; and as it prints nothing answering.
        let answered = "ARPING 10.9.0.2 from 10.9.0.1 va\n\
                        Unicast reply from 10.9.0.2 [BA:09:2b:3d:06:dc] 0.007ms\n\
                        Sent 1 probe(s) (0 broadcast(s))\n\
                        Received 1 response(s) (0 request(s), 0 broadcast(s))\n";
        assert_eq!(replied(answered).as_deref(), Some("ba:09:2b:3d:06:dc"));
        let unanswered = "ARPING 10.9.0.77 from 10.9.0.1 va\n\
                          Sent 2 probe(s) (0 broadcast(s))\n\
                          Received 0 response(s) (0 request(s), 0 broadcast(s))\n";
        assert_eq!(replied(unanswered), None);
    }

    #[test]
    fn a_port_is_open_when_nmap_says_open_and_nothing_else() {
        let line = |state: &str, protocol: &str| {
            format!(
                "# Nmap 7.95 scan\nHost: 10.0.0.1 ()\tStatus: Up\nHost: 10.0.0.1 ()\tPorts: 22/{state}/{protocol}//ssh///\n"
            )
        };
        assert_eq!(open_in(&line("open", "tcp"), 22, "tcp"), Ok(true));
        for state in ["closed", "filtered", "open|filtered"] {
            assert_eq!(
                open_in(&line(state, "tcp"), 22, "tcp"),
                Ok(false),
                "{state}"
            );
        }
        // Another port, or the other protocol, is not this one.
        assert!(open_in(&line("open", "tcp"), 23, "tcp").is_err());
        assert!(open_in(&line("open", "udp"), 22, "tcp").is_err());
        assert!(open_in("# Nmap done: 1 IP address (0 hosts up)", 22, "tcp").is_err());
        // Several ports on one line.
        let several = "Host: 10.0.0.1 ()\tPorts: 53/closed/udp//domain///, 123/open/udp//ntp///\n";
        assert_eq!(open_in(several, 123, "udp"), Ok(true));
        assert_eq!(open_in(several, 53, "udp"), Ok(false));
    }

    #[test]
    fn a_connection_is_timed_as_the_middle_of_five_and_none_is_said() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let std::net::SocketAddr::V4(at) = listener.local_addr().expect("its address") else {
            panic!("an IPv4 address");
        };
        let micros = super::middle_of(at).expect("connections are made");
        assert!(micros < 1_000_000, "{micros} microseconds on the loopback");
        // Port 0, which no connection is made to: a port freed here is one
        // another test may take at once.
        let nowhere = std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 0);
        let refused = super::middle_of(nowhere).expect_err("nothing listens");
        assert!(
            refused.starts_with("no connection is made to 127.0.0.1:0: "),
            "{refused}"
        );
        drop(listener);
    }
}
