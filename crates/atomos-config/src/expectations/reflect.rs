// SPDX-License-Identifier: Apache-2.0

//! What the reflector of multicast DNS and SSDP claims (roadmap M5.68,
//! network-isolation research section 5.3): asked by the prober as devices
//! on two networks meet, each claim derived from the one derivation of what
//! is reflected, [`crate::reflection::pairs`].
//!
//! - `reflect:mdns/<S>/<T>`: a service announced on `S` at a port `T` may
//!   reach is seen in `T` with its SRV, TXT and A records; one at a port the
//!   pair lacks is not.
//! - `reflect:one_way/<S>/<T>`: where nothing lets `S` reach `T`, what is
//!   announced on `T` is not seen in `S`.
//! - `reflect:same_network/<N>`: within a network that keeps its clients
//!   apart, a client announcing an opening of a machine of the project's --
//!   the machine's address and port, a foreign client speaking for it -- is
//!   not seen by the network's other clients: a reach of one host admits
//!   what the host says of itself alone (decision 0284). A sender's address
//!   on a link can be forged, which the isolation of the port it is on
//!   prevents, not the reflector.
//! - `reflect:ssdp/<S>/<T>`: a device on `S` whose `LOCATION` port `T` may
//!   reach is announced into `T` and found by a search from `T`; one whose
//!   port the pair lacks is not, and an Internet Gateway Device never is.
//! - `reflect:rate/<N>`: a flood of announcements from one device on `N`
//!   is held to one sender's budget, while another device's announcement
//!   still passes -- where `N` announces into another network, whose route
//!   lets any of its devices be heard; within a network only its hosts'
//!   own announcements pass, which no client can stand for, and the
//!   budgets there are the reflector's own tests'.
//!
//! Each is broken on the running machine by what it says the reflector
//! follows -- its table, `/usr/lib/atomos/reflect/table.json` on the
//! verified root, never written: a copy of it with the allowance taken
//! away (or, for `one_way`, the reverse pair added) laid over it for the
//! reflector's unit alone, by a drop-in's `BindReadOnlyPaths=`, and the
//! unit started again over it -- but `same_network`, which no table makes
//! untrue: that a device's speaking for another is withheld is the
//! reflector's own rule, shown able to fail by its own tests.

use super::{
    BROKEN_DROP_IN, Breaker, Check, DropIn, Expectation, Level, Origin, Outcome, Section, Why,
    quoted,
};
use crate::reflection::{MDNS_UNIT, Pair, Reach, SSDP_UNIT, TABLE, pairs};
use crate::schema::Config;
use crate::schema::firewall::{Port, Protocol};

/// A discovery protocol the reflector passes between networks
/// ([`Check::Reflected`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Discovery {
    /// Multicast DNS with DNS-SD (RFC 6762, RFC 6763).
    Mdns,
    /// SSDP (`UPnP` Device Architecture 2.0, section 1).
    Ssdp,
}

impl Discovery {
    /// How the wire writes it: `mdns` or `ssdp`, as the reflector's
    /// instances are named.
    #[must_use]
    pub fn written(self) -> &'static str {
        match self {
            Self::Mdns => "mdns",
            Self::Ssdp => "ssdp",
        }
    }
}

/// A service a device announces in a [`Check::Reflected`]: at `port`, and
/// at `host` -- a machine of the project's -- or, where `None`, at the
/// announcing device's own address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announced {
    /// The port it is announced at; by SSDP a TCP port, its `LOCATION`'s.
    pub port: Port,
    /// The address it is announced at, where it is not the announcer's
    /// own.
    pub host: Option<String>,
}

impl Announced {
    /// How the wire writes it: the port, `tcp/631`, and where it names a
    /// host, `@` and the address after it: `tcp/22@10.0.1.20`.
    #[must_use]
    pub fn written(&self) -> String {
        match &self.host {
            Some(host) => format!("{}@{host}", self.port.written()),
            None => self.port.written(),
        }
    }
}

/// The port a service is announced at where a pair reaches every port:
/// IPP's, as a printer announces itself.
const ANNOUNCED_WHERE_EVERY_PORT: u16 = 631;

/// Every claim of the reflector's, in the order of its pairs: none where
/// nothing is reflected.
#[must_use]
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let pairs = pairs(config);
    let mut out = Vec::new();
    for pair in pairs.iter().filter(|pair| pair.announcer != pair.listener) {
        let origin = route_origin(config, pair);
        let seen = first_port(pair);
        let unseen = lacked(pair, seen);
        out.push(mdns(pair, seen, unseen, origin.clone()));
        if !pairs
            .iter()
            .any(|other| other.announcer == pair.listener && other.listener == pair.announcer)
        {
            out.push(one_way(pair, seen, origin.clone()));
        }
        if let Some(seen) = first_tcp_port(pair) {
            out.push(ssdp(pair, seen, lacked(pair, seen), origin));
        }
    }
    out.extend(
        pairs
            .iter()
            .filter(|pair| pair.announcer == pair.listener)
            .filter_map(|pair| same_network(config, pair)),
    );
    let mut flooded: Vec<&str> = Vec::new();
    for pair in pairs.iter().filter(|pair| pair.announcer != pair.listener) {
        if flooded.contains(&pair.announcer.as_str()) {
            continue;
        }
        flooded.push(&pair.announcer);
        out.push(rate(config, pair));
    }
    out
}

/// `reflect:mdns/<S>/<T>`: `seen` passed, `unseen` -- where the pair lacks
/// a port of `seen`'s protocol at all -- withheld.
fn mdns(pair: &Pair, seen: Port, unseen: Option<Port>, origin: Origin) -> Expectation {
    Expectation {
        id: format!("reflect:mdns/{}/{}", pair.announcer, pair.listener),
        level: Level::Four,
        origin,
        check: Check::Reflected {
            protocol: Discovery::Mdns,
            announcer: pair.announcer.clone(),
            listener: pair.listener.clone(),
            seen: Some(Announced {
                port: seen,
                host: None,
            }),
            unseen: unseen.map(|port| Announced { port, host: None }),
        },
        breaker: without_the_port(MDNS_UNIT, pair, seen, met(pair, seen, unseen)),
    }
}

/// `reflect:one_way/<S>/<T>`: what `T` announces at `port` is not seen in
/// `S`, broken by the pair the other way added.
fn one_way(pair: &Pair, port: Port, origin: Origin) -> Expectation {
    Expectation {
        id: format!("reflect:one_way/{}/{}", pair.announcer, pair.listener),
        level: Level::Four,
        origin,
        check: Check::Reflected {
            protocol: Discovery::Mdns,
            announcer: pair.listener.clone(),
            listener: pair.announcer.clone(),
            seen: None,
            unseen: Some(Announced { port, host: None }),
        },
        breaker: turned_round(pair),
    }
}

/// `reflect:ssdp/<S>/<T>`: a device at the TCP port `seen` passed and
/// found, one at `unseen` -- where the pair lacks a TCP port at all -- and
/// a gateway at `seen` not.
fn ssdp(pair: &Pair, seen: Port, unseen: Option<Port>, origin: Origin) -> Expectation {
    Expectation {
        id: format!("reflect:ssdp/{}/{}", pair.announcer, pair.listener),
        level: Level::Four,
        origin,
        check: Check::Reflected {
            protocol: Discovery::Ssdp,
            announcer: pair.announcer.clone(),
            listener: pair.listener.clone(),
            seen: Some(Announced {
                port: seen,
                host: None,
            }),
            unseen: unseen.map(|port| Announced { port, host: None }),
        },
        breaker: without_the_port(SSDP_UNIT, pair, seen, met(pair, seen, unseen)),
    }
}

/// `reflect:same_network/<N>`: the first opening the pair within `N`
/// reaches, announced by a client of `N` -- the prober -- at the machine's
/// address and port, not seen by another.
fn same_network(config: &Config, pair: &Pair) -> Option<Expectation> {
    let (announced, origin) = opening(config, pair)?;
    Some(Expectation {
        id: format!("reflect:same_network/{}", pair.announcer),
        level: Level::Four,
        origin,
        check: Check::Reflected {
            protocol: Discovery::Mdns,
            announcer: pair.announcer.clone(),
            listener: pair.listener.clone(),
            seen: None,
            unseen: Some(announced),
        },
        breaker: Breaker::Unbreakable(
            Why::Elsewhere,
            "no table makes the reflector pass what one device says of another's address: it \
             holds a reach of one host to what the host says of itself, whatever the table, and \
             atomos-reflect's tests show a device speaking for a host withheld",
        ),
    })
}

/// The first opening of a machine of the project's that a pair within a
/// network reaches, as it is announced, and where the machine is entered
/// in the project file; none where the pair reaches no machine's port,
/// which a pair [`crate::reflection::pairs`] makes within a network
/// always does.
fn opening(config: &Config, pair: &Pair) -> Option<(Announced, Origin)> {
    let (host, port) = pair.reach.iter().find_map(|reach| {
        let host = reach.host.clone()?;
        let (protocol, number) = *reach.ports.as_ref()?.first()?;
        Some((host, port_of(protocol, number)))
    })?;
    let entered = config
        .networks
        .iter()
        .filter(|network| network.name.value == pair.announcer)
        .flat_map(|network| &network.neighbours)
        .find(|neighbour| neighbour.address() == Some(host.as_str()))
        .map(|neighbour| neighbour.entered);
    Some((
        Announced {
            port,
            host: Some(host),
        },
        Origin::in_the_project("machines.name", entered),
    ))
}

/// `reflect:rate/<N>`, on the announcer of `pair`, a pair between two
/// networks, its first: a flood of what the pair reaches first, heard in its
/// listener.
fn rate(config: &Config, pair: &Pair) -> Expectation {
    let port = first_port(pair);
    Expectation {
        id: format!("reflect:rate/{}", pair.announcer),
        level: Level::Four,
        origin: route_origin(config, pair),
        check: Check::ReflectedUnderFlood {
            announcer: pair.announcer.clone(),
            listener: pair.listener.clone(),
            announced: Announced { port, host: None },
        },
        // Nothing of the flood passed, nor the other device's announcement
        // at the same port: what the listener waited for never came.
        breaker: without_the_port(MDNS_UNIT, pair, port, Outcome::Silent),
    }
}

/// Where a pair between two networks comes from: the route from its
/// listener to its announcer, at its line; the routes in general where
/// there is none, which a pair [`crate::reflection::pairs`] makes between
/// two networks always has.
fn route_origin(config: &Config, pair: &Pair) -> Origin {
    config
        .firewall
        .routes
        .iter()
        .find(|route| route.from.value == pair.listener && route.to.value == pair.announcer)
        .map_or_else(
            || Origin::defaulted("firewall.routes"),
            |route| Origin::placed("firewall.routes.from", &route.from),
        )
}

/// A port of the configuration's, of `protocol` and `number`.
fn port_of(protocol: Protocol, number: u16) -> Port {
    match protocol {
        Protocol::Tcp => Port::tcp(number),
        Protocol::Udp => Port::udp(number),
    }
}

/// The first port the pair reaches at any address of its announcer's --
/// [`ANNOUNCED_WHERE_EVERY_PORT`] where it reaches every one.
fn first_port(pair: &Pair) -> Port {
    pair.reach
        .iter()
        .filter(|reach| reach.host.is_none())
        .find_map(|reach| match &reach.ports {
            None => Some(Port::tcp(ANNOUNCED_WHERE_EVERY_PORT)),
            Some(ports) => ports
                .first()
                .map(|(protocol, number)| port_of(*protocol, *number)),
        })
        .unwrap_or(Port::tcp(ANNOUNCED_WHERE_EVERY_PORT))
}

/// The first TCP port the pair reaches at any address of its announcer's
/// -- what an SSDP device's `LOCATION` names -- or none where it reaches
/// UDP alone.
fn first_tcp_port(pair: &Pair) -> Option<Port> {
    pair.reach
        .iter()
        .filter(|reach| reach.host.is_none())
        .find_map(|reach| match &reach.ports {
            None => Some(Port::tcp(ANNOUNCED_WHERE_EVERY_PORT)),
            Some(ports) => ports
                .iter()
                .find(|(protocol, _)| *protocol == Protocol::Tcp)
                .map(|(_, number)| Port::tcp(*number)),
        })
}

/// Whether the pair reaches `port` at any address of its announcer's.
fn reaches(pair: &Pair, port: Port) -> bool {
    pair.reach.iter().any(|Reach { host, ports }| {
        host.is_none()
            && ports.as_ref().is_none_or(|ports| {
                ports
                    .iter()
                    .any(|(protocol, number)| *protocol == port.protocol && *number == port.number)
            })
    })
}

/// The next port above `seen`, of its protocol, the pair does not reach
/// at any address of its announcer's; none where it reaches every one.
fn lacked(pair: &Pair, seen: Port) -> Option<Port> {
    (seen.number.checked_add(1)?..=u16::MAX)
        .map(|number| port_of(seen.protocol, number))
        .find(|port| !reaches(pair, *port))
}

/// The breaker of a claim that the reflector passes `port` for `pair`: the
/// table, copied with the port -- as it writes it, `"tcp/631"`, or
/// `"every"` where the pair reaches every port of its announcer's --
/// replaced by the next port no reach of the pair names
/// ([`passed_instead`]), laid over the table for `unit` alone, and the unit
/// started again. Mended by the drop-in and the copy taken away and the
/// unit started again over the table as built. What its claim meets while
/// broken is `outcome`, which the claim's asking says ([`met`]).
fn without_the_port(unit: &str, pair: &Pair, port: Port, outcome: Outcome) -> Breaker {
    let instead = passed_instead(pair, port).written();
    let every = pair
        .reach
        .iter()
        .any(|reach| reach.host.is_none() && reach.ports.is_none());
    let script = if every {
        format!("s#\"every\"#[\"{instead}\"]#g")
    } else {
        format!("s#\"{}\"#\"{instead}\"#g", port.written())
    };
    laid_over(unit, &script, &format!("\"{instead}\""), outcome)
}

/// The port [`without_the_port`] has the reflector pass for `pair` in
/// `port`'s place: the next one above it, or else below it, that no reach
/// of the pair names -- `port` itself where every one is named.
fn passed_instead(pair: &Pair, port: Port) -> Port {
    (port.number.saturating_add(1)..=u16::MAX)
        .chain(1..port.number)
        .map(|number| port_of(port.protocol, number))
        .find(|other| !named_by(pair, *other))
        .unwrap_or(port)
}

/// What a claim that `seen` is passed for `pair`, and `unseen` withheld,
/// meets while [`without_the_port`] breaks it: another answer where the
/// port passed instead is `unseen`'s, which is then passed where nothing
/// lets it be reached -- else no answer, as nothing of `seen` comes.
fn met(pair: &Pair, seen: Port, unseen: Option<Port>) -> Outcome {
    if unseen == Some(passed_instead(pair, seen)) {
        Outcome::Otherwise
    } else {
        Outcome::Silent
    }
}

/// Whether any reach of `pair`, at any address, names `port`.
fn named_by(pair: &Pair, port: Port) -> bool {
    pair.reach.iter().any(|reach| {
        reach.ports.as_ref().is_some_and(|ports| {
            ports
                .iter()
                .any(|(protocol, number)| *protocol == port.protocol && *number == port.number)
        })
    })
}

/// The breaker of `reflect:one_way`: the table, copied with the pair the
/// other way added -- reaching every port -- laid over the table for the
/// multicast DNS unit alone, and the unit started again. Its claim meets
/// another answer: what is to be withheld, passed.
fn turned_round(pair: &Pair) -> Breaker {
    let reverse = format!(
        "\"announcer\": \"{}\", \"listener\": \"{}\"",
        pair.listener, pair.announcer
    );
    laid_over(
        MDNS_UNIT,
        &format!(
            "s#\"pairs\": \\[#\"pairs\": [{{{reverse}, \"reach\": [{{\"ports\": \"every\"}}]}},#"
        ),
        &reverse,
        Outcome::Otherwise,
    )
}

/// The breaker that lays a copy of the reflector's table, changed by the
/// `sed` script `script` -- which must have written `written` into it --
/// over the table for `unit` alone, and starts the unit again: its claim
/// meets `outcome`.
fn laid_over(unit: &str, script: &str, written: &str, outcome: Outcome) -> Breaker {
    let instance = unit
        .split_once('@')
        .and_then(|(_, rest)| rest.split_once('.'))
        .map_or("reflect", |(instance, _)| instance);
    let copy = format!("/run/atomos-broken-reflect-{instance}.json");
    let drop_in = DropIn::new(unit, BROKEN_DROP_IN);
    let laid = drop_in.laid(&[(
        Section::Service,
        &format!("BindReadOnlyPaths={copy}:{TABLE}\n"),
    )]);
    let taken = drop_in.taken();
    let (copied, table, unit) = (quoted(&copy), quoted(TABLE), quoted(unit));
    Breaker::Commands {
        breaks: format!(
            "sed {} {table} > {copied} && grep -qF {} {copied} && chmod 0644 {copied} && {laid} \
             && systemctl restart {unit}",
            quoted(script),
            quoted(written),
        ),
        mends: format!("{taken} && rm -f {copied} && systemctl restart {unit}"),
        outcome,
    }
}

#[cfg(test)]
mod tests {
    use super::{Origin, first_tcp_port, opening, route_origin, same_network};
    use crate::reflection::{Pair, Reach};
    use crate::schema::firewall::{Port, Protocol};

    /// A pair from `announcer` to `listener` reaching `reach`.
    fn pair(announcer: &str, listener: &str, reach: Reach) -> Pair {
        Pair {
            announcer: announcer.to_owned(),
            listener: listener.to_owned(),
            reach: vec![reach],
            because: "a test's".to_owned(),
        }
    }

    #[test]
    fn a_pair_within_a_network_that_reaches_no_machine_s_port_makes_no_claim() {
        // Technique: equivalence partitioning of a pair within a network by
        // what it reaches -- no host, a host at every port, a host at a
        // port -- the first two no pair `reflection::pairs` makes. Oracle:
        // the claims' specification (decision 0284): a claim within a
        // network names the machine and the port it announces, so a pair
        // that names neither makes none, rather than a claim of nothing.
        let config = crate::recommended::alone("gw.atomos.yaml", "gw", "").expect("a machine");
        let tcp_631 = Some(vec![(Protocol::Tcp, 631)]);
        for reach in [
            Reach {
                host: None,
                ports: tcp_631.clone(),
            },
            Reach {
                host: Some("10.0.1.20".to_owned()),
                ports: None,
            },
        ] {
            let within = pair("lan", "lan", reach);
            assert_eq!(opening(&config, &within), None, "{within:?}");
            assert_eq!(same_network(&config, &within), None, "{within:?}");
        }
        let within = pair(
            "lan",
            "lan",
            Reach {
                host: Some("10.0.1.20".to_owned()),
                ports: tcp_631,
            },
        );
        let (announced, origin) = opening(&config, &within).expect("an opening");
        assert_eq!(announced.host.as_deref(), Some("10.0.1.20"));
        assert_eq!(announced.port.written(), "tcp/631");
        // The machine is entered nowhere in a configuration of no project.
        assert_eq!(origin.line(), None);
    }

    #[test]
    fn a_pair_between_networks_without_its_route_comes_from_the_routes_in_general() {
        // Technique: error guessing -- a pair no route makes, which
        // `reflection::pairs` never does. Oracle: §6, a claim names what it
        // came from: the routes in general where no route is its own.
        let config = crate::recommended::alone("gw.atomos.yaml", "gw", "").expect("a machine");
        let between = pair(
            "printers",
            "office",
            Reach {
                host: None,
                ports: None,
            },
        );
        assert_eq!(
            route_origin(&config, &between),
            Origin::defaulted("firewall.routes")
        );
    }

    #[test]
    fn a_pair_that_reaches_udp_alone_has_no_port_ssdp_announces_at() {
        // Technique: equivalence partitioning of what a pair between
        // networks reaches -- UDP alone, as a route that carries `vpn`
        // does (protocols.md: IPsec's, OpenVPN's and WireGuard's servers
        // answer over UDP), UDP before TCP, every port -- each asked of a
        // pair as the table holds one. Oracle: C1 -- SSDP's `LOCATION` is
        // reached over TCP, at the first TCP port, and at none where the
        // pair reaches UDP alone.
        let reaching = |ports| pair("printers", "office", Reach { host: None, ports });
        assert_eq!(
            first_tcp_port(&reaching(Some(vec![(Protocol::Udp, 5060)]))),
            None
        );
        assert_eq!(
            first_tcp_port(&reaching(Some(vec![
                (Protocol::Udp, 5060),
                (Protocol::Tcp, 5061)
            ])))
            .map(Port::written),
            Some("tcp/5061".to_owned())
        );
        assert_eq!(
            first_tcp_port(&reaching(None)).map(Port::written),
            Some("tcp/631".to_owned())
        );
    }
}
