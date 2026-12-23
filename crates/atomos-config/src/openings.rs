// SPDX-License-Identifier: Apache-2.0

//! What this machine answers on, on each network: every port the ruleset
//! opens, decided once (§11c).
//!
//! The firewall writes its rules from this, each with the ceiling of what it
//! is for; the claims hold the machine to it -- that what answers at its
//! address on a network, asked from that network, is this and nothing else.
//! Two writers of one list would be two lists.

use crate::schema::Config;
use crate::schema::firewall::{Protocol, Route, parse_port};
use crate::schema::networks::{Internet, Network, Role};
use crate::schema::update::RECEIVE_PORT;

/// What an opening is for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Of {
    /// The resolver this machine runs, over UDP.
    Resolver,
    /// The same, over TCP, for an answer too long for one packet.
    ResolverOverTcp,
    /// The addresses this machine hands out.
    Dhcp,
    /// The clock this machine keeps.
    Clock,
    /// The keys of its clock, over NTS (Q-263).
    ClockKeys,
    /// SSH.
    Ssh,
    /// The receiver of the versions an administrator pushes (decision
    /// 0098).
    Receiver,
    /// A `WireGuard` access, by the network it makes.
    WireGuard(String),
    /// A link between sites, by its name (Q-274).
    Link(String),
    /// A service of the operator's own, by its name (M3.22).
    Service(String),
    /// The backup's endpoint, for the one address that may log in there:
    /// its hub pulling, or a machine of the hub's fetching its backups back
    /// (Q-454). Accepted from that address alone.
    Backup(String),
    /// The lease updates and heartbeats of a router pair's DHCP servers
    /// (decision 0128), from the partner's address alone: the address.
    Failover(String),
    /// The reflector of multicast DNS and SSDP (roadmap M5.68): what it
    /// hears on a network that takes part in a pair
    /// ([`crate::reflection::networks`]), and the answers to the searches it
    /// sends into an announcing one ([`REFLECTOR_SEARCH_PORT`]).
    Reflector,
}

/// One port, on one network, for one reason.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Opening {
    /// The logical network it may be reached from, which is also the
    /// interface name once the hardware is assigned.
    pub from: String,
    /// TCP or UDP.
    pub protocol: Protocol,
    /// The port.
    pub port: u16,
    /// Why it is open, in a few words, for whoever reads the ruleset on a
    /// running machine.
    pub because: String,
    /// What it is for.
    pub of: Of,
}

/// The port SSH answers on. Not configurable: a non-standard port is
/// obscurity, and the firewall already decides who may reach it.
pub const SSH_PORT: u16 = 22;

/// The port the SSDP reflector sends its searches from, on each network
/// whose announcements it reflects, and the answers come back to: an SSDP
/// device answers a search at the port it came from (UDA 2.0 section
/// 1.3.3), and the connection tracker takes no answer from a device's own
/// address for the reply to a search sent to the group, so the port is
/// opened there. Above Linux's ephemeral range, 32768 to 60999
/// (`net.ipv4.ip_local_port_range`), so that nothing else on the router is
/// handed it as its source port and answered there; and the reflector's
/// alone.
pub const REFLECTOR_SEARCH_PORT: u16 = 61_900;

/// IPv6's link-local addresses: the neighbours on one link, which no router
/// forwards. What an opening narrowed to its network's subnet accepts of
/// IPv6 ([`within`]).
pub const LINK_LOCAL: &str = "fe80::/10";

/// The subnet an opening on `network` is accepted from, where it is narrowed
/// to one: on a network the internet is behind and does not reach into
/// (Q-330), its own IPv4 subnet -- beside [`LINK_LOCAL`], and never an IPv6
/// address from beyond the link. Behind a router that translates addresses,
/// IPv4 is shielded and IPv6 often is not, and a machine never relies on
/// somebody else's firewall alone. `None` on every other network, where the
/// interface is what an opening is accepted on.
#[must_use]
pub fn within(config: &Config, network: &str) -> Option<String> {
    config
        .networks
        .iter()
        .find(|declared| declared.name.value == network)
        .filter(|declared| declared.internet() == Internet::Outbound)
        .and_then(Network::inward_subnet)
}

/// What a network this machine provides is served on: its resolver, its
/// addresses where it hands them out, its clock.
fn served(config: &Config) -> Vec<Opening> {
    let mut out = Vec::new();
    for network in &config.networks {
        if network.role.value != Role::Provider {
            continue;
        }
        for (protocol, port, because, of) in [
            (
                Protocol::Udp,
                53,
                "the resolver this machine runs",
                Of::Resolver,
            ),
            (
                Protocol::Tcp,
                53,
                "the same, for an answer too long for one packet",
                Of::ResolverOverTcp,
            ),
            (
                Protocol::Udp,
                67,
                "the addresses this machine hands out",
                Of::Dhcp,
            ),
            (
                Protocol::Udp,
                123,
                "the clock this machine keeps",
                Of::Clock,
            ),
            // NTS beside it: a machine that serves a network has the
            // domain the internal CA vouches for (Q-263, Q-278).
            (
                Protocol::Tcp,
                crate::schema::time::NTS_KE,
                "the keys of the clock this machine keeps, over NTS",
                Of::ClockKeys,
            ),
        ] {
            if of == Of::Dhcp && network.dhcp.is_none() {
                continue;
            }
            out.push(Opening {
                from: network.name.value.clone(),
                protocol,
                port,
                because: because.to_owned(),
                of,
            });
        }
    }
    out
}

/// The networks this machine answers an echo on (Q-255): the ones it serves
/// -- never one the internet is behind, which is always a network somebody
/// else runs (Q-330). An echo is how a client asks whether the machine that
/// gave it its address is there.
#[must_use]
pub fn echoed(config: &Config) -> Vec<&str> {
    config
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
        .map(|network| network.name.value.as_str())
        .collect()
}

/// The networks an administrator's `atomos publish` reaches this machine's
/// receiver from (decision 0098), on [`RECEIVE_PORT`], where the receiver
/// runs, and none otherwise: [`Config::pushed_from`]. One list for the
/// openings and the claims.
#[must_use]
pub fn pushed_from(config: &Config) -> Vec<&str> {
    if !config.receives_pushes() {
        return Vec::new();
    }
    config.pushed_from()
}

/// Everything the configuration asks to be reachable on this machine, and
/// nothing else -- sorted, so that two configurations asking for the same
/// thing open it the same way and are cached alike (§13).
#[must_use]
pub fn openings(config: &Config) -> Vec<Opening> {
    let mut out = served(config);

    if let Some(ssh) = &config.ssh {
        for network in &ssh.reachable_from.value {
            out.push(Opening {
                from: network.value.clone(),
                protocol: Protocol::Tcp,
                port: SSH_PORT,
                because: "ssh, which this file asked for".to_owned(),
                of: Of::Ssh,
            });
        }
    }

    // The receiver of pushed versions, on each network that reaches it.
    for network in pushed_from(config) {
        out.push(Opening {
            from: network.to_owned(),
            protocol: Protocol::Tcp,
            port: RECEIVE_PORT,
            because: "the versions an administrator pushes, over mutual TLS".to_owned(),
            of: Of::Receiver,
        });
    }

    // Each service of the operator's own, once for every port on every
    // network it names (M3.22) -- the one the internet reaches into among
    // them, where the configuration names it (Q-336).
    for service in &config.services {
        for (port, _) in service.ports() {
            for network in &service.reachable_from {
                out.push(Opening {
                    from: network.value.clone(),
                    protocol: port.protocol,
                    port: port.number,
                    because: format!("service {}, which this file asked for", service.name.value),
                    of: Of::Service(service.name.value.clone()),
                });
            }
        }
    }

    // The backup's endpoint, on each network its hub or a machine it pulls
    // reaches it from, and from that one address alone (Q-454): the key
    // that may log in there says the same, and the endpoint is reached by
    // nobody else.
    if let Some(backup) = &config.backup {
        let reached = backup
            .to
            .iter()
            .map(|hub| (hub.network.clone(), hub.address.clone()))
            .chain(backup.holding.iter().flat_map(|holding| {
                holding
                    .sources
                    .iter()
                    .map(|source| (source.network.clone(), source.address.clone()))
            }));
        for (network, address) in reached {
            out.push(Opening {
                from: network,
                protocol: Protocol::Tcp,
                port: crate::schema::backup::PORT,
                because: format!("the backup's endpoint, for {address} alone"),
                of: Of::Backup(address),
            });
        }
    }

    // A pair's DHCP failover, on each network it hands addresses out on,
    // from the partner's own address there alone (decision 0128): its
    // certificate says the rest, and nothing else on the network reaches the
    // listener.
    if let Some(pair) = &config.pair {
        for shared in config.failovers() {
            out.push(Opening {
                from: shared.network.clone(),
                protocol: Protocol::Tcp,
                port: crate::project::FAILOVER_PORT,
                because: format!(
                    "DHCP failover, for {} at {} alone",
                    pair.partner, shared.partner
                ),
                of: Of::Failover(shared.partner.clone()),
            });
        }
    }

    // Each WireGuard access, from the network the internet reaches into and
    // nowhere else: its port is what the outside reaches it on (Q-132) --
    // from each, where the machine goes out by several (Q-272), as the one
    // it is reached by is the one its way out is.
    for public in config
        .networks
        .iter()
        .filter(|network| network.marked_exposed().is_some())
    {
        for access in &config.wireguard {
            out.push(Opening {
                from: public.name.value.clone(),
                protocol: Protocol::Udp,
                port: access.port_or_default(),
                because: format!("WireGuard into {}", access.network.value),
                of: Of::WireGuard(access.network.value.clone()),
            });
        }
        // And each link's, which its other end reaches it on -- or answers
        // on, where this end is the one that dials (Q-274).
        for link in &config.links {
            out.push(Opening {
                from: public.name.value.clone(),
                protocol: Protocol::Udp,
                port: link.port,
                because: format!("WireGuard link {} to {}", link.name, link.peer.name),
                of: Of::Link(link.name.clone()),
            });
        }
    }

    out.extend(reflected(config));

    out.sort();
    out.dedup();
    out
}

/// What the reflector hears (roadmap M5.68): multicast DNS and SSDP on each
/// network that takes part in a pair, and the answers to its searches on
/// each one whose announcements it reflects -- nothing where nothing is
/// reflected, where it is not installed.
fn reflected(config: &Config) -> Vec<Opening> {
    let pairs = crate::reflection::pairs(config);
    let mut out = Vec::new();
    for network in crate::reflection::networks_of(config, &pairs) {
        for (port, because) in [
            (MDNS_PORT, "the reflector's multicast DNS"),
            (SSDP_PORT, "the reflector's SSDP"),
        ] {
            out.push(Opening {
                from: network.name.clone(),
                protocol: Protocol::Udp,
                port,
                because: because.to_owned(),
                of: Of::Reflector,
            });
        }
        if pairs.iter().any(|pair| pair.announcer == network.name) {
            out.push(Opening {
                from: network.name,
                protocol: Protocol::Udp,
                port: REFLECTOR_SEARCH_PORT,
                because: "the answers to the SSDP searches the reflector sends".to_owned(),
                of: Of::Reflector,
            });
        }
    }
    out
}

/// Multicast DNS's port (RFC 6762 section 3).
pub const MDNS_PORT: u16 = 5353;

/// SSDP's port (UDA 2.0 section 1.1.2).
pub const SSDP_PORT: u16 = 1900;

/// One client of a network whose clients are kept apart reaching a machine
/// of the project on it, through this machine, its provider (Q-492): what
/// the provider lets through from one client to another, and nothing else.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hairpin {
    /// The network, which is also its interface.
    pub network: String,
    /// The machine reached, by its host name.
    pub machine: String,
    /// Its address there.
    pub address: String,
    /// TCP or UDP.
    pub protocol: Protocol,
    /// The port.
    pub port: u16,
    /// The one client it is let through from, where the machine's opening is
    /// narrowed to one.
    pub source: Option<String>,
    /// Why the machine opens it.
    pub because: String,
}

impl Hairpin {
    /// What a packet is matched by, as the ruleset writes it and `nft list
    /// ruleset` prints it: its sender where the opening is narrowed to one,
    /// the machine's address and the port.
    #[must_use]
    pub fn matched(&self) -> String {
        let source = self
            .source
            .as_ref()
            .map_or_else(String::new, |source| format!("ip saddr {source} "));
        format!(
            "{source}ip daddr {} {} dport {}",
            self.address,
            self.protocol.word(),
            self.port
        )
    }
}

/// What `route` carries (Q-255): `None` for every TCP and UDP port, as a
/// route naming no `ports` permits, else the ports it names, each once, in
/// the order it names them. The one reading of a route's ports: the
/// firewall's forward chain and the reflector's pairs (decision 0284) both
/// take it, so that what crosses and what is announced across never
/// drift apart.
#[must_use]
pub fn carried(route: &Route) -> Option<Vec<(Protocol, u16)>> {
    if route.ports.is_empty() {
        return None;
    }
    let mut out: Vec<(Protocol, u16)> = Vec::new();
    // Level one accepted every port, so each one parses.
    for port in route
        .ports
        .iter()
        .filter_map(|port| parse_port(&port.value))
    {
        if !out.contains(&(port.protocol, port.number)) {
            out.push((port.protocol, port.number));
        }
    }
    Some(out)
}

/// What this machine lets through from one client of a network it provides
/// to another, where the network keeps its clients apart (Q-492): each
/// opening of every machine of the project on it, at that machine's address
/// there -- read from the machine's own openings, told as the project is
/// assembled ([`crate::project::Neighbour::openings`]), never written twice.
/// Sorted, each once.
#[must_use]
pub fn hairpins(config: &Config) -> Vec<Hairpin> {
    let mut out = Vec::new();
    for network in config
        .networks
        .iter()
        .filter(|network| network.keeps_clients_apart())
    {
        for neighbour in &network.neighbours {
            let Some(address) = neighbour.address() else {
                continue;
            };
            for reached in &neighbour.openings {
                out.push(Hairpin {
                    network: network.name.value.clone(),
                    machine: neighbour.name.clone(),
                    address: address.to_owned(),
                    protocol: reached.protocol,
                    port: reached.port,
                    source: reached.source.clone(),
                    because: reached.because.clone(),
                });
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::carried;
    use crate::schema::firewall::{Protocol, Route};

    #[test]
    fn a_port_a_route_names_twice_is_carried_once_in_the_order_written() {
        // Technique: boundary value -- a port written twice in one entry,
        // which a project's assembly refuses ("is written twice in one
        // entry") and the entry as read still holds. Oracle: `carried`'s
        // contract, the one reading the forward chain and the reflector's
        // pairs share: each port once, in the order the route names them;
        // none for a route that names none, every port.
        let route = |text: &str| -> Route {
            atomos_yaml::read(text).unwrap_or_else(|error| panic!("{}", crate::parser_said(&error)))
        };
        assert_eq!(
            carried(&route(
                "from: a\nto: c\nports: [tcp/631, udp/5353, tcp/631]\n"
            )),
            Some(vec![(Protocol::Tcp, 631), (Protocol::Udp, 5353)])
        );
        assert_eq!(carried(&route("from: a\nto: c\n")), None);
    }
}
