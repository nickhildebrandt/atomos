// SPDX-License-Identifier: Apache-2.0

//! What the reflector reflects (roadmap M5.68, Q-492): for each pair of an
//! announcing network and a listening one this machine provides, what the
//! listener may reach of the announcer -- derived once, here, from the
//! firewall's own allowances, never from a second place to write them.
//!
//! A device sees an announcement only if it may reach what is announced
//! (network-isolation research section 5.1). Between two networks, what a
//! listener reaches is a route from it to the announcer, narrowed by the
//! route's `ports`; within one isolated network, it is the openings of the
//! project's machines on it that its clients reach through this machine
//! ([`openings::hairpins`]). The pair is one way: a route from `office` to
//! `printers` reflects the printers' announcements into `office` and
//! `office`'s questions into `printers`, and nothing of `office` into
//! `printers`.
//!
//! Only a network this machine provides, with a wire, takes part: multicast
//! DNS and SSDP live on one link, a tunnel carries no multicast, and a
//! network the internet is behind is somebody else's (Q-330). The
//! reflector's module writes this as the program's table; the claims are
//! derived from the same pairs.

use crate::openings::{self, Hairpin};
use crate::schema::Config;
use crate::schema::firewall::Protocol;
use crate::schema::networks::{Internet, Network, Role};

/// Where the reflector's program is on a machine: put there by the build
/// where anything is reflected, at its role's place in the one table of
/// programs, a service's.
pub const PROGRAM: &str = atomos_programs::REFLECT.path;

/// Where the reflector's table is on a machine: on the verified root,
/// written by the build alone where anything is reflected, and given to
/// the program as its second argument.
pub const TABLE: &str = "/usr/lib/atomos/reflect/table.json";

/// The instance that reflects multicast DNS.
pub const MDNS_UNIT: &str = "atomos-reflect@mdns.service";

/// The instance that reflects SSDP.
pub const SSDP_UNIT: &str = "atomos-reflect@ssdp.service";

/// A network that takes part: its name, the machine's address on it, the
/// prefix length, and its pair's other addresses on it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Reflected {
    /// Its name, which is also its interface's.
    pub name: String,
    /// The machine's address on it, without its prefix length.
    pub address: [u8; 4],
    /// Its prefix length.
    pub prefix: u8,
    /// The other addresses of its routers where the machine is a member of
    /// a router pair (decision 0128): the pair's virtual address and the
    /// partner's own, from which the partner's reflector sends; empty on a
    /// machine of no pair.
    pub routers: Vec<[u8; 4]>,
    /// Where the machine's file names it: what its reflection is opened by.
    pub entered: atomos_yaml::Location,
}

/// What `listener`'s clients may reach of `announcer`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pair {
    /// The network whose announcements are reflected.
    pub announcer: String,
    /// The network they are reflected into.
    pub listener: String,
    /// What the listener may reach there: any one of these.
    pub reach: Vec<Reach>,
    /// Why, for whoever reads the table or a claim: the route, or the
    /// machines' openings.
    pub because: String,
}

/// One allowance of a pair.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Reach {
    /// The one address it reaches, a machine of the project's; `None` for
    /// any address of the announcer's network, which a route reaches.
    pub host: Option<String>,
    /// The ports it reaches there; `None` for every TCP and UDP port, as a
    /// route without `ports` permits (Q-255).
    pub ports: Option<Vec<(Protocol, u16)>>,
}

/// Whether `network` takes part in reflection: provided here, with a wire
/// of its own, the internet not behind it.
fn takes_part(config: &Config, network: &Network) -> bool {
    network.role.value == Role::Provider
        && network.internet() == Internet::None
        && !config.is_tunnel(network)
        && network.address.value.fixed().is_some()
}

/// The networks that take part in at least one pair, in the order the
/// configuration declares them.
#[must_use]
pub fn networks(config: &Config) -> Vec<Reflected> {
    networks_of(config, &pairs(config))
}

/// The networks of `config` that take part in one of `paired`, its pairs
/// ([`pairs`]), for a caller that has them already.
#[must_use]
pub fn networks_of(config: &Config, paired: &[Pair]) -> Vec<Reflected> {
    config
        .networks
        .iter()
        .filter(|network| {
            paired.iter().any(|pair| {
                pair.announcer == network.name.value || pair.listener == network.name.value
            })
        })
        .filter_map(|network| {
            let (address, prefix) = network.address.value.fixed()?.cidr();
            Some(Reflected {
                name: network.name.value.clone(),
                address,
                prefix,
                routers: routers_on(config, &network.name.value)
                    .iter()
                    .filter_map(|router| router.parse::<std::net::Ipv4Addr>().ok())
                    .map(|router| router.octets())
                    .collect(),
                entered: network.name.defined,
            })
        })
        .collect()
}

/// The other addresses of `network`'s routers, as the configuration
/// writes them: where the machine is a member of a pair, the pair's
/// virtual address there and the partner's own.
fn routers_on<'c>(config: &'c Config, network: &str) -> Vec<&'c str> {
    config
        .pair
        .iter()
        .filter_map(|pair| pair.on(network))
        .flat_map(|shared| [shared.address.as_str(), shared.partner.as_str()])
        .collect()
}

/// Every pair, sorted: one for each route between two networks that take
/// part, its listener the route's source; and one within each isolated
/// network whose clients reach a machine of the project's on it. Empty
/// where nothing is reflected, and the reflector is then not installed.
#[must_use]
pub fn pairs(config: &Config) -> Vec<Pair> {
    let taking_part = |name: &str| {
        config
            .networks
            .iter()
            .any(|network| network.name.value == name && takes_part(config, network))
    };
    let mut out: Vec<Pair> = Vec::new();
    for route in &config.firewall.routes {
        let (listener, announcer) = (&route.from.value, &route.to.value);
        if listener == announcer || !taking_part(listener) || !taking_part(announcer) {
            continue;
        }
        let ports = openings::carried(route).map(|mut listed| {
            listed.sort();
            listed
        });
        merge(
            &mut out,
            announcer,
            listener,
            Reach { host: None, ports },
            format!("the route from {listener} to {announcer}"),
        );
    }
    for hairpin in openings::hairpins(config) {
        if !taking_part(&hairpin.network)
            || !reflectable(&hairpin)
            || routers_on(config, &hairpin.network).contains(&hairpin.address.as_str())
        {
            continue;
        }
        let network = hairpin.network.clone();
        merge(
            &mut out,
            &network,
            &network,
            Reach {
                host: Some(hairpin.address.clone()),
                ports: Some(vec![(hairpin.protocol, hairpin.port)]),
            },
            format!("the openings of the project's machines on {network}"),
        );
    }
    for pair in &mut out {
        pair.reach = joined(std::mem::take(&mut pair.reach));
    }
    out.sort();
    out
}

/// Whether a machine's opening on an isolated network is announced to the
/// network's clients: one every client reaches, never one narrowed to a
/// single sender (a backup's hub, a failover partner), which is a line
/// between two machines and no service of the network's. A hairpin is
/// only ever on an isolated network ([`openings::hairpins`]).
fn reflectable(hairpin: &Hairpin) -> bool {
    hairpin.source.is_none()
}

/// `reach` added to the pair from `announcer` to `listener`, made where
/// there is none yet, `because` its reason. Every reach of one pair has
/// the same reason: a pair between two networks is a route's, written once
/// for the two, and one within a network is its machines' openings'.
fn merge(out: &mut Vec<Pair>, announcer: &str, listener: &str, reach: Reach, because: String) {
    if let Some(pair) = out
        .iter_mut()
        .find(|pair| pair.announcer == announcer && pair.listener == listener)
    {
        pair.reach.push(reach);
        return;
    }
    out.push(Pair {
        announcer: announcer.to_owned(),
        listener: listener.to_owned(),
        reach: vec![reach],
        because,
    });
}

/// The reaches of one pair joined: one for each host, its ports together --
/// every port where any reach of it has every port -- in order.
fn joined(reach: Vec<Reach>) -> Vec<Reach> {
    let mut out: Vec<Reach> = Vec::new();
    for one in reach {
        match out.iter_mut().find(|kept| kept.host == one.host) {
            Some(kept) => {
                kept.ports = match (kept.ports.take(), one.ports) {
                    (Some(mut ports), Some(more)) => {
                        ports.extend(more);
                        ports.sort();
                        ports.dedup();
                        Some(ports)
                    }
                    _ => None,
                };
            }
            None => out.push(one),
        }
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::{Reach, joined};
    use crate::schema::firewall::Protocol;

    #[test]
    fn the_reaches_of_one_host_join_to_what_either_reaches() {
        // Technique: equivalence partitioning of two reaches of one host by
        // their ports -- listed and listed, listed and every port -- the
        // second no pair a project's assembly lets through, which refuses
        // two entries of one route. Oracle: the forward chain, which
        // accepts what any rule permits: the union of the ports, in order,
        // or every port where one reach has every one.
        let reach = |ports: Option<Vec<(Protocol, u16)>>| Reach { host: None, ports };
        assert_eq!(
            joined(vec![
                reach(Some(vec![(Protocol::Udp, 5353)])),
                reach(Some(vec![(Protocol::Tcp, 631), (Protocol::Udp, 5353)])),
            ]),
            [reach(Some(vec![
                (Protocol::Tcp, 631),
                (Protocol::Udp, 5353)
            ]))]
        );
        assert_eq!(
            joined(vec![reach(Some(vec![(Protocol::Tcp, 631)])), reach(None)]),
            [reach(None)]
        );
    }
}
