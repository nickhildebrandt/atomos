// SPDX-License-Identifier: Apache-2.0

//! What a machine's new version requires of another's (updateorder §2.1,
//! the version requirement's first source): a machine whose new derived
//! facts name something that only another machine's new facts give -- a
//! network or its VLAN, an address, a name, a firewall opening let through,
//! a link's peer -- does not work until that machine runs its new version.
//! Read from the two versions' assembled machines, never written.
//!
//! Each fact is read where the project's assembly put it: a provider's
//! networks and the addresses every machine holds; what `introduce` told a
//! machine of its provider -- the address, the resolver, the clock, the
//! domain -- and the openings the provider lets through from one client to
//! another (Q-492); each end's half of a link; what a backup hub and the
//! machines it pulls know of each other; a cluster's members.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_port::Protocol;

use crate::schema::Config;
use crate::schema::networks::{Role, Served};

/// A fact one machine's derived configuration gives and another's names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fact {
    /// A network as its provider runs it: its VLAN, where the switch on
    /// the other side carries it by one. Its range is in the addresses its
    /// machines are told.
    Network {
        /// Its name.
        name: String,
        /// Its VLAN, where it has one.
        vlan: Option<u16>,
    },
    /// An address a machine holds on a network, without its prefix length.
    Address {
        /// The network.
        network: String,
        /// The address.
        address: String,
    },
    /// A name a provider answers: the clock it serves, the domain of a
    /// network's names.
    Name(String),
    /// A port a machine opens on a network whose provider keeps its clients
    /// apart, which the provider lets through from the others (Q-492).
    Opening {
        /// The machine that answers on it, by its host name.
        machine: String,
        /// The network.
        network: String,
        /// TCP or UDP.
        protocol: Protocol,
        /// The port.
        port: u16,
    },
    /// One end of a link, as the other end knows it.
    Peer {
        /// The link.
        link: String,
        /// The end's machine.
        machine: String,
        /// Its address on the tunnel.
        address: String,
        /// The port both ends answer on.
        port: u16,
    },
}

impl fmt::Display for Fact {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Network { name, vlan: None } => write!(formatter, "network {name}"),
            Self::Network {
                name,
                vlan: Some(vlan),
            } => write!(formatter, "network {name} on VLAN {vlan}"),
            Self::Address { network, address } => {
                write!(formatter, "address {address} on {network}")
            }
            Self::Name(name) => write!(formatter, "the name {name}"),
            Self::Opening {
                machine,
                network,
                protocol,
                port,
            } => write!(
                formatter,
                "{}/{port} of {machine} let through on {network}",
                protocol.word()
            ),
            Self::Peer {
                link,
                machine,
                address,
                port,
            } => write!(
                formatter,
                "{machine} as the peer of {link}, at {address}, port {port}"
            ),
        }
    }
}

/// One machine's new version requiring another's.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Requirement {
    /// The machine whose new version requires, by its entry's name.
    pub machine: String,
    /// The machine whose new version it requires.
    pub requires: String,
    /// What it names that only that machine's new version gives.
    pub fact: Fact,
}

/// As a line of an explanation reads it.
impl fmt::Display for Requirement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} requires the new version of {}: {}",
            self.machine, self.requires, self.fact
        )
    }
}

/// Every machine of `new` whose facts name something another machine's
/// facts give in `new` and did not in `old` -- each version's machines
/// assembled ([`super::super::assemble_every`]) -- with what: a machine new
/// in `new` gives everything it gives anew.
#[must_use]
pub fn requires(old: &[&Config], new: &[&Config]) -> BTreeSet<Requirement> {
    let given_before: BTreeMap<String, BTreeSet<Fact>> = old
        .iter()
        .map(|config| (config.name.value.to_string(), gives(config)))
        .collect();
    let given_now: Vec<(String, BTreeSet<Fact>)> = new
        .iter()
        .map(|config| {
            let name = config.name.value.to_string();
            let before = given_before.get(&name);
            let anew = gives(config)
                .into_iter()
                .filter(|fact| before.is_none_or(|before| !before.contains(fact)))
                .collect();
            (name, anew)
        })
        .collect();
    let mut required = BTreeSet::new();
    for config in new {
        let machine = config.name.value.to_string();
        for fact in names(config) {
            for (giver, anew) in &given_now {
                if *giver != machine && anew.contains(&fact) {
                    required.insert(Requirement {
                        machine: machine.clone(),
                        requires: giver.clone(),
                        fact: fact.clone(),
                    });
                }
            }
        }
    }
    required
}

/// What `config` gives the others: the networks it provides, the addresses
/// it holds, the names it answers, the openings it lets through, its ends
/// of links.
fn gives(config: &Config) -> BTreeSet<Fact> {
    let mut given = BTreeSet::new();
    let domain = config.domain.as_ref().map(|domain| domain.value.as_str());
    for network in &config.networks {
        let on = &network.name.value;
        if let Some(address) = network.own_address() {
            given.insert(address_on(on, address));
        }
        if network.role.value != Role::Provider {
            continue;
        }
        given.insert(network_of(network));
        given.extend(
            config
                .served_address(network)
                .map(|address| address_on(on, address)),
        );
        given.extend(
            domain
                .and_then(|domain| network.names_domain(domain))
                .map(Fact::Name),
        );
        given.extend(
            Some(network)
                .filter(|network| network.serves(Served::Ntp))
                .and_then(|network| crate::schema::time::served_name(config, network))
                .map(Fact::Name),
        );
        for neighbour in &network.neighbours {
            given.extend(neighbour.openings.iter().map(|opening| Fact::Opening {
                machine: neighbour.name.clone(),
                network: on.clone(),
                protocol: opening.protocol,
                port: opening.port,
            }));
        }
    }
    for end in &config.links {
        given.insert(Fact::Peer {
            link: end.name.clone(),
            machine: config.name.value.to_string(),
            address: end
                .address
                .split_once('/')
                .map_or(end.address.as_str(), |(address, _)| address)
                .to_owned(),
            port: end.port.get(),
        });
    }
    given
}

/// What `config` names of the others: the networks it is on, what its
/// providers told it, the openings it needs let through, its links' peers,
/// its backup hub or the machines it pulls, its cluster's members.
fn names(config: &Config) -> BTreeSet<Fact> {
    let mut named = BTreeSet::new();
    for network in &config.networks {
        if network.role.value == Role::Provider {
            continue;
        }
        let on = &network.name.value;
        named.insert(network_of(network));
        if let Some(by) = &network.named_by {
            named.insert(address_on(on, by.address.clone()));
            named.extend(by.resolver.clone().map(|resolver| address_on(on, resolver)));
            named.extend(by.clock.clone().map(Fact::Name));
            named.extend(by.domain.clone().map(Fact::Name));
        }
        named.extend(
            network
                .gateway
                .as_ref()
                .map(|gateway| address_on(on, gateway.value.clone())),
        );
    }
    let apart: BTreeSet<&str> = config
        .networks
        .iter()
        .filter(|network| network.kept_apart_by_its_provider)
        .map(|network| network.name.value.as_str())
        .collect();
    named.extend(
        crate::openings::openings(config)
            .into_iter()
            .filter(|opening| apart.contains(opening.network()))
            .map(|opening| Fact::Opening {
                machine: config.host_name().to_owned(),
                network: opening.network().to_owned(),
                protocol: opening.protocol(),
                port: opening.port(),
            }),
    );
    for end in &config.links {
        named.insert(Fact::Peer {
            link: end.name.clone(),
            machine: end.peer.name.clone(),
            address: end.peer.address.clone(),
            port: end.port.get(),
        });
    }
    if let Some(backup) = &config.backup {
        named.extend(
            backup
                .to
                .iter()
                .map(|hub| address_on(&hub.network, hub.address.clone())),
        );
        named.extend(
            backup
                .holding
                .iter()
                .flat_map(|holding| &holding.sources)
                .map(|source| address_on(&source.network, source.address.clone())),
        );
    }
    if let Some(cluster) = &config.cluster {
        named.extend(
            cluster
                .others(&config.name.value.to_string())
                .map(|member| address_on(&cluster.network, member.address.clone())),
        );
    }
    named
}

/// `network` as its provider runs it and its machines are on it.
fn network_of(network: &crate::schema::networks::Network) -> Fact {
    Fact::Network {
        name: network.name.value.clone(),
        vlan: network.vlan.as_ref().map(|vlan| vlan.value),
    }
}

/// `address` on the network `on`.
fn address_on(on: &str, address: String) -> Fact {
    Fact::Address {
        network: on.to_owned(),
        address,
    }
}
