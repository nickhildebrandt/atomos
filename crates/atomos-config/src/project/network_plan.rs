// SPDX-License-Identifier: Apache-2.0

//! The project's network plan, checked across every machine of it (Q-331:
//! guards are checked across the project): what no one machine's file shows
//! wrong, because the other half is in another machine's file or in the
//! project's.
//!
//! - Each network's range is its own, and each subdomain one network's.
//! - Each fixed address is one host's on its network -- a machine's, its
//!   provider's, a `WireGuard` peer's -- and none is in the run its provider
//!   hands out.
//! - Each VLAN id is one network's among those the machines of one site are
//!   on: one id is one broadcast domain on a site's switches, and two sites'
//!   wires are apart.
//!
//! A machine's own file is held to the same where it can see both halves,
//! by its coherence checks, which a single-file machine has alone.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde_saphyr::Spanned;

use super::{Entry, Project, ProjectNetwork};
use crate::error::{Anchor, ConfigError, Contradiction, Location};
use crate::schema::networks::{mask, parse_cidr, parse_octets, parse_range};
use crate::schema::{Config, Role, at};

/// Two of the project's networks whose ranges share an address: one holds
/// the other, or they are one.
///
/// # Errors
///
/// [`ConfigError::Contradiction`] naming both ranges' lines.
pub(super) fn ranges_apart(project: &Project, path: &str) -> Result<(), ConfigError> {
    let ranges: Vec<(&ProjectNetwork, &Spanned<String>, u32, u32)> = project
        .networks
        .iter()
        .filter_map(|network| {
            let range = network.range.as_ref()?;
            let (octets, prefix) = parse_cidr(&range.value)?;
            Some((network, range, u32::from_be_bytes(octets), mask(prefix)))
        })
        .collect();
    for (index, &(network, range, base, width)) in ranges.iter().enumerate() {
        // Compared under the wider of the two masks: the narrower would miss
        // a range inside a larger one.
        let Some(&(other, theirs, ..)) =
            ranges[..index].iter().find(|&&(_, _, other, other_width)| {
                base & width.min(other_width) == other & width.min(other_width)
            })
        else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the networks {:?} and {:?} cover the same addresses",
                other.name.value, network.name.value
            ),
            primary: Anchor {
                location: at(range),
                field: "networks.range".to_owned(),
                note: format!("{:?} is {}", network.name.value, range.value),
            },
            related: vec![Anchor {
                location: at(theirs),
                field: "networks.range".to_owned(),
                note: format!("and {:?} is {}", other.name.value, theirs.value),
            }],
            remedy: "an address in the overlap is both networks': a route, a link between two \
                     sites or a peer's tunnel carries it to one of them, by the order of the \
                     routes rather than by this file -- give each network a range of its own, \
                     and two sites each their own"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// Two of the project's networks under one subdomain: a name below the
/// domain is one network's.
///
/// # Errors
///
/// [`ConfigError::Contradiction`] naming both subdomains' lines.
pub(super) fn subdomains_apart(project: &Project, path: &str) -> Result<(), ConfigError> {
    for (index, network) in project.networks.iter().enumerate() {
        let Some(subdomain) = &network.subdomain else {
            continue;
        };
        let Some((other, theirs)) = project.networks[..index].iter().find_map(|other| {
            let theirs = other
                .subdomain
                .as_ref()
                .filter(|theirs| theirs.value == subdomain.value)?;
            Some((other, theirs))
        }) else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "two networks answer under {:?}: {:?} and {:?}",
                subdomain.value, other.name.value, network.name.value
            ),
            primary: Anchor {
                location: at(subdomain),
                field: "networks.subdomain".to_owned(),
                note: format!("on {:?}", network.name.value),
            },
            related: vec![Anchor {
                location: at(theirs),
                field: "networks.subdomain".to_owned(),
                note: format!("and on {:?}", other.name.value),
            }],
            remedy: "a name below the domain resolves to one network; under two, it resolves to \
                     whichever provider answered first -- give each network a subdomain of its \
                     own"
            .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// Who holds a fixed address on a network.
#[derive(Debug, Clone, Copy)]
enum Holder<'a> {
    /// A machine, at the address its file writes.
    Machine { name: &'a str, provides: bool },
    /// The network's provider, at its range's first host, which its file
    /// does not write.
    Derived { name: &'a str },
    /// A `WireGuard` peer of the network, which the project declares.
    Peer { name: &'a str },
}

/// A fixed address on a network, its holder, and the line it is written at.
struct Held<'a> {
    network: &'a str,
    host: u32,
    holder: Holder<'a>,
    file: &'a str,
    at: Location,
}

impl Held<'_> {
    /// The holder, in a sentence.
    fn who(&self) -> String {
        match self.holder {
            Holder::Machine {
                name,
                provides: true,
            }
            | Holder::Derived { name } => format!("the provider {name}"),
            Holder::Machine { name, .. } => format!("the machine {name}"),
            Holder::Peer { name } => format!("the WireGuard peer {name}"),
        }
    }

    /// Its line, said beside one in `primary`: of its own file where that is
    /// another.
    fn anchor(&self, primary: &str) -> Anchor {
        let network = self.network;
        let (field, note) = match self.holder {
            Holder::Machine {
                name,
                provides: true,
            } => (
                "networks.address",
                format!("{name} provides {network:?} at it"),
            ),
            Holder::Machine { name, .. } => (
                "networks.address",
                format!("{name}'s address on {network:?}"),
            ),
            Holder::Derived { name } => (
                "networks.range",
                format!(
                    "its first host is {name}'s address: {name} provides {network:?} and writes \
                     none"
                ),
            ),
            Holder::Peer { name } => (
                "networks.wireguard.peers.address",
                format!("{name} sends from it through the tunnel"),
            ),
        };
        Anchor {
            location: self.at,
            field: of_its_file(self.file, primary, field),
            note,
        }
    }
}

/// A field as it is said beside a line of `primary`: prefixed by its own
/// file where that is another, as a refusal of an assembled machine says it.
fn of_its_file(file: &str, primary: &str, field: &str) -> String {
    if file == primary {
        field.to_owned()
    } else {
        format!("{file}: {field}")
    }
}

/// Every fixed address on the project's networks: each `WireGuard` peer's,
/// as the project declares it, then each machine's, as assembled -- a
/// provider's that its file does not write said of the range it is derived
/// from.
fn held<'a>(project_path: &'a str, machines: &'a [(&Entry, String, Config)]) -> Vec<Held<'a>> {
    // The peers of each tunnel a machine ends, which its own check has held
    // to be addresses: selected here rather than guarded in the loop, which
    // would be a branch nothing reaches.
    let mut held: Vec<Held<'a>> = machines
        .iter()
        .flat_map(|(_, _, config)| &config.wireguard)
        .flat_map(|access| {
            access.peers.value.iter().filter_map(move |peer| {
                Some(Held {
                    network: &access.network.value,
                    host: u32::from_be_bytes(parse_octets(&peer.address.value)?),
                    holder: Holder::Peer {
                        name: &peer.name.value,
                    },
                    file: project_path,
                    at: at(&peer.address),
                })
            })
        })
        .collect();
    for (_, path, config) in machines {
        let name = config.name.value.as_str();
        for network in &config.networks {
            let Some((octets, _)) = parse_cidr(&network.address.value) else {
                continue;
            };
            let derived = config
                .from_the_project
                .iter()
                .any(|owned| owned.field == "networks.address" && owned.at == at(&network.address));
            let (holder, file) = if derived {
                (Holder::Derived { name }, project_path)
            } else {
                (
                    Holder::Machine {
                        name,
                        provides: network.role.value == Role::Provider,
                    },
                    path.as_str(),
                )
            };
            held.push(Held {
                network: &network.name.value,
                host: u32::from_be_bytes(octets),
                holder,
                file,
                at: at(&network.address),
            });
        }
    }
    held
}

/// Each fixed address on a network one host's -- two machines', a
/// machine's and its provider's, a machine's and a `WireGuard` peer's --
/// and none in the run of addresses the network's provider hands out.
///
/// # Errors
///
/// [`ConfigError::Contradiction`] naming both lines, each in its file.
pub(super) fn addresses_held_once(
    project: &Project,
    project_path: &str,
    machines: &[(&Entry, String, Config)],
) -> Result<(), ConfigError> {
    let held = held(project_path, machines);
    for (index, here) in held.iter().enumerate() {
        let address = Ipv4Addr::from(here.host);
        let network = here.network;
        if let Some(run) = project
            .network(network)
            .and_then(|declared| declared.dhcp.as_ref())
            && parse_range(&run.value)
                .is_some_and(|(first, last)| (first..=last).contains(&here.host))
        {
            return Err(Contradiction {
                path: here.file.to_owned(),
                problem: format!(
                    "{} holds {address} on {network:?}, in the run of addresses its provider \
                     hands out",
                    here.who()
                ),
                primary: here.anchor(here.file),
                related: vec![Anchor {
                    location: at(run),
                    field: of_its_file(project_path, here.file, "networks.dhcp"),
                    note: format!("hands out {}", run.value),
                }],
                remedy: format!(
                    "the provider would hand {address} to another host while {} holds it: write \
                     an address outside {}, or shorten the run",
                    here.who(),
                    run.value
                ),
            }
            .at());
        }
        let Some(there) = held[..index]
            .iter()
            .find(|there| there.network == network && there.host == here.host)
        else {
            continue;
        };
        let provider = |holder: Holder| {
            matches!(
                holder,
                Holder::Derived { .. } | Holder::Machine { provides: true, .. }
            )
        };
        let remedy = if matches!(here.holder, Holder::Peer { .. })
            || matches!(there.holder, Holder::Peer { .. })
        {
            "a peer sends from its address through the tunnel, and a host at the same address \
             on the wire takes its replies: give one of the two an address of its own, outside \
             the run the provider hands out"
        } else if provider(here.holder) || provider(there.holder) {
            "the provider's address -- its range's first host unless its file writes one -- is \
             the gateway, resolver and clock every client on the network is told: give the \
             other machine an address of its own, or `address: dhcp`"
        } else {
            "two hosts at one address answer for it in turn, and each loses its connections to \
             the other: give one of the two machines an address of its own, or `address: dhcp`"
        };
        return Err(Contradiction {
            path: here.file.to_owned(),
            problem: format!(
                "{address} is the address of two hosts on {network:?}: {} and {}",
                there.who(),
                here.who()
            ),
            primary: here.anchor(here.file),
            related: vec![there.anchor(here.file)],
            remedy: remedy.to_owned(),
        }
        .at());
    }
    Ok(())
}

/// Each VLAN id one network's among those the machines of one site are on:
/// a site's switches carry two networks on one id as one broadcast domain.
/// Two sites' wires are apart, and each may use an id the other does -- two
/// lines of a provider that asks for VLAN 7. A machine without a site is at
/// the project's one.
///
/// # Errors
///
/// [`ConfigError::Contradiction`] naming both networks' `vlan` lines.
pub(super) fn vlans_apart_on_each_site(
    project: &Project,
    project_path: &str,
    machines: &[(&Entry, String, Config)],
) -> Result<(), ConfigError> {
    // Each site's ids: the network on it, a machine of the site on that
    // network, and the line the id is written at.
    let mut seen: BTreeMap<(&str, u16), (&str, &str, Location)> = BTreeMap::new();
    for (entry, _, config) in machines {
        let site = project.site_of(project_path, entry)?.name.value.as_str();
        let machine = config.name.value.as_str();
        for network in &config.networks {
            let Some(vlan) = &network.vlan else {
                continue;
            };
            let name = network.name.value.as_str();
            let Some(&(other, theirs, there)) = seen.get(&(site, vlan.value)) else {
                seen.insert((site, vlan.value), (name, machine, at(vlan)));
                continue;
            };
            if other == name {
                continue;
            }
            return Err(Contradiction {
                path: project_path.to_owned(),
                problem: format!(
                    "VLAN {} is two networks' at the site {site}: {other:?} and {name:?}",
                    vlan.value
                ),
                primary: Anchor {
                    location: at(vlan),
                    field: "networks.vlan".to_owned(),
                    note: format!("on {name:?}, which {machine} is on"),
                },
                related: vec![Anchor {
                    location: there,
                    field: "networks.vlan".to_owned(),
                    note: format!("and on {other:?}, which {theirs} is on"),
                }],
                remedy: "one VLAN id is one broadcast domain on a site's switches: they would \
                         carry both networks as one, and the firewall between them would not \
                         exist -- give one of the two another id. Two sites' wires are apart, \
                         and each may use an id the other does"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}
