// SPDX-License-Identifier: Apache-2.0

//! `WireGuard` against the rest of the file (Q-017, Q-132): the network an
//! access joins, whose devices its peers are, where their addresses fall, and
//! where it is reached from.

use super::{Anchor, ConfigError, Contradiction, Location, location};
use crate::schema::networks::{mask, parse_cidr, parse_octets, parse_range};
use crate::schema::wireguard::WireGuard;
use crate::schema::{Config, Network, Role};

/// Check every access against the rest of the file.
///
/// # Errors
///
/// Returns the first [`ConfigError::Contradiction`] found.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), ConfigError> {
    for access in &config.wireguard {
        let network = joined(path, config, access)?;
        a_tunnel_has_no_wire(path, access, network)?;
        peers_are_somebody_s(path, config, access)?;
        peers_sit_on_their_network(path, access, network)?;
        there_is_a_way_in(path, config, access)?;
    }
    one_access_a_port(path, config)?;
    one_tunnel_an_interface(path, config)?;
    not_built_yet(path, config)
}

/// What of the block is not built yet is refused rather than built without
/// it: a configuration that validated and booted with half its VPN would say
/// something untrue about itself. Every access is built, with peers whose keys
/// are written; a key the build makes comes with step 5 of
/// docs/planning/wireguard.md. Last, so that everything else about the block
/// is checked first.
fn not_built_yet(path: &str, config: &Config) -> Result<(), ConfigError> {
    let generated = config.wireguard.iter().find_map(|access| {
        Some((
            access,
            access.peers.value.iter().find(|peer| peer.generated())?,
        ))
    });
    let Some((access, peer)) = generated else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: location(&peer.key),
        field: "wireguard.peers.key".to_owned(),
        problem: "a key the build makes is not built yet".to_owned(),
        expected: "what is built: docs/planning/wireguard.md".to_owned(),
        found: format!("the access to {:?}", access.network.value),
        remedy: "for now, write the public key the device made; what a generated device's \
                 file says is asked in Q-158"
            .to_owned(),
    }
    .at())
}

/// Each tunnel beside a wire is an interface of its own, named after its
/// network as far as the kernel's fifteen characters go: two networks whose
/// names are alike that far would be one interface.
fn one_tunnel_an_interface(path: &str, config: &Config) -> Result<(), ConfigError> {
    let beside: Vec<(&WireGuard, String)> = config
        .wireguard
        .iter()
        .filter_map(|access| {
            let network = config
                .networks
                .iter()
                .find(|network| network.name.value == access.network.value)?;
            Some((access, config.beside(network)?))
        })
        .collect();
    for (index, (access, device)) in beside.iter().enumerate() {
        let Some((earlier, _)) = beside[..index].iter().find(|(_, other)| other == device) else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the accesses to {:?} and {:?} would both be the interface {device}",
                earlier.network.value, access.network.value
            ),
            primary: anchor(location(&access.network), "wireguard.network", "this one"),
            related: vec![anchor(
                location(&earlier.network),
                "wireguard.network",
                "and this one",
            )],
            remedy: "an interface's name is fifteen characters at most, and the tunnel beside a \
                     network is its name shortened to twelve and -wg: rename one of the two \
                     networks so that their first twelve characters differ"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// The network an access joins: declared, and one this machine runs — the
/// peers become its clients, and only here is anything handed out or decided.
fn joined<'a>(
    path: &str,
    config: &'a Config,
    access: &WireGuard,
) -> Result<&'a Network, ConfigError> {
    let Some(network) = config
        .networks
        .iter()
        .find(|network| network.name.value == access.network.value)
    else {
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the WireGuard access joins {:?}, which no network is called",
                access.network.value
            ),
            primary: anchor(
                location(&access.network),
                "wireguard.network",
                "joined here",
            ),
            related: Vec::new(),
            remedy: format!(
                "an access joins a network and never creates one (Q-017): declare it under \
                 `networks` — one with a wire, or one of the VPN's own with no vlan — or name \
                 one that is there. {}",
                super::firewall::known_networks(config)
            ),
        }
        .at());
    };
    if network.role.value != Role::Provider {
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the WireGuard access joins {:?}, a network this machine does not run",
                network.name.value
            ),
            primary: anchor(
                location(&access.network),
                "wireguard.network",
                "joined here",
            ),
            related: vec![anchor(
                location(&network.role),
                "networks.role",
                "somebody else runs it",
            )],
            remedy: "the peers become the network's clients, and on a network somebody else \
                     runs this machine hands out nothing and decides nothing: join one it runs, \
                     or declare a network of the VPN's own"
                .to_owned(),
        }
        .at());
    }
    Ok(network)
}

/// A network of the VPN's own — the one an access joins with no VLAN — is no
/// wire's: nothing hands out its addresses, and no socket carries it.
fn a_tunnel_has_no_wire(
    path: &str,
    access: &WireGuard,
    network: &Network,
) -> Result<(), ConfigError> {
    if network.vlan.is_some() {
        return Ok(());
    }
    let (field, here, what) = if let Some(dhcp) = &network.dhcp {
        (
            "networks.dhcp",
            location(&dhcp.range),
            "a pool on a network no wire carries: each peer's address is written with it",
        )
    } else if let Some(port) = &network.port {
        (
            "networks.port",
            location(port),
            "a socket for a network no wire carries",
        )
    } else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{:?} is the WireGuard access's network of its own, and {what}",
            network.name.value
        ),
        primary: anchor(here, field, "here"),
        related: vec![anchor(
            location(&access.network),
            "wireguard.network",
            "a tunnel, because this access names it with no vlan",
        )],
        remedy: "remove it from the network; or, for a network with a wire whose clients the \
                 peers join, give the network its vlan"
            .to_owned(),
    }
    .at())
}

/// A peer is a person's device, and the person is an account here.
fn peers_are_somebody_s(
    path: &str,
    config: &Config,
    access: &WireGuard,
) -> Result<(), ConfigError> {
    for peer in &access.peers.value {
        if config
            .users
            .iter()
            .any(|user| user.name.value == peer.user.value)
        {
            continue;
        }
        let known: Vec<&str> = config
            .users
            .iter()
            .map(|user| user.name.value.as_str())
            .collect();
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the peer {:?} is the device of {:?}, which no account is called",
                peer.name.value, peer.user.value
            ),
            primary: anchor(location(&peer.user), "wireguard.peers.user", "named here"),
            related: Vec::new(),
            remedy: if known.is_empty() {
                "declare the person under `users`: a device belongs to somebody this file \
                 knows"
                    .to_owned()
            } else {
                format!(
                    "declare the person under `users`, or name one there: {}",
                    known.join(", ")
                )
            },
        }
        .at());
    }
    Ok(())
}

/// A peer is another host on the network it joins: inside it, not at the
/// machine's own address nor at the network's or its broadcast address, out
/// of its pool — which would hand the address to somebody else — and at an
/// address of its own.
fn peers_sit_on_their_network(
    path: &str,
    access: &WireGuard,
    network: &Network,
) -> Result<(), ConfigError> {
    // A network this machine runs has an address with a prefix: level one
    // refused the rest, and every peer's address parsed there too.
    let Some((octets, prefix)) = parse_cidr(&network.address.value) else {
        return Ok(());
    };
    let mask = mask(prefix);
    let own = u32::from_be_bytes(octets);
    let base = own & mask;
    let pool = network
        .dhcp
        .as_ref()
        .and_then(|dhcp| Some((dhcp, parse_range(&dhcp.range.value)?)));
    let mut seen: Vec<(u32, Location)> = Vec::new();
    for peer in &access.peers.value {
        let Some(address) = parse_octets(&peer.address.value).map(u32::from_be_bytes) else {
            continue;
        };
        let here = anchor(
            location(&peer.address),
            "wireguard.peers.address",
            &format!("{} for {:?}", peer.address.value, peer.name.value),
        );
        let (problem, there, remedy) = if address & mask != base {
            (
                format!("{} is not on {:?}", peer.address.value, network.name.value),
                anchor(
                    location(&network.address),
                    "networks.address",
                    &format!("{:?} is {}", network.name.value, network.address.value),
                ),
                "the peer joins the network, and is one of its hosts: give it an address in \
                 the network's range",
            )
        } else if address == own {
            (
                format!(
                    "{} is this machine's own address on {:?}",
                    peer.address.value, network.name.value
                ),
                anchor(
                    location(&network.address),
                    "networks.address",
                    "this machine's",
                ),
                "a peer is another host: give it an address of its own",
            )
        } else if prefix <= 30 && (address == base || address == base | !mask) {
            (
                format!(
                    "{} is the network or broadcast address of {:?}",
                    peer.address.value, network.name.value
                ),
                anchor(
                    location(&network.address),
                    "networks.address",
                    &format!("{:?} is {}", network.name.value, network.address.value),
                ),
                "no host sends from either: give the peer an address of its own",
            )
        } else if let Some((dhcp, _)) =
            pool.filter(|(_, (first, last))| (*first..=*last).contains(&address))
        {
            (
                format!(
                    "{} is in the pool {:?} hands out",
                    peer.address.value, network.name.value
                ),
                anchor(
                    location(&dhcp.range),
                    "networks.dhcp.range",
                    &format!("hands out {}", dhcp.range.value),
                ),
                "DHCP would give the address to another host while the peer has it: give the \
                 peer one outside the range",
            )
        } else if let Some((_, there)) = seen.iter().find(|(other, _)| *other == address) {
            (
                format!("{} is two peers' address", peer.address.value),
                anchor(*there, "wireguard.peers.address", "the other's"),
                "each device has an address of its own, which it is known by",
            )
        } else {
            seen.push((address, location(&peer.address)));
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem,
            primary: here,
            related: vec![there],
            remedy: remedy.to_owned(),
        }
        .at());
    }
    Ok(())
}

/// An access is reached from outside, over the public network; a machine
/// with none has nowhere to open its port.
fn there_is_a_way_in(path: &str, config: &Config, access: &WireGuard) -> Result<(), ConfigError> {
    if config
        .networks
        .iter()
        .any(|network| network.marked_public().is_some())
    {
        return Ok(());
    }
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the WireGuard access to {:?} is reached from outside, and no network is the \
             public one",
            access.network.value
        ),
        primary: anchor(
            location(&access.network),
            "wireguard.network",
            "an access here",
        ),
        related: Vec::new(),
        remedy: "mark the network this machine reaches the world through `public: true`: its \
                 port is opened there and nowhere else"
            .to_owned(),
    }
    .at())
}

/// One port is one access: two on the same port would be one socket asked to
/// be two servers.
fn one_access_a_port(path: &str, config: &Config) -> Result<(), ConfigError> {
    for (index, access) in config.wireguard.iter().enumerate() {
        let Some(earlier) = config.wireguard[..index]
            .iter()
            .find(|earlier| earlier.port_or_default() == access.port_or_default())
        else {
            continue;
        };
        let at = |access: &WireGuard| {
            access
                .port
                .as_ref()
                .map_or_else(|| location(&access.network), location)
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the accesses to {:?} and {:?} both answer on port {}",
                earlier.network.value,
                access.network.value,
                access.port_or_default()
            ),
            primary: anchor(at(access), "wireguard.port", "this one"),
            related: vec![anchor(at(earlier), "wireguard.port", "and this one")],
            remedy: "give each access a port of its own — 51820 is WireGuard's own, and the \
                     next is as good"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

fn anchor(location: Location, field: &str, note: &str) -> Anchor {
    Anchor {
        location,
        field: field.to_owned(),
        note: note.to_owned(),
    }
}
