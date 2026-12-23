// SPDX-License-Identifier: Apache-2.0

//! `WireGuard` against the rest of the file (Q-017, Q-132): the network an
//! access joins, where its peers' addresses fall, and
//! where it is reached from.

use atomos_port::{Port, Protocol};

use super::{Anchor, Contradiction, Error, Location, location};
use crate::openings::Of;
use crate::schema::Config;
use crate::schema::firewall::overlaps;
use crate::schema::networks::{Network, parse_octets, parse_range};
use crate::schema::wireguard::{Tunnel, WireGuard};

/// Check every access against the rest of the file.
///
/// # Errors
///
/// Returns the first [`Error::Contradiction`] found.
pub(super) fn validate(
    path: &str,
    config: &Config,
    judged: &super::claims::Judged<'_>,
) -> Result<(), Error> {
    // Each access is assembled from a network this machine provides: the
    // peers become its clients.
    for (access, network) in config.wireguard.iter().filter_map(|access| {
        config
            .networks
            .iter()
            .find(|network| network.name.value == access.network.value)
            .map(|network| (access, network))
    }) {
        a_tunnel_has_no_wire(path, access, network)?;
        peers_sit_on_their_network(path, access, network)?;
        there_is_a_way_in(path, config, access)?;
        a_whole_tunnel_has_a_way_out(path, config, access)?;
    }
    one_access_a_port(path, config, judged)?;
    a_written_link_port_is_its_own(path, config, judged)?;
    one_tunnel_an_interface(path, config)?;
    a_generated_peer_knows_where_to_reach(path, config)
}

/// A peer that sends everything through the tunnel (Q-197) has the machine
/// as its way out: a route from its network to the public one. A device told
/// to send everything here with nowhere for it to go would reach nothing at
/// all.
fn a_whole_tunnel_has_a_way_out(
    path: &str,
    config: &Config,
    access: &WireGuard,
) -> Result<(), Error> {
    let Some((peer, tunnel)) = access.peers.value.iter().find_map(|peer| {
        let tunnel = peer
            .tunnel
            .as_ref()
            .filter(|tunnel| tunnel.value == Tunnel::Full)?;
        (!way_out(config, &access.network.value)).then_some((peer, tunnel))
    }) else {
        return Ok(());
    };
    let public = config
        .exposed_network()
        .map_or("the network the internet reaches into", |network| {
            network.name.value.as_str()
        });
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{:?} is to send everything through the tunnel, and nothing routes it from {:?} to \
             {public}",
            peer.name.value, access.network.value
        ),
        primary: Anchor {
            file: None,
            location: location(tunnel),
            field: "wireguard.peers.tunnel".to_owned(),
            note: "full: everything through the tunnel".to_owned(),
        },
        related: Vec::new(),
        remedy: format!(
            "route {:?} to {public} under `firewall.routes` -- or take `tunnel: full` out, and \
             the network alone goes through the tunnel",
            access.network.value
        ),
    }
    .at())
}

/// Whether `network` is routed to the network the internet reaches into.
fn way_out(config: &Config, network: &str) -> bool {
    config.exposed_network().is_some_and(|public| {
        config
            .firewall
            .routes
            .iter()
            .any(|route| route.from.value == network && route.to.value == public.name.value)
    })
}

/// A device whose pair the build makes is handed a file that says where it
/// reaches this machine (Q-158): the instance's `domain`, which `dyndns` keeps
/// pointing here -- where it is no name set aside for use inside a network,
/// which nothing on the internet answers -- else the exposed network's fixed
/// address. Where the file can say neither, there is no way in, and the build
/// refuses rather than hand over a file that leads nowhere.
fn a_generated_peer_knows_where_to_reach(path: &str, config: &Config) -> Result<(), Error> {
    if config.reached_at().is_some() {
        return Ok(());
    }
    let generated = config.wireguard.iter().find_map(|access| {
        Some((
            access,
            access.peers.value.iter().find(|peer| peer.generated())?,
        ))
    });
    let Some((access, peer)) = generated else {
        return Ok(());
    };
    let related = config
        .domain
        .as_ref()
        .map(|domain| Anchor {
            file: None,
            location: location(domain),
            field: "domain".to_owned(),
            note: format!(
                "{}: a name for inside, which nothing on the internet answers",
                domain.value
            ),
        })
        .into_iter()
        .collect();
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the device {:?} on {:?} is to be handed a file that says where it reaches this \
             machine, and nothing says where",
            peer.name.value, access.network.value
        ),
        primary: Anchor {
            file: None,
            location: location(&peer.key),
            field: "wireguard.peers.key".to_owned(),
            note: "generate: the build makes its pair and its file".to_owned(),
        },
        related,
        remedy: "make the instance's `domain` a public one, which `dyndns` keeps pointing here \
                 where the address changes -- not one set aside for inside, such as \
                 `home.arpa` -- or give the exposed network a fixed address; or write the \
                 public key the device made, whose file is the device's own"
            .to_owned(),
    }
    .at())
}

/// Each tunnel beside a wire is an interface of its own, named after its
/// network as far as the kernel's fifteen characters go: two networks whose
/// names are alike that far would be one interface.
fn one_tunnel_an_interface(path: &str, config: &Config) -> Result<(), Error> {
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

/// A network of the VPN's own — the one an access joins with no VLAN — is no
/// wire's: nothing hands out its addresses, and no socket carries it.
fn a_tunnel_has_no_wire(path: &str, access: &WireGuard, network: &Network) -> Result<(), Error> {
    if network.vlan.is_some() {
        return Ok(());
    }
    let (field, here, what) = if let Some(dhcp) = &network.dhcp {
        (
            "networks.dhcp",
            location(&dhcp.range),
            "a pool on a network no wire carries: each peer's address is written with it",
        )
    } else if let Some(port) = &network.socket {
        (
            "networks.socket",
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

/// A peer is another host on the network it joins: inside it, not at the
/// machine's own address nor at the network's or its broadcast address, out
/// of its pool — which would hand the address to somebody else — and at an
/// address of its own.
fn peers_sit_on_their_network(
    path: &str,
    access: &WireGuard,
    network: &Network,
) -> Result<(), Error> {
    // A network this machine runs has an address with a prefix: level one
    // refused the rest, and every peer's address parsed there too.
    let Some(fixed) = network.address.value.fixed() else {
        return Ok(());
    };
    let own = u32::from(fixed.host());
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
        let (problem, there, remedy) = if !fixed.holds(address.into()) {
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
        } else if fixed.prefix() <= 30
            && (address == u32::from(fixed.first()) || address == u32::from(fixed.last()))
        {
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

/// An access is reached from outside, over a network the internet reaches
/// into; a machine with none has nowhere to open its port.
fn there_is_a_way_in(path: &str, config: &Config, access: &WireGuard) -> Result<(), Error> {
    if config
        .networks
        .iter()
        .any(|network| network.marked_exposed().is_some())
    {
        return Ok(());
    }
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the WireGuard access to {:?} is reached from outside, and the internet reaches \
             into no network",
            access.network.value
        ),
        primary: anchor(
            location(&access.network),
            "wireguard.network",
            "an access here",
        ),
        related: Vec::new(),
        remedy: "write `internet: exposed` on the network the internet reaches this machine \
                 by: its port is opened there and nowhere else. Behind somebody else's router \
                 that translates addresses, nothing reaches in until that router forwards the \
                 port"
            .to_owned(),
    }
    .at())
}

/// One port is one access: two on the same port would be one socket asked to
/// be two servers, and an access on a port one of atomos's programs answers
/// on would find it taken and not start. Whether they would is the kernel's
/// rule ([`overlaps`]): an access binds its UDP port on every address
/// of both families. A query over the judgement ([`super::claims`]): the
/// access's claim on its port contradicts another's, or a program's behind
/// atomos's openings.
fn one_access_a_port(
    path: &str,
    config: &Config,
    judged: &super::claims::Judged<'_>,
) -> Result<(), Error> {
    use super::claims::Holder;
    let at = |access: &WireGuard| {
        access
            .port
            .as_ref()
            .map_or_else(|| location(&access.network), location)
    };
    for (index, access) in config.wireguard.iter().enumerate() {
        let met: Vec<&Holder<'_>> = judged
            .contradicting(&Holder::Access(index, access))
            .map(|(other, _)| other)
            .collect();
        let earlier = met.iter().find_map(|other| match other {
            Holder::Access(before, earlier) if *before < index => Some(*earlier),
            _ => None,
        });
        if let Some(earlier) = earlier {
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
        let port = Port {
            protocol: Protocol::Udp,
            number: access.port_or_default(),
        };
        let Some(opening) = judged.openings.iter().find(|opening| {
            met.iter().any(|holder| {
                matches!(holder, Holder::Opening(program) if *program == super::claims::program(opening.of()))
            }) && Port::new(opening.protocol(), opening.port())
                .is_some_and(|theirs| overlaps(theirs, port))
        }) else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the access to {:?} answers on {}, which {} answers on already",
                access.network.value,
                port.written(),
                opening.because()
            ),
            primary: anchor(at(access), "wireguard.port", "this one"),
            // Where the file or the project asks for the program: a link's
            // port in the project file, the networks a resolver serves.
            related: super::services::whose(config, opening)
                .into_iter()
                .collect(),
            remedy: match opening.of() {
                Of::Link(link) => format!(
                    "give the access a port of its own, or write `port:` on the link {link} in the \
                     project file: one port answers one tunnel, and the second would not start"
                ),
                _ => "give the access a port of its own — 51820 is WireGuard's own, and the next \
                      is as good: one program binds a port on every address the machine has, \
                      and the second would not start"
                    .to_owned(),
            },
        }
        .at());
    }
    Ok(())
}

/// A link whose `port:` the project file writes answers on a port another
/// of atomos's programs on the machine answers on -- the cluster's pods'
/// tunnel's, say: the person's conflict, as the port is theirs, with both
/// places and the way out. A query over the judgement ([`super::claims`]):
/// a contradiction whose subject is the link's claim, the person's. A
/// service or an access on the port is said by its own query, of the
/// service or the access.
fn a_written_link_port_is_its_own(
    path: &str,
    config: &Config,
    judged: &super::claims::Judged<'_>,
) -> Result<(), Error> {
    use atomos_composition::{Outcome, Party};

    use super::claims::Holder;
    let met = judged
        .findings
        .iter()
        .filter(|finding| {
            finding.outcome == Outcome::Contradiction && finding.subject_party == Party::Person
        })
        .find_map(|finding| {
            let (Holder::Opening(Of::Link(link)), Holder::Opening(other)) =
                (&finding.subject, &finding.other)
            else {
                return None;
            };
            let end = config.links.iter().find(|end| end.name == *link)?;
            let opening = judged.openings.iter().find(|opening| {
                super::claims::program(opening.of()) == *other
                    && Port::new(opening.protocol(), opening.port()).is_some_and(|port| {
                        overlaps(
                            port,
                            Port {
                                protocol: Protocol::Udp,
                                number: end.port,
                            },
                        )
                    })
            })?;
            Some((link, end, opening))
        });
    let Some((link, end, opening)) = met else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the link {link} answers on udp/{}, which {} answers on already",
            end.port,
            opening.because()
        ),
        primary: Anchor {
            file: None,
            location: end.port_at.unwrap_or(end.entered),
            field: "links.port".to_owned(),
            note: format!("the link {link} answers on udp/{}, as written", end.port),
        },
        related: super::services::whose(config, opening)
            .into_iter()
            .collect(),
        remedy: format!(
            "write another `port:` on the link {link} in the project file, or leave it out for \
             the one its name leads to, udp/{}: one program binds a port on every address the \
             machine has, and the second would not start",
            crate::project::Link::led(link)
        ),
    }
    .at())
}

fn anchor(location: Location, field: &str, note: &str) -> Anchor {
    Anchor {
        file: None,
        location,
        field: field.to_owned(),
        note: note.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::peers_sit_on_their_network;

    #[test]
    fn what_level_one_refuses_is_left_to_it() {
        // Level one refuses a provider's address without a prefix and a
        // peer's that is no address: the machine read is given each after it.
        for (network, peer) in [("dhcp", "10.99.0.2"), ("10.99.0.1/24", "a.b.c.d")] {
            let mut config = crate::recommended::on(
                "domain: home.arpa\nnetworks:\n  - name: vpn\n    range: 10.99.0.0/24\n    \
                 wireguard:\n      peers:\n        - name: phone\n          address: \
                 10.99.0.2\n          key: \
                 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n  - name: uplink\n    internet: exposed\n",
                "vault:\n  unlock: passphrase\nnetworks:\n  - network: vpn\n    role: \
                 provider\n  - network: uplink\ndns:\n  upstream: [9.9.9.9, \
                 149.112.112.112]\n",
            )
            .expect("a machine");
            config.networks[0].address.value = network.parse().expect("an address");
            config.wireguard[0].peers.value[0].address.value = peer.to_owned();
            assert!(
                peers_sit_on_their_network(
                    "gw.atomos.yaml",
                    &config.wireguard[0],
                    &config.networks[0]
                )
                .is_ok(),
                "{network}, {peer}"
            );
        }
    }
}
