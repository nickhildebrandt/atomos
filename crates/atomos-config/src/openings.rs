// SPDX-License-Identifier: Apache-2.0

//! What this machine answers on, on each network: every port the ruleset
//! opens, and every port it forwards to a container, decided once (§11c).
//!
//! The firewall writes its rules from this, each with the ceiling of what it
//! is for; the claims hold the machine to it -- that what answers at its
//! address on a network, asked from that network, is this and nothing else.
//! Two writers of one list would be two lists.

use crate::schema::{Certificate, Config, Protocol, Role, Runs};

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
    /// An app the configuration declares, by its name.
    App(String),
    /// The sites, through Caddy.
    Site,
    /// The challenge of a certificate every browser trusts.
    Acme,
    /// SSH.
    Ssh,
    /// The machine's PostgreSQL, for the clients a network reaches it from
    /// (Q-264).
    Database,
    /// A `WireGuard` access, by the network it makes.
    WireGuard(String),
    /// A link between sites, by its name (Q-274).
    Link(String),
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
            // NTS where there is a CA to vouch for it (Q-263).
            if of == Of::ClockKeys && crate::schema::time::served_names(config).is_none() {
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

/// The networks this machine answers an echo on (Q-255): the ones it serves,
/// and never a public one -- whether a network is public is the
/// configuration's to say, and never guessed. An echo is how a client asks
/// whether the machine that gave it its address is there.
#[must_use]
pub fn echoed(config: &Config) -> Vec<&str> {
    config
        .hosts_networks()
        .filter(|network| network.role.value == Role::Provider && network.marked_public().is_none())
        .map(|network| network.name.value.as_str())
        .collect()
}

/// The sites' openings (Q-161): 443, and 80 to be redirected there, once on
/// each network a site may be reached from; and the challenge of a
/// certificate every browser trusts.
fn sites(config: &Config) -> Vec<Opening> {
    let mut out = Vec::new();
    // Once on each network any site may be reached from -- the public one
    // where the exposure block names a site -- however many sites that is:
    // Caddy keeps each to its own networks by its clients' addresses.
    for network in config.sited() {
        for (port, because) in [
            (443, "the sites, through Caddy"),
            (80, "the sites' redirect to 443"),
        ] {
            out.push(Opening {
                from: network.to_owned(),
                protocol: Protocol::Tcp,
                port,
                because: because.to_owned(),
                of: Of::Site,
            });
        }
    }

    // The challenge of a certificate every browser trusts (Q-202, §11d):
    // Let's Encrypt asks for it on 80, from the internet, whether the
    // internet reaches the site or not -- unless 80 is open there for a site
    // already.
    if let Some(public) = config.public_network().filter(|public| {
        config
            .served()
            .iter()
            .any(|served| served.site() && served.certificate() == Certificate::Public)
            && !config.sited().contains(&public.name.value.as_str())
    }) {
        out.push(Opening {
            from: public.name.value.clone(),
            protocol: Protocol::Tcp,
            port: 80,
            because: "the challenge of a certificate every browser trusts, which Let's \
                      Encrypt asks from the internet"
                .to_owned(),
            of: Of::Acme,
        });
    }
    out
}

/// Everything the configuration asks to be reachable on this machine, and
/// nothing else -- sorted, so that two configurations asking for the same
/// thing open it the same way and are cached alike (§13).
#[must_use]
pub fn openings(config: &Config) -> Vec<Opening> {
    let mut out = served(config);

    // What the operator asked to be reachable. A service says from where, and
    // a service that says nowhere is reachable from nowhere -- which is the
    // default and needs no rule.
    for app in &config.apps {
        let Some(port) = &app.port else {
            continue;
        };
        // A site's own port is the loopback's: Caddy answers for it.
        if app.site() {
            continue;
        }
        // The networks it names, and the public one where the exposure block
        // names it (Q-132).
        for network in config.reaching(&app.served()) {
            out.push(Opening {
                from: network.to_owned(),
                protocol: Protocol::Tcp,
                port: port.value,
                because: format!("the {} service", app.name.value),
                of: Of::App(app.name.value.clone()),
            });
        }
    }

    out.extend(sites(config));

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

    // PostgreSQL, once on each network a client connects from (Q-264):
    // the server lets each in by its network's range and its certificate.
    if let Some(postgres) = &config.postgres {
        for network in postgres
            .value
            .clients
            .iter()
            .flat_map(|client| &client.reachable_from)
        {
            out.push(Opening {
                from: network.value.clone(),
                protocol: Protocol::Tcp,
                port: crate::schema::postgres::PORT,
                because: "PostgreSQL, for the clients postgres.clients names".to_owned(),
                of: Of::Database,
            });
        }
    }

    // Each WireGuard access, from the public network and nowhere else: its
    // port is what the outside reaches it on (Q-132).
    if let Some(public) = config
        .networks
        .iter()
        .find(|network| network.marked_public().is_some())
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

    out.sort();
    out.dedup();
    out
}

/// A container's or a pod's port opened as it is (`proxied: false`):
/// forwarded to it from each network it is reached from (Q-219).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forward {
    /// The network it is reached from.
    pub from: String,
    /// Its port, the same on the machine and in the container.
    pub port: u16,
    /// The network of containers it is on, by its bridge's name.
    pub to: String,
    /// Its address there.
    pub address: String,
    /// What it is, for the comment beside its rules.
    pub because: String,
}

/// Every port forwarded to a container or a pod, in the order they are
/// placed.
#[must_use]
pub fn forwards(config: &Config) -> Vec<Forward> {
    let mut out = Vec::new();
    for place in config.placed() {
        let (Some(port), Some(address)) = (place.served.port, place.address_text()) else {
            continue;
        };
        if place.served.site() {
            continue;
        }
        for from in config.reaching(&place.served) {
            out.push(Forward {
                from: from.to_owned(),
                port: port.value,
                to: place.network.value.clone(),
                address: address.clone(),
                // Placed is a container in no pod, or a pod.
                because: format!(
                    "{} {}",
                    if place.served.runs == Runs::Pod {
                        "pod"
                    } else {
                        "container"
                    },
                    place.served.name.value
                ),
            });
        }
    }
    out
}
