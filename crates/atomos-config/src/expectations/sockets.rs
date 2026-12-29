// SPDX-License-Identifier: Apache-2.0

//! The claims of every image about the sockets its running machine holds
//! (roadmap M3.170): the test daemon's
//! inventory of every socket and bus name, each attributed to the unit
//! that owns it, held to what the configuration derived. The inventory
//! verifies the derivation; it decides nothing at boot.
//!
//! - `sockets:attributed`: every socket and bus name has an owner by the
//!   inventory's rules; the tunnels the configuration declares -- each
//!   `WireGuard` access and link, by its UDP port -- are the interfaces' the
//!   kernel holds their sockets for.
//! - `sockets:listeners_declared`, of a machine that serves a network: every
//!   TCP listener outside the test harness that listens on an address of a
//!   network the machine serves -- one it provides, addresses and answers
//!   on -- is at a port `openings` opens on a network it listens on: on
//!   such a network, or, for a listener at a wildcard, on a network the
//!   machine is on that somebody else runs, the one a service is reached
//!   from there (SSH from the uplink, a page from the internet), where the
//!   firewall alone keeps it out of the networks served.

use std::collections::BTreeMap;

use atomos_port::{Port, Protocol};
use atomos_test_world::claim::NetworkRole;

use super::{Breaker, Check, Expectation, Level, Origin};
use crate::schema::Config;
use crate::schema::networks::Role;

/// The claims: of every image that every socket is attributed; of an image
/// that serves a network, that its listeners there are declared.
///
/// `sockets:attributed` verifies STD-SEC-64 in part -- every socket and bus
/// name of the machine has an owner by the inventory's rules, the ground
/// the equality of the listening sockets with the declared `listen:` keys
/// (roadmap M4.119) stands on --, class P. Every image's, written by no
/// field: its origin is the default.
///
/// `sockets:listeners_declared` verifies STD-SEC-64 in part -- the TCP
/// listeners on a served network's address held to `openings`; the whole
/// equality is roadmap M4.119's, on this inventory --, class P. It carries
/// every network the machine is on with its role and its opened ports: a
/// listener at a wildcard is on all of them, and is declared where one of
/// them opens its port, the served ones it reaches said as kept out by the
/// firewall alone (roadmap M3.170's ruling; binding it to the networks it
/// serves is M3.284's). Its origin is the first network the machine
/// serves, the declaration it exists by.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    // Each tunnel's port is UDP's, the one protocol `WireGuard` speaks.
    let udp = |number| Port {
        protocol: Protocol::Udp,
        number,
    };
    let mut tunnels: Vec<(String, Port)> = config
        .wireguard
        .iter()
        .map(|access| {
            (
                format!("wireguard/{}", access.network.value),
                udp(access.port_or_default()),
            )
        })
        .chain(
            config
                .links
                .iter()
                .map(|link| (format!("links/{}", link.name), udp(link.port))),
        )
        .collect();
    tunnels.sort();
    tunnels.dedup();
    // The networks the machine serves -- runs, addresses and answers on
    // (`Role::Provider`) --, the ones the claim asks of.
    let served: Vec<_> = config
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
        .collect();
    // Every network it is on, each with its role and the TCP ports opened
    // on it.
    let mut networks: BTreeMap<String, (NetworkRole, Vec<Port>)> = config
        .networks
        .iter()
        .map(|network| {
            (
                network.name.value.clone(),
                (role(network.role.value), Vec::new()),
            )
        })
        .collect();
    for opening in crate::openings::openings(config) {
        if opening.protocol() == Protocol::Tcp
            && let Some((_, ports)) = networks.get_mut(opening.network())
            && let Some(port) = Port::new(Protocol::Tcp, opening.port())
        {
            ports.push(port);
        }
    }
    for (_, ports) in networks.values_mut() {
        ports.sort_unstable();
        ports.dedup();
    }
    let mut claims = vec![Expectation {
        // A socket the kernel keeps for a device that a service brought up
        // and then ended: held by no process, made in a group that is gone
        // -- the daemon's own breaker of the kind.
        breaker: Breaker::OfItsKind,
        id: "sockets:attributed".to_owned(),
        // What the running machine holds.
        level: Level::Three,
        origin: Origin::defaulted("sockets"),
        check: Check::SocketsAttributed { tunnels },
    }];
    // A machine that serves no network has no address of one a listener
    // could be on: a claim of them could neither fail nor be broken.
    if let Some(first) = served.first() {
        claims.push(Expectation {
            // A listener of a service outside the test's slice at a port no
            // network declares -- the daemon's own breaker of the kind.
            breaker: Breaker::OfItsKind,
            id: "sockets:listeners_declared".to_owned(),
            level: Level::Three,
            origin: Origin::placed("networks.name", &first.name),
            check: Check::ListenersDeclared {
                networks: networks
                    .into_iter()
                    .map(|(network, (role, ports))| (network, role, ports))
                    .collect(),
            },
        });
    }
    claims
}

/// What the machine is on a network, in the claim's own words: the
/// configuration's role, which the claims' one definition does not know.
fn role(role: Role) -> NetworkRole {
    match role {
        Role::Provider => NetworkRole::Provider,
        Role::Consumer => NetworkRole::Consumer,
    }
}
