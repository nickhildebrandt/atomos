// SPDX-License-Identifier: Apache-2.0

//! The claims of every image about the sockets its running machine holds
//! (roadmap M3.170): every socket and bus name
//! attributed, and every TCP listener on a network's address declared.

use atomos_config::expectations::{Breaker, Origin, derive, wire};
use atomos_config::schema::Config;
use atomos_config::schema::networks::Role;
use atomos_port::{Port, Protocol};
use atomos_test_world::claim::{Check, Level, NetworkRole};
use indoc::indoc;

use super::common::claims::{claim, claims_on};
use super::common::projects::on;
use super::{COHERENT, HOME};

// Requirement: every TCP listener on an address of a network the machine
// serves is held to the TCP ports `openings` opens on the networks it
// listens on (roadmap M3.170: the inventory verifies the derivation, of
// which `openings` is the projection): every network the machine is on is
// carried with its role, so that a listener at a wildcard is declared
// where the network it is reached from opens its port. Technique:
// metamorphic -- the claim's ports equal, network by network, the TCP
// openings of the same configuration -- and partition of the networks'
// roles. Oracle: `atomos_config::openings`, the one list of what the
// machine answers on, and each network's own `role`.
#[test]
fn the_listeners_claim_carries_each_network_and_the_tcp_ports_opened_there() {
    let claims = claims_on(HOME, COHERENT);
    let listeners = claim(&claims, "sockets:listeners_declared");
    assert_eq!(
        listeners.level,
        Level::Three,
        "what the running machine holds"
    );
    assert_eq!(listeners.breaker, Breaker::OfItsKind);
    let Check::ListenersDeclared { networks } = &listeners.check else {
        panic!("{:?}", listeners.check);
    };
    let config = on(HOME, COHERENT).expect("accepted");
    let openings = atomos_config::openings::openings(&config);
    // The configuration's role, in the claim's words.
    let said = |role: Role| match role {
        Role::Provider => NetworkRole::Provider,
        Role::Consumer => NetworkRole::Consumer,
    };
    let mut roles: Vec<(&str, NetworkRole)> = config
        .networks
        .iter()
        .map(|network| (network.name.value.as_str(), said(network.role.value)))
        .collect();
    roles.sort_unstable_by_key(|(name, _)| *name);
    let carried: Vec<(&str, NetworkRole)> = networks
        .iter()
        .map(|(name, role, _)| (name.as_str(), *role))
        .collect();
    assert_eq!(
        carried, roles,
        "every network it is on, the one it serves and the one it dials"
    );
    assert!(
        carried.contains(&("private", NetworkRole::Provider)),
        "{carried:?}"
    );
    assert!(
        carried
            .iter()
            .any(|(_, role)| *role == NetworkRole::Consumer),
        "{carried:?}"
    );
    for (network, _, ports) in networks {
        let mut opened: Vec<Port> = openings
            .iter()
            .filter(|opening| opening.network() == network && opening.protocol() == Protocol::Tcp)
            .map(|opening| Port::tcp(opening.port()))
            .collect();
        opened.sort_unstable();
        opened.dedup();
        assert_eq!(*ports, opened, "{network}");
    }
    // SSH reachable from `private` (the configuration's `ssh`).
    let ports = |name: &str| {
        &networks
            .iter()
            .find(|(network, _, _)| network == name)
            .expect("a network")
            .2
    };
    assert!(ports("private").contains(&Port::tcp(22)));
}

// Requirement: the tunnels the configuration declares -- each WireGuard
// access by its network, each link by its name -- are named with their UDP
// ports, which the kernel holds their sockets at (roadmap M3.170;
// the brief's rule for sockets the kernel makes for an interface).
// Technique: partition (no tunnel; an access at its default port).
// Oracle: the configuration's `wireguard` block and its default port.
#[test]
fn the_attribution_claim_names_each_declared_tunnel_with_its_port() {
    let claims = claims_on(HOME, COHERENT);
    let attributed = claim(&claims, "sockets:attributed");
    assert_eq!(attributed.level, Level::Three);
    assert_eq!(attributed.breaker, Breaker::OfItsKind);
    assert_eq!(
        attributed.check,
        Check::SocketsAttributed {
            tunnels: Vec::new()
        }
    );
    let config = vpn_server();
    let claims = derive(&config);
    let attributed = claim(&claims, "sockets:attributed");
    // UDP's, the one protocol `WireGuard` speaks.
    let port = Port {
        protocol: Protocol::Udp,
        number: config.wireguard[0].port_or_default(),
    };
    assert_eq!(
        attributed.check,
        Check::SocketsAttributed {
            tunnels: vec![("wireguard/vpn".to_owned(), port)],
        }
    );
    // Written as the daemon reads it: the kind, then each tunnel and its
    // port; each network, its role and its ports, `-` for none.
    let written = wire::write(&claims);
    let line = |id: &str| {
        written
            .lines()
            .find(|line| line.starts_with(&format!("{id}\t")))
            .unwrap_or_else(|| panic!("{id} written"))
            .split('\t')
            .skip(3)
            .collect::<Vec<_>>()
            .join(" ")
    };
    assert_eq!(
        line("sockets:attributed"),
        format!("sockets-attributed wireguard/vpn {}", port.written())
    );
    let listeners = line("sockets:listeners_declared");
    let words: Vec<&str> = listeners.split(' ').collect();
    assert_eq!(
        words.len(),
        7,
        "the network it dials and the one it serves: {listeners}"
    );
    assert_eq!(
        (words[0], words[1], words[2], words[4], words[5]),
        (
            "listeners-declared",
            "uplink",
            "consumer",
            "vpn",
            "provider"
        )
    );
    for ports in [words[3], words[6]] {
        assert!(
            ports == "-"
                || ports.split(',').all(|port| {
                    Port::read(port).is_some_and(|port| port.protocol == Protocol::Tcp)
                }),
            "{listeners}"
        );
    }
}

// Requirement: a machine that serves no network makes no claim of the
// listeners on a served network's address -- there is no such address, so
// the claim could neither fail nor be broken (Q-230: a claim is proven by
// its breaking) -- and still the claim that every socket is attributed.
// Technique: partition of the networks' roles (none provided). Oracle:
// `Role::Provider`, a network the machine serves.
#[test]
fn a_machine_that_serves_no_network_claims_no_listeners_on_one() {
    let config = on(
        indoc! {"
            domain: office.example.com
            networks:
              - name: uplink
                internet: exposed
        "},
        indoc! {"
            networks:
              - network: uplink
            dns:
              upstream: [9.9.9.9, 149.112.112.112]
        "},
    )
    .expect("accepted");
    let claims = derive(&config);
    assert!(
        claims
            .iter()
            .all(|claim| claim.id != "sockets:listeners_declared")
    );
    assert_eq!(claim(&claims, "sockets:attributed").level, Level::Three);
}

/// A machine that dials the internet on `uplink`, listed first, and serves
/// `vpn`, a `WireGuard` network of its own.
fn vpn_server() -> Config {
    on(
        indoc! {"
            domain: office.example.com
            networks:
              - name: uplink
                internet: exposed
              - name: vpn
                range: 10.99.0.0/24
                wireguard:
                  peers:
                    - name: camera
                      address: 10.99.0.4
                      key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
        "},
        indoc! {"
            networks:
              - network: uplink
              - network: vpn
                role: provider
            dns:
              upstream: [9.9.9.9, 149.112.112.112]
            vault:
              unlock: passphrase
        "},
    )
    .expect("accepted")
}

// Requirement: a claim names the declaration it exists by (CONTRIBUTING
// §6; the review of roadmap M3.170, finding 8): the attribution claim is
// every image's and written by no field, so its origin is the default; the
// listeners claim exists by the networks the machine serves, so its origin
// is the first of those -- never a network it only dials, even one listed
// before. Technique: partition (a dialled network listed first, a served
// one after it). Oracle: the configuration's own lines of the two networks.
#[test]
fn each_sockets_claim_says_the_declaration_it_comes_from() {
    let config = vpn_server();
    let claims = derive(&config);
    assert_eq!(
        claim(&claims, "sockets:attributed").origin,
        Origin::defaulted("sockets")
    );
    let line = |name: &str| {
        config
            .networks
            .iter()
            .find(|network| network.name.value == name)
            .expect("the network")
            .name
            .defined
            .line()
    };
    let listeners = &claim(&claims, "sockets:listeners_declared").origin;
    assert_eq!(listeners.line(), Some(line("vpn")), "{listeners:?}");
    assert_ne!(line("vpn"), line("uplink"), "two lines apart");
    assert!(listeners.field().starts_with("networks."), "{listeners:?}");
}
