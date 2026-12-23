// SPDX-License-Identifier: Apache-2.0

//! `WireGuard`: a device joined as, a tunnel's network, port and fields.

use std::collections::BTreeSet;

use atomos_config::expectations::{Breaker, derive};
use atomos_test_answer::Outcome;
use atomos_test_world::claim::{Addressed, Check, Level, LinkLayer, RouteAsked};
use indoc::indoc;

use super::check_of;
use super::common::claims::claims_on;
use super::common::projects::on;

/// The machine `gw` of a project whose file writes `blocks` first, from its
/// file `source`.
fn with_its_tunnel(blocks: &str, source: &str) -> atomos_config::schema::Config {
    on(blocks, source).unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)))
}

/// Verifies: Q-251 (a device the test world makes the pair of is joined
/// as), D-20261229-2152-19 (no other device's private half is anyone's but
/// its own). Technique: partition -- a device whose written key is the test
/// world's pair for it, split and whole, and one whose key is another's.
/// Oracle: the decisions -- the prober joins as the first two, and reaches
/// the world as the whole one (Q-197); nothing is claimed of the third.
#[test]
fn a_device_the_test_world_makes_the_pair_of_is_claimed_joined_as_it_and_out_where_whole() {
    let config = with_its_tunnel(
        indoc! {"
            domain: office.example.com
            networks:
              - name: uplink
                internet: exposed
              - name: vpn
                range: 10.99.0.0/24
                vpn:
                  peers:
                    - name: sensor-hall
                      address: 10.99.0.2
                      key: 1D/Om9uiKO+wSoe5Ki6wwVwcFSh25GCL7uiAVG+iKCM=
                    - name: roaming
                      address: 10.99.0.3
                      key: oxWbvadMfZ9DItWGkShLdoHDV6eu+piFrTkatnUOFG4=
                      tunnel: full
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
            firewall:
              routes:
                - from: vpn
                  to: uplink
            vault:
              unlock: passphrase
        "},
    );
    let claims = derive(&config);
    let ids: BTreeSet<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
    for id in [
        "wireguard:joined/vpn/sensor-hall",
        "wireguard:joined/vpn/roaming",
        "wireguard:out/vpn/roaming",
    ] {
        assert!(ids.contains(id), "{id} in {ids:?}");
    }
    for id in [
        "wireguard:out/vpn/sensor-hall",
        "wireguard:joined/vpn/camera",
        // A tunnel carries no broadcast, and so no DHCP to answer or not.
        "services:dhcp_closed/vpn",
    ] {
        assert!(!ids.contains(id), "{id} in {ids:?}");
    }
    assert_eq!(
        check_of(&claims, "wireguard:out/vpn/roaming"),
        Check::JoinedAs {
            network: "vpn".to_owned(),
            peer: "roaming".to_owned(),
            out: true,
        }
    );
    let joined = claims
        .iter()
        .find(|claim| claim.id == "wireguard:joined/vpn/sensor-hall")
        .expect("claimed");
    assert_eq!(joined.level, Level::Four);
    // Broken by the machine's side of its preshared key changed, by its
    // key: the daemon's, over WireGuard's generic family -- Noise's IKpsk2
    // refuses a handshake whose two sides hold two keys (decision 0066).
    assert_eq!(
        joined.breaker,
        Breaker::WireguardPresharedChanged {
            device: "vpn".to_owned(),
            key: "1D/Om9uiKO+wSoe5Ki6wwVwcFSh25GCL7uiAVG+iKCM=".to_owned(),
            outcome: Outcome::Silent,
        }
    );
    // That a device reaches the world through it, by taking the device off
    // the tunnel.
    let out = claims
        .iter()
        .find(|claim| claim.id == "wireguard:out/vpn/roaming")
        .expect("claimed");
    assert!(
        matches!(&out.breaker, Breaker::WireguardPeerRemoved { device, .. } if device == "vpn"),
        "{:?}",
        out.breaker
    );
    // And the machine lets it in by that key, from its address alone.
    assert_eq!(
        check_of(&claims, "wireguard:peer/vpn/sensor-hall"),
        Check::WireguardPeer {
            device: "vpn".to_owned(),
            key: Some("1D/Om9uiKO+wSoe5Ki6wwVwcFSh25GCL7uiAVG+iKCM=".to_owned()),
            exactly: true,
            allowed: vec!["10.99.0.2/32".to_owned()],
        }
    );
}

#[test]
fn a_tunnel_network_with_no_free_address_asks_nobody_s_unanswered() {
    // Beside a wire, the machine and its one peer fill a /30: no address
    // is left that nobody holds, and so nothing is asked of one.
    let claims = claims_on(
        indoc! {"
            domain: home.arpa
            networks:
              - name: uplink
                internet: exposed
              - name: vpn
                vlan: 10
                range: 10.99.0.0/30
                vpn:
                  peers:
                    - name: phone
                      address: 10.99.0.2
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
    );
    let ids: BTreeSet<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
    assert!(ids.contains("wireguard:answered_for/vpn/phone"), "{ids:?}");
    assert!(
        !ids.contains("wireguard:answers_for_peers_alone/vpn"),
        "{ids:?}"
    );
}

#[test]
fn wireguard_under_a_vault_a_tpm_opens_is_built_as_under_any_other() {
    // An installation whose vault its TPM opens at boot (decision 0258):
    // the keyring gives the interface its key as under any other way.
    let blocks = indoc! {"
        domain: home.arpa
        networks:
          - name: uplink
            internet: exposed
          - name: vpn
            range: 10.99.0.0/24
            vpn:
              peers:
                - name: sensor-hall
                  address: 10.99.0.2
                  key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
          - name: lan
            vlan: 10
            range: 192.168.10.0/24
            dhcp: 192.168.10.100-192.168.10.200
    "};
    let source = indoc! {"
        target: installation
        networks:
          - network: uplink
          - network: vpn
            role: provider
          - network: lan
            role: provider
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: tpm
    "};
    let claims = claims_on(blocks, source);
    let named = |id: &str| claims.iter().any(|claim| claim.id == id);
    // Its own claims, and those about the network it makes, as every other
    // network's: asked, and built.
    for id in [
        "wireguard:listens/vpn",
        "wireguard:peer/vpn/sensor-hall",
        "services:resolver/vpn",
        "firewall:answers/vpn",
        "firewall:closed/vpn->lan",
        "firewall:closed/lan->vpn",
        "services:resolver/lan",
    ] {
        assert!(named(id), "{id} is not claimed");
    }
    let unbuilt: Vec<&str> = claims
        .iter()
        .filter(|claim| claim.id.contains("vpn") && matches!(claim.check, Check::Unbuilt { .. }))
        .map(|claim| claim.id.as_str())
        .collect();
    assert_eq!(unbuilt, Vec::<&str>::new());
}

#[test]
fn a_wireguard_network_of_its_own_is_claimed_as_wg_shows_it() {
    let config = with_its_tunnel(
        indoc! {"
            domain: home.arpa
            networks:
              - name: uplink
                internet: exposed
              - name: vpn
                range: 10.99.0.0/24
                vpn:
                  port: 51821
                  peers:
                    - name: sensor-hall
                      address: 10.99.0.2
                      key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
        "},
        indoc! {"
            networks:
              - network: uplink
              - network: vpn
                role: provider
            dns:
              upstream: [9.9.9.9, 149.112.112.112]
            users:
              - name: nick
                service: false
            vault:
              unlock: passphrase
        "},
    );
    let claims = derive(&config);
    assert_eq!(
        check_of(&claims, "wireguard:listens/vpn"),
        Check::WireguardListens {
            device: "vpn".to_owned(),
            port: 51821,
            another: 51822,
        }
    );
    assert_eq!(
        check_of(&claims, "wireguard:peer/vpn/sensor-hall"),
        Check::WireguardPeer {
            device: "vpn".to_owned(),
            key: Some("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".to_owned()),
            exactly: true,
            allowed: vec!["10.99.0.2/32".to_owned()],
        }
    );
    // Each asked of the kernel by the daemon and broken by it: no `wg`.
    for id in [
        "wireguard:listens/vpn",
        "wireguard:keyed/vpn",
        "wireguard:peer/vpn/sensor-hall",
    ] {
        let claim = claims.iter().find(|claim| claim.id == id).expect("claimed");
        assert_eq!(claim.breaker, Breaker::OfItsKind, "{id}");
    }
    assert_eq!(
        check_of(&claims, "wireguard:routed/vpn/sensor-hall"),
        sent("10.99.0.2", "vpn")
    );
    // What it carries, refused on the way out whether the tunnel is up or
    // not (REQ-NET-847): a datagram to its first peer, by force.
    assert_eq!(
        check_of(&claims, "wireguard:sealed/vpn"),
        Check::SentRefused {
            link: "uplink".to_owned(),
            destination: std::net::Ipv4Addr::new(10, 99, 0, 2),
        }
    );
    // Up as every network is; the wire's questions are a wire's.
    assert!(
        !claims
            .iter()
            .any(|claim| claim.id == "wireguard:up/vpn" || claim.id == "wireguard:proxied/vpn")
    );
    // Its reverse path is the firewall's to filter, loosely, and claimed
    // there: the kernel's own loose mode is set and claimed no more.
    assert!(!claims.iter().any(|claim| claim.id == "wireguard:loose/vpn"));
    assert!(
        claims
            .iter()
            .any(|claim| claim.id == "firewall:reverse_path/vpn")
    );
    // The key: that the device holds one, as the kernel says.
    assert_eq!(
        check_of(&claims, "wireguard:keyed/vpn"),
        Check::WireguardKeyed {
            device: "vpn".to_owned()
        }
    );
    // And a network that is not one, nothing.
    assert!(
        !claims
            .iter()
            .any(|claim| claim.id.contains("uplink") && claim.id.starts_with("wireguard:"))
    );
}

#[test]
fn the_test_s_own_peer_is_claimed_on_a_network_of_its_own_with_room_alone() {
    // Q-251, by partition: a network of its own with room for a device of the
    // test's own -- its address the highest nobody holds -- is claimed to let
    // a peer in from that address and no other, asked of the kernel, and
    // broken by taking the profile down: mended by starting it again, which
    // sets the tunnel's peers from the profile, it holds only where the
    // profile itself names the device. A network of its own with no room,
    // and a tunnel beside a wire, which no test's own device joins, claim
    // none.
    let blocks = |range: &str, vlan: &str| {
        format!(
            "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: \
             vpn\n{vlan}    range: {range}\n    vpn:\n      peers:\n        - name: \
             phone\n          address: 10.99.0.2\n          key: \
             AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"
        )
    };
    let source = indoc! {"
        networks:
          - network: uplink
          - network: vpn
            role: provider
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
    "};
    let claims = derive(&with_its_tunnel(&blocks("10.99.0.0/24", ""), source));
    let claim = claims
        .iter()
        .find(|claim| claim.id == "wireguard:test_peer/vpn")
        .unwrap_or_else(|| panic!("claimed: {claims:?}"));
    assert_eq!(
        (&claim.check, claim.level),
        (
            &Check::WireguardPeer {
                device: "vpn".to_owned(),
                key: None,
                exactly: true,
                allowed: vec!["10.99.0.254/32".to_owned()],
            },
            Level::Two
        )
    );
    assert_eq!(
        claim.breaker,
        Breaker::Commands {
            breaks: "nmcli connection down 'vpn'".to_owned(),
            mends: "nmcli connection up 'vpn'".to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    for (range, vlan) in [("10.99.0.0/30", ""), ("10.99.0.0/24", "    vlan: 10\n")] {
        let claims = claims_on(&blocks(range, vlan), source);
        assert!(
            !claims
                .iter()
                .any(|claim| claim.id.starts_with("wireguard:test_peer/")),
            "{range} {vlan:?}: {:?}",
            claims.iter().map(|claim| &claim.id).collect::<Vec<_>>()
        );
    }
    // One predicate for the claim and the world's line, which the prober is
    // handed the device by and the test's layer lets it in by: in every
    // partition, the claim asks of exactly the address the world sets
    // aside, and there is a claim exactly where it sets one.
    for (range, vlan) in [
        ("10.99.0.0/24", ""),
        ("10.99.0.0/30", ""),
        ("10.99.0.0/24", "    vlan: 10\n"),
    ] {
        let config = with_its_tunnel(&blocks(range, vlan), source);
        let asked: Vec<String> = derive(&config)
            .into_iter()
            .filter(|claim| claim.id.starts_with("wireguard:test_peer/"))
            .filter_map(|claim| match claim.check {
                Check::WireguardPeer { allowed, .. } => allowed
                    .first()
                    .and_then(|prefix| prefix.strip_suffix("/32"))
                    .map(str::to_owned),
                _ => None,
            })
            .collect();
        let aside: Vec<String> = atomos_config::expectations::wire::world_read(
            &atomos_config::expectations::wire::world(&config),
        )
        .expect("the world it writes")
        .tunnels
        .into_iter()
        .filter_map(|tunnel| tunnel.aside)
        .collect();
        assert_eq!(asked, aside, "{range} {vlan:?}");
    }
}

#[test]
fn a_tunnel_is_broken_by_moving_it_to_a_port_no_other_tunnel_listens_on() {
    // The port after the vpn's is the office's: moved there, the vpn would
    // fail to listen at all rather than listen where nobody looks, and the
    // office's would be the tunnel the break took down.
    let config = with_its_tunnel(
        indoc! {"
            domain: home.arpa
            networks:
              - name: uplink
                internet: exposed
              - name: vpn
                range: 10.99.0.0/24
                vpn:
                  port: 51820
                  peers:
                    - name: sensor-hall
                      address: 10.99.0.2
                      key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
              - name: office
                range: 10.98.0.0/24
                vpn:
                  port: 51821
                  peers:
                    - name: laptop
                      address: 10.98.0.2
                      key: AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
        "},
        indoc! {"
            networks:
              - network: uplink
              - network: vpn
                role: provider
              - network: office
                role: provider
            dns:
              upstream: [9.9.9.9, 149.112.112.112]
            users:
              - name: nick
                service: false
            vault:
              unlock: passphrase
        "},
    );
    let claims = derive(&config);
    let listens = claims
        .iter()
        .find(|claim| claim.id == "wireguard:listens/vpn")
        .expect("claimed");
    assert_eq!(
        listens.check,
        Check::WireguardListens {
            device: "vpn".to_owned(),
            port: 51820,
            another: 51822,
        }
    );
    assert_eq!(listens.breaker, Breaker::OfItsKind);
}

#[test]
fn the_address_nobody_holds_is_nobody_s_the_configuration_knows() {
    // Not the machine's, not a peer's, and not one the pool hands out: the
    // lowest left.
    let config = with_its_tunnel(
        indoc! {"
            domain: home.arpa
            networks:
              - name: uplink
                internet: exposed
              - name: office
                vlan: 10
                range: 192.168.10.0/24
                dhcp: 192.168.10.5-192.168.10.200
                vpn:
                  peers:
                    - name: branch-office
                      address: 192.168.10.2
                      key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
        "},
        indoc! {"
            networks:
              - network: uplink
              - network: office
                role: provider
                address: 192.168.10.1
            dns:
              upstream: [9.9.9.9, 149.112.112.112]
            users:
              - name: nick
                service: false
            vault:
              unlock: passphrase
        "},
    );
    let claims = derive(&config);
    let Check::AnswersFor {
        address, answered, ..
    } = check_of(&claims, "wireguard:answers_for_peers_alone/office")
    else {
        panic!("a neighbour asked for");
    };
    assert_eq!((address.as_str(), answered), ("192.168.10.3", false));
}

#[test]
fn a_network_with_a_wire_is_joined_by_a_tunnel_beside_it() {
    let config = with_its_tunnel(
        indoc! {"
            domain: home.arpa
            networks:
              - name: uplink
                internet: exposed
              - name: headquarters
                vlan: 10
                range: 192.168.10.0/24
                vpn:
                  peers:
                    - name: branch-office
                      address: 192.168.10.201
                      key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
        "},
        indoc! {"
            networks:
              - network: uplink
              - network: headquarters
                role: provider
            dns:
              upstream: [9.9.9.9, 149.112.112.112]
            users:
              - name: nick
                service: false
            vault:
              unlock: passphrase
        "},
    );
    let claims = derive(&config);
    // Every question is the tunnel's, beside the wire, of the name the
    // kernel takes.
    assert_eq!(
        check_of(&claims, "wireguard:listens/headquarters"),
        Check::WireguardListens {
            device: "headquarters-wg".to_owned(),
            port: 51820,
            another: 51821,
        }
    );
    assert_eq!(
        check_of(&claims, "wireguard:routed/headquarters/branch-office"),
        sent("192.168.10.201", "headquarters-wg")
    );
    assert!(
        claims
            .iter()
            .any(|claim| claim.id == "firewall:reverse_path/headquarters-wg")
    );
    // The wire answers for the peers.
    assert_eq!(
        check_of(&claims, "wireguard:proxied/headquarters"),
        Check::KernelSetting {
            name: "net/ipv4/conf/headquarters/proxy_arp".to_owned(),
            value: "1".to_owned(),
            held: true,
        }
    );
    // Up, with the machine's address on the network and not the network's
    // prefix, which is the wire's.
    assert_eq!(
        check_of(&claims, "wireguard:up/headquarters"),
        Check::LinkHeld {
            interface: "headquarters-wg".to_owned(),
            layer: LinkLayer::Carrier,
            address: Addressed::Exactly("192.168.10.1/32".to_owned()),
        }
    );
    // Asked on the wire, as a host there asks: the machine answers for the
    // peer, and for an address nobody holds it does not.
    assert_eq!(
        check_of(&claims, "wireguard:answered_for/headquarters/branch-office"),
        Check::AnswersFor {
            network: "headquarters".to_owned(),
            address: "192.168.10.201".to_owned(),
            answered: true,
        }
    );
    assert_eq!(
        check_of(&claims, "wireguard:answers_for_peers_alone/headquarters"),
        Check::AnswersFor {
            network: "headquarters".to_owned(),
            address: "192.168.10.2".to_owned(),
            answered: false,
        }
    );
    // The wire is claimed as a network is, and nothing claims it a tunnel;
    // the tunnel beside it only its loose reverse path.
    assert!(
        claims
            .iter()
            .any(|claim| claim.id == "networks:up/headquarters")
    );
    assert!(!claims.iter().any(|claim| {
        claim.id.contains("headquarters-wg") && claim.id != "firewall:reverse_path/headquarters-wg"
    }));
}

#[test]
fn a_tunnel_the_machine_provides_is_no_link_its_discovery_reaches() {
    // Verifies: STD-SEC-59
    // Class: P.
    // Technique: equivalence partitioning of a provided network: a
    // tunnel's, no wire carrying it. Oracle: the networks file an image
    // carries leaves a tunnel out ([`atomos_config::expectations::wire::networks`]),
    // its peers reached over the network the internet reaches into -- so the
    // reflector's discovery toward one is judged (decision 0284).
    let claims = claims_on(
        indoc! {"
            domain: office.example.com
            networks:
              - name: uplink
                internet: exposed
              - name: vpn
                range: 10.99.0.0/24
                vpn:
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
    );
    let Check::WiresEncrypted(declared) =
        check_of(&claims, atomos_config::expectations::traffic::CLAIM)
    else {
        panic!("traffic:encrypted is the wires' claim");
    };
    assert_eq!(declared.provides, []);
}

/// Verifies: REQ-NET-847. Technique: partition -- a way out that dials,
/// bound to a port untagged, to a port tagged, and unbound. Oracle: the
/// coordinator's ruling on row 2f6a17b6f7 of the open reds -- a tunnel's
/// seal is asked on a link that is there, of the firewall's rule for every
/// way out: for a way out that dials, the device the dial runs over, there
/// whether the dial is up or not (a shut vault keeps a `PPPoE` dial down),
/// its VLAN where tagged; the dial's own name while what it runs over is
/// unbound.
#[test]
fn a_tunnel_s_seal_on_a_dial_is_asked_by_the_device_the_dial_runs_over() {
    let blocks = indoc! {"
        domain: office.example.com
        networks:
          - name: uplink
            internet: exposed
            vlan: 7
          - name: vpn
            range: 10.99.0.0/24
            vpn:
              peers:
                - name: camera
                  address: 10.99.0.4
                  key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    "};
    let sealed = |bound: &str| {
        let source = format!(
            "networks:\n  - network: uplink\n    pppoe:\n      username: isp\n      password: \
             vault:isp\n{bound}  - network: vpn\n    role: provider\ndns:\n  upstream: [9.9.9.9, \
             149.112.112.112]\nvault:\n  unlock: passphrase\n"
        );
        check_of(
            &derive(&with_its_tunnel(blocks, &source)),
            "wireguard:sealed/vpn",
        )
    };
    let by = |link: &str| Check::SentRefused {
        link: link.to_owned(),
        destination: std::net::Ipv4Addr::new(10, 99, 0, 4),
    };
    assert_eq!(
        sealed("    socket: \"52:54:00:00:1f:09\"\n    tagged: false\n"),
        by("uplink_port")
    );
    assert_eq!(
        sealed("    socket: \"52:54:00:00:1f:09\"\n    tagged: true\n"),
        by("uplink_vlan")
    );
    assert_eq!(sealed(""), by("uplink"));
}

/// The kernel's lookup of `address` as the machine sends to it, which must
/// leave by `link`.
fn sent(address: &str, link: &str) -> Check {
    Check::Routed {
        asked: vec![RouteAsked {
            destination: address.parse().expect("an address"),
            arriving: None,
            mark: None,
            leaves: link.to_owned(),
            via: None,
            found: None,
        }],
    }
}
