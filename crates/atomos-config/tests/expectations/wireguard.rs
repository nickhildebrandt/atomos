// SPDX-License-Identifier: Apache-2.0

//! `WireGuard`: a device's pair, a tunnel's network, port and fields.

use std::collections::BTreeSet;

use atomos_config::expectations::{Breaker, Check, Level, derive};

use super::common::claims::claims_on;
use super::common::projects::on;
use super::{argv, check_of};

/// The machine `gw` of a project whose file writes `blocks` first, from its
/// file `source`.
fn with_its_tunnel(blocks: &str, source: &str) -> atomos_config::schema::Config {
    on(blocks, source).unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)))
}

#[test]
fn a_device_whose_pair_the_build_makes_is_claimed_joined_as_it_and_out_where_whole() {
    // Q-159: the prober joins as the device, with the file it was handed;
    // where the device sends everything through the tunnel (Q-197), it
    // reaches the world too. A device whose key is written has no file of
    // its own to join with, and nothing is claimed of it here.
    let mut config = with_its_tunnel(
        concat!(
            "domain: office.example.com\n",
            "networks:\n",
            "  - name: uplink\n",
            "    internet: exposed\n",
            "  - name: vpn\n",
            "    range: 10.99.0.0/24\n",
            "    wireguard:\n",
            "      peers:\n",
            "        - name: sensor-hall\n",
            "          address: 10.99.0.2\n",
            "          key: generate\n",
            "        - name: roaming\n",
            "          address: 10.99.0.3\n",
            "          key: generate\n",
            "          tunnel: full\n",
            "        - name: camera\n",
            "          address: 10.99.0.4\n",
            "          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
        ),
        concat!(
            "networks:\n",
            "  - network: uplink\n",
            "  - network: vpn\n",
            "    role: provider\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "firewall:\n",
            "  routes:\n",
            "    - from: vpn\n",
            "      to: uplink\n",
            "vault:\n",
            "  unlock: passphrase\n",
        ),
    );
    // The key the build made, as the build puts it beside `generate`.
    config.wireguard[0].peers.value[0].made =
        Some("+/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=".to_owned());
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
    // Broken by taking the device off the tunnel, by the key it was made.
    let Breaker::Commands { breaks, .. } = &joined.breaker else {
        panic!("{joined:?}");
    };
    assert!(
        breaks.contains("peer '+/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=' remove"),
        "{breaks}"
    );
    // And the machine lets it in by that key.
    let Check::CommandOutputContains { needle, .. } =
        check_of(&claims, "wireguard:peer/vpn/sensor-hall")
    else {
        panic!("a command");
    };
    assert_eq!(
        needle,
        "+/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=\t10.99.0.2/32\n"
    );
}

#[test]
fn a_tunnel_network_with_no_free_address_asks_nobody_s_unanswered() {
    // Beside a wire, the machine and its one peer fill a /30: no address
    // is left that nobody holds, and so nothing is asked of one.
    let claims = claims_on(
        concat!(
            "domain: home.arpa\n",
            "networks:\n",
            "  - name: uplink\n",
            "    internet: exposed\n",
            "  - name: vpn\n",
            "    vlan: 10\n",
            "    range: 10.99.0.0/30\n",
            "    wireguard:\n",
            "      peers:\n",
            "        - name: phone\n",
            "          address: 10.99.0.2\n",
            "          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
        ),
        concat!(
            "networks:\n",
            "  - network: uplink\n",
            "  - network: vpn\n",
            "    role: provider\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "vault:\n",
            "  unlock: passphrase\n",
        ),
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
    let blocks = concat!(
        "domain: home.arpa\n",
        "networks:\n",
        "  - name: uplink\n",
        "    internet: exposed\n",
        "  - name: vpn\n",
        "    range: 10.99.0.0/24\n",
        "    wireguard:\n",
        "      peers:\n",
        "        - name: sensor-hall\n",
        "          address: 10.99.0.2\n",
        "          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
        "  - name: lan\n",
        "    vlan: 10\n",
        "    range: 192.168.10.0/24\n",
        "    dhcp: 192.168.10.100-192.168.10.200\n",
    );
    let source = concat!(
        "target: installation\n",
        "networks:\n",
        "  - network: uplink\n",
        "  - network: vpn\n",
        "    role: provider\n",
        "  - network: lan\n",
        "    role: provider\n",
        "dns:\n",
        "  upstream: [9.9.9.9, 149.112.112.112]\n",
        "vault:\n",
        "  unlock: tpm\n",
    );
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
        concat!(
            "domain: home.arpa\n",
            "networks:\n",
            "  - name: uplink\n",
            "    internet: exposed\n",
            "  - name: vpn\n",
            "    range: 10.99.0.0/24\n",
            "    wireguard:\n",
            "      port: 51821\n",
            "      peers:\n",
            "        - name: sensor-hall\n",
            "          address: 10.99.0.2\n",
            "          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
        ),
        concat!(
            "networks:\n",
            "  - network: uplink\n",
            "  - network: vpn\n",
            "    role: provider\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "users:\n",
            "  - name: nick\n",
            "    service: false\n",
            "vault:\n",
            "  unlock: passphrase\n",
        ),
    );
    let claims = derive(&config);
    assert_eq!(
        check_of(&claims, "wireguard:listens/vpn"),
        Check::CommandOutputContains {
            argv: argv(&["wg", "show", "vpn", "listen-port"]),
            needle: "51821\n".to_owned(),
        }
    );
    assert_eq!(
        check_of(&claims, "wireguard:peer/vpn/sensor-hall"),
        Check::CommandOutputContains {
            argv: argv(&["wg", "show", "vpn", "allowed-ips"]),
            needle: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\t10.99.0.2/32\n".to_owned(),
        }
    );
    assert_eq!(
        check_of(&claims, "wireguard:routed/vpn/sensor-hall"),
        Check::CommandOutputContains {
            argv: argv(&["ip", "-4", "-o", "route", "get", "10.99.0.2"]),
            needle: " dev vpn ".to_owned(),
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
    // The key, asked of a `wg` that answers as the kernel would: one there,
    // and none -- `wg` prints `(none)` for an interface with no key.
    let Check::CommandSucceeds { argv: script } = check_of(&claims, "wireguard:keyed/vpn") else {
        panic!("a script")
    };
    let temporary = atomos_testkit::directory!();
    let stand_in = temporary.path();
    for (printed, holds) in [
        ("C+mfq2hz8HxBpf1a9YDn2LEYTRfUMSLJOBvzIEBXrHU=", true),
        ("(none)", false),
        ("", false),
    ] {
        atomos_testkit::executable::write(
            stand_in.join("wg"),
            format!("#!/bin/sh\necho '{printed}'\n"),
            0o755,
        );
        let ran = atomos_testkit::run::command(&script[0])
            .args(&script[1..])
            .env("PATH", format!("{}:/usr/bin:/bin", stand_in.display()))
            .status()
            .expect("sh runs");
        assert_eq!(ran.success(), holds, "{printed:?}");
    }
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
    // a peer in from that address, asked of the kernel as `wg` shows it, and
    // broken by taking the profile down: mended by starting it again, which
    // sets the tunnel's peers from the profile, it holds only where the
    // profile itself names the device. A network of its own with no room,
    // and a tunnel beside a wire, which no test's own device joins, claim
    // none.
    let blocks = |range: &str, vlan: &str| {
        format!(
            "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: \
             vpn\n{vlan}    range: {range}\n    wireguard:\n      peers:\n        - name: \
             phone\n          address: 10.99.0.2\n          key: \
             AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"
        )
    };
    let source = concat!(
        "networks:\n",
        "  - network: uplink\n",
        "  - network: vpn\n",
        "    role: provider\n",
        "dns:\n",
        "  upstream: [9.9.9.9, 149.112.112.112]\n",
        "vault:\n",
        "  unlock: passphrase\n",
    );
    let claims = derive(&with_its_tunnel(&blocks("10.99.0.0/24", ""), source));
    let claim = claims
        .iter()
        .find(|claim| claim.id == "wireguard:test_peer/vpn")
        .unwrap_or_else(|| panic!("claimed: {claims:?}"));
    assert_eq!(
        (&claim.check, claim.level),
        (
            &Check::CommandOutputContains {
                argv: argv(&["wg", "show", "vpn", "allowed-ips"]),
                needle: "\t10.99.0.254/32\n".to_owned(),
            },
            Level::Two
        )
    );
    assert_eq!(
        claim.breaker,
        Breaker::Commands {
            breaks: "nmcli connection down 'vpn'".to_owned(),
            mends: "nmcli connection up 'vpn'".to_owned(),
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
                Check::CommandOutputContains { needle, .. } => needle
                    .strip_prefix('\t')
                    .and_then(|rest| rest.strip_suffix("/32\n"))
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
        concat!(
            "domain: home.arpa\n",
            "networks:\n",
            "  - name: uplink\n",
            "    internet: exposed\n",
            "  - name: vpn\n",
            "    range: 10.99.0.0/24\n",
            "    wireguard:\n",
            "      port: 51820\n",
            "      peers:\n",
            "        - name: sensor-hall\n",
            "          address: 10.99.0.2\n",
            "          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
            "  - name: office\n",
            "    range: 10.98.0.0/24\n",
            "    wireguard:\n",
            "      port: 51821\n",
            "      peers:\n",
            "        - name: laptop\n",
            "          address: 10.98.0.2\n",
            "          key: AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
        ),
        concat!(
            "networks:\n",
            "  - network: uplink\n",
            "  - network: vpn\n",
            "    role: provider\n",
            "  - network: office\n",
            "    role: provider\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "users:\n",
            "  - name: nick\n",
            "    service: false\n",
            "vault:\n",
            "  unlock: passphrase\n",
        ),
    );
    let claims = derive(&config);
    let listens = claims
        .iter()
        .find(|claim| claim.id == "wireguard:listens/vpn")
        .expect("claimed");
    let Breaker::Commands { breaks, mends } = &listens.breaker else {
        panic!("commands");
    };
    assert_eq!(breaks, "wg set 'vpn' listen-port 51822");
    assert_eq!(mends, "wg set 'vpn' listen-port 51820");
}

#[test]
fn the_address_nobody_holds_is_nobody_s_the_configuration_knows() {
    // Not the machine's, not a peer's, and not one the pool hands out: the
    // lowest left.
    let config = with_its_tunnel(
        concat!(
            "domain: home.arpa\n",
            "networks:\n",
            "  - name: uplink\n",
            "    internet: exposed\n",
            "  - name: office\n",
            "    vlan: 10\n",
            "    range: 192.168.10.0/24\n",
            "    dhcp: 192.168.10.5-192.168.10.200\n",
            "    wireguard:\n",
            "      peers:\n",
            "        - name: branch-office\n",
            "          address: 192.168.10.2\n",
            "          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
        ),
        concat!(
            "networks:\n",
            "  - network: uplink\n",
            "  - network: office\n",
            "    role: provider\n",
            "    address: 192.168.10.1\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "users:\n",
            "  - name: nick\n",
            "    service: false\n",
            "vault:\n",
            "  unlock: passphrase\n",
        ),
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
        concat!(
            "domain: home.arpa\n",
            "networks:\n",
            "  - name: uplink\n",
            "    internet: exposed\n",
            "  - name: headquarters\n",
            "    vlan: 10\n",
            "    range: 192.168.10.0/24\n",
            "    wireguard:\n",
            "      peers:\n",
            "        - name: branch-office\n",
            "          address: 192.168.10.201\n",
            "          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
        ),
        concat!(
            "networks:\n",
            "  - network: uplink\n",
            "  - network: headquarters\n",
            "    role: provider\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "users:\n",
            "  - name: nick\n",
            "    service: false\n",
            "vault:\n",
            "  unlock: passphrase\n",
        ),
    );
    let claims = derive(&config);
    // Every question is the tunnel's, beside the wire, of the name the
    // kernel takes.
    assert_eq!(
        check_of(&claims, "wireguard:listens/headquarters"),
        Check::CommandOutputContains {
            argv: argv(&["wg", "show", "headquarters-wg", "listen-port"]),
            needle: "51820\n".to_owned(),
        }
    );
    assert_eq!(
        check_of(&claims, "wireguard:routed/headquarters/branch-office"),
        Check::CommandOutputContains {
            argv: argv(&["ip", "-4", "-o", "route", "get", "192.168.10.201"]),
            needle: " dev headquarters-wg ".to_owned(),
        }
    );
    assert!(
        claims
            .iter()
            .any(|claim| claim.id == "firewall:reverse_path/headquarters-wg")
    );
    // The wire answers for the peers.
    assert_eq!(
        check_of(&claims, "wireguard:proxied/headquarters"),
        Check::FileEquals {
            path: "/proc/sys/net/ipv4/conf/headquarters/proxy_arp".to_owned(),
            content: "1".to_owned(),
        }
    );
    // Up, with the machine's address on the network and not the network's
    // prefix, which is the wire's.
    let Check::CommandSucceeds { argv: script } = check_of(&claims, "wireguard:up/headquarters")
    else {
        panic!("a script")
    };
    assert!(
        script[2].contains("show dev 'headquarters-wg' | grep -qF ' inet 192.168.10.1/32 '"),
        "{script:?}"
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
        concat!(
            "domain: office.example.com\n",
            "networks:\n",
            "  - name: uplink\n",
            "    internet: exposed\n",
            "  - name: vpn\n",
            "    range: 10.99.0.0/24\n",
            "    wireguard:\n",
            "      peers:\n",
            "        - name: camera\n",
            "          address: 10.99.0.4\n",
            "          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
        ),
        concat!(
            "networks:\n",
            "  - network: uplink\n",
            "  - network: vpn\n",
            "    role: provider\n",
            "dns:\n",
            "  upstream: [9.9.9.9, 149.112.112.112]\n",
            "vault:\n",
            "  unlock: passphrase\n",
        ),
    );
    let Check::WiresEncrypted(declared) =
        check_of(&claims, atomos_config::expectations::traffic::CLAIM)
    else {
        panic!("traffic:encrypted is the wires' claim");
    };
    assert_eq!(declared.provides, []);
}
