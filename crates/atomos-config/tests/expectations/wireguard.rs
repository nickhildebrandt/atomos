// SPDX-License-Identifier: Apache-2.0

//! `WireGuard`: a device's pair, a tunnel's network, port and fields.

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt as _;

use atomos_config::expectations::{Breaker, Check, Level, derive};
use indoc::indoc;

use super::{argv, check_of, config};

#[test]
fn a_device_whose_pair_the_build_makes_is_claimed_joined_as_it_and_out_where_whole() {
    // Q-159: the prober joins as the device, with the file it was handed;
    // where the device sends everything through the tunnel (Q-197), it
    // reaches the world too. A device whose key is written has no file of
    // its own to join with, and nothing is claimed of it here.
    let mut config = config(indoc! {"
        name: gw
        domain: office.example.com
        networks:
          - name: uplink
            role: consumer
            address: dhcp
            internet: exposed
          - name: vpn
            role: provider
            address: 10.99.0.1/24
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        firewall:
          routes:
            - from: vpn
              to: uplink
        vault:
          unlock: passphrase
        wireguard:
          - network: vpn
            peers:
              - name: sensor-hall
                address: 10.99.0.2
                key: generate
              - name: roaming
                address: 10.99.0.3
                key: generate
                tunnel: full
              - name: camera
                address: 10.99.0.4
                key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    "});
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
    let claims = derive(&config(indoc! {"
        name: gw
        domain: home.arpa
        networks:
          - name: uplink
            role: consumer
            address: dhcp
            internet: exposed
          - name: vpn
            role: provider
            vlan: 10
            address: 10.99.0.1/30
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
        wireguard:
          - network: vpn
            peers:
              - name: phone
                address: 10.99.0.2
                key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    "}));
    let ids: BTreeSet<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
    assert!(ids.contains("wireguard:answered_for/vpn/phone"), "{ids:?}");
    assert!(
        !ids.contains("wireguard:answers_for_peers_alone/vpn"),
        "{ids:?}"
    );
}

#[test]
fn wireguard_under_a_vault_a_tpm_opens_is_said_to_be_not_built() {
    // An installation whose vault the installer seals to its TPM: nothing
    // gives the interface its key until the installer is built.
    let source = indoc! {"
        name: gw
        domain: home.arpa
        target: installation
        networks:
          - name: uplink
            role: consumer
            address: dhcp
            internet: exposed
          - name: vpn
            role: provider
            address: 10.99.0.1/24
          - name: lan
            role: provider
            vlan: 10
            address: 192.168.10.1/24
            dhcp:
              range: 192.168.10.100-192.168.10.200
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: tpm
        wireguard:
          - network: vpn
            peers:
              - name: sensor-hall
                address: 10.99.0.2
                key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    "};
    let claims = derive(&config(source));
    let unbuilt = |id: &str| {
        matches!(
            claims
                .iter()
                .find(|claim| claim.id == id)
                .map(|claim| &claim.check),
            Some(Check::Unbuilt { .. })
        )
    };
    let named = |id: &str| claims.iter().any(|claim| claim.id == id);
    // Its own claims, and those about the network it makes -- asked from
    // it, of what crosses to it and from it.
    for id in [
        "wireguard:listens/vpn",
        "wireguard:peer/vpn/sensor-hall",
        "services:resolver/vpn",
        "firewall:answers/vpn",
        "firewall:closed/vpn->lan",
        "firewall:closed/lan->vpn",
    ] {
        assert!(
            named(id) && unbuilt(id),
            "{id} is asked as if it were built"
        );
    }
    // Every other network's, as built as it is.
    for id in [
        "services:resolver/lan",
        "firewall:answers/lan",
        "firewall:closed/lan->uplink",
    ] {
        assert!(named(id) && !unbuilt(id), "{id} is said to be not built");
    }
    // A vault opened at boot gives it its key.
    let opened = derive(&config(
        &source
            .replace("unlock: tpm", "unlock: passphrase")
            .replace("target: installation\n", ""),
    ));
    assert!(
        opened
            .iter()
            .filter(|claim| claim.id.contains("vpn"))
            .all(|claim| !matches!(claim.check, Check::Unbuilt { .. }))
    );
}

#[test]
fn a_wireguard_network_of_its_own_is_claimed_as_wg_shows_it() {
    let config = config(indoc! {"
        name: gw
        domain: home.arpa
        networks:
          - name: uplink
            role: consumer
            address: dhcp
            internet: exposed
          - name: vpn
            role: provider
            address: 10.99.0.1/24
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        users:
          - name: nick
        vault:
          unlock: passphrase
        wireguard:
          - network: vpn
            port: 51821
            peers:
              - name: sensor-hall
                address: 10.99.0.2
                key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    "});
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
    assert_eq!(
        check_of(&claims, "wireguard:loose/vpn"),
        Check::FileEquals {
            path: "/proc/sys/net/ipv4/conf/vpn/rp_filter".to_owned(),
            content: "2".to_owned(),
        }
    );
    // The key, asked of a `wg` that answers as the kernel would: one there,
    // and none -- `wg` prints `(none)` for an interface with no key.
    let Check::CommandSucceeds { argv: script } = check_of(&claims, "wireguard:keyed/vpn") else {
        panic!("a script")
    };
    let temporary = tempfile::Builder::new()
        .prefix("atomos-wg-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let stand_in = temporary.path();
    for (printed, holds) in [
        ("C+mfq2hz8HxBpf1a9YDn2LEYTRfUMSLJOBvzIEBXrHU=", true),
        ("(none)", false),
        ("", false),
    ] {
        let program = stand_in.join("wg");
        std::fs::write(&program, format!("#!/bin/sh\necho '{printed}'\n")).expect("a stand-in");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
            .expect("runnable");
        let ran = std::process::Command::new(&script[0])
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
fn a_tunnel_is_broken_by_moving_it_to_a_port_no_other_tunnel_listens_on() {
    // The port after the vpn's is the office's: moved there, the vpn would
    // fail to listen at all rather than listen where nobody looks, and the
    // office's would be the tunnel the break took down.
    let config = config(indoc! {"
        name: gw
        domain: home.arpa
        networks:
          - name: uplink
            role: consumer
            address: dhcp
            internet: exposed
          - name: vpn
            role: provider
            address: 10.99.0.1/24
          - name: office
            role: provider
            address: 10.98.0.1/24
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        users:
          - name: nick
        vault:
          unlock: passphrase
        wireguard:
          - network: vpn
            port: 51820
            peers:
              - name: sensor-hall
                address: 10.99.0.2
                key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
          - network: office
            port: 51821
            peers:
              - name: laptop
                address: 10.98.0.2
                key: AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    "});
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
fn a_tunnel_of_a_single_file_is_claimed_of_that_file_s_own_fields() {
    // The near miss of a project's tunnel, which is its network's in the
    // project file: here every claim is said of `wireguard` and the
    // network's `name`, at the file's own lines.
    let claims = derive(&config(indoc! {"
        name: gw
        domain: home.arpa
        networks:
          - name: uplink
            role: consumer
            address: dhcp
            internet: exposed
          - name: vpn
            role: provider
            address: 10.99.0.1/24
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
        wireguard:
          - network: vpn
            peers:
              - name: sensor-hall
                address: 10.99.0.2
                key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    "}));
    for (id, field, line) in [
        ("wireguard:listens/vpn", "wireguard.port", None),
        ("wireguard:keyed/vpn", "wireguard.network", Some(16)),
        (
            "wireguard:peer/vpn/sensor-hall",
            "wireguard.peers.key",
            Some(20),
        ),
        (
            "wireguard:routed/vpn/sensor-hall",
            "wireguard.peers.address",
            Some(19),
        ),
        ("wireguard:loose/vpn", "wireguard", None),
        ("networks:configured/vpn", "networks.name", Some(8)),
    ] {
        let claim = claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("no claim {id}"));
        assert_eq!(
            (
                claim.origin.file(),
                claim.origin.field.as_str(),
                claim.origin.line
            ),
            (String::new(), field, line),
            "{id}"
        );
    }
}

#[test]
fn the_address_nobody_holds_is_nobody_s_the_configuration_knows() {
    // Not the machine's, not a peer's, not a firewall client's, and not one
    // the pool hands out: the lowest left.
    let config = config(indoc! {"
        name: gw
        domain: home.arpa
        networks:
          - name: uplink
            role: consumer
            address: dhcp
            internet: exposed
          - name: office
            role: provider
            vlan: 10
            address: 192.168.10.2/24
            dhcp:
              range: 192.168.10.5-192.168.10.200
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        users:
          - name: nick
        vault:
          unlock: passphrase
        firewall:
          groups:
            - name: admins
              network: office
              clients:
                - address: 192.168.10.1
        wireguard:
          - network: office
            peers:
              - name: branch-office
                address: 192.168.10.3
                key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    "});
    let claims = derive(&config);
    let Check::AnswersFor {
        address, answered, ..
    } = check_of(&claims, "wireguard:answers_for_peers_alone/office")
    else {
        panic!("a neighbour asked for");
    };
    assert_eq!((address.as_str(), answered), ("192.168.10.4", false));
}

#[test]
fn a_network_with_a_wire_is_joined_by_a_tunnel_beside_it() {
    let config = config(indoc! {"
        name: gw
        domain: home.arpa
        networks:
          - name: uplink
            role: consumer
            address: dhcp
            internet: exposed
          - name: headquarters
            role: provider
            vlan: 10
            address: 192.168.10.1/24
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        users:
          - name: nick
        vault:
          unlock: passphrase
        wireguard:
          - network: headquarters
            peers:
              - name: branch-office
                address: 192.168.10.201
                key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
    "});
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
    assert_eq!(
        check_of(&claims, "wireguard:loose/headquarters"),
        Check::FileEquals {
            path: "/proc/sys/net/ipv4/conf/headquarters-wg/rp_filter".to_owned(),
            content: "2".to_owned(),
        }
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
    // The wire is claimed as a network is, and nothing claims it a tunnel.
    assert!(
        claims
            .iter()
            .any(|claim| claim.id == "networks:up/headquarters")
    );
    assert!(
        !claims
            .iter()
            .any(|claim| claim.id.contains("headquarters-wg"))
    );
}
