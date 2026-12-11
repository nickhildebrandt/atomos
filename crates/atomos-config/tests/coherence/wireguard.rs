// SPDX-License-Identifier: Apache-2.0

//! `WireGuard` against the networks, the ways out and the wires beside it.

use atomos_config::read;
use indoc::indoc;

use super::accepts;
use crate::common::refusals::expect_contradiction;

/// A gateway with an office network whose clients the laptop joins, and a
/// network of the VPN's own for the phone (Q-132).
const WIREGUARD: &str = indoc! {"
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
        address: 192.168.10.1/24
        dhcp:
          range: 192.168.10.100-192.168.10.200
      - name: vpn
        role: provider
        address: 10.99.0.1/24
    dns:
      upstream: [9.9.9.9, 149.112.112.112]
    users:
      - name: nick
    wireguard:
      - network: office
        peers:
          - name: branch-office
            address: 192.168.10.201
            key: generate
      - network: vpn
        port: 51821
        peers:
          - name: sensor-hall
            address: 10.99.0.2
            key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
"};

fn wireguard_replacing(old: &str, new: &str) -> String {
    assert_eq!(WIREGUARD.matches(old).count(), 1, "{old}");
    WIREGUARD.replace(old, new)
}

#[test]
fn a_generated_peer_needs_a_file_that_says_where_it_reaches_the_machine() {
    // Q-158: the device's file names the machine by the instance's domain,
    // else by the public network's fixed address -- and with neither, the
    // file would lead nowhere, which is refused at the peer's key. A domain
    // set aside for inside, `home.arpa`, is no way in from the internet.
    let vaulted = WIREGUARD.replace(
        "users:\n  - name: nick\n",
        "users:\n  - name: nick\nvault:\n  unlock: passphrase\n",
    );
    let nowhere = expect_contradiction(&vaulted);
    assert_eq!(nowhere.primary.field, "wireguard.peers.key");
    assert!(
        nowhere.problem.contains("\"branch-office\" on \"office\""),
        "{nowhere:?}"
    );
    assert_eq!(nowhere.related[0].field, "domain");
    for option in [
        "`domain` a public one",
        "`dyndns`",
        "fixed address",
        "public key",
    ] {
        assert!(
            nowhere.remedy.contains(option),
            "{option}: {}",
            nowhere.remedy
        );
    }
    // A public domain, or a fixed address on the public network: built.
    accepts(&vaulted.replace("domain: home.arpa\n", "domain: office.example.com\n"));
    accepts(&vaulted.replace(
        "    role: consumer\n    address: dhcp\n",
        "    role: consumer\n    address: 203.0.113.7/24\n    gateway: 203.0.113.1\n",
    ));
    // And no domain at all is refused before, at the network it serves
    // (Q-278).
    let unnamed = expect_contradiction(&vaulted.replace("domain: home.arpa\n", ""));
    assert_eq!(unnamed.primary.field, "networks.role");
    // Its peers' keys written, both are built without a way in: the network
    // with a wire the branch office joins, and the sensor's network of its
    // own -- its server key in the vault, which says how it opens.
    let written = wireguard_replacing(
        "key: generate",
        "key: +/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=",
    )
    .replace(
        "users:\n  - name: nick\n",
        "users:\n  - name: nick\nvault:\n  unlock: passphrase\n",
    );
    accepts(&written);
    // Without saying how the vault its server key is in opens, not.
    let unsaid = expect_contradiction(&written.replace("vault:\n  unlock: passphrase\n", ""));
    assert_eq!(unsaid.primary.field, "wireguard.network");
}

#[test]
fn a_whole_tunnel_needs_the_machine_as_its_way_out() {
    // Q-197: a device that sends everything through the tunnel is routed to
    // the public network -- by a route for its network, or for a group that
    // lists it -- or it would reach nothing.
    let whole = wireguard_replacing(
        "key: generate",
        "key: +/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=",
    )
    .replace(
        "key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
        "key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n        tunnel: full\n",
    )
    .replace(
        "users:\n  - name: nick\n",
        "users:\n  - name: nick\nvault:\n  unlock: passphrase\n",
    );
    let nowhere = expect_contradiction(&whole);
    assert_eq!(nowhere.primary.field, "wireguard.peers.tunnel");
    assert!(
        nowhere.problem.contains("from \"vpn\" to uplink"),
        "{}",
        nowhere.problem
    );
    // With no public network, the access itself is refused first: nothing
    // is reached from outside.
    let private = expect_contradiction(&whole.replace("    internet: exposed\n", ""));
    assert_eq!(private.primary.field, "wireguard.network");
    assert!(
        private
            .problem
            .contains("the internet reaches into no network"),
        "{}",
        private.problem
    );
    let routed = |route: &str| format!("{whole}firewall:\n{route}");
    accepts(&routed("  routes:\n    - from: vpn\n      to: uplink\n"));
    // A route for a group the device is not in is no way out for it.
    let grouped = |client: &str| {
        routed(&format!(
            "  groups:\n    - name: sensors\n      network: vpn\n      clients:\n        \
             - address: {client}\n  routes:\n    - from: vpn\n      to: uplink\n      only: \
             [sensors]\n"
        ))
    };
    accepts(&grouped("10.99.0.2"));
    assert_eq!(
        expect_contradiction(&grouped("10.99.0.3")).primary.field,
        "wireguard.peers.tunnel"
    );
    // Said as anything else, refused, naming the two it may be.
    let sideways = read(
        "gw.yaml",
        &whole.replace("tunnel: full", "tunnel: sideways"),
    )
    .expect_err("refused")
    .to_string();
    assert!(sideways.contains("split, full"), "{sideways}");
}

#[test]
fn the_tunnel_beside_a_wire_is_the_one_its_access_makes() {
    // One access, to a network with a wire: its tunnel is beside that
    // network and no other.
    let config = read(
        "gw.yaml",
        &wireguard_replacing(
            "  - network: vpn\n    port: 51821\n    peers:\n      - name: sensor-hall\n        \
             address: 10.99.0.2\n        key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
            "",
        )
        .replace(
            "  - name: vpn\n    role: provider\n    address: 10.99.0.1/24\n",
            "",
        )
        .replace(
            "key: generate",
            "key: +/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=",
        )
        .replace(
            "users:\n  - name: nick\n",
            "users:\n  - name: nick\nvault:\n  unlock: passphrase\n",
        ),
    )
    .expect("accepted");
    let beside = |name: &str| {
        let network = config
            .networks
            .iter()
            .find(|network| network.name.value == name)
            .expect("declared");
        config.beside(network)
    };
    assert_eq!(beside("office"), Some("office-wg".to_owned()));
    assert_eq!(beside("uplink"), None);
}

#[test]
fn two_tunnels_beside_wires_are_two_interfaces() {
    // Fifteen characters for an interface's name: the tunnel beside a
    // network is its first twelve and -wg, and two networks alike that far
    // would be one interface.
    let alike = |first: &str, second: &str| {
        WIREGUARD
            .replace(
                "key: generate",
                "key: +/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=",
            )
            .replace(
                "users:\n  - name: nick\n",
                "users:\n  - name: nick\nvault:\n  unlock: passphrase\n",
            )
            .replace("name: office", &format!("name: {first}"))
            .replace("network: office", &format!("network: {first}"))
            .replace("name: vpn", &format!("name: {second}"))
            .replace("network: vpn", &format!("network: {second}"))
            .replace(
                "address: 10.99.0.1/24\n",
                "address: 10.99.0.1/24\n    vlan: 11\n",
            )
    };
    let one = expect_contradiction(&alike("headquarters1", "headquarters2"));
    assert!(
        one.problem
            .contains("would both be the interface headquarters-wg"),
        "{one:?}"
    );
    assert_eq!(one.related.len(), 1, "both accesses named");
    accepts(&alike("headquarters", "branch-office"));

    // A wire no access joins has no tunnel beside it, alike or not.
    accepts(&alike("headquarters1", "vpn").replace(
        "dns:\n",
        "  - name: headquarters2\n    role: provider\n    vlan: 12\n    address: \
         192.168.12.1/24\ndns:\n",
    ));
    // Nor has a network of the VPN's own: its interface is the tunnel, by
    // the network's whole name.
    accepts(
        &alike("headquarters1", "headquarters2")
            .replace("    vlan: 10\n", "")
            .replace("    vlan: 11\n", "")
            .replace(
                "    dhcp:\n      range: 192.168.10.100-192.168.10.200\n",
                "",
            ),
    );
}

#[test]
fn an_access_joins_a_declared_network_this_machine_runs() {
    let nowhere = expect_contradiction(&wireguard_replacing(
        "  - network: office\n",
        "  - network: hall\n",
    ));
    assert!(
        nowhere.problem.contains("no network is called"),
        "{nowhere:?}"
    );
    assert!(
        nowhere.remedy.contains("office"),
        "names the networks there are"
    );
    let theirs = expect_contradiction(&wireguard_replacing(
        "  - network: office\n",
        "  - network: uplink\n",
    ));
    assert!(theirs.problem.contains("does not run"), "{theirs:?}");
    assert_eq!(theirs.related[0].field, "networks.role");
}

#[test]
fn a_network_of_the_vpn_s_own_has_no_pool_and_no_socket() {
    let pooled = expect_contradiction(&wireguard_replacing(
        "    address: 10.99.0.1/24\n",
        "    address: 10.99.0.1/24\n    dhcp:\n      range: 10.99.0.100-10.99.0.200\n",
    ));
    assert!(
        pooled
            .problem
            .contains("a pool on a network no wire carries"),
        "{pooled:?}"
    );
    let wired = expect_contradiction(&wireguard_replacing(
        "    address: 10.99.0.1/24\n",
        "    address: 10.99.0.1/24\n    port: pci-0000:00:12.0\n    tagged: false\n",
    ));
    assert!(wired.problem.contains("a socket"), "{wired:?}");
    assert_eq!(wired.related[0].field, "wireguard.network");
}

#[test]
fn a_peer_sits_on_its_network_at_an_address_of_its_own() {
    for (address, said) in [
        ("192.168.11.5", "is not on"),
        ("192.168.10.1", "this machine's own address"),
        ("192.168.10.255", "broadcast address"),
        ("192.168.10.150", "in the pool"),
    ] {
        let refused = expect_contradiction(&wireguard_replacing(
            "address: 192.168.10.201\n",
            &format!("address: {address}\n"),
        ));
        assert!(refused.problem.contains(said), "{address}: {refused:?}");
        assert_eq!(refused.primary.field, "wireguard.peers.address");
    }
    let twice = expect_contradiction(&wireguard_replacing(
        "        key: generate\n",
        "        key: generate\n      - name: camera-gate\n        \
         address: 192.168.10.201\n        key: generate\n",
    ));
    assert!(twice.problem.contains("two peers' address"), "{twice:?}");
}

#[test]
fn an_access_is_reached_over_the_exposed_network_on_a_port_of_its_own() {
    let shut_in = expect_contradiction(&wireguard_replacing("    internet: exposed\n", ""));
    assert!(
        shut_in
            .problem
            .contains("the internet reaches into no network"),
        "{shut_in:?}"
    );
    let shared = expect_contradiction(&wireguard_replacing(
        "    port: 51821\n",
        "    port: 51820\n",
    ));
    assert!(
        shared.problem.contains("both answer on port 51820"),
        "{shared:?}"
    );
    assert_eq!(shared.related.len(), 1, "both accesses named");
}
