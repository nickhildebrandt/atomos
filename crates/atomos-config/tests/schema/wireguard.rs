// SPDX-License-Identifier: Apache-2.0

//! `WireGuard`: peers, addresses, keys and the access's port.

use atomos_config::error::Error;
use atomos_config::read;

use super::{expect_invalid_body, with_preamble};

/// An access to a network of the VPN's own, with `peers` in place of the
/// marker; everything else about it holds but the vault.
fn wireguard_peers(peers: &str) -> String {
    format!(
        "domain: home.arpa\n\
         networks:\n  - name: uplink\n    role: consumer\n    address: dhcp\n    internet: exposed\n  \
         - name: vpn\n    role: provider\n    address: 10.99.0.1/24\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
         users:\n  - name: nick\n\
         wireguard:\n  - network: vpn\n{peers}"
    )
}

/// One peer, with `field` set to `value`.
fn peer_with(field: &str, value: &str) -> String {
    let mut peer = vec![
        ("name", "sensor-hall"),
        ("address", "10.99.0.2"),
        ("key", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="),
    ];
    for entry in &mut peer {
        if entry.0 == field {
            entry.1 = value;
        }
    }
    let lines: Vec<String> = peer
        .iter()
        .map(|(field, value)| format!("{field}: {value:?}"))
        .collect();
    format!("    peers:\n      - {}\n", lines.join("\n        "))
}

#[test]
fn a_wireguard_peer_is_a_name_an_address_and_a_public_key_or_generate() {
    for (field, value, said) in [
        ("name", "Sensor Hall", "not a name"),
        ("name", "9phone", "not a name"),
        ("address", "10.99.0", "not an IPv4 address"),
        (
            "key",
            "c2VjcmV0",
            "neither a WireGuard public key nor `generate`",
        ),
        (
            "key",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            "neither a WireGuard public key nor `generate`",
        ),
        (
            "key",
            "!!ECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "neither a WireGuard public key nor `generate`",
        ),
    ] {
        let refused = expect_invalid_body(&wireguard_peers(&peer_with(field, value)));
        assert_eq!(refused.field, format!("wireguard.peers.{field}"), "{value}");
        assert!(refused.problem.contains(said), "{value}: {refused:?}");
    }
    // And the two forms of a key it takes reach the rest of the checks: a
    // key the build makes gets as far as where the device's file says the
    // machine is reached (Q-158) -- which `home.arpa` does not say -- and a
    // written one as far as the vault its server key is in.
    let generated = with_preamble(&wireguard_peers(&peer_with("key", "generate")))
        + "vault:\n  unlock: passphrase\n";
    match read("test.yaml", &generated) {
        Err(Error::Contradiction(nowhere)) => {
            assert!(
                nowhere.problem.contains("nothing says where"),
                "{nowhere:?}"
            );
        }
        other => panic!("expected the file's endpoint to be asked for: {other:?}"),
    }
    let written = with_preamble(&wireguard_peers(&peer_with(
        "key",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    )));
    match read("test.yaml", &written) {
        Err(Error::Contradiction(unsaid)) => {
            assert!(unsaid.problem.contains("vault"), "{unsaid:?}");
        }
        other => panic!("expected the vault to be asked for: {other:?}"),
    }
}

#[test]
fn a_wireguard_access_has_peers_a_port_and_each_peer_once() {
    let empty = expect_invalid_body(&wireguard_peers("    peers: []\n"));
    assert_eq!(empty.field, "wireguard.peers");
    let port = expect_invalid_body(&wireguard_peers(&format!(
        "    port: 0\n{}",
        peer_with("", "")
    )));
    assert_eq!(port.field, "wireguard.port");
    let twice = expect_invalid_body(&wireguard_peers(&format!(
        "{}      - name: sensor-hall\n        address: 10.99.0.3\n        \
         key: generate\n",
        peer_with("", "")
    )));
    assert!(twice.problem.contains("the same peer twice"), "{twice:?}");
    let doubled = with_preamble(&format!(
        "{}  - network: vpn\n{}",
        wireguard_peers(&peer_with("", "")),
        peer_with("address", "10.99.0.3")
    ));
    let doubled = match atomos_config::read("test.yaml", &doubled) {
        Err(atomos_config::error::Error::Invalid(invalid)) => *invalid,
        other => panic!("expected the network twice to be refused: {other:?}"),
    };
    assert_eq!(doubled.field, "wireguard.network");
}
