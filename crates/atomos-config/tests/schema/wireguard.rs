// SPDX-License-Identifier: Apache-2.0

//! `WireGuard`: peers, addresses, keys and the access's port.

use atomos_config::error::Error;
use atomos_config::project;
use atomos_config::schema::Config;

use crate::common::projects::on;
use crate::common::refusals::expect_invalid_on;

/// A project with an access to a network of the VPN's own, with `tunnel`
/// as its `wireguard` block's lines.
fn tunnelled(tunnel: &str) -> String {
    format!(
        "domain: home.arpa\n\
         networks:\n  - name: uplink\n    internet: exposed\n  \
         - name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n{tunnel}"
    )
}

/// The machine at the tunnel's end: on the uplink, providing the VPN's
/// network, with `vault` as how its vault opens.
fn end(vault: &str) -> String {
    format!(
        "networks:\n  - network: uplink\n  - network: vpn\n    role: provider\n\
         dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
         users:\n  - name: nick\n    service: false\n{vault}"
    )
}

/// The vault the tunnel's end keeps its key in.
const VAULT: &str = "vault:\n  unlock: passphrase\n";

/// The tunnel with `tunnel` as its lines, at an end whose vault opens.
fn at_the_end(tunnel: &str) -> Result<Config, Error> {
    on(&tunnelled(tunnel), &end(VAULT))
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
    format!("      peers:\n        - {}\n", lines.join("\n          "))
}

/// Verifies: S-SECRET-2.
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
        // As long as a key, but three characters of padding, which base64
        // never has.
        (
            "key",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdH===",
            "neither a WireGuard public key nor `generate`",
        ),
    ] {
        let refused = expect_invalid_on(&tunnelled(&peer_with(field, value)), &end(VAULT));
        assert_eq!(
            refused.field,
            format!("networks.wireguard.peers.{field}"),
            "{value}"
        );
        assert_eq!(refused.path, project::FILE, "{value}");
        assert!(refused.problem.contains(said), "{value}: {refused:?}");
        // A key refused is never repeated: it may be the private one.
        if field == "key" {
            assert!(!refused.found.contains(value), "{value}: {refused:?}");
        }
    }
    // And the two forms of a key it takes reach the rest of the checks: a
    // key the build makes gets as far as where the device's file says the
    // machine is reached (Q-158) -- which `home.arpa` does not say -- and a
    // written one as far as the vault its server key is in.
    match at_the_end(&peer_with("key", "generate")) {
        Err(Error::Contradiction(nowhere)) => {
            assert!(
                nowhere.problem.contains("nothing says where"),
                "{nowhere:?}"
            );
        }
        other => panic!("expected the file's endpoint to be asked for: {other:?}"),
    }
    let written = tunnelled(&peer_with(
        "key",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    ));
    // Its server key is in the vault, which opens as the file says: there
    // is no default (Q-405).
    match on(&written, &end("")) {
        Err(Error::Contradiction(unsaid)) => {
            assert!(
                unsaid.problem.contains("nothing says how the vault opens"),
                "{unsaid:?}"
            );
        }
        other => panic!("expected the vault to be asked for: {other:?}"),
    }
    let config = on(&written, &end(VAULT)).expect("the vault opens by a passphrase");
    assert!(config.vault.is_some());
}

#[test]
fn a_wireguard_access_has_peers_a_port_and_each_peer_once() {
    let empty = expect_invalid_on(&tunnelled("      peers: []\n"), &end(VAULT));
    assert_eq!(empty.field, "networks.wireguard.peers");
    let port = expect_invalid_on(
        &tunnelled(&format!("      port: 0\n{}", peer_with("", ""))),
        &end(VAULT),
    );
    assert_eq!(port.field, "networks.wireguard.port");
    let twice = expect_invalid_on(
        &tunnelled(&format!(
            "{}        - name: sensor-hall\n          address: 10.99.0.3\n          \
             key: generate\n",
            peer_with("", "")
        )),
        &end(VAULT),
    );
    assert!(twice.problem.contains("the same peer twice"), "{twice:?}");
}

#[test]
fn an_access_nobody_may_use_is_refused() {
    let Err(Error::Invalid(invalid)) = at_the_end("      peers: []\n") else {
        panic!("an access with no peer");
    };
    // Said of the project's network, where the access is written: a list
    // written empty, as every list is (D1).
    assert_eq!(invalid.field, "networks.wireguard.peers");
    assert_eq!(invalid.problem, "written with nothing in it");
}
