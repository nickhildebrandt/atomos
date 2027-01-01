// SPDX-License-Identifier: Apache-2.0

//! `WireGuard`: peers, addresses, keys and the access's port.

use atomos_config::error::Error;
use atomos_config::project;
use atomos_config::schema::Config;
use atomos_config::schema::wireguard::{preshared_entry, preshared_of};

use crate::common::projects::on;
use crate::common::refusals::expect_invalid_on;

/// A project with an access to a network of the VPN's own, with `tunnel`
/// as its `vpn` block's lines.
fn tunnelled(tunnel: &str) -> String {
    format!(
        "domain: home.arpa\n\
         networks:\n  - name: uplink\n    internet: exposed\n  \
         - name: vpn\n    range: 10.99.0.0/24\n    vpn:\n{tunnel}"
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

/// Verifies: D-20261229-2152-19 and decision 0082 (a device's key is its
/// public half, written; `generate` refused where it is written, naming the
/// decision and the command that makes a device's pair). Technique:
/// partition over `peers.key` -- a public key, `generate`, malformed (too
/// short, not base64, padded past what base64 pads, a secret's word) -- and
/// over the name (one the vault cannot keep its preshared key by too) and
/// the address. Oracle: the decisions, and wg(8)'s key (32 bytes in
/// base64).
#[test]
fn a_wireguard_peer_is_a_name_an_address_and_a_public_key() {
    for (field, value, said) in [
        ("name", "Sensor Hall", "not a name"),
        ("name", "9phone", "not a name"),
        // A name the vault keeps no entry by, beside its network's: the
        // entry of its preshared key would be longer than the vault's 63.
        (
            "name",
            "sensor-hall-of-the-east-wing-by-the-old-gate",
            "too long beside its network's name",
        ),
        ("address", "10.99.0", "not an IPv4 address"),
        ("key", "c2VjcmV0", "not a WireGuard public key"),
        (
            "key",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            "not a WireGuard public key",
        ),
        (
            "key",
            "!!ECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "not a WireGuard public key",
        ),
        // As long as a key, but three characters of padding, which base64
        // never has.
        (
            "key",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdH===",
            "not a WireGuard public key",
        ),
    ] {
        let refused = expect_invalid_on(&tunnelled(&peer_with(field, value)), &end(VAULT));
        assert_eq!(
            refused.field,
            format!("networks.vpn.peers.{field}"),
            "{value}"
        );
        assert_eq!(refused.path, project::FILE, "{value}");
        assert!(refused.problem.contains(said), "{value}: {refused:?}");
        // A key refused is never repeated: it may be the private one.
        if field == "key" {
            assert!(!refused.found.contains(value), "{value}: {refused:?}");
        }
    }
    // `generate`, which a build made a device's pair for until
    // D-20261229-2152-19, refused at the key, naming the decision and the
    // command that makes a pair in memory and shows it once.
    let generate = expect_invalid_on(&tunnelled(&peer_with("key", "generate")), &end(VAULT));
    assert_eq!(generate.field, "networks.vpn.peers.key");
    assert!(
        generate.problem.contains("D-20261229-2152-19"),
        "{generate:?}"
    );
    assert!(generate.remedy.contains("atomos vpn add"), "{generate:?}");
    assert!(generate.remedy.contains("never stored"), "{generate:?}");
    assert!(at_the_end(&peer_with("key", "generate")).is_err());
    // A written key reaches the rest of the checks, as far as the vault its
    // server key is in.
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
    assert_eq!(empty.field, "networks.vpn.peers");
    let port = expect_invalid_on(
        &tunnelled(&format!("      port: 0\n{}", peer_with("", ""))),
        &end(VAULT),
    );
    assert_eq!(port.field, "networks.vpn.port");
    let twice = expect_invalid_on(
        &tunnelled(&format!(
            "{}        - name: sensor-hall\n          address: 10.99.0.3\n          \
             key: AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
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
    assert_eq!(invalid.field, "networks.vpn.peers");
    assert_eq!(invalid.problem, "written with nothing in it");
}

/// Verifies: decision 0066 as amended 2026-12-20 (R-50, a device's
/// preshared key kept under its name). Technique: example of an entry read
/// back, and partition of entries that are no device's. Oracle: the
/// entry's form, `wireguard_preshared_<network>_<device>`, whose two names
/// hold no underscore.
#[test]
fn a_preshared_key_s_entry_names_its_network_and_its_device() {
    let entry = preshared_entry("vpn", "sensor-hall");
    assert_eq!(entry, "wireguard_preshared_vpn_sensor-hall");
    assert_eq!(preshared_of(&entry), Some(("vpn", "sensor-hall")));
    for other in ["wireguard_vpn", "ca_root", "isp", "wireguard_preshared_vpn"] {
        assert_eq!(preshared_of(other), None, "{other}");
    }
}

/// Verifies: the coordinator's ruling of 2026-12-31 12:2x on
/// archreview-r160-7 (b), decision 0082 (one spelling). Technique:
/// partition of the network's key for its tunnel -- `vpn`, read, and
/// `wireguard`, its word before. Oracle: the ruling -- the key follows the
/// noun of `atomos vpn add` and `remove`; the old word is a key nobody
/// knows, refused with `vpn` among the keys offered, and no alias.
#[test]
fn a_network_s_tunnel_is_its_vpn_block_and_wireguard_is_no_key_of_it() {
    let read = at_the_end(&peer_with("", "")).expect("`vpn:` read");
    assert_eq!(read.wireguard.len(), 1);
    assert_eq!(read.wireguard[0].network.value, "vpn");
    let old = tunnelled(&peer_with("", "")).replace("    vpn:\n", "    wireguard:\n");
    assert!(old.contains("    wireguard:\n      peers:"), "{old}");
    let why = project::read(project::FILE, &old)
        .map(drop)
        .map_err(|error| atomos_error::said(&error))
        .expect_err("`wireguard:` refused");
    // At the key's line, the keys a network takes offered, `vpn` among them.
    let offered: Vec<&str> = why
        .lines()
        .find_map(|line| {
            line.split_once("networks.wireguard: unknown field `wireguard`, expected one of ")
        })
        .map_or_else(Vec::new, |(_, offered)| offered.split(", ").collect());
    assert!(offered.contains(&"vpn"), "{why}");
}
