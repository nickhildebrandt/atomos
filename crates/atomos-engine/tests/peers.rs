// SPDX-License-Identifier: Apache-2.0

//! The configuration a foreign `WireGuard` device is shown once (Q-158,
//! D-20261229-2152-19), read by the programs that are going to read it: `wg-quick`, which takes the file as it
//! is written, and `wg`, which gives what it strips to the kernel -- in a
//! network namespace of the test's own, on an interface made for it, and
//! asked back what the kernel now holds.
//!
//! §7: generated configuration is validated by the tool that reads it. That
//! the device's key, its preshared key and the server's are the ones the file
//! names, that the
//! machine is where it says and the network what goes through it -- all asked
//! of the kernel's own interface rather than of the text.
//!
//! Marked `#[ignore]`, and run by the `mechanism` stage where `wg`, `wg-quick`,
//! `ip` and `unshare` are there.

mod common;

use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::wireguard::{Pair, PresharedKey};

/// A machine whose VPN lets a device in by the public half `{key}` stands
/// for, reached at its public network's static address: an address the
/// test's namespace needs no resolver for.
const PEERED: (&str, &str) = (
    "domain: home.arpa\nnetworks:\n  - name: external\n    internet: exposed\n  - name: vpn\n    \
     range: 10.99.0.0/24\n    vpn:\n      port: 51821\n      peers:\n        - name: \
     sensor-hall\n          address: 10.99.0.2\n          key: {key}\n",
    "networks:\n  - network: external\n    address: 203.0.113.7/24\n    gateway: 203.0.113.1\n  \
     - network: vpn\n    role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  \
     unlock: passphrase\n",
);

#[test]
#[ignore = "an oracle: needs wg, wg-quick, ip and unshare, and the mechanism stage runs it"]
fn wireguard_takes_the_file_a_device_is_handed_as_the_build_meant_it() {
    let device = Pair::made(KeyKind::WireGuardPeer).expect("the device's pair");
    let preshared = PresharedKey::made().expect("the pair's preshared key");
    let config = common::on(&PEERED.0.replace("{key}", device.public()), PEERED.1);
    let server = Pair::made(KeyKind::WireGuardAccess).expect("the server's");
    let access = &config.wireguard[0];
    let shown = atomos_engine::peers::file(
        &config,
        access,
        &access.peers.value[0],
        (
            device.private().expose_secret(),
            preshared.text().expose_secret(),
        ),
        server.public(),
    )
    .expect("a file");
    let file = shown.expose_secret();

    // As the build keeps it: named after the network, which is what
    // `wg-quick` names the tunnel on the device.
    let temporary = common::directory("handed");
    let at = temporary.path();
    let written = at.join("vpn.conf");
    std::fs::write(&written, file).expect("written");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test gives a mode to the file it just wrote"
    )]
    std::fs::set_permissions(
        &written,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .expect("its mode");
    // What `wg-quick up` would do with it, without bringing anything up:
    // strip what is its own, give the rest to the kernel's interface, and say
    // what that interface holds.
    let said = atomos_testkit::run::command("unshare")
        .args([
            "--map-root-user",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "sh",
            "-c",
            "ip link add wg0 type wireguard && wg-quick strip \"$1\" > \"$1.stripped\" && \
             wg setconf wg0 \"$1.stripped\" && wg show wg0 dump",
            "oracle",
        ])
        .arg(&written)
        .output()
        .expect("unshare runs; the mechanism stage checks it is there");
    let dump = String::from_utf8_lossy(&said.stdout);
    assert!(
        said.status.success(),
        "WireGuard refused the file:\n{}\n{file}",
        String::from_utf8_lossy(&said.stderr)
    );
    // `wg show dump`: the interface's private key, public key, port and
    // mark; then each peer's public key, preshared key, endpoint, allowed
    // addresses, last handshake, bytes in and out, and keepalive.
    let mut lines = dump.lines();
    let interface: Vec<&str> = lines.next().expect("the interface").split('\t').collect();
    assert_eq!(
        interface[0],
        device.private().expose_secret(),
        "the device's own key"
    );
    assert_eq!(
        interface[1],
        device.public(),
        "and the public half the project writes"
    );
    let peer: Vec<&str> = lines.next().expect("the machine").split('\t').collect();
    assert_eq!(peer[0], server.public(), "the server's key");
    assert_eq!(
        peer[1],
        preshared.text().expose_secret(),
        "the pair's preshared key"
    );
    assert_eq!(peer[2], "203.0.113.7:51821", "where it is reached");
    assert_eq!(peer[3], "10.99.0.0/24", "the network alone");
    assert_eq!(peer[7], "25", "kept open");
    assert!(lines.next().is_none(), "and no other peer:\n{dump}");
}
