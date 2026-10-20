// SPDX-License-Identifier: Apache-2.0

//! The file a `WireGuard` peer whose key is `generate` is handed (Q-158):
//! what the device needs to join its network, in `wg-quick`'s format, which
//! every client reads -- written into the keys directory as
//! `wireguard/<peer>/<network>.conf`, again at every build, as where the
//! machine is reached may have changed while the key has not.
//!
//! **Where it reaches the machine** is the instance's `domain`, which `dyndns`
//! keeps pointing here, else the public network's fixed address; a
//! configuration with neither is refused before anything is built.
//!
//! **Split**: the network the device joins goes through the tunnel, and
//! nothing else -- a sensor that sends its readings home is not a device
//! whose every connection has to cross the office.
//!
//! **Kept open**: a keepalive every 25 seconds, so that a device behind
//! somebody else's NAT is still reachable from the network when it has said
//! nothing for a while.

use atomos_config::Config;
use atomos_config::schema::networks::subnet;
use atomos_config::schema::wireguard::{Peer, WireGuard};

/// How often a device says it is there, in seconds: `WireGuard`'s own
/// suggestion for a peer behind NAT.
const KEEPALIVE: u16 = 25;

/// The file for `peer` of `access`, holding the device's private half
/// `private`, for the server whose public half is `server`. None where the
/// configuration says neither where the machine is reached nor the network --
/// which its check refuses before a build.
#[must_use]
pub fn file(
    config: &Config,
    access: &WireGuard,
    peer: &Peer,
    private: &str,
    server: &str,
) -> Option<String> {
    let endpoint = config.reached_at()?;
    let network = config
        .networks
        .iter()
        .find(|network| network.name.value == access.network.value)?;
    let joined = subnet(&network.address.value)?;
    let machine = &config.name.value;
    Some(format!(
        "# Written by atomos for the device {device} on the network {name} of\n\
         # {machine} (Q-158): its WireGuard configuration, as wg-quick and every\n\
         # client that reads one take it. It holds the device's private key: keep\n\
         # it on the device, and nowhere else.\n\
         \n\
         [Interface]\n\
         PrivateKey = {private}\n\
         Address = {address}/32\n\
         \n\
         [Peer]\n\
         # {machine}, where it is reached from the internet.\n\
         PublicKey = {server}\n\
         Endpoint = {endpoint}:{port}\n\
         # The network alone goes through the tunnel.\n\
         AllowedIPs = {joined}\n\
         # Said every {KEEPALIVE} seconds, so that the device is reached behind a NAT.\n\
         PersistentKeepalive = {KEEPALIVE}\n",
        device = peer.name.value,
        name = access.network.value,
        private = private.trim(),
        address = peer.address.value,
        server = server.trim(),
        port = access.port_or_default(),
    ))
}

#[cfg(test)]
mod tests {
    use super::file;

    /// A gateway whose VPN is a network of its own, reached at its domain.
    const SOURCE: &str = "name: gw\ndomain: office.example.com\nnetworks:\n  - name: external\n    \
                          role: consumer\n    address: dhcp\n    public: true\n  - name: vpn\n    \
                          role: provider\n    address: 10.99.0.1/24\ndns:\n  upstream: [9.9.9.9, \
                          149.112.112.112]\nwireguard:\n  - network: vpn\n    port: 51821\n    \
                          peers:\n      - name: sensor-hall\n        address: 10.99.0.2\n        \
                          key: generate\nvault:\n  unlock: passphrase\n";

    #[test]
    fn a_device_is_handed_its_key_the_server_s_and_where_it_is_reached() {
        let config = atomos_config::parse("gw.yaml", SOURCE).expect("parses");
        let access = &config.wireguard[0];
        let written = file(
            &config,
            access,
            &access.peers.value[0],
            "cGVlcidzIHByaXZhdGUgaGFsZiwgMzIgYnl0ZXMhISE=\n",
            "c2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=",
        )
        .expect("a file");
        for line in [
            "[Interface]\nPrivateKey = cGVlcidzIHByaXZhdGUgaGFsZiwgMzIgYnl0ZXMhISE=\nAddress = \
             10.99.0.2/32\n",
            "PublicKey = c2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=\n",
            "Endpoint = office.example.com:51821\n",
            "AllowedIPs = 10.99.0.0/24\n",
            "PersistentKeepalive = 25\n",
        ] {
            assert!(written.contains(line), "{line:?} in:\n{written}");
        }
        assert!(written.starts_with("# Written by atomos for the device sensor-hall"));
        // Without a domain, at the public network's fixed address.
        let fixed = atomos_config::parse(
            "gw.yaml",
            &SOURCE
                .replace("domain: office.example.com\n", "")
                .replace("    address: dhcp\n", "    address: 203.0.113.7/24\n"),
        )
        .expect("parses");
        let access = &fixed.wireguard[0];
        let written = file(&fixed, access, &access.peers.value[0], "a", "b").expect("a file");
        assert!(
            written.contains("Endpoint = 203.0.113.7:51821\n"),
            "{written}"
        );
    }
}
