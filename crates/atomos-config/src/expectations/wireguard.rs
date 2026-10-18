// SPDX-License-Identifier: Apache-2.0

//! `WireGuard`, claimed on the running machine (Q-132).
//!
//! Asked of the kernel with `wg`, which the module installs beside the
//! access: the interface answers on its port; it holds a key — which only the
//! vault's agent can have given NetworkManager, since no file holds it; each
//! peer is let in with its key and from its own address alone, and is routed
//! to through the tunnel; and the interface filters what arrives on it
//! loosely, as what a tunnel carries beside an ordinary network has to be
//! (master prompt §27).
//!
//! Beside a network with a wire, the tunnel is an interface of its own: up,
//! with the machine's address on the network, and the wire's interface
//! answering for the peers' addresses, so that a host on the wire reaches a
//! peer as it reaches any other.
//!
//! Whether a peer gets through, from the public network, is the prober's to
//! ask as a peer (Q-159).

use super::{Check, Expectation, Level, Origin};
use crate::schema::Config;

/// What `wg` and the kernel answer about each access.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for access in &config.wireguard {
        let network = &access.network.value;
        let device = config.tunnel_of(access);
        let port = access.port_or_default();
        let joined = Origin::declared("wireguard.network", access.network.defined.line());
        out.push(Expectation {
            id: format!("wireguard:listens/{network}"),
            level: Level::Three,
            origin: access.port.as_ref().map_or_else(
                || Origin::defaulted("wireguard.port"),
                |written| Origin::declared("wireguard.port", written.defined.line()),
            ),
            check: Check::CommandOutputContains {
                argv: wg(&device, "listen-port"),
                needle: format!("{port}\n"),
            },
        });
        out.push(Expectation {
            id: format!("wireguard:keyed/{network}"),
            level: Level::Three,
            origin: joined.clone(),
            // A key as `wg` prints one: the vault's, handed over by its agent.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!("wg show '{device}' public-key | grep -qxE '[A-Za-z0-9+/]{{43}}='"),
                ],
            },
        });
        for peer in &access.peers.value {
            let address = &peer.address.value;
            out.push(Expectation {
                id: format!("wireguard:peer/{network}/{}", peer.name.value),
                level: Level::Two,
                origin: Origin::declared("wireguard.peers.key", peer.key.defined.line()),
                // The key, and the one address it may send from: the whole
                // line, so that 10.99.0.2/3 cannot pass on 10.99.0.2/32.
                check: Check::CommandOutputContains {
                    argv: wg(&device, "allowed-ips"),
                    needle: format!("{}\t{address}/32\n", peer.key.value),
                },
            });
            out.push(Expectation {
                id: format!("wireguard:routed/{network}/{}", peer.name.value),
                level: Level::Two,
                origin: Origin::declared("wireguard.peers.address", peer.address.defined.line()),
                // What is sent to the peer's address leaves through the
                // tunnel -- beside a wire, rather than out onto it.
                check: Check::CommandOutputContains {
                    argv: ["ip", "-4", "-o", "route", "get", address.as_str()]
                        .map(str::to_owned)
                        .to_vec(),
                    needle: format!(" dev {device} "),
                },
            });
        }
        out.push(Expectation {
            id: format!("wireguard:loose/{network}"),
            level: Level::Two,
            origin: Origin::defaulted("wireguard"),
            check: Check::FileEquals {
                path: format!("/proc/sys/net/ipv4/conf/{device}/rp_filter"),
                content: "2".to_owned(),
            },
        });
        if device == *network {
            // A network of the VPN's own is claimed up as every network is.
            continue;
        }
        let address = config
            .networks
            .iter()
            .find(|declared| declared.name.value == *network)
            .and_then(|declared| declared.address.value.split('/').next())
            .unwrap_or_default();
        out.push(Expectation {
            id: format!("wireguard:up/{network}"),
            level: Level::Three,
            origin: joined.clone(),
            // Up, and holding the machine's address on the network alone --
            // the network's prefix is the wire's.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "ip -o link show dev '{device}' | grep -q LOWER_UP && \
                         ip -4 -o address show dev '{device}' | grep -qF ' inet {address}/32 '"
                    ),
                ],
            },
        });
        out.push(Expectation {
            id: format!("wireguard:proxied/{network}"),
            level: Level::Two,
            origin: joined,
            check: Check::FileEquals {
                path: format!("/proc/sys/net/ipv4/conf/{network}/proxy_arp"),
                content: "1".to_owned(),
            },
        });
    }
    out
}

/// `wg show <device> <what>`.
fn wg(device: &str, what: &str) -> Vec<String> {
    ["wg", "show", device, what].map(str::to_owned).to_vec()
}
