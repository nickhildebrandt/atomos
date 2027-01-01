// SPDX-License-Identifier: Apache-2.0

//! `WireGuard`, claimed on the running machine (Q-132).
//!
//! Asked of the kernel by the daemon over WireGuard's generic family
//! (`atomos_netlink::wireguard`, roadmap M21.10) -- no product image
//! carries `wg` (the prober's alone, the test world's device):
//! the interface answers on its port; it holds a key -- which only the
//! keyring can have given NetworkManager, since no file holds it; each
//! peer is let in with its key and from its own address alone, and is routed
//! to through the tunnel. What arrives on it the firewall filters loosely,
//! as what a tunnel carries beside an ordinary network has to be (master
//! prompt §27), and claims (`firewall:reverse_path/<tunnel>`).
//!
//! Beside a network with a wire, the tunnel is an interface of its own: up,
//! with the machine's address on the network, and the wire's interface
//! answering for the peers' addresses, so that a host on the wire reaches a
//! peer as it reaches any other.
//!
//! Whether the wire answers for the peers is asked on it, by the prober, as a
//! host there asks for a neighbour. Whether a device gets through, from the
//! exposed network, the prober asks as that device -- where the test world
//! holds its pair, as no build makes a device's pair (Q-251,
//! D-20261229-2152-19).

use super::{
    Breaker, Check, Expectation, Level, Origin, Outcome, Scripted, Why, kernel_setting, quoted,
    setting_written, unreachable,
};
use crate::error::Location;
use crate::schema::Config;
use crate::schema::networks::{parse_octets, parse_range};
use crate::schema::wireguard::{Peer, WireGuard};

/// Each field an access's claims are said of, as a configuration of a single
/// file writes it and as a project file does ([`written`]).
type Field = (&'static str, &'static str);
/// The access, what nobody writes of it.
const BLOCK: Field = ("wireguard", "networks.vpn");
/// The network it joins: in a project, the network's own name.
const NETWORK: Field = ("wireguard.network", "networks.name");
/// The port it answers on.
const PORT: Field = ("wireguard.port", "networks.vpn.port");
/// A peer's key.
const KEY: Field = ("wireguard.peers.key", "networks.vpn.peers.key");
/// A peer's address.
const ADDRESS: Field = ("wireguard.peers.address", "networks.vpn.peers.address");
/// What a peer sends through the tunnel.
const TUNNEL: Field = ("wireguard.peers.tunnel", "networks.vpn.peers.tunnel");

/// What `wg` and the kernel answer about each access, and -- beside a
/// wire -- what is asked of the wire.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for access in &config.wireguard {
        let device = config.tunnel_of(access);
        out.extend(of_the_tunnel(config, access, &device));
        out.extend(joined(config, access, &device));
        out.extend(preshared_from_vault(config, access, &device));
        out.extend(the_tests_own(config, access, &device));
        if device != access.network.value {
            out.extend(beside_the_wire(config, access, &device));
        }
    }
    out
}

/// What `wg` and the kernel answer about an access's tunnel, `device`.
fn of_the_tunnel(config: &Config, access: &WireGuard, device: &str) -> Vec<Expectation> {
    let network = &access.network.value;
    let port = access.port_or_default();
    // Another port for a moment: one no access answers on, as the kernel lets
    // two tunnels have none in common.
    let other = (1..=u16::MAX)
        .map(|step| port.wrapping_add(step).max(1))
        .find(|candidate| {
            !config
                .wireguard
                .iter()
                .any(|access| access.port_or_default() == *candidate)
        })
        .unwrap_or(port);
    let joined = written(config, NETWORK, Some(crate::schema::at(&access.network)));
    let mut out = Vec::new();
    out.push(Expectation {
        // Another port for a moment, and the one it was.
        breaker: Breaker::OfItsKind,
        id: format!("wireguard:listens/{network}"),
        level: Level::Three,
        origin: written(config, PORT, access.port.as_ref().map(crate::schema::at)),
        check: Check::WireguardListens {
            device: device.to_owned(),
            port,
            another: other,
        },
    });
    out.push(Expectation {
        // No key for a moment, and the one it held.
        breaker: Breaker::OfItsKind,
        id: format!("wireguard:keyed/{network}"),
        level: Level::Three,
        origin: joined.clone(),
        // A key: the vault's, handed over by the keyring.
        check: Check::WireguardKeyed {
            device: device.to_owned(),
        },
    });
    for peer in &access.peers.value {
        let address = &peer.address.value;
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("wireguard:peer/{network}/{}", peer.name.value),
            level: Level::Two,
            origin: written(config, KEY, Some(crate::schema::at(&peer.key))),
            // The key, and the one address it may send from and no other,
            // so that 10.99.0.2/3 cannot pass on 10.99.0.2/32.
            check: Check::WireguardPeer {
                device: device.to_owned(),
                key: Some(peer.key.value.clone()),
                exactly: true,
                allowed: vec![format!("{address}/32")],
            },
        });
        out.push(Expectation {
            breaker: unreachable(address),
            id: format!("wireguard:routed/{network}/{}", peer.name.value),
            level: Level::Two,
            origin: written(config, ADDRESS, Some(crate::schema::at(&peer.address))),
            // What is sent to the peer's address leaves through the
            // tunnel -- beside a wire, rather than out onto it -- asked of
            // the kernel's rules and tables, which no route of a DHCP
            // lease's answers first (attack-r7-1).
            check: Check::Routed {
                asked: address
                    .parse()
                    .map(|destination| super::RouteAsked {
                        destination,
                        arriving: None,
                        mark: None,
                        leaves: device.to_owned(),
                        via: None,
                        found: None,
                    })
                    .into_iter()
                    .collect(),
            },
        });
    }
    out.extend(sealed(config, access, device));
    // Its reverse path, the firewall's to filter loosely.
    out.push(super::firewall::loosely_filtered(
        device,
        written(config, BLOCK, None),
    ));
    out
}

/// What the access's tunnel carries refused on the machine's first way
/// out, whether the tunnel is up or not (attack-r7-1 item 5), as a link's
/// is (`links:sealed`): a datagram to its first peer's address, sent out of
/// the way out by force, is dropped by the firewall's rule that lets what
/// a tunnel carries leave by it alone, and the sender is told so. Sent by
/// the way out, or by the device a dial runs over, which is there while
/// the dial is not -- a vault shut keeps a `PPPoE` dial down
/// ([`super::networks::sent_by`]). None for a machine with no way out, or
/// an access of no peer. Broken by that rule taken out of the `output`
/// chain -- the one rule there that names the tunnel.
fn sealed(config: &Config, access: &WireGuard, device: &str) -> Option<Expectation> {
    let way_out = super::networks::sent_by(config)?;
    let destination = access
        .peers
        .value
        .iter()
        .find_map(|peer| peer.address.value.parse().ok())?;
    Some(Expectation {
        breaker: super::firewall::without_rules("output", &format!("\"{device}\"")),
        id: format!("wireguard:sealed/{}", access.network.value),
        level: Level::Two,
        origin: written(config, BLOCK, None),
        check: Check::SentRefused {
            link: way_out,
            destination,
        },
    })
}

/// Where an access's field is written, at `at` or defaulted: under
/// `wireguard` in a configuration of a single file, `whole`, and -- a machine
/// of a project's tunnel being its network's (round 15) -- under that
/// network's `vpn` in the project file, `project`, the network itself
/// by its `name`.
fn written(config: &Config, (whole, project): Field, at: Option<Location>) -> Origin {
    if super::of_a_project(config) {
        Origin::in_the_project(project, at)
    } else {
        Origin::written(whole, at)
    }
}

/// What the prober asks as each device the access lets in by the test
/// world's own pair for it (Q-251) -- whose public half a fixture writes, and
/// whose private half only the test world makes: that it joins, and -- where
/// it sends everything through the tunnel -- that it reaches the world, this
/// machine its way out (Q-197). That it joins is broken by the machine's
/// side of its preshared key changed to one nobody holds, which Noise's
/// `IKpsk2` mixes into every handshake (decision 0066): the device joins by
/// its key and its preshared key both; that it reaches the world, by
/// taking the device off the tunnel `device`. No other device is joined
/// as: its private half is the device's own, never the build's
/// (D-20261229-2152-19).
fn joined(config: &Config, access: &WireGuard, device: &str) -> Vec<Expectation> {
    let network = &access.network.value;
    let mut out = Vec::new();
    for peer in access
        .peers
        .value
        .iter()
        .filter(|peer| the_test_world_s(network, peer))
    {
        out.push(Expectation {
            breaker: Breaker::WireguardPresharedChanged {
                device: device.to_owned(),
                key: peer.key.value.clone(),
                outcome: Outcome::Silent,
            },
            id: format!("wireguard:joined/{network}/{}", peer.name.value),
            level: Level::Four,
            origin: written(config, KEY, Some(crate::schema::at(&peer.key))),
            check: Check::JoinedAs {
                network: network.clone(),
                peer: peer.name.value.clone(),
                out: false,
            },
        });
        if let Some(tunnel) = peer.tunnel.as_ref().filter(|_| peer.whole_tunnel()) {
            out.push(Expectation {
                breaker: Breaker::WireguardPeerRemoved {
                    device: device.to_owned(),
                    key: peer.key.value.clone(),
                    outcome: Outcome::Silent,
                },
                id: format!("wireguard:out/{network}/{}", peer.name.value),
                level: Level::Four,
                origin: written(config, TUNNEL, Some(crate::schema::at(tunnel))),
                check: Check::JoinedAs {
                    network: network.clone(),
                    peer: peer.name.value.clone(),
                    out: true,
                },
            });
        }
    }
    out
}

/// That NetworkManager was given each device's preshared key by the keyring
/// (decision 0066, decision 0032) -- with the access's private key, in the
/// setting's `peers` --, as the keyring says each it gives: by the tunnel,
/// `device`, and the peer's group, never with the key, which no file of the
/// machine holds. A machine with an access has a vault, which opens at boot
/// whichever way it unlocks (the schema refuses an access without one).
fn preshared_from_vault(config: &Config, access: &WireGuard, device: &str) -> Vec<Expectation> {
    let network = &access.network.value;
    access
        .peers
        .value
        .iter()
        .map(|peer| Expectation {
            breaker: Breaker::Unbreakable(
                Why::Said,
                "what the keyring said in this boot's journal when it handed the key over, \
                 which the journal keeps until the machine starts again",
            ),
            id: format!(
                "wireguard:preshared_from_vault/{network}/{}",
                peer.name.value
            ),
            level: Level::Three,
            origin: written(config, KEY, Some(crate::schema::at(&peer.key))),
            check: Check::CommandOutputContains {
                argv: [
                    "journalctl",
                    &format!("--unit={}", crate::schema::vault::KEYRING_UNIT),
                    "--output=cat",
                    "--no-pager",
                ]
                .map(str::to_owned)
                .to_vec(),
                // The keyring's stream names the message, then the tunnel
                // and the peer's group with its key (decision 0256), as
                // the journal's one form of the line says it.
                needle: atomos_journal::message::keyring::network_secret_given_line(
                    device,
                    &format!("wireguard-peer.{}.preshared-key", peer.key.value),
                ),
            },
        })
        .collect()
}

/// Whether `peer` of the access to `network` is let in by the test world's
/// own pair for it (Q-251): the one device of an access the prober can
/// stand as, as only the device holds its private half elsewhere
/// (D-20261229-2152-19).
pub(super) fn the_test_world_s(network: &str, peer: &Peer) -> bool {
    atomos_cryptography::wireguard::Pair::the_test_world_s(network, &peer.name.value)
        .is_ok_and(|pair| pair.public() == peer.key.value)
}

/// What is asked of a network of its own, `device`, where the build sets an
/// address aside on it for a device of the test's own (Q-251): that the
/// tunnel lets the device in from that address, as the profile a test image
/// lays over the image's names it. Broken by taking the profile down and
/// mended by starting it again, which sets the tunnel's peers from the
/// profile -- so that the claim holds once mended only where the profile
/// itself names the device, as it names every peer the configuration
/// does. Its key is the test's, made from the network's name, and asked of
/// the address alone, which nobody else on the network holds.
fn the_tests_own(config: &Config, access: &WireGuard, device: &str) -> Option<Expectation> {
    let TestsDevice { aside, .. } = the_tests_device(config, access)?;
    Some(Expectation {
        breaker: Breaker::Commands {
            breaks: format!("nmcli connection down {}", quoted(device)),
            mends: again(device),
            outcome: Outcome::Otherwise,
        },
        id: format!("wireguard:test_peer/{}", access.network.value),
        level: Level::Two,
        origin: written(config, NETWORK, Some(crate::schema::at(&access.network))),
        check: Check::WireguardPeer {
            device: device.to_owned(),
            key: None,
            exactly: true,
            allowed: vec![format!("{aside}/32")],
        },
    })
}

/// What is asked of a tunnel beside a wire, `device`: up with the machine's
/// address there alone, and the wire answering for each peer -- which a host
/// on the wire asks -- and for nothing else.
fn beside_the_wire(config: &Config, access: &WireGuard, device: &str) -> Vec<Expectation> {
    let network = &access.network.value;
    let joined = written(config, NETWORK, Some(crate::schema::at(&access.network)));
    let mut out = Vec::new();
    let address = config
        .networks
        .iter()
        .find(|declared| declared.name.value == *network)
        .and_then(crate::schema::networks::Network::own_address)
        .unwrap_or_default();
    // Up, and holding the machine's address on the network alone -- the
    // network's prefix is the wire's.
    let (id, argv) = Scripted::WireguardUp.claim(
        network,
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "ip -o link show dev '{device}' | grep -q LOWER_UP && \
                 ip -4 -o address show dev '{device}' | grep -qF ' inet {address}/32 '"
            ),
        ],
    );
    out.push(Expectation {
        breaker: Breaker::Commands {
            breaks: format!("nmcli connection down {}", quoted(device)),
            mends: again(device),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin: joined.clone(),
        check: Check::CommandSucceeds { argv },
    });
    out.push(Expectation {
        breaker: Breaker::OfItsKind,
        id: format!("wireguard:proxied/{network}"),
        level: Level::Two,
        origin: joined.clone(),
        // By its path: a network's interface may hold a dot.
        check: kernel_setting(&format!("net/ipv4/conf/{network}/proxy_arp"), "1"),
    });
    // Asked on the wire, as a host there asks for a neighbour: the
    // machine answers for each peer, and for nothing else on the
    // network.
    for peer in &access.peers.value {
        out.push(Expectation {
            // The machine answering for nobody on the network: asked for
            // the peer, the wire hears nothing back.
            breaker: Breaker::Commands {
                breaks: setting_written(&format!("net/ipv4/conf/{network}/proxy_arp"), "0"),
                mends: setting_written(&format!("net/ipv4/conf/{network}/proxy_arp"), "1"),
                outcome: Outcome::Silent,
            },
            id: format!("wireguard:answered_for/{network}/{}", peer.name.value),
            level: Level::Four,
            origin: written(config, ADDRESS, Some(crate::schema::at(&peer.address))),
            check: Check::AnswersFor {
                network: network.clone(),
                address: peer.address.value.clone(),
                answered: true,
            },
        });
    }
    if let Some(nobody) = nobody_s(config, access) {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("wireguard:answers_for_peers_alone/{network}"),
            level: Level::Four,
            origin: joined,
            check: Check::AnswersFor {
                network: network.clone(),
                address: nobody,
                answered: false,
            },
        });
    }
    out
}

/// An address on the network an access joins that nobody the configuration
/// knows holds: not the machine's, not a peer's, and not one its pool hands
/// out -- the lowest there is. None on a network
/// with no room for one.
fn nobody_s(config: &Config, access: &WireGuard) -> Option<String> {
    let room = Room::of(config, access)?;
    room.addresses
        .clone()
        .find(|candidate| room.free(*candidate))
        .map(|free| std::net::Ipv4Addr::from(free).to_string())
}

/// The test's own device on the network of its own an access makes (Q-251),
/// as one function says it for its claim, the world's `tunnel` line, and so
/// for the prober that is handed it and the test's layer that lets it in:
/// the address set aside for it, and the profile it is let in by.
pub(super) struct TestsDevice<'a> {
    /// The address set aside for it ([`set_aside`]).
    pub(super) aside: String,
    /// The tunnel's profile as the build bound the machine with it, its
    /// keyfile's text: none where the build bound no machine -- whose image
    /// then holds no profile of the tunnel, and brings no tunnel up.
    pub(super) profile: Option<&'a str>,
}

/// [`TestsDevice`] of the network `access` makes, where it is a network of
/// its own with room for one; none elsewhere.
pub(super) fn the_tests_device<'a>(
    config: &'a Config,
    access: &WireGuard,
) -> Option<TestsDevice<'a>> {
    let network = &access.network.value;
    if config.tunnel_of(access) != *network {
        return None;
    }
    let aside = set_aside(config, access)?;
    let keyfile = super::networks::keyfile(network);
    let profile = config.machine.as_ref().and_then(|machine| {
        machine
            .profiles
            .iter()
            .find(|profile| keyfile.strip_prefix('/') == Some(profile.path.as_str()))
            .map(|profile| profile.contents.as_str())
    });
    Some(TestsDevice { aside, profile })
}

/// The address a test's own device takes on the network an access joins
/// (Q-251): free as [`nobody_s`] says, and the highest, as the lowest is the
/// one the claims ask nobody answers for. None on a network with room for
/// one alone, or none.
fn set_aside(config: &Config, access: &WireGuard) -> Option<String> {
    let room = Room::of(config, access)?;
    let lowest = room
        .addresses
        .clone()
        .find(|candidate| room.free(*candidate))?;
    room.addresses
        .clone()
        .rev()
        .find(|candidate| room.free(*candidate) && *candidate != lowest)
        .map(|free| std::net::Ipv4Addr::from(free).to_string())
}

/// The host addresses of the network an access joins, and what of them the
/// configuration gives somebody: the machine, the peers and the pool.
struct Room {
    addresses: std::ops::Range<u32>,
    held: Vec<u32>,
    pool: Option<(u32, u32)>,
}

impl Room {
    /// The network `access` joins, where it has room for any host.
    fn of(config: &Config, access: &WireGuard) -> Option<Self> {
        let network = config
            .networks
            .iter()
            .find(|network| network.name.value == access.network.value)?;
        let fixed = network.address.value.fixed()?;
        if fixed.prefix() > 30 {
            return None;
        }
        let held =
            std::iter::once(u32::from(fixed.host()))
                .chain(
                    access.peers.value.iter().filter_map(|peer| {
                        parse_octets(&peer.address.value).map(u32::from_be_bytes)
                    }),
                )
                .collect();
        Some(Self {
            addresses: u32::from(fixed.first()) + 1..u32::from(fixed.last()),
            held,
            pool: network
                .dhcp
                .as_ref()
                .and_then(|dhcp| parse_range(&dhcp.range.value)),
        })
    }

    /// Whether nobody holds `candidate`.
    fn free(&self, candidate: u32) -> bool {
        !self.held.contains(&candidate)
            && !self
                .pool
                .is_some_and(|(first, last)| (first..=last).contains(&candidate))
    }
}

/// The tunnel's profile up again, as at boot: its key handed over by the
/// keyring and every peer let in -- which mends whatever was taken from it.
pub(super) fn again(device: &str) -> String {
    format!("nmcli connection up {}", quoted(device))
}

#[cfg(test)]
mod tests {
    use super::{nobody_s, set_aside};

    #[test]
    fn a_network_with_no_host_addresses_has_nobody_s_and_none_set_aside() {
        // The file's checks refuse a provider with no room, so the machine
        // read is given its address and loses its peers after them: a /31
        // and a /32 hold no host address to count.
        for address in ["10.99.0.0/31", "255.255.255.255/32"] {
            let mut config = crate::recommended::on(
                "domain: home.arpa\nnetworks:\n  - name: vpn\n    range: 10.99.0.0/24\n    \
                 vlan: 10\n    vpn:\n      peers:\n        - name: phone\n          \
                 address: 10.99.0.2\n          key: \
                 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n  - name: uplink\n    internet: \
                 exposed\n",
                "vault:\n  unlock: passphrase\nnetworks:\n  - network: vpn\n    role: \
                 provider\n  - network: uplink\ndns:\n  upstream: [9.9.9.9, \
                 149.112.112.112]\n",
            )
            .expect("a machine");
            config.networks[0].address.value = address.parse().expect("an address");
            config.wireguard[0].peers.value.clear();
            let access = &config.wireguard[0];
            assert_eq!(nobody_s(&config, access), None, "{address}");
            assert_eq!(set_aside(&config, access), None, "{address}");
        }
    }
}
