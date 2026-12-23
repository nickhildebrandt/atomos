// SPDX-License-Identifier: Apache-2.0

//! `WireGuard`: the devices that may join a network this machine runs from
//! anywhere (Q-017, Q-132).
//!
//! An access joins a network; it never creates one. The network is declared
//! under `networks` like any other — one with a wire, whose clients the peers
//! become, or one of the VPN's own: a network this machine runs with no VLAN,
//! no pool and no socket, which an access naming it makes a tunnel. Either way
//! the network's routes and limits are the peers' own.
//!
//! The server's key is the vault's, made by the build where it lacks it. A peer is
//! a device or a site -- a sensor, a camera, a branch office's router -- and
//! never a person (Q-183): a foreign device written in the project, its key
//! written here as its public half and nothing else (D-20261229-2152-19). Its
//! private half is the device's own, or made by `atomos vpn add` in memory and
//! shown once, and never stored (Q-487, Q-489): no build makes or keeps it.

use std::num::NonZeroU16;

use atomos_port::Port;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};

/// `WireGuard`'s own port, which a client expects where nobody says otherwise.
pub const DEFAULT_PORT: NonZeroU16 = Port::udp(51_820).number;

/// The word a peer's key was written as for a pair the build made, which
/// it makes no more (D-20261229-2152-19): refused where it is written,
/// naming the decision and the command that makes a device's pair
/// (decision 0082).
const GENERATE: &str = "generate";

/// What the vault entry of a device's preshared key begins with: the
/// `WireGuard` keys' own word, and what the entry holds.
const PRESHARED_ENTRY: &str = "wireguard_preshared_";

/// The vault entry the preshared key of the device `peer` on `network` is
/// kept under in the project's vault (decision 0066 as amended 2026-12-20,
/// R-50; D-20261229-2152-20 as amended 2026-12-31): under the device's name
/// and its network's, which no other entry has -- a network's name is no
/// link's, and neither holds an underscore -- and which says what it
/// holds, never a private half (Q-487).
#[must_use]
pub fn preshared_entry(network: &str, peer: &str) -> String {
    format!("{PRESHARED_ENTRY}{network}_{peer}")
}

/// The network and the device of the vault entry `entry`, where it is a
/// device's preshared key's ([`preshared_entry`]); none for any other.
#[must_use]
pub fn preshared_of(entry: &str) -> Option<(&str, &str)> {
    entry.strip_prefix(PRESHARED_ENTRY)?.split_once('_')
}

/// One access: a network, the port it is reached on, and who may join it --
/// the tunnel the project's network declares, at the machine that provides
/// the network, assembled ([`crate::project::assemble_every`]) and never read from
/// a machine's file.
#[derive(Debug, Clone)]
pub struct WireGuard {
    /// The network the peers join, by its name under `networks`.
    pub network: Spanned<String>,

    /// The UDP port it answers on from the exposed network; `WireGuard`'s own
    /// unless written.
    pub port: Option<Spanned<u16>>,

    /// The devices that may join; where the list was written, so that an
    /// empty one can be pointed at.
    pub peers: Spanned<Vec<Peer>>,
}

impl WireGuard {
    /// The port, written or `WireGuard`'s own -- which a written 0, refused
    /// when the block is checked, before anything asks, is too.
    #[must_use]
    pub fn port_or_default(&self) -> NonZeroU16 {
        self.port
            .as_ref()
            .and_then(|port| NonZeroU16::new(port.value))
            .unwrap_or(DEFAULT_PORT)
    }
}

/// One device that may join.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    /// What it is called, in the files the build writes for it and in what
    /// the machine says about it.
    pub name: Spanned<String>,

    /// Its address on the network: the one it sends from, and the one the
    /// network's rules know it by.
    pub address: Spanned<String>,

    /// Its key: the public half, as `wg pubkey` prints it.
    pub key: Spanned<String>,

    /// What it sends through the tunnel: the network alone, unless written
    /// (Q-158, Q-197).
    #[serde(default)]
    pub tunnel: Option<Spanned<Tunnel>>,
}

impl Described for Peer {
    const BLOCK: &'static Block = {
        let (name, address, key, tunnel) = match None::<&Self> {
            Some(Self {
                name,
                address,
                key,
                tunnel,
            }) => (Some(name), Some(address), Some(key), Some(tunnel)),
            None => (None, None, None, None),
        };
        &Block {
            name: "Peer",
            help: "One device that may join.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused("the device's name, which the files made for it carry"),
                    "What it is called, in the files the build writes for it and in what the \
                        machine says about it.",
                ),
                Field::of(
                    address,
                    "address",
                    Kind::Fact,
                    Absence::Refused("the device's address in the tunnel"),
                    "Its address on the network: the one it sends from, and the one the network's \
                        rules know it by.",
                ),
                Field::of(
                    key,
                    "key",
                    Kind::Fact,
                    Absence::Refused(
                        "its public key, which the device made or `atomos vpn add` made and \
                         wrote",
                    ),
                    "Its key: the public half, as `wg pubkey` prints it.",
                ),
                Field::of(
                    tunnel,
                    "tunnel",
                    Kind::Choice,
                    Absence::Unwritten("choice-not-written: on every peer; split is recommended"),
                    "What it sends through the tunnel: the network alone, unless written (Q-158, \
                        Q-197).",
                )
                .recommending(crate::choices::recommended_tunnel),
            ],
        }
    };
}

/// What a peer sends through the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tunnel {
    /// The network it joins, and nothing else.
    Split,
    /// Everything, the machine its way out (Q-197).
    Full,
}

impl Shaped for Tunnel {
    const SHAPE: Shape = {
        let (Some(Self::Split | Self::Full) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: Self::Split.word(),
                help: "The network it joins, and nothing else.",
            },
            Word {
                word: Self::Full.word(),
                help: "Everything, the machine its way out (Q-197).",
            },
        ]))
    };
}

impl Tunnel {
    /// The word a file writes.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Split => "split",
            Self::Full => "full",
        }
    }
}

impl Peer {
    /// Whether everything it sends goes through the tunnel.
    #[must_use]
    pub fn whole_tunnel(&self) -> bool {
        self.tunnel
            .as_ref()
            .is_some_and(|tunnel| tunnel.value == Tunnel::Full)
    }
}

/// Check the block on its own terms. Whether its networks and accounts exist,
/// and where its addresses fall, is coherence ([`crate::coherence`]).
///
/// # Errors
///
/// Returns the first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, accesses: &[WireGuard]) -> Result<(), Error> {
    // Each a network of the machine's, which its file names once.
    for access in accesses {
        if let Some(port) = &access.port
            && port.value == 0
        {
            return Err(invalid(
                path,
                at(port),
                "wireguard.port",
                "port 0 is no port",
                "a UDP port, 1 to 65535 — WireGuard's own is 51820",
                "0".to_owned(),
                "leave the field out for WireGuard's own port, or write the one the clients \
                 are told",
            ));
        }
        let mut seen: Vec<&str> = Vec::with_capacity(access.peers.value.len());
        for peer in &access.peers.value {
            validate_peer(path, peer)?;
            let entry = preshared_entry(&access.network.value, &peer.name.value);
            if let Err(why) = atomos_vault::usable_name(&entry) {
                return Err(invalid(
                    path,
                    at(&peer.name),
                    "wireguard.peers.name",
                    "too long beside its network's name for the vault entry of its preshared key",
                    "a device's name and its network's, together at most 43 characters",
                    format!("{entry:?}: {}", atomos_error::said(&why)),
                    "give the device a shorter name: its preshared key is kept in the project's \
                     vault under both names (decision 0066)",
                ));
            }
            if seen.contains(&peer.name.value.as_str()) {
                return Err(invalid(
                    path,
                    at(&peer.name),
                    "wireguard.peers.name",
                    "the same peer twice",
                    "each device named once",
                    format!("{:?} again", peer.name.value),
                    "a device has one key and one address; two entries of one name are two \
                     devices, and need two names",
                ));
            }
            seen.push(&peer.name.value);
        }
    }
    Ok(())
}

/// A peer's name, address and key, each as it can be used.
fn validate_peer(path: &str, peer: &Peer) -> Result<(), Error> {
    super::units::named(
        path,
        "wireguard.peers.name",
        &peer.name,
        atomos_brake::kept::NAME,
        "names the device, and the vault entry of its preshared key; branch-office, say",
    )?;
    if super::networks::parse_octets(&peer.address.value).is_none() {
        return Err(invalid(
            path,
            at(&peer.address),
            "wireguard.peers.address",
            "not an IPv4 address",
            "four dotted octets on the network the peer joins, such as 192.168.10.201",
            format!("{:?}", peer.address.value),
            "a peer is one address, which it sends from and the network's rules know it by",
        ));
    }
    if peer.key.value == GENERATE {
        return Err(invalid(
            path,
            at(&peer.key),
            "wireguard.peers.key",
            "`generate` is no key: a build makes no device's pair (D-20261229-2152-19)",
            "the device's public key, 44 characters of base64 as `wg pubkey` prints it",
            format!("{GENERATE:?}"),
            "write the public half the device made; where it makes none, `atomos vpn add` \
             makes its pair in memory, writes the public half here and shows the device's \
             configuration once -- its private half is never stored (Q-487, Q-489)",
        ));
    }
    if !public_key(&peer.key.value) {
        return Err(invalid(
            path,
            at(&peer.key),
            "wireguard.peers.key",
            "not a WireGuard public key",
            "the device's public key, 44 characters of base64 as `wg pubkey` prints it",
            // Never the value: what a person pastes here by mistake is the
            // device's private key (D-20261225-0413-6).
            "a value, not repeated here: a key written in this place may be the device's \
             private one"
                .to_owned(),
            "write the public half the device made -- never its private key, which stays on \
             the device -- or let `atomos vpn add` make the pair and write it",
        ));
    }
    Ok(())
}

/// A Curve25519 public key as `WireGuard` writes one: 32 bytes in standard
/// base64, 44 characters with one `=` at the end -- and written back the same,
/// which nothing but that form is.
#[must_use]
pub fn public_key(written: &str) -> bool {
    written.len() == 44
        && atomos_cryptography::base64::decode(written).is_ok_and(|bytes| bytes.len() == 32)
}

/// A refusal of one field.
fn invalid(
    path: &str,
    location: crate::error::Location,
    field: &str,
    problem: &str,
    expected: &str,
    found: String,
    remedy: &str,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location,
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found,
        remedy: remedy.to_owned(),
    }
    .at()
}

#[cfg(test)]
mod tests {
    use super::Tunnel;

    /// Verifies: S-VALUE-1. Technique: exhaustive. Oracle: reference.
    ///
    /// The words the schema registry lists for a tunnel are the ones the
    /// reader reads, each as its own tunnel.
    #[test]
    fn each_tunnel_s_word_is_read_back_as_that_tunnel() {
        for tunnel in [Tunnel::Split, Tunnel::Full] {
            let read: Tunnel = atomos_yaml::read(tunnel.word()).expect("a tunnel's word");
            assert_eq!(read, tunnel);
        }
    }
}
