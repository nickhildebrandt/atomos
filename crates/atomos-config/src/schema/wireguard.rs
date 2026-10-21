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
//! The server's key is the vault's, made by `atomos vault wireguard`. A peer is
//! a device or a site -- a sensor, a camera, a branch office's router -- and
//! never a person (Q-183): its key is written here as its public half, or
//! `generate` for a pair the build makes once and hands over (decision 0013).

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use crate::error::ConfigError;

/// `WireGuard`'s own port, which a client expects where nobody says otherwise.
pub const DEFAULT_PORT: u16 = 51_820;

/// What a peer's key is written as when the build is to make the pair.
pub const GENERATE: &str = "generate";

/// One access: a network, the port it is reached on, and who may join it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuard {
    /// The network the peers join, by its name under `networks`.
    pub network: Spanned<String>,

    /// The UDP port it answers on from the public network; `WireGuard`'s own
    /// unless written.
    #[serde(default)]
    pub port: Option<Spanned<u16>>,

    /// The devices that may join; where the list was written, so that an
    /// empty one can be pointed at.
    pub peers: Spanned<Vec<Peer>>,
}

impl WireGuard {
    /// The port, written or `WireGuard`'s own.
    #[must_use]
    pub fn port_or_default(&self) -> u16 {
        self.port.as_ref().map_or(DEFAULT_PORT, |port| port.value)
    }
}

/// One device that may join.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    /// What it is called, in the files the build writes for it and in what
    /// the machine says about it.
    pub name: Spanned<String>,

    /// Its address on the network: the one it sends from, and the one the
    /// network's rules know it by.
    pub address: Spanned<String>,

    /// Its key: the public half, as `wg pubkey` prints it, or `generate`.
    pub key: Spanned<String>,

    /// What it sends through the tunnel: the network alone, unless written
    /// (Q-158, Q-197).
    #[serde(default)]
    pub tunnel: Option<Spanned<Tunnel>>,

    /// The public half of the pair the build made, where its key is
    /// `generate` and the build has made it: never written in a file, put
    /// here before the configuration is bound, as the profile and the claims
    /// name a peer by its key.
    #[serde(skip)]
    pub made: Option<String>,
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

impl Peer {
    /// Whether the build is to make this peer's pair.
    #[must_use]
    pub fn generated(&self) -> bool {
        self.key.value == GENERATE
    }

    /// Its public half: the one written, or the one the build made --
    /// `generate` itself where nothing was made, as `atomos validate` makes
    /// nothing.
    #[must_use]
    pub fn public_key(&self) -> &str {
        self.made.as_deref().unwrap_or(&self.key.value)
    }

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
/// Returns the first [`ConfigError::Invalid`] found.
pub(super) fn validate(path: &str, accesses: &[WireGuard]) -> Result<(), ConfigError> {
    let networks: Vec<Spanned<String>> = accesses
        .iter()
        .map(|access| access.network.clone())
        .collect();
    super::once(path, &networks, "wireguard.network", "network")?;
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
        if access.peers.value.is_empty() {
            return Err(invalid(
                path,
                at(&access.peers),
                "wireguard.peers",
                "an access nobody may use",
                "at least one peer",
                "an empty list".to_owned(),
                "name the devices that may join, or remove the access: a port open to the \
                 internet for nobody is a port open for nothing",
            ));
        }
        let mut seen: Vec<&str> = Vec::with_capacity(access.peers.value.len());
        for peer in &access.peers.value {
            validate_peer(path, peer)?;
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
fn validate_peer(path: &str, peer: &Peer) -> Result<(), ConfigError> {
    let name = &peer.name.value;
    let named = !name.is_empty()
        && name.len() <= 32
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !named {
        return Err(invalid(
            path,
            at(&peer.name),
            "wireguard.peers.name",
            "not a name a file can carry",
            "1 to 32 of a-z, 0-9 and -, starting with a letter",
            format!("{name:?}"),
            "the name is part of the files the build writes for the device; \
             branch-office, say",
        ));
    }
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
    if !peer.generated() && !public_key(&peer.key.value) {
        return Err(invalid(
            path,
            at(&peer.key),
            "wireguard.peers.key",
            "neither a WireGuard public key nor `generate`",
            "the device's public key, 44 characters of base64 as `wg pubkey` prints it, or \
             `generate`",
            format!("{:?}", peer.key.value),
            "write the public half the device made — never its private key, which stays on \
             the device — or `generate` for a pair the build makes and hands over once",
        ));
    }
    Ok(())
}

/// A Curve25519 public key as `WireGuard` writes one: 32 bytes in standard
/// base64, 44 characters with one `=` at the end.
#[must_use]
pub fn public_key(written: &str) -> bool {
    written.len() == 44
        && written.ends_with('=')
        && super::users::base64(written).is_some_and(|bytes| bytes.len() == 32)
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
) -> ConfigError {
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
