// SPDX-License-Identifier: Apache-2.0

//! WireGuard, claimed of the kernel (`wireguard-listens`, `wireguard-keyed`,
//! `wireguard-peer`; docs/boot/testd.md): a device read over WireGuard's
//! generic family through the one codec (`atomos_netlink::wireguard`) on a
//! socket of the daemon's own ([`kernel`]), never by `wg`, which no product
//! image carries -- the prober's alone, the test world's device (roadmap
//! M21.10). Each claim comes typed, read by the claims' one reader, which
//! refuses a field it cannot read before anything is asked.
//!
//! Each kind is broken by the daemon itself ([`broken`]), and so is the
//! peer a device's joining is broken by (`wireguard-peer-removed` in the
//! breakers file, [`peer_removed`]): what it takes it reads first and puts
//! back as the kernel held it ([`Taken::put_back`]) -- a peer put back
//! last among the device's peers, and the endpoint it was last heard from
//! written as its own. A device's private key and a peer's preshared key
//! are held meanwhile in the daemon's memory alone, in the one secret
//! type, and never said.

mod kernel;

use std::num::NonZeroU16;

use atomos_cryptography::base64;
use atomos_ip_address::Prefix;
use atomos_netlink::wireguard::{
    Allowed, AllowedChange, Device, Interface, KeyChange, Peer, PeerConfiguration, PeerSetting,
    PublicKey, Setting,
};
use atomos_secret::Key;
use atomos_test_world::claim::PeerKey;

use crate::answer::Answer;
use kernel::Kernel;

/// The device `name` as the kernel holds it, on a socket of this call's.
fn device(name: &str) -> Result<(Kernel, Device), String> {
    let mut kernel = Kernel::new()?;
    let device = kernel
        .device(Interface::Name(name))
        .map_err(|why| format!("the WireGuard device {name}: {why}"))?;
    Ok((kernel, device))
}

/// `setting` written to the kernel.
fn set(kernel: &mut Kernel, setting: &Setting<'_>) -> Result<(), String> {
    kernel
        .set(setting)
        .map_err(|why| format!("setting the WireGuard device: {why}"))
}

/// A setting of the device `name` that changes nothing but what is given.
fn setting<'a>(name: &'a str, peers: &'a [PeerSetting<'a>]) -> Setting<'a> {
    Setting {
        interface: Interface::Name(name),
        private_key: KeyChange::Kept,
        port: None,
        mark: None,
        replace_peers: false,
        peers,
    }
}

/// A public key as `wg` prints one, base64.
fn printed(key: &PublicKey) -> String {
    base64::encode(key.bytes())
}

/// A public key from its base64.
fn public(text: &str) -> Result<PublicKey, String> {
    base64::decode(text)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .map(PublicKey::new)
        .ok_or_else(|| format!("{text:?} is no WireGuard public key"))
}

/// A prefix of a claim's, as the codec holds one.
fn prefix(prefix: Prefix) -> Result<Allowed, String> {
    Allowed::new(prefix.address(), prefix.length()).ok_or_else(|| format!("{prefix} is no prefix"))
}

/// A peer's prefixes, as `wg` prints them.
fn listed(allowed: &[Allowed]) -> String {
    if allowed.is_empty() {
        return "none".to_owned();
    }
    allowed
        .iter()
        .map(|allowed| format!("{}/{}", allowed.address, allowed.length))
        .collect::<Vec<_>>()
        .join(" ")
}

/// What a `wireguard-peer` claim asks: the peer of a key or any peer, and
/// its prefixes, exactly or among its own.
struct Asked {
    key: Option<PublicKey>,
    exactly: bool,
    allowed: Vec<Allowed>,
}

impl Asked {
    /// The claim's key, how its prefixes are matched, and the prefixes, as
    /// the codec holds them.
    fn new(key: Option<&PeerKey>, exactly: bool, allowed: &[Prefix]) -> Result<Self, String> {
        Ok(Self {
            key: key.map(|key| public(key.as_str())).transpose()?,
            exactly,
            allowed: allowed
                .iter()
                .map(|allowed| prefix(*allowed))
                .collect::<Result<_, _>>()?,
        })
    }

    /// Whether `peer` is the one asked for.
    fn matches(&self, peer: &Peer) -> bool {
        self.key.is_none_or(|key| key == peer.public_key)
            && if self.exactly {
                let mut own = peer.allowed.clone();
                let mut asked = self.allowed.clone();
                own.sort_unstable();
                asked.sort_unstable();
                own == asked
            } else {
                self.allowed
                    .iter()
                    .all(|allowed| peer.allowed.contains(allowed))
            }
    }

    /// The peer of `device` that is the one asked for, or why none is.
    fn found<'a>(&self, name: &str, device: &'a Device) -> Result<&'a Peer, String> {
        if let Some(peer) = device.peers.iter().find(|peer| self.matches(peer)) {
            return Ok(peer);
        }
        let wanted = format!(
            "{} {}",
            if self.exactly { "exactly" } else { "each of" },
            listed(&self.allowed)
        );
        Err(match self.key {
            Some(key) => match device.peers.iter().find(|peer| peer.public_key == key) {
                Some(peer) => format!(
                    "the peer {} of {name} may send from {}, not from {wanted}",
                    printed(&key),
                    listed(&peer.allowed),
                ),
                None => format!("{name} has no peer {}", printed(&key)),
            },
            None => format!(
                "no peer of {name} may send from {wanted}: {} peer(s)",
                device.peers.len()
            ),
        })
    }
}

/// The answer to a `wireguard-listens` claim: the device `name` answers on
/// `port`.
pub(crate) fn listens(name: &str, port: NonZeroU16) -> Answer {
    answered(device(name).map(|(_, device)| {
        if device.port == port.get() {
            Answer::Ok(crate::answer::value(port.to_string()))
        } else {
            Answer::Failed(format!("{name} answers on {}", device.port))
        }
    }))
}

/// The answer to a `wireguard-keyed` claim: the device `name` holds a
/// private key, which its public key beside it says.
pub(crate) fn keyed(name: &str) -> Answer {
    answered(device(name).map(|(_, device)| match device.public_key {
        Some(public) => Answer::Ok(crate::answer::value(printed(&public))),
        None => Answer::Failed(format!("{name} holds no private key")),
    }))
}

/// The answer to a `wireguard-peer` claim: the device `name` lets the peer
/// of `key` -- or any peer -- in from `allowed`, exactly or among its own.
pub(crate) fn peer(name: &str, key: Option<&PeerKey>, exactly: bool, allowed: &[Prefix]) -> Answer {
    answered(Asked::new(key, exactly, allowed).and_then(|asked| {
        let (_, device) = device(name)?;
        Ok(match asked.found(name, &device) {
            Ok(peer) => Answer::Ok(crate::answer::value(format!(
                "{} {}",
                printed(&peer.public_key),
                listed(&peer.allowed)
            ))),
            Err(why) => Answer::Failed(why),
        })
    }))
}

/// An answer, or why none could be made.
fn answered(answer: Result<Answer, String>) -> Answer {
    answer.unwrap_or_else(Answer::Failed)
}

/// What a breaking took of a device, to be put back.
#[derive(Debug)]
pub(crate) enum Taken {
    /// The port it answered on.
    Port { device: String, port: u16 },
    /// The private key it held, in the daemon's memory alone.
    Key { device: String, key: Key },
    /// A peer, as the kernel held it.
    Peer { device: String, peer: Peer },
}

impl Taken {
    /// Puts it back as it was.
    ///
    /// # Errors
    ///
    /// Why the kernel was not told.
    pub(crate) fn put_back(self) -> Result<(), String> {
        let mut kernel = Kernel::new()?;
        match self {
            Self::Port { device, port } => set(
                &mut kernel,
                &Setting {
                    port: Some(port),
                    ..setting(&device, &[])
                },
            ),
            Self::Key { device, key } => set(
                &mut kernel,
                &Setting {
                    private_key: KeyChange::Set(&key),
                    ..setting(&device, &[])
                },
            ),
            Self::Peer { device, peer } => {
                let peers = [PeerSetting::Set(PeerConfiguration {
                    public_key: peer.public_key,
                    only_if_present: false,
                    preshared_key: peer
                        .preshared_key
                        .as_ref()
                        .map_or(KeyChange::Removed, KeyChange::Set),
                    endpoint: peer.endpoint,
                    keepalive: Some(peer.keepalive),
                    allowed: AllowedChange::Replaced(&peer.allowed),
                })];
                set(&mut kernel, &setting(&device, &peers))
            }
        }
    }
}

/// A claim of WireGuard's kinds as its breaking asks it: owned, as the
/// breaker keeps what it said it changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Breaking {
    /// `wireguard-listens`: the device moved to `another` port.
    Listens {
        /// The device.
        device: String,
        /// The port it is moved to.
        another: NonZeroU16,
    },
    /// `wireguard-keyed`: the device's private key taken away.
    Keyed {
        /// The device.
        device: String,
    },
    /// `wireguard-peer`: the peer the claim asks for taken away.
    Peer {
        /// The device.
        device: String,
        /// The peer's public key; none for any peer.
        key: Option<PeerKey>,
        /// Whether its prefixes are these and no other.
        exactly: bool,
        /// The prefixes.
        allowed: Vec<Prefix>,
    },
}

/// A claim of WireGuard's kinds broken: what it took.
///
/// # Errors
///
/// Why it was not: no such device, key or peer, a refusal.
pub(crate) fn broken(breaking: &Breaking) -> Result<Taken, String> {
    match breaking {
        Breaking::Listens {
            device: name,
            another,
        } => {
            let (mut kernel, device) = device(name)?;
            set(
                &mut kernel,
                &Setting {
                    port: Some(another.get()),
                    ..setting(name, &[])
                },
            )?;
            Ok(Taken::Port {
                device: name.clone(),
                port: device.port,
            })
        }
        Breaking::Keyed { device: name } => {
            let (mut kernel, device) = device(name)?;
            let key = device
                .private_key
                .ok_or_else(|| format!("{name} holds no private key to take away"))?;
            set(
                &mut kernel,
                &Setting {
                    private_key: KeyChange::Removed,
                    ..setting(name, &[])
                },
            )?;
            Ok(Taken::Key {
                device: name.clone(),
                key,
            })
        }
        Breaking::Peer {
            device: name,
            key,
            exactly,
            allowed,
        } => {
            let asked = Asked::new(key.as_ref(), *exactly, allowed)?;
            let (kernel, device) = device(name)?;
            let key = asked.found(name, &device)?.public_key;
            removed(kernel, name, device, key)
        }
    }
}

/// The peer `key` taken away from the device `name`: the breaker a module
/// names (`wireguard-peer-removed`).
///
/// # Errors
///
/// Why it was not: no such device, no such peer, a refusal.
pub(crate) fn peer_removed(name: &str, key: &str) -> Result<Taken, String> {
    let key = public(key)?;
    let (kernel, device) = device(name)?;
    removed(kernel, name, device, key)
}

/// The peer `key` of `device` taken away, as the kernel held it.
fn removed(
    mut kernel: Kernel,
    name: &str,
    device: Device,
    key: PublicKey,
) -> Result<Taken, String> {
    let peer = device
        .peers
        .into_iter()
        .find(|peer| peer.public_key == key)
        .ok_or_else(|| format!("{name} has no peer {}", printed(&key)))?;
    set(&mut kernel, &setting(name, &[PeerSetting::Removed(key)]))?;
    Ok(Taken::Peer {
        device: name.to_owned(),
        peer,
    })
}

#[cfg(test)]
mod tests;
