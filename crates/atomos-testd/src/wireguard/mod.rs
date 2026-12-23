// SPDX-License-Identifier: Apache-2.0

//! WireGuard, claimed of the kernel (`wireguard-listens`, `wireguard-keyed`,
//! `wireguard-peer`; docs/boot/testd.md): a device read over WireGuard's
//! generic family through the one codec (`atomos_netlink::wireguard`) on a
//! socket of the daemon's own ([`kernel`]), never by `wg`, which no product
//! image carries -- the prober's alone, the test world's device (roadmap
//! M21.10).
//!
//! Each kind is broken by the daemon itself ([`broken`]), and so is the
//! peer a device's joining is broken by (`wireguard-peer-removed` in the
//! breakers file, [`peer_removed`]): what it takes it reads first and puts
//! back as the kernel held it ([`Taken::put_back`]) -- a peer put back
//! last among the device's peers, and the endpoint it was last heard from
//! written as its own. A device's private key and a peer's preshared key
//! are held meanwhile in the daemon's memory alone, in the one secret
//! type, and never said. Every field of a claim is read before the kernel
//! is asked anything.

mod kernel;

use std::net::IpAddr;

use atomos_cryptography::base64;
use atomos_netlink::wireguard::{
    Allowed, AllowedChange, Device, Interface, KeyChange, Peer, PeerConfiguration, PeerSetting,
    PublicKey, Setting,
};
use atomos_secret::Key;
use atomos_test_world::claim::Check;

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

/// A prefix `<address>/<length>`.
fn prefix(text: &str) -> Result<Allowed, String> {
    text.split_once('/')
        .and_then(|(address, length)| {
            Allowed::new(address.parse::<IpAddr>().ok()?, length.parse().ok()?)
        })
        .ok_or_else(|| format!("{text:?} is no prefix"))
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
    /// What a claim asks of a peer: the key, none for any peer; whether its
    /// prefixes are these and no other; the prefixes, one at least.
    fn of(key: Option<&str>, exactly: bool, allowed: &[String]) -> Result<Self, String> {
        if allowed.is_empty() {
            return Err("a WireGuard peer claim that names no prefix".to_owned());
        }
        Ok(Self {
            key: key.map(public).transpose()?,
            exactly,
            allowed: allowed
                .iter()
                .map(|text| prefix(text))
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

/// `wireguard-listens`: the device `name` answers on `port`.
pub(crate) fn listens(name: &str, port: u16) -> Answer {
    match device(name) {
        Ok((_, device)) if device.port == port => {
            Answer::Ok(crate::answer::value(port.to_string()))
        }
        Ok((_, device)) => Answer::Failed(format!("{name} answers on {}", device.port)),
        Err(why) => Answer::Failed(why),
    }
}

/// `wireguard-keyed`: the device `name` holds a private key.
pub(crate) fn keyed(name: &str) -> Answer {
    match device(name) {
        Ok((_, device)) => match device.public_key {
            Some(public) => Answer::Ok(crate::answer::value(printed(&public))),
            None => Answer::Failed(format!("{name} holds no private key")),
        },
        Err(why) => Answer::Failed(why),
    }
}

/// `wireguard-peer`: the device `name` lets the peer of `key` -- any peer,
/// where none -- in from `allowed`, `exactly` those or each among its own.
pub(crate) fn peer(name: &str, key: Option<&str>, exactly: bool, allowed: &[String]) -> Answer {
    let asked = Asked::of(key, exactly, allowed).and_then(|asked| {
        let (_, device) = device(name)?;
        Ok(match asked.found(name, &device) {
            Ok(peer) => Answer::Ok(crate::answer::value(format!(
                "{} {}",
                printed(&peer.public_key),
                listed(&peer.allowed)
            ))),
            Err(why) => Answer::Failed(why),
        })
    });
    asked.unwrap_or_else(Answer::Failed)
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

/// A claim of WireGuard's kinds broken: what it took; none for another
/// kind.
pub(crate) fn broken(check: &Check) -> Option<Result<Taken, String>> {
    Some(match check {
        Check::WireguardListens {
            device: name,
            another,
            ..
        } => moved(name, *another),
        Check::WireguardKeyed { device: name } => unkeyed(name),
        Check::WireguardPeer {
            device: name,
            key,
            exactly,
            allowed,
        } => Asked::of(key.as_deref(), *exactly, allowed).and_then(|asked| {
            let (kernel, device) = device(name)?;
            let key = asked.found(name, &device)?.public_key;
            removed(kernel, name, device, key)
        }),
        _ => return None,
    })
}

/// The device `name` moved to the port `another`: what it answered on.
fn moved(name: &str, another: u16) -> Result<Taken, String> {
    let (mut kernel, device) = device(name)?;
    set(
        &mut kernel,
        &Setting {
            port: Some(another),
            ..setting(name, &[])
        },
    )?;
    Ok(Taken::Port {
        device: name.to_owned(),
        port: device.port,
    })
}

/// The private key of the device `name` taken away: the key it held.
fn unkeyed(name: &str) -> Result<Taken, String> {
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
        device: name.to_owned(),
        key,
    })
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

/// The preshared key of the peer `key` of the device `name` changed to one
/// nobody holds, drawn here and never said: the breaker a module names for
/// a device's joining by its preshared key (`wireguard-preshared-changed`),
/// which Noise's `IKpsk2` mixes into every handshake (decision 0066).
///
/// # Errors
///
/// Why it was not: no such device, no such peer, no randomness, a refusal.
pub(crate) fn preshared_changed(name: &str, key: &str) -> Result<Taken, String> {
    let key = public(key)?;
    let (mut kernel, device) = device(name)?;
    let peer = held(name, device, key)?;
    let mut drawn = Ok(());
    let another = Key::init_with_mut(|bytes| drawn = atomos_cryptography::random::private(bytes));
    drawn.map_err(|why| why.to_string())?;
    let changed = [PeerSetting::Set(PeerConfiguration {
        public_key: key,
        only_if_present: true,
        preshared_key: KeyChange::Set(&another),
        endpoint: None,
        keepalive: None,
        allowed: AllowedChange::Added(&[]),
    })];
    set(&mut kernel, &setting(name, &changed))?;
    Ok(Taken::Peer {
        device: name.to_owned(),
        peer,
    })
}

/// The peer `key` of `device`, the device `name`, as the kernel holds it.
fn held(name: &str, device: Device, key: PublicKey) -> Result<Peer, String> {
    device
        .peers
        .into_iter()
        .find(|peer| peer.public_key == key)
        .ok_or_else(|| format!("{name} has no peer {}", printed(&key)))
}

/// The peer `key` of `device` taken away, as the kernel held it.
fn removed(
    mut kernel: Kernel,
    name: &str,
    device: Device,
    key: PublicKey,
) -> Result<Taken, String> {
    let peer = held(name, device, key)?;
    set(&mut kernel, &setting(name, &[PeerSetting::Removed(key)]))?;
    Ok(Taken::Peer {
        device: name.to_owned(),
        peer,
    })
}

#[cfg(test)]
mod tests;
