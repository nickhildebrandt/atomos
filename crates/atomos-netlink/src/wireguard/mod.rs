// SPDX-License-Identifier: Apache-2.0

//! WireGuard's generic family (`linux/wireguard.h`, the kernel's
//! `drivers/net/wireguard/netlink.c`): a device's key, port, mark and peers
//! read, and set. The one codec of the family (roadmap M21.10): the Network
//! Manager's generic client reads and sets a device through it, and so
//! will its writer of the network plan's tunnels and the link agent of the
//! attested links' peers; `atomos-testd` reads what the kernel holds for
//! the claims -- `wg` is the tests' oracle and the prober's device, never a
//! part of a product image.
//!
//! **A device is dumped in parts.** `WG_CMD_GET_DEVICE` is a dump of one
//! device, named by its index or its name ([`device`]): the kernel fits
//! what it can in each message, the device's own attributes in the first,
//! a peer whose allowed addresses do not fit continued in the next by its
//! public key again, the rest of its addresses after it. [`Whole`] makes
//! the device of its parts ([`Part`]) as they are read, in order -- or
//! [`whole`] of them all --, and refuses parts that do not continue each
//! other.
//!
//! **A setting is written in parts.** `WG_CMD_SET_DEVICE` carries the
//! device's own attributes and its peers; an attribute's length says at
//! most 64 KiB, so the peers of a large setting go in several requests
//! ([`Setting::commands`]), each within [`BUDGET`]: the first replaces the
//! device's peers where the setting says so, a peer cut between two goes
//! on in the next by its public key, its further addresses added to those
//! it was given -- as `wg` splits a setting (`ipc-linux.h`).
//!
//! **Bounded.** A device of more than [`MOST_PEERS`] peers, or more than
//! [`MOST_ALLOWED`] allowed addresses over all its peers, is refused, read
//! and written: the reader's memory is the bound's, never the kernel's
//! (whose own is a million peers a device).
//!
//! **A private key is a secret.** The device's private key and a peer's
//! preshared key are read into, and written from, the one secret type
//! (`atomos_secret::Key`, decision 0156), never printed; the kernel says
//! them only to a process with `CAP_NET_ADMIN` over the device's network
//! namespace. A public key is a name, and no secret.
//!
//! **The messages that carry a key** are two: a `WG_CMD_SET_DEVICE`
//! request that sets the device's private key or a peer's preshared key
//! ([`Setting::commands`]), and the kernel's answer to `WG_CMD_GET_DEVICE`
//! ([`device`]) where the asker may read the keys. A request is written
//! whole into one [`crate::Buffer`] -- the attributes by
//! [`attributes::Writer`], nests in place, into the [`Command`] framed as
//! it is --, and a key by [`attributes::Writer::secret`] alone, which marks
//! the buffer: from then on it wipes what it leaves as it grows and when it
//! goes, and so does the request it is framed into, so no copy of a key
//! stays in memory freed; an answer is the bytes the
//! caller received, which the caller wipes (the test daemon's reader
//! does).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use atomos_secret::{KEY, Key};

use crate::attributes::{self, Attribute, Keyed, Kind, Malformed, Overlong, Writer};
use crate::generic::{Command, Family, Reader};

/// `WG_CMD_GET_DEVICE` and `WG_CMD_SET_DEVICE` (`enum wg_cmd`).
const GET_DEVICE: u8 = 0;
const SET_DEVICE: u8 = 1;

/// `WGDEVICE_A_*` (`enum wgdevice_attribute`).
const DEVICE_INDEX: u16 = 1;
const DEVICE_NAME: u16 = 2;
const DEVICE_PRIVATE_KEY: u16 = 3;
const DEVICE_PUBLIC_KEY: u16 = 4;
const DEVICE_FLAGS: u16 = 5;
const DEVICE_PORT: u16 = 6;
const DEVICE_MARK: u16 = 7;
const DEVICE_PEERS: u16 = 8;

/// `WGDEVICE_F_REPLACE_PEERS`.
const REPLACE_PEERS: u32 = 1;

/// `WGPEER_A_*` (`enum wgpeer_attribute`).
const PEER_PUBLIC_KEY: u16 = 1;
const PEER_PRESHARED_KEY: u16 = 2;
const PEER_FLAGS: u16 = 3;
const PEER_ENDPOINT: u16 = 4;
const PEER_KEEPALIVE: u16 = 5;
const PEER_HANDSHAKE: u16 = 6;
const PEER_RECEIVED: u16 = 7;
const PEER_SENT: u16 = 8;
const PEER_ALLOWED: u16 = 9;
const PEER_PROTOCOL: u16 = 10;

/// `WGPEER_F_REMOVE_ME`, `WGPEER_F_REPLACE_ALLOWEDIPS` and
/// `WGPEER_F_UPDATE_ONLY`.
const REMOVE_ME: u32 = 1;
const REPLACE_ALLOWED: u32 = 1 << 1;
const UPDATE_ONLY: u32 = 1 << 2;

/// `WGALLOWEDIP_A_FAMILY`, `_IPADDR` and `_CIDR_MASK`.
const ALLOWED_FAMILY: u16 = 1;
const ALLOWED_ADDRESS: u16 = 2;
const ALLOWED_LENGTH: u16 = 3;

/// `AF_INET` and `AF_INET6`, as an endpoint's `sa_family` and an allowed
/// address's family say them.
const INET: u16 = 2;
const INET6: u16 = 10;

/// The sizes of `struct sockaddr_in` and `struct sockaddr_in6`, the two an
/// endpoint is said in.
const SOCKADDR_IN: usize = 16;
const SOCKADDR_IN6: usize = 28;

/// The most peers a device read or written has.
pub const MOST_PEERS: usize = 65_536;

/// The most allowed addresses a device read or written has, over all its
/// peers.
pub const MOST_ALLOWED: usize = 262_144;

/// The most bytes of attributes one `WG_CMD_SET_DEVICE` request carries:
/// `wg`'s own buffer (`MNL_SOCKET_BUFFER_SIZE`, 8 KiB), so that a refusal,
/// which echoes the request, fits a reader's buffer of a page and more.
pub const BUDGET: usize = 8192;

/// A public key: 32 bytes, a Curve25519 point. A name, and no secret: its
/// debug form says its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey([u8; KEY]);

impl PublicKey {
    /// The key of these bytes.
    #[must_use]
    pub const fn new(bytes: [u8; KEY]) -> Self {
        Self(bytes)
    }

    /// Its bytes.
    #[must_use]
    pub const fn bytes(&self) -> &[u8; KEY] {
        &self.0
    }
}

/// `key` as the kernel holds a device's private key: a Curve25519 scalar
/// clamped (RFC 7748 section 5, `decodeScalar25519`) -- the three low bits
/// of its first byte cleared, the high bit of its last cleared and the bit
/// below it set --, so that a key set is compared with the key read.
#[must_use]
pub fn clamped(key: &Key) -> Key {
    Key::init_with_mut(|clamped| {
        clamped.copy_from_slice(key.expose_secret());
        clamped[0] &= 0b1111_1000;
        clamped[KEY - 1] = (clamped[KEY - 1] & 0b0111_1111) | 0b0100_0000;
    })
}

/// An address a peer may send from and is sent to: a prefix of either
/// family, as the kernel holds it (`WGALLOWEDIP_A_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Allowed {
    /// The prefix's address.
    pub address: IpAddr,
    /// Its length: at most 32 for IPv4, 128 for IPv6.
    pub length: u8,
}

impl Allowed {
    /// The prefix of `address` and `length`, the address's bits past the
    /// length cleared as the kernel clears them (`wg_allowedips_insert_v4`,
    /// `_v6`): what a device holds compares equal to what was set; none
    /// where the length is longer than the family's address.
    #[must_use]
    pub fn new(address: IpAddr, length: u8) -> Option<Self> {
        let address = match address {
            IpAddr::V4(address) if length <= 32 => IpAddr::V4(Ipv4Addr::from(
                u32::from(address) & u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0),
            )),
            IpAddr::V6(address) if length <= 128 => IpAddr::V6(Ipv6Addr::from(
                u128::from(address) & u128::MAX.checked_shl(128 - u32::from(length)).unwrap_or(0),
            )),
            _ => return None,
        };
        Some(Self { address, length })
    }
}

/// A device as the kernel holds it, made whole of its dump's parts
/// ([`whole`]).
#[derive(Debug)]
pub struct Device {
    /// Its index.
    pub index: u32,
    /// Its name.
    pub name: String,
    /// Its private key, where it has one and the kernel said it: to a
    /// process with `CAP_NET_ADMIN` over its namespace.
    pub private_key: Option<Key>,
    /// Its public key, where it has a private key.
    pub public_key: Option<PublicKey>,
    /// The UDP port it answers on; nought before it has one.
    pub port: u16,
    /// The mark it gives what it sends (`SO_MARK`); nought for none.
    pub mark: u32,
    /// Its peers, in the kernel's order.
    pub peers: Vec<Peer>,
}

/// A peer of a device, as the kernel holds it.
#[derive(Debug)]
pub struct Peer {
    /// Its public key.
    pub public_key: PublicKey,
    /// The key it and the device share beside their pair's (RFC-less: the
    /// WireGuard paper's `Q`); none where it is nought, as the kernel holds
    /// no key.
    pub preshared_key: Option<Key>,
    /// Where it is reached, where the device knows: configured, or learnt
    /// from what it sent.
    pub endpoint: Option<SocketAddr>,
    /// How often the way to it is kept open, in seconds; nought for never.
    pub keepalive: u16,
    /// When it last completed a handshake, since the Unix epoch, on the
    /// kernel's real-time clock; none where it never did.
    pub handshake: Option<Duration>,
    /// How many bytes the device received from it.
    pub received: u64,
    /// How many bytes the device sent it.
    pub sent: u64,
    /// The version of WireGuard's protocol it speaks.
    pub protocol: u32,
    /// What it may send from, in the kernel's order.
    pub allowed: Vec<Allowed>,
}

/// One message of a device's dump: what the kernel fit in it.
#[derive(Debug)]
pub struct Part {
    /// The device's own attributes, in the first part, and again where a
    /// part carried no peer whole.
    pub device: Option<Own>,
    /// The peers of the part, the first of them perhaps one the part
    /// before began.
    pub peers: Vec<PeerPart>,
}

/// The device's own attributes, as a part says them.
#[derive(Debug)]
pub struct Own {
    /// Its index.
    pub index: u32,
    /// Its name.
    pub name: String,
    /// Its private key, where said.
    pub private_key: Option<Key>,
    /// Its public key, where said.
    pub public_key: Option<PublicKey>,
    /// Its port.
    pub port: u16,
    /// Its mark.
    pub mark: u32,
}

/// A peer, or the rest of one, as a part says it.
#[derive(Debug)]
pub struct PeerPart {
    /// Its public key, in every part of it.
    pub public_key: PublicKey,
    /// What the kernel says of it once, in its first part; none in a part
    /// that goes on with its allowed addresses.
    pub first: Option<Said>,
    /// The allowed addresses of the part.
    pub allowed: Vec<Allowed>,
}

/// What the kernel says of a peer in its first part.
#[derive(Debug)]
pub struct Said {
    /// Its preshared key; none where nought.
    pub preshared_key: Option<Key>,
    /// Where it is reached.
    pub endpoint: Option<SocketAddr>,
    /// Its keepalive, in seconds.
    pub keepalive: u16,
    /// Its last handshake, since the epoch.
    pub handshake: Option<Duration>,
    /// Bytes received from it.
    pub received: u64,
    /// Bytes sent to it.
    pub sent: u64,
    /// Its protocol's version.
    pub protocol: u32,
}

impl Family for Part {
    const NAME: &'static str = "wireguard";
    const VERSION: u8 = 1;

    fn reader(command: u8) -> Option<Reader<Self>> {
        let reader: Reader<Self> = match command {
            GET_DEVICE => part,
            _ => return None,
        };
        Some(reader)
    }
}

/// A part of a device's dump, from its attributes.
fn part(bytes: &[u8]) -> Result<Part, Malformed> {
    let said = attributes::read(bytes)?;
    let find = |kind: u16| said.iter().rev().find(|attribute| attribute.kind == kind);
    let device = match find(DEVICE_INDEX) {
        Some(index) => Some(Own {
            index: index.u32()?,
            name: find(DEVICE_NAME).ok_or(Malformed)?.string()?,
            private_key: find(DEVICE_PRIVATE_KEY)
                .map(|key| secret(key.value))
                .transpose()?
                .flatten(),
            public_key: find(DEVICE_PUBLIC_KEY)
                .map(|key| public(key.value))
                .transpose()?,
            port: find(DEVICE_PORT).ok_or(Malformed)?.u16()?,
            mark: find(DEVICE_MARK).map_or(Ok(0), Attribute::u32)?,
        }),
        None => None,
    };
    let peers = match find(DEVICE_PEERS) {
        Some(peers) => attributes::read(peers.value)?
            .iter()
            .map(|peer| peer_part(peer.value))
            .collect::<Result<_, _>>()?,
        None => Vec::new(),
    };
    Ok(Part { device, peers })
}

/// A peer's part, from its nested attributes.
fn peer_part(bytes: &[u8]) -> Result<PeerPart, Malformed> {
    let said = attributes::by_kind(bytes)?;
    let number = |kind: u16| said.get(&kind).map(|value| attributes::u32_of(value));
    let first = match said.get(&PEER_PRESHARED_KEY) {
        Some(preshared) => Some(Said {
            preshared_key: secret(preshared)?,
            endpoint: said
                .get(&PEER_ENDPOINT)
                .map(|value| endpoint(value))
                .transpose()?,
            keepalive: said
                .get(&PEER_KEEPALIVE)
                .map_or(Ok(0), |value| attributes::u16_of(value))?,
            handshake: said
                .get(&PEER_HANDSHAKE)
                .map(|value| handshake(value))
                .transpose()?
                .flatten(),
            received: said
                .get(&PEER_RECEIVED)
                .map_or(Ok(0), |value| u64_of(value))?,
            sent: said.get(&PEER_SENT).map_or(Ok(0), |value| u64_of(value))?,
            protocol: number(PEER_PROTOCOL).unwrap_or(Ok(0))?,
        }),
        None => None,
    };
    let allowed = match said.get(&PEER_ALLOWED) {
        Some(allowed) => attributes::read(allowed)?
            .iter()
            .map(|one| allowed_of(one.value))
            .collect::<Result<_, _>>()?,
        None => Vec::new(),
    };
    Ok(PeerPart {
        public_key: public(said.get(&PEER_PUBLIC_KEY).ok_or(Malformed)?)?,
        first,
        allowed,
    })
}

/// A public key of 32 bytes.
fn public(value: &[u8]) -> Result<PublicKey, Malformed> {
    Ok(PublicKey(value.try_into().map_err(|_| Malformed)?))
}

/// A secret key of 32 bytes, read into its box; none where it is nought, as
/// the kernel says a preshared key it does not hold.
fn secret(value: &[u8]) -> Result<Option<Key>, Malformed> {
    if value.len() != KEY {
        return Err(Malformed);
    }
    if value.iter().all(|byte| *byte == 0) {
        return Ok(None);
    }
    Ok(Some(Key::init_with_mut(|key| key.copy_from_slice(value))))
}

/// A 64-bit number in the host's order.
fn u64_of(value: &[u8]) -> Result<u64, Malformed> {
    Ok(u64::from_ne_bytes(value.try_into().map_err(|_| Malformed)?))
}

/// A peer's endpoint: `struct sockaddr_in` or `struct sockaddr_in6`, its
/// port and IPv6 flow label in network byte order.
fn endpoint(value: &[u8]) -> Result<SocketAddr, Malformed> {
    let family = value
        .get(..2)
        .map(|family| u16::from_ne_bytes([family[0], family[1]]));
    // Each arm's slices lie within the length it matched.
    let port = || u16::from_be_bytes([value[2], value[3]]);
    let four = |at: usize| [value[at], value[at + 1], value[at + 2], value[at + 3]];
    match (family, value.len()) {
        (Some(INET), SOCKADDR_IN) => Ok(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(four(4)),
            port(),
        ))),
        (Some(INET6), SOCKADDR_IN6) => {
            let mut octets = [0; 16];
            octets.copy_from_slice(&value[8..24]);
            Ok(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(octets),
                port(),
                u32::from_be_bytes(four(4)),
                u32::from_ne_bytes(four(24)),
            )))
        }
        _ => Err(Malformed),
    }
}

/// A peer's last handshake (`struct __kernel_timespec`): none where it is
/// nought, as the kernel says a handshake that never was.
fn handshake(value: &[u8]) -> Result<Option<Duration>, Malformed> {
    let (seconds, nanoseconds) = value.split_at_checked(8).ok_or(Malformed)?;
    let seconds = i64::from_ne_bytes(seconds.try_into().map_err(|_| Malformed)?);
    let nanoseconds = i64::from_ne_bytes(nanoseconds.try_into().map_err(|_| Malformed)?);
    if seconds == 0 && nanoseconds == 0 {
        return Ok(None);
    }
    let seconds = u64::try_from(seconds).map_err(|_| Malformed)?;
    let nanoseconds = u32::try_from(nanoseconds)
        .ok()
        .filter(|nanoseconds| *nanoseconds < 1_000_000_000)
        .ok_or(Malformed)?;
    Ok(Some(Duration::new(seconds, nanoseconds)))
}

/// An allowed address, from its nested attributes: its family, address and
/// prefix length, the address of the family's size.
fn allowed_of(bytes: &[u8]) -> Result<Allowed, Malformed> {
    let said = attributes::by_kind(bytes)?;
    let address = said.get(&ALLOWED_ADDRESS).ok_or(Malformed)?;
    let address = match attributes::u16_of(said.get(&ALLOWED_FAMILY).ok_or(Malformed)?)? {
        INET => IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(*address).map_err(|_| Malformed)?,
        )),
        INET6 => IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(*address).map_err(|_| Malformed)?,
        )),
        _ => return Err(Malformed),
    };
    let length = attributes::u8_of(said.get(&ALLOWED_LENGTH).ok_or(Malformed)?)?;
    Allowed::new(address, length).ok_or(Malformed)
}

/// Why the parts of a dump make no device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Incoherent {
    /// No part said the device's own attributes.
    #[error("no part of the dump said the WireGuard device's own attributes")]
    Unnamed,
    /// Two parts said different devices.
    #[error("the parts of the dump said two WireGuard devices")]
    TwoDevices,
    /// A part went on with a peer that is not the one the part before it
    /// ended with, or began a peer twice.
    #[error("a part of the dump went on with a peer the part before it did not end with")]
    Unfollowed,
    /// More peers than [`MOST_PEERS`], or allowed addresses than
    /// [`MOST_ALLOWED`].
    #[error(
        "the WireGuard device has more than {MOST_PEERS} peers or {MOST_ALLOWED} allowed addresses"
    )]
    TooMany,
}

/// The device the parts of its dump say, in the order they came.
///
/// # Errors
///
/// [`Incoherent`] for parts that make no one device, and for a device past
/// the bounds.
pub fn whole(parts: impl IntoIterator<Item = Part>) -> Result<Device, Incoherent> {
    let mut whole = Whole::default();
    for part in parts {
        whole.take(part);
    }
    whole.device()
}

/// A device made whole part by part, as its dump is read: what it holds is
/// bounded as each part comes ([`MOST_PEERS`], [`MOST_ALLOWED`]), so that a
/// reader's memory is the bound's, never the kernel's. Once the parts make
/// no device, every part after is dropped unread.
#[derive(Debug, Default)]
pub struct Whole {
    device: Option<Device>,
    peers: Vec<Peer>,
    allowed: usize,
    refused: Option<Incoherent>,
}

impl Whole {
    /// The next part of the dump, taken in.
    pub fn take(&mut self, part: Part) {
        if self.refused.is_none()
            && let Err(refused) = self.taken(part)
        {
            self.refused = Some(refused);
            self.peers = Vec::new();
            self.device = None;
        }
    }

    /// The device the parts taken say.
    ///
    /// # Errors
    ///
    /// [`Incoherent`] for parts that made no one device, and for a device
    /// past the bounds.
    pub fn device(self) -> Result<Device, Incoherent> {
        if let Some(refused) = self.refused {
            return Err(refused);
        }
        let mut device = self.device.ok_or(Incoherent::Unnamed)?;
        device.peers = self.peers;
        Ok(device)
    }

    fn taken(&mut self, part: Part) -> Result<(), Incoherent> {
        if let Some(own) = part.device {
            match &self.device {
                Some(known) if known.index != own.index => return Err(Incoherent::TwoDevices),
                Some(_) => {}
                None => {
                    self.device = Some(Device {
                        index: own.index,
                        name: own.name,
                        private_key: own.private_key,
                        public_key: own.public_key,
                        port: own.port,
                        mark: own.mark,
                        peers: Vec::new(),
                    });
                }
            }
        }
        for peer in part.peers {
            self.allowed = self.allowed.saturating_add(peer.allowed.len());
            match (peer.first, self.peers.last_mut()) {
                (Some(said), last) => {
                    if last.is_some_and(|last| last.public_key == peer.public_key) {
                        return Err(Incoherent::Unfollowed);
                    }
                    self.peers.push(Peer {
                        public_key: peer.public_key,
                        preshared_key: said.preshared_key,
                        endpoint: said.endpoint,
                        keepalive: said.keepalive,
                        handshake: said.handshake,
                        received: said.received,
                        sent: said.sent,
                        protocol: said.protocol,
                        allowed: peer.allowed,
                    });
                }
                (None, Some(last)) if last.public_key == peer.public_key => {
                    last.allowed.extend(peer.allowed);
                }
                (None, _) => return Err(Incoherent::Unfollowed),
            }
            if self.peers.len() > MOST_PEERS || self.allowed > MOST_ALLOWED {
                return Err(Incoherent::TooMany);
            }
        }
        Ok(())
    }
}

/// The device a request names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interface<'a> {
    /// By its index.
    Index(u32),
    /// By its name.
    Name(&'a str),
}

impl Interface<'_> {
    /// Its attribute, written.
    fn write<K: Kind>(self, writer: &mut Writer<K>) {
        match self {
            Self::Index(index) => writer.u32(DEVICE_INDEX, index),
            Self::Name(name) => writer.string(DEVICE_NAME, name),
        };
    }
}

/// The request for the device `interface` (`WG_CMD_GET_DEVICE`, asked as a
/// dump): its parts made whole by [`whole`].
///
/// # Errors
///
/// Never for a device's name the kernel can hold; [`Overlong`] is the
/// writer's.
pub fn device(interface: Interface<'_>) -> Result<Command, Overlong> {
    Command::of::<Part>(GET_DEVICE, |writer| interface.write(writer))
}

/// A key a setting changes, or leaves.
#[derive(Debug, Clone, Copy)]
pub enum KeyChange<'a> {
    /// Left as the kernel holds it.
    Kept,
    /// Set to this key.
    Set(&'a Key),
    /// Taken away: nought written, which the kernel holds as no key.
    Removed,
}

/// The addresses a setting gives a peer.
#[derive(Debug, Clone, Copy)]
pub enum AllowedChange<'a> {
    /// These, in place of what it may send from.
    Replaced(&'a [Allowed]),
    /// These, beside what it may already send from.
    Added(&'a [Allowed]),
}

impl AllowedChange<'_> {
    /// The addresses written.
    fn addresses(&self) -> &[Allowed] {
        match self {
            Self::Replaced(allowed) | Self::Added(allowed) => allowed,
        }
    }
}

/// What a setting does to one peer.
#[derive(Debug, Clone, Copy)]
pub enum PeerSetting<'a> {
    /// The peer of this public key taken away.
    Removed(PublicKey),
    /// The peer made, or changed.
    Set(PeerConfiguration<'a>),
}

impl PeerSetting<'_> {
    /// Its public key.
    fn public_key(&self) -> PublicKey {
        match self {
            Self::Removed(key) => *key,
            Self::Set(peer) => peer.public_key,
        }
    }
}

/// A peer made or changed: what is not said is left as the kernel holds it,
/// or, for a peer made, as the kernel makes one.
#[derive(Debug, Clone, Copy)]
pub struct PeerConfiguration<'a> {
    /// Its public key.
    pub public_key: PublicKey,
    /// Changed only where the device has it already, never made
    /// (`WGPEER_F_UPDATE_ONLY`).
    pub only_if_present: bool,
    /// Its preshared key.
    pub preshared_key: KeyChange<'a>,
    /// Where it is reached, where set.
    pub endpoint: Option<SocketAddr>,
    /// Its keepalive in seconds, where set; nought for never.
    pub keepalive: Option<u16>,
    /// What it may send from.
    pub allowed: AllowedChange<'a>,
}

/// What `WG_CMD_SET_DEVICE` sets of a device: what is not said is left as
/// the kernel holds it.
#[derive(Debug, Clone, Copy)]
pub struct Setting<'a> {
    /// The device.
    pub interface: Interface<'a>,
    /// Its private key.
    pub private_key: KeyChange<'a>,
    /// The UDP port it answers on, where set; nought for one the kernel
    /// chooses.
    pub port: Option<u16>,
    /// The mark of what it sends, where set; nought for none.
    pub mark: Option<u32>,
    /// Whether every peer it holds is taken away before [`Setting::peers`]
    /// are set (`WGDEVICE_F_REPLACE_PEERS`).
    pub replace_peers: bool,
    /// The peers set, in order.
    pub peers: &'a [PeerSetting<'a>],
}

/// Why a setting is written in no request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unwritable {
    /// More peers than [`MOST_PEERS`], or allowed addresses than
    /// [`MOST_ALLOWED`].
    #[error(
        "a WireGuard setting of more than {MOST_PEERS} peers or {MOST_ALLOWED} allowed addresses"
    )]
    TooMany,
    /// An attribute longer than its length can say: a device's name past
    /// any the kernel holds.
    #[error(transparent)]
    Overlong(#[from] Overlong),
}

/// The bytes an attribute of a value of `value` bytes takes, padded.
const fn attribute(value: usize) -> usize {
    (4 + value).next_multiple_of(4)
}

/// The bytes one allowed address takes in a request: its nest, family,
/// address and length.
fn allowed_size(allowed: &Allowed) -> usize {
    let address = match allowed.address {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 16,
    };
    attribute(attribute(2) + attribute(address) + attribute(1))
}

/// The bytes of a peer's nest without its allowed addresses: its key and
/// flags, and in its first part what is set of it, then the nest of its
/// addresses.
fn peer_head(peer: &PeerSetting<'_>, first: bool) -> usize {
    let mut size = attribute(0) + attribute(KEY) + attribute(4);
    if let (PeerSetting::Set(peer), true) = (peer, first) {
        if !matches!(peer.preshared_key, KeyChange::Kept) {
            size += attribute(KEY);
        }
        size += match peer.endpoint {
            Some(SocketAddr::V4(_)) => attribute(SOCKADDR_IN),
            Some(SocketAddr::V6(_)) => attribute(SOCKADDR_IN6),
            None => 0,
        };
        if peer.keepalive.is_some() {
            size += attribute(2);
        }
    }
    if matches!(peer, PeerSetting::Set(_)) {
        size += attribute(0);
    }
    size
}

/// One peer's part in one request: the peer, whether its first, and the
/// range of its allowed addresses.
#[derive(Debug, Clone, Copy)]
struct Placed<'s, 'k> {
    peer: &'s PeerSetting<'k>,
    first: bool,
    from: usize,
    to: usize,
}

impl Setting<'_> {
    /// The requests that set it, in order (`WG_CMD_SET_DEVICE`), each of
    /// attributes within [`BUDGET`]: the first with the device's own
    /// attributes and the replacement of its peers, each further one naming
    /// the device alone, a peer cut between two going on by its public key
    /// with the rest of its addresses added.
    ///
    /// # Errors
    ///
    /// [`Unwritable`] for a setting past the bounds, or with a name too long
    /// for an attribute.
    pub fn commands(&self) -> Result<Vec<Command>, Unwritable> {
        let addresses: usize = self
            .peers
            .iter()
            .map(|peer| match peer {
                PeerSetting::Removed(_) => 0,
                PeerSetting::Set(peer) => peer.allowed.addresses().len(),
            })
            .sum();
        if self.peers.len() > MOST_PEERS || addresses > MOST_ALLOWED {
            return Err(Unwritable::TooMany);
        }
        let named = match self.interface {
            Interface::Index(_) => attribute(4),
            Interface::Name(name) => attribute(name.len() + 1),
        };
        let own = named
            + attribute(4)
            + match self.private_key {
                KeyChange::Kept => 0,
                KeyChange::Set(_) | KeyChange::Removed => attribute(KEY),
            }
            + self.port.map_or(0, |_| attribute(2))
            + self.mark.map_or(0, |_| attribute(4));
        let mut requests: Vec<Vec<Placed<'_, '_>>> = Vec::new();
        let mut request: Vec<Placed<'_, '_>> = Vec::new();
        let mut used = own + attribute(0);
        for peer in self.peers {
            let addresses = match peer {
                PeerSetting::Removed(_) => &[][..],
                PeerSetting::Set(peer) => peer.allowed.addresses(),
            };
            let mut from = 0;
            let mut first = true;
            loop {
                // A request that holds no peer's part yet takes this one
                // whatever its size, so that every part is placed: within
                // the budget wherever the device's name is one the kernel
                // can hold.
                let fresh = request.is_empty();
                let head = peer_head(peer, first);
                let mut to = from;
                let mut size = head;
                while let Some(next) = addresses.get(to) {
                    let more = allowed_size(next);
                    if used + size + more > BUDGET && !(fresh && to == from) {
                        break;
                    }
                    size += more;
                    to += 1;
                }
                let placed_all = to == addresses.len();
                // A request too full for the peer's part, or for any of its
                // addresses left, is ended, and the next takes the part.
                if !fresh && (used + head > BUDGET || (to == from && !placed_all)) {
                    requests.push(std::mem::take(&mut request));
                    used = named + attribute(0);
                    continue;
                }
                request.push(Placed {
                    peer,
                    first,
                    from,
                    to,
                });
                used += size;
                if placed_all {
                    break;
                }
                first = false;
                from = to;
                requests.push(std::mem::take(&mut request));
                used = named + attribute(0);
            }
        }
        // The last request, which holds the last peer's last part -- or the
        // device's own attributes alone, where no peer is set.
        requests.push(request);
        requests
            .iter()
            .enumerate()
            .map(|(place, placed)| self.request(place == 0, placed))
            .collect::<Result<_, _>>()
            .map_err(Unwritable::from)
    }

    /// One request: the device named, its own attributes in the first, and
    /// the peers' parts `placed`.
    fn request(&self, first: bool, placed: &[Placed<'_, '_>]) -> Result<Command, Overlong> {
        Command::keyed::<Part>(SET_DEVICE, |writer| {
            self.interface.write(writer);
            if first {
                writer.u32(
                    DEVICE_FLAGS,
                    if self.replace_peers { REPLACE_PEERS } else { 0 },
                );
                key_change(writer, DEVICE_PRIVATE_KEY, self.private_key);
                if let Some(port) = self.port {
                    writer.put(DEVICE_PORT, &port.to_ne_bytes());
                }
                if let Some(mark) = self.mark {
                    writer.u32(DEVICE_MARK, mark);
                }
            }
            if placed.is_empty() {
                return;
            }
            writer.nest(DEVICE_PEERS, |peers| {
                for placed in placed {
                    peers.nest(0, |nest| write_peer(nest, *placed));
                }
            });
        })
    }
}

/// A key's change, written: the key, nought for none, nothing where kept.
fn key_change(writer: &mut Writer<Keyed>, kind: u16, change: KeyChange<'_>) {
    match change {
        KeyChange::Kept => {}
        KeyChange::Set(key) => {
            writer.secret(kind, key);
        }
        KeyChange::Removed => {
            writer.put(kind, &[0; KEY]);
        }
    }
}

/// A peer's part, written into its nest.
fn write_peer(writer: &mut Writer<Keyed>, placed: Placed<'_, '_>) {
    writer.put(PEER_PUBLIC_KEY, placed.peer.public_key().bytes());
    let PeerSetting::Set(peer) = placed.peer else {
        writer.u32(PEER_FLAGS, REMOVE_ME);
        return;
    };
    // A peer continued from the request before is there already: should it
    // be gone meanwhile, its further addresses make no peer of their own.
    let mut flags = if peer.only_if_present || !placed.first {
        UPDATE_ONLY
    } else {
        0
    };
    if placed.first && matches!(peer.allowed, AllowedChange::Replaced(_)) {
        flags |= REPLACE_ALLOWED;
    }
    writer.u32(PEER_FLAGS, flags);
    if placed.first {
        key_change(writer, PEER_PRESHARED_KEY, peer.preshared_key);
        if let Some(endpoint) = peer.endpoint {
            writer.put(PEER_ENDPOINT, &sockaddr(endpoint));
        }
        if let Some(keepalive) = peer.keepalive {
            writer.put(PEER_KEEPALIVE, &keepalive.to_ne_bytes());
        }
    }
    let addresses = peer.allowed.addresses();
    writer.nest(PEER_ALLOWED, |nest| {
        for allowed in addresses.get(placed.from..placed.to).unwrap_or_default() {
            nest.nest(0, |one| {
                match allowed.address {
                    IpAddr::V4(address) => {
                        one.put(ALLOWED_FAMILY, &INET.to_ne_bytes());
                        one.put(ALLOWED_ADDRESS, &address.octets());
                    }
                    IpAddr::V6(address) => {
                        one.put(ALLOWED_FAMILY, &INET6.to_ne_bytes());
                        one.put(ALLOWED_ADDRESS, &address.octets());
                    }
                }
                one.u8(ALLOWED_LENGTH, allowed.length);
            });
        }
    });
}

/// An endpoint as `struct sockaddr_in` or `struct sockaddr_in6`.
fn sockaddr(endpoint: SocketAddr) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(SOCKADDR_IN6);
    match endpoint {
        SocketAddr::V4(endpoint) => {
            bytes.extend_from_slice(&INET.to_ne_bytes());
            bytes.extend_from_slice(&endpoint.port().to_be_bytes());
            bytes.extend_from_slice(&endpoint.ip().octets());
            bytes.resize(SOCKADDR_IN, 0);
        }
        SocketAddr::V6(endpoint) => {
            bytes.extend_from_slice(&INET6.to_ne_bytes());
            bytes.extend_from_slice(&endpoint.port().to_be_bytes());
            bytes.extend_from_slice(&endpoint.flowinfo().to_be_bytes());
            bytes.extend_from_slice(&endpoint.ip().octets());
            bytes.extend_from_slice(&endpoint.scope_id().to_ne_bytes());
        }
    }
    bytes
}

#[cfg(test)]
mod tests;
