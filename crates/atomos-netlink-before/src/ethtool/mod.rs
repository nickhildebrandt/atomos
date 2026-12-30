// SPDX-License-Identifier: Apache-2.0

//! ethtool over netlink (`linux/ethtool_netlink.h`, the kernel's
//! Documentation/networking/ethtool-netlink.rst): a card's features --
//! the offloads -- read and set, its link modes and link state read, its
//! channels and rings read. What the reconciler's offloads per class
//! (roadmap M21.3) and the tuning of M5.27 write through; nothing here
//! writes on its own.
//!
//! Every request names its card in a header (`ETHTOOL_A_*_HEADER`), by
//! index or by name, and asks the verbose form of bit sets, each bit with
//! its name, so that a feature is read by the name the kernel gives it
//! (`ethtool -k` prints the same names). The kernel's notifications to the
//! group [`MONITOR`] carry the compact form, bits by index alone; both are
//! read ([`Bitset`]).
//!
//! A card whose driver lacks an operation answers its request with
//! `EOPNOTSUPP`; one that is not there with `ENODEV`, and the kernel says
//! which attribute named it on a socket that asked
//! (`NETLINK_EXT_ACK`).

use std::collections::BTreeMap;

use crate::attributes::{self, Attribute, Malformed, Overlong, Writer};
use crate::generic::{Command, Family, Reader};

/// The family's multicast group of notifications (`ETHTOOL_MCGRP_MONITOR_NAME`).
pub const MONITOR: &str = "monitor";

/// `ETHTOOL_MSG_*` of the kernel's requests (`enum ethtool_msg_user`)
/// atomos asks.
const LINK_MODES_GET: u8 = 4;
const LINK_STATE_GET: u8 = 6;
const FEATURES_GET: u8 = 11;
const FEATURES_SET: u8 = 12;
const RINGS_GET: u8 = 15;
const CHANNELS_GET: u8 = 17;

/// `ETHTOOL_MSG_*` of the kernel's answers and notifications (`enum
/// ethtool_msg_kernel`) atomos reads.
const LINK_MODES_REPLY: u8 = 4;
const LINK_MODES_NOTIFIED: u8 = 5;
const LINK_STATE_REPLY: u8 = 6;
const FEATURES_REPLY: u8 = 11;
const FEATURES_NOTIFIED: u8 = 13;
const RINGS_REPLY: u8 = 16;
const RINGS_NOTIFIED: u8 = 17;
const CHANNELS_REPLY: u8 = 18;
const CHANNELS_NOTIFIED: u8 = 19;

/// The header of every message, its first attribute (`ETHTOOL_A_*_HEADER`),
/// and within it `ETHTOOL_A_HEADER_DEV_INDEX`, `_DEV_NAME` and `_FLAGS`.
const HEADER: u16 = 1;
const HEADER_INDEX: u16 = 1;
const HEADER_NAME: u16 = 2;
const HEADER_FLAGS: u16 = 3;

/// `ETHTOOL_FLAG_OMIT_REPLY`: a setting answered by its acknowledgement
/// alone, its effect read back by a request of its own.
const OMIT_REPLY: u32 = 1 << 1;

/// `ETHTOOL_A_BITSET_*`, and within its bits `ETHTOOL_A_BITSET_BITS_BIT`
/// and `ETHTOOL_A_BITSET_BIT_*`.
const BITSET_NO_MASK: u16 = 1;
const BITSET_SIZE: u16 = 2;
const BITSET_BITS: u16 = 3;
const BITSET_VALUE: u16 = 4;
const BITSET_MASK: u16 = 5;
const BITS_BIT: u16 = 1;
const BIT_INDEX: u16 = 1;
const BIT_NAME: u16 = 2;
const BIT_VALUE: u16 = 3;

/// `ETHTOOL_A_FEATURES_HW`, `_WANTED`, `_ACTIVE` and `_NOCHANGE`.
const FEATURES_HARDWARE: u16 = 2;
const FEATURES_WANTED: u16 = 3;
const FEATURES_ACTIVE: u16 = 4;
const FEATURES_FIXED: u16 = 5;

/// `ETHTOOL_A_LINKMODES_AUTONEG`, `_OURS`, `_PEER`, `_SPEED`, `_DUPLEX` and
/// `_LANES`.
const MODES_AUTONEGOTIATION: u16 = 2;
const MODES_OURS: u16 = 3;
const MODES_PEER: u16 = 4;
const MODES_SPEED: u16 = 5;
const MODES_DUPLEX: u16 = 6;
const MODES_LANES: u16 = 9;

/// `ETHTOOL_A_LINKSTATE_LINK`, `_SQI`, `_SQI_MAX`, `_EXT_STATE`,
/// `_EXT_SUBSTATE` and `_EXT_DOWN_CNT`.
const STATE_LINK: u16 = 2;
const STATE_QUALITY: u16 = 3;
const STATE_QUALITY_MOST: u16 = 4;
const STATE_EXTENDED: u16 = 5;
const STATE_EXTENDED_DETAIL: u16 = 6;
const STATE_DOWNS: u16 = 7;

/// `SPEED_UNKNOWN` and `DUPLEX_UNKNOWN` (`linux/ethtool.h`).
const SPEED_UNKNOWN: u32 = u32::MAX;
const DUPLEX_HALF: u8 = 0;
const DUPLEX_FULL: u8 = 1;

/// The card a request names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Device<'a> {
    /// By its index.
    Index(u32),
    /// By its name.
    Name(&'a str),
}

/// ethtool's messages, as atomos reads them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ethtool {
    /// A card's features (`ETHTOOL_MSG_FEATURES_GET_REPLY`, `_NTF`).
    Features(Features),
    /// A card's link modes (`ETHTOOL_MSG_LINKMODES_GET_REPLY`, `_NTF`).
    LinkModes(LinkModes),
    /// A card's link state (`ETHTOOL_MSG_LINKSTATE_GET_REPLY`).
    LinkState(LinkState),
    /// A card's channels (`ETHTOOL_MSG_CHANNELS_GET_REPLY`, `_NTF`).
    Channels(Counts<Channel>),
    /// A card's rings (`ETHTOOL_MSG_RINGS_GET_REPLY`, `_NTF`).
    Rings(Counts<Ring>),
}

impl Family for Ethtool {
    const NAME: &'static str = "ethtool";
    const VERSION: u8 = 1;

    fn reader(command: u8) -> Option<Reader<Self>> {
        let reader: Reader<Self> = match command {
            FEATURES_REPLY | FEATURES_NOTIFIED => {
                |bytes| carded(bytes, features).map(Self::Features)
            }
            LINK_MODES_REPLY | LINK_MODES_NOTIFIED => {
                |bytes| carded(bytes, link_modes).map(Self::LinkModes)
            }
            LINK_STATE_REPLY => |bytes| carded(bytes, link_state).map(Self::LinkState),
            CHANNELS_REPLY | CHANNELS_NOTIFIED => |bytes| carded(bytes, counts).map(Self::Channels),
            RINGS_REPLY | RINGS_NOTIFIED => |bytes| carded(bytes, counts).map(Self::Rings),
            _ => return None,
        };
        Some(reader)
    }
}

/// What `read` reads of a message's attributes, `bytes`, beside the card
/// its header names.
fn carded<T>(
    bytes: &[u8],
    read: fn(Card, &[Attribute<'_>]) -> Result<T, Malformed>,
) -> Result<T, Malformed> {
    let said = attributes::read(bytes)?;
    read(card(&said)?, &said)
}

/// The card a message is about, as its header says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    /// Its index.
    pub index: u32,
    /// Its name.
    pub name: String,
}

/// The card of a message's header: its index and its name, both of which
/// the kernel says in every answer and notification; of attributes of one
/// kind, the last, as `nla_parse` keeps it.
fn card(said: &[Attribute<'_>]) -> Result<Card, Malformed> {
    let header = said
        .iter()
        .rev()
        .find(|attribute| attribute.kind == HEADER)
        .ok_or(Malformed)?;
    let header = attributes::by_kind(header.value)?;
    Ok(Card {
        index: attributes::u32_of(header.get(&HEADER_INDEX).ok_or(Malformed)?)?,
        name: attributes::string_of(header.get(&HEADER_NAME).ok_or(Malformed)?)?,
    })
}

/// One bit of a [`Bitset`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bit {
    /// Its name, where the kernel said it (the verbose form).
    pub name: Option<String>,
    /// Whether it is on.
    pub on: bool,
}

/// A set of bits as ethtool says one (`ETHTOOL_A_BITSET_*`): each bit said
/// by its index. A set with a mask says the bits of its mask, each on or
/// off; one without (`ETHTOOL_A_BITSET_NOMASK`) says the bits that are on,
/// and every other is off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bitset {
    /// How many bits the set has.
    pub size: u32,
    /// The bits said, by index.
    pub bits: BTreeMap<u32, Bit>,
    /// Whether it has a mask, and so says the bits of its mask alone.
    pub masked: bool,
}

impl Bitset {
    /// Whether the bit named `name` is on: none where the set does not say
    /// it -- outside its mask, or in the compact form, which names no bit.
    /// A set without a mask says every bit that is on, so a name it does
    /// not say is off where it names its bits at all.
    #[must_use]
    pub fn named(&self, name: &str) -> Option<bool> {
        let said = self
            .bits
            .values()
            .find(|bit| bit.name.as_deref() == Some(name))
            .map(|bit| bit.on);
        let named = self.bits.values().all(|bit| bit.name.is_some());
        match said {
            Some(on) => Some(on),
            None if !self.masked && named => Some(false),
            None => None,
        }
    }

    /// The names of the bits that are on, in the order of their indices.
    pub fn on(&self) -> impl Iterator<Item = &str> {
        self.bits
            .values()
            .filter(|bit| bit.on)
            .filter_map(|bit| bit.name.as_deref())
    }
}

/// A bit set's attribute, read: the verbose form (`BITS`, each bit's index,
/// name and value) or the compact (`VALUE` and `MASK`, bitmaps of 32-bit
/// words in the host's order).
fn bitset(bytes: &[u8]) -> Result<Bitset, Malformed> {
    let said = attributes::by_kind(bytes)?;
    let masked = !said.contains_key(&BITSET_NO_MASK);
    let size = attributes::u32_of(said.get(&BITSET_SIZE).ok_or(Malformed)?)?;
    let mut bits = BTreeMap::new();
    if let Some(listed) = said.get(&BITSET_BITS) {
        for bit in attributes::read(listed)? {
            if bit.kind != BITS_BIT {
                return Err(Malformed);
            }
            let fields = attributes::by_kind(bit.value)?;
            let index = attributes::u32_of(fields.get(&BIT_INDEX).ok_or(Malformed)?)?;
            let name = fields
                .get(&BIT_NAME)
                .map(|name| attributes::string_of(name))
                .transpose()?;
            if index >= size {
                return Err(Malformed);
            }
            // Without a mask the bits said are the bits on, and carry no
            // value of their own.
            let on = !masked || fields.contains_key(&BIT_VALUE);
            bits.insert(index, Bit { name, on });
        }
    } else {
        let words = |bytes: &[u8]| -> Result<Vec<u32>, Malformed> {
            let size = usize::try_from(size).map_err(|_| Malformed)?;
            if bytes.len() != size.div_ceil(32) * 4 {
                return Err(Malformed);
            }
            Ok(bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|word| u32::from_ne_bytes(*word))
                .collect())
        };
        let value = words(said.get(&BITSET_VALUE).ok_or(Malformed)?)?;
        let mask = if masked {
            Some(words(said.get(&BITSET_MASK).ok_or(Malformed)?)?)
        } else {
            None
        };
        let test = |words: &[u32], index: u32| {
            words
                .get(usize::try_from(index / 32).unwrap_or(usize::MAX))
                .is_some_and(|word| word & (1 << (index % 32)) != 0)
        };
        for index in 0..size {
            let on = test(&value, index);
            let said = mask.as_ref().map_or(on, |mask| test(mask, index));
            if said {
                bits.insert(index, Bit { name: None, on });
            }
        }
    }
    Ok(Bitset { size, bits, masked })
}

/// A card's features (`NETIF_F_*`, by the names of the kernel's string set
/// `ETH_SS_FEATURES`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Features {
    /// The card.
    pub card: Card,
    /// What the driver lets be changed (`ETHTOOL_A_FEATURES_HW`).
    pub changeable: Bitset,
    /// What was asked to be on (`ETHTOOL_A_FEATURES_WANTED`).
    pub wanted: Bitset,
    /// What is on (`ETHTOOL_A_FEATURES_ACTIVE`).
    pub active: Bitset,
    /// What can never change (`ETHTOOL_A_FEATURES_NOCHANGE`).
    pub fixed: Bitset,
}

fn features(card: Card, said: &[Attribute<'_>]) -> Result<Features, Malformed> {
    let set = |kind: u16| -> Result<Bitset, Malformed> {
        bitset(
            said.iter()
                .rev()
                .find(|attribute| attribute.kind == kind)
                .ok_or(Malformed)?
                .value,
        )
    };
    Ok(Features {
        card,
        changeable: set(FEATURES_HARDWARE)?,
        wanted: set(FEATURES_WANTED)?,
        active: set(FEATURES_ACTIVE)?,
        fixed: set(FEATURES_FIXED)?,
    })
}

/// A link's duplex.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Duplex {
    /// One way at a time.
    Half,
    /// Both ways at once.
    Full,
}

/// A card's link modes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkModes {
    /// The card.
    pub card: Card,
    /// Whether it negotiates its mode with its peer.
    pub autonegotiation: Option<bool>,
    /// Its own modes: those it supports, the mask, and those it
    /// advertises, on (`ETHTOOL_A_LINKMODES_OURS`).
    pub ours: Option<Bitset>,
    /// What its peer advertises (`ETHTOOL_A_LINKMODES_PEER`).
    pub peer: Option<Bitset>,
    /// Its speed in Mb/s, where known.
    pub speed: Option<u32>,
    /// Its duplex, where known.
    pub duplex: Option<Duplex>,
    /// How many lanes, where said.
    pub lanes: Option<u32>,
}

fn link_modes(card: Card, said: &[Attribute<'_>]) -> Result<LinkModes, Malformed> {
    let mut modes = LinkModes {
        card,
        autonegotiation: None,
        ours: None,
        peer: None,
        speed: None,
        duplex: None,
        lanes: None,
    };
    for attribute in said {
        match attribute.kind {
            MODES_AUTONEGOTIATION => modes.autonegotiation = Some(attribute.u8()? != 0),
            MODES_OURS => modes.ours = Some(bitset(attribute.value)?),
            MODES_PEER => modes.peer = Some(bitset(attribute.value)?),
            MODES_SPEED => {
                modes.speed = Some(attribute.u32()?).filter(|speed| *speed != SPEED_UNKNOWN);
            }
            MODES_DUPLEX => {
                modes.duplex = match attribute.u8()? {
                    DUPLEX_HALF => Some(Duplex::Half),
                    DUPLEX_FULL => Some(Duplex::Full),
                    _ => None,
                };
            }
            MODES_LANES => modes.lanes = Some(attribute.u32()?),
            _ => {}
        }
    }
    Ok(modes)
}

/// A card's link state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkState {
    /// The card.
    pub card: Card,
    /// Whether its link is up, where the driver says (`ETHTOOL_A_LINKSTATE_LINK`).
    pub link: Option<bool>,
    /// Its signal quality index and the most it can be, where the PHY says
    /// them.
    pub quality: Option<(u32, u32)>,
    /// Why its link is down, the kernel's `ethtool_link_ext_state` and its
    /// detail, where the driver says.
    pub down_because: Option<(u8, Option<u8>)>,
    /// How often its link went down, where the driver counts.
    pub downs: Option<u32>,
}

fn link_state(card: Card, said: &[Attribute<'_>]) -> Result<LinkState, Malformed> {
    let mut state = LinkState {
        card,
        link: None,
        quality: None,
        down_because: None,
        downs: None,
    };
    let mut quality = None;
    let mut most = None;
    let mut detail = None;
    for attribute in said {
        match attribute.kind {
            STATE_LINK => state.link = Some(attribute.u8()? != 0),
            STATE_QUALITY => quality = Some(attribute.u32()?),
            STATE_QUALITY_MOST => most = Some(attribute.u32()?),
            STATE_EXTENDED => state.down_because = Some((attribute.u8()?, None)),
            STATE_EXTENDED_DETAIL => detail = Some(attribute.u8()?),
            STATE_DOWNS => state.downs = Some(attribute.u32()?),
            _ => {}
        }
    }
    state.quality = quality.zip(most);
    if let Some((_, said)) = state.down_because.as_mut() {
        *said = detail;
    }
    Ok(state)
}

/// What a card has of a kind of queue: the most the driver allows, and
/// how many are set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Count {
    /// The most the driver allows, where it says.
    pub most: Option<u32>,
    /// How many are set, where it says.
    pub set: Option<u32>,
}

/// A kind of queue of a card's: its channels or its rings, each said by a
/// pair of attributes, the most and the count.
pub trait Kind: Copy + Ord + 'static {
    /// Every kind, each with the attributes of its most and its count.
    const ALL: &'static [(Self, u16, u16)];
}

/// A kind of a card's channels (`ETHTOOL_A_CHANNELS_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Channel {
    /// Channels that receive alone.
    Receive,
    /// Channels that send alone.
    Send,
    /// Channels for the driver's own use: links, errors.
    Other,
    /// Channels that receive and send.
    Combined,
}

impl Kind for Channel {
    const ALL: &'static [(Self, u16, u16)] = &[
        (Self::Receive, 2, 6),
        (Self::Send, 3, 7),
        (Self::Other, 4, 8),
        (Self::Combined, 5, 9),
    ];
}

/// A kind of a card's rings (`ETHTOOL_A_RINGS_*`): the entries of each
/// queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Ring {
    /// The receive ring.
    Receive,
    /// The receive ring of small frames.
    ReceiveMini,
    /// The receive ring of jumbo frames.
    ReceiveJumbo,
    /// The send ring.
    Send,
}

impl Kind for Ring {
    const ALL: &'static [(Self, u16, u16)] = &[
        (Self::Receive, 2, 6),
        (Self::ReceiveMini, 3, 7),
        (Self::ReceiveJumbo, 4, 8),
        (Self::Send, 5, 9),
    ];
}

/// A card's queues of one kind: each kind the driver says, with its count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counts<K> {
    /// The card.
    pub card: Card,
    /// Each kind the driver said either of its attributes of.
    pub counts: BTreeMap<K, Count>,
}

fn counts<K: Kind>(card: Card, said: &[Attribute<'_>]) -> Result<Counts<K>, Malformed> {
    let mut counts = BTreeMap::new();
    for attribute in said {
        for (kind, most, set) in K::ALL {
            let count = if attribute.kind == *most {
                Count {
                    most: Some(attribute.u32()?),
                    set: None,
                }
            } else if attribute.kind == *set {
                Count {
                    most: None,
                    set: Some(attribute.u32()?),
                }
            } else {
                continue;
            };
            let known = counts.entry(*kind).or_insert(Count {
                most: None,
                set: None,
            });
            known.most = count.most.or(known.most);
            known.set = count.set.or(known.set);
        }
    }
    Ok(Counts { card, counts })
}

/// The header of a request about `device`, with `flags`.
fn header(writer: &mut Writer, device: Device<'_>, flags: u32) {
    writer.nest(HEADER, |header| {
        match device {
            Device::Index(index) => header.u32(HEADER_INDEX, index),
            Device::Name(name) => header.string(HEADER_NAME, name),
        };
        if flags != 0 {
            header.u32(HEADER_FLAGS, flags);
        }
    });
}

/// A request of `command` about `device` alone.
fn asked(command: u8, device: Device<'_>) -> Result<Command, Overlong> {
    Command::of::<Ethtool>(command, |writer| header(writer, device, 0))
}

/// The request for `device`'s features (`ETHTOOL_MSG_FEATURES_GET`).
///
/// # Errors
///
/// [`Overlong`] for a name longer than an attribute can hold.
pub fn features_of(device: Device<'_>) -> Result<Command, Overlong> {
    asked(FEATURES_GET, device)
}

/// The request for every card's features, asked as a dump
/// (`ETHTOOL_MSG_FEATURES_GET` with no header: the kernel answers it for
/// every network device of its namespace, `ethnl_default_dumpit`).
///
/// # Errors
///
/// Never for what it writes; [`Overlong`] is the writer's.
pub fn every_features() -> Result<Command, Overlong> {
    Command::of::<Ethtool>(FEATURES_GET, |_| {})
}

/// The request that sets `device`'s features named in `wanted`, each on or
/// off (`ETHTOOL_MSG_FEATURES_SET`, a bit set with a mask: the features
/// named, the rest left as they are), answered by its acknowledgement
/// alone (`ETHTOOL_FLAG_OMIT_REPLY`): what the kernel made of it is read
/// back by [`features_of`]. A feature the driver cannot change is refused
/// by nothing: it stays as it is, which the read-back shows.
///
/// # Errors
///
/// [`Overlong`] for a name longer than an attribute can hold.
pub fn set_features(
    device: Device<'_>,
    wanted: &BTreeMap<String, bool>,
) -> Result<Command, Overlong> {
    Command::of::<Ethtool>(FEATURES_SET, |writer| {
        header(writer, device, OMIT_REPLY);
        writer.nest(FEATURES_WANTED, |set| {
            set.nest(BITSET_BITS, |bits| {
                for (name, on) in wanted {
                    bits.nest(BITS_BIT, |bit| {
                        bit.string(BIT_NAME, name);
                        if *on {
                            bit.flag(BIT_VALUE);
                        }
                    });
                }
            });
        });
    })
}

/// The request for `device`'s link modes (`ETHTOOL_MSG_LINKMODES_GET`).
///
/// # Errors
///
/// [`Overlong`] for a name longer than an attribute can hold.
pub fn link_modes_of(device: Device<'_>) -> Result<Command, Overlong> {
    asked(LINK_MODES_GET, device)
}

/// The request for `device`'s link state (`ETHTOOL_MSG_LINKSTATE_GET`).
///
/// # Errors
///
/// [`Overlong`] for a name longer than an attribute can hold.
pub fn link_state_of(device: Device<'_>) -> Result<Command, Overlong> {
    asked(LINK_STATE_GET, device)
}

/// The request for `device`'s channels (`ETHTOOL_MSG_CHANNELS_GET`).
///
/// # Errors
///
/// [`Overlong`] for a name longer than an attribute can hold.
pub fn channels_of(device: Device<'_>) -> Result<Command, Overlong> {
    asked(CHANNELS_GET, device)
}

/// The request for `device`'s rings (`ETHTOOL_MSG_RINGS_GET`).
///
/// # Errors
///
/// [`Overlong`] for a name longer than an attribute can hold.
pub fn rings_of(device: Device<'_>) -> Result<Command, Overlong> {
    asked(RINGS_GET, device)
}

#[cfg(test)]
mod tests;
