// SPDX-License-Identifier: Apache-2.0

//! The subset of nl80211 (`linux/nl80211.h`) atomos reads of a radio: the
//! wiphy -- the interface types it can be, the combinations of them it
//! runs at once (an access point beside a station, which a laptop's
//! hotspot would ask of it; no access point is in 1.0, decision 0433), the
//! extended features that say which protections
//! it gives, and whether the station's management (SME) is the host's --,
//! its interfaces, the regulatory domain read and the request that sets
//! it, and the kernel's announcements of them. Nothing of the 802.11 state
//! machines: those are `wpa_supplicant`'s (decision 0243), and hostapd's in
//! the test world alone (decision 0433).
//!
//! A wiphy is dumped in parts (`NL80211_ATTR_SPLIT_WIPHY_DUMP`), each
//! message one part of one wiphy, which [`merged`] makes whole: the kernel
//! says the extended features and the interface combinations only so.

use std::collections::{BTreeMap, BTreeSet};

use crate::attributes::{self, Attribute, Malformed, Overlong};
use crate::generic::{Command, Family, Reader};

/// The family's group of configuration announcements: wiphys and
/// interfaces made, changed and gone (`NL80211_MULTICAST_GROUP_CONFIG`).
pub const CONFIG: &str = "config";

/// The family's group of the regulatory domain's changes
/// (`NL80211_MULTICAST_GROUP_REG`).
pub const REGULATORY: &str = "regulatory";

/// `NL80211_CMD_*` atomos asks and reads.
const GET_WIPHY: u8 = 1;
const NEW_WIPHY: u8 = 3;
const DELETED_WIPHY: u8 = 4;
const GET_INTERFACE: u8 = 5;
const SET_INTERFACE: u8 = 6;
const NEW_INTERFACE: u8 = 7;
const DELETED_INTERFACE: u8 = 8;
const REQUEST_SET_REGULATORY: u8 = 27;
const GET_REGULATORY: u8 = 31;
const REGULATORY_CHANGE: u8 = 36;
const WIPHY_REGULATORY_CHANGE: u8 = 113;

/// `NL80211_CMD_AUTHENTICATE`: a wiphy that takes it leaves the station's
/// management to the host (`wpa_supplicant`'s SME); one that takes
/// `NL80211_CMD_CONNECT` alone does it in its driver or firmware.
const AUTHENTICATE: u32 = 37;

/// `NL80211_ATTR_*` atomos reads and writes.
const WIPHY: u16 = 1;
const WIPHY_NAME: u16 = 2;
const INTERFACE_INDEX: u16 = 3;
const INTERFACE_NAME: u16 = 4;
const INTERFACE_TYPE: u16 = 5;
const SUPPORTED_INTERFACE_TYPES: u16 = 32;
const REGULATORY_COUNTRY: u16 = 33;
const REGULATORY_RULES: u16 = 34;
const REGULATORY_INITIATOR: u16 = 48;
const REGULATORY_TYPE: u16 = 49;
const SUPPORTED_COMMANDS: u16 = 50;
const INTERFACE_COMBINATIONS: u16 = 120;
const SOFTWARE_INTERFACE_TYPES: u16 = 121;
const DFS_REGION: u16 = 146;
const WIRELESS_DEVICE: u16 = 153;
const SPLIT_WIPHY_DUMP: u16 = 174;
const SELF_MANAGED_REGULATORY: u16 = 216;
const EXTENDED_FEATURES: u16 = 217;

/// `NL80211_IFACE_COMB_*` and `NL80211_IFACE_LIMIT_*`.
const COMBINATION_LIMITS: u16 = 1;
const COMBINATION_MOST: u16 = 2;
const COMBINATION_BEACONS_MATCH: u16 = 3;
const COMBINATION_CHANNELS: u16 = 4;
const LIMIT_MOST: u16 = 1;
const LIMIT_TYPES: u16 = 2;

/// `NL80211_ATTR_REG_RULE_FLAGS`, `NL80211_ATTR_FREQ_RANGE_*`,
/// `NL80211_ATTR_POWER_RULE_*` and `NL80211_ATTR_DFS_CAC_TIME`.
const RULE_FLAGS: u16 = 1;
const RULE_START: u16 = 2;
const RULE_END: u16 = 3;
const RULE_BANDWIDTH: u16 = 4;
const RULE_ANTENNA_GAIN: u16 = 5;
const RULE_EIRP: u16 = 6;
const RULE_CAC: u16 = 7;

/// An interface type (`enum nl80211_iftype`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InterfaceType {
    /// An independent network's member (`NL80211_IFTYPE_ADHOC`).
    Adhoc,
    /// A station, which joins an access point (`NL80211_IFTYPE_STATION`).
    Station,
    /// An access point (`NL80211_IFTYPE_AP`).
    AccessPoint,
    /// An access point's VLAN (`NL80211_IFTYPE_AP_VLAN`).
    AccessPointVlan,
    /// A wireless distribution system's link (`NL80211_IFTYPE_WDS`).
    Distribution,
    /// A monitor, which hears every frame (`NL80211_IFTYPE_MONITOR`).
    Monitor,
    /// A mesh's point (`NL80211_IFTYPE_MESH_POINT`).
    MeshPoint,
    /// A Wi-Fi Direct client (`NL80211_IFTYPE_P2P_CLIENT`).
    DirectClient,
    /// A Wi-Fi Direct group's owner (`NL80211_IFTYPE_P2P_GO`).
    DirectOwner,
    /// A Wi-Fi Direct device, which has no netdev (`NL80211_IFTYPE_P2P_DEVICE`).
    DirectDevice,
    /// Outside the context of a basic service set (`NL80211_IFTYPE_OCB`).
    OutsideContext,
    /// A neighbour awareness network's member (`NL80211_IFTYPE_NAN`).
    NeighbourAwareness,
    /// A type this reader has no word for, by its number.
    Other(u16),
}

impl InterfaceType {
    /// The type of the kernel's number.
    #[must_use]
    pub fn of(number: u16) -> Self {
        match number {
            1 => Self::Adhoc,
            2 => Self::Station,
            3 => Self::AccessPoint,
            4 => Self::AccessPointVlan,
            5 => Self::Distribution,
            6 => Self::Monitor,
            7 => Self::MeshPoint,
            8 => Self::DirectClient,
            9 => Self::DirectOwner,
            10 => Self::DirectDevice,
            11 => Self::OutsideContext,
            12 => Self::NeighbourAwareness,
            other => Self::Other(other),
        }
    }
}

/// A set of interface types, said as nested flags: each attribute's type
/// the interface type's number.
fn types(bytes: &[u8]) -> Result<BTreeSet<InterfaceType>, Malformed> {
    Ok(attributes::read(bytes)?
        .iter()
        .map(|flag| InterfaceType::of(flag.kind))
        .collect())
}

/// One limit of an interface combination: at most this many interfaces of
/// these types at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limit {
    /// How many at most.
    pub most: u32,
    /// Of which types.
    pub types: BTreeSet<InterfaceType>,
}

/// An interface combination: interfaces a wiphy runs at once
/// (`struct ieee80211_iface_combination`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Combination {
    /// Its limits, each type in one at most.
    pub limits: Vec<Limit>,
    /// How many interfaces in all at most.
    pub most: u32,
    /// On how many channels at once.
    pub channels: u32,
    /// Whether every beaconing interface keeps one beacon interval.
    pub beacons_match: bool,
}

impl Combination {
    /// Whether the combination runs one interface of each of `wanted` at
    /// once: each given a limit of its own type with room, no more than
    /// its most in all (a matching of interfaces to limits, tried
    /// exhaustively: a combination has a handful of limits).
    #[must_use]
    pub fn runs(&self, wanted: &[InterfaceType]) -> bool {
        fn place(wanted: &[InterfaceType], room: &mut [u32], limits: &[Limit]) -> bool {
            let Some((first, rest)) = wanted.split_first() else {
                return true;
            };
            for (index, limit) in limits.iter().enumerate() {
                if limit.types.contains(first) && room[index] > 0 {
                    room[index] -= 1;
                    let placed = place(rest, room, limits);
                    room[index] += 1;
                    if placed {
                        return true;
                    }
                }
            }
            false
        }
        let count = u32::try_from(wanted.len()).unwrap_or(u32::MAX);
        let mut room: Vec<u32> = self.limits.iter().map(|limit| limit.most).collect();
        count <= self.most && place(wanted, &mut room, &self.limits)
    }
}

/// A feature of the extended set (`enum nl80211_ext_feature_index`) atomos
/// asks of a wiphy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtendedFeature {
    /// It protects an access point's beacons (`BEACON_PROTECTION`).
    BeaconProtection,
    /// It checks the beacons a station hears (`BEACON_PROTECTION_CLIENT`).
    BeaconProtectionClient,
    /// It validates the operating channel itself
    /// (`OPERATING_CHANNEL_VALIDATION`).
    OperatingChannelValidation,
}

impl ExtendedFeature {
    /// Its bit.
    const fn bit(self) -> usize {
        match self {
            Self::BeaconProtection => 41,
            Self::BeaconProtectionClient => 46,
            Self::OperatingChannelValidation => 49,
        }
    }
}

/// A wiphy: a radio, as the kernel says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wiphy {
    /// Its index.
    pub index: u32,
    /// Its name (`phy0`).
    pub name: String,
    /// The interface types it can be.
    pub interface_types: BTreeSet<InterfaceType>,
    /// The types it can be beside any other, in no combination's count.
    pub software_interface_types: BTreeSet<InterfaceType>,
    /// The combinations it runs.
    pub combinations: Vec<Combination>,
    /// The commands it takes.
    pub commands: BTreeSet<u32>,
    /// Its extended features, the kernel's bitmap.
    pub extended_features: Vec<u8>,
    /// Whether its driver keeps its own regulatory domain.
    pub self_managed_regulatory: bool,
}

impl Wiphy {
    /// Whether it has the extended feature.
    #[must_use]
    pub fn has(&self, feature: ExtendedFeature) -> bool {
        let bit = feature.bit();
        self.extended_features
            .get(bit / 8)
            .is_some_and(|byte| byte & (1 << (bit % 8)) != 0)
    }

    /// Whether the station's management is the host's -- `wpa_supplicant`'s
    /// SME, which validates the operating channel itself -- rather than
    /// the driver's: the wiphy takes `NL80211_CMD_AUTHENTICATE`, as
    /// `wpa_supplicant` judges it (`driver_nl80211_capa.c`).
    #[must_use]
    pub fn host_sme(&self) -> bool {
        self.commands.contains(&AUTHENTICATE)
    }

    /// Whether it runs an access point beside a station: as an interface
    /// type of its own beside any other, or in one combination.
    #[must_use]
    pub fn access_point_beside_station(&self) -> bool {
        let pair = [InterfaceType::Station, InterfaceType::AccessPoint];
        self.interface_types.contains(&InterfaceType::Station)
            && self.interface_types.contains(&InterfaceType::AccessPoint)
            && (self
                .combinations
                .iter()
                .any(|combination| combination.runs(&pair))
                || pair
                    .iter()
                    .any(|wanted| self.software_interface_types.contains(wanted)))
    }

    /// The part `other` of the same wiphy taken in.
    fn merge(&mut self, other: Self) {
        self.interface_types.extend(other.interface_types);
        self.software_interface_types
            .extend(other.software_interface_types);
        self.combinations.extend(other.combinations);
        self.commands.extend(other.commands);
        let longest = self
            .extended_features
            .len()
            .max(other.extended_features.len());
        self.extended_features.resize(longest, 0);
        for (mine, theirs) in self
            .extended_features
            .iter_mut()
            .zip(other.extended_features)
        {
            *mine |= theirs;
        }
        self.self_managed_regulatory |= other.self_managed_regulatory;
    }
}

/// The wiphys of a split dump, each made whole of its parts, by index.
pub fn merged(parts: impl IntoIterator<Item = Wiphy>) -> Vec<Wiphy> {
    let mut whole: BTreeMap<u32, Wiphy> = BTreeMap::new();
    for part in parts {
        match whole.get_mut(&part.index) {
            Some(known) => known.merge(part),
            None => {
                whole.insert(part.index, part);
            }
        }
    }
    whole.into_values().collect()
}

/// An interface of a wiphy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    /// The wiphy it is of.
    pub wiphy: u32,
    /// Its wireless device's number, which the kernel says of every one.
    pub device: u64,
    /// Its netdev's index and name, where it has one (a Wi-Fi Direct
    /// device has none).
    pub netdev: Option<(u32, String)>,
    /// Its type, where said.
    pub kind: Option<InterfaceType>,
}

/// A country's code, ISO 3166-1 alpha-2, or the world's (`00`), as the
/// regulatory domain is set by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Country([u8; 2]);

impl Country {
    /// The world's regulatory domain.
    pub const WORLD: Self = Self(*b"00");

    /// The country of `code`: two capital letters, or `00`.
    #[must_use]
    pub fn new(code: &str) -> Option<Self> {
        let [first, second] = code.as_bytes().try_into().ok()?;
        let letters = first.is_ascii_uppercase() && second.is_ascii_uppercase();
        (letters || code == "00").then_some(Self([first, second]))
    }

    /// Its code.
    #[must_use]
    pub fn code(&self) -> &str {
        // Two ASCII bytes, by every constructor.
        std::str::from_utf8(&self.0).unwrap_or("00")
    }
}

/// Which body's rules a regulatory domain's radar detection follows
/// (`enum nl80211_dfs_regions`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DfsRegion {
    /// None set.
    Unset,
    /// The FCC's.
    Fcc,
    /// ETSI's.
    Etsi,
    /// Japan's.
    Japan,
}

/// A rule of a regulatory domain: a range of frequencies and what may be
/// sent in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    /// `NL80211_RRF_*`.
    pub flags: u32,
    /// Where the range starts, in kHz.
    pub start: u32,
    /// Where it ends, in kHz.
    pub end: u32,
    /// The widest channel, in kHz.
    pub bandwidth: u32,
    /// The most antenna gain, in mBi.
    pub antenna_gain: u32,
    /// The most power radiated, in mBm.
    pub eirp: u32,
    /// How long a channel is listened to for radar first, in ms, where
    /// said.
    pub cac: Option<u32>,
}

/// A regulatory domain, as the kernel says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Regulatory {
    /// Its country, as the kernel says it: two letters, `00` for the
    /// world's, or the kernel's words for an intersection (`98`) or none
    /// (`99`).
    pub country: String,
    /// The wiphy it is of, where the driver keeps its own; none for the
    /// kernel's.
    pub wiphy: Option<u32>,
    /// Its radar detection's region, where said.
    pub dfs: Option<DfsRegion>,
    /// Its rules.
    pub rules: Vec<Rule>,
}

/// A change of a regulatory domain, as announced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegulatoryChange {
    /// Who asked it (`enum nl80211_reg_initiator`).
    pub initiator: u8,
    /// Of which kind (`enum nl80211_reg_type`).
    pub kind: u8,
    /// The country, where it is one.
    pub country: Option<String>,
    /// The wiphy, where the change is one wiphy's.
    pub wiphy: Option<u32>,
}

/// nl80211's messages, as atomos reads them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Nl80211 {
    /// A wiphy, or a part of one (`NL80211_CMD_NEW_WIPHY`).
    Wiphy(Wiphy),
    /// A wiphy gone (`NL80211_CMD_DEL_WIPHY`), by its index.
    WiphyGone(u32),
    /// An interface (`NL80211_CMD_NEW_INTERFACE`).
    Interface(Interface),
    /// An interface changed (`NL80211_CMD_SET_INTERFACE`).
    InterfaceChanged(Interface),
    /// An interface gone (`NL80211_CMD_DEL_INTERFACE`).
    InterfaceGone(Interface),
    /// A regulatory domain (`NL80211_CMD_GET_REG`).
    Regulatory(Regulatory),
    /// A regulatory domain changed (`NL80211_CMD_REG_CHANGE`,
    /// `NL80211_CMD_WIPHY_REG_CHANGE`).
    RegulatoryChanged(RegulatoryChange),
}

impl Family for Nl80211 {
    const NAME: &'static str = "nl80211";
    const VERSION: u8 = 1;

    fn reader(command: u8) -> Option<Reader<Self>> {
        let reader: Reader<Self> = match command {
            NEW_WIPHY => |bytes| read_as(bytes, wiphy).map(Self::Wiphy),
            DELETED_WIPHY => {
                |bytes| read_as(bytes, |said| number(said, WIPHY)).map(Self::WiphyGone)
            }
            NEW_INTERFACE => |bytes| read_as(bytes, interface).map(Self::Interface),
            SET_INTERFACE => |bytes| read_as(bytes, interface).map(Self::InterfaceChanged),
            DELETED_INTERFACE => |bytes| read_as(bytes, interface).map(Self::InterfaceGone),
            GET_REGULATORY => |bytes| read_as(bytes, regulatory).map(Self::Regulatory),
            REGULATORY_CHANGE | WIPHY_REGULATORY_CHANGE => {
                |bytes| read_as(bytes, regulatory_change).map(Self::RegulatoryChanged)
            }
            _ => return None,
        };
        Some(reader)
    }
}

/// What `read` reads of a message's attributes, `bytes`.
fn read_as<T>(
    bytes: &[u8],
    read: fn(&[Attribute<'_>]) -> Result<T, Malformed>,
) -> Result<T, Malformed> {
    read(&attributes::read(bytes)?)
}

/// The attribute of `kind` of `said`, where there is one: the last, as
/// `nla_parse` keeps it.
fn find<'a>(said: &'a [Attribute<'a>], kind: u16) -> Option<&'a Attribute<'a>> {
    said.iter().rev().find(|attribute| attribute.kind == kind)
}

/// The 32-bit number of the attribute of `kind`, which has to be there.
fn number(said: &[Attribute<'_>], kind: u16) -> Result<u32, Malformed> {
    find(said, kind).ok_or(Malformed)?.u32()
}

fn wiphy(said: &[Attribute<'_>]) -> Result<Wiphy, Malformed> {
    let mut wiphy = Wiphy {
        index: number(said, WIPHY)?,
        name: find(said, WIPHY_NAME).ok_or(Malformed)?.string()?,
        interface_types: BTreeSet::new(),
        software_interface_types: BTreeSet::new(),
        combinations: Vec::new(),
        commands: BTreeSet::new(),
        extended_features: Vec::new(),
        self_managed_regulatory: false,
    };
    for attribute in said {
        match attribute.kind {
            SUPPORTED_INTERFACE_TYPES => wiphy.interface_types = types(attribute.value)?,
            SOFTWARE_INTERFACE_TYPES => wiphy.software_interface_types = types(attribute.value)?,
            INTERFACE_COMBINATIONS => {
                for combination in attributes::read(attribute.value)? {
                    wiphy
                        .combinations
                        .push(self::combination(combination.value)?);
                }
            }
            SUPPORTED_COMMANDS => {
                for command in attributes::read(attribute.value)? {
                    wiphy.commands.insert(command.u32()?);
                }
            }
            EXTENDED_FEATURES => wiphy.extended_features = attribute.value.to_vec(),
            SELF_MANAGED_REGULATORY => wiphy.self_managed_regulatory = true,
            _ => {}
        }
    }
    Ok(wiphy)
}

fn combination(bytes: &[u8]) -> Result<Combination, Malformed> {
    let said = attributes::read(bytes)?;
    let mut limits = Vec::new();
    if let Some(listed) = find(&said, COMBINATION_LIMITS) {
        for limit in attributes::read(listed.value)? {
            let fields = attributes::read(limit.value)?;
            limits.push(Limit {
                most: number(&fields, LIMIT_MOST)?,
                types: types(find(&fields, LIMIT_TYPES).ok_or(Malformed)?.value)?,
            });
        }
    }
    Ok(Combination {
        limits,
        most: number(&said, COMBINATION_MOST)?,
        channels: number(&said, COMBINATION_CHANNELS)?,
        beacons_match: find(&said, COMBINATION_BEACONS_MATCH).is_some(),
    })
}

fn interface(said: &[Attribute<'_>]) -> Result<Interface, Malformed> {
    let device = find(said, WIRELESS_DEVICE).ok_or(Malformed)?.value;
    let netdev = match (find(said, INTERFACE_INDEX), find(said, INTERFACE_NAME)) {
        (Some(index), Some(name)) => Some((index.u32()?, name.string()?)),
        (None, None) => None,
        _ => return Err(Malformed),
    };
    Ok(Interface {
        wiphy: number(said, WIPHY)?,
        device: u64::from_ne_bytes(device.try_into().map_err(|_| Malformed)?),
        netdev,
        // A type is a number of `enum nl80211_iftype`, which no 32-bit
        // number past 16 bits is.
        kind: find(said, INTERFACE_TYPE)
            .map(|kind| u16::try_from(kind.u32()?).map_err(|_| Malformed))
            .transpose()?
            .map(InterfaceType::of),
    })
}

fn regulatory(said: &[Attribute<'_>]) -> Result<Regulatory, Malformed> {
    let mut rules = Vec::new();
    if let Some(listed) = find(said, REGULATORY_RULES) {
        for rule in attributes::read(listed.value)? {
            let fields = attributes::read(rule.value)?;
            rules.push(Rule {
                flags: number(&fields, RULE_FLAGS)?,
                start: number(&fields, RULE_START)?,
                end: number(&fields, RULE_END)?,
                bandwidth: number(&fields, RULE_BANDWIDTH)?,
                antenna_gain: number(&fields, RULE_ANTENNA_GAIN)?,
                eirp: number(&fields, RULE_EIRP)?,
                cac: find(&fields, RULE_CAC).map(Attribute::u32).transpose()?,
            });
        }
    }
    Ok(Regulatory {
        country: find(said, REGULATORY_COUNTRY).ok_or(Malformed)?.string()?,
        wiphy: find(said, WIPHY).map(Attribute::u32).transpose()?,
        dfs: find(said, DFS_REGION)
            .map(|region| {
                Ok(match region.u8()? {
                    0 => DfsRegion::Unset,
                    1 => DfsRegion::Fcc,
                    2 => DfsRegion::Etsi,
                    3 => DfsRegion::Japan,
                    _ => return Err(Malformed),
                })
            })
            .transpose()?,
        rules,
    })
}

fn regulatory_change(said: &[Attribute<'_>]) -> Result<RegulatoryChange, Malformed> {
    Ok(RegulatoryChange {
        initiator: find(said, REGULATORY_INITIATOR).ok_or(Malformed)?.u8()?,
        kind: find(said, REGULATORY_TYPE).ok_or(Malformed)?.u8()?,
        country: find(said, REGULATORY_COUNTRY)
            .map(Attribute::string)
            .transpose()?,
        wiphy: find(said, WIPHY).map(Attribute::u32).transpose()?,
    })
}

/// The request for every wiphy, in parts (`NL80211_CMD_GET_WIPHY`, asked
/// as a dump with `NL80211_ATTR_SPLIT_WIPHY_DUMP`): the parts of each made
/// whole by [`merged`].
///
/// # Errors
///
/// Never for what it writes; [`Overlong`] is the writer's.
pub fn wiphys() -> Result<Command, Overlong> {
    Command::of::<Nl80211>(GET_WIPHY, |writer| {
        writer.flag(SPLIT_WIPHY_DUMP);
    })
}

/// The request for every interface (`NL80211_CMD_GET_INTERFACE`, asked as
/// a dump).
///
/// # Errors
///
/// Never for what it writes; [`Overlong`] is the writer's.
pub fn interfaces() -> Result<Command, Overlong> {
    Command::of::<Nl80211>(GET_INTERFACE, |_| {})
}

/// The request for the kernel's regulatory domain (`NL80211_CMD_GET_REG`).
///
/// # Errors
///
/// Never for what it writes; [`Overlong`] is the writer's.
pub fn regulatory_domain() -> Result<Command, Overlong> {
    Command::of::<Nl80211>(GET_REGULATORY, |_| {})
}

/// The request that sets the regulatory domain to `country`'s
/// (`NL80211_CMD_REQ_SET_REG`): the kernel asks its regulatory database
/// and announces the change to [`REGULATORY`]. Only a process with
/// `CAP_NET_ADMIN` over the first user namespace may ask it.
///
/// # Errors
///
/// Never for what it writes; [`Overlong`] is the writer's.
pub fn set_regulatory_domain(country: Country) -> Result<Command, Overlong> {
    Command::of::<Nl80211>(REQUEST_SET_REGULATORY, |writer| {
        writer.string(REGULATORY_COUNTRY, country.code());
    })
}

#[cfg(test)]
mod tests;
