// SPDX-License-Identifier: Apache-2.0

//! The LLDP receiver's reader (IEEE 802.1AB-2016, clauses 8 and 9; roadmap
//! M21.6): [`read`], the one reader of a frame a link's engine receives on
//! its packet socket, bound to one card and to [`ETHERTYPE`] -- the fuzz
//! target `read_lldp_frame` feeds it. What it reads is a fact about the
//! neighbour at the link's other end, which crosses to the reconciler.
//!
//! **Anyone on the link writes these bytes.** An LLDPDU is unauthenticated,
//! so every length is held to the frame and every TLV to its own grammar
//! before anything is taken from it. The reader is strict, and one rule
//! holds throughout: a TLV that breaks its grammar refuses the whole frame
//! ([`Error`], naming the TLV and the byte it starts at), as a neighbour is
//! seen whole or not at all -- never with a name silently missing. Where
//! the standard leaves a choice to the receiver, the choice is this:
//!
//! - The frame is the Ethernet frame the socket hands: destination, source,
//!   ethertype, then the LLDPDU (clause 8.1). The destination is one of
//!   LLDP's three group addresses ([`Group`]); the source is one station,
//!   never a group address; a frame carrying a VLAN tag is refused, as the
//!   socket is bound to the untagged ethertype. A frame is at most
//!   [`LONGEST`] bytes: the header and an LLDPDU of the 1500 octets an IEEE
//!   802.3 frame carries, without the frame check sequence the socket does
//!   not hand.
//! - The Chassis ID, Port ID and Time To Live TLVs come first, in that order
//!   (clause 8.2); a second of any of them is refused.
//! - The End Of LLDPDU TLV ends the LLDPDU where it stands; the 2016
//!   edition makes it optional, so the LLDPDU also ends where only zeros
//!   are left. Zeros after the end are the padding of a frame shorter than
//!   Ethernet's shortest, and any other byte there is refused.
//! - The Port Description, System Name, System Description and System
//!   Capabilities TLVs come once at most (clause 8.2.1): a second is
//!   refused rather than one of the two chosen. Management Address TLVs
//!   come as often as the neighbour sends them, every one kept: the
//!   frame's length bounds them to [`MOST_MANAGEMENT_ADDRESSES`].
//! - An organisationally specific TLV (type 127) is held to its grammar --
//!   an organisation's identifier and a subtype -- and counted, not
//!   interpreted; a TLV of a reserved type (9 to 126) is counted as
//!   unrecognised and passed over by its length, as clause 9.2.7.7 asks of
//!   a receiver.
//! - **A text** -- a port's description, a system's name and description --
//!   is shown in the journal and in the desktop's interface. It is kept
//!   only where it is valid UTF-8, as its MIB's `SnmpAdminString` (RFC
//!   3411) requires, and holds no control character and no mark of
//!   bidirectional text: a terminal's escape or a reversed line could make
//!   it say what it does not. Tabs and line ends stay, as a system's
//!   description is often several lines. A text that breaks this refuses
//!   the frame, so that what is shown is the neighbour's own bytes, never a
//!   repaired version of them.
//! - **A Time To Live of 0** is a shutdown LLDPDU (clause 9.2.7.7.1): the
//!   neighbour leaves. [`Heard::Leaving`] carries only its key, so that no
//!   caller takes a leaving neighbour for a present one of no lifetime; a
//!   present one's lifetime is never 0 ([`NonZeroU16`]).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU16;

/// The ethertype of LLDP (clause 7.3).
pub const ETHERTYPE: u16 = 0x88cc;

/// The group address of the nearest bridge (clause 7.1, table 7-1).
pub const NEAREST_BRIDGE: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e];

/// The group address of the nearest bridge that is no two-port MAC relay.
pub const NEAREST_NON_TPMR_BRIDGE: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x03];

/// The group address of the nearest customer bridge.
pub const NEAREST_CUSTOMER_BRIDGE: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x00];

/// The longest LLDPDU read: what an IEEE 802.3 frame carries.
pub const LONGEST_LLDPDU: usize = 1500;

/// The longest frame read: its header and the longest LLDPDU.
pub const LONGEST: usize = HEADER + LONGEST_LLDPDU;

/// The most Management Address TLVs a frame can hold: what is left of the
/// longest LLDPDU after the shortest three mandatory TLVs, in the shortest
/// Management Address TLVs of 11 octets.
pub const MOST_MANAGEMENT_ADDRESSES: usize = (LONGEST_LLDPDU - 12) / 11;

/// The length of an Ethernet frame's header: two addresses and the
/// ethertype.
const HEADER: usize = 14;

/// The longest text, and the longest identifier (clauses 8.5.2 to 8.5.7).
pub const LONGEST_STRING: usize = 255;

/// The longest object identifier of a Management Address TLV (clause
/// 8.5.9.8).
const LONGEST_OBJECT: usize = 128;

/// The ethertypes of a VLAN tag: IEEE 802.1Q's customer and service tags,
/// and the service tag as it was before 802.1ad.
const TAGS: [u16; 3] = [0x8100, 0x88a8, 0x9100];

/// IANA's address family of IPv4 (Address Family Numbers).
const FAMILY_IPV4: u8 = 1;

/// IANA's address family of IPv6.
const FAMILY_IPV6: u8 = 2;

/// IANA's address family of an IEEE 802 MAC address.
const FAMILY_MAC: u8 = 6;

/// The marks of bidirectional text: Unicode's explicit embeddings,
/// overrides and isolates, and the implicit marks (UAX #9, section 2).
const BIDIRECTIONAL: [char; 12] = [
    '\u{061c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}',
    '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
];

atomos_error::error! {
    /// Why a frame was refused. Every place is a byte of the frame, its
    /// header's first counted 0.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A frame shorter than its header, or longer than [`LONGEST`].
        #[error("an LLDP frame is 14 to {LONGEST} bytes, and this one is {0}")]
        Length(usize),
        /// A destination that is none of LLDP's group addresses.
        #[error("an LLDP frame goes to one of LLDP's group addresses, and this one to {}", colons(.0))]
        Destination([u8; 6]),
        /// A source that is a group address.
        #[error("a frame comes from one station, and this one from the group address {}", colons(.0))]
        Source([u8; 6]),
        /// A frame that carries a VLAN tag, of this ethertype.
        #[error("the frame carries a VLAN tag (ethertype {0:#06x})")]
        Tagged(u16),
        /// A frame of another ethertype.
        #[error("an LLDP frame is of ethertype 0x88cc, and this one of {0:#06x}")]
        Ethertype(u16),
        /// A TLV's header of one byte, the frame's last.
        #[error("the TLV's header at byte {at} is cut off by the frame's end")]
        Header {
            /// Where it starts.
            at: usize,
        },
        /// A TLV whose length runs past the frame's end.
        #[error("the {tlv} at byte {at} is {length} octets long, past the frame's end")]
        Truncated {
            /// Its type.
            tlv: Tlv,
            /// Where it starts.
            at: usize,
            /// The length it claims.
            length: usize,
        },
        /// A frame that ends before a mandatory TLV.
        #[error("the frame ends at byte {at}, before its {tlv}")]
        Missing {
            /// The TLV missing.
            tlv: Tlv,
            /// Where it should start.
            at: usize,
        },
        /// A TLV where a mandatory TLV must stand.
        #[error("the {found} at byte {at} stands where the {expected} must")]
        Order {
            /// The TLV that must stand there.
            expected: Tlv,
            /// The TLV that does.
            found: Tlv,
            /// Where it starts.
            at: usize,
        },
        /// A TLV that breaks its grammar.
        #[error("the {tlv} at byte {at} breaks its grammar: {why}")]
        Malformed {
            /// Its type.
            tlv: Tlv,
            /// Where it starts.
            at: usize,
            /// What is wrong with it.
            why: &'static str,
        },
        /// A TLV of a type that comes once, a second time.
        #[error("the {tlv} at byte {at} comes a second time")]
        Twice {
            /// Its type.
            tlv: Tlv,
            /// Where the second starts.
            at: usize,
        },
        /// A byte after the End Of LLDPDU TLV that is no padding.
        #[error("byte {at} follows the End Of LLDPDU TLV and is no padding")]
        Trailing {
            /// Where it is.
            at: usize,
        },
    }
}

/// A TLV's type (clause 8.4, table 8-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tlv {
    /// End Of LLDPDU (0).
    End,
    /// Chassis ID (1).
    ChassisIdentifier,
    /// Port ID (2).
    PortIdentifier,
    /// Time To Live (3).
    TimeToLive,
    /// Port Description (4).
    PortDescription,
    /// System Name (5).
    SystemName,
    /// System Description (6).
    SystemDescription,
    /// System Capabilities (7).
    Capabilities,
    /// Management Address (8).
    ManagementAddress,
    /// A type the standard reserves (9 to 126).
    Reserved(u8),
    /// Organisationally specific (127).
    Organisational,
}

impl Tlv {
    /// The type of the number a TLV's header's seven bits hold.
    const fn of(number: u8) -> Self {
        match number {
            0 => Self::End,
            1 => Self::ChassisIdentifier,
            2 => Self::PortIdentifier,
            3 => Self::TimeToLive,
            4 => Self::PortDescription,
            5 => Self::SystemName,
            6 => Self::SystemDescription,
            7 => Self::Capabilities,
            8 => Self::ManagementAddress,
            127 => Self::Organisational,
            other => Self::Reserved(other),
        }
    }
}

impl fmt::Display for Tlv {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::End => formatter.write_str("End Of LLDPDU TLV"),
            Self::ChassisIdentifier => formatter.write_str("Chassis ID TLV"),
            Self::PortIdentifier => formatter.write_str("Port ID TLV"),
            Self::TimeToLive => formatter.write_str("Time To Live TLV"),
            Self::PortDescription => formatter.write_str("Port Description TLV"),
            Self::SystemName => formatter.write_str("System Name TLV"),
            Self::SystemDescription => formatter.write_str("System Description TLV"),
            Self::Capabilities => formatter.write_str("System Capabilities TLV"),
            Self::ManagementAddress => formatter.write_str("Management Address TLV"),
            Self::Reserved(number) => write!(formatter, "TLV of the reserved type {number}"),
            Self::Organisational => formatter.write_str("organisationally specific TLV"),
        }
    }
}

/// The group address a frame was sent to (clause 7.1): how far it may
/// travel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Group {
    /// The nearest bridge: no bridge relays it.
    NearestBridge,
    /// The nearest bridge that is no two-port MAC relay.
    NearestNonTpmrBridge,
    /// The nearest customer bridge.
    NearestCustomerBridge,
}

impl Group {
    /// The group of `address`, where it is one of LLDP's.
    fn of(address: [u8; 6]) -> Option<Self> {
        match address {
            NEAREST_BRIDGE => Some(Self::NearestBridge),
            NEAREST_NON_TPMR_BRIDGE => Some(Self::NearestNonTpmrBridge),
            NEAREST_CUSTOMER_BRIDGE => Some(Self::NearestCustomerBridge),
            _ => None,
        }
    }
}

/// What a chassis's identifier is (clause 8.5.2.2, table 8-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChassisSubtype {
    /// A chassis component's `entPhysicalAlias` (1).
    ChassisComponent,
    /// An interface's `ifAlias` (2).
    InterfaceAlias,
    /// A port component's `entPhysicalAlias` (3).
    PortComponent,
    /// A MAC address (4).
    MacAddress,
    /// A network address, its IANA family first (5).
    NetworkAddress,
    /// An interface's `ifName` (6).
    InterfaceName,
    /// Assigned locally (7).
    LocallyAssigned,
}

impl ChassisSubtype {
    /// The subtype of `number`; none for a reserved one.
    const fn of(number: u8) -> Option<Self> {
        match number {
            1 => Some(Self::ChassisComponent),
            2 => Some(Self::InterfaceAlias),
            3 => Some(Self::PortComponent),
            4 => Some(Self::MacAddress),
            5 => Some(Self::NetworkAddress),
            6 => Some(Self::InterfaceName),
            7 => Some(Self::LocallyAssigned),
            _ => None,
        }
    }

    /// How its value is shown.
    const fn form(self) -> Form {
        match self {
            Self::MacAddress => Form::Mac,
            Self::NetworkAddress => Form::Network,
            Self::ChassisComponent
            | Self::InterfaceAlias
            | Self::PortComponent
            | Self::InterfaceName
            | Self::LocallyAssigned => Form::Text,
        }
    }
}

/// What a port's identifier is (clause 8.5.3.2, table 8-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PortSubtype {
    /// An interface's `ifAlias` (1).
    InterfaceAlias,
    /// A port component's `entPhysicalAlias` (2).
    PortComponent,
    /// A MAC address (3).
    MacAddress,
    /// A network address, its IANA family first (4).
    NetworkAddress,
    /// An interface's `ifName` (5).
    InterfaceName,
    /// A DHCP relay agent's circuit identifier (RFC 3046) (6).
    AgentCircuitIdentifier,
    /// Assigned locally (7).
    LocallyAssigned,
}

impl PortSubtype {
    /// The subtype of `number`; none for a reserved one.
    const fn of(number: u8) -> Option<Self> {
        match number {
            1 => Some(Self::InterfaceAlias),
            2 => Some(Self::PortComponent),
            3 => Some(Self::MacAddress),
            4 => Some(Self::NetworkAddress),
            5 => Some(Self::InterfaceName),
            6 => Some(Self::AgentCircuitIdentifier),
            7 => Some(Self::LocallyAssigned),
            _ => None,
        }
    }

    /// How its value is shown.
    const fn form(self) -> Form {
        match self {
            Self::MacAddress => Form::Mac,
            Self::NetworkAddress => Form::Network,
            Self::AgentCircuitIdentifier => Form::Bytes,
            Self::InterfaceAlias
            | Self::PortComponent
            | Self::InterfaceName
            | Self::LocallyAssigned => Form::Text,
        }
    }
}

/// How an identifier's value is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    /// Six octets as a MAC address.
    Mac,
    /// An IANA family and an address, as the family writes it.
    Network,
    /// Text, where it is shown as it stands.
    Text,
    /// Bytes.
    Bytes,
}

/// A chassis's identifier (clause 8.5.2). Read, its value is 1 to 255
/// octets, and a network address of IPv4 or IPv6 is of its family's
/// length.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChassisIdentifier {
    /// What it is.
    pub subtype: ChassisSubtype,
    /// Its octets, compared as they stand.
    pub value: Vec<u8>,
}

/// A port's identifier (clause 8.5.3). Read, its value is 1 to 255 octets,
/// and a network address of IPv4 or IPv6 is of its family's length.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortIdentifier {
    /// What it is.
    pub subtype: PortSubtype,
    /// Its octets, compared as they stand.
    pub value: Vec<u8>,
}

impl fmt::Display for ChassisIdentifier {
    /// A MAC address as `aa:bb:cc:dd:ee:ff`, a network address of IPv4 or
    /// IPv6 as its family writes it, a name as its text where it holds no
    /// control character; anything else in hexadecimal.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_identifier(self.subtype.form(), &self.value, formatter)
    }
}

impl fmt::Display for PortIdentifier {
    /// As a chassis's identifier is shown; an agent's circuit identifier in
    /// hexadecimal.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_identifier(self.subtype.form(), &self.value, formatter)
    }
}

/// A neighbour's key, the MSAP identifier (clause 6.5): its chassis and
/// port, which no other neighbour shares.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Msap {
    /// The chassis.
    pub chassis: ChassisIdentifier,
    /// The port.
    pub port: PortIdentifier,
}

impl fmt::Display for Msap {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "port {} of chassis {}", self.port, self.chassis)
    }
}

/// What a system can do and what it does (clause 8.5.8): two masks of the
/// bits of table 8-4, the first the least significant. Read, every
/// capability enabled is one the system has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Capabilities {
    /// What the system can do.
    pub system: u16,
    /// What it does now.
    pub enabled: u16,
}

impl Capabilities {
    /// Another capability.
    pub const OTHER: u16 = 1 << 0;
    /// A repeater.
    pub const REPEATER: u16 = 1 << 1;
    /// A MAC bridge.
    pub const BRIDGE: u16 = 1 << 2;
    /// A WLAN access point.
    pub const ACCESS_POINT: u16 = 1 << 3;
    /// A router.
    pub const ROUTER: u16 = 1 << 4;
    /// A telephone.
    pub const TELEPHONE: u16 = 1 << 5;
    /// A DOCSIS cable device.
    pub const CABLE_DEVICE: u16 = 1 << 6;
    /// A station, and nothing else.
    pub const STATION: u16 = 1 << 7;
    /// A customer VLAN component.
    pub const CUSTOMER_VLAN: u16 = 1 << 8;
    /// A service VLAN component.
    pub const SERVICE_VLAN: u16 = 1 << 9;
    /// A two-port MAC relay.
    pub const TWO_PORT_RELAY: u16 = 1 << 10;
}

/// How a management address names its interface (clause 8.5.9.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Numbering {
    /// Not known (1).
    Unknown,
    /// By its `ifIndex` (2).
    InterfaceIndex,
    /// By the system's port number (3).
    SystemPort,
}

impl Numbering {
    /// The numbering of `number`; none for another.
    const fn of(number: u8) -> Option<Self> {
        match number {
            1 => Some(Self::Unknown),
            2 => Some(Self::InterfaceIndex),
            3 => Some(Self::SystemPort),
            _ => None,
        }
    }
}

/// An address the neighbour is managed at (clause 8.5.9). Read, its
/// address is 1 to 31 octets -- of its family's length for IPv4 and IPv6
/// -- and its object identifier at most 128.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ManagementAddress {
    /// The address's family, by IANA's Address Family Numbers: 1 is IPv4,
    /// 2 IPv6, 6 an IEEE 802 MAC address.
    pub family: u8,
    /// The address.
    pub address: Vec<u8>,
    /// How the interface is numbered.
    pub numbering: Numbering,
    /// The interface's number.
    pub interface: u32,
    /// The object identifier of the hardware component, in BER; empty
    /// where none is sent.
    pub object: Vec<u8>,
}

impl fmt::Display for ManagementAddress {
    /// The address as its family writes it: IPv4 and IPv6 by their own
    /// forms, a MAC address as `aa:bb:cc:dd:ee:ff`; another in
    /// hexadecimal.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.family == FAMILY_MAC {
            return formatter.write_str(&colons(&self.address));
        }
        match ip(self.family, &self.address) {
            Some(address) => write!(formatter, "{address}"),
            None => formatter.write_str(&atomos_hexadecimal::encode(&self.address)),
        }
    }
}

/// A neighbour present, as one LLDPDU told it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbour {
    /// Its key.
    pub msap: Msap,
    /// How many seconds what it said holds (clause 8.5.4).
    pub time_to_live: NonZeroU16,
    /// Its port's description (clause 8.5.5).
    pub port_description: Option<String>,
    /// Its system's name (clause 8.5.6).
    pub system_name: Option<String>,
    /// Its system's description (clause 8.5.7).
    pub system_description: Option<String>,
    /// What it can do and does (clause 8.5.8).
    pub capabilities: Option<Capabilities>,
    /// Where it is managed, in the order sent (clause 8.5.9).
    pub management_addresses: Vec<ManagementAddress>,
    /// How many organisationally specific TLVs it sent (clause 8.6).
    pub organisational: usize,
    /// How many TLVs of reserved types it sent (clause 9.2.7.7).
    pub unrecognised: usize,
}

/// What a frame says of its neighbour.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heard {
    /// The neighbour is there, and says what it is.
    Present(Neighbour),
    /// The neighbour leaves: a shutdown LLDPDU, its Time To Live 0. What
    /// else it held is not kept.
    Leaving(Msap),
}

/// One LLDP frame, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// The group address it was sent to.
    pub destination: Group,
    /// The station that sent it: the neighbour's port.
    pub source: [u8; 6],
    /// What it says.
    pub heard: Heard,
}

/// The frame `frame` is: an Ethernet frame as a packet socket hands it,
/// its LLDPDU read whole.
///
/// # Errors
///
/// [`Error`] for a frame of another length, destination, source or
/// ethertype, and for the first TLV that runs past the frame, breaks its
/// grammar, stands out of order or comes twice where it may come once.
pub fn read(frame: &[u8]) -> Result<Frame, Error> {
    if frame.len() > LONGEST {
        return Err(Error::Length(frame.len()));
    }
    let Some((header, lldpdu)) = frame.split_first_chunk::<HEADER>() else {
        return Err(Error::Length(frame.len()));
    };
    let [d0, d1, d2, d3, d4, d5, s0, s1, s2, s3, s4, s5, t0, t1] = *header;
    let destination = [d0, d1, d2, d3, d4, d5];
    let destination = Group::of(destination).ok_or(Error::Destination(destination))?;
    let source = [s0, s1, s2, s3, s4, s5];
    if s0 & 1 != 0 {
        return Err(Error::Source(source));
    }
    match u16::from_be_bytes([t0, t1]) {
        ETHERTYPE => {}
        tag if TAGS.contains(&tag) => return Err(Error::Tagged(tag)),
        other => return Err(Error::Ethertype(other)),
    }
    Ok(Frame {
        destination,
        source,
        heard: heard(lldpdu)?,
    })
}

/// What `lldpdu` says of its neighbour.
fn heard(lldpdu: &[u8]) -> Result<Heard, Error> {
    let mut tlvs = Tlvs { lldpdu, at: 0 };
    let (at, body) = tlvs.mandatory(Tlv::ChassisIdentifier)?;
    let (subtype, value) = identifier(body, Tlv::ChassisIdentifier, at, ChassisSubtype::of)?;
    if subtype == ChassisSubtype::NetworkAddress {
        network(value, Tlv::ChassisIdentifier, at)?;
    }
    let chassis = ChassisIdentifier {
        subtype,
        value: value.to_vec(),
    };
    let (at, body) = tlvs.mandatory(Tlv::PortIdentifier)?;
    let (subtype, value) = identifier(body, Tlv::PortIdentifier, at, PortSubtype::of)?;
    if subtype == PortSubtype::NetworkAddress {
        network(value, Tlv::PortIdentifier, at)?;
    }
    let port = PortIdentifier {
        subtype,
        value: value.to_vec(),
    };
    let (at, body) = tlvs.mandatory(Tlv::TimeToLive)?;
    let [high, low] = <[u8; 2]>::try_from(body)
        .map_err(|_| malformed(Tlv::TimeToLive, at, "it is not 2 octets"))?;
    let time_to_live = u16::from_be_bytes([high, low]);
    let mut port_description = None;
    let mut system_name = None;
    let mut system_description = None;
    let mut capabilities = None;
    let mut management_addresses = Vec::new();
    let mut organisational = 0;
    let mut unrecognised = 0;
    while let Some(Unread { tlv, at, body }) = tlvs.following()? {
        match tlv {
            Tlv::End => {
                if !body.is_empty() {
                    return Err(malformed(tlv, at, "it holds information"));
                }
                return Err(Error::Trailing {
                    at: tlvs.first_not_padding(),
                });
            }
            Tlv::ChassisIdentifier | Tlv::PortIdentifier | Tlv::TimeToLive => {
                return Err(Error::Twice { tlv, at });
            }
            Tlv::PortDescription => once(&mut port_description, text(body, tlv, at)?, tlv, at)?,
            Tlv::SystemName => once(&mut system_name, text(body, tlv, at)?, tlv, at)?,
            Tlv::SystemDescription => {
                once(&mut system_description, text(body, tlv, at)?, tlv, at)?;
            }
            Tlv::Capabilities => once(&mut capabilities, capabilities_of(body, at)?, tlv, at)?,
            Tlv::ManagementAddress => management_addresses.push(management(body, at)?),
            Tlv::Organisational => {
                if body.len() < 4 {
                    return Err(malformed(
                        tlv,
                        at,
                        "it holds no organisation's identifier and subtype",
                    ));
                }
                organisational += 1;
            }
            Tlv::Reserved(_) => unrecognised += 1,
        }
    }
    let msap = Msap { chassis, port };
    Ok(match NonZeroU16::new(time_to_live) {
        None => Heard::Leaving(msap),
        Some(time_to_live) => Heard::Present(Neighbour {
            msap,
            time_to_live,
            port_description,
            system_name,
            system_description,
            capabilities,
            management_addresses,
            organisational,
            unrecognised,
        }),
    })
}

/// One TLV of an LLDPDU as it stands, its information not yet read by its
/// type's grammar.
struct Unread<'a> {
    /// Its type.
    tlv: Tlv,
    /// Where it starts in the frame.
    at: usize,
    /// Its information.
    body: &'a [u8],
}

/// An LLDPDU's TLVs, in turn.
struct Tlvs<'a> {
    /// The LLDPDU.
    lldpdu: &'a [u8],
    /// Where the next TLV starts in it.
    at: usize,
}

impl<'a> Tlvs<'a> {
    /// What is left.
    fn rest(&self) -> &'a [u8] {
        self.lldpdu.get(self.at..).unwrap_or_default()
    }

    /// The next TLV, or none where only zeros are left: an End Of LLDPDU
    /// TLV and the frame's padding, or the padding alone.
    fn following(&mut self) -> Result<Option<Unread<'a>>, Error> {
        let rest = self.rest();
        let at = HEADER + self.at;
        if rest.iter().all(|&byte| byte == 0) {
            return Ok(None);
        }
        let [first, second, information @ ..] = rest else {
            return Err(Error::Header { at });
        };
        let tlv = Tlv::of(first >> 1);
        let length = (usize::from(first & 1) << 8) | usize::from(*second);
        let body = information
            .get(..length)
            .ok_or(Error::Truncated { tlv, at, length })?;
        self.at += 2 + length;
        Ok(Some(Unread { tlv, at, body }))
    }

    /// The next TLV, which must be of type `expected`: where it starts and
    /// its information.
    fn mandatory(&mut self, expected: Tlv) -> Result<(usize, &'a [u8]), Error> {
        let at = HEADER + self.at;
        match self.following()? {
            None => Err(Error::Missing { tlv: expected, at }),
            Some(Unread { tlv, at, body }) if tlv == expected => Ok((at, body)),
            Some(Unread { tlv, at, .. }) => Err(Error::Order {
                expected,
                found: tlv,
                at,
            }),
        }
    }

    /// Where in the frame the first byte that is not zero is left, past the
    /// last TLV read.
    fn first_not_padding(&self) -> usize {
        let rest = self.rest();
        HEADER + self.at + rest.iter().take_while(|&&byte| byte == 0).count()
    }
}

/// The refusal of the `tlv` at `at` for `why`.
const fn malformed(tlv: Tlv, at: usize, why: &'static str) -> Error {
    Error::Malformed { tlv, at, why }
}

/// `value` put into `slot`, which must be empty.
fn once<T>(slot: &mut Option<T>, value: T, tlv: Tlv, at: usize) -> Result<(), Error> {
    if slot.replace(value).is_some() {
        return Err(Error::Twice { tlv, at });
    }
    Ok(())
}

/// An identifier's subtype, read by `subtype_of`, and its value of 1 to 255
/// octets.
fn identifier<S>(
    body: &[u8],
    tlv: Tlv,
    at: usize,
    subtype_of: fn(u8) -> Option<S>,
) -> Result<(S, &[u8]), Error> {
    let Some((&subtype, value)) = body.split_first() else {
        return Err(malformed(tlv, at, "it holds no subtype"));
    };
    let subtype = subtype_of(subtype).ok_or(Error::Malformed {
        tlv,
        at,
        why: "its subtype is reserved",
    })?;
    if value.is_empty() {
        return Err(malformed(tlv, at, "its identifier is empty"));
    }
    if value.len() > LONGEST_STRING {
        return Err(malformed(
            tlv,
            at,
            "its identifier is longer than 255 octets",
        ));
    }
    Ok((subtype, value))
}

/// Whether `value`, an IANA family and an address, is of the family's
/// length where the family is IPv4 or IPv6.
fn network(value: &[u8], tlv: Tlv, at: usize) -> Result<(), Error> {
    // An identifier is never empty (`identifier`): its first octet is the
    // family.
    value.split_first().map_or(Ok(()), |(&family, address)| {
        family_length(family, address, tlv, at)
    })
}

/// Whether `address` is of the length `family` gives it, for IPv4 and IPv6.
fn family_length(family: u8, address: &[u8], tlv: Tlv, at: usize) -> Result<(), Error> {
    let wanted = match family {
        FAMILY_IPV4 => 4,
        FAMILY_IPV6 => 16,
        _ => return Ok(()),
    };
    if address.len() == wanted {
        Ok(())
    } else {
        Err(malformed(
            tlv,
            at,
            "its address is not of its family's length",
        ))
    }
}

/// The text `body` holds: at most 255 octets of UTF-8 without a control
/// character but a tab and a line's end, and without a mark of
/// bidirectional text.
fn text(body: &[u8], tlv: Tlv, at: usize) -> Result<String, Error> {
    if body.len() > LONGEST_STRING {
        return Err(malformed(tlv, at, "it is longer than 255 octets"));
    }
    let text =
        std::str::from_utf8(body).map_err(|_| malformed(tlv, at, "its text is not UTF-8"))?;
    if !text.chars().all(|character| may_show(character, true)) {
        return Err(malformed(
            tlv,
            at,
            "its text holds a control character or a mark of bidirectional text",
        ));
    }
    Ok(text.to_owned())
}

/// Whether `character` may be shown as it stands: no control character --
/// but a tab and a line's end where `lines` -- and no mark of
/// bidirectional text. What an engine tells is held to it, and the
/// reconciler reads what it is told by it again (`crate::hosting::reply`).
#[must_use]
pub fn may_show(character: char, lines: bool) -> bool {
    if matches!(character, '\t' | '\n' | '\r') {
        return lines;
    }
    !character.is_control() && !BIDIRECTIONAL.contains(&character)
}

/// The System Capabilities TLV's two masks, the enabled within the
/// system's.
fn capabilities_of(body: &[u8], at: usize) -> Result<Capabilities, Error> {
    let [s0, s1, e0, e1] = <[u8; 4]>::try_from(body)
        .map_err(|_| malformed(Tlv::Capabilities, at, "it is not 4 octets"))?;
    let system = u16::from_be_bytes([s0, s1]);
    let enabled = u16::from_be_bytes([e0, e1]);
    if enabled & !system != 0 {
        return Err(malformed(
            Tlv::Capabilities,
            at,
            "it enables a capability the system does not have",
        ));
    }
    Ok(Capabilities { system, enabled })
}

/// The Management Address TLV's fields (clause 8.5.9), each held to its
/// length, which together fill the TLV.
fn management(body: &[u8], at: usize) -> Result<ManagementAddress, Error> {
    let tlv = Tlv::ManagementAddress;
    let unfilled = || malformed(tlv, at, "its fields do not fill its length");
    let (&length, rest) = body.split_first().ok_or_else(unfilled)?;
    if !(2..=32).contains(&length) {
        return Err(malformed(
            tlv,
            at,
            "its address string is not 2 to 32 octets",
        ));
    }
    let (string, rest) = rest
        .split_at_checked(usize::from(length))
        .ok_or_else(unfilled)?;
    let (&family, address) = string.split_first().ok_or_else(unfilled)?;
    family_length(family, address, tlv, at)?;
    let [numbering, i0, i1, i2, i3, object_length, object @ ..] = rest else {
        return Err(unfilled());
    };
    let numbering = Numbering::of(*numbering).ok_or(Error::Malformed {
        tlv,
        at,
        why: "its interface numbering is not 1 to 3",
    })?;
    if usize::from(*object_length) > LONGEST_OBJECT {
        return Err(malformed(
            tlv,
            at,
            "its object identifier is longer than 128 octets",
        ));
    }
    if object.len() != usize::from(*object_length) {
        return Err(unfilled());
    }
    Ok(ManagementAddress {
        family,
        address: address.to_vec(),
        numbering,
        interface: u32::from_be_bytes([*i0, *i1, *i2, *i3]),
        object: object.to_vec(),
    })
}

/// The address `address` of `family`, where it is IPv4 or IPv6 of its
/// length.
fn ip(family: u8, address: &[u8]) -> Option<IpAddr> {
    match family {
        FAMILY_IPV4 => <[u8; 4]>::try_from(address)
            .ok()
            .map(|octets| IpAddr::V4(Ipv4Addr::from(octets))),
        FAMILY_IPV6 => <[u8; 16]>::try_from(address)
            .ok()
            .map(|octets| IpAddr::V6(Ipv6Addr::from(octets))),
        _ => None,
    }
}

/// An identifier's `value` shown in its `form`, or in hexadecimal where it
/// does not fit it.
fn write_identifier(
    form: Form,
    value: &[u8],
    formatter: &mut fmt::Formatter<'_>,
) -> Result<(), fmt::Error> {
    match form {
        Form::Mac => return formatter.write_str(&colons(value)),
        Form::Network => {
            if let Some((&family, address)) = value.split_first()
                && let Some(address) = ip(family, address)
            {
                return write!(formatter, "{address}");
            }
        }
        Form::Text => {
            if let Ok(text) = std::str::from_utf8(value)
                && text.chars().all(|character| may_show(character, false))
            {
                return formatter.write_str(text);
            }
        }
        Form::Bytes => {}
    }
    formatter.write_str(&atomos_hexadecimal::encode(value))
}

/// A MAC address of six octets as `aa:bb:cc:dd:ee:ff`; any other length
/// in hexadecimal.
fn colons(address: &[u8]) -> String {
    match address {
        [first, second, third, fourth, fifth, sixth] => {
            format!("{first:02x}:{second:02x}:{third:02x}:{fourth:02x}:{fifth:02x}:{sixth:02x}")
        }
        other => atomos_hexadecimal::encode(other),
    }
}

#[cfg(test)]
mod tests {
    use super::{Tlv, colons, may_show};

    /// Verifies: REQ-NET-11. Technique: exhaustive. Oracle: specification.
    ///
    /// Every number a TLV's header's seven bits hold names the type of IEEE
    /// 802.1AB-2016's table 8-1: 0 to 8 the basic TLVs, 127 the
    /// organisationally specific, the rest reserved.
    #[test]
    fn every_type_number_names_its_tlv_of_table_8_1() {
        let named: Vec<Tlv> = (0..=8).map(Tlv::of).collect();
        assert_eq!(
            named,
            [
                Tlv::End,
                Tlv::ChassisIdentifier,
                Tlv::PortIdentifier,
                Tlv::TimeToLive,
                Tlv::PortDescription,
                Tlv::SystemName,
                Tlv::SystemDescription,
                Tlv::Capabilities,
                Tlv::ManagementAddress
            ]
        );
        for number in 9..=126 {
            assert_eq!(Tlv::of(number), Tlv::Reserved(number));
        }
        assert_eq!(Tlv::of(127), Tlv::Organisational);
    }

    /// Verifies: REQ-NET-11. Technique: partition. Oracle: specification.
    ///
    /// A character is shown where it is no control character and no mark
    /// of bidirectional text; a tab and a line's end only where lines are
    /// allowed.
    #[test]
    fn a_character_is_shown_where_it_neither_controls_nor_reorders() {
        for character in ['a', ' ', '~', '\u{e9}', '\u{4e2d}'] {
            assert!(may_show(character, false), "{character:?}");
        }
        for character in ['\t', '\n', '\r'] {
            assert!(may_show(character, true), "{character:?}");
            assert!(!may_show(character, false), "{character:?}");
        }
        for character in [
            '\u{0}', '\u{1b}', '\u{7f}', '\u{85}', '\u{9f}', '\u{61c}', '\u{200e}', '\u{202e}',
            '\u{2069}',
        ] {
            assert!(!may_show(character, true), "{character:?}");
        }
    }

    /// Verifies: REQ-NET-11. Technique: boundary. Oracle: specification.
    ///
    /// A MAC address is six pairs of lowercase hexadecimal digits apart by
    /// colons, the lowest and highest octets alike; five or seven octets
    /// are no MAC address, and are hexadecimal.
    #[test]
    fn a_mac_address_is_six_pairs_apart_by_colons() {
        assert_eq!(colons(&[0; 6]), "00:00:00:00:00:00");
        assert_eq!(
            colons(&[0xff, 0x0a, 0x1b, 0xc2, 0x80, 0x01]),
            "ff:0a:1b:c2:80:01"
        );
        assert_eq!(colons(&[0xab; 5]), "ababababab");
        assert_eq!(colons(&[1, 2, 3, 4, 5, 6, 7]), "01020304050607");
    }
}
