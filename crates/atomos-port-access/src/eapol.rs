// SPDX-License-Identifier: Apache-2.0

//! EAPOL's protocol data units (IEEE 802.1X), as a port's authenticator
//! hears them from any station on its link and sends them, in the format
//! `wpa_supplicant` sends; not read against IEEE 802.1X-2020's text, whose
//! reading is the program's precondition (decision 0433).
//!
//! A PDU is a header of four octets -- the Protocol Version, the Packet
//! Type and the Packet Body Length -- and the body that length counts. It
//! travels in an Ethernet frame of the PAE's `EtherType`,
//! [`ETHER_TYPE`], addressed to the PAE group address, [`PAE_GROUP`], or to
//! one station; the frame's addresses and type are the
//! socket's, not this module's.
//!
//! Reading is validation: a PDU shorter than its header, or whose body
//! length runs past the octets received, is no PDU; octets after the body
//! are the medium's padding and are ignored; every version is read as the
//! authenticator's own reads it, every octet its version does not define
//! ignored; a packet type the authenticator
//! does not define is kept as its number and never acted on
//! ([`Kind::Other`]).

use std::fmt;

/// The `EtherType` of the Port Access Entity (IEEE 802.1X):
/// every EAPOL frame's.
pub const ETHER_TYPE: u16 = 0x888e;

/// The PAE group address (IEEE 802.1X), which an IEEE 802.1Q
/// bridge does not forward and an unmanaged switch need not filter: where
/// a supplicant sends EAPOL, and where the authenticator asks a station
/// it has no address of yet.
pub const PAE_GROUP: Station = Station([0x01, 0x80, 0xc2, 0x00, 0x00, 0x03]);

/// The octets of a PDU's header: the Protocol Version, the Packet Type and
/// the Packet Body Length.
pub const HEADER: usize = 4;

/// The protocol version this authenticator sends, 3.
pub const VERSION: u8 = 3;

/// A station's address on the link: the source of a frame it sent, the
/// destination of one sent to it alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Station(pub [u8; 6]);

impl Station {
    /// Whether the address is an individual station's: its first octet's
    /// lowest bit, the I/G bit (IEEE Std 802), clear. A frame
    /// from a group address was sent by nobody and is never answered.
    #[must_use]
    pub const fn individual(self) -> bool {
        self.0[0] & 1 == 0
    }
}

impl fmt::Display for Station {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [first, second, third, fourth, fifth, sixth] = self.0;
        write!(
            formatter,
            "{first:02x}:{second:02x}:{third:02x}:{fourth:02x}:{fifth:02x}:{sixth:02x}"
        )
    }
}

/// What a PDU is: its Packet Type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// EAPOL-EAP (0): an EAP packet, its body.
    Eap,
    /// EAPOL-Start (1): a supplicant asks to be authenticated.
    Start,
    /// EAPOL-Logoff (2): a supplicant ends its authentication.
    Logoff,
    /// EAPOL-Key (3): keys a supplicant and an authenticator exchange.
    /// No wired port of atomos derives a key, so it is heard and never
    /// acted on.
    Key,
    /// EAPOL-Encapsulated-ASF-Alert (4).
    EncapsulatedAsfAlert,
    /// EAPOL-MKA (5): the `MACsec` Key Agreement, which is `wpa_supplicant`'s
    /// on the links between atomos's machines (Q-560), never a port's
    /// authenticator's.
    Mka,
    /// EAPOL-Announcement (Generic) (6).
    AnnouncementGeneric,
    /// EAPOL-Announcement (Specific) (7).
    AnnouncementSpecific,
    /// EAPOL-Announcement-Req (8).
    AnnouncementRequest,
    /// A type the standard does not define: heard, kept as its number,
    /// never acted on.
    Other(u8),
}

impl Kind {
    /// The kind of Packet Type `octet`.
    #[must_use]
    pub const fn of(octet: u8) -> Self {
        match octet {
            0 => Self::Eap,
            1 => Self::Start,
            2 => Self::Logoff,
            3 => Self::Key,
            4 => Self::EncapsulatedAsfAlert,
            5 => Self::Mka,
            6 => Self::AnnouncementGeneric,
            7 => Self::AnnouncementSpecific,
            8 => Self::AnnouncementRequest,
            other => Self::Other(other),
        }
    }

    /// Its Packet Type octet.
    #[must_use]
    pub const fn octet(self) -> u8 {
        match self {
            Self::Eap => 0,
            Self::Start => 1,
            Self::Logoff => 2,
            Self::Key => 3,
            Self::EncapsulatedAsfAlert => 4,
            Self::Mka => 5,
            Self::AnnouncementGeneric => 6,
            Self::AnnouncementSpecific => 7,
            Self::AnnouncementRequest => 8,
            Self::Other(octet) => octet,
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eap => formatter.write_str("EAPOL-EAP"),
            Self::Start => formatter.write_str("EAPOL-Start"),
            Self::Logoff => formatter.write_str("EAPOL-Logoff"),
            Self::Key => formatter.write_str("EAPOL-Key"),
            Self::EncapsulatedAsfAlert => formatter.write_str("EAPOL-Encapsulated-ASF-Alert"),
            Self::Mka => formatter.write_str("EAPOL-MKA"),
            Self::AnnouncementGeneric => formatter.write_str("EAPOL-Announcement (Generic)"),
            Self::AnnouncementSpecific => formatter.write_str("EAPOL-Announcement (Specific)"),
            Self::AnnouncementRequest => formatter.write_str("EAPOL-Announcement-Req"),
            Self::Other(octet) => write!(formatter, "the packet type {octet}"),
        }
    }
}

/// A PDU read: its version, its kind and its body, borrowed from the
/// octets received and never longer than its Packet Body Length says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pdu<'a> {
    version: u8,
    kind: Kind,
    body: &'a [u8],
}

impl<'a> Pdu<'a> {
    /// The PDU at the front of `octets`, the payload of one frame after its
    /// `EtherType`; whatever follows its body is the medium's padding.
    ///
    /// # Errors
    ///
    /// [`Error`] where the octets are no PDU: fewer than its header, or a
    /// body length past the octets received.
    pub fn read(octets: &'a [u8]) -> Result<Self, Error> {
        let Some((&[version, kind, high, low], rest)) = octets.split_first_chunk::<HEADER>() else {
            return Err(Error::HeaderCutShort(octets.len()));
        };
        let length = usize::from(u16::from_be_bytes([high, low]));
        let body = rest.get(..length).ok_or(Error::BodyCutShort {
            said: length,
            held: rest.len(),
        })?;
        Ok(Self {
            version,
            kind: Kind::of(kind),
            body,
        })
    }

    /// The protocol version the sender said, which this authenticator reads
    /// as its own whatever it is.
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// What it is.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// Its body: exactly the octets its Packet Body Length counts.
    #[must_use]
    pub const fn body(&self) -> &'a [u8] {
        self.body
    }
}

/// The octets of a PDU of `kind` carrying `body`, in this authenticator's
/// version, [`VERSION`].
///
/// # Errors
///
/// [`Error::BodyTooLong`] where `body` is longer than a Packet Body Length
/// can count.
pub fn write(kind: Kind, body: &[u8]) -> Result<Vec<u8>, Error> {
    let length = u16::try_from(body.len()).map_err(|_| Error::BodyTooLong(body.len()))?;
    let mut octets = Vec::with_capacity(HEADER + body.len());
    octets.push(VERSION);
    octets.push(kind.octet());
    octets.extend_from_slice(&length.to_be_bytes());
    octets.extend_from_slice(body);
    Ok(octets)
}

atomos_error::error! {
    /// Why octets are no EAPOL PDU, or a body cannot be one's.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// Fewer octets than a PDU's header.
        #[error("{0} octets, fewer than an EAPOL header's four")]
        HeaderCutShort(usize),
        /// A Packet Body Length past the octets received.
        #[error("a Packet Body Length of {said} with {held} octets after the header")]
        BodyCutShort {
            /// What the length says.
            said: usize,
            /// What followed the header.
            held: usize,
        },
        /// A body longer than the 65,535 octets a Packet Body Length counts.
        #[error("a body of {0} octets, more than a Packet Body Length counts")]
        BodyTooLong(usize),
    }
}
