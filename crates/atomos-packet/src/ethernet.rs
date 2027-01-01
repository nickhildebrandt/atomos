// SPDX-License-Identifier: Apache-2.0

//! An Ethernet II frame (IEEE 802.3 clause 3.2.6, RFC 894) as a packet
//! socket, a capture or a virtual wire hands it over -- without its frame
//! check sequence: the destination's hardware address, the source's, the
//! type of what it carries and that payload -- and the IEEE 802.1Q tag that
//! may stand between the addresses and the type (IEEE 802.1Q clause 9.6).
//!
//! What a frame shorter than Ethernet's least carries is padded on the
//! wire; the padding stays in the payload, and the header of what it
//! carries says where that ends. A tag is read only where it is asked for
//! ([`untag`]): a reader of one network's frames refuses another VLAN's by
//! seeing the tag's type. A provider bridge's service tag (IEEE 802.1ad,
//! IEEE 802.1Q clause 9.5's S-TAG) has the same form under a type of its
//! own; it is read where a reader asks for either kind ([`untag_any`]), as
//! a reader of whatever crosses a wire does.

/// A hardware address, six bytes (IEEE 802 clause 8).
pub type Address = [u8; 6];

/// Every card on the segment.
pub const BROADCAST: Address = [0xff; 6];

/// The length of the header: two addresses and the type.
pub const HEADER: usize = 14;

/// The length of an IEEE 802.1Q tag: its type and its control information.
pub const TAG: usize = 4;

/// IPv4's type (RFC 894).
pub const IPV4: u16 = 0x0800;

/// ARP's type (RFC 826).
pub const ARP: u16 = 0x0806;

/// The type of an IEEE 802.1Q customer tag, `ETH_P_8021Q`.
pub const VLAN: u16 = 0x8100;

/// The type of an IEEE 802.1ad service tag, a provider bridge's outer tag,
/// `ETH_P_8021AD`.
pub const SERVICE_VLAN: u16 = 0x88a8;

/// IPv6's type (RFC 2464).
pub const IPV6: u16 = 0x86dd;

/// The type of PPPoE's discovery stage (RFC 2516 section 4),
/// `ETH_P_PPP_DISC`.
pub const PPPOE_DISCOVERY: u16 = 0x8863;

/// The type of PPPoE's session stage (RFC 2516 section 4), `ETH_P_PPP_SES`.
pub const PPPOE_SESSION: u16 = 0x8864;

/// A frame as read: its addresses and type, and the payload after them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// Where it is sent.
    pub destination: Address,
    /// Who sent it.
    pub source: Address,
    /// The type of what it carries (IEEE 802.3 clause 3.2.6) -- [`VLAN`]
    /// for a tagged frame read as it is.
    pub ethertype: u16,
    /// What it carries, padding included.
    pub payload: &'a [u8],
}

/// An IEEE 802.1Q tag's control information (clause 9.6): the priority
/// (PCP), whether the frame may be dropped first (DEI), and the VLAN (VID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tag {
    /// The priority, three bits.
    pub priority: u8,
    /// Whether the frame is eligible to be dropped first.
    pub drop_eligible: bool,
    /// The VLAN's identifier, twelve bits.
    pub vlan: u16,
}

impl Tag {
    /// The tag of `vlan`, of priority nought and not eligible to be dropped
    /// first: what a port of a VLAN sends.
    #[must_use]
    pub fn of(vlan: u16) -> Self {
        Self {
            priority: 0,
            drop_eligible: false,
            vlan,
        }
    }

    /// The tag its control information's word says.
    #[must_use]
    #[inline]
    pub fn read(word: u16) -> Self {
        let [high, _] = word.to_be_bytes();
        Self {
            priority: high >> 5,
            drop_eligible: word & 0x1000 != 0,
            vlan: word & 0x0fff,
        }
    }

    /// Its control information's word: each field cut to its bits.
    #[must_use]
    pub fn word(self) -> u16 {
        let Self {
            priority,
            drop_eligible,
            vlan,
        } = self;
        (u16::from(priority & 0x07) << 13) | (u16::from(drop_eligible) << 12) | (vlan & 0x0fff)
    }
}

atomos_error::error! {
    /// A frame that cannot be read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// Shorter than the header.
        #[error("an Ethernet frame of {length} bytes is shorter than its header of 14")]
        Short {
            /// How long it was.
            length: usize,
        },
        /// A tagged frame shorter than its tag.
        #[error("a tagged Ethernet frame's payload of {length} bytes is shorter than its tag of 4")]
        ShortTag {
            /// How long the payload after the addresses and the tag's type was.
            length: usize,
        },
    }
}

/// The frame `frame` is, its type as the wire has it.
///
/// # Errors
///
/// [`Error::Short`] for fewer bytes than the header has.
#[inline]
pub fn read(frame: &[u8]) -> Result<Frame<'_>, Error> {
    let short = || Error::Short {
        length: frame.len(),
    };
    let (header, payload) = frame.split_at_checked(HEADER).ok_or_else(short)?;
    let (destination, rest) = header.split_first_chunk::<6>().ok_or_else(short)?;
    let (source, rest) = rest.split_first_chunk::<6>().ok_or_else(short)?;
    let ethertype = rest.first_chunk::<2>().ok_or_else(short)?;
    Ok(Frame {
        destination: *destination,
        source: *source,
        ethertype: u16::from_be_bytes(*ethertype),
        payload,
    })
}

/// `frame` read behind its IEEE 802.1Q tag, where it carries one: the tag,
/// and the frame with the type and payload after it; any other frame as it
/// is, with no tag. One tag is read: a frame tagged twice is the outer
/// tag's, carrying the inner one.
///
/// # Errors
///
/// [`Error::ShortTag`] for a tagged frame cut before its tag ends.
#[inline]
pub fn untag(frame: Frame<'_>) -> Result<(Option<Tag>, Frame<'_>), Error> {
    behind(frame, frame.ethertype == VLAN)
}

/// `frame` read behind its outer tag where it carries one of either kind
/// -- an IEEE 802.1Q customer tag ([`VLAN`]) or an IEEE 802.1ad service
/// tag ([`SERVICE_VLAN`]) --, as [`untag`] reads a customer tag: what a
/// reader of every frame on a wire reads a stack of tags with, one at a
/// time.
///
/// # Errors
///
/// [`Error::ShortTag`] for a tagged frame cut before its tag ends.
#[inline]
pub fn untag_any(frame: Frame<'_>) -> Result<(Option<Tag>, Frame<'_>), Error> {
    behind(frame, matches!(frame.ethertype, VLAN | SERVICE_VLAN))
}

/// `frame` read behind its tag where `tagged`, as itself otherwise.
#[inline]
fn behind(frame: Frame<'_>, tagged: bool) -> Result<(Option<Tag>, Frame<'_>), Error> {
    if !tagged {
        return Ok((None, frame));
    }
    let (tag, payload) = frame
        .payload
        .split_first_chunk::<TAG>()
        .ok_or(Error::ShortTag {
            length: frame.payload.len(),
        })?;
    let [first, second, third, fourth] = *tag;
    Ok((
        Some(Tag::read(u16::from_be_bytes([first, second]))),
        Frame {
            ethertype: u16::from_be_bytes([third, fourth]),
            payload,
            ..frame
        },
    ))
}

/// A frame from `source` to `destination` that carries `payload` of
/// `ethertype`.
#[must_use]
pub fn write(destination: Address, source: Address, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(HEADER + payload.len());
    frame.extend(destination);
    frame.extend(source);
    frame.extend(ethertype.to_be_bytes());
    frame.extend(payload);
    frame
}

/// A frame from `source` to `destination`, tagged with `tag`, that carries
/// `payload` of `ethertype`.
#[must_use]
pub fn write_tagged(
    destination: Address,
    source: Address,
    tag: Tag,
    ethertype: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut inner = Vec::with_capacity(TAG + payload.len());
    inner.extend(tag.word().to_be_bytes());
    inner.extend(ethertype.to_be_bytes());
    inner.extend(payload);
    write(destination, source, VLAN, &inner)
}

/// Whether `address` is one card's own: not the broadcast address, nor a
/// group's -- its first byte's lowest bit (IEEE 802 clause 8.2).
#[must_use]
pub fn individual(address: Address) -> bool {
    address[0] & 1 == 0
}

/// `address` as people write one: six pairs of lower-case hexadecimal
/// digits, joined by colons.
#[must_use]
pub fn colons(address: Address) -> String {
    let [first, second, third, fourth, fifth, sixth] = address;
    format!("{first:02x}:{second:02x}:{third:02x}:{fourth:02x}:{fifth:02x}:{sixth:02x}")
}
