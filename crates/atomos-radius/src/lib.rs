// SPDX-License-Identifier: Apache-2.0

//! RADIUS as atomos speaks it, read and written once (decision 0390): inside
//! TLS 1.3 alone, with RADIUS/1.1 agreed (RFC 9765), and in no other form.
//!
//! - [`packet`]: a packet -- its [`packet::Code`], its [`packet::Token`] and
//!   its attributes -- in RADIUS/1.1's header (RFC 9765 section 4.1), read
//!   from the bytes of one packet and written; an answer to a request with
//!   its token and its Proxy-State (RFC 2865 section 5.33); EAP carried in
//!   EAP-Message attributes (RFC 3579 section 3.1).
//! - [`attribute`]: RFC 2865's attributes, typed for those atomos reads and
//!   sends, each of another type kept as its bytes and never interpreted
//!   ([`attribute::Unknown`]), and one of a known type in a form its type
//!   does not have kept apart as invalid (RFC 6929 section 2.8).
//! - [`framing`]: where a packet ends in a TLS stream, by its Length
//!   (RFC 6614 section 2.5; draft-ietf-radext-radiusdtls-bis-18 section 4.1).
//!
//! **No MD5, by construction.** RADIUS/1.1 has no Identifier, no Request or
//! Response Authenticator and no shared secret: the TLS connection
//! authenticates and protects every packet. A [`packet::Packet`] has a
//! token and no authenticator, so no value of this crate holds a field MD5
//! derives; the Message-Authenticator attribute (RFC 3579 section 3.2),
//! which RADIUS/1.1 forbids sending (RFC 9765 section 5.2), is never
//! written -- no attribute of this crate is one -- and one received is kept
//! apart as invalid, never judged. Historic RADIUS, whose packets carry
//! those fields, over UDP, TCP or TLS, is no form of this crate's.
//!
//! **Every byte read may come from anyone who holds a certificate the
//! server takes.** So a reader is total: it ends in a value or a
//! [`Error`] saying which rule the bytes broke and where, never in a
//! panic, and nothing is believed of a length it says: a packet is at least
//! its header, [`HEADER`], and at most [`LONGEST`] bytes (RFC 2865 section
//! 3), every attribute two bytes and its value at most [`VALUE_LONGEST`].
//!
//! The crate does no input or output and holds no state: the server reads
//! and writes its connections, and hands bytes to it.
//!
//! A packet made, written, and read back as itself:
//!
//! ```
//! use atomos_radius::packet::{Code, Packet, Token};
//!
//! let status = Packet::new(Code::StatusServer, Token([0, 0, 0, 1]), Vec::new())?;
//! let bytes = status.bytes();
//! assert_eq!(bytes.len(), atomos_radius::HEADER);
//! assert_eq!(Packet::read(&bytes)?, status);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod attribute;
pub mod framing;
pub mod packet;

/// The bytes of a packet's header: Code, Reserved-1, Length, Token and
/// Reserved-2 (RFC 9765 section 4.1), as RFC 2865 section 3's.
pub const HEADER: usize = 20;

/// The most bytes a packet holds (RFC 2865 section 3): RADIUS/TLS keeps the
/// bound (draft-ietf-radext-radiusdtls-bis-18 section 3.12), and atomos
/// agrees no larger packets (RFC 7930).
pub const LONGEST: usize = 4096;

/// The most bytes an attribute's value holds: its Length is one byte, and
/// counts its Type and Length besides (RFC 2865 section 5).
pub const VALUE_LONGEST: usize = 253;

/// Why bytes are no RADIUS/1.1 packet: the rule broken, and the byte of the
/// packet it was found at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{fault} at byte {at}")]
pub struct Error {
    /// Where.
    pub at: usize,
    /// What.
    pub fault: Fault,
}

impl Error {
    /// `fault`, found at `at`.
    #[must_use]
    pub const fn new(at: usize, fault: Fault) -> Self {
        Self { at, fault }
    }

    /// Whether the connection it came over is to be closed: for every fault
    /// but a code no packet of RADIUS has, which is discarded alone
    /// (draft-ietf-radext-radiusdtls-bis-18 section 3.12) -- a packet whose
    /// Length was read is told apart from the next by it, and a code
    /// another server supports is no misbehaviour.
    #[must_use]
    pub const fn ends_the_connection(&self) -> bool {
        !matches!(self.fault, Fault::Code(_))
    }
}

/// A rule of RADIUS/1.1's packets broken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// Fewer bytes than a packet's header.
    #[error("a packet shorter than its header")]
    HeaderCutShort,
    /// A Length below the header's twenty bytes (RFC 2865 section 3).
    #[error("a Length of {0}, below the header's 20 bytes")]
    LengthBelowHeader(u16),
    /// A Length above [`LONGEST`] (RFC 2865 section 3).
    #[error("a Length of {0}, above the 4096 bytes a packet holds")]
    LengthAboveLongest(u16),
    /// A Length other than the bytes of the packet read.
    #[error("a Length of {said} for a packet of {held} bytes")]
    LengthUnlike {
        /// What the Length says.
        said: u16,
        /// The bytes there are.
        held: usize,
    },
    /// A code that is no packet's of RADIUS: the packet is discarded, the
    /// connection kept.
    #[error("the code {0}, no packet's of RADIUS")]
    Code(u8),
    /// An attribute whose Type and Length run past the packet's end.
    #[error("an attribute cut short")]
    AttributeCutShort,
    /// An attribute's Length of 0 or 1, which cannot count its own two
    /// bytes (RFC 2865 section 5).
    #[error("an attribute's Length of {0}, below its own two bytes")]
    AttributeLength(u8),
    /// An attribute's value that runs past the packet's end: the attributes
    /// do not fill the packet exactly.
    #[error("an attribute that runs past the packet's end")]
    AttributePastEnd,
    /// EAP-Message attributes apart from one another, where RFC 3579
    /// section 3.1 has them consecutive.
    #[error("EAP-Message attributes apart from one another")]
    EapMessageApart,
}
