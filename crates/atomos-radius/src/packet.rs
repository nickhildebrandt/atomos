// SPDX-License-Identifier: Apache-2.0

//! A RADIUS/1.1 packet (RFC 9765 section 4.1): its Code, the Token that
//! matches an answer to its request, and its attributes.
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! |     Code      |  Reserved-1   |            Length             |
//! |                             Token                             |
//! |                     Reserved-2 (12 bytes)                     |
//! |  Attributes ...
//! ```
//!
//! Reserved-1 and Reserved-2, where historic RADIUS had its Identifier and
//! its Authenticator, are written as noughts and ignored when read (RFC 9765
//! section 4.1). A [`Packet`] holds no field of either, so that nothing
//! MD5 derived can be carried in one.
//!
//! A packet is made whole or not at all ([`Packet::new`]): its attributes
//! fit [`LONGEST`] bytes with the header, and its EAP-Message attributes
//! stand together (RFC 3579 section 3.1). So every packet there is can be
//! written ([`Packet::bytes`]), and reads back as itself.

use std::fmt;

use crate::attribute::{Attribute, EAP_MESSAGE, Invalid, Piece};
use crate::{Error, Fault, HEADER, LONGEST, VALUE_LONGEST};

/// What a packet is (RFC 2865 section 3; RFC 5176 section 2.3; RFC 7930
/// section 4): the codes atomos reads or sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Code {
    /// 1 (RFC 2865 section 4.1).
    AccessRequest,
    /// 2 (RFC 2865 section 4.2): also the answer to Status-Server (RFC
    /// 5997 section 3).
    AccessAccept,
    /// 3 (RFC 2865 section 4.3).
    AccessReject,
    /// 4 (RFC 2866 section 4.1).
    AccountingRequest,
    /// 5 (RFC 2866 section 4.2).
    AccountingResponse,
    /// 11 (RFC 2865 section 4.4).
    AccessChallenge,
    /// 12 (RFC 5997).
    StatusServer,
    /// 40 (RFC 5176 section 3).
    DisconnectRequest,
    /// 41 (RFC 5176 section 3).
    DisconnectAck,
    /// 42 (RFC 5176 section 3).
    DisconnectNak,
    /// 43 (RFC 5176 section 3).
    CoaRequest,
    /// 44 (RFC 5176 section 3).
    CoaAck,
    /// 45 (RFC 5176 section 3).
    CoaNak,
    /// 52 (RFC 7930 section 4; RFC 9765 section 6.1).
    ProtocolError,
}

impl Code {
    /// Every code, in the order of their numbers.
    pub const ALL: [Self; 14] = [
        Self::AccessRequest,
        Self::AccessAccept,
        Self::AccessReject,
        Self::AccountingRequest,
        Self::AccountingResponse,
        Self::AccessChallenge,
        Self::StatusServer,
        Self::DisconnectRequest,
        Self::DisconnectAck,
        Self::DisconnectNak,
        Self::CoaRequest,
        Self::CoaAck,
        Self::CoaNak,
        Self::ProtocolError,
    ];

    /// Its number.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::AccessRequest => 1,
            Self::AccessAccept => 2,
            Self::AccessReject => 3,
            Self::AccountingRequest => 4,
            Self::AccountingResponse => 5,
            Self::AccessChallenge => 11,
            Self::StatusServer => 12,
            Self::DisconnectRequest => 40,
            Self::DisconnectAck => 41,
            Self::DisconnectNak => 42,
            Self::CoaRequest => 43,
            Self::CoaAck => 44,
            Self::CoaNak => 45,
            Self::ProtocolError => 52,
        }
    }

    /// The word it is written with, as its RFC names it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::AccessRequest => "Access-Request",
            Self::AccessAccept => "Access-Accept",
            Self::AccessReject => "Access-Reject",
            Self::AccountingRequest => "Accounting-Request",
            Self::AccountingResponse => "Accounting-Response",
            Self::AccessChallenge => "Access-Challenge",
            Self::StatusServer => "Status-Server",
            Self::DisconnectRequest => "Disconnect-Request",
            Self::DisconnectAck => "Disconnect-ACK",
            Self::DisconnectNak => "Disconnect-NAK",
            Self::CoaRequest => "CoA-Request",
            Self::CoaAck => "CoA-ACK",
            Self::CoaNak => "CoA-NAK",
            Self::ProtocolError => "Protocol-Error",
        }
    }

    /// The code numbered `number`, or none where RADIUS has no packet of it
    /// that atomos reads.
    #[must_use]
    pub fn of(number: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|code| code.number() == number)
    }
}

/// The Token (RFC 9765 section 4.2): four bytes an answer carries back from
/// its request, compared as an opaque blob and nothing else. No secret --
/// a client counts its tokens up -- so its `Debug` shows them in hex.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Token(pub [u8; 4]);

impl fmt::Debug for Token {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [first, second, third, fourth] = self.0;
        write!(
            formatter,
            "Token({first:02x}{second:02x}{third:02x}{fourth:02x})"
        )
    }
}

impl Token {
    /// The token of a packet that answers no request: noughts (RFC 9765
    /// section 3.3.1).
    pub const NONE: Self = Self([0; 4]);
}

/// A packet that cannot be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unmade {
    /// Its attributes and the header take more than [`LONGEST`] bytes.
    #[error("a packet of {0} bytes, above the 4096 a packet holds")]
    TooLong(usize),
    /// Its EAP-Message attributes do not stand together (RFC 3579 section
    /// 3.1).
    #[error("EAP-Message attributes apart from one another")]
    EapMessageApart,
}

/// A RADIUS/1.1 packet.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Packet {
    /// What it is.
    code: Code,
    /// What matches it to its request, or its answer to it.
    token: Token,
    /// Its attributes, in order.
    attributes: Vec<Attribute>,
    /// The attributes received invalid (RFC 6929 section 2.8), in order:
    /// none in a packet made here.
    invalid: Vec<Invalid>,
}

impl Packet {
    /// A packet of `code` and `token` carrying `attributes`, in order.
    ///
    /// # Errors
    ///
    /// [`Unmade`] where it would be longer than [`LONGEST`] bytes or its
    /// EAP-Message attributes stand apart.
    pub fn new(code: Code, token: Token, attributes: Vec<Attribute>) -> Result<Self, Unmade> {
        let length = HEADER + attributes.iter().map(Attribute::size).sum::<usize>();
        if length > LONGEST {
            return Err(Unmade::TooLong(length));
        }
        if !together(attributes.iter().map(Attribute::kind)) {
            return Err(Unmade::EapMessageApart);
        }
        Ok(Self {
            code,
            token,
            attributes,
            invalid: Vec::new(),
        })
    }

    /// What it is.
    #[must_use]
    pub const fn code(&self) -> Code {
        self.code
    }

    /// Its token.
    #[must_use]
    pub const fn token(&self) -> Token {
        self.token
    }

    /// Its attributes, in order.
    #[must_use]
    pub fn attributes(&self) -> &[Attribute] {
        &self.attributes
    }

    /// The attributes it was received with that are invalid, in order:
    /// never written and never judged; the server says each.
    #[must_use]
    pub fn invalid(&self) -> &[Invalid] {
        &self.invalid
    }

    /// The packet in the bytes of `bytes`, which are one packet whole: as
    /// many as its Length says.
    ///
    /// # Errors
    ///
    /// [`Error`]: the rule the bytes broke, and where.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let length = crate::framing::length(bytes)?;
        if length != bytes.len() {
            return Err(Error::new(
                2,
                Fault::LengthUnlike {
                    said: u16::try_from(length).unwrap_or(u16::MAX),
                    held: bytes.len(),
                },
            ));
        }
        let code = Code::of(bytes[0]).ok_or(Error::new(0, Fault::Code(bytes[0])))?;
        let token = Token([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let mut attributes = Vec::new();
        let mut invalid = Vec::new();
        let mut kinds = Vec::new();
        let mut at = HEADER;
        while at < length {
            let [kind, said] = *bytes
                .get(at..at + 2)
                .and_then(|pair| <&[u8; 2]>::try_from(pair).ok())
                .ok_or(Error::new(at, Fault::AttributeCutShort))?;
            if said < 2 {
                return Err(Error::new(at + 1, Fault::AttributeLength(said)));
            }
            let value = bytes
                .get(at + 2..at + usize::from(said))
                .ok_or(Error::new(at + 1, Fault::AttributePastEnd))?;
            kinds.push(kind);
            match Attribute::read(kind, value) {
                Ok(attribute) => attributes.push(attribute),
                Err(refused) => invalid.push(refused),
            }
            at += usize::from(said);
        }
        if !together(kinds.into_iter()) {
            return Err(Error::new(HEADER, Fault::EapMessageApart));
        }
        Ok(Self {
            code,
            token,
            attributes,
            invalid,
        })
    }

    /// Its bytes: the header -- Reserved-1 and Reserved-2 noughts -- and its
    /// attributes; never the invalid ones it was received with.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let length = HEADER + self.attributes.iter().map(Attribute::size).sum::<usize>();
        let mut bytes = Vec::with_capacity(length);
        bytes.push(self.code.number());
        bytes.push(0);
        // A packet is made at most LONGEST bytes long, which fits two bytes.
        bytes.extend_from_slice(&u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes());
        bytes.extend_from_slice(&self.token.0);
        bytes.extend_from_slice(&[0; 12]);
        for attribute in &self.attributes {
            attribute.write_into(&mut bytes);
        }
        bytes
    }

    /// The answer of `code` to this request, carrying `attributes`: its
    /// token, and after `attributes` its Proxy-State attributes, unchanged
    /// and in their order (RFC 2865 section 5.33).
    ///
    /// # Errors
    ///
    /// [`Unmade`] as [`Packet::new`].
    pub fn answer(&self, code: Code, mut attributes: Vec<Attribute>) -> Result<Self, Unmade> {
        attributes.extend(
            self.attributes
                .iter()
                .filter(|attribute| matches!(attribute, Attribute::ProxyState(_)))
                .cloned(),
        );
        Self::new(code, self.token, attributes)
    }

    /// The EAP packet its EAP-Message attributes carry, their values joined
    /// in order (RFC 3579 section 3.1), or none where it has none.
    #[must_use]
    pub fn eap(&self) -> Option<Vec<u8>> {
        let mut pieces = self
            .attributes
            .iter()
            .filter_map(|attribute| match attribute {
                Attribute::EapMessage(piece) => Some(piece.as_bytes()),
                _ => None,
            })
            .peekable();
        pieces.peek()?;
        Some(pieces.flatten().copied().collect())
    }
}

/// The EAP-Message attributes that carry `eap`, in order, each but the last
/// of [`VALUE_LONGEST`] bytes (RFC 3579 section 3.1); none for no byte --
/// EAP-Start, the one EAP-Message of no data, is [`Piece::start`].
#[must_use]
pub fn eap_messages(eap: &[u8]) -> Vec<Attribute> {
    eap.chunks(VALUE_LONGEST)
        .map(|piece| Attribute::EapMessage(Piece(piece.to_vec())))
        .collect()
}

/// Whether the attributes of `kinds`, in order, have their EAP-Messages
/// together: no other attribute between two of them.
fn together(kinds: impl Iterator<Item = u8>) -> bool {
    let mut runs = 0;
    let mut previous = None;
    for kind in kinds {
        if kind == EAP_MESSAGE && previous != Some(EAP_MESSAGE) {
            runs += 1;
        }
        previous = Some(kind);
    }
    runs <= 1
}
