// SPDX-License-Identifier: Apache-2.0

//! RFC 2865's attributes (section 5), as RADIUS/1.1 carries them (RFC 9765
//! section 5): a Type, a Length and a value.
//!
//! The attributes atomos reads and sends are typed ([`Attribute`]), each
//! with the data type its RFC gives it: an integer of four bytes, an IPv4
//! or IPv6 address, text in UTF-8 ([`Text`]) or a string of octets
//! ([`Octets`]), the strings one to [`VALUE_LONGEST`] bytes long -- and an
//! EAP-Message's piece ([`Piece`]), which may hold none: EAP-Start (RFC
//! 3579 section 2.1). Every
//! other type is kept as its bytes ([`Unknown`]) and never interpreted, so
//! that an answer can carry what an authenticator sent and the policy of a
//! later block can read what this one does not.
//!
//! An attribute of a typed kind in a form its type does not have -- an
//! integer of three bytes, text that is no UTF-8, a string of none -- is an
//! invalid attribute (RFC 6929 section 2.8): kept apart ([`Invalid`]), the
//! packet read on, and never written. So is the Message-Authenticator (RFC
//! 3579 section 3.2): RADIUS/1.1 forbids sending it and gives it no meaning
//! received (RFC 9765 section 5.2), and RFC 7930's Original-Packet-Code
//! (RFC 9765 section 5.5). No attribute of this crate is one of them, and
//! no [`Unknown`] can be made of their types: what RADIUS/1.1 forbids is
//! impossible to write here.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::VALUE_LONGEST;

/// The type of the Message-Authenticator (RFC 3579 section 3.2), which
/// RADIUS/1.1 neither sends nor reads (RFC 9765 section 5.2).
pub const MESSAGE_AUTHENTICATOR: u8 = 80;

/// The type of EAP-Message (RFC 3579 section 3.1), whose attributes stand
/// together in a packet.
pub const EAP_MESSAGE: u8 = 79;

/// The first type of RFC 6929's extended format, `Extended-Type-1`, whose
/// extended type 4 is RFC 7930's Original-Packet-Code, which RADIUS/1.1
/// neither sends nor reads (RFC 9765 section 5.5).
pub const EXTENDED_TYPE_1: u8 = 241;

/// Original-Packet-Code's extended type under [`EXTENDED_TYPE_1`] (RFC 7930
/// section 4).
pub const ORIGINAL_PACKET_CODE: u8 = 4;

/// An attribute's value that is no value of its kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unfit {
    /// No byte, where a string or text holds at least one (RFC 2865
    /// section 5).
    #[error("an empty value, where a string holds at least one byte")]
    Empty,
    /// More bytes than [`VALUE_LONGEST`].
    #[error("a value of {0} bytes, above the 253 an attribute holds")]
    TooLong(usize),
    /// A type this crate reads as a typed [`Attribute`]: an [`Unknown`] of
    /// it would carry what the type is not.
    #[error("the type {0}, which is read as its own attribute")]
    Typed(u8),
    /// A type RADIUS/1.1 forbids sending (RFC 9765 sections 5.2 and 5.5).
    #[error("the type {0}, which RADIUS/1.1 never sends")]
    Forbidden(u8),
}

/// A string of octets (RFC 8044 section 3.5): one to [`VALUE_LONGEST`]
/// bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Octets(Vec<u8>);

impl Octets {
    /// `bytes`, where they are one to [`VALUE_LONGEST`].
    ///
    /// # Errors
    ///
    /// [`Unfit::Empty`] or [`Unfit::TooLong`].
    pub fn new(bytes: Vec<u8>) -> Result<Self, Unfit> {
        sized(bytes.len())?;
        Ok(Self(bytes))
    }

    /// Its bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// A piece of an EAP packet in an EAP-Message (RFC 3579 section 3.1): none
/// to [`VALUE_LONGEST`] bytes, where none is EAP-Start (RFC 3579 section
/// 2.1).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Piece(pub(crate) Vec<u8>);

impl Piece {
    /// `bytes`, where they are at most [`VALUE_LONGEST`].
    ///
    /// # Errors
    ///
    /// [`Unfit::TooLong`].
    pub fn new(bytes: Vec<u8>) -> Result<Self, Unfit> {
        if bytes.len() > VALUE_LONGEST {
            return Err(Unfit::TooLong(bytes.len()));
        }
        Ok(Self(bytes))
    }

    /// EAP-Start: an EAP-Message of no data, by which an authenticator
    /// starts EAP (RFC 3579 section 2.1).
    #[must_use]
    pub const fn start() -> Self {
        Self(Vec::new())
    }

    /// Its bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Text (RFC 8044 section 3.4): UTF-8 of one to [`VALUE_LONGEST`] bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Text(String);

impl Text {
    /// `text`, where it is one to [`VALUE_LONGEST`] bytes.
    ///
    /// # Errors
    ///
    /// [`Unfit::Empty`] or [`Unfit::TooLong`].
    pub fn new(text: String) -> Result<Self, Unfit> {
        sized(text.len())?;
        Ok(Self(text))
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An Error-Cause (RFC 5176 section 3.5), its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ErrorCause(pub u32);

impl ErrorCause {
    /// 406, Unsupported Extension: a packet of a kind the server does not
    /// serve (draft-ietf-radext-radiusdtls-bis-18 section 3.7).
    pub const UNSUPPORTED_EXTENSION: Self = Self(406);
    /// 506, Resources Unavailable: a request the server cannot process for
    /// want of what it needs (RFC 9765 section 6.1).
    pub const RESOURCES_UNAVAILABLE: Self = Self(506);
}

/// An attribute of a type atomos does not type: its Type and its value,
/// never interpreted.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Unknown {
    /// Its Type.
    kind: u8,
    /// Its value.
    value: Vec<u8>,
}

impl Unknown {
    /// An attribute of `kind` holding `value`, where `kind` is no type this
    /// crate types or RADIUS/1.1 forbids, and `value` at most
    /// [`VALUE_LONGEST`] bytes.
    ///
    /// # Errors
    ///
    /// [`Unfit::Typed`], [`Unfit::Forbidden`] or [`Unfit::TooLong`].
    pub fn new(kind: u8, value: Vec<u8>) -> Result<Self, Unfit> {
        if Kind::of(kind).is_some() {
            return Err(Unfit::Typed(kind));
        }
        if forbidden(kind, &value) {
            return Err(Unfit::Forbidden(kind));
        }
        if value.len() > VALUE_LONGEST {
            return Err(Unfit::TooLong(value.len()));
        }
        Ok(Self { kind, value })
    }

    /// Its Type.
    #[must_use]
    pub const fn kind(&self) -> u8 {
        self.kind
    }

    /// Its value.
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }
}

/// An attribute received that is invalid (RFC 6929 section 2.8): of a typed
/// kind in a form its type does not have, or of a type RADIUS/1.1 forbids.
/// Kept apart from a packet's attributes, said, and never written; nothing
/// outside this crate makes one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Invalid {
    /// Its Type.
    kind: u8,
    /// Its value.
    value: Vec<u8>,
}

impl Invalid {
    /// Its Type.
    #[must_use]
    pub const fn kind(&self) -> u8 {
        self.kind
    }

    /// Its value.
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }
}

/// An attribute: typed where atomos reads or sends its type, its bytes
/// otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Attribute {
    /// User-Name, 1 (RFC 2865 section 5.1): the name the supplicant gave,
    /// its EAP identity under 802.1X (RFC 3579 section 2.1).
    UserName(Octets),
    /// NAS-IP-Address, 4 (RFC 2865 section 5.4).
    NasIpAddress(Ipv4Addr),
    /// NAS-Port, 5 (RFC 2865 section 5.5).
    NasPort(u32),
    /// Service-Type, 6 (RFC 2865 section 5.6).
    ServiceType(u32),
    /// Framed-MTU, 12 (RFC 2865 section 5.12): under 802.1X, the most an
    /// EAP packet may be (RFC 3580 section 3.20).
    FramedMtu(u32),
    /// Reply-Message, 18 (RFC 2865 section 5.18).
    ReplyMessage(Text),
    /// State, 24 (RFC 2865 section 5.24): what an Access-Challenge hands
    /// the next Access-Request to return.
    State(Octets),
    /// Class, 25 (RFC 2865 section 5.25).
    Class(Octets),
    /// Session-Timeout, 27 (RFC 2865 section 5.27), in seconds.
    SessionTimeout(u32),
    /// Termination-Action, 29 (RFC 2865 section 5.29).
    TerminationAction(u32),
    /// Called-Station-Id, 30 (RFC 2865 section 5.30): under 802.1X, the
    /// authenticator's port's address (RFC 3580 section 3.20).
    CalledStationId(Octets),
    /// Calling-Station-Id, 31 (RFC 2865 section 5.31): under 802.1X, the
    /// supplicant's address.
    CallingStationId(Octets),
    /// NAS-Identifier, 32 (RFC 2865 section 5.32).
    NasIdentifier(Octets),
    /// Proxy-State, 33 (RFC 2865 section 5.33): returned unchanged, in
    /// order, in the answer ([`crate::packet::Packet::answer`]).
    ProxyState(Octets),
    /// NAS-Port-Type, 61 (RFC 2865 section 5.41).
    NasPortType(u32),
    /// EAP-Message, 79 (RFC 3579 section 3.1): a piece of an EAP packet,
    /// or EAP-Start.
    EapMessage(Piece),
    /// NAS-Port-Id, 87 (RFC 2869 section 5.17): the port's name.
    NasPortId(Text),
    /// NAS-IPv6-Address, 95 (RFC 3162 section 2.1).
    NasIpv6Address(Ipv6Addr),
    /// Error-Cause, 101 (RFC 5176 section 3.5).
    ErrorCause(ErrorCause),
    /// An attribute of any other type, its bytes.
    Unknown(Unknown),
}

/// The data type a typed attribute's value has (RFC 8044 section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `integer`: four bytes, network order.
    Integer,
    /// `ipv4addr`: four bytes.
    Ipv4,
    /// `ipv6addr`: sixteen bytes.
    Ipv6,
    /// `text`: UTF-8, at least one byte.
    Text,
    /// `string`: at least one byte.
    Octets,
    /// An EAP-Message's `concat` piece: none to [`VALUE_LONGEST`] bytes.
    Eap,
}

impl Kind {
    /// The data type of the typed attribute of Type `kind`, or none where
    /// this crate does not type it.
    const fn of(kind: u8) -> Option<Self> {
        Some(match kind {
            5 | 6 | 12 | 27 | 29 | 61 | 101 => Self::Integer,
            4 => Self::Ipv4,
            95 => Self::Ipv6,
            18 | 87 => Self::Text,
            1 | 24 | 25 | 30 | 31 | 32 | 33 => Self::Octets,
            EAP_MESSAGE => Self::Eap,
            _ => return None,
        })
    }
}

impl Attribute {
    /// Its Type (RFC 2865 section 5).
    #[must_use]
    pub const fn kind(&self) -> u8 {
        match self {
            Self::UserName(_) => 1,
            Self::NasIpAddress(_) => 4,
            Self::NasPort(_) => 5,
            Self::ServiceType(_) => 6,
            Self::FramedMtu(_) => 12,
            Self::ReplyMessage(_) => 18,
            Self::State(_) => 24,
            Self::Class(_) => 25,
            Self::SessionTimeout(_) => 27,
            Self::TerminationAction(_) => 29,
            Self::CalledStationId(_) => 30,
            Self::CallingStationId(_) => 31,
            Self::NasIdentifier(_) => 32,
            Self::ProxyState(_) => 33,
            Self::NasPortType(_) => 61,
            Self::EapMessage(_) => EAP_MESSAGE,
            Self::NasPortId(_) => 87,
            Self::NasIpv6Address(_) => 95,
            Self::ErrorCause(_) => 101,
            Self::Unknown(unknown) => unknown.kind,
        }
    }

    /// Its value, as it is written.
    #[must_use]
    pub fn value(&self) -> Vec<u8> {
        match self {
            Self::NasPort(number)
            | Self::ServiceType(number)
            | Self::FramedMtu(number)
            | Self::SessionTimeout(number)
            | Self::TerminationAction(number)
            | Self::NasPortType(number)
            | Self::ErrorCause(ErrorCause(number)) => number.to_be_bytes().to_vec(),
            Self::NasIpAddress(address) => address.octets().to_vec(),
            Self::NasIpv6Address(address) => address.octets().to_vec(),
            Self::ReplyMessage(text) | Self::NasPortId(text) => text.0.as_bytes().to_vec(),
            Self::UserName(octets)
            | Self::State(octets)
            | Self::Class(octets)
            | Self::CalledStationId(octets)
            | Self::CallingStationId(octets)
            | Self::NasIdentifier(octets)
            | Self::ProxyState(octets) => octets.0.clone(),
            Self::EapMessage(piece) => piece.0.clone(),
            Self::Unknown(unknown) => unknown.value.clone(),
        }
    }

    /// The bytes it takes in a packet: its Type, its Length and its value.
    #[must_use]
    pub fn size(&self) -> usize {
        2 + self.value().len()
    }

    /// Its Type, its Length and its value, after `into`'s bytes.
    pub fn write_into(&self, into: &mut Vec<u8>) {
        let value = self.value();
        into.push(self.kind());
        // Every value is at most VALUE_LONGEST bytes, by its type's
        // constructor: its Length, two more, fits a byte.
        into.push(u8::try_from(value.len() + 2).unwrap_or(u8::MAX));
        into.extend_from_slice(&value);
    }

    /// The attribute of Type `kind` with `value`, read: typed where this
    /// crate types `kind`, its bytes otherwise, and invalid where its value
    /// is no value of its type or its type is forbidden. `value` is at most
    /// [`VALUE_LONGEST`] bytes, as an attribute's Length allows.
    ///
    /// # Errors
    ///
    /// The [`Invalid`] attribute.
    pub fn read(kind: u8, value: &[u8]) -> Result<Self, Invalid> {
        let invalid = || Invalid {
            kind,
            value: value.to_vec(),
        };
        let Some(typed) = Kind::of(kind) else {
            return Unknown::new(kind, value.to_vec())
                .map(Self::Unknown)
                .map_err(|_| invalid());
        };
        Ok(match typed {
            Kind::Integer => {
                let number = u32::from_be_bytes(value.try_into().map_err(|_| invalid())?);
                match kind {
                    5 => Self::NasPort(number),
                    6 => Self::ServiceType(number),
                    12 => Self::FramedMtu(number),
                    27 => Self::SessionTimeout(number),
                    29 => Self::TerminationAction(number),
                    61 => Self::NasPortType(number),
                    _ => Self::ErrorCause(ErrorCause(number)),
                }
            }
            Kind::Ipv4 => Self::NasIpAddress(Ipv4Addr::from(
                <[u8; 4]>::try_from(value).map_err(|_| invalid())?,
            )),
            Kind::Ipv6 => Self::NasIpv6Address(Ipv6Addr::from(
                <[u8; 16]>::try_from(value).map_err(|_| invalid())?,
            )),
            Kind::Text => {
                let text = std::str::from_utf8(value)
                    .ok()
                    .and_then(|text| Text::new(text.to_owned()).ok())
                    .ok_or_else(invalid)?;
                match kind {
                    18 => Self::ReplyMessage(text),
                    _ => Self::NasPortId(text),
                }
            }
            Kind::Octets => {
                let octets = Octets::new(value.to_vec()).map_err(|_| invalid())?;
                match kind {
                    1 => Self::UserName(octets),
                    24 => Self::State(octets),
                    25 => Self::Class(octets),
                    30 => Self::CalledStationId(octets),
                    31 => Self::CallingStationId(octets),
                    32 => Self::NasIdentifier(octets),
                    _ => Self::ProxyState(octets),
                }
            }
            // At most VALUE_LONGEST bytes, as an attribute's Length allows.
            Kind::Eap => Self::EapMessage(Piece(value.to_vec())),
        })
    }
}

/// Whether one to [`VALUE_LONGEST`] bytes are `length`.
const fn sized(length: usize) -> Result<(), Unfit> {
    if length == 0 {
        Err(Unfit::Empty)
    } else if length > VALUE_LONGEST {
        Err(Unfit::TooLong(length))
    } else {
        Ok(())
    }
}

/// Whether an attribute of `kind` with `value` is one RADIUS/1.1 never
/// sends: the Message-Authenticator, and Original-Packet-Code under
/// Extended-Type-1, whose extended type is its value's first byte (RFC
/// 6929 section 2.1).
fn forbidden(kind: u8, value: &[u8]) -> bool {
    kind == MESSAGE_AUTHENTICATOR
        || (kind == EXTENDED_TYPE_1 && value.first() == Some(&ORIGINAL_PACKET_CODE))
}

#[cfg(test)]
mod tests {
    use super::{
        Attribute, EAP_MESSAGE, Kind, MESSAGE_AUTHENTICATOR, Octets, Piece, Text, Unfit, Unknown,
    };

    /// Verifies: decision 0390 (every typed kind is read back as the
    /// attribute that writes it). Technique: exhaustive partition over the
    /// 256 types; oracle: RFC 2865 section 5's and RFC 8044's data types.
    #[test]
    fn every_type_this_crate_types_reads_back_as_the_attribute_that_names_it() {
        for kind in 0..=u8::MAX {
            let Some(typed) = Kind::of(kind) else {
                continue;
            };
            let value: &[u8] = match typed {
                Kind::Integer | Kind::Ipv4 => &[0, 0, 1, 2],
                Kind::Ipv6 => &[1; 16],
                Kind::Text | Kind::Octets | Kind::Eap => b"x",
            };
            let read = Attribute::read(kind, value).expect("a value of its type");
            assert_eq!(read.kind(), kind);
            assert_eq!(read.value(), value);
            assert_eq!(Unknown::new(kind, value.to_vec()), Err(Unfit::Typed(kind)));
        }
    }

    /// Verifies: RFC 9765 section 5.2 (the Message-Authenticator is never
    /// made). Technique: boundary; oracle: RFC 9765.
    #[test]
    fn no_message_authenticator_can_be_made() {
        assert_eq!(
            Unknown::new(MESSAGE_AUTHENTICATOR, vec![0; 16]),
            Err(Unfit::Forbidden(MESSAGE_AUTHENTICATOR))
        );
        assert_eq!(Octets::new(Vec::new()), Err(Unfit::Empty));
        assert_eq!(Text::new("x".repeat(254)), Err(Unfit::TooLong(254)));
    }

    /// Verifies: RFC 3579 section 2.1 (EAP-Start, an EAP-Message of no
    /// data, is read and written; a piece holds at most 253 bytes).
    /// Technique: boundaries of a piece.
    #[test]
    fn eap_start_is_an_eap_message_of_no_data_and_a_piece_holds_253_bytes() {
        assert_eq!(
            Attribute::read(EAP_MESSAGE, &[]),
            Ok(Attribute::EapMessage(Piece::start()))
        );
        assert_eq!(Attribute::EapMessage(Piece::start()).size(), 2);
        assert_eq!(Piece::new(Vec::new()), Ok(Piece::start()));
        assert_eq!(
            Piece::new(vec![2; 253]).map(|piece| piece.as_bytes().len()),
            Ok(253)
        );
        assert_eq!(Piece::new(vec![2; 254]), Err(Unfit::TooLong(254)));
    }
}
