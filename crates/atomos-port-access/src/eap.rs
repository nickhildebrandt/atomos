// SPDX-License-Identifier: Apache-2.0

//! EAP's packets (RFC 3748, section 4), as far as an authenticator in
//! pass-through reads them: their code, identifier and length, and the
//! type of a request or response. What a method carries is the server's
//! and the supplicant's alone; the authenticator passes it on unread, so
//! no method of EAP is read or spoken here (decision 0433: no key derived,
//! no method inside).
//!
//! The authenticator writes three packets of its own: the
//! Request/Identity that begins an authentication, and the Success and
//! Failure it sends where the server's answer carries none (RFC 3579,
//! section 2.6.3; RFC 4137, section 6's full authenticator).

use std::fmt;

/// The octets of a packet's header: Code, Identifier and Length (RFC 3748,
/// section 4).
pub const HEADER: usize = 4;

/// The type of a request or response that asks or says an identity (RFC
/// 3748, section 5.1).
pub const IDENTITY: u8 = 1;

/// The longest identity an authenticator passes on as RADIUS's User-Name:
/// what one attribute's value holds (RFC 2865, section 5.1). A longer one
/// is refused,
/// never cut.
pub const IDENTITY_LONGEST: usize = 253;

/// What a packet is: its Code (RFC 3748, section 4; RFC 6696, section 5.1,
/// adds 5 and 6, which a wired authenticator of atomos's does not speak).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Code {
    /// A request (1), from the authenticator or the server.
    Request,
    /// A response (2), from the supplicant.
    Response,
    /// Success (3).
    Success,
    /// Failure (4).
    Failure,
    /// Any other code: heard, and discarded (RFC 3748, section 4).
    Other(u8),
}

impl Code {
    /// The code of octet `octet`.
    #[must_use]
    pub const fn of(octet: u8) -> Self {
        match octet {
            1 => Self::Request,
            2 => Self::Response,
            3 => Self::Success,
            4 => Self::Failure,
            other => Self::Other(other),
        }
    }

    /// Its octet.
    #[must_use]
    pub const fn octet(self) -> u8 {
        match self {
            Self::Request => 1,
            Self::Response => 2,
            Self::Success => 3,
            Self::Failure => 4,
            Self::Other(octet) => octet,
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Request => formatter.write_str("Request"),
            Self::Response => formatter.write_str("Response"),
            Self::Success => formatter.write_str("Success"),
            Self::Failure => formatter.write_str("Failure"),
            Self::Other(octet) => write!(formatter, "the code {octet}"),
        }
    }
}

/// An EAP packet read: borrowed from the octets it came in, exactly as long
/// as its Length says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    octets: &'a [u8],
}

impl<'a> Packet<'a> {
    /// The packet at the front of `octets`, an EAPOL-EAP body; octets past
    /// its Length are the link's padding and ignored (RFC 3748, section
    /// 4.1).
    ///
    /// # Errors
    ///
    /// [`Error`] where the octets are no packet: fewer than its header, a
    /// Length below the header or past the octets, a request or response
    /// without its type, or a Success or Failure that carries data (RFC
    /// 3748, section 4.2: its Length is four).
    pub fn read(octets: &'a [u8]) -> Result<Self, Error> {
        let Some(&[code, _, high, low]) = octets.first_chunk::<HEADER>() else {
            return Err(Error::HeaderCutShort(octets.len()));
        };
        let length = usize::from(u16::from_be_bytes([high, low]));
        if length < HEADER {
            return Err(Error::LengthBelowHeader(length));
        }
        let octets = octets.get(..length).ok_or(Error::LengthPastOctets {
            said: length,
            held: octets.len(),
        })?;
        match Code::of(code) {
            Code::Request | Code::Response if length == HEADER => Err(Error::TypeMissing),
            Code::Success | Code::Failure if length != HEADER => {
                Err(Error::DataAfterOutcome(length))
            }
            _ => Ok(Self { octets }),
        }
    }

    /// Its code.
    #[must_use]
    pub fn code(&self) -> Code {
        Code::of(self.octets[0])
    }

    /// Its identifier, which a response repeats of the request it answers.
    #[must_use]
    pub fn identifier(&self) -> u8 {
        self.octets[1]
    }

    /// The type of a request or response; none for any other code.
    #[must_use]
    pub fn kind(&self) -> Option<u8> {
        match self.code() {
            Code::Request | Code::Response => self.octets.get(HEADER).copied(),
            Code::Success | Code::Failure | Code::Other(_) => None,
        }
    }

    /// The identity a Response/Identity says (RFC 3748, section 5.1): its
    /// octets after the type, as they came -- RFC 3748 holds them to no
    /// encoding, and RADIUS's User-Name carries them as they are.
    #[must_use]
    pub fn identity(&self) -> Option<&'a [u8]> {
        (self.code() == Code::Response && self.kind() == Some(IDENTITY))
            .then(|| self.octets.get(HEADER + 1..).unwrap_or_default())
    }

    /// The packet's octets, exactly its Length: what is passed on.
    #[must_use]
    pub const fn octets(&self) -> &'a [u8] {
        self.octets
    }
}

/// The octets of a Request/Identity of `identifier` with no prompt.
#[must_use]
pub const fn request_identity(identifier: u8) -> [u8; HEADER + 1] {
    [Code::Request.octet(), identifier, 0, 5, IDENTITY]
}

/// The octets of a Success of `identifier`.
#[must_use]
pub const fn success(identifier: u8) -> [u8; HEADER] {
    [Code::Success.octet(), identifier, 0, 4]
}

/// The octets of a Failure of `identifier`.
#[must_use]
pub const fn failure(identifier: u8) -> [u8; HEADER] {
    [Code::Failure.octet(), identifier, 0, 4]
}

atomos_error::error! {
    /// Why octets are no EAP packet.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// Fewer octets than a packet's header.
        #[error("{0} octets, fewer than an EAP header's four")]
        HeaderCutShort(usize),
        /// A Length below the header's four octets.
        #[error("a Length of {0}, below an EAP header's four octets")]
        LengthBelowHeader(usize),
        /// A Length past the octets received.
        #[error("a Length of {said} with {held} octets received")]
        LengthPastOctets {
            /// What the Length says.
            said: usize,
            /// What was received.
            held: usize,
        },
        /// A request or response without a type (RFC 3748, section 4.1).
        #[error("a request or response without its type")]
        TypeMissing,
        /// A Success or Failure longer than its header (RFC 3748, section 4.2).
        #[error("a Success or Failure of Length {0}, which is four")]
        DataAfterOutcome(usize),
    }
}
