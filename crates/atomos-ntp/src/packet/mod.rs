// SPDX-License-Identifier: Apache-2.0

//! Follows `statime-ntp`: `src/packet/mod.rs`, `src/packet/error.rs`; changed
//! by atomos as the crate's `ATTRIBUTION.md` says file by file.
//!
//! NTP version 4's packet (RFC 5905 section 7.3) with NTS's extension fields (RFC
//! 8915 section 5), as a client of atomos's writes its request and reads
//! the answer, and as a server answers a request -- `atomos-time serve`'s
//! writer, and the tests' server on the loopback. A client speaks NTP
//! version 4 alone, and only as NTS protects it; a server answers a request
//! over NTS, and a plain one of version 4 or 3 in its own version (RFC 5905
//! sections 7.3 and 14, figure 31: the answer carries the request's
//! version), for the devices of a network that speak no NTS (Q-263).

mod extension;

use atomos_cryptography::nts::Key;

use crate::identifiers::ReferenceId;
use crate::time::{PollInterval, SignedDuration, Timestamp};
use extension::Seal;

pub(crate) use extension::{ExtensionField, Fields};

/// How long the header is, in bytes.
const HEADER: usize = 48;

/// How long a request's unique identifier is: 32 random bytes, RFC 8915
/// section 5.3's least.
const UNIQUE_IDENTIFIER: usize = 32;

/// The least room a client's authenticator gives its nonce, the nonce's
/// padded length and the additional padding together: RFC 8915 section
/// 5.6's `N_REQ`, the lesser of 16 and the AEAD's longest nonce rounded up to
/// a word -- 16 for AES-SIV-CMAC, whose nonce RFC 5297 does not bound.
const NONCE_ROOM: usize = 16;

atomos_error::error! {
    /// Why a packet was not read or not written.
    #[derive(Debug)]
    pub enum Error {
        /// A version other than NTP version 4's, or, for a server's request,
        /// other than 4 or 3.
        #[error("an NTP packet of version {0}, which is no version it is read in here")]
        Version(u8),
        /// Shorter than its header, or a field framed past what is there.
        #[error("an NTP packet cut short, or a field framed past its end")]
        Length,
        /// An authenticator inside an authenticator (RFC 8915 section 5.6).
        #[error("an NTS authenticator inside another")]
        Nested,
        /// A second authenticator, refused before any is opened (RFC 8915
        /// section 5.7: a packet carries exactly one).
        #[error("an NTP packet carrying a second NTS authenticator, where it carries one")]
        SecondAuthenticator,
        /// A message authentication code after the header or the last field
        /// (RFC 7822 section 7.5.1.4 tells it by its length, 4 to 24 bytes;
        /// RFC 5905 section 7.3): of a symmetric key, which no end of atomos's
        /// holds, and no extension field.
        #[error(
            "an NTP packet ending in a message authentication code of {length} bytes, under a \
         symmetric key no end of atomos's holds"
        )]
        MessageAuthenticationCode {
            /// How long it is.
            length: usize,
        },
        /// An authenticator that did not open with the session's key: changed
        /// on the way, or sealed by another. A negative acknowledgement (RFC
        /// 8915 section 5.7) carries none, and is read.
        #[error("an NTP packet whose NTS authenticator did not open with this session's key")]
        Unauthenticated,
        /// No authenticator at all: nothing vouches for the packet. A negative
        /// acknowledgement carries none (RFC 8915 section 5.7), and is read
        /// unopened.
        #[error("an NTP packet that carries no NTS authenticator")]
        Unsealed,
        /// A client's authenticator whose nonce and additional padding take
        /// fewer than 16 octets: a request RFC 8915 section 5.6 bids a server
        /// discard, since its answer could not choose a nonce long enough
        /// without growing longer than the request.
        #[error("an NTS request whose nonce and its padding take fewer than {NONCE_ROOM} octets")]
        Unpadded,
        /// A field longer than its length field can say.
        #[error("an extension field of {length} bytes, more than its length field holds")]
        Oversized {
            /// Its length.
            length: usize,
        },
        /// Fields to seal and no key to seal them with.
        #[error("extension fields to seal, and no NTS key to seal them with")]
        Keyless,
        /// The cipher refused.
        #[error(transparent)]
        Sealed(#[from] atomos_cryptography::nts::Error),
        /// The machine produced no randomness for the nonce.
        #[error(transparent)]
        Unrandom(#[from] atomos_cryptography::random::Unavailable),
    }
}

/// The leap indicator (RFC 5905 section 7.3): whether the last minute of
/// the day has a second more or less, or whether the server keeps no time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeapIndicator {
    /// No leap second.
    NoWarning,
    /// The last minute of the day has 61 seconds.
    Leap61,
    /// The last minute of the day has 59 seconds.
    Leap59,
    /// Not known yet: what the clock says before any source has voted.
    /// The wire writes it as [`LeapIndicator::Unsynchronised`].
    Unknown,
    /// The server keeps no time.
    Unsynchronised,
}

impl LeapIndicator {
    /// The indicator the two bits say.
    const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0 => Self::NoWarning,
            1 => Self::Leap61,
            2 => Self::Leap59,
            _ => Self::Unsynchronised,
        }
    }

    /// The two bits the wire carries it as.
    const fn to_bits(self) -> u8 {
        match self {
            Self::NoWarning => 0,
            Self::Leap61 => 1,
            Self::Leap59 => 2,
            Self::Unknown | Self::Unsynchronised => 3,
        }
    }

    /// Whether the server that sent it keeps time.
    #[must_use]
    pub(crate) const fn is_synchronised(self) -> bool {
        !matches!(self, Self::Unsynchronised)
    }
}

/// The association mode (RFC 5905 section 7.3), of which a client asks
/// with `Client` and is answered with `Server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssociationMode {
    /// 0.
    Reserved,
    /// 1.
    SymmetricActive,
    /// 2.
    SymmetricPassive,
    /// 3: a client's request.
    Client,
    /// 4: a server's answer.
    Server,
    /// 5.
    Broadcast,
    /// 6: NTP's control messages.
    Control,
    /// 7.
    Private,
}

impl AssociationMode {
    /// The mode the three bits say.
    const fn from_bits(bits: u8) -> Self {
        match bits & 0b111 {
            0 => Self::Reserved,
            1 => Self::SymmetricActive,
            2 => Self::SymmetricPassive,
            3 => Self::Client,
            4 => Self::Server,
            5 => Self::Broadcast,
            6 => Self::Control,
            _ => Self::Private,
        }
    }

    /// The three bits the wire carries it as.
    pub(crate) const fn to_bits(self) -> u8 {
        match self {
            Self::Reserved => 0,
            Self::SymmetricActive => 1,
            Self::SymmetricPassive => 2,
            Self::Client => 3,
            Self::Server => 4,
            Self::Broadcast => 5,
            Self::Control => 6,
            Self::Private => 7,
        }
    }
}

/// The 48 bytes every packet starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Header {
    /// The version: 4, or a plain request's 3 and its answer.
    version: u8,
    /// The leap indicator.
    leap: LeapIndicator,
    /// The association mode.
    mode: AssociationMode,
    /// The stratum: one for a server with a reference clock, nought for a
    /// kiss code.
    stratum: u8,
    /// The poll interval.
    poll: PollInterval,
    /// The precision of the sender's clock, 2^precision seconds.
    precision: i8,
    /// The round trip to the sender's reference.
    root_delay: SignedDuration,
    /// The sender's uncertainty about its reference's time.
    root_dispersion: SignedDuration,
    /// The sender's reference, or a kiss code.
    reference_id: ReferenceId,
    /// When the sender's clock was last set.
    reference_timestamp: Timestamp,
    /// When the request left the client, as the answer carries it back.
    origin_timestamp: Timestamp,
    /// When the request reached the server.
    receive_timestamp: Timestamp,
    /// When the packet left its sender.
    transmit_timestamp: Timestamp,
}

impl Header {
    /// A header of a client's request: everything nought but the mode,
    /// the poll interval and `transmit`.
    fn request(poll: PollInterval, transmit: Timestamp) -> Self {
        Self {
            version: 4,
            leap: LeapIndicator::NoWarning,
            mode: AssociationMode::Client,
            stratum: 0,
            poll,
            precision: 0,
            root_delay: SignedDuration::ZERO,
            root_dispersion: SignedDuration::ZERO,
            reference_id: ReferenceId::from_bytes([0; 4]),
            reference_timestamp: Timestamp::default(),
            origin_timestamp: Timestamp::default(),
            receive_timestamp: Timestamp::default(),
            transmit_timestamp: transmit,
        }
    }

    /// The header the 48 bytes say, of any version: the caller says which
    /// it reads.
    fn read(bytes: &[u8; HEADER]) -> Self {
        let four = |at: usize| [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]];
        let eight = |at: usize| {
            (u64::from(u32::from_be_bytes(four(at))) << 32
                | u64::from(u32::from_be_bytes(four(at + 4))))
            .to_be_bytes()
        };
        Self {
            version: (bytes[0] >> 3) & 0b111,
            leap: LeapIndicator::from_bits(bytes[0] >> 6),
            mode: AssociationMode::from_bits(bytes[0]),
            stratum: bytes[1],
            poll: PollInterval::from_byte(bytes[2]),
            precision: bytes[3].cast_signed(),
            root_delay: SignedDuration::from_bits_short(four(4)),
            root_dispersion: SignedDuration::from_bits_short(four(8)),
            reference_id: ReferenceId::from_bytes(four(12)),
            reference_timestamp: Timestamp::from_bits(eight(16)),
            origin_timestamp: Timestamp::from_bits(eight(24)),
            receive_timestamp: Timestamp::from_bits(eight(32)),
            transmit_timestamp: Timestamp::from_bits(eight(40)),
        }
    }

    /// The 48 bytes, as `out` gets them.
    fn write(&self, out: &mut Vec<u8>) {
        out.push((self.leap.to_bits() << 6) | ((self.version & 0b111) << 3) | self.mode.to_bits());
        out.extend_from_slice(&[
            self.stratum,
            self.poll.as_byte(),
            self.precision.cast_unsigned(),
        ]);
        out.extend_from_slice(&self.root_delay.to_bits_short());
        out.extend_from_slice(&self.root_dispersion.to_bits_short());
        out.extend_from_slice(&self.reference_id.to_bytes());
        out.extend_from_slice(&self.reference_timestamp.to_bits());
        out.extend_from_slice(&self.origin_timestamp.to_bits());
        out.extend_from_slice(&self.receive_timestamp.to_bits());
        out.extend_from_slice(&self.transmit_timestamp.to_bits());
    }
}

/// What a request is known by when its answer comes: the transmit
/// timestamp it carried, which the answer returns as its origin, and its
/// unique identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestIdentifier {
    /// The origin timestamp the answer must carry.
    expected_origin_timestamp: Timestamp,
    /// The unique identifier the answer must carry, authenticated.
    unique_identifier: [u8; UNIQUE_IDENTIFIER],
}

/// One NTP packet: its header and its extension fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// The header.
    header: Header,
    /// The extension fields.
    fields: Fields,
}

/// The packet `input` is, authentic: its NTS authenticator opened with
/// `key` (RFC 8915 section 5.6). Only a packet sealed under the key is one;
/// a packet with no authenticator is no authentic packet, whatever it says.
///
/// # Errors
///
/// [`Error::Unauthenticated`] where an authenticator did not open,
/// [`Error::Unsealed`] where there is none, [`Error::Unpadded`] for a
/// client's whose nonce has too little room; otherwise why it is not one.
pub fn read(input: &[u8], key: &Key) -> Result<Packet, Error> {
    let header = input
        .first_chunk::<HEADER>()
        .map(Header::read)
        .ok_or(Error::Length)?;
    if header.version != 4 {
        return Err(Error::Version(header.version));
    }
    let (fields, seal) = Fields::read(input, HEADER, Some(key))?;
    match seal {
        Seal::Absent => Err(Error::Unsealed),
        Seal::Unopened => Err(Error::Unauthenticated),
        Seal::Opened { nonce_room }
            if header.mode == AssociationMode::Client && nonce_room < NONCE_ROOM =>
        {
            Err(Error::Unpadded)
        }
        Seal::Opened { .. } => Ok(Packet { header, fields }),
    }
}

/// The packet `input` is, its NTS authenticator left shut: every field
/// untrusted, the authenticator among them as it came, and none inside it
/// said. A server reads a
/// request so for its cookie, before it has the key the cookie holds, and
/// for the unique identifier a negative acknowledgement returns, and a
/// client reads so the negative acknowledgement, which carries no
/// authenticator, and an answer before it opens it, to know that it
/// answers its request. Version 3 (RFC 1305) is read too, as its header
/// alone: it has no extension fields (RFC 7822 is version 4's).
///
/// # Errors
///
/// [`Error::Version`] for a version other than 4 or 3;
/// [`Error::MessageAuthenticationCode`] for a packet of either that ends
/// in one, under a symmetric key no end of atomos's holds;
/// [`Error::Length`] for a packet of version 3 longer than its header by
/// anything else; otherwise why it is no packet.
pub fn read_unopened(input: &[u8]) -> Result<Packet, Error> {
    let header = input
        .first_chunk::<HEADER>()
        .map(Header::read)
        .ok_or(Error::Length)?;
    match header.version {
        4 => {}
        3 if input.len() == HEADER => {}
        3 => return Err(extension::trailing(input.len() - HEADER)),
        version => return Err(Error::Version(version)),
    }
    let (fields, _) = Fields::read(input, HEADER, None)?;
    Ok(Packet { header, fields })
}

/// What a server says of its clock in an answer (RFC 5905 section 7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    /// The leap second it announces.
    pub leap: LeapIndicator,
    /// Its stratum.
    pub stratum: u8,
    /// Its clock's precision, 2^precision seconds.
    pub precision: i8,
    /// Its round trip to its reference.
    pub root_delay: SignedDuration,
    /// Its uncertainty about its reference's time.
    pub root_dispersion: SignedDuration,
    /// Its reference.
    pub reference_id: ReferenceId,
    /// When its clock was last set.
    pub reference_timestamp: Timestamp,
    /// When the request reached it.
    pub receive: Timestamp,
    /// When the answer leaves it.
    pub transmit: Timestamp,
}

impl Packet {
    /// A request over NTS (RFC 8915 section 5.7): a random transmit
    /// timestamp and unique identifier, `cookie`, and `placeholders`
    /// placeholders as long as it, each room for one more cookie.
    ///
    /// # Errors
    ///
    /// Where the machine produced no randomness.
    pub fn nts_request(
        cookie: Vec<u8>,
        placeholders: u8,
        poll: PollInterval,
    ) -> Result<(Self, RequestIdentifier), atomos_cryptography::random::Unavailable> {
        let transmit = Timestamp::random()?;
        let unique_identifier = atomos_cryptography::random::public_array::<UNIQUE_IDENTIFIER>()?;
        let length = cookie.len();
        let mut authenticated = vec![
            ExtensionField::UniqueIdentifier(unique_identifier.to_vec()),
            ExtensionField::Cookie(cookie),
        ];
        for _ in 0..placeholders {
            authenticated.push(ExtensionField::CookiePlaceholder { length });
        }
        Ok((
            Self {
                header: Header::request(poll, transmit),
                fields: Fields {
                    authenticated,
                    ..Fields::default()
                },
            },
            RequestIdentifier {
                expected_origin_timestamp: transmit,
                unique_identifier,
            },
        ))
    }

    /// The packet's bytes, its sealed fields under `key`.
    ///
    /// # Errors
    ///
    /// [`Error::Keyless`] where there are fields to seal and no key, and
    /// why the cipher or the framing refused.
    pub fn write(&self, key: Option<&Key>) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(HEADER);
        self.header.write(&mut out);
        self.fields.write(&mut out, key)?;
        Ok(out)
    }

    /// A server's answer to this request (RFC 8915 section 5.7), its
    /// bytes: mode 4 with what `said` says, the request's transmit
    /// timestamp as its origin and its poll interval, the one unique
    /// identifier the request sent in the clear back, authenticated, and
    /// `cookies` -- opaque, as the server makes them, as many as its caller
    /// counted to fit (RFC 8915's advice: one for the cookie and one for
    /// each placeholder) -- inside the authenticator, all sealed under `key`,
    /// the session's server-to-client key. The serve slice writes its
    /// answers so, and the time service's tests answer their client so.
    ///
    /// # Errors
    ///
    /// [`Error::Version`] for a request of version 3, whose answer could
    /// carry no extension field (NTS is version 4's alone); otherwise why
    /// the cipher, the randomness or the framing refused.
    pub fn answer(&self, said: &Answer, cookies: &[Vec<u8>], key: &Key) -> Result<Vec<u8>, Error> {
        self.answer_as(said, AssociationMode::Server, cookies, key)
    }

    /// [`Self::answer`] in `mode`, which the tests set to others.
    fn answer_as(
        &self,
        said: &Answer,
        mode: AssociationMode,
        cookies: &[Vec<u8>],
        key: &Key,
    ) -> Result<Vec<u8>, Error> {
        if self.header.version != 4 {
            return Err(Error::Version(self.header.version));
        }
        Self {
            header: self.answering(said, mode),
            fields: Fields {
                authenticated: self.unique_identifier().into_iter().collect(),
                encrypted: cookies
                    .iter()
                    .cloned()
                    .map(ExtensionField::Cookie)
                    .collect(),
                untrusted: Vec::new(),
            },
        }
        .write(Some(key))
    }

    /// How long [`Self::answer`]'s bytes are with `cookies` new cookies of
    /// `cookie` bytes each: counted, not sealed -- so that a server knows
    /// before it seals a cookie how many its answer has room for.
    #[must_use]
    pub(crate) fn answer_length(&self, cookies: usize, cookie: usize) -> usize {
        let identifier: Vec<ExtensionField> = self.unique_identifier().into_iter().collect();
        HEADER + Fields::sealed_length(&identifier, cookies * extension::written(cookie, 0))
    }

    /// A server's answer to this request where it came plain, without NTS
    /// (Q-263's fallback for a device that speaks none), its bytes: the
    /// header alone, mode 4 with what `said` says, in the request's
    /// version, its transmit timestamp as the origin and its poll interval
    /// -- 48 bytes, never more than the request, which is no shorter.
    #[must_use]
    pub(crate) fn plain_answer(&self, said: &Answer) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER);
        self.answering(said, AssociationMode::Server)
            .write(&mut out);
        out
    }

    /// The header of an answer to this request in `mode`, saying what
    /// `said` says: the request's version and poll interval, and its
    /// transmit timestamp as the origin (RFC 5905 section 8).
    const fn answering(&self, said: &Answer, mode: AssociationMode) -> Header {
        Header {
            version: self.header.version,
            leap: said.leap,
            mode,
            stratum: said.stratum,
            poll: self.header.poll,
            precision: said.precision,
            root_delay: said.root_delay,
            root_dispersion: said.root_dispersion,
            reference_id: said.reference_id,
            reference_timestamp: said.reference_timestamp,
            origin_timestamp: self.header.transmit_timestamp,
            receive_timestamp: said.receive,
            transmit_timestamp: said.transmit,
        }
    }

    /// A server's negative acknowledgement of this request (RFC 8915
    /// section 5.7), its bytes: the kiss `NTSN` in mode 4, the request's
    /// transmit timestamp as its origin, and its unique identifier back,
    /// unsealed -- for a request whose cookie the server could not open or
    /// whose authenticator did not. The serve slice writes it so.
    ///
    /// # Errors
    ///
    /// Why the framing refused.
    pub fn negative_acknowledgement(&self) -> Result<Vec<u8>, Error> {
        Self {
            header: Header {
                mode: AssociationMode::Server,
                reference_id: ReferenceId::KISS_NTSN,
                origin_timestamp: self.header.transmit_timestamp,
                ..Header::request(self.header.poll, Timestamp::default())
            },
            fields: Fields {
                untrusted: self.unique_identifier().into_iter().collect(),
                ..Fields::default()
            },
        }
        .write(None)
    }

    /// The request's unique identifier its answer carries back: the one
    /// RFC 8915 section 5.7 lets a request carry, authenticated or, in a
    /// request read before its authenticator is opened, untrusted -- the
    /// first, where it carries more; never one of the encrypted fields, so
    /// that what is echoed is what the request's sender sent in the clear.
    fn unique_identifier(&self) -> Option<ExtensionField> {
        self.fields
            .authenticated
            .iter()
            .chain(&self.fields.untrusted)
            .find(|field| matches!(field, ExtensionField::UniqueIdentifier(_)))
            .cloned()
    }

    /// The cookies the server handed over, secret: those inside the
    /// authenticator.
    pub fn new_cookies(&self) -> impl Iterator<Item = &[u8]> {
        self.fields
            .encrypted
            .iter()
            .filter_map(|field| match field {
                ExtensionField::Cookie(cookie) => Some(cookie.as_slice()),
                _ => None,
            })
    }

    /// The extension fields.
    #[must_use]
    pub(crate) const fn fields(&self) -> &Fields {
        &self.fields
    }

    /// The version: 4, or 3 for a plain request a server read and its
    /// answer.
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.header.version
    }

    /// The leap indicator.
    #[must_use]
    pub const fn leap(&self) -> LeapIndicator {
        self.header.leap
    }

    /// The association mode.
    #[must_use]
    pub const fn mode(&self) -> AssociationMode {
        self.header.mode
    }

    /// The poll interval.
    #[must_use]
    pub const fn poll(&self) -> PollInterval {
        self.header.poll
    }

    /// The stratum.
    #[must_use]
    pub const fn stratum(&self) -> u8 {
        self.header.stratum
    }

    /// The precision, 2^precision seconds.
    #[must_use]
    pub const fn precision(&self) -> i8 {
        self.header.precision
    }

    /// The root delay.
    #[must_use]
    pub const fn root_delay(&self) -> SignedDuration {
        self.header.root_delay
    }

    /// The root dispersion.
    #[must_use]
    pub const fn root_dispersion(&self) -> SignedDuration {
        self.header.root_dispersion
    }

    /// The reference identifier.
    #[must_use]
    pub const fn reference_id(&self) -> ReferenceId {
        self.header.reference_id
    }

    /// When the request reached the server.
    #[must_use]
    pub const fn receive_timestamp(&self) -> Timestamp {
        self.header.receive_timestamp
    }

    /// When the packet left its sender.
    #[must_use]
    pub const fn transmit_timestamp(&self) -> Timestamp {
        self.header.transmit_timestamp
    }

    /// Whether it is a kiss code, not the time: stratum nought.
    #[must_use]
    pub(crate) fn is_kiss(&self) -> bool {
        self.header.stratum == 0
    }

    /// Whether it is the kiss `DENY`.
    #[must_use]
    pub(crate) fn is_kiss_deny(&self) -> bool {
        self.is_kiss() && self.header.reference_id == ReferenceId::KISS_DENY
    }

    /// Whether it is the kiss `RATE`.
    #[must_use]
    pub(crate) fn is_kiss_rate(&self) -> bool {
        self.is_kiss() && self.header.reference_id == ReferenceId::KISS_RATE
    }

    /// Whether it is the kiss `RSTR`.
    #[must_use]
    pub(crate) fn is_kiss_rstr(&self) -> bool {
        self.is_kiss() && self.header.reference_id == ReferenceId::KISS_RSTR
    }

    /// Whether it is NTS's negative acknowledgement, `NTSN`.
    #[must_use]
    pub fn is_kiss_ntsn(&self) -> bool {
        self.is_kiss() && self.header.reference_id == ReferenceId::KISS_NTSN
    }

    /// Whether it answers the request `identifier` names: its origin
    /// timestamp is the request's transmit timestamp, and a unique
    /// identifier that matches is there and none that differs -- sealed,
    /// or, on a negative acknowledgement alone, which no key seals, in the
    /// untrusted fields (RFC 8915 section 5.7).
    #[must_use]
    pub fn answers(&self, identifier: &RequestIdentifier) -> bool {
        let wanted = &identifier.unique_identifier;
        let sealed = matches_identifier(&self.fields.authenticated, wanted);
        let secret = matches_identifier(&self.fields.encrypted, wanted);
        let unsealed = matches_identifier(&self.fields.untrusted, wanted);
        let negative = self.is_kiss_ntsn();
        let answered = sealed != Some(false)
            && secret != Some(false)
            && (unsealed != Some(false) || !negative)
            && (sealed.is_some() || secret.is_some() || (negative && unsealed.is_some()));
        answered && self.header.origin_timestamp == identifier.expected_origin_timestamp
    }

    /// Whether it claims to answer the request `identifier` names, read
    /// with its authenticator shut ([`read_unopened`]): its origin
    /// timestamp is the request's transmit timestamp -- 64 bits the request
    /// drew at random -- and no unique identifier it carries in the clear
    /// differs from the request's. What a client looks at before it opens
    /// an answer, so that only what claims to answer its request costs an
    /// opening; [`Packet::answers`] then holds the opened answer to its
    /// seal, an identifier sealed inside the encryption among it.
    #[must_use]
    pub fn claims_to_answer(&self, identifier: &RequestIdentifier) -> bool {
        self.header.origin_timestamp == identifier.expected_origin_timestamp
            && matches_identifier(&self.fields.untrusted, &identifier.unique_identifier)
                != Some(false)
    }
}

/// Whether every unique identifier among `fields` starts with `wanted`:
/// none where there is none.
fn matches_identifier(fields: &[ExtensionField], wanted: &[u8]) -> Option<bool> {
    let mut found = None;
    for field in fields {
        if let ExtensionField::UniqueIdentifier(identifier) = field {
            if !identifier.starts_with(wanted) {
                return Some(false);
            }
            found = Some(true);
        }
    }
    found
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_cryptography::nts::{Algorithm, Key};
    use proptest::collection::vec;
    use proptest::prelude::{
        Just, Strategy, any, prop_assert, prop_assert_eq, prop_oneof, proptest,
    };

    use super::{
        Answer, AssociationMode, Error, ExtensionField, Fields, HEADER, LeapIndicator, Packet,
        RequestIdentifier, UNIQUE_IDENTIFIER, read, read_unopened,
    };
    use crate::identifiers::ReferenceId;
    use crate::time::tests::{duration, timestamp};
    use crate::time::{PollInterval, SignedDuration, Timestamp};

    /// The key both ends of the tests' sessions seal with.
    pub(crate) fn key() -> Key {
        Key::new(Algorithm::SivCmac512, atomos_secret::bytes(&[0x5A; 64])).expect("a key")
    }

    /// What a server of the tests says: stratum one, its reference the
    /// PTB's, a microsecond's precision and a sixtieth of a second's
    /// root delay and dispersion.
    pub(crate) fn said() -> Answer {
        Answer {
            leap: LeapIndicator::NoWarning,
            stratum: 1,
            precision: -20,
            root_delay: duration(1 << 20),
            root_dispersion: duration(1 << 20),
            reference_id: ReferenceId::from_bytes(*b"PTB\0"),
            reference_timestamp: Timestamp::default(),
            receive: Timestamp::default(),
            transmit: Timestamp::default(),
        }
    }

    /// The answer to `request`, sealed under `key`.
    pub(crate) fn answer(
        request: &Packet,
        said: Answer,
        cookies: &[Vec<u8>],
        key: &Key,
    ) -> Vec<u8> {
        request.answer(&said, cookies, key).expect("written")
    }

    /// The answer to `request` in `mode`, sealed under the tests' key.
    pub(crate) fn answer_in(request: &Packet, said: Answer, mode: AssociationMode) -> Vec<u8> {
        request
            .answer_as(&said, mode, &[], &key())
            .expect("written")
    }

    /// The request `bytes` are, read as a server reads it.
    pub(crate) fn request(bytes: &[u8]) -> Packet {
        read(bytes, &key()).expect("a request")
    }

    /// The negative acknowledgement of `request`.
    pub(crate) fn negative_acknowledgement(request: &Packet) -> Vec<u8> {
        request.negative_acknowledgement().expect("written")
    }

    /// `packet` with `fields` in place of its own: a request no client of
    /// atomos's writes, for a server's tests.
    pub(crate) fn with_fields(packet: &Packet, fields: Fields) -> Packet {
        Packet {
            fields,
            ..packet.clone()
        }
    }

    /// Verifies: REQ-TIME-260. Technique: decision-table. Oracle: specification.
    ///
    /// What an answer claims, read with its authenticator shut -- no key in
    /// reach, so nothing opened -- by two conditions: O, its origin
    /// timestamp is the request's transmit timestamp; U, no unique
    /// identifier in its clear is another's. Rows: 1 O, U (the request's in
    /// the clear) -> claims; 2 O, U (none in the clear, the request's sealed
    /// inside) -> claims, and opened it answers; 3 not O -> not; 4 not U
    /// (another's in the clear) -> not; 5 not U (the request's and
    /// another's in the clear) -> not. Pairs: O decides alone in rows 1/3,
    /// U in 1/4 and 1/5.
    #[test]
    fn an_answer_claims_a_request_by_its_origin_and_the_identifiers_in_its_clear() {
        let (asked, identifier) =
            Packet::nts_request(vec![1; 100], 0, PollInterval::default()).expect("randomness");
        let (other, _) =
            Packet::nts_request(vec![1; 100], 0, PollInterval::default()).expect("randomness");
        let identifiers = |packet: &Packet| -> Vec<ExtensionField> {
            packet
                .fields()
                .authenticated
                .iter()
                .filter(|field| matches!(field, ExtensionField::UniqueIdentifier(_)))
                .cloned()
                .collect()
        };
        let answered = |request: &Packet| {
            let bytes = request
                .answer(&said(), &[vec![9; 100]], &key())
                .expect("written");
            read(&bytes, &key()).expect("an answer")
        };
        let mine = answered(&asked);
        let with_identifiers = |authenticated: Vec<ExtensionField>, sealed: Vec<ExtensionField>| {
            let mut fields = mine.fields().clone();
            fields.authenticated = authenticated;
            fields.encrypted.extend(sealed);
            with_fields(&mine, fields)
        };
        let rows = [
            ("1: O, U in the clear", mine.clone(), true),
            (
                "2: O, U sealed alone",
                with_identifiers(Vec::new(), identifiers(&asked)),
                true,
            ),
            (
                "3: not O",
                answered(&with_fields(&other, asked.fields().clone())),
                false,
            ),
            (
                "4: not U, another's",
                with_identifiers(identifiers(&other), Vec::new()),
                false,
            ),
            (
                "5: not U, the request's and another's",
                with_identifiers(
                    [identifiers(&asked), identifiers(&other)].concat(),
                    Vec::new(),
                ),
                false,
            ),
        ];
        for (row, packet, claims) in rows {
            let bytes = packet.write(Some(&key())).expect("written");
            let unopened = read_unopened(&bytes).expect("a packet");
            assert_eq!(unopened.claims_to_answer(&identifier), claims, "{row}");
            let opened = read(&bytes, &key()).expect("opened");
            assert_eq!(opened.answers(&identifier), claims, "{row}");
        }
    }

    /// Verifies: REQ-TIME-4. Technique: partition. Oracle: relation.
    #[test]
    fn a_request_carries_its_identifier_cookie_and_placeholders_sealed() {
        let (packet, identifier) =
            Packet::nts_request(vec![1; 100], 3, PollInterval::from_exponent(6))
                .expect("randomness");
        let bytes = packet.write(Some(&key())).expect("written");
        let back = read(&bytes, &key()).expect("read");
        assert_eq!(back, packet);
        assert_eq!(back.mode(), AssociationMode::Client);
        assert_eq!(back.poll(), PollInterval::from_exponent(6));
        let placeholders = back
            .fields()
            .authenticated
            .iter()
            .filter(|field| **field == ExtensionField::CookiePlaceholder { length: 100 })
            .count();
        assert_eq!(placeholders, 3);
        assert_eq!(
            identifier.expected_origin_timestamp,
            back.transmit_timestamp()
        );
    }

    /// Verifies: REQ-TIME-7, REQ-TIME-144, REQ-TIME-145. Technique: decision-table. Oracle: specification.
    #[test]
    fn an_answer_with_the_request_s_identifier_and_origin_answers_it() {
        let (request, identifier) =
            Packet::nts_request(vec![1; 8], 1, PollInterval::default()).expect("randomness");
        let told = Answer {
            reference_timestamp: timestamp(9 << 32),
            receive: timestamp(10 << 32),
            transmit: timestamp(11 << 32),
            ..said()
        };
        let bytes = answer(&request, told, &[vec![2; 8], vec![3; 8]], &key());
        let mut packet = read(&bytes, &key()).expect("read");
        assert!(packet.answers(&identifier));
        assert_eq!(
            packet.new_cookies().collect::<Vec<_>>(),
            [&[2u8; 8][..], &[3u8; 8][..]]
        );
        assert_eq!(packet.stratum(), 1);
        assert_eq!(packet.precision(), -20);
        assert_eq!(packet.leap(), LeapIndicator::NoWarning);
        assert_eq!(packet.receive_timestamp(), told.receive);
        assert_eq!(packet.transmit_timestamp(), told.transmit);
        assert_eq!(packet.header.reference_timestamp, told.reference_timestamp);
        assert_eq!(packet.mode(), AssociationMode::Server);
        assert_eq!(packet.poll(), request.poll());
        assert_eq!(packet.reference_id(), ReferenceId::from_bytes(*b"PTB\0"));
        assert_eq!(packet.root_delay(), duration(1 << 20));
        assert_eq!(packet.root_dispersion(), duration(1 << 20));
        assert!(!packet.is_kiss());
        // Only cookies inside the authenticator are new cookies.
        packet.fields.encrypted.push(ExtensionField::Unknown {
            type_id: 0x1234,
            value: Vec::new(),
        });
        assert_eq!(packet.new_cookies().count(), 2);
        // Another request's identifier, and another origin, answer nothing.
        let (_, other) =
            Packet::nts_request(vec![1; 8], 1, PollInterval::default()).expect("randomness");
        assert!(!packet.answers(&other));
        let shifted = RequestIdentifier {
            expected_origin_timestamp: timestamp(1),
            ..identifier
        };
        assert!(!packet.answers(&shifted));
    }

    /// Verifies: REQ-TIME-5, REQ-TIME-8. Technique: partition. Oracle: specification.
    #[test]
    fn an_answer_whose_identifier_is_only_untrusted_answers_nothing_but_a_negative_one() {
        let (request, identifier) =
            Packet::nts_request(vec![1; 8], 0, PollInterval::default()).expect("randomness");
        // Unsealed, it carries no authenticator: no authentic packet, so it
        // is read unopened, its fields all untrusted, and the identifier
        // among them counts for the kiss NTSN alone.
        let bytes = negative_acknowledgement(&request);
        assert!(matches!(read(&bytes, &key()), Err(Error::Unsealed)));
        let packet = read_unopened(&bytes).expect("read");
        assert!(packet.is_kiss_ntsn());
        assert!(packet.answers(&identifier));
        assert!(!packet.is_kiss_deny() && !packet.is_kiss_rate() && !packet.is_kiss_rstr());
    }

    /// Verifies: REQ-TIME-144. Technique: partition. Oracle: specification.
    #[test]
    fn a_time_answer_with_its_identifier_untrusted_answers_nothing() {
        let (request, identifier) =
            Packet::nts_request(vec![1; 8], 0, PollInterval::default()).expect("randomness");
        let mut packet = read(&answer(&request, said(), &[], &key()), &key()).expect("read");
        let moved = std::mem::take(&mut packet.fields.authenticated);
        packet.fields.untrusted = moved;
        assert!(!packet.answers(&identifier));
        // And a differing identifier anywhere refuses it.
        packet
            .fields
            .encrypted
            .push(ExtensionField::UniqueIdentifier(vec![0; 32]));
        assert!(!packet.answers(&identifier));
    }

    /// Verifies: REQ-TIME-7, REQ-TIME-61. Technique: partition. Oracle: specification.
    #[test]
    fn an_answer_carries_back_the_one_identifier_sent_in_the_clear_never_an_encrypted_one() {
        // RFC 8915 section 5.7: the answer's unique identifier is the
        // request's; one more, or one inside the seal, is never echoed.
        let (mut request, identifier) =
            Packet::nts_request(vec![1; 8], 0, PollInterval::default()).expect("randomness");
        let sent = ExtensionField::UniqueIdentifier(identifier.unique_identifier.to_vec());
        request
            .fields
            .authenticated
            .push(ExtensionField::UniqueIdentifier(vec![2; 32]));
        request
            .fields
            .encrypted
            .insert(0, ExtensionField::UniqueIdentifier(vec![3; 32]));
        let back = read(&answer(&request, said(), &[], &key()), &key()).expect("read");
        assert_eq!(back.fields.authenticated, std::slice::from_ref(&sent));
        assert_eq!(back.fields.encrypted, []);
        let refused = read_unopened(&negative_acknowledgement(&request)).expect("read");
        assert_eq!(refused.fields.untrusted, std::slice::from_ref(&sent));
        // A request read unopened: its identifier among the untrusted.
        let unopened = read_unopened(&request.write(Some(&key())).expect("written")).expect("read");
        let refused = read_unopened(&negative_acknowledgement(&unopened)).expect("read");
        assert_eq!(refused.fields.untrusted, [sent]);
    }

    /// Verifies: REQ-TIME-146. Technique: decision-table. Oracle: specification.
    #[test]
    fn kiss_codes_are_told_apart() {
        let (request, _) =
            Packet::nts_request(vec![1; 8], 0, PollInterval::default()).expect("randomness");
        for (code, deny, rate, rstr) in [
            (ReferenceId::KISS_DENY, true, false, false),
            (ReferenceId::KISS_RATE, false, true, false),
            (ReferenceId::KISS_RSTR, false, false, true),
        ] {
            let kiss = Answer {
                stratum: 0,
                reference_id: code,
                ..said()
            };
            let packet = read(&answer(&request, kiss, &[], &key()), &key()).expect("read");
            assert_eq!(
                (
                    packet.is_kiss_deny(),
                    packet.is_kiss_rate(),
                    packet.is_kiss_rstr()
                ),
                (deny, rate, rstr)
            );
            assert!(!packet.is_kiss_ntsn());
        }
    }

    /// Verifies: REQ-TIME-7, REQ-TIME-8. Technique: scenario. Oracle: specification.
    #[test]
    fn a_server_reads_a_request_unopened_and_answers_under_the_other_key() {
        let (request, identifier) =
            Packet::nts_request(vec![1; 100], 2, PollInterval::default()).expect("randomness");
        let bytes = request.write(Some(&key())).expect("written");
        // Before it has a key: the cookie and the identifier, untrusted.
        let unopened = read_unopened(&bytes).expect("read");
        assert_eq!(unopened.mode(), AssociationMode::Client);
        assert_eq!(unopened.fields().authenticated, Vec::new());
        assert_eq!(unopened.fields().encrypted, Vec::new());
        assert!(
            unopened
                .fields()
                .untrusted
                .contains(&ExtensionField::Cookie(vec![1; 100]))
        );
        // The authenticator left shut is among them, and the packet writes
        // back as it came.
        assert!(
            unopened
                .fields()
                .untrusted
                .iter()
                .any(|field| matches!(field, ExtensionField::Authenticator(_)))
        );
        assert_eq!(unopened.write(None).expect("written"), bytes);
        // A negative acknowledgement from what it could read answers.
        let refused = read_unopened(&negative_acknowledgement(&unopened)).expect("read");
        assert!(refused.answers(&identifier) && refused.is_kiss_ntsn());
        // With the cookie's keys: read under one, answered under the other.
        let server_to_client =
            Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[3; 32])).expect("a key");
        let opened = read(&bytes, &key()).expect("read");
        let cookies = [vec![4; 100], vec![5; 100], vec![6; 100]];
        let back = opened
            .answer(&said(), &cookies, &server_to_client)
            .expect("written");
        let packet = read(&back, &server_to_client).expect("read");
        assert!(packet.answers(&identifier));
        assert_eq!(packet.new_cookies().count(), 3);
        assert!(matches!(read(&back, &key()), Err(Error::Unauthenticated)));
        assert!(matches!(read_unopened(&[0; 10]), Err(Error::Length)));
    }

    /// Verifies: REQ-TIME-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_packet_under_another_key_is_refused_as_unauthenticated() {
        let (request, _) =
            Packet::nts_request(vec![1; 8], 0, PollInterval::default()).expect("randomness");
        let other = Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[1; 32])).expect("a key");
        let bytes = answer(&request, said(), &[vec![9]], &other);
        let error = read(&bytes, &key()).expect_err("another key");
        assert!(matches!(error, Error::Unauthenticated));
        assert!(error.to_string().contains("did not open"));
    }

    /// Verifies: REQ-TIME-5. Technique: syntax. Oracle: specification.
    ///
    /// The productions of a sealed answer (RFC 8915 section 5.6, RFC 7822)
    /// changed one at a time: the header and the unique identifier's field,
    /// which the seal covers, and the authenticator's type, its nonce's
    /// length, its ciphertext's length, its nonce and its ciphertext. A
    /// change that leaves the framing whole leaves an authenticator that
    /// does not open: refused as unauthenticated. A length that runs past
    /// the field: refused as cut short. The authenticator retyped as a
    /// field NTS does not name: no seal at all, every field untrusted, and
    /// no answer to the request. The breaker: the answer as sealed opens
    /// and answers.
    #[test]
    fn a_sealed_answer_with_any_of_its_productions_changed_is_refused() {
        let (request, identifier) =
            Packet::nts_request(vec![4; 100], 0, PollInterval::default()).expect("randomness");
        let sealed = answer(&request, said(), &[vec![6; 100]], &key());
        // The authenticator follows the header and the identifier's field;
        // its value starts with the two lengths, then the nonce of 16
        // bytes, then the ciphertext to the end.
        let authenticator = HEADER + 4 + UNIQUE_IDENTIFIER;
        let lengths = authenticator + 4;
        let nonce = lengths + 4;
        let ciphertext = nonce + 16;
        assert_eq!(sealed[authenticator..authenticator + 2], [0x04, 0x04]);
        assert_eq!(sealed[lengths..lengths + 2], [0, 16]);
        let ciphertext_length = u16::from_be_bytes([sealed[lengths + 2], sealed[lengths + 3]]);
        assert_eq!(usize::from(ciphertext_length), sealed.len() - ciphertext);
        let with = |at: usize, bytes: &[u8]| {
            let mut changed = sealed.clone();
            changed[at..at + bytes.len()].copy_from_slice(bytes);
            changed
        };
        let flipped = |at: usize| with(at, &[!sealed[at]]);
        assert!(
            read(&sealed, &key())
                .expect("the breaker")
                .answers(&identifier)
        );
        for (production, bytes) in [
            ("the header", flipped(1)),
            ("the identifier's type", with(HEADER, &[0x20, 0x04])),
            ("the identifier", flipped(HEADER + 4)),
            (
                "the nonce's length, shorter",
                with(lengths, &12_u16.to_be_bytes()),
            ),
            (
                "the ciphertext's length, shorter",
                with(lengths + 2, &(ciphertext_length - 4).to_be_bytes()),
            ),
            ("the nonce", flipped(nonce)),
            ("the ciphertext's tag", flipped(ciphertext)),
            ("the ciphertext's last byte", flipped(sealed.len() - 1)),
        ] {
            assert!(
                matches!(read(&bytes, &key()), Err(Error::Unauthenticated)),
                "{production}"
            );
        }
        for (production, bytes) in [
            (
                "the nonce's length, past the field",
                with(lengths, &u16::MAX.to_be_bytes()),
            ),
            (
                "the ciphertext's length, past the field",
                with(lengths + 2, &(ciphertext_length + 4).to_be_bytes()),
            ),
        ] {
            assert!(
                matches!(read(&bytes, &key()), Err(Error::Length)),
                "{production}"
            );
        }
        // Retyped, the authenticator is a field of another kind: the
        // packet carries no seal, and a client's reader, which reads no
        // packet without one, refuses it as unsealed.
        assert!(matches!(
            read(&with(authenticator, &[0x20, 0x05]), &key()),
            Err(Error::Unsealed)
        ));
    }

    /// Verifies: REQ-TIME-6. Technique: partition. Oracle: specification.
    #[test]
    fn short_packets_and_other_versions_are_refused() {
        assert!(matches!(read(&[0x23; 47], &key()), Err(Error::Length)));
        let mut version_three = vec![0u8; 48];
        version_three[0] = 3 << 3;
        assert!(matches!(
            read(&version_three, &key()),
            Err(Error::Version(3))
        ));
    }

    /// Verifies: REQ-TIME-6, REQ-TIME-65, REQ-TIME-215. Technique: partition. Oracle: specification.
    #[test]
    fn a_server_reads_a_plain_request_of_version_3_or_4_and_answers_in_its_version() {
        for version in [3_u8, 4] {
            let mut bytes = vec![0_u8; 48];
            bytes[0] = (version << 3) | 3;
            bytes[40..48].copy_from_slice(&[9; 8]);
            let request = read_unopened(&bytes).expect("read");
            assert_eq!(request.version(), version);
            let answer = request.plain_answer(&said());
            let back = read_unopened(&answer).expect("read");
            assert_eq!(back.version(), version);
            assert_eq!(back.mode(), AssociationMode::Server);
            assert_eq!(
                back.header.origin_timestamp,
                timestamp(u64::from_be_bytes([9; 8]))
            );
            assert_eq!(back.stratum(), 1);
        }
        // Version 3 has no extension fields: what follows its header is a
        // MAC no key of the server's opens, or nothing it reads.
        let mut longer = vec![0_u8; 68];
        longer[0] = (3 << 3) | 3;
        assert!(matches!(
            read_unopened(&longer),
            Err(Error::MessageAuthenticationCode { length: 20 })
        ));
        let mut fielded = vec![0_u8; 76];
        fielded[0] = (3 << 3) | 3;
        assert!(matches!(read_unopened(&fielded), Err(Error::Length)));
        // Nor is it answered over NTS: an answer of version 3 could carry
        // no extension field, and a client reads none but version 4's.
        let mut plain = vec![0_u8; 48];
        plain[0] = (3 << 3) | 3;
        let request = read_unopened(&plain).expect("read");
        assert!(matches!(
            request.answer(&said(), &[vec![1; 16]], &key()),
            Err(Error::Version(3))
        ));
        // A client reads version 4 alone; a server no version but 3 and 4.
        let mut three = vec![0_u8; 48];
        three[0] = (3 << 3) | 4;
        assert!(matches!(read(&three, &key()), Err(Error::Version(3))));
        for version in [0_u8, 1, 2, 5, 7] {
            let mut other = vec![0_u8; 48];
            other[0] = (version << 3) | 3;
            assert!(
                matches!(read_unopened(&other), Err(Error::Version(found)) if found == version)
            );
        }
    }

    /// A packet of `length` bytes of zeros but its first -- version
    /// `version`, mode `mode` -- and `tail` after them.
    fn framed(length: usize, version: u8, mode: u8, tail: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0_u8; length];
        if let Some(first) = bytes.first_mut() {
            *first = (version << 3) | mode;
        }
        bytes.extend_from_slice(tail);
        bytes
    }

    /// What a reader made of a packet: read, refused as cut short,
    /// refused for its version, or framed whole and refused as unsealed.
    fn framing(read: &Result<Packet, Error>) -> &'static str {
        match read {
            Ok(_) => "read",
            Err(Error::Length) => "cut short",
            Err(Error::Version(_)) => "version",
            Err(Error::Unsealed) => "unsealed",
            Err(Error::MessageAuthenticationCode { .. }) => "mac",
            Err(_) => "another refusal",
        }
    }

    /// Verifies: REQ-TIME-6. Technique: decision-table. Oracle: specification.
    ///
    /// How a packet's framing is read, by three conditions: L, it holds
    /// its 48-byte header whole; V, its version is one the reader reads --
    /// 4 for a client's (`read`), 4 or 3 for a server's (`read_unopened`);
    /// T, a message authentication code follows the header: 4 to 24 bytes,
    /// told from an extension field by that length (RFC 7822 section
    /// 7.5.1.4), and the only thing that can follow version 3's, which has
    /// no extension fields (RFC 7822 is version 4's). The row: read where
    /// L and V and not T; refused as cut short where not L; refused for
    /// its version where L and not V; refused as a MAC where L and V and
    /// T. A client's reader reads no packet without its seal (RFC 8915
    /// section 5.6), so that where it reads the framing it refuses the
    /// bare header as unsealed, which is its "read" here. Rows (reader,
    /// length, version, tail):
    /// 1 server, 48, 4, none -> read; 2 server, 47, 4 -> cut short;
    /// 3 server, 48, 3, none -> read; 4 server, 47, 3 -> cut short;
    /// 5 server, 48, 5 -> version; 6 server, 47, 5 -> cut short; 7 server,
    /// 48, 3, a MAC of 20 bytes -> mac; 8 server, 48, 3, an extension
    /// field of 28 bytes -> cut short; 9 server, 48, 4, the same field ->
    /// read; 10 client, 48, 4 -> unsealed; 11 client, 47, 4 -> cut short;
    /// 12 client, 48, 3 -> version; 13 server, 48, 4, a MAC -> mac; 14
    /// client, 48, 4, a MAC -> mac; 15 server, 48, 5, a MAC -> version.
    /// Pairs: L decides alone in rows 1/2, 3/4, 5/6 and 10/11; V in rows
    /// 1/5, 10/12, 13/15, and between 4 and 3 with a tail in rows 9/8; T
    /// in rows 3/7, 1/13 and 10/14.
    #[test]
    fn each_condition_of_a_packet_s_framing_decides_its_reading_alone() {
        let mac = [[0_u8, 0, 0, 1].as_slice(), [0xAB; 16].as_slice()].concat();
        let field = [[0x20_u8, 0x05, 0, 28].as_slice(), [0; 24].as_slice()].concat();
        let server = |bytes: Vec<u8>| framing(&read_unopened(&bytes));
        let client = |bytes: Vec<u8>| framing(&read(&bytes, &key()));
        for (row, found, expected) in [
            ("1: server, L, V", server(framed(48, 4, 3, &[])), "read"),
            (
                "2: server, not L",
                server(framed(47, 4, 3, &[])),
                "cut short",
            ),
            (
                "3: server, L, V of 3",
                server(framed(48, 3, 3, &[])),
                "read",
            ),
            (
                "4: server, not L, 3",
                server(framed(47, 3, 3, &[])),
                "cut short",
            ),
            (
                "5: server, L, not V",
                server(framed(48, 5, 3, &[])),
                "version",
            ),
            (
                "6: server, not L, not V",
                server(framed(47, 5, 3, &[])),
                "cut short",
            ),
            (
                "7: server, 3, T (a MAC)",
                server(framed(48, 3, 3, &mac)),
                "mac",
            ),
            (
                "8: server, 3, T (a field)",
                server(framed(48, 3, 3, &field)),
                "cut short",
            ),
            (
                "9: server, 4, a field",
                server(framed(48, 4, 3, &field)),
                "read",
            ),
            (
                "10: client, L, V",
                client(framed(48, 4, 4, &[])),
                "unsealed",
            ),
            (
                "11: client, not L",
                client(framed(47, 4, 4, &[])),
                "cut short",
            ),
            (
                "12: client, L, not V",
                client(framed(48, 3, 4, &[])),
                "version",
            ),
            ("13: server, 4, T", server(framed(48, 4, 3, &mac)), "mac"),
            ("14: client, 4, T", client(framed(48, 4, 4, &mac)), "mac"),
            (
                "15: server, not V, T",
                server(framed(48, 5, 3, &mac)),
                "version",
            ),
        ] {
            assert_eq!(found, expected, "{row}");
        }
    }

    /// Verifies: REQ-TIME-6. Technique: syntax. Oracle: specification.
    ///
    /// The header's grammar (RFC 5905 section 7.3): a first byte of leap
    /// indicator, version and mode, then fields of 1, 1, 1, 4, 4, 4, 8, 8,
    /// 8 and 8 bytes. A header cut at every field's edge short of its 48th
    /// byte is refused as cut short by both readers; every first byte --
    /// each version under each leap indicator and mode -- is read where
    /// the reader reads its version and refused for it elsewhere, a
    /// client's reader refusing the bare header of its version as
    /// unsealed, for it reads no packet without its seal; and a
    /// header of version 3 or 4 followed by RFC 1305's message
    /// authentication code, a key identifier and a digest of MD5 or SHA-1
    /// (20 or 24 bytes), is refused as one by a server's reader.
    #[test]
    fn a_header_cut_at_any_field_or_of_any_first_byte_reads_as_its_grammar_says() {
        let whole = framed(48, 4, 3, &[]);
        for cut in [0, 1, 2, 3, 4, 8, 12, 16, 24, 32, 40, 47] {
            let short = &whole[..cut];
            assert!(matches!(read_unopened(short), Err(Error::Length)), "{cut}");
            assert!(matches!(read(short, &key()), Err(Error::Length)), "{cut}");
        }
        for first in 0..=u8::MAX {
            let mut bytes = whole.clone();
            bytes[0] = first;
            let version = (first >> 3) & 0b111;
            let server = read_unopened(&bytes);
            let client = read(&bytes, &key());
            match version {
                3 => {
                    assert_eq!(server.expect("read").version(), 3);
                    assert!(matches!(client, Err(Error::Version(3))), "{first}");
                }
                4 => {
                    assert_eq!(server.expect("read").version(), 4);
                    assert!(matches!(client, Err(Error::Unsealed)), "{first}");
                }
                _ => {
                    assert!(
                        matches!(server, Err(Error::Version(found)) if found == version),
                        "{first}"
                    );
                    assert!(
                        matches!(client, Err(Error::Version(found)) if found == version),
                        "{first}"
                    );
                }
            }
        }
        for digest in [16, 20] {
            let mac = [[0_u8, 0, 0, 1].as_slice(), vec![0xAB; digest].as_slice()].concat();
            for version in [3, 4] {
                let bytes = framed(48, version, 3, &mac);
                assert!(
                    matches!(
                        read_unopened(&bytes),
                        Err(Error::MessageAuthenticationCode { length }) if length == digest + 4
                    ),
                    "{version} {digest}"
                );
            }
        }
    }

    /// Verifies: REQ-TIME-133. Technique: exhaustive. Oracle: relation.
    #[test]
    fn every_mode_and_leap_reads_back_as_written() {
        for bits in 0..8u8 {
            assert_eq!(AssociationMode::from_bits(bits).to_bits(), bits);
        }
        for bits in 0..4u8 {
            assert_eq!(LeapIndicator::from_bits(bits).to_bits(), bits);
        }
        assert_eq!(LeapIndicator::Unknown.to_bits(), 3);
        assert!(LeapIndicator::Unknown.is_synchronised());
        assert!(!LeapIndicator::Unsynchronised.is_synchronised());
    }

    /// Verifies: REQ-TIME-251. Technique: partition. Oracle: specification.
    #[test]
    fn errors_say_what_was_wrong() {
        for (error, said) in [
            (Error::Version(2), "version 2"),
            (Error::Length, "cut short"),
            (Error::Unsealed, "no NTS authenticator"),
            (Error::Unpadded, "fewer than 16 octets"),
            (Error::Nested, "inside another"),
            (Error::Oversized { length: 70_000 }, "70000 bytes"),
            (Error::Keyless, "no NTS key"),
        ] {
            assert!(error.to_string().contains(said), "{said}");
        }
    }

    /// A client's request of version 4 a real client sent, as ntp-proto
    /// 1.9.0's `test_captured_client` carries it.
    const CAPTURED_CLIENT: [u8; 48] = [
        35, 2, 6, 232, 0, 0, 3, 255, 0, 0, 3, 125, 94, 198, 159, 15, 229, 246, 98, 152, 123, 97,
        185, 175, 229, 246, 99, 102, 123, 100, 153, 93, 229, 246, 99, 102, 129, 64, 85, 144, 229,
        246, 99, 168, 118, 29, 222, 72,
    ];

    /// The same request of version 3.
    const CAPTURED_CLIENT_VERSION_3: [u8; 48] = [
        27, 2, 6, 232, 0, 0, 3, 255, 0, 0, 3, 125, 94, 198, 159, 15, 229, 246, 98, 152, 123, 97,
        185, 175, 229, 246, 99, 102, 123, 100, 153, 93, 229, 246, 99, 102, 129, 64, 85, 144, 229,
        246, 99, 168, 118, 29, 222, 72,
    ];

    /// A real server's answer, as `test_captured_server` carries it.
    const CAPTURED_SERVER: [u8; 48] = [
        36, 2, 6, 233, 0, 0, 2, 54, 0, 0, 3, 183, 192, 53, 103, 108, 229, 246, 97, 253, 111, 22,
        95, 3, 229, 246, 99, 168, 118, 25, 239, 64, 229, 246, 99, 168, 121, 140, 101, 129, 229,
        246, 99, 168, 121, 142, 174, 43,
    ];

    /// The server-to-client key of a real NTS session (AES-SIV-CMAC-512),
    /// as `test_nts_captured_server` carries it.
    const NTS_SERVER_TO_CLIENT: [u8; 64] = [
        244, 6, 63, 13, 47, 226, 180, 25, 104, 212, 47, 14, 186, 70, 187, 93, 134, 140, 2, 82, 238,
        254, 113, 79, 90, 31, 135, 138, 123, 210, 121, 47, 228, 208, 243, 76, 126, 213, 196, 233,
        65, 15, 33, 163, 196, 30, 6, 197, 222, 105, 40, 14, 73, 138, 200, 45, 235, 127, 48, 248,
        171, 8, 141, 180,
    ];

    /// That session's server's answer.
    const NTS_ANSWER: [u8; 296] = [
        36, 1, 4, 232, 0, 0, 0, 0, 0, 0, 0, 96, 84, 77, 78, 76, 232, 73, 72, 146, 249, 41, 87, 158,
        98, 135, 219, 71, 63, 247, 95, 88, 232, 73, 72, 178, 182, 64, 215, 1, 232, 73, 72, 178,
        182, 68, 191, 248, 1, 4, 0, 36, 228, 131, 58, 141, 96, 14, 19, 66, 67, 92, 178, 157, 229,
        80, 172, 192, 248, 216, 250, 22, 229, 197, 55, 10, 98, 11, 21, 95, 88, 106, 218, 214, 4, 4,
        0, 212, 0, 16, 0, 188, 106, 29, 227, 194, 110, 19, 235, 16, 199, 57, 215, 11, 132, 31, 173,
        27, 134, 226, 48, 198, 62, 158, 165, 247, 27, 98, 168, 167, 152, 129, 206, 124, 107, 23,
        203, 49, 50, 73, 15, 222, 207, 33, 16, 86, 78, 54, 136, 146, 221, 238, 241, 244, 35, 246,
        85, 83, 65, 194, 201, 23, 97, 32, 165, 24, 220, 26, 126, 220, 94, 227, 200, 59, 5, 8, 123,
        115, 3, 247, 171, 134, 213, 44, 199, 73, 12, 232, 41, 57, 114, 35, 220, 239, 45, 148, 250,
        248, 215, 29, 18, 128, 218, 3, 45, 215, 4, 105, 233, 172, 95, 130, 239, 87, 129, 210, 7,
        251, 172, 180, 168, 182, 49, 145, 20, 213, 245, 111, 178, 42, 12, 182, 215, 220, 247, 125,
        240, 33, 70, 246, 126, 70, 1, 181, 59, 33, 124, 168, 172, 26, 77, 151, 213, 155, 206, 235,
        152, 51, 153, 127, 16, 14, 212, 105, 133, 139, 205, 115, 82, 1, 173, 236, 56, 207, 140,
        178, 198, 208, 84, 26, 151, 103, 221, 179, 234, 9, 29, 99, 217, 141, 3, 221, 110, 72, 21,
        61, 201, 182, 31, 229, 217, 29, 116, 174, 53, 72,
    ];

    /// That session's client-to-server key, as `test_nts_captured_client`
    /// carries it.
    const NTS_CLIENT_TO_SERVER: [u8; 64] = [
        170, 111, 161, 118, 7, 200, 232, 128, 145, 250, 170, 186, 87, 143, 171, 252, 110, 241, 170,
        179, 13, 150, 134, 147, 211, 248, 62, 207, 122, 155, 198, 109, 167, 15, 18, 118, 146, 63,
        186, 146, 212, 188, 175, 27, 89, 3, 237, 212, 52, 113, 28, 21, 203, 200, 230, 17, 8, 186,
        126, 1, 52, 230, 86, 40,
    ];

    /// That session's client's request, which [`NTS_ANSWER`] answers.
    const NTS_REQUEST: [u8; 296] = [
        35, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 98, 135, 219, 71, 63, 247, 95, 88, 1, 4, 0, 36, 228, 131, 58,
        141, 96, 14, 19, 66, 67, 92, 178, 157, 229, 80, 172, 192, 248, 216, 250, 22, 229, 197, 55,
        10, 98, 11, 21, 95, 88, 106, 218, 214, 2, 4, 0, 172, 28, 196, 10, 148, 218, 63, 148, 164,
        209, 42, 194, 214, 9, 241, 111, 114, 17, 89, 106, 10, 206, 252, 98, 209, 31, 40, 58, 209,
        8, 216, 1, 181, 145, 56, 93, 155, 245, 7, 249, 13, 33, 130, 230, 129, 42, 88, 167, 53, 220,
        73, 196, 211, 233, 183, 156, 114, 183, 246, 68, 100, 248, 252, 13, 237, 37, 234, 31, 124,
        155, 49, 92, 216, 96, 134, 253, 103, 116, 144, 245, 14, 97, 230, 104, 14, 41, 13, 73, 119,
        12, 237, 68, 212, 47, 45, 155, 168, 159, 77, 93, 206, 79, 221, 87, 73, 81, 73, 90, 31, 56,
        219, 199, 236, 27, 134, 91, 165, 143, 35, 30, 221, 118, 238, 29, 175, 221, 102, 178, 178,
        100, 31, 3, 198, 71, 155, 66, 156, 127, 246, 89, 107, 130, 68, 207, 103, 181, 162, 205, 32,
        157, 57, 187, 230, 64, 43, 246, 32, 69, 223, 149, 80, 240, 56, 119, 6, 137, 121, 18, 24, 4,
        4, 0, 40, 0, 16, 0, 16, 206, 137, 238, 151, 52, 66, 188, 15, 67, 170, 206, 73, 153, 189,
        245, 142, 143, 238, 123, 26, 45, 88, 175, 109, 233, 162, 14, 86, 31, 127, 240, 106,
    ];

    /// The unique identifier the NTS request carries and its answer returns:
    /// bytes 52 to 84 of either.
    const NTS_IDENTIFIER: [u8; 32] = [
        228, 131, 58, 141, 96, 14, 19, 66, 67, 92, 178, 157, 229, 80, 172, 192, 248, 216, 250, 22,
        229, 197, 55, 10, 98, 11, 21, 95, 88, 106, 218, 214,
    ];

    /// Upstream's fuzz regressions, `test_undersized_ef`,
    /// `test_undersized_nonce`, `test_undersized_encryption_ef` and
    /// `test_undersized_ef_in_encrypted_data`.
    const UNDERSIZED_FIELD: [u8; 50] = [
        35, 2, 6, 232, 0, 0, 3, 255, 0, 0, 3, 125, 94, 198, 159, 15, 229, 246, 98, 152, 123, 97,
        185, 175, 229, 246, 99, 102, 123, 100, 153, 93, 229, 246, 99, 102, 129, 64, 85, 144, 229,
        246, 99, 168, 118, 29, 222, 72, 4, 4,
    ];
    /// See [`UNDERSIZED_FIELD`].
    const UNDERSIZED_NONCE: [u8; 77] = [
        32, 206, 206, 206, 77, 206, 206, 255, 216, 216, 216, 127, 0, 0, 0, 0, 0, 0, 0, 216, 216,
        216, 216, 206, 217, 216, 216, 216, 216, 216, 216, 206, 206, 206, 1, 0, 0, 0, 206, 206, 206,
        4, 44, 4, 4, 4, 4, 4, 4, 4, 0, 4, 206, 206, 222, 206, 206, 206, 206, 0, 0, 0, 206, 206,
        206, 0, 0, 0, 206, 206, 206, 206, 206, 206, 131, 206, 206,
    ];
    /// See [`UNDERSIZED_FIELD`].
    const UNDERSIZED_AUTHENTICATOR: [u8; 80] = [
        32, 206, 206, 206, 77, 206, 216, 216, 127, 3, 3, 3, 0, 0, 0, 0, 0, 0, 0, 216, 216, 216,
        216, 206, 217, 216, 216, 216, 216, 216, 216, 206, 206, 206, 1, 0, 0, 0, 206, 206, 206, 4,
        44, 4, 4, 4, 4, 4, 4, 4, 0, 4, 4, 0, 12, 206, 206, 222, 206, 206, 206, 206, 0, 0, 0, 12,
        206, 206, 222, 206, 206, 206, 206, 206, 206, 206, 206, 131, 206, 206,
    ];
    /// See [`UNDERSIZED_FIELD`], sealed under a key of zeros.
    const UNDERSIZED_SEALED_FIELD: [u8; 92] = [
        35, 2, 6, 232, 0, 0, 3, 255, 0, 0, 3, 125, 94, 198, 159, 15, 229, 246, 98, 152, 123, 97,
        185, 175, 229, 246, 99, 102, 123, 100, 153, 93, 229, 246, 99, 102, 129, 64, 85, 144, 229,
        246, 99, 168, 118, 29, 222, 72, 4, 4, 0, 44, 0, 16, 0, 18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 39, 24, 181, 156, 166, 35, 154, 207, 38, 150, 15, 190, 152, 87, 142, 206,
        254, 105, 0, 0,
    ];

    /// The moment the 64 bits of NTP's timestamp format at `at` in `bytes`
    /// say, read as RFC 5905 section 6 lays them: seconds since 1900, then
    /// the fraction, both big-endian -- the oracle the reader's timestamps
    /// are held to.
    fn stamped(bytes: &[u8], at: usize) -> (u32, u32) {
        let word = |at: usize| {
            u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        (word(at), word(at + 4))
    }

    #[test]
    fn captured_plain_packets_read_field_by_field_as_rfc_5905_lays_them_out() {
        // Verifies: RFC 5905 section 7.3 (the header's layout) on packets
        // of independent implementations. Technique: known answers --
        // ntp-proto 1.9.0's captured client and server packets. Oracle: the
        // section's layout, each field read from its offset by hand, never
        // atomos's writer; and a packet written again is its own bytes.
        for (bytes, version, mode) in [
            (&CAPTURED_CLIENT[..], 4, AssociationMode::Client),
            (&CAPTURED_CLIENT_VERSION_3, 3, AssociationMode::Client),
            (&CAPTURED_SERVER, 4, AssociationMode::Server),
        ] {
            let packet = read_unopened(bytes).expect("a captured packet reads");
            let header = packet.header;
            assert_eq!(header.leap, LeapIndicator::NoWarning);
            assert_eq!(header.version, version);
            assert_eq!(header.mode, mode);
            assert_eq!(header.stratum, bytes[1]);
            assert_eq!(header.poll, PollInterval::from_exponent(6));
            assert_eq!(header.precision, i8::from_be_bytes([bytes[3]]));
            assert_eq!(
                header.root_delay.to_bits_short(),
                [bytes[4], bytes[5], bytes[6], bytes[7]]
            );
            assert_eq!(header.reference_id.to_bytes(), bytes[12..16]);
            for (timestamp, at) in [
                (header.reference_timestamp, 16),
                (header.origin_timestamp, 24),
                (header.receive_timestamp, 32),
                (header.transmit_timestamp, 40),
            ] {
                let (seconds, fraction) = stamped(bytes, at);
                assert_eq!(
                    timestamp.to_bits(),
                    (u64::from(seconds) << 32 | u64::from(fraction)).to_be_bytes()
                );
            }
            assert_eq!(packet.fields, Fields::default());
            assert_eq!(packet.write(None).expect("written"), bytes);
        }
        // The client's: stratum 2, a precision of 2^-24 s, a root delay of
        // 1023/65536 s, its reference 94.198.159.15, and its transmit time
        // 2022-04-05 06:43:52 UTC, 1,649,141,032 seconds after 1970.
        let client = read_unopened(&CAPTURED_CLIENT).expect("read");
        assert_eq!(client.precision(), -24);
        assert!((client.root_delay().to_seconds() - 1023.0 / 65536.0).abs() < 1e-9);
        assert_eq!(
            client.reference_id(),
            ReferenceId::from_bytes([94, 198, 159, 15])
        );
        assert_eq!(client.transmit_timestamp().unix_seconds(), 1_649_141_032);
        // The server's: its reference 192.53.103.108, the PTB's.
        let server = read_unopened(&CAPTURED_SERVER).expect("read");
        assert_eq!(
            server.reference_id(),
            ReferenceId::from_bytes([192, 53, 103, 108])
        );
        assert_eq!(server.precision(), -23);
    }

    #[test]
    fn a_captured_nts_answer_opens_under_its_session_s_key_and_answers_its_request() {
        // Verifies: RFC 8915 sections 5.6 and 5.7 on an exchange of
        // independent implementations: the answer authenticated under S2C,
        // its identifier the request's, sealed in the clear, its origin the
        // request's transmit time, one new cookie inside the seal. Technique:
        // known answers -- ntp-proto 1.9.0's captured NTS answer and request
        // of one session. Oracle: the RFCs' layout, read by hand: the
        // authenticator's 212 bytes hold a 16-byte nonce and 188 of
        // ciphertext, 16 of them the tag, so one cookie field of 172 bytes,
        // a cookie of 168.
        let opening = Key::new(
            Algorithm::SivCmac512,
            atomos_secret::bytes(&NTS_SERVER_TO_CLIENT),
        )
        .expect("a key");
        let answer = read(&NTS_ANSWER, &opening).expect("authentic");
        assert_eq!(answer.mode(), AssociationMode::Server);
        assert_eq!(answer.stratum(), 1);
        assert_eq!(answer.poll(), PollInterval::from_exponent(4));
        assert_eq!(answer.reference_id(), ReferenceId::from_bytes(*b"TMNL"));
        assert_eq!(
            answer.fields().authenticated,
            [ExtensionField::UniqueIdentifier(NTS_IDENTIFIER.to_vec())]
        );
        let cookies: Vec<&[u8]> = answer.new_cookies().collect();
        assert_eq!(cookies.len(), 1);
        assert_eq!(cookies[0].len(), 168);
        let (seconds, fraction) = stamped(&NTS_REQUEST, 40);
        let request = RequestIdentifier {
            expected_origin_timestamp: Timestamp::from_bits(
                (u64::from(seconds) << 32 | u64::from(fraction)).to_be_bytes(),
            ),
            unique_identifier: NTS_IDENTIFIER,
        };
        assert!(answer.answers(&request));
        // Under the other key of the session, it does not open.
        let sealing = Key::new(
            Algorithm::SivCmac512,
            atomos_secret::bytes(&NTS_CLIENT_TO_SERVER),
        )
        .expect("a key");
        assert!(matches!(
            read(&NTS_ANSWER, &sealing),
            Err(Error::Unauthenticated)
        ));
    }

    #[test]
    fn a_captured_nts_request_opens_under_its_session_s_key_and_reads_as_a_server_s_request() {
        // Verifies: RFC 8915 section 5.7 (a request's unique identifier and
        // cookie authenticated, not encrypted; its authenticator's nonce of
        // 16 octets, section 5.6's room). Technique: known answers. Oracle:
        // the RFC's layout read by hand: a cookie field of 172 bytes, an
        // authenticator of 40 -- a nonce of 16 and the tag alone.
        let sealing = Key::new(
            Algorithm::SivCmac512,
            atomos_secret::bytes(&NTS_CLIENT_TO_SERVER),
        )
        .expect("a key");
        let request = read(&NTS_REQUEST, &sealing).expect("authentic");
        assert_eq!(request.mode(), AssociationMode::Client);
        assert_eq!(request.stratum(), 0);
        let authenticated = &request.fields().authenticated;
        assert_eq!(authenticated.len(), 2);
        assert_eq!(
            authenticated[0],
            ExtensionField::UniqueIdentifier(NTS_IDENTIFIER.to_vec())
        );
        assert!(matches!(&authenticated[1], ExtensionField::Cookie(cookie) if cookie.len() == 168));
        assert_eq!(request.fields().encrypted, []);
        assert_eq!(request.fields().untrusted, []);
        assert!(matches!(
            crate::server::request::read(&NTS_REQUEST),
            Ok(crate::server::request::Request::Nts { cookie, .. }) if cookie.len() == 168
        ));
    }

    #[test]
    fn upstream_s_fuzz_regressions_are_refused_as_cut_short() {
        // Verifies: RFC 7822 section 3 and RFC 8915 section 5.6 -- a field
        // framed past its packet, a nonce past its authenticator, sealed
        // fields cut short. Technique: known answers, ntp-proto 1.9.0's
        // fuzz regressions carried as inputs. Oracle: the two sections'
        // framing rules, each input's layout read against them by hand.
        for bytes in [
            &UNDERSIZED_FIELD[..],
            &UNDERSIZED_NONCE,
            &UNDERSIZED_AUTHENTICATOR,
        ] {
            assert!(
                matches!(read_unopened(bytes), Err(Error::Length)),
                "{bytes:?}"
            );
        }
        let zeros = Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[0; 32])).expect("a key");
        assert!(matches!(
            read(&UNDERSIZED_SEALED_FIELD, &zeros),
            Err(Error::Length)
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-133. Technique: property. Oracle: relation.
        #[test]
        fn any_packet_reads_back_as_it_was_written(
            stratum: u8,
            poll: i8,
            precision: i8,
            transmit: u64,
            // Cookies come in whole words, the authenticated ones at least
            // the shortest field's: shorter ones read back padded.
            cookie in (3..50usize).prop_flat_map(|words| vec(any::<u8>(), words * 4)),
            placeholders in 0..7u8,
            secret_cookies in vec((0..30usize).prop_flat_map(|words| vec(any::<u8>(), words * 4)), 0..4),
        ) {
            let (mut packet, _) = Packet::nts_request(
                cookie, placeholders, PollInterval::from_exponent(poll)).expect("randomness");
            packet.header.stratum = stratum;
            packet.header.precision = precision;
            packet.header.transmit_timestamp = timestamp(transmit);
            packet.header.root_delay = SignedDuration::from_bits_short([0, 1, 2, 3]);
            packet.fields.encrypted =
                secret_cookies.into_iter().map(ExtensionField::Cookie).collect();
            let bytes = packet.write(Some(&key())).expect("written");
            prop_assert_eq!(read(&bytes, &key()).expect("read"), packet);
        }

        /// Verifies: REQ-TIME-5. Technique: property. Oracle: invariant.
        #[test]
        fn any_changed_byte_of_a_sealed_packet_is_never_read_as_authentic_and_unchanged(
            at in 0..400usize,
            flip in 1..=255u8,
        ) {
            let (request, identifier) =
                Packet::nts_request(vec![4; 100], 1, PollInterval::default()).expect("randomness");
            let mut bytes = answer(&request, said(), &[vec![6; 100]], &key());
            let at = at % bytes.len();
            bytes[at] ^= flip;
            // A changed byte is refused, or read with every field untrusted:
            // never is the packet an answer to the request.
            prop_assert!(read(&bytes, &key()).map_or(true, |packet| !packet.answers(&identifier)));
        }

        /// Verifies: REQ-TIME-61. Technique: property. Oracle: relation.
        #[test]
        fn an_answer_s_length_counted_is_the_length_written(
            identifier in vec(any::<u8>(), 0..80),
            cookie in 0..300usize,
            cookies in 0..10usize,
        ) {
            // The oracle is the writer itself: counted without sealing, the
            // answer is as long as the one sealed.
            let (mut request, _) =
                Packet::nts_request(vec![1; 8], 0, PollInterval::default()).expect("randomness");
            request.fields.authenticated = vec![ExtensionField::UniqueIdentifier(identifier)];
            let written = request
                .answer(&said(), &vec![vec![7; cookie]; cookies], &key())
                .expect("written");
            prop_assert_eq!(request.answer_length(cookies, cookie), written.len());
        }

        /// Verifies: REQ-TIME-7. Technique: property. Oracle: specification.
        ///
        /// Any request read under the client-to-server key -- any unique
        /// identifier of 32 bytes or more, any placeholders, any transmit
        /// timestamp -- answered with any cookies (RFC 8915 section 5.7):
        /// the answer opens under the server-to-client key and not under
        /// the client-to-server one, carries the request's one unique
        /// identifier back authenticated and its transmit timestamp as the
        /// origin, the cookies handed in inside the authenticator, each as
        /// it was, and nothing untrusted.
        #[test]
        fn any_answer_carries_the_identifier_back_and_its_cookies_under_the_other_key(
            identifier in (8..17usize).prop_flat_map(|words| vec(any::<u8>(), words * 4)),
            placeholders in 0..8u8,
            cookies in vec((1..40usize).prop_flat_map(|words| vec(any::<u8>(), words * 4)), 0..9),
            transmit: u64,
        ) {
            let server_to_client =
                Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[3; 32])).expect("a key");
            let (mut request, _) =
                Packet::nts_request(vec![1; 100], placeholders, PollInterval::default())
                    .expect("randomness");
            request.header.transmit_timestamp = timestamp(transmit);
            request.fields.authenticated[0] = ExtensionField::UniqueIdentifier(identifier.clone());
            let bytes = request.write(Some(&key())).expect("written");
            let opened = read(&bytes, &key()).expect("read under the client-to-server key");
            let answer = opened.answer(&said(), &cookies, &server_to_client).expect("written");
            let back = read(&answer, &server_to_client).expect("opened under the other key");
            prop_assert_eq!(
                &back.fields().authenticated,
                &[ExtensionField::UniqueIdentifier(identifier)]
            );
            prop_assert_eq!(back.header.origin_timestamp, timestamp(transmit));
            prop_assert_eq!(back.new_cookies().map(<[u8]>::to_vec).collect::<Vec<_>>(), cookies);
            prop_assert!(back.fields().untrusted.is_empty());
            prop_assert!(matches!(read(&answer, &key()), Err(Error::Unauthenticated)));
        }

        /// Verifies: REQ-TIME-6. Technique: property. Oracle: invariant.
        ///
        /// Any header, whole or cut short, with bytes after it or none: a
        /// packet either reader reads holds its 48-byte header whole and a
        /// version the reader reads -- 4 for a client's, 4 or 3 for a
        /// server's -- and a server's of version 3 has nothing after its
        /// header; anything shorter than the header is refused as cut
        /// short; and a whole header with nothing after it is read by a
        /// server's reader exactly where its version is one it reads, and
        /// refused by a client's as unsealed exactly where its version is
        /// 4, for it carries no seal.
        #[test]
        fn no_packet_is_read_short_of_its_header_or_of_a_version_not_read(
            header in vec(any::<u8>(), 48),
            tail in prop_oneof![Just(Vec::new()), vec(any::<u8>(), 1..52)],
            cut in proptest::option::of(0..48usize),
        ) {
            let mut bytes = [header, tail].concat();
            if let Some(cut) = cut {
                bytes.truncate(cut);
            }
            let version = bytes.first().map(|first| (first >> 3) & 0b111);
            let client = read(&bytes, &key());
            let server = read_unopened(&bytes);
            if bytes.len() < HEADER {
                prop_assert!(matches!(client, Err(Error::Length)));
                prop_assert!(matches!(server, Err(Error::Length)));
            }
            if let Ok(packet) = &client {
                prop_assert!(bytes.len() >= HEADER);
                prop_assert_eq!(Some(packet.version()), version);
                prop_assert_eq!(packet.version(), 4);
            }
            if let Ok(packet) = &server {
                prop_assert!(bytes.len() >= HEADER);
                prop_assert_eq!(Some(packet.version()), version);
                prop_assert!(matches!(packet.version(), 3 | 4));
                prop_assert!(packet.version() == 4 || bytes.len() == HEADER);
            }
            if bytes.len() == HEADER {
                prop_assert_eq!(server.is_ok(), matches!(version, Some(3 | 4)));
                prop_assert_eq!(matches!(client, Err(Error::Unsealed)), version == Some(4));
            }
        }

        /// Verifies: REQ-TIME-134. Technique: property. Oracle: invariant.
        #[test]
        fn reading_any_bytes_never_panics(bytes in vec(any::<u8>(), 0..300)) {
            let _ = read(&bytes, &key());
        }
    }
}
