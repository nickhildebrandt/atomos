// SPDX-License-Identifier: Apache-2.0
//
// Follows ntp-proto 1.9.0's src/packet/mod.rs and src/packet/error.rs by the
// ntpd-rs contributors (Trifecta Tech Foundation, Tweede Golf), under
// Apache-2.0 OR MIT (ATTRIBUTION.md).

//! NTP version 4's packet (RFC 5905 section 7.3) with NTS's extension fields (RFC
//! 8915 section 5), as a client of atomos's writes its request and reads
//! the answer, and as a server answers a request -- `atomos-time serve`'s
//! writer, and the tests' server on the loopback. A client speaks NTP
//! version 4 alone, and only as NTS protects it; a server answers a request
//! over NTS, and a plain one of version 4 or 3 in its own version (RFC 5905
//! section 7.3 and RFC 4330 section 5: the answer carries the request's
//! version), for the devices of a network that speak no NTS (Q-263).

mod extension;

use atomos_cryptography::nts::Key;

use crate::identifiers::ReferenceId;
use crate::time::{NtpDuration, NtpTimestamp, PollInterval};

pub use extension::{ExtensionField, Fields};

/// How long the header is, in bytes.
const HEADER: usize = 48;

/// How long a request's unique identifier is: 32 random bytes, RFC 8915
/// section 5.3's least.
const UNIQUE_IDENTIFIER: usize = 32;

/// Why a packet was not read or not written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A version other than NTP version 4's, or, for a server's request,
    /// other than 4 or 3.
    #[error("an NTP packet of version {0}, which is no version it is read in here")]
    Version(u8),
    /// Shorter than its header, or a field framed past what is there.
    #[error("an NTP packet cut short, or a field framed past its end")]
    Length,
    /// A cookie placeholder that holds more than zeros.
    #[error("an NTS cookie placeholder that holds more than zeros")]
    Placeholder,
    /// An authenticator inside an authenticator (RFC 8915 section 5.6).
    #[error("an NTS authenticator inside another")]
    Nested,
    /// An authenticator that did not open with the session's key: changed
    /// on the way, or sealed by another. A negative acknowledgement (RFC
    /// 8915 section 5.7) carries none, and is read.
    #[error("an NTP packet whose NTS authenticator did not open with this session's key")]
    Unauthenticated,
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

/// The leap indicator (RFC 5905 section 7.3): whether the last minute of
/// the day has a second more or less, or whether the server keeps no time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtpLeapIndicator {
    /// No leap second.
    NoWarning,
    /// The last minute of the day has 61 seconds.
    Leap61,
    /// The last minute of the day has 59 seconds.
    Leap59,
    /// Not known yet: what the clock says before any source has voted.
    /// The wire writes it as [`NtpLeapIndicator::Unsynchronised`].
    Unknown,
    /// The server keeps no time.
    Unsynchronised,
}

impl NtpLeapIndicator {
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
    pub const fn is_synchronised(self) -> bool {
        !matches!(self, Self::Unsynchronised)
    }
}

/// The association mode (RFC 5905 section 7.3), of which a client asks
/// with `Client` and is answered with `Server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtpAssociationMode {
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

impl NtpAssociationMode {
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
    const fn to_bits(self) -> u8 {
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
    leap: NtpLeapIndicator,
    /// The association mode.
    mode: NtpAssociationMode,
    /// The stratum: one for a server with a reference clock, nought for a
    /// kiss code.
    stratum: u8,
    /// The poll interval.
    poll: PollInterval,
    /// The precision of the sender's clock, 2^precision seconds.
    precision: i8,
    /// The round trip to the sender's reference.
    root_delay: NtpDuration,
    /// The sender's uncertainty about its reference's time.
    root_dispersion: NtpDuration,
    /// The sender's reference, or a kiss code.
    reference_id: ReferenceId,
    /// When the sender's clock was last set.
    reference_timestamp: NtpTimestamp,
    /// When the request left the client, as the answer carries it back.
    origin_timestamp: NtpTimestamp,
    /// When the request reached the server.
    receive_timestamp: NtpTimestamp,
    /// When the packet left its sender.
    transmit_timestamp: NtpTimestamp,
}

impl Header {
    /// A header of a client's request: everything nought but the mode,
    /// the poll interval and `transmit`.
    fn request(poll: PollInterval, transmit: NtpTimestamp) -> Self {
        Self {
            version: 4,
            leap: NtpLeapIndicator::NoWarning,
            mode: NtpAssociationMode::Client,
            stratum: 0,
            poll,
            precision: 0,
            root_delay: NtpDuration::ZERO,
            root_dispersion: NtpDuration::ZERO,
            reference_id: ReferenceId::from_bytes([0; 4]),
            reference_timestamp: NtpTimestamp::default(),
            origin_timestamp: NtpTimestamp::default(),
            receive_timestamp: NtpTimestamp::default(),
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
            leap: NtpLeapIndicator::from_bits(bytes[0] >> 6),
            mode: NtpAssociationMode::from_bits(bytes[0]),
            stratum: bytes[1],
            poll: PollInterval::from_byte(bytes[2]),
            precision: bytes[3].cast_signed(),
            root_delay: NtpDuration::from_bits_short(four(4)),
            root_dispersion: NtpDuration::from_bits_short(four(8)),
            reference_id: ReferenceId::from_bytes(four(12)),
            reference_timestamp: NtpTimestamp::from_bits(eight(16)),
            origin_timestamp: NtpTimestamp::from_bits(eight(24)),
            receive_timestamp: NtpTimestamp::from_bits(eight(32)),
            transmit_timestamp: NtpTimestamp::from_bits(eight(40)),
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
    expected_origin_timestamp: NtpTimestamp,
    /// The unique identifier the answer must carry, authenticated.
    unique_identifier: [u8; UNIQUE_IDENTIFIER],
}

/// One NTP packet: its header and its extension fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtpPacket {
    /// The header.
    header: Header,
    /// The extension fields.
    fields: Fields,
}

/// The packet `input` is, its NTS authenticator opened with `key` (RFC
/// 8915 section 5.6).
///
/// # Errors
///
/// [`Error::Unauthenticated`] where its authenticator did not open;
/// otherwise why it is not one.
pub fn read(input: &[u8], key: &Key) -> Result<NtpPacket, Error> {
    let header = input
        .first_chunk::<HEADER>()
        .map(Header::read)
        .ok_or(Error::Length)?;
    if header.version != 4 {
        return Err(Error::Version(header.version));
    }
    let (fields, authentic) = Fields::read(input, HEADER, Some(key))?;
    if authentic {
        Ok(NtpPacket { header, fields })
    } else {
        Err(Error::Unauthenticated)
    }
}

/// The packet `input` is, its NTS authenticator left shut: every field
/// untrusted and none inside the authenticator said. A server reads a
/// request so for its cookie, before it has the key the cookie holds, and
/// for the unique identifier a negative acknowledgement returns. Version 3
/// (RFC 1305) is read too, as its header alone: it has no extension
/// fields (RFC 7822 is version 4's), and what may follow its header is a
/// message authentication code under a key no server of atomos's holds.
///
/// # Errors
///
/// [`Error::Version`] for a version other than 4 or 3, [`Error::Length`]
/// for a packet of version 3 longer than its header; otherwise why it is
/// no packet.
pub fn read_unopened(input: &[u8]) -> Result<NtpPacket, Error> {
    let header = input
        .first_chunk::<HEADER>()
        .map(Header::read)
        .ok_or(Error::Length)?;
    match header.version {
        4 => {}
        3 if input.len() == HEADER => {}
        3 => return Err(Error::Length),
        version => return Err(Error::Version(version)),
    }
    let (fields, _) = Fields::read(input, HEADER, None)?;
    Ok(NtpPacket { header, fields })
}

/// What a server says of its clock in an answer (RFC 5905 section 7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    /// The leap second it announces.
    pub leap: NtpLeapIndicator,
    /// Its stratum.
    pub stratum: u8,
    /// Its clock's precision, 2^precision seconds.
    pub precision: i8,
    /// Its round trip to its reference.
    pub root_delay: NtpDuration,
    /// Its uncertainty about its reference's time.
    pub root_dispersion: NtpDuration,
    /// Its reference.
    pub reference_id: ReferenceId,
    /// When its clock was last set.
    pub reference_timestamp: NtpTimestamp,
    /// When the request reached it.
    pub receive: NtpTimestamp,
    /// When the answer leaves it.
    pub transmit: NtpTimestamp,
}

impl NtpPacket {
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
        let transmit = NtpTimestamp::random()?;
        let unique_identifier = atomos_cryptography::random::public_array::<UNIQUE_IDENTIFIER>()?;
        let length = u16::try_from(cookie.len()).unwrap_or(u16::MAX);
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
        self.answer_as(said, NtpAssociationMode::Server, cookies, key)
    }

    /// [`Self::answer`] in `mode`, which the tests set to others.
    fn answer_as(
        &self,
        said: &Answer,
        mode: NtpAssociationMode,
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
    pub fn answer_length(&self, cookies: usize, cookie: usize) -> usize {
        let identifier: Vec<ExtensionField> = self.unique_identifier().into_iter().collect();
        HEADER + Fields::sealed_length(&identifier, cookies * extension::written(cookie, 0))
    }

    /// A server's answer to this request where it came plain, without NTS
    /// (Q-263's fallback for a device that speaks none), its bytes: the
    /// header alone, mode 4 with what `said` says, in the request's
    /// version, its transmit timestamp as the origin and its poll interval
    /// -- 48 bytes, never more than the request, which is no shorter.
    #[must_use]
    pub fn plain_answer(&self, said: &Answer) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER);
        self.answering(said, NtpAssociationMode::Server)
            .write(&mut out);
        out
    }

    /// The header of an answer to this request in `mode`, saying what
    /// `said` says: the request's version and poll interval, and its
    /// transmit timestamp as the origin (RFC 5905 section 8).
    const fn answering(&self, said: &Answer, mode: NtpAssociationMode) -> Header {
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
                mode: NtpAssociationMode::Server,
                reference_id: ReferenceId::KISS_NTSN,
                origin_timestamp: self.header.transmit_timestamp,
                ..Header::request(self.header.poll, NtpTimestamp::default())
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
    pub const fn fields(&self) -> &Fields {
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
    pub const fn leap(&self) -> NtpLeapIndicator {
        self.header.leap
    }

    /// The association mode.
    #[must_use]
    pub const fn mode(&self) -> NtpAssociationMode {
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
    pub const fn root_delay(&self) -> NtpDuration {
        self.header.root_delay
    }

    /// The root dispersion.
    #[must_use]
    pub const fn root_dispersion(&self) -> NtpDuration {
        self.header.root_dispersion
    }

    /// The reference identifier.
    #[must_use]
    pub const fn reference_id(&self) -> ReferenceId {
        self.header.reference_id
    }

    /// When the request reached the server.
    #[must_use]
    pub const fn receive_timestamp(&self) -> NtpTimestamp {
        self.header.receive_timestamp
    }

    /// When the packet left its sender.
    #[must_use]
    pub const fn transmit_timestamp(&self) -> NtpTimestamp {
        self.header.transmit_timestamp
    }

    /// Whether it is a kiss code, not the time: stratum nought.
    #[must_use]
    pub fn is_kiss(&self) -> bool {
        self.header.stratum == 0
    }

    /// Whether it is the kiss `DENY`.
    #[must_use]
    pub fn is_kiss_deny(&self) -> bool {
        self.is_kiss() && self.header.reference_id == ReferenceId::KISS_DENY
    }

    /// Whether it is the kiss `RATE`.
    #[must_use]
    pub fn is_kiss_rate(&self) -> bool {
        self.is_kiss() && self.header.reference_id == ReferenceId::KISS_RATE
    }

    /// Whether it is the kiss `RSTR`.
    #[must_use]
    pub fn is_kiss_rstr(&self) -> bool {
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
    use proptest::prelude::{Strategy, any, prop_assert, prop_assert_eq, proptest};

    use super::{
        Answer, Error, ExtensionField, Fields, NtpAssociationMode, NtpLeapIndicator, NtpPacket,
        RequestIdentifier, read, read_unopened,
    };
    use crate::identifiers::ReferenceId;
    use crate::time::tests::{duration, timestamp};
    use crate::time::{NtpDuration, NtpTimestamp, PollInterval};

    /// The key both ends of the tests' sessions seal with.
    pub(crate) fn key() -> Key {
        Key::new(Algorithm::SivCmac512, atomos_secret::bytes(&[0x5A; 64])).expect("a key")
    }

    /// What a server of the tests says: stratum one, its reference the
    /// PTB's, a microsecond's precision and a sixtieth of a second's
    /// root delay and dispersion.
    pub(crate) fn said() -> Answer {
        Answer {
            leap: NtpLeapIndicator::NoWarning,
            stratum: 1,
            precision: -20,
            root_delay: duration(1 << 20),
            root_dispersion: duration(1 << 20),
            reference_id: ReferenceId::from_bytes(*b"PTB\0"),
            reference_timestamp: NtpTimestamp::default(),
            receive: NtpTimestamp::default(),
            transmit: NtpTimestamp::default(),
        }
    }

    /// The answer to `request`, sealed under `key`.
    pub(crate) fn answer(
        request: &NtpPacket,
        said: Answer,
        cookies: &[Vec<u8>],
        key: &Key,
    ) -> Vec<u8> {
        request.answer(&said, cookies, key).expect("written")
    }

    /// The answer to `request` in `mode`, sealed under the tests' key.
    pub(crate) fn answer_in(
        request: &NtpPacket,
        said: Answer,
        mode: NtpAssociationMode,
    ) -> Vec<u8> {
        request
            .answer_as(&said, mode, &[], &key())
            .expect("written")
    }

    /// The request `bytes` are, read as a server reads it.
    pub(crate) fn request(bytes: &[u8]) -> NtpPacket {
        read(bytes, &key()).expect("a request")
    }

    /// The negative acknowledgement of `request`.
    pub(crate) fn negative_acknowledgement(request: &NtpPacket) -> Vec<u8> {
        request.negative_acknowledgement().expect("written")
    }

    /// `packet` with `fields` in place of its own: a request no client of
    /// atomos's writes, for a server's tests.
    pub(crate) fn with_fields(packet: &NtpPacket, fields: Fields) -> NtpPacket {
        NtpPacket {
            fields,
            ..packet.clone()
        }
    }

    #[test]
    fn a_request_carries_its_identifier_cookie_and_placeholders_sealed() {
        let (packet, identifier) =
            NtpPacket::nts_request(vec![1; 100], 3, PollInterval::from_exponent(6))
                .expect("randomness");
        let bytes = packet.write(Some(&key())).expect("written");
        let back = read(&bytes, &key()).expect("read");
        assert_eq!(back, packet);
        assert_eq!(back.mode(), NtpAssociationMode::Client);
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

    #[test]
    fn an_answer_with_the_request_s_identifier_and_origin_answers_it() {
        let (request, identifier) =
            NtpPacket::nts_request(vec![1; 8], 1, PollInterval::default()).expect("randomness");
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
        assert_eq!(packet.leap(), NtpLeapIndicator::NoWarning);
        assert_eq!(packet.receive_timestamp(), told.receive);
        assert_eq!(packet.transmit_timestamp(), told.transmit);
        assert_eq!(packet.header.reference_timestamp, told.reference_timestamp);
        assert_eq!(packet.mode(), NtpAssociationMode::Server);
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
            NtpPacket::nts_request(vec![1; 8], 1, PollInterval::default()).expect("randomness");
        assert!(!packet.answers(&other));
        let shifted = RequestIdentifier {
            expected_origin_timestamp: timestamp(1),
            ..identifier
        };
        assert!(!packet.answers(&shifted));
    }

    #[test]
    fn an_answer_whose_identifier_is_only_untrusted_answers_nothing_but_a_negative_one() {
        let (request, identifier) =
            NtpPacket::nts_request(vec![1; 8], 0, PollInterval::default()).expect("randomness");
        // Unsealed, it carries no authenticator to fail: its fields are
        // all untrusted, and the identifier among them counts for the kiss
        // NTSN alone.
        let packet = read(&negative_acknowledgement(&request), &key()).expect("read");
        assert!(packet.is_kiss_ntsn());
        assert!(packet.answers(&identifier));
        assert!(!packet.is_kiss_deny() && !packet.is_kiss_rate() && !packet.is_kiss_rstr());
    }

    #[test]
    fn a_time_answer_with_its_identifier_untrusted_answers_nothing() {
        let (request, identifier) =
            NtpPacket::nts_request(vec![1; 8], 0, PollInterval::default()).expect("randomness");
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

    #[test]
    fn an_answer_carries_back_the_one_identifier_sent_in_the_clear_never_an_encrypted_one() {
        // RFC 8915 section 5.7: the answer's unique identifier is the
        // request's; one more, or one inside the seal, is never echoed.
        let (mut request, identifier) =
            NtpPacket::nts_request(vec![1; 8], 0, PollInterval::default()).expect("randomness");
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

    #[test]
    fn kiss_codes_are_told_apart() {
        let (request, _) =
            NtpPacket::nts_request(vec![1; 8], 0, PollInterval::default()).expect("randomness");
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

    #[test]
    fn a_server_reads_a_request_unopened_and_answers_under_the_other_key() {
        let (request, identifier) =
            NtpPacket::nts_request(vec![1; 100], 2, PollInterval::default()).expect("randomness");
        let bytes = request.write(Some(&key())).expect("written");
        // Before it has a key: the cookie and the identifier, untrusted.
        let unopened = read_unopened(&bytes).expect("read");
        assert_eq!(unopened.mode(), NtpAssociationMode::Client);
        assert_eq!(unopened.fields().authenticated, Vec::new());
        assert_eq!(unopened.fields().encrypted, Vec::new());
        assert!(
            unopened
                .fields()
                .untrusted
                .contains(&ExtensionField::Cookie(vec![1; 100]))
        );
        // A negative acknowledgement from what it could read answers.
        let refused = read(&negative_acknowledgement(&unopened), &key()).expect("read");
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

    #[test]
    fn a_packet_under_another_key_is_refused_as_unauthenticated() {
        let (request, _) =
            NtpPacket::nts_request(vec![1; 8], 0, PollInterval::default()).expect("randomness");
        let other = Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[1; 32])).expect("a key");
        let bytes = answer(&request, said(), &[vec![9]], &other);
        let error = read(&bytes, &key()).expect_err("another key");
        assert!(matches!(error, Error::Unauthenticated));
        assert!(error.to_string().contains("did not open"));
    }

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
            assert_eq!(back.mode(), NtpAssociationMode::Server);
            assert_eq!(
                back.header.origin_timestamp,
                timestamp(u64::from_be_bytes([9; 8]))
            );
            assert_eq!(back.stratum(), 1);
        }
        // Version 3 has no extension fields: what follows its header is a
        // MAC no key of the server's opens.
        let mut longer = vec![0_u8; 68];
        longer[0] = (3 << 3) | 3;
        assert!(matches!(read_unopened(&longer), Err(Error::Length)));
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

    #[test]
    fn every_mode_and_leap_reads_back_as_written() {
        for bits in 0..8u8 {
            assert_eq!(NtpAssociationMode::from_bits(bits).to_bits(), bits);
        }
        for bits in 0..4u8 {
            assert_eq!(NtpLeapIndicator::from_bits(bits).to_bits(), bits);
        }
        assert_eq!(NtpLeapIndicator::Unknown.to_bits(), 3);
        assert!(NtpLeapIndicator::Unknown.is_synchronised());
        assert!(!NtpLeapIndicator::Unsynchronised.is_synchronised());
    }

    #[test]
    fn errors_say_what_was_wrong() {
        for (error, said) in [
            (Error::Version(2), "version 2"),
            (Error::Length, "cut short"),
            (Error::Placeholder, "more than zeros"),
            (Error::Nested, "inside another"),
            (Error::Oversized { length: 70_000 }, "70000 bytes"),
            (Error::Keyless, "no NTS key"),
        ] {
            assert!(error.to_string().contains(said), "{said}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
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
            let (mut packet, _) = NtpPacket::nts_request(
                cookie, placeholders, PollInterval::from_exponent(poll)).expect("randomness");
            packet.header.stratum = stratum;
            packet.header.precision = precision;
            packet.header.transmit_timestamp = timestamp(transmit);
            packet.header.root_delay = NtpDuration::from_bits_short([0, 1, 2, 3]);
            packet.fields.encrypted =
                secret_cookies.into_iter().map(ExtensionField::Cookie).collect();
            let bytes = packet.write(Some(&key())).expect("written");
            prop_assert_eq!(read(&bytes, &key()).expect("read"), packet);
        }

        #[test]
        fn any_changed_byte_of_a_sealed_packet_is_never_read_as_authentic_and_unchanged(
            at in 0..400usize,
            flip in 1..=255u8,
        ) {
            let (request, identifier) =
                NtpPacket::nts_request(vec![4; 100], 1, PollInterval::default()).expect("randomness");
            let mut bytes = answer(&request, said(), &[vec![6; 100]], &key());
            let at = at % bytes.len();
            bytes[at] ^= flip;
            // A changed byte is refused, or read with every field untrusted:
            // never is the packet an answer to the request.
            prop_assert!(read(&bytes, &key()).map_or(true, |packet| !packet.answers(&identifier)));
        }

        #[test]
        fn an_answer_s_length_counted_is_the_length_written(
            identifier in vec(any::<u8>(), 0..80),
            cookie in 0..300usize,
            cookies in 0..10usize,
        ) {
            // The oracle is the writer itself: counted without sealing, the
            // answer is as long as the one sealed.
            let (mut request, _) =
                NtpPacket::nts_request(vec![1; 8], 0, PollInterval::default()).expect("randomness");
            request.fields.authenticated = vec![ExtensionField::UniqueIdentifier(identifier)];
            let written = request
                .answer(&said(), &vec![vec![7; cookie]; cookies], &key())
                .expect("written");
            prop_assert_eq!(request.answer_length(cookies, cookie), written.len());
        }

        #[test]
        fn reading_any_bytes_never_panics(bytes in vec(any::<u8>(), 0..300)) {
            let _ = read(&bytes, &key());
        }
    }
}
