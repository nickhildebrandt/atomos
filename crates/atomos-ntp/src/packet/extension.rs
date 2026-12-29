// SPDX-License-Identifier: Apache-2.0
//
// Follows statime-ntp 2.0.0's src/packet/extension_fields.rs (ntp-proto
// 1.9.0's, before its upstream, ntpd-rs, was renamed Statime), by the ntpd-rs
// and Statime contributors (Trifecta Tech Foundation, Tweede Golf), under
// Apache-2.0 OR MIT (ATTRIBUTION.md).

//! NTP version 4's extension fields (RFC 7822) as NTS uses them (RFC 8915 section
//! 5): the unique identifier, the cookie and its placeholder, and the
//! authenticator that seals what comes before it and carries the fields
//! only the two ends may read.

use atomos_cryptography::nts::{Key, TAG};

use super::Error;

/// The unique identifier's field type (RFC 8915 section 5.3).
const UNIQUE_IDENTIFIER: u16 = 0x0104;
/// The cookie's (section 5.4).
const COOKIE: u16 = 0x0204;
/// The cookie placeholder's (section 5.5).
const COOKIE_PLACEHOLDER: u16 = 0x0304;
/// The authenticator and encrypted fields' (section 5.6).
const AUTHENTICATOR: u16 = 0x0404;

/// How long a field's header is: its type and its length, two bytes each.
const HEADER: usize = 4;

/// How long the nonce of an authenticator written here is, as its value
/// says it: 16 bytes, RFC 8915 section 5.6's least for AES-SIV.
const NONCE_LENGTH: u16 = 16;
/// The same, as a length.
const NONCE: usize = NONCE_LENGTH as usize;

/// The shortest field RFC 7822 allows before an authenticator, and the
/// shortest of the last field of a packet without one: 16 and 28 bytes
/// (section 7.5.1.4).
const SHORTEST: usize = 16;
/// The shortest last field without an authenticator after it.
const SHORTEST_LAST: usize = 28;

/// How long a message authentication code is (RFC 7822 section 7.5.1.4;
/// RFC 5905 section 7.3): a key identifier of 4 bytes, alone in a crypto-NAK,
/// and a digest of up to 20 -- shorter than any last extension field
/// ([`SHORTEST_LAST`]), by which the section tells the two apart.
pub(super) const MESSAGE_AUTHENTICATION_CODE: std::ops::RangeInclusive<usize> = 4..=24;

/// One extension field, as NTS knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExtensionField {
    /// The unique identifier a request carries and its answer returns
    /// (RFC 8915 section 5.3): 32 random bytes of the client's.
    UniqueIdentifier(Vec<u8>),
    /// A cookie (section 5.4): the server's state, opaque to the client.
    Cookie(Vec<u8>),
    /// A placeholder (section 5.5): room for one more cookie in the
    /// answer, as long as the cookie the request carries. Its body is
    /// zeros as written here; as read, only its length counts, its
    /// contents ignored as the section bids a server.
    CookiePlaceholder {
        /// The cookie's length the placeholder holds room for.
        length: usize,
    },
    /// An authenticator left shut (section 5.6), its value as it came: what
    /// a packet read without its key carries in the authenticator's place,
    /// so that what was sealed is known to have been, and is written back
    /// as it was.
    Authenticator(Vec<u8>),
    /// A field NTS does not name, kept as it came.
    Unknown {
        /// Its type.
        type_id: u16,
        /// Its value, with the padding it came with.
        value: Vec<u8>,
    },
}

impl ExtensionField {
    /// Its type and value, as the wire carries them.
    fn parts(&self) -> (u16, Vec<u8>) {
        match self {
            Self::UniqueIdentifier(identifier) => (UNIQUE_IDENTIFIER, identifier.clone()),
            Self::Cookie(cookie) => (COOKIE, cookie.clone()),
            Self::CookiePlaceholder { length } => (COOKIE_PLACEHOLDER, vec![0; *length]),
            Self::Authenticator(value) => (AUTHENTICATOR, value.clone()),
            Self::Unknown { type_id, value } => (*type_id, value.clone()),
        }
    }

    /// The field as `out` gets it: its header, its value, and zeros up to
    /// a multiple of four bytes and at least `shortest` bytes in all.
    fn write(&self, out: &mut Vec<u8>, shortest: usize) -> Result<(), Error> {
        let (type_id, value) = self.parts();
        let length = written(value.len(), shortest);
        let written = u16::try_from(length).map_err(|_| Error::Oversized { length })?;
        out.extend_from_slice(&type_id.to_be_bytes());
        out.extend_from_slice(&written.to_be_bytes());
        out.extend_from_slice(&value);
        out.resize(out.len() + length - HEADER - value.len(), 0);
        Ok(())
    }

    /// How long its value is, without the padding the wire adds.
    fn value_length(&self) -> usize {
        match self {
            Self::UniqueIdentifier(value)
            | Self::Cookie(value)
            | Self::Authenticator(value)
            | Self::Unknown { value, .. } => value.len(),
            Self::CookiePlaceholder { length } => *length,
        }
    }

    /// The field a raw one, other than an authenticator, is: of a
    /// placeholder its length alone, its contents ignored (RFC 8915
    /// section 5.5: "aside from checking its length, MUST be ignored").
    fn decoded(raw: &Raw<'_>) -> Self {
        match raw.type_id {
            UNIQUE_IDENTIFIER => Self::UniqueIdentifier(raw.value.to_vec()),
            COOKIE => Self::Cookie(raw.value.to_vec()),
            COOKIE_PLACEHOLDER => Self::CookiePlaceholder {
                length: raw.value.len(),
            },
            type_id => Self::Unknown {
                type_id,
                value: raw.value.to_vec(),
            },
        }
    }
}

/// A packet's extension fields, by what vouches for them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Fields {
    /// The fields before an authenticator that opened: sealed, not secret.
    pub(crate) authenticated: Vec<ExtensionField>,
    /// The fields inside it: sealed and secret.
    pub(crate) encrypted: Vec<ExtensionField>,
    /// The fields nothing vouches for: those of a packet with no
    /// authenticator, and those after one.
    pub(crate) untrusted: Vec<ExtensionField>,
}

impl Fields {
    /// The fields after a packet's header, as `out` gets them: under a
    /// `key`, the authenticated ones and the authenticator sealing them and
    /// the header -- always, sealing nothing where there is nothing, so that
    /// what is written under a key is NTS's and reads as authentic -- then
    /// the untrusted ones.
    pub(super) fn write(&self, out: &mut Vec<u8>, key: Option<&Key>) -> Result<(), Error> {
        if key.is_none() && (!self.authenticated.is_empty() || !self.encrypted.is_empty()) {
            return Err(Error::Keyless);
        }
        if let Some(key) = key {
            for field in &self.authenticated {
                field.write(out, SHORTEST)?;
            }
            // RFC 8915 section 5.5: the fields inside the authenticator may
            // be as short as their content, padded to four bytes.
            let mut plaintext = Vec::new();
            for field in &self.encrypted {
                field.write(&mut plaintext, 0)?;
            }
            let nonce = atomos_cryptography::random::public_array::<NONCE>()?;
            let sealed = key.seal(&nonce, out, &plaintext)?;
            let mut value = Vec::new();
            value.extend_from_slice(&NONCE_LENGTH.to_be_bytes());
            let sealed_length = u16::try_from(sealed.len()).map_err(|_| Error::Oversized {
                length: sealed.len(),
            })?;
            value.extend_from_slice(&sealed_length.to_be_bytes());
            value.extend_from_slice(&nonce);
            value.extend_from_slice(&sealed);
            value.resize(value.len().next_multiple_of(4), 0);
            ExtensionField::Unknown {
                type_id: AUTHENTICATOR,
                value,
            }
            .write(out, 0)?;
        }
        let last = self.untrusted.len().saturating_sub(1);
        for (index, field) in self.untrusted.iter().enumerate() {
            field.write(
                out,
                if index == last {
                    SHORTEST_LAST
                } else {
                    SHORTEST
                },
            )?;
        }
        Ok(())
    }

    /// How long the fields are on the wire where `authenticated` precede an
    /// authenticator whose secret fields take `secret` bytes as written
    /// inside it -- each [`written`] with no least length --, and nothing
    /// follows it: what [`Fields::write`] writes of them, counted without
    /// sealing anything.
    pub(super) fn sealed_length(authenticated: &[ExtensionField], secret: usize) -> usize {
        let before: usize = authenticated
            .iter()
            .map(|field| written(field.value_length(), SHORTEST))
            .sum();
        // The authenticator's value: the two lengths, the nonce, and the
        // tag before the ciphertext, which is as long as the plaintext.
        let value = (4 + NONCE + TAG + secret).next_multiple_of(4);
        before + written(value, 0)
    }

    /// The fields of `packet` after its header of `header` bytes, its
    /// authenticator opened with `key`, and what vouches for them. Where it
    /// did not open, or there is no key to open it with, the fields are
    /// said all the same -- every one of them untrusted, the authenticator
    /// among them as it came -- and [`Seal::Unopened`] beside them. The
    /// fields are framed whole first ([`framed`]), so that a packet that
    /// is refused for its framing costs no opening.
    pub(super) fn read(
        packet: &[u8],
        header: usize,
        key: Option<&Key>,
    ) -> Result<(Self, Seal), Error> {
        let mut fields = Self::default();
        let mut seal = Seal::Absent;
        for (offset, raw) in framed(packet, header)? {
            if raw.type_id != AUTHENTICATOR {
                fields.untrusted.push(ExtensionField::decoded(&raw));
                continue;
            }
            let opened = match key {
                Some(key) => open(&raw, &packet[..offset], key)?,
                None => None,
            };
            if let Some(Opened { encrypted, room }) = opened {
                fields.encrypted = encrypted;
                fields.authenticated = std::mem::take(&mut fields.untrusted);
                seal = Seal::Opened { nonce_room: room };
            } else {
                fields
                    .untrusted
                    .push(ExtensionField::Authenticator(raw.value.to_vec()));
                seal = Seal::Unopened;
            }
        }
        Ok((fields, seal))
    }
}

/// The fields of `packet` after its header of `header` bytes, each beside
/// where it begins, framed before any is opened: refused where a message
/// authentication code follows the header or the last field ([`trailing`])
/// and at a second authenticator (RFC 8915 section 5.7: a packet carries
/// exactly one), so that a packet costs one opening at most, however many
/// it carries.
fn framed(packet: &[u8], header: usize) -> Result<Vec<(usize, Raw<'_>)>, Error> {
    let mut raws = Vec::new();
    let mut authenticated = false;
    let mut offset = header;
    while offset < packet.len() {
        let left = packet.len() - offset;
        if left < SHORTEST_LAST {
            return Err(trailing(left));
        }
        let raw = Raw::read(&packet[offset..])?;
        if raw.type_id == AUTHENTICATOR && std::mem::replace(&mut authenticated, true) {
            return Err(Error::SecondAuthenticator);
        }
        let length = raw.length;
        raws.push((offset, raw));
        offset += length;
    }
    Ok(raws)
}

/// Why `left` bytes after a packet's header or its last field, fewer than
/// a last field takes ([`SHORTEST_LAST`]), are no field: a message
/// authentication code where they are as long as one is
/// ([`MESSAGE_AUTHENTICATION_CODE`]) -- RFC 7822 section 7.5.1.4 tells
/// one from an extension field by its length so --, and a field cut
/// short otherwise.
pub(super) fn trailing(left: usize) -> Error {
    if MESSAGE_AUTHENTICATION_CODE.contains(&left) {
        Error::MessageAuthenticationCode { length: left }
    } else {
        Error::Length
    }
}

/// What vouches for a packet's fields, as they were read: the one answer
/// to whether a packet is authentic, which every reader takes from here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Seal {
    /// The packet carries no authenticator: nothing vouches for it.
    Absent,
    /// Its authenticator did not open, or was not opened.
    Unopened,
    /// Its authenticator opened under the key.
    Opened {
        /// The room it gave its nonce: the nonce's padded length and the
        /// additional padding after the ciphertext together (RFC 8915
        /// section 5.6, `N_LEN` and the Additional Padding field).
        nonce_room: usize,
    },
}

/// How many bytes a field of a value `value` bytes long takes on the wire:
/// its header and the value, padded with zeros to a multiple of four bytes
/// and to at least `shortest` in all (RFC 7822 section 7.5.1.4).
pub(super) fn written(value: usize, shortest: usize) -> usize {
    (HEADER + value).max(shortest).next_multiple_of(4)
}

/// An authenticator opened: the fields it carries, and the room it gave
/// its nonce (see [`Seal::Opened`]).
struct Opened {
    /// The fields it carries, secret.
    encrypted: Vec<ExtensionField>,
    /// The nonce's padded length and the additional padding together.
    room: usize,
}

/// The authenticator `raw` opened with `key` over `associated`, the packet
/// before it; none where it did not open.
fn open(raw: &Raw<'_>, associated: &[u8], key: &Key) -> Result<Option<Opened>, Error> {
    let [n0, n1, c0, c1, rest @ ..] = raw.value else {
        return Err(Error::Length);
    };
    let nonce_length = usize::from(u16::from_be_bytes([*n0, *n1]));
    let sealed_length = usize::from(u16::from_be_bytes([*c0, *c1]));
    let nonce = rest.get(..nonce_length).ok_or(Error::Length)?;
    let start = nonce_length.next_multiple_of(4);
    let sealed = rest
        .get(start..start + sealed_length)
        .ok_or(Error::Length)?;
    // What the value holds besides the two lengths and the padded
    // ciphertext: the padded nonce and the additional padding. The value
    // is a whole number of words, so the padded ciphertext fits wherever
    // the ciphertext does.
    let room = rest.len() - sealed_length.next_multiple_of(4);
    let Ok(plaintext) = key.open(nonce, associated, sealed) else {
        return Ok(None);
    };
    let mut encrypted = Vec::new();
    let mut offset = 0;
    while offset < plaintext.len() {
        let inner = Raw::read(&plaintext[offset..])?;
        if inner.type_id == AUTHENTICATOR {
            return Err(Error::Nested);
        }
        encrypted.push(ExtensionField::decoded(&inner));
        offset += inner.length;
    }
    Ok(Some(Opened { encrypted, room }))
}

/// One field as the wire frames it, not yet told apart.
struct Raw<'a> {
    /// Its type.
    type_id: u16,
    /// Its value and its padding.
    value: &'a [u8],
    /// How many bytes it takes, header included.
    length: usize,
}

impl<'a> Raw<'a> {
    /// The field at the start of `bytes`: a length of at least its header,
    /// a multiple of four, and no longer than what is there.
    fn read(bytes: &'a [u8]) -> Result<Self, Error> {
        let [t0, t1, l0, l1, ..] = *bytes else {
            return Err(Error::Length);
        };
        let length = usize::from(u16::from_be_bytes([l0, l1]));
        if length < HEADER || !length.is_multiple_of(4) {
            return Err(Error::Length);
        }
        let value = bytes.get(HEADER..length).ok_or(Error::Length)?;
        Ok(Self {
            type_id: u16::from_be_bytes([t0, t1]),
            value,
            length,
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::nts::{Algorithm, Key};

    use super::{AUTHENTICATOR, ExtensionField, Fields, Seal, written};
    use crate::packet::Error;

    fn key() -> Key {
        Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[7; 32])).expect("a key")
    }

    /// Verifies: REQ-TIME-152. Technique: partition. Oracle: specification.
    #[test]
    fn fields_are_padded_to_four_bytes_and_their_shortest_length() {
        let mut out = Vec::new();
        ExtensionField::Cookie(vec![1, 2, 3])
            .write(&mut out, 16)
            .expect("written");
        assert_eq!(out, [0x02, 0x04, 0, 16, 1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut short = Vec::new();
        ExtensionField::CookiePlaceholder { length: 5 }
            .write(&mut short, 0)
            .expect("written");
        assert_eq!(short, [0x03, 0x04, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0]);
    }

    /// Verifies: REQ-TIME-236. Technique: partition. Oracle: specification.
    #[test]
    fn a_field_longer_than_its_length_field_holds_is_refused() {
        let mut out = Vec::new();
        let error = ExtensionField::Cookie(vec![0; 70_000])
            .write(&mut out, 0)
            .expect_err("too long");
        assert!(matches!(error, Error::Oversized { length: 70_004 }));
    }

    /// Verifies: REQ-TIME-145, REQ-TIME-152. Technique: partition. Oracle: relation.
    #[test]
    fn sealed_fields_read_back_authenticated_and_encrypted() {
        let fields = Fields {
            authenticated: vec![
                ExtensionField::UniqueIdentifier(vec![9; 32]),
                ExtensionField::CookiePlaceholder { length: 64 },
            ],
            encrypted: vec![ExtensionField::Cookie(vec![5; 64])],
            untrusted: vec![
                ExtensionField::Unknown {
                    type_id: 0x1235,
                    value: vec![1; 12],
                },
                ExtensionField::Unknown {
                    type_id: 0x1234,
                    value: vec![0; 24],
                },
            ],
        };
        let mut packet = vec![0xAB; 48];
        fields.write(&mut packet, Some(&key())).expect("written");
        let (read, seal) = Fields::read(&packet, 48, Some(&key())).expect("read");
        assert_eq!(seal, Seal::Opened { nonce_room: 16 });
        assert_eq!(read, fields);
    }

    /// Verifies: REQ-TIME-61. Technique: partition. Oracle: relation.
    #[test]
    fn the_length_counted_without_sealing_is_the_length_written() {
        // The oracle is the writer: every kind of field, each padded.
        let authenticated = vec![
            ExtensionField::UniqueIdentifier(vec![9; 32]),
            ExtensionField::Cookie(vec![1; 5]),
            ExtensionField::CookiePlaceholder { length: 3 },
            ExtensionField::Unknown {
                type_id: 0x1234,
                value: vec![0; 7],
            },
        ];
        let fields = Fields {
            authenticated: authenticated.clone(),
            encrypted: vec![
                ExtensionField::Cookie(vec![5; 13]),
                ExtensionField::Cookie(vec![6; 104]),
            ],
            ..Fields::default()
        };
        let mut out = Vec::new();
        fields.write(&mut out, Some(&key())).expect("written");
        let secret = written(13, 0) + written(104, 0);
        assert_eq!(Fields::sealed_length(&authenticated, secret), out.len());
    }

    /// Verifies: REQ-TIME-5, REQ-TIME-145. Technique: partition. Oracle: specification.
    #[test]
    fn fields_under_another_key_read_as_untrusted_and_not_authentic() {
        let fields = Fields {
            authenticated: vec![ExtensionField::UniqueIdentifier(vec![9; 32])],
            ..Fields::default()
        };
        let mut packet = vec![0; 48];
        fields.write(&mut packet, Some(&key())).expect("written");
        let other = Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[8; 32])).expect("a key");
        let (read, seal) = Fields::read(&packet, 48, Some(&other)).expect("read");
        assert_eq!(seal, Seal::Unopened);
        assert_eq!(read.untrusted[..1], fields.authenticated);
        assert!(matches!(
            read.untrusted[1],
            ExtensionField::Authenticator(_)
        ));
        assert_eq!(read.authenticated, Vec::new());
    }

    /// Verifies: REQ-TIME-236. Technique: partition. Oracle: specification.
    #[test]
    fn secret_fields_longer_together_than_an_authenticator_holds_are_refused() {
        let fields = Fields {
            encrypted: vec![
                ExtensionField::Cookie(vec![1; 40_000]),
                ExtensionField::Cookie(vec![2; 40_000]),
            ],
            ..Fields::default()
        };
        let error = fields
            .write(&mut Vec::new(), Some(&key()))
            .expect_err("too long");
        // The two fields' 80008 bytes and the tag.
        assert!(matches!(error, Error::Oversized { length: 80_024 }));
        let untrusted = Fields {
            untrusted: vec![ExtensionField::Cookie(vec![1; 70_000])],
            ..Fields::default()
        };
        let error = untrusted
            .write(&mut Vec::new(), None)
            .expect_err("too long");
        assert!(matches!(error, Error::Oversized { .. }));
    }

    /// Verifies: REQ-TIME-4. Technique: partition. Oracle: specification.
    #[test]
    fn sealed_fields_need_a_key_to_be_written() {
        let fields = Fields {
            encrypted: vec![ExtensionField::Cookie(vec![1])],
            ..Fields::default()
        };
        let error = fields.write(&mut Vec::new(), None).expect_err("no key");
        assert!(matches!(error, Error::Keyless));
    }

    /// Verifies: REQ-TIME-4. Technique: decision-table. Oracle: specification.
    ///
    /// How a packet's fields are written, by three conditions: A, there
    /// are fields to authenticate; E, there are fields to encrypt; K, a key
    /// is given. The row and RFC 8915 section 5.6: what is to be sealed is
    /// written under an authenticator or not at all -- where A or E, sealed
    /// under K, and without K refused as keyless with nothing written;
    /// where neither, under K an authenticator over nothing (sealed, as
    /// `what_is_written_under_a_key_is_sealed_even_where_there_is_nothing_to_seal`
    /// holds), without K the untrusted fields alone, with no
    /// authenticator. "Sealed" is read back whole and opened under the
    /// key and not opened under another; "unsealed" is read back the same
    /// under either, with no seal. Rows: 1 A, not E, K -> sealed; 2 A, not E, not K -> keyless;
    /// 3 not A, E, K -> sealed; 4 not A, E, not K -> keyless; 5 A, E, K ->
    /// sealed; 6 A, E, not K -> keyless; 7 not A, not E, K -> sealed;
    /// 8 not A, not E, not K -> unsealed. Pairs: K decides alone in rows
    /// 1/2, 3/4, 5/6 and 7/8; A in rows 2/8; E in rows 4/8. A and E
    /// cannot decide where K (rows 1/7, 3/7): under a key the packet is
    /// sealed whatever it has to seal.
    #[test]
    fn each_condition_of_what_is_to_be_sealed_decides_how_it_is_written_alone() {
        let other = Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[8; 32])).expect("a key");
        let key = key();
        for (row, authenticate, encrypt, keyed, expected) in [
            ("1: A, not E, K", true, false, true, "sealed"),
            ("2: A, not E, not K", true, false, false, "keyless"),
            ("3: not A, E, K", false, true, true, "sealed"),
            ("4: not A, E, not K", false, true, false, "keyless"),
            ("5: A, E, K", true, true, true, "sealed"),
            ("6: A, E, not K", true, true, false, "keyless"),
            ("7: not A, not E, K", false, false, true, "sealed"),
            ("8: not A, not E, not K", false, false, false, "unsealed"),
        ] {
            let fields = Fields {
                authenticated: authenticate
                    .then(|| ExtensionField::UniqueIdentifier(vec![9; 32]))
                    .into_iter()
                    .collect(),
                encrypted: encrypt
                    .then(|| ExtensionField::Cookie(vec![5; 64]))
                    .into_iter()
                    .collect(),
                untrusted: vec![ExtensionField::Unknown {
                    type_id: 0x1234,
                    value: vec![0; 24],
                }],
            };
            let mut packet = vec![0; 48];
            let written = match fields.write(&mut packet, keyed.then_some(&key)) {
                Err(Error::Keyless) => {
                    assert_eq!(packet.len(), 48, "{row}: nothing written");
                    "keyless"
                }
                Err(error) => panic!("{row}: {}", atomos_error::said(&error)),
                Ok(()) => {
                    let (back, seal) = Fields::read(&packet, 48, Some(&key)).expect("read");
                    assert_eq!(back, fields, "{row}");
                    let (_, other_seal) = Fields::read(&packet, 48, Some(&other)).expect("read");
                    match (seal, other_seal) {
                        (super::Seal::Opened { .. }, super::Seal::Unopened) => "sealed",
                        (super::Seal::Absent, super::Seal::Absent) => "unsealed",
                        (seal, other_seal) => {
                            panic!("{row}: {seal:?} under the key, {other_seal:?} under another")
                        }
                    }
                }
            };
            assert_eq!(written, expected, "{row}");
        }
    }

    /// Verifies: REQ-TIME-151. Technique: syntax. Oracle: specification.
    #[test]
    fn what_is_written_under_a_key_is_sealed_even_where_there_is_nothing_to_seal() {
        // Verifies: a packet written under a key is NTS's and reads as
        // authentic (RFC 8915 section 5.6), found by the fuzz target
        // read_ntp_packet: an authenticator over nothing, read and written
        // again, had lost its seal. Technique: round trip. Oracle: the
        // seal read back.
        let key = key();
        let mut written = vec![0x23; 48];
        Fields::default()
            .write(&mut written, Some(&key))
            .expect("written");
        assert!(written.len() > 48);
        let (fields, seal) = Fields::read(&written, 48, Some(&key)).expect("read");
        assert_eq!(fields, Fields::default());
        assert_eq!(seal, Seal::Opened { nonce_room: 16 });
    }

    /// A field of no type NTS names, 28 bytes in all: the shortest last
    /// field (RFC 7822 section 7.5.1.4).
    fn last() -> Vec<u8> {
        [[0x20_u8, 0x05, 0, 28].as_slice(), [0; 24].as_slice()].concat()
    }

    /// The bytes of an authenticator sealed under `key` over `associated`,
    /// its nonce of 16 bytes and `padding` words of additional padding
    /// after the ciphertext of `plaintext`.
    fn authenticator(key: &Key, associated: &[u8], plaintext: &[u8], padding: usize) -> Vec<u8> {
        let nonce = [3u8; 16];
        let sealed = key.seal(&nonce, associated, plaintext).expect("sealed");
        let mut value = vec![0, 16];
        value.extend_from_slice(&u16::try_from(sealed.len()).expect("short").to_be_bytes());
        value.extend_from_slice(&nonce);
        value.extend_from_slice(&sealed);
        value.resize(value.len().next_multiple_of(4) + 4 * padding, 0);
        let mut out = Vec::new();
        ExtensionField::Unknown {
            type_id: AUTHENTICATOR,
            value,
        }
        .write(&mut out, 0)
        .expect("written");
        out
    }

    /// Verifies: REQ-TIME-151. Technique: syntax. Oracle: specification.
    #[test]
    fn malformed_framing_is_refused() {
        let key = key();
        for packet in [
            // A header cut short.
            vec![0x01, 0x04, 0],
            // A length under the header's.
            [[0x01, 0x04, 0, 2].as_slice(), &[0; 24]].concat(),
            // A length no multiple of four.
            [[0x01, 0x04, 0, 6].as_slice(), &[0; 24]].concat(),
            // A length beyond the packet.
            [[0x01, 0x04, 0, 32].as_slice(), &[0; 24]].concat(),
            // An authenticator too short for its lengths, before the last
            // field.
            [[0x04, 0x04, 0, 4].as_slice(), &last()].concat(),
            // One whose nonce runs past it.
            [[0x04, 0x04, 0, 8, 0, 16, 0, 0].as_slice(), &last()].concat(),
            // One whose sealed bytes run past it.
            [
                [0x04, 0x04, 0, 12, 0, 0, 0, 16, 0, 0, 0, 0].as_slice(),
                &last(),
            ]
            .concat(),
        ] {
            let error = Fields::read(&packet, 0, Some(&key)).expect_err("malformed");
            assert!(matches!(error, Error::Length), "{packet:?}");
        }
    }

    /// What reading `packet`'s fields after a header of 48 bytes made of
    /// it: read, or the refusal.
    fn outcome(packet: &[u8], key: Option<&Key>) -> &'static str {
        match Fields::read(packet, 48, key) {
            Ok(_) => "read",
            Err(Error::Length) => "cut short",
            Err(Error::MessageAuthenticationCode { .. }) => "mac",
            Err(Error::SecondAuthenticator) => "second authenticator",
            Err(Error::Nested) => "nested",
            Err(_) => "another refusal",
        }
    }

    /// Verifies: REQ-TIME-6. Technique: boundary. Oracle: specification.
    ///
    /// What follows a header, or the last field, by its length -- RFC 7822
    /// section 7.5.1.4 tells a message authentication code from an
    /// extension field by it: nothing, read; 1 to 3 bytes, cut short; 4
    /// (a key identifier alone, a crypto-NAK) to 24 (a key identifier and
    /// SHA-1's digest), a message authentication code, refused as one at
    /// both ends and with 5, 16 and 20 between; 25 to 27, cut short, no
    /// field being so long; 28, the shortest last field, read. After the
    /// header and after a field alike, read with a key and without.
    #[test]
    fn what_follows_the_last_field_is_told_a_message_authentication_code_by_its_length() {
        let key = key();
        for (left, expected) in [
            (0, "read"),
            (1, "cut short"),
            (3, "cut short"),
            (4, "mac"),
            (5, "mac"),
            (16, "mac"),
            (20, "mac"),
            (24, "mac"),
            (25, "cut short"),
            (27, "cut short"),
            (28, "read"),
        ] {
            let tail = if left == 28 { last() } else { vec![0xAB; left] };
            for (place, packet) in [
                ("the header", [[0x23_u8; 48].as_slice(), &tail].concat()),
                (
                    "a field",
                    [[0x23_u8; 48].as_slice(), &last(), &tail].concat(),
                ),
            ] {
                for keyed in [None, Some(&key)] {
                    assert_eq!(
                        outcome(&packet, keyed),
                        expected,
                        "after {place}, {left} bytes, keyed {}",
                        keyed.is_some()
                    );
                }
            }
        }
        let mac = [[0x23_u8; 48].as_slice(), &[0xAB; 20]].concat();
        let error = Fields::read(&mac, 48, None).expect_err("a MAC");
        assert!(matches!(
            error,
            Error::MessageAuthenticationCode { length: 20 }
        ));
        assert!(
            error
                .to_string()
                .contains("message authentication code of 20 bytes")
        );
    }

    /// Verifies: REQ-TIME-151. Technique: boundary. Oracle: specification.
    ///
    /// The authenticators a packet carries, by their count: none and one
    /// read, two and more refused at the second (RFC 8915 section 5.7:
    /// exactly one) -- before any is opened, which the first shows: sealed
    /// over a plaintext holding an authenticator, it is refused as nested
    /// where it is opened alone, and as a second authenticator where one
    /// follows it, whose framing is read first.
    #[test]
    fn a_packet_carries_one_authenticator_and_is_refused_at_the_second_before_any_opens() {
        let key = key();
        let header = [0x23_u8; 48];
        let sealed = |count: usize| {
            let mut packet = header.to_vec();
            for _ in 0..count {
                let one = authenticator(&key, &packet, &[], 0);
                packet.extend_from_slice(&one);
            }
            packet.extend_from_slice(&last());
            packet
        };
        for (count, expected) in [
            (0, "read"),
            (1, "read"),
            (2, "second authenticator"),
            (3, "second authenticator"),
            (168, "second authenticator"),
        ] {
            let packet = sealed(count);
            assert_eq!(outcome(&packet, Some(&key)), expected, "{count} keyed");
            assert_eq!(outcome(&packet, None), expected, "{count} unkeyed");
        }
        let inner = [[0x04_u8, 0x04, 0, 4].as_slice(), &[0; 24]].concat();
        let nested = [header.as_slice(), &authenticator(&key, &header, &inner, 0)].concat();
        assert_eq!(outcome(&nested, Some(&key)), "nested");
        let then_another = [nested.as_slice(), &authenticator(&key, &nested, &[], 0)].concat();
        assert_eq!(outcome(&then_another, Some(&key)), "second authenticator");
    }

    /// Verifies: REQ-TIME-237. Technique: boundary. Oracle: specification.
    ///
    /// A placeholder is read by its length alone (RFC 8915 section 5.5:
    /// "aside from checking its length, MUST be ignored by the server"):
    /// a body of zeros, one whose first or last byte alone is not nought,
    /// and one of every bit set, each read as a placeholder of its length;
    /// and its length as written, from the shortest body of a word to a
    /// cookie's of 100 bytes.
    #[test]
    fn a_placeholder_is_read_by_its_length_its_contents_ignored() {
        let mut first = [0_u8; 24];
        first[0] = 1;
        let mut final_byte = [0_u8; 24];
        final_byte[23] = 1;
        for body in [[0_u8; 24], first, final_byte, [0xFF; 24]] {
            let packet = [[0x03_u8, 0x04, 0, 28].as_slice(), &body].concat();
            let (read, seal) = Fields::read(&packet, 0, None).expect("read");
            assert_eq!(seal, Seal::Absent);
            assert_eq!(
                read.untrusted,
                [ExtensionField::CookiePlaceholder { length: 24 }],
                "{body:?}"
            );
        }
        for length in [4, 24, 100] {
            let mut packet = Vec::new();
            ExtensionField::CookiePlaceholder { length }
                .write(&mut packet, 28)
                .expect("written");
            let (read, _) = Fields::read(&packet, 0, None).expect("read");
            assert_eq!(
                read.untrusted,
                [ExtensionField::CookiePlaceholder {
                    length: written(length, 28) - 4
                }],
                "{length}"
            );
        }
    }

    /// Verifies: REQ-TIME-5, REQ-TIME-145. Technique: state-transition. Oracle: specification.
    ///
    /// What vouches for a packet (RFC 8915 section 5.6), its seal's three
    /// states: none carried -- absent; one that opens -- opened, with the
    /// room it gave its nonce, 16 bytes, or 20 with a word of additional
    /// padding; one under another key -- unopened. Read without a key, the
    /// authenticator is kept as it came and written back the same.
    #[test]
    fn a_packet_is_authentic_only_where_its_authenticator_opened() {
        let key = key();
        let (_, seal) = Fields::read(&last(), 0, Some(&key)).expect("read");
        assert_eq!(seal, Seal::Absent);
        for (padding, room) in [(0, 16), (1, 20)] {
            let packet = authenticator(&key, &[], &[], padding);
            let (_, seal) = Fields::read(&packet, 0, Some(&key)).expect("read");
            assert_eq!(seal, Seal::Opened { nonce_room: room }, "{padding}");
        }
        let other = Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[8; 32])).expect("a key");
        let foreign = authenticator(&other, &[], &[], 0);
        let (_, seal) = Fields::read(&foreign, 0, Some(&key)).expect("read");
        assert_eq!(seal, Seal::Unopened);
        let (read, seal) = Fields::read(&foreign, 0, None).expect("read");
        assert_eq!(seal, Seal::Unopened);
        let mut again = Vec::new();
        read.write(&mut again, None).expect("written");
        assert_eq!(again, foreign);
    }

    /// Verifies: REQ-TIME-151. Technique: syntax. Oracle: specification.
    #[test]
    fn an_authenticator_inside_an_authenticator_is_refused() {
        let key = key();
        let fields = Fields {
            encrypted: vec![ExtensionField::Unknown {
                type_id: AUTHENTICATOR,
                value: vec![0; 4],
            }],
            ..Fields::default()
        };
        let mut packet = Vec::new();
        fields.write(&mut packet, Some(&key)).expect("written");
        let error = Fields::read(&packet, 0, Some(&key)).expect_err("nested");
        assert!(matches!(error, Error::Nested));
    }

    /// Verifies: REQ-TIME-151. Technique: syntax. Oracle: specification.
    #[test]
    fn malformed_sealed_content_is_refused() {
        let key = key();
        // An authenticator over a plaintext whose field is cut short.
        let nonce = [3u8; 16];
        let sealed = key.seal(&nonce, &[], &[0x02, 0x04, 0]).expect("sealed");
        let mut value = vec![0, 16];
        value.extend_from_slice(&u16::try_from(sealed.len()).expect("short").to_be_bytes());
        value.extend_from_slice(&nonce);
        value.extend_from_slice(&sealed);
        value.resize(value.len().next_multiple_of(4), 0);
        let mut packet = Vec::new();
        ExtensionField::Unknown {
            type_id: AUTHENTICATOR,
            value,
        }
        .write(&mut packet, 0)
        .expect("written");
        let error = Fields::read(&packet, 0, Some(&key)).expect_err("cut short");
        assert!(matches!(error, Error::Length));
    }
}
