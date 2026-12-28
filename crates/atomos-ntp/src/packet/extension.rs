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

    /// The fields of `packet` after its header of `header` bytes, each
    /// authenticator opened with `key`, and what vouches for them. Where
    /// one did not open, or there is no key to open it with, the fields are
    /// said all the same -- every one of them untrusted, the authenticator
    /// among them as it came -- and [`Seal::Unopened`] beside them.
    pub(super) fn read(
        packet: &[u8],
        header: usize,
        key: Option<&Key>,
    ) -> Result<(Self, Seal), Error> {
        let mut fields = Self::default();
        let mut seal = Seal::Absent;
        let mut offset = header;
        while offset < packet.len() {
            let raw = Raw::read(&packet[offset..])?;
            if raw.type_id == AUTHENTICATOR {
                let opened = match key {
                    Some(key) => open(&raw, &packet[..offset], key)?,
                    None => None,
                };
                if let Some(Opened { encrypted, room }) = opened {
                    fields.encrypted.extend(encrypted);
                    fields.authenticated.append(&mut fields.untrusted);
                    seal = seal.opened(room);
                } else {
                    fields
                        .untrusted
                        .push(ExtensionField::Authenticator(raw.value.to_vec()));
                    seal = Seal::Unopened;
                }
            } else {
                fields.untrusted.push(ExtensionField::decoded(&raw));
            }
            offset += raw.length;
        }
        Ok((fields, seal))
    }
}

/// What vouches for a packet's fields, as they were read: the one answer
/// to whether a packet is authentic, which every reader takes from here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Seal {
    /// The packet carries no authenticator: nothing vouches for it.
    Absent,
    /// An authenticator it carries did not open, or was not opened.
    Unopened,
    /// Every authenticator it carries opened under the key.
    Opened {
        /// The least room any of them gave its nonce: the nonce's padded
        /// length and the additional padding after the ciphertext together
        /// (RFC 8915 section 5.6, `N_LEN` and the Additional Padding field).
        nonce_room: usize,
    },
}

impl Seal {
    /// What vouches once one more authenticator opened, giving its nonce
    /// `nonce_room`: the least room of all that opened; an unopened one
    /// before it leaves the packet unopened.
    fn opened(self, nonce_room: usize) -> Self {
        match self {
            Self::Absent => Self::Opened { nonce_room },
            Self::Opened { nonce_room: before } => Self::Opened {
                nonce_room: before.min(nonce_room),
            },
            Self::Unopened => Self::Unopened,
        }
    }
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

    /// Verifies: REQ-TIME-151, REQ-TIME-214. Technique: syntax. Oracle: specification.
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

    #[test]
    fn malformed_framing_is_refused() {
        let key = key();
        for packet in [
            // A header cut short.
            vec![0x01, 0x04, 0],
            // A length under the header's.
            vec![0x01, 0x04, 0, 2],
            // A length no multiple of four.
            vec![0x01, 0x04, 0, 6, 0, 0],
            // A length beyond the packet.
            vec![0x01, 0x04, 0, 16, 0, 0, 0, 0],
            // An authenticator too short for its lengths.
            vec![0x04, 0x04, 0, 4],
            // An authenticator whose nonce runs past it.
            vec![0x04, 0x04, 0, 8, 0, 16, 0, 0],
            // One whose sealed bytes run past it.
            vec![0x04, 0x04, 0, 12, 0, 0, 0, 16, 0, 0, 0, 0],
        ] {
            let error = Fields::read(&packet, 0, Some(&key)).expect_err("malformed");
            assert!(matches!(error, Error::Length), "{packet:?}");
        }
    }

    #[test]
    fn a_placeholder_is_read_by_its_length_its_contents_ignored() {
        // Verifies: RFC 8915 section 5.5 ("aside from checking its length,
        // MUST be ignored by the server"). Technique: partition -- a body of
        // zeros and one of anything else. Oracle: the section's text.
        for body in [[0_u8; 12], [0xA5; 12]] {
            let mut packet = vec![0x03, 0x04, 0, 16];
            packet.extend_from_slice(&body);
            let (read, seal) = Fields::read(&packet, 0, None).expect("read");
            assert_eq!(seal, Seal::Absent);
            assert_eq!(
                read.untrusted,
                [ExtensionField::CookiePlaceholder { length: 12 }]
            );
        }
    }

    #[test]
    fn a_packet_is_authentic_only_where_every_authenticator_opened() {
        // Verifies: RFC 8915 section 5.6 -- what vouches for a packet is an
        // authenticator that opened. Technique: state transition over the
        // seal's three states. Oracle: the section's rule, written as the
        // table below.
        let key = key();
        let sealed = |before: &mut Vec<u8>| {
            Fields {
                authenticated: vec![ExtensionField::UniqueIdentifier(vec![9; 32])],
                ..Fields::default()
            }
            .write(before, Some(&key))
            .expect("written");
        };
        // None: nothing vouches.
        let (_, seal) = Fields::read(
            &[0x12, 0x34, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            0,
            Some(&key),
        )
        .expect("read");
        assert_eq!(seal, Seal::Absent);
        // Two that open: the least room either gave its nonce -- 16 before
        // one of 20, its ciphertext followed by a word of additional
        // padding.
        let mut two = Vec::new();
        sealed(&mut two);
        let nonce = [3u8; 16];
        let ciphertext = key.seal(&nonce, &two, &[]).expect("sealed");
        let mut value = vec![0, 16];
        value.extend_from_slice(
            &u16::try_from(ciphertext.len())
                .expect("short")
                .to_be_bytes(),
        );
        value.extend_from_slice(&nonce);
        value.extend_from_slice(&ciphertext);
        value.resize(value.len().next_multiple_of(4) + 4, 0);
        ExtensionField::Unknown {
            type_id: AUTHENTICATOR,
            value,
        }
        .write(&mut two, 0)
        .expect("written");
        let (_, seal) = Fields::read(&two, 0, Some(&key)).expect("read");
        assert_eq!(seal, Seal::Opened { nonce_room: 16 });
        // One that did not open before one that did: unopened still.
        let other = Key::new(Algorithm::SivCmac256, atomos_secret::bytes(&[8; 32])).expect("a key");
        let mut mixed = Vec::new();
        Fields {
            authenticated: vec![ExtensionField::UniqueIdentifier(vec![9; 32])],
            ..Fields::default()
        }
        .write(&mut mixed, Some(&other))
        .expect("written");
        sealed(&mut mixed);
        let (_, seal) = Fields::read(&mixed, 0, Some(&key)).expect("read");
        assert_eq!(seal, Seal::Unopened);
        // Read without a key, an authenticator is kept as it came.
        let (read, seal) = Fields::read(&two, 0, None).expect("read");
        assert_eq!(seal, Seal::Unopened);
        let mut again = Vec::new();
        read.write(&mut again, None).expect("written");
        assert_eq!(again, two);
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
