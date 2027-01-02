// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! An NTP request as a server reads and answers it (RFC 5905 section 8,
//! RFC 8915 section 5.7).
//!
//! - A request of mode 3 over NTS -- its one unique identifier, one
//!   cookie, placeholders, and an authenticator -- is answered where the
//!   cookie opens under the server's keys ([`KeySet`]) and its
//!   authenticator under the session's client-to-server key: the time, the
//!   unique identifier back, and one new cookie for the cookie and each
//!   placeholder it carried -- [`COOKIES`] at most, as many as a client
//!   keeps, and only as many as the request's length has room for, counted
//!   before any is sealed -- sealed under the server-to-client key. A
//!   cookie that does not open, or an authenticator that does not, is
//!   answered with NTS's negative acknowledgement, the kiss `NTSN`.
//! - No answer is longer than its request (RFC 8915 section 5.7: no
//!   amplification): every reply passes one bound, and one longer is
//!   dropped.
//! - A request of mode 3 without any of NTS's fields -- no unique
//!   identifier, cookie, placeholder or authenticator -- is answered plain,
//!   unsigned, in its own version, 4 or 3 -- the fallback for the devices of
//!   a network that speak no NTS (Q-263); atomos's own machines ask over NTS
//!   alone. Any one of NTS's fields makes a request NTS's, answered over NTS
//!   or not at all.
//! - Anything else -- another mode, a control message (modes 6 and 7), a
//!   packet cut short, NTS's fields in a shape no client sends (a
//!   placeholder of another length than the cookie's, RFC 8915 section
//!   5.5; a nonce with too little room, section 5.6) -- is no request, and
//!   is dropped unanswered.

use atomos_cryptography::nts;

use super::cookie::{self, KeySet, Unopened};
use super::key_exchange::COOKIES;
use crate::packet::{self, Answer, AssociationMode, ExtensionField, Packet};

/// The shortest unique identifier a request carries: RFC 8915 section 5.3's
/// 32 bytes.
const UNIQUE_IDENTIFIER: usize = 32;

atomos_error::error! {
    /// Why a datagram is no request this server answers: each dropped, without
    /// an answer.
    #[derive(Debug)]
    pub enum Error {
        /// No NTP packet of a version the server reads.
        #[error("no NTP packet of version 4 or 3")]
        Packet(#[source] packet::Error),
        /// Not of mode 3, a client's.
        #[error("a packet of mode {mode:?}, where a request is of the client's")]
        Mode {
            /// Its mode.
            mode: AssociationMode,
        },
        /// NTS's fields with no cookie or more than one (RFC 8915 section 5.7).
        #[error("NTS's fields with {count} cookie(s), where a request carries one")]
        Cookies {
            /// How many it carried.
            count: usize,
        },
        /// NTS's fields without exactly one unique identifier, of 32 bytes or
        /// more and outside the encrypted fields (RFC 8915 sections 5.3 and
        /// 5.7): none, one shorter, more than one, or one inside the seal.
        #[error("NTS's fields without exactly one unique identifier of 32 bytes or more in the clear")]
        Identifier,
        /// The cookie opened and the request did not read under its key as a
        /// packet: an authenticator that holds an authenticator, or one whose
        /// nonce has too little room (RFC 8915 section 5.6).
        #[error("a request whose sealed fields are no fields")]
        Sealed(#[source] packet::Error),
        /// A placeholder whose length is not the cookie's (RFC 8915 section
        /// 5.5: "MUST be the same as the body length of the NTS Cookie").
        #[error("an NTS cookie placeholder of {placeholder} bytes beside a cookie of {cookie}")]
        Placeholder {
            /// The placeholder's length.
            placeholder: usize,
            /// The cookie's.
            cookie: usize,
        },
        /// A session's key, or a new cookie, could not be made.
        #[error("no key or cookie of the session could be made")]
        Keys(#[source] nts::Error),
        /// A new cookie could not be sealed.
        #[error("no new cookie could be sealed")]
        Cookie(#[source] cookie::Error),
        /// The answer could not be written.
        #[error("the answer could not be written")]
        Unwritten(#[source] packet::Error),
        /// The answer would be longer than the request (RFC 8915 section 5.7:
        /// no amplification).
        #[error("an answer of {answer} bytes to a request of {request}")]
        Amplifying {
            /// The answer's length.
            answer: usize,
            /// The request's.
            request: usize,
        },
    }
}

atomos_error::error! {
    /// Why a request over NTS was answered with the negative acknowledgement.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Refusal {
        /// Its cookie did not open.
        #[error(transparent)]
        Cookie(#[from] Unopened),
        /// Its cookie opened, and its authenticator did not under the session's
        /// key, or its unique identifier was not under it.
        #[error("a request not authenticated under its cookie's key")]
        Unauthenticated,
    }
}

/// A request, as read.
#[derive(Debug)]
pub enum Request<'a> {
    /// Over NTS: the packet read with its authenticator shut, the one
    /// cookie it carries, and its bytes, read again under the cookie's key.
    Nts {
        /// The packet, every field untrusted.
        packet: Packet,
        /// The cookie.
        cookie: Vec<u8>,
        /// The request's bytes.
        bytes: &'a [u8],
    },
    /// Plain NTP, version 4 or 3.
    Plain {
        /// The packet.
        packet: Packet,
        /// The request's bytes.
        bytes: &'a [u8],
    },
}

/// What a request is answered with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// The time.
    Time(Vec<u8>),
    /// NTS's negative acknowledgement, and why.
    Refused {
        /// Its bytes.
        bytes: Vec<u8>,
        /// Why the request was refused.
        why: Refusal,
    },
}

/// The request `input` is.
///
/// # Errors
///
/// [`Error`]: why it is none, and is dropped.
pub fn read(input: &[u8]) -> Result<Request<'_>, Error> {
    let packet = packet::read_unopened(input).map_err(Error::Packet)?;
    if packet.mode() != AssociationMode::Client {
        return Err(Error::Mode {
            mode: packet.mode(),
        });
    }
    let fields = &packet.fields().untrusted;
    let mut cookies = fields.iter().filter_map(|field| match field {
        ExtensionField::Cookie(cookie) => Some(cookie),
        _ => None,
    });
    let first = cookies.next().cloned();
    let count = usize::from(first.is_some()) + cookies.count();
    let identifiers: Vec<usize> = fields
        .iter()
        .filter_map(|field| match field {
            ExtensionField::UniqueIdentifier(identifier) => Some(identifier.len()),
            _ => None,
        })
        .collect();
    let other_nts = fields.iter().any(|field| {
        matches!(
            field,
            ExtensionField::CookiePlaceholder { .. } | ExtensionField::Authenticator(_)
        )
    });
    match first {
        None if identifiers.is_empty() && !other_nts => Ok(Request::Plain {
            packet,
            bytes: input,
        }),
        Some(cookie) if count == 1 => {
            if !matches!(identifiers[..], [length] if length >= UNIQUE_IDENTIFIER) {
                return Err(Error::Identifier);
            }
            Ok(Request::Nts {
                packet,
                cookie,
                bytes: input,
            })
        }
        _ => Err(Error::Cookies { count }),
    }
}

impl Request<'_> {
    /// The reply to it, saying what `said` says of the server's clock --
    /// its receive and transmit timestamps among it -- and, over NTS, with
    /// the session `keys` open and new cookies seal: never longer than the
    /// request.
    ///
    /// # Errors
    ///
    /// [`Error`]: why it is dropped instead.
    pub fn answer(&self, keys: &KeySet, said: &Answer) -> Result<Reply, Error> {
        let (reply, bytes) = match self {
            Self::Plain { packet, bytes } => (Reply::Time(packet.plain_answer(said)), bytes),
            Self::Nts {
                packet,
                cookie,
                bytes,
            } => (answered(packet, cookie, bytes, keys, said)?, bytes),
        };
        unamplified(reply, bytes.len())
    }
}

/// `reply`, where it is no longer than the request of `request` bytes it
/// answers (RFC 8915 section 5.7): the one bound every reply passes,
/// whatever made it -- so that no forged source is ever sent more than it
/// sent.
///
/// # Errors
///
/// [`Error::Amplifying`] for a longer one, which is dropped.
fn unamplified(reply: Reply, request: usize) -> Result<Reply, Error> {
    let (Reply::Time(bytes) | Reply::Refused { bytes, .. }) = &reply;
    if bytes.len() > request {
        return Err(Error::Amplifying {
            answer: bytes.len(),
            request,
        });
    }
    Ok(reply)
}

/// The reply to the request over NTS `bytes` are, `unopened` as read with
/// its authenticator shut, carrying `cookie`.
fn answered(
    unopened: &Packet,
    cookie: &[u8],
    bytes: &[u8],
    keys: &KeySet,
    said: &Answer,
) -> Result<Reply, Error> {
    let refused = |why: Refusal| {
        unopened
            .negative_acknowledgement()
            .map(|bytes| Reply::Refused { bytes, why })
            .map_err(Error::Unwritten)
    };
    let session = match keys.open(cookie) {
        Ok(session) => session,
        Err(why) => return refused(Refusal::Cookie(why)),
    };
    let opened = match packet::read(bytes, &session.client_to_server().map_err(Error::Keys)?) {
        Ok(opened) => opened,
        Err(packet::Error::Unauthenticated | packet::Error::Unsealed) => {
            return refused(Refusal::Unauthenticated);
        }
        Err(error) => return Err(Error::Sealed(error)),
    };
    let is_identifier =
        |field: &ExtensionField| matches!(field, ExtensionField::UniqueIdentifier(_));
    // The one identifier read is in the clear: one more inside the seal is
    // a request no client sends, which an answer must not echo.
    if opened.fields().encrypted.iter().any(is_identifier) {
        return Err(Error::Identifier);
    }
    let authenticated = &opened.fields().authenticated;
    if !authenticated.iter().any(is_identifier) {
        return refused(Refusal::Unauthenticated);
    }
    // The placeholders that count are those the seal vouches for, before
    // it or inside it (RFC 8915 section 5.7: "MUST be authenticated and MAY
    // be encrypted"); each as long as the cookie, or the request is none.
    let mut placeholders = 0;
    for field in authenticated.iter().chain(&opened.fields().encrypted) {
        if let ExtensionField::CookiePlaceholder { length } = field {
            if *length != cookie.len() {
                return Err(Error::Placeholder {
                    placeholder: *length,
                    cookie: cookie.len(),
                });
            }
            placeholders += 1;
        }
    }
    // As many cookies as the request asked for, a client keeps, and its
    // length has room for -- an answer is never longer than its request
    // (RFC 8915 section 5.7) -- counted before any is sealed: so that a
    // request costs at most [`COOKIES`] seals, whatever it carries.
    let length = cookie::length(session.algorithm());
    let count = (0..=COOKIES.min(1 + placeholders))
        .rev()
        .find(|count| opened.answer_length(*count, length) <= bytes.len())
        .unwrap_or(0);
    let cookies = (0..count)
        .map(|_| keys.seal(&session))
        .collect::<Result<Vec<_>, _>>()
        .map_err(Error::Cookie)?;
    let sealing = session.server_to_client().map_err(Error::Keys)?;
    opened
        .answer(said, &cookies, &sealing)
        .map(Reply::Time)
        .map_err(Error::Unwritten)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::time::Instant;

    use atomos_cryptography::nts::{Algorithm, Key};
    use atomos_secret as secret;
    use proptest::prelude::{prop_assert, proptest};

    use super::{Error, Refusal, Reply, Request, read, unamplified};
    use crate::identifiers::ReferenceId;
    use crate::key_exchange::Direction;
    use crate::packet::tests::{said, with_fields};
    use crate::packet::{
        self, Answer, AssociationMode, ExtensionField, Fields, LeapIndicator, Packet,
    };
    use crate::server::cookie::{KeySet, ROTATED_EVERY, SessionKeys, Unopened};
    use crate::server::key_exchange::COOKIES;
    use crate::time::{PollInterval, Timestamp};

    /// A session of AES-SIV-CMAC-256, and its two keys.
    fn session() -> (SessionKeys, Key, Key) {
        let (client, server) = (secret::bytes(&[1; 32]), secret::bytes(&[2; 32]));
        let Ok(keys) = SessionKeys::drawn(Algorithm::SivCmac256, |direction, key| {
            key.copy_from_slice(match direction {
                Direction::ClientToServer => client.expose_secret(),
                Direction::ServerToClient => server.expose_secret(),
            });
            Ok::<(), Infallible>(())
        });
        (
            keys,
            Key::new(Algorithm::SivCmac256, client).expect("a key"),
            Key::new(Algorithm::SivCmac256, server).expect("a key"),
        )
    }

    /// A client's request over NTS, `placeholders` beside its cookie of
    /// `keys`, sealed under `sealing`: its bytes and what the answer must
    /// carry.
    fn request(
        keys: &KeySet,
        session: &SessionKeys,
        placeholders: u8,
        sealing: &Key,
    ) -> (Vec<u8>, packet::RequestIdentifier) {
        let cookie = keys.seal(session).expect("a cookie");
        let (packet, identifier) =
            Packet::nts_request(cookie, placeholders, PollInterval::default()).expect("randomness");
        (packet.write(Some(sealing)).expect("written"), identifier)
    }

    /// A client's request over NTS with a cookie of `keys` and no
    /// placeholder, cut before its authenticator: its header, unique
    /// identifier and cookie as the wire carries them -- for fields after
    /// them a client of atomos's never writes.
    fn unsealed(keys: &KeySet, session: &SessionKeys) -> (Vec<u8>, packet::RequestIdentifier) {
        let cookie = keys.seal(session).expect("a cookie");
        let (packet, identifier) =
            Packet::nts_request(cookie, 0, PollInterval::default()).expect("randomness");
        let mut bytes = packet
            .write(Some(&session.client_to_server().expect("a key")))
            .expect("written");
        // The authenticator of no secret field: its header, the lengths,
        // the nonce and the tag.
        bytes.truncate(bytes.len() - (4 + 4 + 16 + 16));
        (bytes, identifier)
    }

    /// `before` -- a request up to its authenticator -- with the
    /// authenticator sealing it under `key` and carrying `encrypted`, the
    /// secret fields as the wire frames them (RFC 8915 section 5.6).
    fn sealed(before: &[u8], encrypted: &[u8], key: &Key) -> Vec<u8> {
        let nonce = [3_u8; 16];
        let seal = key.seal(&nonce, before, encrypted).expect("sealed");
        let length = u16::try_from(4 + 4 + nonce.len() + seal.len()).expect("short");
        let mut bytes = before.to_vec();
        bytes.extend_from_slice(&[0x04, 0x04]);
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&16_u16.to_be_bytes());
        bytes.extend_from_slice(&u16::try_from(seal.len()).expect("short").to_be_bytes());
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&seal);
        bytes
    }

    /// `before` with an authenticator of no secret field sealing it under
    /// `key`, its nonce `nonce` octets long and `padding` octets of
    /// additional padding after the ciphertext (RFC 8915 section 5.6).
    fn sealed_with(before: &[u8], key: &Key, nonce: usize, padding: usize) -> Vec<u8> {
        let drawn = vec![3_u8; nonce];
        let seal = key.seal(&drawn, before, &[]).expect("sealed");
        let value = 4 + nonce.next_multiple_of(4) + seal.len().next_multiple_of(4) + padding;
        let mut bytes = before.to_vec();
        bytes.extend_from_slice(&[0x04, 0x04]);
        bytes.extend_from_slice(&u16::try_from(4 + value).expect("short").to_be_bytes());
        bytes.extend_from_slice(&u16::try_from(nonce).expect("short").to_be_bytes());
        bytes.extend_from_slice(&u16::try_from(seal.len()).expect("short").to_be_bytes());
        bytes.extend_from_slice(&drawn);
        bytes.resize(bytes.len() + nonce.next_multiple_of(4) - nonce, 0);
        bytes.extend_from_slice(&seal);
        bytes.resize(
            bytes.len() + seal.len().next_multiple_of(4) - seal.len() + padding,
            0,
        );
        bytes
    }

    /// Verifies: REQ-TIME-61. Technique: partition. Oracle: specification.
    #[test]
    fn unique_identifiers_inside_the_authenticator_are_dropped_never_echoed() {
        // RFC 8915 section 5.7: a request's one unique identifier is
        // authenticated and not encrypted. A hundred empty ones inside the
        // seal cost the request 4 bytes each and would cost an answer that
        // echoed them 16: an amplifier for a forged source.
        let keys = KeySet::new(Instant::now(), ROTATED_EVERY).expect("keys");
        let (session, client, _) = session();
        let (before, _) = unsealed(&keys, &session);
        let bytes = sealed(&before, &[0x01, 0x04, 0, 4].repeat(100), &client);
        let error = read(&bytes)
            .expect("a request")
            .answer(&keys, &said())
            .expect_err("dropped");
        assert!(
            matches!(error, Error::Identifier),
            "{}",
            atomos_error::said(&error)
        );
        // One empty identifier inside it, beside the authenticated one, as
        // well.
        let bytes = sealed(&before, &[0x01, 0x04, 0, 4], &client);
        let error = read(&bytes)
            .expect("a request")
            .answer(&keys, &said())
            .expect_err("dropped");
        assert!(
            matches!(error, Error::Identifier),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-TIME-61. Technique: partition. Oracle: specification.
    #[test]
    fn a_request_asks_for_at_most_eight_cookies_however_many_placeholders_it_carries() {
        // Twelve placeholders, each as long as the cookie (RFC 8915 section
        // 5.5): room for thirteen cookies, of which eight are sealed, as
        // many as a client keeps (section 5.7).
        let keys = KeySet::new(Instant::now(), ROTATED_EVERY).expect("keys");
        let (session, client, server) = session();
        let (mut before, identifier) = unsealed(&keys, &session);
        let mut placeholder = vec![0x03, 0x04, 0, 108];
        placeholder.resize(108, 0);
        before.extend_from_slice(&placeholder.repeat(12));
        let bytes = sealed(&before, &[], &client);
        let Reply::Time(answer) = read(&bytes)
            .expect("a request")
            .answer(&keys, &said())
            .expect("answered")
        else {
            panic!("the time");
        };
        assert!(answer.len() <= bytes.len());
        let back = packet::read(&answer, &server).expect("sealed under S2C");
        assert!(back.answers(&identifier));
        assert_eq!(back.new_cookies().count(), COOKIES);
    }

    /// Verifies: REQ-TIME-62. Technique: boundary. Oracle: specification.
    #[test]
    fn a_reply_longer_than_its_request_is_dropped_whatever_made_it() {
        // Boundary values: as long as the request passes, a byte more does
        // not -- a time answer or a refusal alike.
        for (reply, long) in [
            (Reply::Time(vec![0; 48]), Reply::Time(vec![0; 49])),
            (
                Reply::Refused {
                    bytes: vec![0; 48],
                    why: Refusal::Unauthenticated,
                },
                Reply::Refused {
                    bytes: vec![0; 49],
                    why: Refusal::Unauthenticated,
                },
            ),
        ] {
            assert_eq!(unamplified(reply.clone(), 48).expect("as long"), reply);
            let error = unamplified(long, 48).expect_err("dropped");
            assert!(matches!(
                error,
                Error::Amplifying {
                    answer: 49,
                    request: 48
                }
            ));
            assert_eq!(
                error.to_string(),
                "an answer of 49 bytes to a request of 48"
            );
        }
    }

    /// Verifies: REQ-TIME-61, REQ-TIME-62. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_request_over_nts_is_answered_sealed_with_a_cookie_for_each_it_made_room_for() {
        let keys = KeySet::new(Instant::now(), ROTATED_EVERY).expect("keys");
        let (session, client, server) = session();
        for placeholders in [0, 1, 7] {
            let (bytes, identifier) = request(&keys, &session, placeholders, &client);
            let asked = read(&bytes).expect("a request");
            assert!(matches!(asked, Request::Nts { .. }));
            let told = Answer {
                receive: Timestamp::from_seconds_nanoseconds(10, 0),
                transmit: Timestamp::from_seconds_nanoseconds(11, 0),
                ..said()
            };
            let Reply::Time(answer) = asked.answer(&keys, &told).expect("answered") else {
                panic!("the time");
            };
            // Never longer than the request (RFC 8915 section 5.7).
            assert!(answer.len() <= bytes.len());
            // Sealed under S2C, the request's identifier back, and a cookie
            // for the cookie and each placeholder -- each of which opens to
            // the session.
            let back = packet::read(&answer, &server).expect("sealed under S2C");
            assert!(back.answers(&identifier));
            assert_eq!(back.mode(), AssociationMode::Server);
            assert_eq!(back.transmit_timestamp(), told.transmit);
            let cookies: Vec<&[u8]> = back.new_cookies().collect();
            assert_eq!(cookies.len(), 1 + usize::from(placeholders));
            for cookie in cookies {
                assert_eq!(
                    keys.open(cookie).expect("a cookie of ours").algorithm(),
                    Algorithm::SivCmac256
                );
            }
            assert!(matches!(
                packet::read(&answer, &client),
                Err(packet::Error::Unauthenticated)
            ));
        }
    }

    /// Verifies: REQ-TIME-61, REQ-TIME-8. Technique: partition. Oracle: specification.
    #[test]
    fn a_cookie_that_does_not_open_or_a_seal_that_does_not_is_answered_with_ntsn() {
        let keys = KeySet::new(Instant::now(), ROTATED_EVERY).expect("keys");
        let (session, client, _) = session();
        // A cookie of another server's.
        let other = KeySet::new(Instant::now(), ROTATED_EVERY).expect("keys");
        let (bytes, identifier) = request(&other, &session, 1, &client);
        let reply = read(&bytes)
            .expect("a request")
            .answer(&keys, &said())
            .expect("answered");
        let Reply::Refused {
            bytes: refusal,
            why,
        } = reply
        else {
            panic!("refused");
        };
        assert!(matches!(why, Refusal::Cookie(Unopened::Forgotten { .. })));
        let back = packet::read_unopened(&refusal).expect("a packet");
        assert!(back.is_kiss_ntsn() && back.answers(&identifier));
        assert!(back.new_cookies().next().is_none());
        // Our cookie, sealed under a key that is not the session's.
        let wrong = Key::new(Algorithm::SivCmac256, secret::bytes(&[9; 32])).expect("a key");
        let (bytes, identifier) = request(&keys, &session, 0, &wrong);
        let reply = read(&bytes)
            .expect("a request")
            .answer(&keys, &said())
            .expect("answered");
        let Reply::Refused {
            bytes: refusal,
            why,
        } = reply
        else {
            panic!("refused");
        };
        assert_eq!(why, Refusal::Unauthenticated);
        assert!(why.to_string().contains("not authenticated"));
        assert!(
            packet::read_unopened(&refusal)
                .expect("read")
                .answers(&identifier)
        );
        // Our cookie, its identifier after the seal, where nothing vouches
        // for it.
        let cookie = keys.seal(&session).expect("a cookie");
        let mut packet = Packet::nts_request(cookie, 0, PollInterval::default())
            .expect("randomness")
            .0;
        let mut fields = packet.fields().clone();
        let moved = fields.authenticated.remove(0);
        fields.untrusted.push(moved);
        packet = with_fields(&packet, fields);
        let bytes = packet.write(Some(&client)).expect("written");
        let reply = read(&bytes)
            .expect("a request")
            .answer(&keys, &said())
            .expect("answered");
        assert!(matches!(
            reply,
            Reply::Refused {
                why: Refusal::Unauthenticated,
                ..
            }
        ));
    }

    /// What `bytes` are met with by a server of `keys`: the time, sealed
    /// under `server_to_client`; the negative acknowledgement for its
    /// cookie or for its authentication; or dropped for its unique
    /// identifiers.
    fn replied(bytes: &[u8], keys: &KeySet, server_to_client: &Key) -> &'static str {
        match read(bytes).and_then(|request| request.answer(keys, &said())) {
            Ok(Reply::Time(answer)) => {
                assert!(packet::read(&answer, server_to_client).is_ok());
                "time"
            }
            Ok(Reply::Refused { bytes, why }) => {
                assert!(
                    packet::read_unopened(&bytes)
                        .expect("a packet")
                        .is_kiss_ntsn()
                );
                match why {
                    Refusal::Cookie(_) => "NTSN for its cookie",
                    Refusal::Unauthenticated => "NTSN for its authentication",
                }
            }
            Err(Error::Identifier) => "dropped",
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    }

    /// Verifies: REQ-TIME-61. Technique: decision-table. Oracle: specification.
    ///
    /// What a request over NTS is met with, by three conditions: C, its
    /// cookie opens under the server's keys; A, its authenticator opens
    /// under the cookie's client-to-server key; U, it carries one unique
    /// identifier, in the clear and authenticated -- failed by one more
    /// inside the seal (U sealed), by its one after the authenticator,
    /// where nothing vouches for it (U untrusted), or by two in the clear
    /// (U twice). The row: the time, sealed under the server-to-client
    /// key, where C, A and U; the negative acknowledgement where C or A
    /// fails; dropped where U fails. Rows: 1 C, A, U -> the time; 2 not C
    /// -> NTSN for its cookie; 3 not A -> NTSN for its authentication; 4 U
    /// sealed -> dropped; 5 U untrusted -> NTSN for its authentication (no
    /// identifier is authenticated); 6 U twice -> dropped; 7 not C, U
    /// sealed -> NTSN for its cookie; 8 not A, U sealed -> NTSN for its
    /// authentication; 9 not C, U twice -> dropped. Pairs: C decides alone
    /// in rows 1/2; A in rows 1/3; U in rows 1/4, 1/5 and 1/6. U sealed
    /// cannot decide where C or A fails (rows 7 and 8): what is sealed is
    /// not read before both open. C cannot where U is twice (row 9): two
    /// identifiers in the clear are dropped before any key is tried.
    #[test]
    fn each_condition_of_a_request_over_nts_decides_its_reply_alone() {
        let keys = KeySet::new(Instant::now(), ROTATED_EVERY).expect("keys");
        let other = KeySet::new(Instant::now(), ROTATED_EVERY).expect("keys");
        let (session, client, server) = session();
        let wrong = Key::new(Algorithm::SivCmac256, secret::bytes(&[9; 32])).expect("a key");
        // A unique identifier as the wire frames it, to put inside a seal.
        let inner = [[0x01_u8, 0x04, 0, 36].as_slice(), [7; 32].as_slice()].concat();
        let with_sealed = |cookies: &KeySet, sealing: &Key| {
            sealed(&unsealed(cookies, &session).0, &inner, sealing)
        };
        // A request with a cookie of `cookies` whose fields `change`
        // rearranges, sealed under the session's key.
        let rearranged = |cookies: &KeySet, change: fn(&mut Fields)| {
            let cookie = cookies.seal(&session).expect("a cookie");
            let packet = Packet::nts_request(cookie, 0, PollInterval::default())
                .expect("randomness")
                .0;
            let mut fields = packet.fields().clone();
            change(&mut fields);
            with_fields(&packet, fields)
                .write(Some(&client))
                .expect("written")
        };
        let untrusted: fn(&mut Fields) = |fields| {
            let moved = fields.authenticated.remove(0);
            fields.untrusted.push(moved);
        };
        let twice: fn(&mut Fields) = |fields| {
            fields
                .authenticated
                .push(ExtensionField::UniqueIdentifier(vec![2; 32]));
        };
        for (row, bytes, expected) in [
            ("1: C, A, U", request(&keys, &session, 1, &client).0, "time"),
            (
                "2: not C",
                request(&other, &session, 1, &client).0,
                "NTSN for its cookie",
            ),
            (
                "3: not A",
                request(&keys, &session, 1, &wrong).0,
                "NTSN for its authentication",
            ),
            ("4: U sealed", with_sealed(&keys, &client), "dropped"),
            (
                "5: U untrusted",
                rearranged(&keys, untrusted),
                "NTSN for its authentication",
            ),
            ("6: U twice", rearranged(&keys, twice), "dropped"),
            (
                "7: not C, U sealed",
                with_sealed(&other, &client),
                "NTSN for its cookie",
            ),
            (
                "8: not A, U sealed",
                with_sealed(&keys, &wrong),
                "NTSN for its authentication",
            ),
            ("9: not C, U twice", rearranged(&other, twice), "dropped"),
        ] {
            assert_eq!(replied(&bytes, &keys, &server), expected, "{row}");
        }
    }

    /// Verifies: REQ-TIME-61. Technique: boundary. Oracle: specification.
    #[test]
    fn a_placeholder_of_another_length_than_the_cookie_s_is_no_request() {
        // Verifies: RFC 8915 section 5.5 ("The body length of the NTS Cookie
        // Placeholder extension field MUST be the same as the body length of
        // the NTS Cookie extension field"). Technique: boundary -- a word
        // shorter, as long, a word longer. Oracle: the section's text.
        let keys = KeySet::new(Instant::now(), ROTATED_EVERY).expect("keys");
        let (session, client, server) = session();
        let cookie = keys.seal(&session).expect("a cookie");
        let length = cookie.len();
        for (placeholder, answered) in [(length - 4, false), (length, true), (length + 4, false)] {
            let (mut packet, identifier) =
                Packet::nts_request(cookie.clone(), 0, PollInterval::default())
                    .expect("randomness");
            let mut fields = packet.fields().clone();
            fields
                .authenticated
                .push(ExtensionField::CookiePlaceholder {
                    length: placeholder,
                });
            packet = with_fields(&packet, fields);
            let bytes = packet.write(Some(&client)).expect("written");
            let reply = read(&bytes).expect("a request").answer(&keys, &said());
            if answered {
                let Ok(Reply::Time(answer)) = reply else {
                    panic!("the time");
                };
                let back = packet::read(&answer, &server).expect("sealed");
                assert!(back.answers(&identifier));
                assert_eq!(back.new_cookies().count(), 2);
            } else {
                let error = reply.expect_err("dropped");
                assert!(
                    matches!(error, Error::Placeholder { placeholder: found, cookie } if found == placeholder && cookie == length),
                    "{}",
                    atomos_error::said(&error)
                );
                assert_eq!(
                    error.to_string(),
                    format!(
                        "an NTS cookie placeholder of {placeholder} bytes beside a cookie of {length}"
                    )
                );
            }
        }
    }

    #[test]
    fn a_placeholder_s_contents_are_ignored_and_one_inside_the_seal_counts() {
        // Verifies: RFC 8915 section 5.5 (the placeholder's contents,
        // "aside from checking its length, MUST be ignored by the server")
        // and section 5.7 (placeholders "MUST be authenticated and MAY be
        // encrypted"). Technique: partition -- a body of zeros, one of
        // anything, one inside the seal. Oracle: the sections' text.
        let keys = KeySet::new(Instant::now(), ROTATED_EVERY).expect("keys");
        let (session, client, server) = session();
        let (before, identifier) = unsealed(&keys, &session);
        let cookie = keys.seal(&session).expect("a cookie");
        let mut placeholder = vec![0x03, 0x04];
        placeholder.extend_from_slice(
            &u16::try_from(4 + cookie.len())
                .expect("short")
                .to_be_bytes(),
        );
        placeholder.extend(std::iter::repeat_n(0xA5, cookie.len()));
        // One of anything before the seal, and one inside it.
        let mut with_one = before.clone();
        with_one.extend_from_slice(&placeholder);
        let bytes = sealed(&with_one, &placeholder, &client);
        let Reply::Time(answer) = read(&bytes)
            .expect("a request")
            .answer(&keys, &said())
            .expect("answered")
        else {
            panic!("the time");
        };
        let back = packet::read(&answer, &server).expect("sealed");
        assert!(back.answers(&identifier));
        assert_eq!(back.new_cookies().count(), 3);
    }

    #[test]
    fn any_of_nts_s_fields_makes_a_request_nts_s_never_plain() {
        // Verifies: RFC 8915 section 5.7 and the module's rule -- a request
        // with any NTS field is answered over NTS or not at all, never
        // plain. Technique: partition by the one NTS field a request
        // carries; here the authenticator alone, and an identifier and
        // cookie with no authenticator. Oracle: the section's text.
        let keys = KeySet::new(Instant::now(), ROTATED_EVERY).expect("keys");
        let (session, client, _) = session();
        let mut header = vec![0_u8; 48];
        header[0] = (4 << 3) | 3;
        let alone = sealed(&header, &[], &client);
        let error = read(&alone).expect_err("dropped");
        assert!(
            matches!(error, Error::Cookies { count: 0 }),
            "{}",
            atomos_error::said(&error)
        );
        // Its cookie and identifier, and no authenticator: refused with
        // NTSN, as a request that cannot be authenticated.
        let (before, identifier) = unsealed(&keys, &session);
        let reply = read(&before)
            .expect("a request")
            .answer(&keys, &said())
            .expect("answered");
        let Reply::Refused { bytes, why } = reply else {
            panic!("refused");
        };
        assert_eq!(why, Refusal::Unauthenticated);
        let refusal = packet::read_unopened(&bytes).expect("a packet");
        assert!(refusal.is_kiss_ntsn() && refusal.answers(&identifier));
    }

    #[test]
    fn a_nonce_with_less_room_than_16_octets_is_discarded_and_padding_makes_room() {
        // Verifies: RFC 8915 section 5.6 ("Servers MUST enforce this
        // requirement by discarding any packet that does not conform"):
        // N_REQ is 16 for AES-SIV-CMAC. Technique: boundary -- nonces of 0,
        // 12 and 15 octets without additional padding, 12 with 4 octets of
        // it, 16 without. Oracle: the section's formula; and RFC 7822
        // section 7.5.1.4 for the nonce of none, whose authenticator of 24
        // octets is shorter than a last field's 28 and so a message
        // authentication code by its length, refused before the cookie is
        // looked at.
        let keys = KeySet::new(Instant::now(), ROTATED_EVERY).expect("keys");
        let (session, client, _) = session();
        let (before, _) = unsealed(&keys, &session);
        for (nonce, padding, kept) in [
            (0, 0, "a message authentication code"),
            (12, 0, "unpadded"),
            (15, 0, "kept"),
            (12, 4, "kept"),
            (16, 0, "kept"),
        ] {
            let bytes = sealed_with(&before, &client, nonce, padding);
            let outcome = read(&bytes).and_then(|request| request.answer(&keys, &said()));
            let found = match outcome {
                Ok(Reply::Time(_)) => "kept",
                Err(Error::Sealed(packet::Error::Unpadded)) => "unpadded",
                Err(Error::Packet(packet::Error::MessageAuthenticationCode { length: 24 })) => {
                    "a message authentication code"
                }
                _ => "another",
            };
            assert_eq!(found, kept, "{nonce} {padding}");
        }
    }

    /// Verifies: REQ-TIME-65. Technique: partition. Oracle: specification.
    #[test]
    fn a_plain_request_is_answered_plain_in_its_own_version() {
        let keys = KeySet::new(Instant::now(), ROTATED_EVERY).expect("keys");
        for version in [4_u8, 3] {
            let mut bytes = vec![0_u8; 48];
            bytes[0] = (version << 3) | 3;
            bytes[2] = 6;
            bytes[40..48].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
            let asked = read(&bytes).expect("a request");
            assert!(matches!(asked, Request::Plain { .. }));
            let told = Answer {
                leap: LeapIndicator::Leap61,
                stratum: 2,
                reference_id: ReferenceId::from_bytes([192, 0, 2, 1]),
                transmit: Timestamp::from_seconds_nanoseconds(11, 0),
                ..said()
            };
            let Reply::Time(answer) = asked.answer(&keys, &told).expect("answered") else {
                panic!("the time");
            };
            // RFC 5905 section 7.3: the leap indicator, the request's
            // version, mode 4; the stratum, its poll; the origin, the
            // request's transmit timestamp.
            assert_eq!(answer.len(), 48);
            assert_eq!(answer[0], (1 << 6) | (version << 3) | 4);
            assert_eq!(answer[1..3], [2, 6]);
            assert_eq!(answer[12..16], [192, 0, 2, 1]);
            assert_eq!(answer[24..32], [1, 2, 3, 4, 5, 6, 7, 8]);
            assert_eq!(answer[40..44], 11_u32.to_be_bytes());
        }
    }

    /// Verifies: REQ-TIME-65, REQ-TIME-213, REQ-TIME-61. Technique: partition, syntax. Oracle: specification.
    #[test]
    fn what_is_no_request_is_dropped() {
        let mut server = vec![0_u8; 48];
        server[0] = (4 << 3) | 4;
        let mut control = vec![0_u8; 48];
        control[0] = (4 << 3) | 6;
        let mut old = vec![0_u8; 48];
        old[0] = (2 << 3) | 3;
        let keys = KeySet::new(Instant::now(), ROTATED_EVERY).expect("keys");
        let (session, client, _) = session();
        let (nts, _) = request(&keys, &session, 0, &client);
        let fields = |extra: Vec<ExtensionField>| {
            let mut bytes = vec![0_u8; 48];
            bytes[0] = (4 << 3) | 3;
            let packet = packet::read_unopened(&bytes).expect("a packet");
            let fields = Fields {
                untrusted: extra,
                ..Fields::default()
            };
            with_fields(&packet, fields).write(None).expect("written")
        };
        for (bytes, said) in [
            (vec![0_u8; 47], "no NTP packet"),
            (server, "mode Server"),
            (control, "mode Control"),
            (old, "no NTP packet"),
            (
                fields(vec![
                    ExtensionField::Cookie(vec![1; 20]),
                    ExtensionField::Cookie(vec![2; 20]),
                ]),
                "2 cookie(s)",
            ),
            (
                fields(vec![ExtensionField::UniqueIdentifier(vec![1; 32])]),
                "0 cookie(s)",
            ),
            (
                fields(vec![ExtensionField::CookiePlaceholder { length: 20 }]),
                "0 cookie(s)",
            ),
            (
                fields(vec![ExtensionField::Cookie(vec![1; 20])]),
                "unique identifier",
            ),
            (
                fields(vec![
                    ExtensionField::UniqueIdentifier(vec![1; 28]),
                    ExtensionField::Cookie(vec![1; 20]),
                ]),
                "unique identifier",
            ),
            (
                fields(vec![
                    ExtensionField::UniqueIdentifier(vec![1; 32]),
                    ExtensionField::UniqueIdentifier(vec![2; 32]),
                    ExtensionField::Cookie(vec![1; 20]),
                ]),
                "unique identifier",
            ),
            (nts[..nts.len() - 4].to_vec(), "no NTP packet"),
        ] {
            let error = read(&bytes).expect_err("dropped");
            assert!(
                atomos_error::said(&error).contains(said),
                "{said}: {}",
                atomos_error::said(&error)
            );
        }
        // A plain request with a field NTS does not name is plain still.
        let unknown = fields(vec![ExtensionField::Unknown {
            type_id: 0x2005,
            value: vec![0; 24],
        }]);
        assert!(matches!(read(&unknown), Ok(Request::Plain { .. })));
    }

    /// Verifies: REQ-TIME-151. Technique: syntax. Oracle: specification.
    #[test]
    fn a_seal_that_holds_an_authenticator_is_dropped() {
        let keys = KeySet::new(Instant::now(), ROTATED_EVERY).expect("keys");
        let (session, client, _) = session();
        let cookie = keys.seal(&session).expect("a cookie");
        let packet = Packet::nts_request(cookie, 0, PollInterval::default())
            .expect("randomness")
            .0;
        let mut fields = packet.fields().clone();
        fields.encrypted.push(ExtensionField::Unknown {
            type_id: 0x0404,
            value: vec![0; 4],
        });
        let bytes = with_fields(&packet, fields)
            .write(Some(&client))
            .expect("written");
        let error = read(&bytes)
            .expect("a request")
            .answer(&keys, &said())
            .expect_err("dropped");
        assert!(matches!(error, Error::Sealed(packet::Error::Nested)));
        for error in [
            Error::Keys(atomos_cryptography::nts::Error::Unopened),
            Error::Cookie(crate::server::cookie::Error::Sealed(
                atomos_cryptography::nts::Error::Unopened,
            )),
            Error::Unwritten(packet::Error::Keyless),
        ] {
            assert_ne!(error.to_string(), "");
        }
    }

    /// `before` with `count` authenticators after it, each of a 16-octet
    /// nonce and sealed under a key no session has -- tags that never open
    /// -- the last padded to make the whole `length` octets where one is
    /// given.
    fn garbage(before: &[u8], count: usize, length: Option<usize>) -> Vec<u8> {
        let wrong = Key::new(Algorithm::SivCmac256, secret::bytes(&[9; 32])).expect("a key");
        let mut bytes = before.to_vec();
        for at in 0..count {
            let padding = match length {
                Some(length) if at + 1 == count => length - bytes.len() - (4 + 4 + 16 + 16),
                _ => 0,
            };
            bytes = sealed_with(&bytes, &wrong, 16, padding);
        }
        bytes
    }

    /// Verifies: REQ-TIME-151. Technique: boundary. Oracle: specification.
    ///
    /// What the server's reading and answering of one datagram costs, a
    /// request of a cookie that opens and `k` authenticators whose tags do
    /// not -- 1, 2, 8, 32 and 168 of them, and 97 after the cookie in a
    /// datagram of 4,096 octets, the most the server reads (the
    /// coordinator's review of block timerefusals, rounds 95 and 110): the
    /// least mean of five rounds of 10,000 datagrams each, after 1,000 not
    /// counted. Its record is what it prints, run in the release profile on
    /// one processor (`taskset -c`); the cost must not grow with `k`, a
    /// packet of a second authenticator refused before any opens.
    #[test]
    #[ignore = "a measurement: run it with --ignored when how a request of many authenticators is read changes"]
    fn what_a_request_of_many_authenticators_costs_the_server() {
        let keys = KeySet::new(Instant::now(), ROTATED_EVERY).expect("keys");
        let (session, ..) = session();
        let (before, _) = unsealed(&keys, &session);
        let answer = said();
        let rows = [1, 2, 8, 32, 168]
            .map(|count| (count, garbage(&before, count, None)))
            .into_iter()
            .chain([(97, garbage(&before, 97, Some(4096)))]);
        for (count, bytes) in rows {
            let cost = || {
                let outcome = read(&bytes).and_then(|request| request.answer(&keys, &answer));
                std::hint::black_box(outcome.is_ok());
            };
            (0..1_000).for_each(|_| cost());
            let least = (0..5)
                .map(|_| {
                    let started = Instant::now();
                    (0..10_000).for_each(|_| cost());
                    started.elapsed() / 10_000
                })
                .min()
                .expect("five rounds");
            println!(
                "MEASURED authenticators={count} octets={} nanoseconds={}",
                bytes.len(),
                least.as_nanos()
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-62. Technique: property. Oracle: invariant.
        #[test]
        fn an_answer_over_nts_is_never_longer_than_its_request(
            placeholders in 0..12usize,
            inside in 0..4usize,
        ) {
            // Verifies: RFC 8915 section 5.7 (no amplification). Technique:
            // property over the placeholders before and inside the seal.
            // Oracle: the request's own length.
            let keys = KeySet::new(Instant::now(), ROTATED_EVERY).expect("keys");
            let (session, client, _) = session();
            let cookie = keys.seal(&session).expect("a cookie");
            let length = cookie.len();
            let packet = Packet::nts_request(cookie, 0, PollInterval::default())
                .expect("randomness")
                .0;
            let mut fields = packet.fields().clone();
            fields.authenticated.extend(
                std::iter::repeat_n(ExtensionField::CookiePlaceholder { length }, placeholders),
            );
            fields.encrypted.extend(
                std::iter::repeat_n(ExtensionField::CookiePlaceholder { length }, inside),
            );
            let bytes = with_fields(&packet, fields).write(Some(&client)).expect("written");
            let reply = read(&bytes).expect("a request").answer(&keys, &said()).expect("answered");
            let Reply::Time(answer) = reply else { panic!("the time") };
            prop_assert!(answer.len() <= bytes.len());
        }

        /// Verifies: REQ-TIME-134, REQ-TIME-62. Technique: property. Oracle: invariant.
        #[test]
        fn reading_and_answering_any_bytes_never_panics(
            bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..400),
        ) {
            let keys = KeySet::new(Instant::now(), ROTATED_EVERY).expect("keys");
            if let Ok(request) = read(&bytes)
                && let Ok(Reply::Time(answer)) = request.answer(&keys, &said())
            {
                prop_assert!(answer.len() <= bytes.len());
            }
        }
    }
}
