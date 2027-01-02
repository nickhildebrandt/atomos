// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! NTS's key exchange as a server answers it (RFC 8915 section 4), without
//! the TLS around it: whether what has come is the whole request yet, the
//! request read, and the answer -- or the error -- written. The caller
//! speaks TLS 1.3 with `ntske/1` agreed, draws the session's keys from the
//! exporter (section 5.1) and seals the cookies ([`super::cookie`]).
//!
//! A request is read as section 4 says a server reads it: one NTS Next
//! Protocol Negotiation record, which must list a protocol; where it lists
//! NTP version 4, one AEAD Algorithm Negotiation record, of which the first
//! algorithm this server has is agreed -- where it has none of them, the
//! answer says so with an empty one (section 4.1.5) and agrees no keys;
//! End of Message last, and nothing after it. Server and Port Negotiation
//! records are read and passed over -- the server answers on the address
//! it was asked at -- and so is any record not critical that it does not
//! know. A critical record it does not know is refused with error 0,
//! anything else malformed with error 1.

use atomos_cryptography::nts::Algorithm;

use crate::key_exchange::record::{self, Record};
use crate::key_exchange::{self, NTPV4};

/// The longest request read: RFC 8915 sets no bound. A request is some
/// twenty bytes -- the protocol, two algorithms and the end -- and one that
/// names a server takes a name of at most 255 bytes more: 1024 holds any
/// honest request many times over, and keeps what one connection may make
/// the server hold small.
pub(crate) const LONGEST: usize = 1024;

/// How many cookies an answer carries: RFC 8915 section 4.1.6's eight.
pub const COOKIES: usize = 8;

/// The algorithms this server agrees: both of NTS's here, the client's
/// order deciding between them.
const ALGORITHMS: [Algorithm; 2] = [Algorithm::SivCmac512, Algorithm::SivCmac256];

atomos_error::error! {
    /// Why a request is none this server answers with keys: each said to the
    /// client as an Error record (section 4.1.3), of [`Error::code`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A critical record this server does not know: error 0.
        #[error("a critical record of unknown type {record_type}")]
        Critical {
            /// Its type.
            record_type: u16,
        },
        /// Longer than 1024 bytes without its end.
        #[error("a request longer than {LONGEST} bytes")]
        Oversized,
        /// A record whose body is not the shape its type has.
        #[error("a record of type {record_type} with a body of the wrong shape")]
        Malformed {
            /// Its type.
            record_type: u16,
        },
        /// A record that appears once, twice.
        #[error("its {record} twice")]
        Repeated {
            /// The record.
            record: &'static str,
        },
        /// A record a request needs, missing.
        #[error("no {record}")]
        Missing {
            /// The record.
            record: &'static str,
        },
        /// A record only a server sends: an error, a warning or a cookie.
        #[error("a {record} record, which only a server sends")]
        Misplaced {
            /// The record.
            record: &'static str,
        },
        /// A Next Protocol Negotiation record that lists no protocol, which
        /// section 4.1.2 says a request must.
        #[error("a next protocol record that lists none")]
        Unlisted,
        /// Bytes after End of Message.
        #[error("bytes after the end of the request")]
        Trailing,
    }
}

impl Error {
    /// The code the Error record says it with (RFC 8915 section 4.1.3):
    /// 0, an unrecognised critical record; 1, a bad request.
    #[must_use]
    pub const fn code(&self) -> u16 {
        match self {
            Self::Critical { .. } => 0,
            _ => 1,
        }
    }

    /// What the client is told: the Error record of its code, and End of
    /// Message.
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        refusal(self.code())
    }
}

/// The Error record's code of an internal server error (RFC 8915 section
/// 4.1.3): the request was good, and the server could make no keys of it.
pub const INTERNAL_SERVER_ERROR: u16 = 2;

/// The answer that refuses with the Error record of `code` (RFC 8915
/// section 4.1.3), and End of Message.
#[must_use]
pub fn refusal(code: u16) -> Vec<u8> {
    record::refusal(code)
}

/// The framing errors of the records, as a request's.
impl From<key_exchange::Error> for Error {
    fn from(error: key_exchange::Error) -> Self {
        match error {
            key_exchange::Error::Oversized => Self::Oversized,
            // A body malformed, or End of Message or Next Protocol
            // Negotiation not critical (sections 4.1.1 and 4.1.2).
            key_exchange::Error::Body { record_type }
            | key_exchange::Error::Uncritical { record_type } => Self::Malformed { record_type },
            // Port 0, which no server answers on (section 4.1.8).
            key_exchange::Error::Port => Self::Malformed { record_type: 7 },
            // A server name that is not ASCII (section 4.1.7); the reader
            // of records says no other.
            _ => Self::Malformed { record_type: 6 },
        }
    }
}

/// What a client asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// Keys for NTP version 4, under the algorithm agreed: the first of the
    /// client's that this server has.
    Ntpv4(Algorithm),
    /// No protocol this server speaks: answered with a Next Protocol
    /// record that lists none, which section 4.1.2 allows, and no keys.
    Unspoken,
    /// NTP version 4, and no algorithm this server has among those the
    /// client offered: answered with NTP version 4 as the protocol and an
    /// empty AEAD Algorithm Negotiation record, as section 4.1.5 bids, and
    /// no keys.
    NoCommonAlgorithm,
}

impl Request {
    /// The answer to it, `cookies` its new cookies -- [`COOKIES`] of them,
    /// sealed over the session's keys -- for NTP version 4: the protocol,
    /// the algorithm, the cookies and End of Message. No Server or Port
    /// Negotiation record: the time is asked where the key exchange was. A
    /// request answered without keys is answered without cookies.
    ///
    /// # Errors
    ///
    /// [`key_exchange::Error::Unwritable`] for a cookie longer than a
    /// record says, and nothing is written.
    pub fn answer(&self, cookies: &[Vec<u8>]) -> Result<Vec<u8>, key_exchange::Error> {
        let mut records = Vec::with_capacity(COOKIES + 3);
        match self {
            Self::Ntpv4(algorithm) => {
                records.push(Record::NextProtocol(vec![NTPV4]));
                records.push(Record::AeadAlgorithm(vec![algorithm.identifier()]));
                records.extend(cookies.iter().cloned().map(Record::NewCookie));
            }
            Self::Unspoken => records.push(Record::NextProtocol(Vec::new())),
            Self::NoCommonAlgorithm => {
                records.push(Record::NextProtocol(vec![NTPV4]));
                records.push(Record::AeadAlgorithm(Vec::new()));
            }
        }
        records.push(Record::EndOfMessage);
        record::written(&records)
    }
}

/// How long the request is, where `bytes` hold it whole, ended by End of
/// Message; none where more is to come.
///
/// # Errors
///
/// [`Error::Malformed`] where a record's body is malformed, and
/// [`Error::Oversized`] where 1024 bytes have come without the end.
pub fn complete(bytes: &[u8]) -> Result<Option<usize>, Error> {
    Ok(key_exchange::ended(bytes, LONGEST)?)
}

/// The request `input` is, whole (RFC 8915 section 4).
///
/// # Errors
///
/// [`Error`]: why it is none this server answers with keys.
pub fn read(input: &[u8]) -> Result<Request, Error> {
    let mut protocols = None;
    let mut algorithms = None;
    let mut offset = 0;
    loop {
        let (record, length) = Record::read(&input[offset..])?.ok_or(Error::Missing {
            record: "end of message",
        })?;
        offset += length;
        if offset > LONGEST {
            return Err(Error::Oversized);
        }
        match record {
            Record::EndOfMessage => break,
            Record::NextProtocol(listed) => once(&mut protocols, listed, "next protocol")?,
            Record::AeadAlgorithm(offered) => once(&mut algorithms, offered, "algorithm")?,
            // The client's wish of where to ask the time, which this server
            // passes over (sections 4.1.7 and 4.1.8).
            Record::Server(_) | Record::Port(_) => {}
            Record::Error(_) => return Err(Error::Misplaced { record: "error" }),
            Record::Warning(_) => return Err(Error::Misplaced { record: "warning" }),
            Record::NewCookie(_) => {
                return Err(Error::Misplaced {
                    record: "new cookie",
                });
            }
            Record::Unknown {
                record_type,
                critical,
            } => {
                if critical {
                    return Err(Error::Critical { record_type });
                }
            }
        }
    }
    if offset != input.len() {
        return Err(Error::Trailing);
    }
    let protocols = protocols.ok_or(Error::Missing {
        record: "next protocol",
    })?;
    if protocols.is_empty() {
        return Err(Error::Unlisted);
    }
    if !protocols.contains(&NTPV4) {
        return Ok(Request::Unspoken);
    }
    let offered = algorithms.ok_or(Error::Missing {
        record: "algorithm",
    })?;
    Ok(offered
        .iter()
        .find_map(|identifier| {
            Algorithm::of(*identifier).filter(|known| ALGORITHMS.contains(known))
        })
        .map_or(Request::NoCommonAlgorithm, Request::Ntpv4))
}

/// `found` kept in `place`, refused as [`Error::Repeated`] where it holds
/// one already.
fn once(place: &mut Option<Vec<u16>>, found: Vec<u16>, record: &'static str) -> Result<(), Error> {
    if place.is_some() {
        return Err(Error::Repeated { record });
    }
    *place = Some(found);
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::nts::Algorithm;
    use proptest::prelude::{any, prop_assert, prop_assert_eq, proptest};

    use super::{COOKIES, Error, INTERNAL_SERVER_ERROR, LONGEST, Request, complete, read, refusal};
    use crate::key_exchange::record::{self, Record};
    use crate::key_exchange::{self, Response};

    /// The bytes of `records`, one after another.
    fn written(records: &[Record]) -> Vec<u8> {
        record::written(records).expect("written")
    }

    /// Verifies: REQ-TIME-59, REQ-TIME-149. Technique: partition. Oracle: specification.
    #[test]
    fn the_client_s_own_request_asks_for_the_stronger_algorithm() {
        // atomos's client offers AES-SIV-CMAC-512 first, then -256.
        let request = key_exchange::request().expect("written");
        assert_eq!(complete(&request), Ok(Some(request.len())));
        assert_eq!(read(&request), Ok(Request::Ntpv4(Algorithm::SivCmac512)));
    }

    /// Verifies: REQ-TIME-59. Technique: decision-table. Oracle: specification.
    #[test]
    fn the_first_algorithm_of_the_client_s_this_server_has_is_agreed() {
        for (offered, agreed) in [
            (vec![15, 17], Algorithm::SivCmac256),
            (vec![30, 1, 17, 15], Algorithm::SivCmac512),
        ] {
            let bytes = written(&[
                Record::NextProtocol(vec![0x8001, 0]),
                Record::AeadAlgorithm(offered),
                Record::Server("time.example".to_owned()),
                Record::Port(123),
                Record::Unknown {
                    record_type: 0x4000,
                    critical: false,
                },
                Record::EndOfMessage,
            ]);
            assert_eq!(read(&bytes), Ok(Request::Ntpv4(agreed)));
        }
    }

    /// Verifies: REQ-TIME-217, REQ-TIME-218. Technique: partition. Oracle: relation.
    #[test]
    fn an_answer_is_read_back_by_the_client_as_the_session_agreed() {
        // RFC 8915 section 4: the protocol, the algorithm, eight cookies
        // and the end -- what atomos's client reads.
        let cookies: Vec<Vec<u8>> = (0..COOKIES)
            .map(|cookie| vec![u8::try_from(cookie).expect("small"); 102])
            .collect();
        let answer = Request::Ntpv4(Algorithm::SivCmac256)
            .answer(&cookies)
            .expect("written");
        assert_eq!(
            key_exchange::read(&answer).expect("read"),
            Response {
                algorithm: Algorithm::SivCmac256,
                cookies,
                server: None,
                port: None,
            }
        );
        // A request of no protocol this server speaks is answered with an
        // empty list and nothing else (section 4.1.2).
        assert_eq!(
            Request::Unspoken.answer(&[]).expect("written"),
            written(&[Record::NextProtocol(Vec::new()), Record::EndOfMessage])
        );
        let unspoken = written(&[Record::NextProtocol(vec![0x8001]), Record::EndOfMessage]);
        assert_eq!(read(&unspoken), Ok(Request::Unspoken));
    }

    /// Verifies: REQ-TIME-217, REQ-TIME-59. Technique: partition. Oracle: specification.
    ///
    /// A request for NTP version 4 whose algorithms this server has none
    /// of -- unknown ones, or none at all -- is no bad request: it is
    /// answered with NTP version 4, an empty AEAD Algorithm Negotiation
    /// record and End of Message, no cookie and no keys (RFC 8915 section
    /// 4.1.5), which atomos's client reads as agreeing no algorithm it
    /// offered; one with an algorithm it has among them agrees it.
    #[test]
    fn a_request_offering_no_algorithm_this_server_has_is_answered_with_none() {
        for (offered, agreed) in [
            (vec![1, 30], None),
            (Vec::new(), None),
            (vec![1, 15], Some(Algorithm::SivCmac256)),
        ] {
            let bytes = written(&[
                Record::NextProtocol(vec![0]),
                Record::AeadAlgorithm(offered.clone()),
                Record::EndOfMessage,
            ]);
            let request = read(&bytes).expect("read");
            if let Some(algorithm) = agreed {
                assert_eq!(request, Request::Ntpv4(algorithm));
                continue;
            }
            assert_eq!(request, Request::NoCommonAlgorithm, "{offered:?}");
            let answer = request.answer(&[vec![1; 100]]).expect("written");
            assert_eq!(
                answer,
                written(&[
                    Record::NextProtocol(vec![0]),
                    Record::AeadAlgorithm(Vec::new()),
                    Record::EndOfMessage,
                ])
            );
            assert!(matches!(
                key_exchange::read(&answer),
                Err(key_exchange::Error::Algorithm { found }) if found.is_empty()
            ));
        }
    }

    /// Verifies: REQ-TIME-216. Technique: partition. Oracle: specification.
    ///
    /// End of Message or Next Protocol Negotiation without its critical bit
    /// (RFC 8915 sections 4.1.1 and 4.1.2) is a bad request, of its type.
    #[test]
    fn a_request_whose_end_or_protocol_is_not_critical_is_a_bad_request() {
        assert_eq!(
            read(&[0, 1, 0, 2, 0, 0, 0x80, 0, 0, 0]),
            Err(Error::Malformed { record_type: 1 })
        );
        let mut uncritical_end = written(&[
            Record::NextProtocol(vec![0]),
            Record::AeadAlgorithm(vec![15]),
        ]);
        uncritical_end.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(
            read(&uncritical_end),
            Err(Error::Malformed { record_type: 0 })
        );
        assert_eq!(Error::Malformed { record_type: 0 }.code(), 1);
    }

    /// `records` refused as `refusal`, the client told its code -- and its
    /// read says the refusal.
    fn refused_as(records: &[Record], refusal: &Error) {
        let bytes = written(records);
        let error = read(&bytes).expect_err("refused");
        assert_eq!(&error, refusal, "{records:?}");
        let code = u16::from(!matches!(refusal, Error::Critical { .. }));
        assert_eq!(error.code(), code);
        assert_eq!(
            error.written(),
            written(&[Record::Error(code), Record::EndOfMessage])
        );
        assert!(matches!(
            key_exchange::read(&error.written()),
            Err(key_exchange::Error::Refused { code: said }) if said == code
        ));
        assert_ne!(error.to_string(), "");
    }

    /// Verifies: REQ-TIME-156. Technique: partition. Oracle: specification.
    #[test]
    fn an_internal_server_error_is_refused_with_error_2() {
        assert!(matches!(
            key_exchange::read(&refusal(INTERNAL_SERVER_ERROR)),
            Err(key_exchange::Error::Refused { code: 2 })
        ));
    }

    /// Verifies: REQ-TIME-59. Technique: partition. Oracle: specification.
    #[test]
    fn a_critical_record_unknown_is_refused_with_error_0() {
        refused_as(
            &[
                Record::NextProtocol(vec![0]),
                Record::Unknown {
                    record_type: 0x99,
                    critical: true,
                },
                Record::AeadAlgorithm(vec![15]),
                Record::EndOfMessage,
            ],
            &Error::Critical { record_type: 0x99 },
        );
    }

    /// Verifies: REQ-TIME-59, REQ-TIME-216. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_request_without_or_with_twice_what_it_needs_is_refused_with_error_1() {
        let next = Record::NextProtocol(vec![0]);
        let aead = Record::AeadAlgorithm(vec![15]);
        let end = Record::EndOfMessage;
        for (records, refusal) in [
            (
                vec![aead.clone(), end.clone()],
                Error::Missing {
                    record: "next protocol",
                },
            ),
            (
                vec![next.clone(), end.clone()],
                Error::Missing {
                    record: "algorithm",
                },
            ),
            (
                vec![Record::NextProtocol(Vec::new()), aead.clone(), end.clone()],
                Error::Unlisted,
            ),
            (
                vec![next.clone(), next.clone(), aead.clone(), end.clone()],
                Error::Repeated {
                    record: "next protocol",
                },
            ),
            (
                vec![next.clone(), aead.clone(), aead.clone(), end.clone()],
                Error::Repeated {
                    record: "algorithm",
                },
            ),
            (
                vec![next.clone(), aead.clone(), Record::Error(1), end.clone()],
                Error::Misplaced { record: "error" },
            ),
            (
                vec![next.clone(), aead.clone(), Record::Warning(1), end.clone()],
                Error::Misplaced { record: "warning" },
            ),
            (
                vec![
                    next.clone(),
                    aead.clone(),
                    Record::NewCookie(vec![1]),
                    end.clone(),
                ],
                Error::Misplaced {
                    record: "new cookie",
                },
            ),
            (
                vec![next.clone(), aead.clone()],
                Error::Missing {
                    record: "end of message",
                },
            ),
            (
                vec![next.clone(), aead.clone(), end.clone(), end.clone()],
                Error::Trailing,
            ),
        ] {
            refused_as(&records, &refusal);
        }
    }

    /// Verifies: REQ-TIME-59. Technique: syntax, partition. Oracle: specification.
    #[test]
    fn malformed_and_oversized_requests_are_bad_requests() {
        // A protocol list of an odd length; a server name not ASCII.
        assert_eq!(
            read(&[0x80, 1, 0, 1, 0]),
            Err(Error::Malformed { record_type: 1 })
        );
        assert_eq!(
            complete(&[0x80, 1, 0, 1, 0]),
            Err(Error::Malformed { record_type: 1 })
        );
        assert_eq!(
            read(&[0x80, 6, 0, 2, 0xC3, 0xA4]),
            Err(Error::Malformed { record_type: 6 })
        );
        // Verifies: RFC 8915 section 4.1.8 -- a port of 0 names no port a
        // server answers on: a bad request, of the port's record.
        assert_eq!(
            read(&[0x80, 7, 0, 2, 0, 0]),
            Err(Error::Malformed { record_type: 7 })
        );
        // Records that run past the longest without their end: each a
        // server name of one label as long as a label is (RFC 1035 section
        // 2.3.4), so that it is read as a name.
        let mut long = Vec::new();
        while long.len() <= LONGEST {
            Record::Server("a".repeat(63))
                .write(&mut long)
                .expect("written");
        }
        assert_eq!(complete(&long), Err(Error::Oversized));
        Record::EndOfMessage.write(&mut long).expect("written");
        assert_eq!(read(&long), Err(Error::Oversized));
        assert_eq!(complete(&long[..10]), Ok(None));
        assert!(Error::Oversized.to_string().contains("1024"));
    }

    /// Verifies: REQ-TIME-59. Technique: boundary. Oracle: specification.
    ///
    /// The bound of 1024 bytes at three values: a whole request of 1023 or
    /// 1024 bytes is read, one of 1025 refused as oversized, a bad request
    /// (error 1); and a request whose end has not come yet is waited for at
    /// 1023 and 1024 bytes and refused at 1025. Each is the protocol, an
    /// algorithm and the end, its length made up by a record not critical
    /// of a type this server does not know, which it passes over.
    #[test]
    fn a_request_is_read_to_1024_bytes_and_refused_a_byte_beyond() {
        let head = written(&[
            Record::NextProtocol(vec![0]),
            Record::AeadAlgorithm(vec![15]),
        ]);
        // `head`, a record of type 0x4000 whose body says `said` bytes,
        // and End of Message where `ended`: `length` bytes in all.
        let padded = |length: usize, said: usize, ended: bool| {
            let mut out = head.clone();
            out.extend_from_slice(&[0x40, 0x00]);
            out.extend_from_slice(&u16::try_from(said).expect("short").to_be_bytes());
            out.resize(length - if ended { 4 } else { 0 }, 0);
            if ended {
                Record::EndOfMessage.write(&mut out).expect("written");
            }
            assert_eq!(out.len(), length);
            out
        };
        for (length, taken) in [(LONGEST - 1, true), (LONGEST, true), (LONGEST + 1, false)] {
            let whole = padded(length, length - head.len() - 8, true);
            let unended = padded(length, 2 * LONGEST, false);
            if taken {
                assert_eq!(read(&whole), Ok(Request::Ntpv4(Algorithm::SivCmac256)));
                assert_eq!(complete(&whole), Ok(Some(length)), "{length}");
                assert_eq!(complete(&unended), Ok(None), "{length}");
            } else {
                assert_eq!(read(&whole), Err(Error::Oversized), "{length}");
                assert_eq!(complete(&whole), Err(Error::Oversized), "{length}");
                assert_eq!(complete(&unended), Err(Error::Oversized), "{length}");
                assert_eq!(Error::Oversized.code(), 1);
            }
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-134. Technique: property. Oracle: invariant.
        #[test]
        fn reading_any_bytes_never_panics_and_a_whole_read_is_complete(
            bytes in proptest::collection::vec(any::<u8>(), 0..1200),
        ) {
            let whole = complete(&bytes);
            if read(&bytes).is_ok() {
                prop_assert_eq!(whole, Ok(Some(bytes.len())));
            }
        }

        /// Verifies: REQ-TIME-59. Technique: property. Oracle: specification.
        #[test]
        fn any_algorithm_list_with_15_or_17_is_agreed(
            mut offered in proptest::collection::vec(any::<u16>(), 0..10),
            at in 0..10usize,
            strong: bool,
        ) {
            let ours = if strong { 17 } else { 15 };
            offered.insert(at.min(offered.len()), ours);
            let bytes = written(&[
                Record::NextProtocol(vec![0]),
                Record::AeadAlgorithm(offered.clone()),
                Record::EndOfMessage,
            ]);
            let agreed = read(&bytes);
            let first = offered.iter().find(|identifier| matches!(identifier, 15 | 17));
            prop_assert!(
                matches!(agreed, Ok(Request::Ntpv4(algorithm)) if Some(&algorithm.identifier()) == first)
            );
        }
    }
}
