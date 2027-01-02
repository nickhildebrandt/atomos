// SPDX-License-Identifier: Apache-2.0

//! Follows `statime-ntp`: `src/nts/mod.rs`, `src/nts/messages.rs`; changed by
//! atomos as the crate's `ATTRIBUTION.md` says file by file.
//!
//! NTS's key exchange as a client makes it (RFC 8915 section 4), without
//! the TLS around it: the request's bytes, whether what has come is the
//! whole answer yet, the answer read, and what the keys are exported from
//! the TLS session as (section 5.1). The caller speaks TLS 1.3 with the
//! protocol [`atomos_cryptography::tls::NTS_PROTOCOL`] and hands the bytes
//! in and out. A server's side is [`crate::server::key_exchange`], of the
//! same records.

pub(crate) mod record;

use atomos_cryptography::nts::Algorithm;

use record::Record;

/// The port a server answers the key exchange on (RFC 8915 section 4).
pub const PORT: u16 = 4460;

/// The port NTP is asked on where the answer names none (RFC 5905).
pub const NTP_PORT: u16 = 123;

/// The exporter label the keys are drawn from the TLS session with (RFC
/// 8915 section 5.1).
pub const EXPORTER_LABEL: &str = "EXPORTER-network-time-security";

/// The longest answer read: RFC 8915 section 4's least ("clients SHOULD
/// accept responses of at least 65536 octets"), so that a server whose
/// cookies are long -- eight of 520 bytes run past upstream's 4096 -- is
/// read whole.
pub(crate) const LONGEST: usize = 65_536;

/// NTP version 4's number among the next protocols (RFC 8915 section 7.7).
pub(crate) const NTPV4: u16 = 0;

/// The algorithms a client offers, the strongest first.
pub(crate) const ALGORITHMS: [Algorithm; 2] = [Algorithm::SivCmac512, Algorithm::SivCmac256];

atomos_error::error! {
    /// Why the key exchange's answer is none to take.
    #[derive(Debug)]
    pub enum Error {
        /// Longer than 65,536 bytes, RFC 8915 section 4's least, without its
        /// end.
        #[error("an NTS key exchange answer longer than {LONGEST} bytes")]
        Oversized,
        /// End of Message or Next Protocol Negotiation without the critical
        /// bit, which RFC 8915 sections 4.1.1 and 4.1.2 set on each.
        #[error("an NTS key exchange record of type {record_type} without its critical bit")]
        Uncritical {
            /// The record's type.
            record_type: u16,
        },
        /// A record whose body is longer than its two-byte length can say:
        /// not written, never cut short (RFC 8915 section 4).
        #[error(
            "an NTS key exchange record with a body of {length} bytes, more than its length says \
         ({})",
            record::LONGEST_BODY
        )]
        Unwritable {
            /// The body's length.
            length: usize,
        },
        /// A record whose body is not the shape its type has.
        #[error("an NTS key exchange record of type {record_type} with a body of the wrong length")]
        Body {
            /// The record's type.
            record_type: u16,
        },
        /// A server named neither by an IP address nor by a host name,
        /// relative or absolute, as [`atomos_dns::name::relative_host_name`]
        /// reads one -- its one final dot dropped (RFC 8915 section 4.1.7):
        /// nothing the answer says reaches the journal or the resolver
        /// unchecked.
        #[error("an NTS key exchange answer naming a server by neither a host name nor an IP address")]
        Server,
        /// A port of 0, which no server answers on (RFC 8915 section 4.1.8).
        #[error("an NTS key exchange record naming port 0")]
        Port,
        /// A record that may appear once, twice.
        #[error("an NTS key exchange answer with its {record} twice")]
        Repeated {
            /// The record.
            record: &'static str,
        },
        /// No next protocol both sides speak, or one this client did not
        /// offer.
        #[error("an NTS key exchange answer agreeing no protocol this client offered: {found:?}")]
        Protocol {
            /// The protocols the answer named.
            found: Vec<u16>,
        },
        /// No algorithm both sides speak, or one this client did not offer.
        #[error("an NTS key exchange answer agreeing no algorithm this client offered: {found:?}")]
        Algorithm {
            /// The algorithms the answer named.
            found: Vec<u16>,
        },
        /// The server said an error (RFC 8915 section 4.1.3).
        #[error("the NTS key exchange server refused with error {code} ({})", meaning(*code))]
        Refused {
            /// The error code.
            code: u16,
        },
        /// The server said a warning, which this client knows none of and so
        /// must take as an error (RFC 8915 section 4.1.4).
        #[error("the NTS key exchange server warned with code {code}, which no warning is known as")]
        Warned {
            /// The warning code.
            code: u16,
        },
        /// A critical record this client does not know (section 4).
        #[error("an NTS key exchange answer with a critical record of unknown type {record_type}")]
        Critical {
            /// Its type.
            record_type: u16,
        },
        /// An answer without its protocol or its algorithm.
        #[error("an NTS key exchange answer without its {record}")]
        Missing {
            /// The record missing.
            record: &'static str,
        },
        /// An answer with no cookie, which leaves nothing to ask the time with.
        #[error("an NTS key exchange answer with no cookie")]
        Cookieless,
        /// Bytes after the end of the message.
        #[error("bytes after the end of an NTS key exchange answer")]
        Trailing,
    }
}

/// What an error code of RFC 8915 section 4.1.3 means.
const fn meaning(code: u16) -> &'static str {
    match code {
        0 => "unrecognised critical record",
        1 => "bad request",
        2 => "internal server error",
        _ => "an error code no standard names",
    }
}

/// The request's bytes, written at once: NTP version 4 as the next
/// protocol, the algorithms -- AES-SIV-CMAC-512 first, then -256 -- and the
/// end -- one write, as ntpsec's server needs it to be one segment.
///
/// # Errors
///
/// [`Error::Unwritable`] where the algorithms are more than a record
/// says.
pub fn request() -> Result<Vec<u8>, Error> {
    record::written(&[
        Record::NextProtocol(vec![NTPV4]),
        Record::AeadAlgorithm(
            ALGORITHMS
                .iter()
                .map(|algorithm| algorithm.identifier())
                .collect(),
        ),
        Record::EndOfMessage,
    ])
}

/// How long the answer is, where `bytes` hold it whole, ended by End of
/// Message; none where more is to come.
///
/// # Errors
///
/// A record whose body is malformed, and [`Error::Oversized`] where
/// 65,536 bytes have come without the end.
pub fn complete(bytes: &[u8]) -> Result<Option<usize>, Error> {
    ended(bytes, LONGEST)
}

/// How long the message `bytes` hold is, ended by End of Message, where
/// they hold it whole; none where more is to come -- a client's answer's,
/// or a server's request's, each with its own `longest`.
///
/// # Errors
///
/// A record whose body is malformed, and [`Error::Oversized`] where
/// `longest` bytes have come without the end.
pub(crate) fn ended(bytes: &[u8], longest: usize) -> Result<Option<usize>, Error> {
    let mut offset = 0;
    while let Some((record, length)) = Record::read(&bytes[offset..])? {
        offset += length;
        if offset > longest {
            return Err(Error::Oversized);
        }
        if record == Record::EndOfMessage {
            return Ok(Some(offset));
        }
    }
    if bytes.len() > longest {
        return Err(Error::Oversized);
    }
    Ok(None)
}

/// What the server agreed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The algorithm the session's keys are for.
    pub algorithm: Algorithm,
    /// The cookies, at most eight, the most a client keeps.
    pub cookies: Vec<Vec<u8>>,
    /// The NTP server to ask, where it is another than the key exchange's.
    pub server: Option<String>,
    /// The port to ask it on, where it is another than 123.
    pub port: Option<u16>,
}

/// The answer `input` is, whole (RFC 8915 section 4).
///
/// # Errors
///
/// Why it is no answer this client takes.
pub fn read(input: &[u8]) -> Result<Response, Error> {
    let mut protocol = None;
    let mut algorithm = None;
    let mut cookies = Vec::new();
    let mut server = None;
    let mut port = None;
    let mut offset = 0;
    loop {
        let Some((record, length)) = Record::read(&input[offset..])? else {
            return Err(Error::Missing {
                record: "end of message",
            });
        };
        offset += length;
        if offset > LONGEST {
            return Err(Error::Oversized);
        }
        match record {
            Record::EndOfMessage => break,
            Record::NextProtocol(found) => {
                once(protocol.is_some(), "next protocol")?;
                if found != [NTPV4] {
                    return Err(Error::Protocol { found });
                }
                protocol = Some(NTPV4);
            }
            Record::AeadAlgorithm(found) => {
                once(algorithm.is_some(), "algorithm")?;
                match found.as_slice() {
                    [identifier] => {
                        algorithm = Some(
                            Algorithm::of(*identifier)
                                .filter(|agreed| ALGORITHMS.contains(agreed))
                                .ok_or(Error::Algorithm { found })?,
                        );
                    }
                    _ => return Err(Error::Algorithm { found }),
                }
            }
            Record::NewCookie(cookie) => {
                if cookies.len() < crate::cookies::COOKIES {
                    cookies.push(cookie);
                }
            }
            Record::Server(name) => {
                once(server.is_some(), "server")?;
                server = Some(name);
            }
            Record::Port(number) => {
                once(port.is_some(), "port")?;
                port = Some(number);
            }
            Record::Error(code) => return Err(Error::Refused { code }),
            Record::Warning(code) => return Err(Error::Warned { code }),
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
    protocol.ok_or(Error::Missing {
        record: "next protocol",
    })?;
    let algorithm = algorithm.ok_or(Error::Missing {
        record: "algorithm",
    })?;
    if cookies.is_empty() {
        return Err(Error::Cookieless);
    }
    Ok(Response {
        algorithm,
        cookies,
        server,
        port,
    })
}

/// Refused as [`Error::Repeated`] where `seen`.
fn once(seen: bool, record: &'static str) -> Result<(), Error> {
    if seen {
        Err(Error::Repeated { record })
    } else {
        Ok(())
    }
}

/// Which way a key seals: the client's packets, or the server's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// The key the client seals its requests with, C2S.
    ClientToServer,
    /// The key the server seals its answers with, S2C.
    ServerToClient,
}

/// The exporter context a key of `algorithm` for `direction` is drawn
/// with (RFC 8915 section 5.1): NTP version 4's protocol number, the algorithm's,
/// and nought for C2S or one for S2C.
#[must_use]
pub fn context(algorithm: Algorithm, direction: Direction) -> [u8; 5] {
    let [protocol_high, protocol_low] = NTPV4.to_be_bytes();
    let [algorithm_high, algorithm_low] = algorithm.identifier().to_be_bytes();
    let way = match direction {
        Direction::ClientToServer => 0,
        Direction::ServerToClient => 1,
    };
    [
        protocol_high,
        protocol_low,
        algorithm_high,
        algorithm_low,
        way,
    ]
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::nts::Algorithm;
    use proptest::collection::vec;
    use proptest::prelude::{Strategy, any, prop_assert, prop_assert_eq, proptest};

    use super::{
        Direction, Error, LONGEST, Response, complete, context, read, record::Record, request,
    };

    /// An answer of `records`, as a server writes it.
    fn answer(records: &[Record]) -> Vec<u8> {
        super::record::written(records).expect("written")
    }

    /// The answer a server gives that agrees everything.
    fn agreed() -> Vec<Record> {
        vec![
            Record::NextProtocol(vec![0]),
            Record::AeadAlgorithm(vec![15]),
            Record::NewCookie(vec![1; 100]),
            Record::NewCookie(vec![2; 100]),
            Record::Server("sth1.nts.netnod.se".to_owned()),
            Record::Port(123),
            Record::Unknown {
                record_type: 0x2000,
                critical: false,
            },
            Record::EndOfMessage,
        ]
    }

    /// Verifies: REQ-TIME-149. Technique: syntax. Oracle: specification.
    #[test]
    fn the_request_offers_ntpv4_and_both_siv_algorithms_critically() {
        assert_eq!(
            request().expect("written"),
            [
                0x80, 1, 0, 2, 0, 0, 0x80, 4, 0, 4, 0, 17, 0, 15, 0x80, 0, 0, 0
            ]
        );
    }

    /// Verifies: REQ-TIME-148. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn an_answer_that_agrees_everything_is_read_whole() {
        let bytes = answer(&agreed());
        assert_eq!(complete(&bytes).expect("framed"), Some(bytes.len()));
        assert_eq!(complete(&bytes[..bytes.len() - 1]).expect("framed"), None);
        assert_eq!(
            read(&bytes).expect("read"),
            Response {
                algorithm: Algorithm::SivCmac256,
                cookies: vec![vec![1; 100], vec![2; 100]],
                server: Some("sth1.nts.netnod.se".to_owned()),
                port: Some(123),
            }
        );
    }

    /// Verifies: REQ-TIME-147. Technique: partition. Oracle: specification.
    #[test]
    fn more_cookies_than_a_source_keeps_are_cut_to_eight() {
        let mut records = vec![
            Record::NextProtocol(vec![0]),
            Record::AeadAlgorithm(vec![17]),
        ];
        records.extend((0..10u8).map(|cookie| Record::NewCookie(vec![cookie])));
        records.push(Record::EndOfMessage);
        let response = read(&answer(&records)).expect("read");
        assert_eq!(response.cookies.len(), 8);
        assert_eq!(response.algorithm, Algorithm::SivCmac512);
    }

    /// Verifies: REQ-TIME-148. Technique: decision-table, syntax. Oracle: specification.
    #[test]
    fn answers_this_client_cannot_take_are_refused_for_their_reason() {
        let with = |replace: usize, record: Record| {
            let mut records = agreed();
            records[replace] = record;
            answer(&records)
        };
        let with_also = |record: Record| {
            let mut records = agreed();
            records.insert(0, record);
            answer(&records)
        };
        for (bytes, said) in [
            (with(0, Record::NextProtocol(vec![0x8001])), "no protocol"),
            (with(0, Record::NextProtocol(vec![])), "no protocol"),
            (with(1, Record::AeadAlgorithm(vec![30])), "no algorithm"),
            (with(1, Record::AeadAlgorithm(vec![15, 17])), "no algorithm"),
            (
                with_also(Record::NextProtocol(vec![0])),
                "next protocol twice",
            ),
            (
                with_also(Record::AeadAlgorithm(vec![15])),
                "algorithm twice",
            ),
            (with_also(Record::Server("a".to_owned())), "server twice"),
            (with_also(Record::Port(1)), "port twice"),
            (with_also(Record::Error(1)), "error 1 (bad request)"),
            (with_also(Record::Error(0)), "unrecognised critical record"),
            (with_also(Record::Error(2)), "internal server error"),
            (with_also(Record::Error(77)), "no standard names"),
            (with_also(Record::Warning(5)), "warned with code 5"),
            (
                with_also(Record::Unknown {
                    record_type: 0x99,
                    critical: true,
                }),
                "critical record of unknown type 153",
            ),
            (answer(&agreed()[1..]), "without its next protocol"),
            (
                answer(&[Record::NextProtocol(vec![0]), Record::EndOfMessage]),
                "without its algorithm",
            ),
            (
                answer(&[
                    Record::NextProtocol(vec![0]),
                    Record::AeadAlgorithm(vec![15]),
                    Record::EndOfMessage,
                ]),
                "no cookie",
            ),
            (answer(&agreed()[..3]), "without its end of message"),
            ([answer(&agreed()), vec![0]].concat(), "after the end"),
            (vec![0x00, 5, 0x10, 0x01], "without its end of message"),
        ] {
            let error = read(&bytes).expect_err("refused");
            assert!(error.to_string().contains(said), "{said}");
        }
    }

    /// Verifies: REQ-TIME-148. Technique: boundary. Oracle: specification.
    ///
    /// The longest answer, RFC 8915 section 4's least a client accepts,
    /// 65,536 bytes: an answer of 65,535 and of 65,536 bytes read whole,
    /// one of 65,537 refused, each the protocol, the algorithm, cookies and
    /// the end, its length made up by its last cookie; an answer whose end
    /// has not come waited for to 65,536 bytes and refused past them; and
    /// eight cookies of 520 bytes, past upstream's 4096, taken.
    #[test]
    fn an_answer_is_read_to_65536_bytes_and_refused_a_byte_beyond() {
        assert_eq!(LONGEST, 65_536);
        let head = [
            Record::NextProtocol(vec![0]),
            Record::AeadAlgorithm(vec![15]),
        ];
        // `head`, cookies of 60,000 bytes and one of `last`, and the end.
        let of = |last: usize| {
            let mut records = head.to_vec();
            records.push(Record::NewCookie(vec![1; 60_000]));
            records.push(Record::NewCookie(vec![2; last]));
            records.push(Record::EndOfMessage);
            answer(&records)
        };
        let fixed = of(1).len() - 1;
        for (length, taken) in [(LONGEST - 1, true), (LONGEST, true), (LONGEST + 1, false)] {
            let bytes = of(length - fixed);
            assert_eq!(bytes.len(), length);
            if taken {
                assert_eq!(complete(&bytes).expect("framed"), Some(length));
                assert_eq!(read(&bytes).expect("read").cookies.len(), 2);
            } else {
                assert!(matches!(complete(&bytes), Err(Error::Oversized)));
                assert!(matches!(read(&bytes), Err(Error::Oversized)));
            }
        }
        // A cookie record that says it is longer than all that came.
        for (length, waited) in [(LONGEST, true), (LONGEST + 1, false)] {
            let mut unended = vec![0u8; length];
            unended[..4].copy_from_slice(&[0, 5, 0xFF, 0xFF]);
            let found = complete(&unended);
            assert_eq!(found.is_ok_and(|whole| whole.is_none()), waited, "{length}");
        }
        let mut eight = head.to_vec();
        eight.extend((0..8).map(|cookie| Record::NewCookie(vec![cookie; 520])));
        eight.push(Record::EndOfMessage);
        let bytes = answer(&eight);
        assert!(bytes.len() > 4096);
        assert_eq!(read(&bytes).expect("read").cookies.len(), 8);
        assert!(Error::Oversized.to_string().contains("65536"));
    }

    /// Verifies: REQ-TIME-150. Technique: partition. Oracle: specification.
    #[test]
    fn the_keys_are_exported_under_rfc_8915_s_contexts() {
        assert_eq!(
            context(Algorithm::SivCmac256, Direction::ClientToServer),
            [0, 0, 0, 15, 0]
        );
        assert_eq!(
            context(Algorithm::SivCmac512, Direction::ServerToClient),
            [0, 0, 0, 17, 1]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-134. Technique: property. Oracle: invariant.
        #[test]
        fn reading_any_bytes_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            let _ = complete(&bytes);
            let _ = read(&bytes);
        }

        /// Verifies: REQ-TIME-238. Technique: property. Oracle: relation.
        #[test]
        fn a_complete_answer_is_whole_at_the_length_it_says(
            cookies in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..200), 1..8),
        ) {
            let mut records = vec![Record::NextProtocol(vec![0]), Record::AeadAlgorithm(vec![17])];
            records.extend(cookies.iter().cloned().map(Record::NewCookie));
            records.push(Record::EndOfMessage);
            let bytes = answer(&records);
            prop_assert_eq!(complete(&bytes).expect("framed"), Some(bytes.len()));
            prop_assert_eq!(read(&bytes).expect("read").cookies, cookies);
        }

        /// Verifies: REQ-TIME-51. Technique: property. Oracle: specification.
        ///
        /// Any host name of RFC 1123 section 2.1's grammar -- one to three
        /// labels of 1 to 63 letters, digits and hyphens, none beginning or
        /// ending with a hyphen, the last no number, as the highest-level
        /// label is alphabetic there and a number is each form
        /// `inet_aton(3)` reads as one (RFC 3696 section 2) -- that an
        /// answer names its NTP server by is taken as said. The same name
        /// with any one character put in anywhere that is neither a
        /// letter, a digit, a hyphen, a dot nor a colon -- which no host
        /// name and no IP address holds -- is neither, and the answer is
        /// refused (RFC 8915 section 4.1.7).
        #[test]
        fn an_answer_naming_its_server_by_neither_a_host_name_nor_an_address_is_refused(
            labels in vec("[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?", 1..4)
                .prop_filter("a last label that is no number", |labels| {
                    labels.last().is_some_and(|last| {
                        let hexadecimal = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
                        !match hexadecimal {
                            Some(digits) => digits.bytes().all(|byte| byte.is_ascii_hexdigit()),
                            None => last.bytes().all(|byte| byte.is_ascii_digit()),
                        }
                    })
                }),
            foreign in any::<char>().prop_filter("no character of a name or an address", |&found| {
                !(found.is_ascii_alphanumeric() || matches!(found, '-' | '.' | ':'))
            }),
            at in any::<usize>(),
        ) {
            let named = |name: &str| {
                let mut records = agreed();
                records[4] = Record::Server(name.to_owned());
                answer(&records)
            };
            let name = labels.join(".");
            prop_assert_eq!(read(&named(&name)).expect("taken").server, Some(name.clone()));
            let mut forged = name.clone();
            forged.insert(at % (name.len() + 1), foreign);
            prop_assert!(matches!(read(&named(&forged)), Err(Error::Server)));
        }
    }
}
