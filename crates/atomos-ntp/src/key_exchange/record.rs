// SPDX-License-Identifier: Apache-2.0
//
// Follows statime-ntp 2.0.0's src/nts/record.rs (ntp-proto 1.9.0's, before
// its upstream, ntpd-rs, was renamed Statime), by the ntpd-rs and Statime
// contributors (Trifecta Tech Foundation, Tweede Golf), under Apache-2.0 OR
// MIT (ATTRIBUTION.md).

//! The records NTS's key exchange is made of (RFC 8915 section 4): a type
//! whose top bit says it is critical, a length, and a body.

use std::net::IpAddr;

use atomos_dns::name::is_host_name;

use super::Error;

/// The critical bit of a record's type.
const CRITICAL: u16 = 0x8000;

/// One record, of those a client or a server writes or reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Record {
    /// End of Message, type 0 (section 4.1.1).
    EndOfMessage,
    /// NTS Next Protocol Negotiation, type 1 (section 4.1.2).
    NextProtocol(Vec<u16>),
    /// Error, type 2 (section 4.1.3).
    Error(u16),
    /// Warning, type 3 (section 4.1.4).
    Warning(u16),
    /// AEAD Algorithm Negotiation, type 4 (section 4.1.5).
    AeadAlgorithm(Vec<u16>),
    /// New Cookie for NTP version 4, type 5 (section 4.1.6).
    NewCookie(Vec<u8>),
    /// NTP version 4 Server Negotiation, type 6 (section 4.1.7).
    Server(String),
    /// NTP version 4 Port Negotiation, type 7 (section 4.1.8).
    Port(u16),
    /// A type this client does not know.
    Unknown {
        /// Its type, the critical bit cleared.
        record_type: u16,
        /// Whether the critical bit was set.
        critical: bool,
    },
}

impl Record {
    /// The record at the start of `bytes`, and how many bytes it took;
    /// none where it is not all there yet.
    pub(crate) fn read(bytes: &[u8]) -> Result<Option<(Self, usize)>, Error> {
        let [t0, t1, l0, l1, rest @ ..] = bytes else {
            return Ok(None);
        };
        let raw_type = u16::from_be_bytes([*t0, *t1]);
        let length = usize::from(u16::from_be_bytes([*l0, *l1]));
        let Some(body) = rest.get(..length) else {
            return Ok(None);
        };
        let critical = raw_type & CRITICAL != 0;
        let record_type = raw_type & !CRITICAL;
        let record = match record_type {
            0 if body.is_empty() => Self::EndOfMessage,
            1 => Self::NextProtocol(numbers(body, record_type)?),
            2 => Self::Error(number(body, record_type)?),
            3 => Self::Warning(number(body, record_type)?),
            4 => Self::AeadAlgorithm(numbers(body, record_type)?),
            // A cookie of no byte is none to ask with (section 4.1.6).
            5 if body.is_empty() => return Err(Error::Body { record_type }),
            5 => Self::NewCookie(body.to_vec()),
            6 => Self::Server(
                std::str::from_utf8(body)
                    .ok()
                    .filter(|name| name.parse::<IpAddr>().is_ok() || is_host_name(name))
                    .ok_or(Error::Server)?
                    .to_owned(),
            ),
            7 => match number(body, record_type)? {
                0 => return Err(Error::Port),
                port => Self::Port(port),
            },
            0 => return Err(Error::Body { record_type }),
            _ => Self::Unknown {
                record_type,
                critical,
            },
        };
        Ok(Some((record, 4 + length)))
    }

    /// The record as `out` gets it, critical as RFC 8915 says each is that
    /// a client or a server sends: every one but a new cookie, whose bit
    /// is never set (section 4.1.6).
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        let (record_type, body): (u16, Vec<u8>) = match self {
            Self::EndOfMessage => (CRITICAL, Vec::new()),
            Self::NextProtocol(identifiers) => (1 | CRITICAL, bytes_of(identifiers)),
            Self::AeadAlgorithm(identifiers) => (4 | CRITICAL, bytes_of(identifiers)),
            Self::Error(code) => (2 | CRITICAL, code.to_be_bytes().to_vec()),
            Self::Warning(code) => (3 | CRITICAL, code.to_be_bytes().to_vec()),
            Self::NewCookie(cookie) => (5, cookie.clone()),
            Self::Server(name) => (6 | CRITICAL, name.as_bytes().to_vec()),
            Self::Port(port) => (7 | CRITICAL, port.to_be_bytes().to_vec()),
            Self::Unknown {
                record_type,
                critical,
            } => (
                record_type | if *critical { CRITICAL } else { 0 },
                Vec::new(),
            ),
        };
        out.extend_from_slice(&record_type.to_be_bytes());
        let length = u16::try_from(body.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&body[..usize::from(length)]);
    }
}

/// The two-byte numbers `body` holds, of a record that holds nothing else.
fn numbers(body: &[u8], record_type: u16) -> Result<Vec<u16>, Error> {
    if !body.len().is_multiple_of(2) {
        return Err(Error::Body { record_type });
    }
    Ok(body
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes(*pair))
        .collect())
}

/// The one two-byte number `body` is.
fn number(body: &[u8], record_type: u16) -> Result<u16, Error> {
    match body {
        [high, low] => Ok(u16::from_be_bytes([*high, *low])),
        _ => Err(Error::Body { record_type }),
    }
}

/// The two-byte numbers as the wire writes them.
fn bytes_of(numbers: &[u16]) -> Vec<u8> {
    numbers
        .iter()
        .flat_map(|number| number.to_be_bytes())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::Record;
    use crate::key_exchange::Error;

    /// Verifies: REQ-TIME-133. Technique: partition. Oracle: relation.
    #[test]
    fn every_record_reads_back_as_it_was_written() {
        for record in [
            Record::EndOfMessage,
            Record::NextProtocol(vec![0]),
            Record::Error(1),
            Record::Warning(9),
            Record::AeadAlgorithm(vec![17, 15]),
            Record::NewCookie(vec![1, 2, 3]),
            Record::Server("ptbtime1.ptb.de".to_owned()),
            Record::Port(123),
            Record::Unknown {
                record_type: 0x40,
                critical: true,
            },
            Record::Unknown {
                record_type: 0x41,
                critical: false,
            },
        ] {
            let mut bytes = Vec::new();
            record.write(&mut bytes);
            let (back, length) = Record::read(&bytes).expect("read").expect("whole");
            assert_eq!((back, length), (record, bytes.len()));
        }
    }

    /// Verifies: REQ-TIME-133. Technique: partition. Oracle: specification.
    #[test]
    fn a_record_not_all_there_reads_as_none() {
        assert_eq!(Record::read(&[0x80]).expect("partial"), None);
        assert_eq!(Record::read(&[0x00, 5, 0, 4, 1]).expect("partial"), None);
    }

    /// Verifies: REQ-TIME-133, REQ-TIME-51. Technique: syntax. Oracle: specification.
    #[test]
    fn bodies_of_the_wrong_shape_are_refused() {
        for (bytes, record_type) in [
            (vec![0x80, 0, 0, 1, 0], 0),
            (vec![0x80, 1, 0, 1, 0], 1),
            (vec![0x80, 2, 0, 1, 0], 2),
            (vec![0x80, 7, 0, 3, 0, 0, 0], 7),
            // Verifies: RFC 8915 section 4.1.6 -- a New Cookie record's body
            // is the cookie; one of no byte is none.
            (vec![0, 5, 0, 0], 5),
        ] {
            let error = Record::read(&bytes).expect_err("malformed");
            assert!(matches!(error, Error::Body { record_type: found } if found == record_type));
        }
        let error = Record::read(&[0x80, 6, 0, 2, 0xC3, 0xA4]).expect_err("not ASCII");
        assert!(matches!(error, Error::Server));
    }

    #[test]
    fn a_port_is_taken_only_where_a_server_can_answer_on_it() {
        // Verifies: RFC 8915 section 4.1.8 -- the record names the UDP port
        // the NTP server answers on; port 0 is none (RFC 6335 section 6:
        // reserved). Technique: boundary -- 0, 1, 123, 65535. Oracle: the
        // sections' text.
        let error = Record::read(&[0x80, 7, 0, 2, 0, 0]).expect_err("port 0");
        assert!(matches!(error, Error::Port));
        assert!(error.to_string().contains("port 0"));
        for port in [1_u16, 123, 65_535] {
            let mut bytes = vec![0x80, 7, 0, 2];
            bytes.extend_from_slice(&port.to_be_bytes());
            assert_eq!(
                Record::read(&bytes).expect("read"),
                Some((Record::Port(port), 6))
            );
        }
    }

    /// What a record's bytes read as: a record and its length, more to
    /// come, or the type of a record whose body is malformed.
    #[derive(Debug, PartialEq, Eq)]
    enum Read {
        /// A record of so many bytes.
        Whole(Record, usize),
        /// Not all there yet.
        Partial,
        /// A body of the wrong shape for its type.
        Malformed(u16),
    }

    #[test]
    fn upstream_s_byte_vectors_read_as_rfc_8915_section_4_says() {
        // Verifies: RFC 8915 section 4 (a record's critical bit, type,
        // length and body; sections 4.1.1-4.1.8 each record's body).
        // Technique: known answers -- the byte vectors of ntp-proto 1.9.0's
        // src/nts/record.rs tests, carried. Oracle: the RFC's layout; where
        // atomos is stricter than upstream, the section that makes it so is
        // named beside the vector. A record cut short is "more to come" here
        // (the key exchange's stream reads on), where upstream refused it.
        use Read::{Malformed, Partial, Whole};
        let unknown = |record_type, critical| Record::Unknown {
            record_type,
            critical,
        };
        let vectors: Vec<(&[u8], Read)> = vec![
            // End of Message (4.1.1).
            (&[0, 0, 0, 0], Whole(Record::EndOfMessage, 4)),
            (&[0x80, 0, 0, 0], Whole(Record::EndOfMessage, 4)),
            (&[0x80, 0, 0, 0, 0, 0], Whole(Record::EndOfMessage, 4)),
            // Upstream took a body; section 4.1.1 gives the record none.
            (&[0, 0, 0, 3, 1, 2, 3], Malformed(0)),
            (&[0x80, 0, 0, 3, 1, 2, 3], Malformed(0)),
            (&[0x80, 0, 0, 3], Partial),
            // Next Protocol Negotiation (4.1.2).
            (&[0, 1, 0, 2, 0, 0], Whole(Record::NextProtocol(vec![0]), 6)),
            (
                &[0, 1, 0, 2, 0, 0, 0, 0],
                Whole(Record::NextProtocol(vec![0]), 6),
            ),
            (
                &[0x80, 1, 0, 2, 0, 0],
                Whole(Record::NextProtocol(vec![0]), 6),
            ),
            (&[0x80, 1, 0, 0], Whole(Record::NextProtocol(vec![]), 4)),
            (
                &[0x80, 1, 0, 4, 0, 0, 0, 4],
                Whole(Record::NextProtocol(vec![0, 4]), 8),
            ),
            (&[0x80, 1, 0, 1, 0], Malformed(1)),
            (&[0x80, 1, 0, 2, 0], Partial),
            // Error (4.1.3).
            (&[0x80, 2, 0, 2, 0, 0], Whole(Record::Error(0), 6)),
            (&[0, 2, 0, 2, 0, 0], Whole(Record::Error(0), 6)),
            (&[0x80, 2, 0, 2, 0, 1], Whole(Record::Error(1), 6)),
            (&[0x80, 2, 0, 2, 0, 2], Whole(Record::Error(2), 6)),
            (&[0x80, 2, 0, 2, 0, 3], Whole(Record::Error(3), 6)),
            (&[0x80, 2, 0, 4, 0, 3, 0, 0], Malformed(2)),
            (&[0x80, 2, 0, 1, 0], Malformed(2)),
            (&[0x80, 2, 0, 2, 0], Partial),
            // Warning (4.1.4).
            (&[0x80, 3, 0, 2, 0, 0], Whole(Record::Warning(0), 6)),
            (&[0, 3, 0, 2, 0, 0], Whole(Record::Warning(0), 6)),
            (&[0x80, 3, 0, 2, 0, 0, 0, 0], Whole(Record::Warning(0), 6)),
            (&[0x80, 3, 0, 2, 0], Partial),
            (&[0x80, 3, 0, 1, 0], Malformed(3)),
            (&[0x80, 3, 0, 3, 0, 0, 0], Malformed(3)),
            // AEAD Algorithm Negotiation (4.1.5).
            (
                &[0x80, 4, 0, 2, 0, 0],
                Whole(Record::AeadAlgorithm(vec![0]), 6),
            ),
            (
                &[0, 4, 0, 4, 0, 15, 0, 17],
                Whole(Record::AeadAlgorithm(vec![15, 17]), 8),
            ),
            (
                &[0, 4, 0, 2, 0, 0, 1, 2],
                Whole(Record::AeadAlgorithm(vec![0]), 6),
            ),
            (&[0, 4, 0, 2, 0], Partial),
            (&[0, 4, 0, 3, 0, 2, 0], Malformed(4)),
            // New Cookie for NTPv4 (4.1.6).
            (
                &[0x80, 5, 0, 2, 16, 17],
                Whole(Record::NewCookie(vec![16, 17]), 6),
            ),
            // Upstream took a cookie of no byte; it is none to ask with.
            (&[0, 5, 0, 0], Malformed(5)),
            (&[0, 5, 0, 0, 16, 17], Malformed(5)),
            (&[0x80, 5, 0, 3, 1, 2], Partial),
            // NTPv4 Server Negotiation (4.1.7).
            (
                &[0x80, 6, 0, 5, b'h', b'e', b'l', b'l', b'o'],
                Whole(Record::Server("hello".to_owned()), 9),
            ),
            (
                &[0x80, 6, 0, 5, b'h', b'e', b'l', b'l', b'o', b' ', b'w'],
                Whole(Record::Server("hello".to_owned()), 9),
            ),
            (&[0x80, 6, 0, 5, b'h', b'e', b'l'], Partial),
            // NTPv4 Port Negotiation (4.1.8).
            (&[0x80, 7, 0, 2, 0, 123], Whole(Record::Port(123), 6)),
            (&[0, 7, 0, 2, 0, 123, 5, 6, 7], Whole(Record::Port(123), 6)),
            (&[0, 7, 0, 3, 0, 123, 5], Malformed(7)),
            (&[0, 7, 0, 1, 0, 123], Malformed(7)),
            (&[0, 7, 0, 2, 0], Partial),
            // Types no RFC names -- upstream's keep-alive and lists of the
            // draft of NTS's pools, which atomos did not take -- are records
            // unknown, critical or not (section 4).
            (&[0, 8, 0, 0], Whole(unknown(8, false), 4)),
            (&[0x80, 8, 0, 2, 0, 3], Whole(unknown(8, true), 6)),
            (&[0, 8, 0, 2], Partial),
            (&[0x80, 9, 0, 4, 0, 0, 0, 1], Whole(unknown(9, true), 8)),
            (
                &[0x80, 10, 0, 8, 0, 15, 0, 32, 0, 17, 0, 64],
                Whole(unknown(10, true), 12),
            ),
        ];
        for (bytes, expected) in vectors {
            let found = match Record::read(bytes) {
                Ok(Some((record, length))) => Whole(record, length),
                Ok(None) => Partial,
                Err(Error::Body { record_type }) => Malformed(record_type),
                Err(error) => panic!("{bytes:?}: {}", atomos_error::said(&error)),
            };
            assert_eq!(found, expected, "{bytes:?}");
        }
    }

    #[test]
    fn records_are_written_as_upstream_s_byte_vectors() {
        // Verifies: RFC 8915 section 4 -- each record's type, critical bit
        // as the RFC asks of a sender, length and body. Technique: known
        // answers, ntp-proto 1.9.0's serialisation vectors carried. Oracle:
        // the RFC's layout.
        for (record, bytes) in [
            (Record::EndOfMessage, &[0x80, 0, 0, 0][..]),
            (
                Record::NextProtocol(vec![0, 1]),
                &[0x80, 1, 0, 4, 0, 0, 0, 1],
            ),
            (Record::Error(0), &[0x80, 2, 0, 2, 0, 0]),
            (Record::Error(3), &[0x80, 2, 0, 2, 0, 3]),
            (Record::Warning(3), &[0x80, 3, 0, 2, 0, 3]),
            (
                Record::AeadAlgorithm(vec![15, 17]),
                &[0x80, 4, 0, 4, 0, 15, 0, 17],
            ),
            (Record::NewCookie(vec![1, 2, 3]), &[0, 5, 0, 3, 1, 2, 3]),
            (
                Record::Server("hi".to_owned()),
                &[0x80, 6, 0, 2, b'h', b'i'],
            ),
            (Record::Port(123), &[0x80, 7, 0, 2, 0, 123]),
        ] {
            let mut written = Vec::new();
            record.write(&mut written);
            assert_eq!(written, bytes, "{record:?}");
        }
    }

    /// A type 6 record naming `name`.
    fn server(name: &str) -> Vec<u8> {
        let mut bytes = vec![0x80, 6];
        bytes.extend_from_slice(&u16::try_from(name.len()).expect("short").to_be_bytes());
        bytes.extend_from_slice(name.as_bytes());
        bytes
    }

    /// Verifies: REQ-TIME-51, REQ-TIME-177. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn a_server_is_taken_only_by_a_host_name_or_an_ip_address() {
        // Checked where it is read: what a key exchange names its NTP
        // server by reaches the journal and the resolver, so a name with a
        // line break, a control character, a space or a shell's or a
        // path's characters in it is refused (RFC 8915 section 4.1.7).
        for refused in [
            "ptbtime1.ptb.de\n<0>atomos-time: forged",
            "ptbtime1.ptb.de\r",
            "ptb\u{1b}[2Jtime1.ptb.de",
            "ptb\0time1.ptb.de",
            "ptbtime1 ptb.de",
            "../../etc/passwd",
            "$(reboot).ptb.de",
            "ptbtime1.ptb.de.",
            ".ptb.de",
            "-ptbtime1.ptb.de",
            "ptbtime1-.ptb.de",
            "ptbtime1..ptb.de",
            "",
            &"a".repeat(64),
            &["a"; 128].join("."),
            "fe80::1%eth0",
            // Verifies: RFC 8915 section 4.1.7 ("IPv4 addresses MUST be in
            // dotted decimal notation") with RFC 1123 section 2.1: what
            // reads as an IPv4 address in a resolver's laxer forms is no
            // host name.
            "127.1",
            "0x7f.1",
            "999.1.1.1",
            "0x7f",
        ] {
            let error = Record::read(&server(refused)).expect_err(refused);
            assert!(matches!(error, Error::Server), "{refused:?}");
        }
        // The breaker: what RFC 8915 lets a server be named by is taken.
        for taken in [
            "ptbtime1.ptb.de",
            "sth1.nts.netnod.se",
            "time-1.example",
            "localhost",
            &"a".repeat(63),
            &["a"; 127].join("."),
            "192.0.2.1",
            "2001:db8::1",
            "::1",
        ] {
            let (record, _) = Record::read(&server(taken)).expect(taken).expect("whole");
            assert_eq!(record, Record::Server(taken.to_owned()));
        }
    }
}
