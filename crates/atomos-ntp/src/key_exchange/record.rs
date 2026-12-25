// SPDX-License-Identifier: Apache-2.0
//
// Follows ntp-proto 1.9.0's src/nts/record.rs by the ntpd-rs contributors
// (Trifecta Tech Foundation, Tweede Golf), under Apache-2.0 OR MIT
// (ATTRIBUTION.md).

//! The records NTS's key exchange is made of (RFC 8915 section 4): a type
//! whose top bit says it is critical, a length, and a body.

use std::net::IpAddr;

use super::{Error, host_name};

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
            5 => Self::NewCookie(body.to_vec()),
            6 => Self::Server(
                std::str::from_utf8(body)
                    .ok()
                    .filter(|name| name.parse::<IpAddr>().is_ok() || host_name(name))
                    .ok_or(Error::Server)?
                    .to_owned(),
            ),
            7 => Self::Port(number(body, record_type)?),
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
        ] {
            let error = Record::read(&bytes).expect_err("malformed");
            assert!(matches!(error, Error::Body { record_type: found } if found == record_type));
        }
        let error = Record::read(&[0x80, 6, 0, 2, 0xC3, 0xA4]).expect_err("not ASCII");
        assert!(matches!(error, Error::Server));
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
