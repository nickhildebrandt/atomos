// SPDX-License-Identifier: Apache-2.0

//! Follows `statime-ntp`: `src/nts/record.rs`; changed by atomos as the crate's
//! `ATTRIBUTION.md` says file by file.
//!
//! The records NTS's key exchange is made of (RFC 8915 section 4): a type
//! whose top bit says it is critical, a length, and a body.

use std::net::IpAddr;

use super::Error;

/// The critical bit of a record's type.
const CRITICAL: u16 = 0x8000;

/// The most bytes a record's body holds: what its two-byte length says at
/// most (RFC 8915 section 4).
pub(crate) const LONGEST_BODY: usize = 65_535;

/// End of Message's bytes: type 0, critical, and no body (section
/// 4.1.1).
const END_OF_MESSAGE: [u8; 4] = [0x80, 0, 0, 0];

/// The bytes of a critical record of type `record_type` whose body is the
/// one two-byte number `value`: an Error, a Warning, a Port.
const fn numbered(record_type: u16, value: u16) -> [u8; 6] {
    let [type_high, type_low] = (record_type | CRITICAL).to_be_bytes();
    let [high, low] = value.to_be_bytes();
    [type_high, type_low, 0, 2, high, low]
}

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
    /// NTP version 4 Server Negotiation, type 6 (section 4.1.7): an IP
    /// address, or a host name in its relative form -- read relative or
    /// absolute, its one final dot dropped, and asked of DNS as it is, a
    /// fully qualified name, never completed by a search list.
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
            // End of Message and Next Protocol Negotiation are critical
            // (sections 4.1.1 and 4.1.2: "The Critical Bit MUST be set").
            0 | 1 if !critical => return Err(Error::Uncritical { record_type }),
            0 if body.is_empty() => Self::EndOfMessage,
            1 => Self::NextProtocol(numbers(body, record_type)?),
            2 => Self::Error(number(body, record_type)?),
            3 => Self::Warning(number(body, record_type)?),
            4 => Self::AeadAlgorithm(numbers(body, record_type)?),
            // A cookie of no byte is none to ask with (section 4.1.6).
            5 if body.is_empty() => return Err(Error::Body { record_type }),
            5 => Self::NewCookie(body.to_vec()),
            6 => Self::Server(server(body).ok_or(Error::Server)?),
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
    /// is never set (section 4.1.6). A record of a fixed body cannot fail;
    /// one whose body is longer than its length can say is refused, and
    /// nothing of it written.
    ///
    /// # Errors
    ///
    /// [`Error::Unwritable`] for a body of more than [`LONGEST_BODY`]
    /// bytes.
    pub(crate) fn write(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Self::EndOfMessage => out.extend_from_slice(&END_OF_MESSAGE),
            Self::Error(code) => out.extend_from_slice(&numbered(2, *code)),
            Self::Warning(code) => out.extend_from_slice(&numbered(3, *code)),
            Self::Port(port) => out.extend_from_slice(&numbered(7, *port)),
            Self::NextProtocol(identifiers) => {
                bodied(out, 1 | CRITICAL, &bytes_of(identifiers))?;
            }
            Self::AeadAlgorithm(identifiers) => {
                bodied(out, 4 | CRITICAL, &bytes_of(identifiers))?;
            }
            Self::NewCookie(cookie) => bodied(out, 5, cookie)?,
            Self::Server(name) => bodied(out, 6 | CRITICAL, name.as_bytes())?,
            Self::Unknown {
                record_type,
                critical,
            } => {
                let raw = record_type | if *critical { CRITICAL } else { 0 };
                out.extend_from_slice(&raw.to_be_bytes());
                out.extend_from_slice(&[0, 0]);
            }
        }
        Ok(())
    }
}

/// The bytes of `records`, one after another.
///
/// # Errors
///
/// [`Error::Unwritable`] where a record's body is longer than its length
/// can say, and nothing is written.
pub(crate) fn written(records: &[Record]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for record in records {
        record.write(&mut out)?;
    }
    Ok(out)
}

/// The answer that refuses with the Error record of `code` (section
/// 4.1.3), and End of Message: of bodies fixed in length, written whatever
/// the code.
pub(crate) fn refusal(code: u16) -> Vec<u8> {
    [numbered(2, code).as_slice(), END_OF_MESSAGE.as_slice()].concat()
}

/// The record of the raw type `raw_type` -- the critical bit among it --
/// and `body`, as `out` gets it.
///
/// # Errors
///
/// [`Error::Unwritable`] for a body longer than a record's length says,
/// [`LONGEST_BODY`]: refused, never cut to it.
fn bodied(out: &mut Vec<u8>, raw_type: u16, body: &[u8]) -> Result<(), Error> {
    let length = u16::try_from(body.len()).map_err(|_| Error::Unwritable { length: body.len() })?;
    out.extend_from_slice(&raw_type.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(body);
    Ok(())
}

/// The server a Server Negotiation record's `body` names (section 4.1.7):
/// an IP address as it is, or a host name relative or absolute -- an
/// absolute one ends in one dot, the root's empty label after it (RFC 1034
/// section 3.1) -- in its relative form, as DNS's one reader of a host
/// name's text reads it ([`atomos_dns::name::relative_host_name`]), whose
/// last label is no number ([`numeric`]); none where it is neither, two
/// dots at the end among it, so that nothing an answer says reaches the
/// journal or the resolver unchecked.
fn server(body: &[u8]) -> Option<String> {
    let name = std::str::from_utf8(body).ok()?;
    if name.parse::<IpAddr>().is_ok() {
        return Some(name.to_owned());
    }
    atomos_dns::name::relative_host_name(name)
        .filter(|name| !name.rsplit('.').next().is_some_and(numeric))
        .map(str::to_owned)
}

/// Whether `label` is a number, decimal or hexadecimal after `0x`, as a
/// resolver's laxer forms of an IPv4 address read one (`inet_aton(3)`):
/// RFC 8915 section 4.1.7 has an IPv4 address in dotted decimal alone, and
/// a host name's highest label is alphabetic (RFC 1123 section 2.1, RFC
/// 3696 section 2), so `127.1` and `0x7f.1` name no server.
fn numeric(label: &str) -> bool {
    match label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        Some(digits) => digits.bytes().all(|byte| byte.is_ascii_hexdigit()),
        None => label.bytes().all(|byte| byte.is_ascii_digit()),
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
            record.write(&mut bytes).expect("written");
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

    /// Verifies: REQ-TIME-148, REQ-TIME-59. Technique: decision-table. Oracle: specification.
    ///
    /// Whether a record is read, by two conditions: K, its type is one
    /// RFC 8915 makes critical -- End of Message (section 4.1.1) and Next
    /// Protocol Negotiation (section 4.1.2), "The Critical Bit MUST be
    /// set" --; C, its critical bit is set. Read where C or not K; refused
    /// as not critical where K and not C. Rows: 1 End of Message, C ->
    /// read; 2 End of Message, not C -> refused; 3 Next Protocol, C ->
    /// read; 4 Next Protocol, not C -> refused; 5 a New Cookie (not K),
    /// not C -> read; 6 an Error (not K), C -> read. Pairs: C decides
    /// alone in rows 1/2 and 3/4; K in rows 2/5.
    #[test]
    fn end_of_message_and_next_protocol_are_read_only_critical() {
        for (row, bytes, read) in [
            ("1", vec![0x80_u8, 0, 0, 0], true),
            ("2", vec![0, 0, 0, 0], false),
            ("3", vec![0x80, 1, 0, 2, 0, 0], true),
            ("4", vec![0, 1, 0, 2, 0, 0], false),
            ("5", vec![0, 5, 0, 2, 7, 7], true),
            ("6", vec![0x80, 2, 0, 2, 0, 1], true),
        ] {
            let found = Record::read(&bytes);
            if read {
                assert!(matches!(found, Ok(Some(_))), "{row}: {found:?}");
            } else {
                let error = found.expect_err("not critical");
                assert!(
                    matches!(error, Error::Uncritical { record_type } if record_type == u16::from(bytes[1])),
                    "{row}"
                );
                assert!(
                    error.to_string().contains("without its critical bit"),
                    "{row}"
                );
            }
        }
    }

    /// Verifies: REQ-TIME-258. Technique: boundary. Oracle: specification.
    ///
    /// A record's body by its length against what its two-byte length says
    /// (RFC 8915 section 4): 65,535 bytes written whole and read back, one
    /// more refused with its length and nothing written -- for each record
    /// of a body that varies: a cookie, a server's name, and the lists of
    /// protocols and of algorithms, whose numbers take two bytes each.
    #[test]
    fn a_record_is_written_to_the_longest_body_its_length_says_and_refused_past_it() {
        // The lists' longest body is 65,534 bytes, a whole number of
        // two-byte numbers; one more number is 65,536.
        for (longest, body, over) in [
            (
                Record::NewCookie(vec![7; 65_535]),
                65_535,
                Record::NewCookie(vec![7; 65_536]),
            ),
            (
                Record::Server("a".repeat(65_535)),
                65_535,
                Record::Server("a".repeat(65_536)),
            ),
            (
                Record::NextProtocol(vec![0; 32_767]),
                65_534,
                Record::NextProtocol(vec![0; 32_768]),
            ),
            (
                Record::AeadAlgorithm(vec![15; 32_767]),
                65_534,
                Record::AeadAlgorithm(vec![15; 32_768]),
            ),
        ] {
            let mut out = vec![1, 2];
            longest.write(&mut out).expect("written");
            assert_eq!(out.len(), 2 + 4 + body);
            assert_eq!(out[4..6], u16::try_from(body).expect("short").to_be_bytes());
            let mut refused = vec![1, 2];
            let error = over.write(&mut refused).expect_err("too long");
            assert!(
                matches!(error, Error::Unwritable { length } if length == 65_536),
                "{}",
                atomos_error::said(&error)
            );
            assert_eq!(refused, [1, 2]);
            assert!(error.to_string().contains("(65535)"));
        }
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
        /// A record of a type that is critical, without the bit.
        Uncritical(u16),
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
        use Read::{Malformed, Partial, Uncritical, Whole};
        let unknown = |record_type, critical| Record::Unknown {
            record_type,
            critical,
        };
        let vectors: Vec<(&[u8], Read)> = vec![
            // End of Message (4.1.1). Upstream took it without its
            // critical bit, which the section sets.
            (&[0, 0, 0, 0], Uncritical(0)),
            (&[0x80, 0, 0, 0], Whole(Record::EndOfMessage, 4)),
            (&[0x80, 0, 0, 0, 0, 0], Whole(Record::EndOfMessage, 4)),
            // Upstream took a body; section 4.1.1 gives the record none.
            (&[0, 0, 0, 3, 1, 2, 3], Uncritical(0)),
            (&[0x80, 0, 0, 3, 1, 2, 3], Malformed(0)),
            (&[0x80, 0, 0, 3], Partial),
            // Next Protocol Negotiation (4.1.2). Upstream took it without
            // its critical bit, which the section sets.
            (&[0, 1, 0, 2, 0, 0], Uncritical(1)),
            (&[0, 1, 0, 2, 0, 0, 0, 0], Uncritical(1)),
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
                Err(Error::Uncritical { record_type }) => Uncritical(record_type),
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
            record.write(&mut written).expect("written");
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
            "ptbtime1.ptb.de..",
            ".",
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
        // The breaker: what RFC 8915 lets a server be named by is taken --
        // a host name written absolute, with its one final dot, as its
        // relative form (section 4.1.7: "MUST treat it as a FQDN").
        for (absolute, relative) in [
            ("ptbtime1.ptb.de.", "ptbtime1.ptb.de"),
            ("localhost.", "localhost"),
        ] {
            let (record, _) = Record::read(&server(absolute))
                .expect(absolute)
                .expect("whole");
            assert_eq!(record, Record::Server(relative.to_owned()));
        }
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
