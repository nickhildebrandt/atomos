// SPDX-License-Identifier: Apache-2.0

//! The keywords that test one value of a packet or a transaction outside
//! any buffer (Suricata 8, "Header Keywords", "Payload Keywords" (`dsize`),
//! "HTTP Keywords" (`urilen`), "File Keywords" (`filesize`), "SSL/TLS
//! Keywords" (`tls.version`), "SNMP Keywords", "HTTP2 Keywords", "DCERPC
//! Keywords", "FTP/FTP-DATA Keywords" (`ftpbounce`)). Each keyword its own
//! variant of [`Test`], its integers compared by the one grammar
//! (`crate::integer`).

use std::fmt;

use atomos_uuid::{Unread, Uuid};

use crate::buffer::{FILES, HTTP, Layer};
use crate::header::Protocol;
use crate::integer::{Comparison, number};
use crate::refusal::Error;

/// A test of one value outside any buffer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Test {
    /// `dsize`: the payload's size, 16 bits.
    PayloadSize(Comparison),
    /// `urilen`: the request URI's length, normalised or as sent.
    UriLength {
        /// How it compares.
        comparison: Comparison,
        /// `raw`: the URI as sent, not normalised.
        raw: bool,
    },
    /// `itype`: the ICMP type, 8 bits.
    IcmpType(Comparison),
    /// `icode`: the ICMP code, 8 bits.
    IcmpCode(Comparison),
    /// `icmp_id`: the ICMP identifier.
    IcmpId(u16),
    /// `icmp_seq`: the ICMP sequence number.
    IcmpSequence(u16),
    /// `window`: TCP's window, or (`!`) any other.
    Window {
        /// `!`: any window but this one.
        negated: bool,
        /// The window's size.
        size: u16,
    },
    /// `filesize`: a file's size, 64 bits.
    FileSize(Comparison),
    /// `snmp.version`: the SNMP version, 32 bits.
    SnmpVersion(Comparison),
    /// `http2.window`: an HTTP/2 window update's value, 32 bits.
    Http2Window(Comparison),
    /// `http2.frametype`: an HTTP/2 frame of this type in the
    /// transaction.
    Http2FrameType(FrameType),
    /// `tls.version`: the negotiated TLS version, by its wire number
    /// (1.0 is `0x0301`, 1.3 `0x0304`).
    TlsVersion(u16),
    /// `dcerpc.iface`: a DCE/RPC interface by its UUID.
    DcerpcInterface(Interface),
    /// `dcerpc.opnum`: a DCE/RPC operation among these numbers.
    DcerpcOperation(Vec<(u16, u16)>),
    /// `ftpbounce`: an FTP `PORT` command naming another host.
    FtpBounce,
}

/// An HTTP/2 frame's type (RFC 9113, section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameType {
    /// `DATA`.
    Data,
    /// `HEADERS`.
    Headers,
    /// `PRIORITY`.
    Priority,
    /// `RST_STREAM`.
    ResetStream,
    /// `SETTINGS`.
    Settings,
    /// `PUSH_PROMISE`.
    PushPromise,
    /// `PING`.
    Ping,
    /// `GOAWAY`.
    GoAway,
    /// `WINDOW_UPDATE`.
    WindowUpdate,
    /// `CONTINUATION`.
    Continuation,
}

/// Every frame type with its number on the wire.
const FRAME_TYPES: [(FrameType, u8); 10] = [
    (FrameType::Data, 0),
    (FrameType::Headers, 1),
    (FrameType::Priority, 2),
    (FrameType::ResetStream, 3),
    (FrameType::Settings, 4),
    (FrameType::PushPromise, 5),
    (FrameType::Ping, 6),
    (FrameType::GoAway, 7),
    (FrameType::WindowUpdate, 8),
    (FrameType::Continuation, 9),
];

impl FrameType {
    /// The type's name as RFC 9113 writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Data => "DATA",
            Self::Headers => "HEADERS",
            Self::Priority => "PRIORITY",
            Self::ResetStream => "RST_STREAM",
            Self::Settings => "SETTINGS",
            Self::PushPromise => "PUSH_PROMISE",
            Self::Ping => "PING",
            Self::GoAway => "GOAWAY",
            Self::WindowUpdate => "WINDOW_UPDATE",
            Self::Continuation => "CONTINUATION",
        }
    }

    /// The type a value names: its name in any case, with or without its
    /// underscore (ET Open writes `WINDOWUPDATE`), or its number.
    fn read(text: &str) -> Result<Self, Error> {
        let wanted: String = text
            .chars()
            .filter(|character| *character != '_')
            .map(|character| character.to_ascii_uppercase())
            .collect();
        let by_number = number(text, 8).ok();
        FRAME_TYPES
            .into_iter()
            .find(|(frame, wire)| {
                frame.word().replace('_', "") == wanted || by_number == Some(u64::from(*wire))
            })
            .map(|(frame, _)| frame)
            .ok_or_else(|| Error::Malformed(format!("{text} is no HTTP/2 frame type")))
    }
}

/// A DCE/RPC interface: its UUID, its version's comparison, and whether
/// every fragment is looked at.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Interface {
    /// The UUID, read and written by the one UUID (roadmap M3.339).
    pub uuid: Uuid,
    /// How the interface's version compares, where the rule says.
    pub version: Option<Comparison>,
    /// `any_frag`: every fragment, not the first alone.
    pub any_fragment: bool,
}

/// Why `dcerpc.iface`'s UUID is none, said by the place that breaks it --
/// the character, where one does -- and never by the text it read.
fn unread(error: Unread) -> Error {
    let place = match error {
        Unread::Character { at, .. } => format!(" at character {at}"),
        Unread::Length(_) | Unread::Unprefixed => String::new(),
    };
    Error::Malformed(format!(
        "dcerpc.iface's UUID is no UUID{place}: 8-4-4-4-12 hexadecimal digits"
    ))
}

impl Interface {
    /// The interface `dcerpc.iface`'s value names.
    fn read(text: &str) -> Result<Self, Error> {
        let mut parts = text.split(',').map(str::trim);
        let uuid = Uuid::read(parts.next().unwrap_or_default()).map_err(unread)?;
        let mut version = None;
        let mut any_fragment = false;
        for part in parts {
            if part == "any_frag" && !any_fragment {
                any_fragment = true;
            } else if version.is_none() && !any_fragment && !part.starts_with('&') {
                version = Some(Comparison::read(part, 16)?);
            } else {
                return Err(Error::Malformed(format!(
                    "dcerpc.iface:{text}: write the UUID, then a version, then any_frag, each once"
                )));
            }
        }
        Ok(Self {
            uuid,
            version,
            any_fragment,
        })
    }
}

impl fmt::Display for Interface {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.uuid)?;
        if let Some(version) = self.version {
            write!(formatter, ",{version}")?;
        }
        if self.any_fragment {
            formatter.write_str(",any_frag")?;
        }
        Ok(())
    }
}

/// `dcerpc.opnum`'s numbers and ranges.
fn operations(text: &str) -> Result<Vec<(u16, u16)>, Error> {
    let number = |text: &str| -> Result<u16, Error> {
        let text = text.trim();
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::Malformed(format!("{text:?} is no operation number")));
        }
        text.parse()
            .map_err(|_| Error::Malformed(format!("{text} is past an operation number's 16 bits")))
    };
    text.split(',')
        .map(|part| match part.split_once('-') {
            Some((low, high)) => {
                let (low, high) = (number(low)?, number(high)?);
                if low > high {
                    return Err(Error::Malformed(format!(
                        "{part}: a range's first number is at most its last"
                    )));
                }
                Ok((low, high))
            }
            None => number(part).map(|single| (single, single)),
        })
        .collect()
}

/// A 16-bit number of `keyword`'s value, decimal, nothing else.
fn sixteen(keyword: &str, text: &str) -> Result<u16, Error> {
    let value = number(text, 16)?;
    u16::try_from(value).map_err(|_| Error::Malformed(format!("{keyword}:{text} is past 16 bits")))
}

/// The wire number of `tls.version`'s value.
fn tls_version(text: &str) -> Result<u16, Error> {
    match text {
        "1.0" => Ok(0x0301),
        "1.1" => Ok(0x0302),
        "1.2" => Ok(0x0303),
        "1.3" => Ok(0x0304),
        _ if text.starts_with("0x") => sixteen("tls.version", text),
        _ => Err(Error::Malformed(format!(
            "tls.version:{text}: write 1.0, 1.1, 1.2, 1.3 or a version's number in hexadecimal"
        ))),
    }
}

impl Test {
    /// The test keyword `name` (lower case) writes with `value`; none
    /// where the name is no keyword of these.
    pub(crate) fn read(name: &str, value: Option<&str>) -> Option<Result<Self, Error>> {
        let text = value.unwrap_or_default();
        let read = match name {
            "dsize" => Comparison::read(text, 16).map(Self::PayloadSize),
            "urilen" => Self::uri_length(text),
            "itype" => Comparison::read(text, 8).map(Self::IcmpType),
            "icode" => Comparison::read(text, 8).map(Self::IcmpCode),
            "icmp_id" => sixteen(name, text).map(Self::IcmpId),
            "icmp_seq" => sixteen(name, text).map(Self::IcmpSequence),
            "window" => match text.strip_prefix('!') {
                Some(rest) => sixteen(name, rest).map(|size| Self::Window {
                    negated: true,
                    size,
                }),
                None => sixteen(name, text).map(|size| Self::Window {
                    negated: false,
                    size,
                }),
            },
            "filesize" => Comparison::read(text, 64).map(Self::FileSize),
            "snmp.version" => Comparison::read(text, 32).map(Self::SnmpVersion),
            "http2.window" => Comparison::read(text, 32).map(Self::Http2Window),
            "http2.frametype" => FrameType::read(text).map(Self::Http2FrameType),
            "tls.version" => tls_version(text).map(Self::TlsVersion),
            "dcerpc.iface" => Interface::read(text).map(Self::DcerpcInterface),
            "dcerpc.opnum" => operations(text).map(Self::DcerpcOperation),
            "ftpbounce" => {
                return Some(match value {
                    None => Ok(Self::FtpBounce),
                    Some(_) => Err(Error::Malformed("ftpbounce takes no value".to_owned())),
                });
            }
            _ => return None,
        };
        Some(match (value, read) {
            (None, _) => Err(Error::Malformed(format!("{name} takes a value"))),
            (Some(_), read) => read,
        })
    }

    /// `urilen`'s value: a comparison, then `norm` or `raw`.
    fn uri_length(text: &str) -> Result<Self, Error> {
        let (comparison, raw) = match text.split_once(',') {
            Some((comparison, "raw")) => (comparison, true),
            Some((comparison, "norm")) => (comparison, false),
            Some(_) => {
                return Err(Error::Malformed(format!(
                    "urilen:{text}: after the comma, norm or raw"
                )));
            }
            None => (text, false),
        };
        Ok(Self::UriLength {
            comparison: Comparison::read(comparison, 64)?,
            raw,
        })
    }

    /// The layer the test is of, as Suricata 8.0.9 holds a rule to it
    /// (the comparison lab: each test under every protocol of the carried
    /// set and with every buffer and every other test under `tcp`): the
    /// packet's sizes, ICMP's fields and TCP's window a packet's, under
    /// any protocol; the others a transaction's of their protocol, HTTP/2's
    /// window and frame type HTTP/2's alone.
    pub(crate) const fn layer(&self) -> Layer {
        match self {
            Self::PayloadSize(_)
            | Self::IcmpType(_)
            | Self::IcmpCode(_)
            | Self::IcmpId(_)
            | Self::IcmpSequence(_)
            | Self::Window { .. } => Layer::Packet,
            Self::UriLength { .. } => Layer::Transaction(HTTP),
            Self::FileSize(_) => Layer::Transaction(FILES),
            Self::SnmpVersion(_) => Layer::Transaction(&[Protocol::Snmp]),
            Self::Http2Window(_) | Self::Http2FrameType(_) => {
                Layer::Transaction(&[Protocol::Http2])
            }
            Self::TlsVersion(_) => Layer::Transaction(&[Protocol::Tls]),
            Self::DcerpcInterface(_) | Self::DcerpcOperation(_) => {
                Layer::Transaction(&[Protocol::Dcerpc])
            }
            Self::FtpBounce => Layer::Transaction(&[Protocol::Ftp]),
        }
    }

    /// The keyword's name.
    #[must_use]
    pub const fn keyword(&self) -> &'static str {
        match self {
            Self::PayloadSize(_) => "dsize",
            Self::UriLength { .. } => "urilen",
            Self::IcmpType(_) => "itype",
            Self::IcmpCode(_) => "icode",
            Self::IcmpId(_) => "icmp_id",
            Self::IcmpSequence(_) => "icmp_seq",
            Self::Window { .. } => "window",
            Self::FileSize(_) => "filesize",
            Self::SnmpVersion(_) => "snmp.version",
            Self::Http2Window(_) => "http2.window",
            Self::Http2FrameType(_) => "http2.frametype",
            Self::TlsVersion(_) => "tls.version",
            Self::DcerpcInterface(_) => "dcerpc.iface",
            Self::DcerpcOperation(_) => "dcerpc.opnum",
            Self::FtpBounce => "ftpbounce",
        }
    }
}

impl fmt::Display for Test {
    /// The option as written, in its one spelling.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keyword = self.keyword();
        match self {
            Self::PayloadSize(comparison)
            | Self::IcmpType(comparison)
            | Self::IcmpCode(comparison)
            | Self::FileSize(comparison)
            | Self::SnmpVersion(comparison)
            | Self::Http2Window(comparison) => write!(formatter, "{keyword}:{comparison};"),
            Self::UriLength { comparison, raw } => write!(
                formatter,
                "{keyword}:{comparison}{};",
                if *raw { ",raw" } else { "" }
            ),
            Self::IcmpId(value) | Self::IcmpSequence(value) => {
                write!(formatter, "{keyword}:{value};")
            }
            Self::Window { negated, size } => write!(
                formatter,
                "{keyword}:{}{size};",
                if *negated { "!" } else { "" }
            ),
            Self::Http2FrameType(frame) => write!(formatter, "{keyword}:{};", frame.word()),
            Self::TlsVersion(version) => write!(formatter, "{keyword}:{version:#06x};"),
            Self::DcerpcInterface(interface) => write!(formatter, "{keyword}:{interface};"),
            Self::DcerpcOperation(ranges) => {
                write!(formatter, "{keyword}:")?;
                for (index, (low, high)) in ranges.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(",")?;
                    }
                    if low == high {
                        write!(formatter, "{low}")?;
                    } else {
                        write!(formatter, "{low}-{high}")?;
                    }
                }
                formatter.write_str(";")
            }
            Self::FtpBounce => write!(formatter, "{keyword};"),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_uuid::Uuid;

    use super::{Comparison, FRAME_TYPES, FrameType, Interface, Test};

    fn read(name: &str, value: &str) -> Result<Test, crate::refusal::Error> {
        Test::read(name, Some(value)).expect(name)
    }

    /// Verifies: REQ-IDS-3. Technique: partition. Oracle: specification.
    /// Each test keyword reads ET Open's forms and the documentation's
    /// into its own variant (Suricata 8: "Header Keywords", "Payload
    /// Keywords", "HTTP Keywords", "File Keywords", "SSL/TLS Keywords",
    /// "SNMP Keywords", "HTTP2 Keywords", "DCERPC Keywords").
    #[test]
    fn each_test_keyword_reads_into_its_own_variant() {
        assert_eq!(
            read("dsize", ">11"),
            Ok(Test::PayloadSize(Comparison::Greater(11)))
        );
        assert_eq!(
            read("dsize", "300<>400"),
            Ok(Test::PayloadSize(Comparison::Between(300, 400)))
        );
        assert_eq!(
            read("urilen", "<21"),
            Ok(Test::UriLength {
                comparison: Comparison::Less(21),
                raw: false
            })
        );
        assert_eq!(
            read("urilen", "10,raw"),
            Ok(Test::UriLength {
                comparison: Comparison::Equal(10),
                raw: true
            })
        );
        assert_eq!(
            read("urilen", "10,norm"),
            Ok(Test::UriLength {
                comparison: Comparison::Equal(10),
                raw: false
            })
        );
        assert_eq!(read("itype", "8"), Ok(Test::IcmpType(Comparison::Equal(8))));
        assert_eq!(read("icode", "0"), Ok(Test::IcmpCode(Comparison::Equal(0))));
        assert_eq!(read("icmp_id", "512"), Ok(Test::IcmpId(512)));
        assert_eq!(read("icmp_seq", "53764"), Ok(Test::IcmpSequence(53764)));
        assert_eq!(
            read("window", "510"),
            Ok(Test::Window {
                negated: false,
                size: 510
            })
        );
        assert_eq!(
            read("window", "!510"),
            Ok(Test::Window {
                negated: true,
                size: 510
            })
        );
        assert_eq!(
            read("filesize", "<10000"),
            Ok(Test::FileSize(Comparison::Less(10_000)))
        );
        assert_eq!(
            read("snmp.version", "<=2"),
            Ok(Test::SnmpVersion(Comparison::LessOrEqual(2)))
        );
        assert_eq!(
            read("http2.window", ">2147483000"),
            Ok(Test::Http2Window(Comparison::Greater(2_147_483_000)))
        );
        assert_eq!(
            read("http2.frametype", "WINDOWUPDATE"),
            Ok(Test::Http2FrameType(FrameType::WindowUpdate))
        );
        assert_eq!(
            read("http2.frametype", "goaway"),
            Ok(Test::Http2FrameType(FrameType::GoAway))
        );
        assert_eq!(
            read("http2.frametype", "3"),
            Ok(Test::Http2FrameType(FrameType::ResetStream))
        );
        assert_eq!(read("tls.version", "1.2"), Ok(Test::TlsVersion(0x0303)));
        assert_eq!(read("tls.version", "0x7f12"), Ok(Test::TlsVersion(0x7f12)));
        for (text, wire) in [("1.0", 0x0301), ("1.1", 0x0302), ("1.3", 0x0304)] {
            assert_eq!(read("tls.version", text), Ok(Test::TlsVersion(wire)));
        }
        assert_eq!(
            read("dcerpc.opnum", "12,18-24,5"),
            Ok(Test::DcerpcOperation(vec![(12, 12), (18, 24), (5, 5)]))
        );
        assert_eq!(Test::read("ftpbounce", None), Some(Ok(Test::FtpBounce)));
        assert_eq!(Test::read("content", Some("\"x\"")), None);
    }

    /// Verifies: REQ-IDS-3. Technique: syntax. Oracle: specification.
    /// `dcerpc.iface` reads a UUID, a version's comparison and `any_frag`
    /// in the documentation's four forms (Suricata 8, "DCERPC Keywords").
    #[test]
    fn an_interface_reads_in_the_documentation_s_four_forms() {
        let uuid = "367abb81-9844-35f1-ad32-98f038001003";
        let bytes = [
            0x36, 0x7a, 0xbb, 0x81, 0x98, 0x44, 0x35, 0xf1, 0xad, 0x32, 0x98, 0xf0, 0x38, 0x00,
            0x10, 0x03,
        ];
        for (text, version, any_fragment) in [
            (uuid.to_owned(), None, false),
            (format!("{uuid},!10"), Some(Comparison::NotEqual(10)), false),
            (format!("{uuid},any_frag"), None, true),
            (
                format!("{uuid},>1,any_frag"),
                Some(Comparison::Greater(1)),
                true,
            ),
        ] {
            assert_eq!(
                read("dcerpc.iface", &text),
                Ok(Test::DcerpcInterface(Interface {
                    uuid: Uuid::from_bytes(bytes),
                    version,
                    any_fragment
                })),
                "{text}"
            );
        }
    }

    /// Verifies: REQ-IDS-5. Technique: partition. Oracle: specification.
    /// A test keyword's value outside its form is refused: no value, a
    /// value where none is taken, past the width, an unknown frame type
    /// or TLS version, a malformed UUID or interface, a reversed range.
    #[test]
    fn a_test_keyword_s_value_outside_its_form_is_refused() {
        for (name, value) in [
            ("dsize", "70000"),
            ("itype", "256"),
            ("icmp_id", "x"),
            ("icmp_seq", "65536"),
            ("window", "!x"),
            ("urilen", "10,both"),
            ("http2.frametype", "FOO"),
            ("tls.version", "2.0"),
            ("tls.version", "0x10000"),
            ("dcerpc.iface", "367abb81-9844-35f1-ad32"),
            ("dcerpc.iface", "367abb81-9844-35f1-ad32-98f03800100g"),
            (
                "dcerpc.iface",
                "367abb81-9844-35f1-ad32-98f038001003,any_frag,1",
            ),
            ("dcerpc.iface", "367abb81-9844-35f1-ad32-98f038001003,1,2"),
            ("dcerpc.iface", "367abb81-9844-35f1-ad32-98f038001003,&1=1"),
            ("dcerpc.opnum", "5-2"),
            ("dcerpc.opnum", "1,,2"),
            ("dcerpc.opnum", "70000"),
        ] {
            assert!(read(name, value).is_err(), "{name}:{value}");
        }
        assert!(matches!(Test::read("dsize", None), Some(Err(_))));
        assert!(matches!(Test::read("ftpbounce", Some("1")), Some(Err(_))));
    }

    /// Verifies: REQ-IDS-5, REQ-BOOT-232. Technique: partition. Oracle:
    /// specification (RFC 9562's 8-4-4-4-12 text, read by the one UUID).
    /// `dcerpc.iface`'s UUID that is none is refused by its place -- the
    /// character that breaks it, or its length -- and never by the text
    /// it read; one in upper case is the same UUID.
    #[test]
    fn an_interface_s_uuid_that_is_none_is_refused_by_its_place_alone() {
        for (value, place) in [
            ("367abb81-9844-35f1-ad32-98f03800100g", " at character 36"),
            ("367abb81_9844-35f1-ad32-98f038001003", " at character 9"),
            ("367abb81-9844-35f1-ad32", ""),
            ("", ""),
        ] {
            assert_eq!(
                read("dcerpc.iface", value).map_err(|error| error.why().to_owned()),
                Err(format!(
                    "dcerpc.iface's UUID is no UUID{place}: 8-4-4-4-12 hexadecimal digits"
                )),
                "{value}"
            );
        }
        assert_eq!(
            read("dcerpc.iface", "367ABB81-9844-35F1-AD32-98F038001003"),
            read("dcerpc.iface", "367abb81-9844-35f1-ad32-98f038001003")
        );
        assert_eq!(
            Interface {
                uuid: Uuid::from_bytes([0xab; 16]),
                version: None,
                any_fragment: false,
            }
            .to_string(),
            "abababab-abab-abab-abab-abababababab"
        );
    }

    /// Verifies: REQ-IDS-8. Technique: partition. Oracle: relation.
    /// Each test written in its one spelling reads back as itself.
    #[test]
    fn each_test_written_reads_back_as_itself() {
        let mut tests = vec![
            Test::PayloadSize(Comparison::Less(5)),
            Test::UriLength {
                comparison: Comparison::Between(1, 9),
                raw: true,
            },
            Test::UriLength {
                comparison: Comparison::Equal(1),
                raw: false,
            },
            Test::IcmpType(Comparison::Equal(8)),
            Test::IcmpCode(Comparison::Greater(3)),
            Test::IcmpId(7),
            Test::IcmpSequence(9),
            Test::Window {
                negated: true,
                size: 1,
            },
            Test::Window {
                negated: false,
                size: 2,
            },
            Test::FileSize(Comparison::Greater(1 << 20)),
            Test::SnmpVersion(Comparison::Equal(3)),
            Test::Http2Window(Comparison::Less(100)),
            Test::TlsVersion(0x0303),
            Test::DcerpcOperation(vec![(1, 1), (3, 9)]),
            Test::DcerpcInterface(Interface {
                uuid: Uuid::from_bytes([0xab; 16]),
                version: Some(Comparison::Less(2)),
                any_fragment: true,
            }),
            Test::DcerpcInterface(Interface {
                uuid: Uuid::from_bytes([1; 16]),
                version: None,
                any_fragment: false,
            }),
            Test::FtpBounce,
        ];
        tests.extend(
            FRAME_TYPES
                .iter()
                .map(|(frame, _)| Test::Http2FrameType(*frame)),
        );
        for test in tests {
            let written = test.to_string();
            let body = written.strip_suffix(';').expect("an option");
            let (name, value) = match body.split_once(':') {
                Some((name, value)) => (name, Some(value)),
                None => (body, None),
            };
            assert_eq!(Test::read(name, value), Some(Ok(test)), "{written}");
        }
    }
}
