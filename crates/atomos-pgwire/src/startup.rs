// SPDX-License-Identifier: Apache-2.0

//! The packets a client opens a connection with, which carry no type byte:
//! the startup message with its protocol version and parameters, the
//! requests for TLS and for GSSAPI encryption, and the request to cancel a
//! running query (PostgreSQL's protocol, "Start-up" and "Canceling
//! Requests in Progress").
//!
//! The pooler speaks protocols 3.0 and 3.2 -- 3.1 is reserved and never
//! used -- and answers a client asking for a newer minor version with the
//! newest it speaks below it ([`Version::negotiated`]), as PostgreSQL 18
//! does. In 3.2 a cancel key is between 4 and 256 bytes long; in 3.0 it is
//! four ([`CancelKey`]).

use std::fmt;

use crate::body::{Reader, Writer};

/// The longest startup packet taken, its length included: PostgreSQL's own
/// `MAX_STARTUP_PACKET_LENGTH`.
pub const LONGEST: usize = 10_000;

/// The request code of a cancel request.
const CANCEL: u32 = 80_877_102;
/// The request code of a request for TLS.
const TLS: u32 = 80_877_103;
/// The request code of a request for GSSAPI encryption.
const GSSAPI: u32 = 80_877_104;

/// A protocol version, major and minor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    /// The major version: 3.
    pub major: u16,
    /// The minor version.
    pub minor: u16,
}

impl Version {
    /// Protocol 3.0, PostgreSQL 7.4 to 17's.
    pub const V3_0: Version = Version { major: 3, minor: 0 };
    /// Protocol 3.2, PostgreSQL 18's: cancel keys up to 256 bytes.
    pub const V3_2: Version = Version { major: 3, minor: 2 };

    /// The version the pooler speaks with a client that asked for this one:
    /// the newest of 3.0 and 3.2 not newer than it, or `None` for a major
    /// version other than 3.
    #[must_use]
    pub fn negotiated(self) -> Option<Version> {
        match (self.major, self.minor) {
            (3, 0 | 1) => Some(Version::V3_0),
            (3, _) => Some(Version::V3_2),
            _ => None,
        }
    }

    /// The version as its four bytes on the wire.
    fn code(self) -> u32 {
        (u32::from(self.major) << 16) | u32::from(self.minor)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}", self.major, self.minor)
    }
}

/// A cancel key: four bytes in protocol 3.0, four to 256 in 3.2.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CancelKey(Vec<u8>);

impl CancelKey {
    /// The shortest key: protocol 3.0's.
    pub const SHORTEST: usize = 4;
    /// The longest key protocol 3.2 allows.
    pub const LONGEST: usize = 256;

    /// A key of these bytes, or `None` outside 4 to 256 of them.
    #[must_use]
    pub fn new(bytes: &[u8]) -> Option<CancelKey> {
        (Self::SHORTEST..=Self::LONGEST)
            .contains(&bytes.len())
            .then(|| CancelKey(bytes.to_vec()))
    }

    /// The key's bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for CancelKey {
    // A cancel key is a credential: whoever holds it may cancel the
    // session's queries. It is never printed.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "CancelKey({} bytes)", self.0.len())
    }
}

/// A cancel request: the process and key the server gave the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cancel {
    /// The process number from `BackendKeyData`.
    pub process: u32,
    /// The key from `BackendKeyData`.
    pub key: CancelKey,
}

/// A startup message: the version asked for and the parameters, in the
/// order the client sent them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Startup {
    /// The protocol version the client asks for.
    pub version: Version,
    /// The parameters: `user`, `database`, `options`, run-time settings and
    /// `_pq_.` protocol options. No name is twice.
    pub parameters: Vec<(String, String)>,
}

impl Startup {
    /// The value of the parameter `name`.
    #[must_use]
    pub fn parameter(&self, name: &str) -> Option<&str> {
        self.parameters
            .iter()
            .find(|(given, _)| given == name)
            .map(|(_, value)| value.as_str())
    }
}

/// One of the packets a client opens a connection with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    /// The startup message.
    Startup(Startup),
    /// A request for TLS: the server answers one byte, `S` or `N`.
    Tls,
    /// A request for GSSAPI encryption, which the pooler refuses with `N`.
    Gssapi,
    /// A request to cancel the running query of another connection.
    Cancel(Cancel),
}

atomos_error::error! {
    /// Why a startup packet was refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The length was below eight bytes or above [`LONGEST`].
        #[error("a startup packet is between 8 and {LONGEST} bytes long, and this one says {0}")]
        Length(u32),
        /// The length disagreed with the packet's bytes.
        #[error("a startup packet says it is {said} bytes long and is {found}")]
        Size {
            /// The length the packet says.
            said: usize,
            /// The bytes it is.
            found: usize,
        },
        /// A request code no client sends.
        #[error("{0} is neither a protocol version nor a request code")]
        Code(u32),
        /// A request carried bytes after its code.
        #[error("a request for encryption carries nothing after its code")]
        Trailing,
        /// A cancel request's key was not 4 to 256 bytes long.
        #[error("a cancel key is 4 to 256 bytes long, and this one is {0}")]
        Key(usize),
        /// A parameter's name or value was not UTF-8, or was missing its zero
        /// byte, or the list was not ended by an empty name.
        #[error("the startup message's parameters do not read: {0}")]
        Parameters(&'static str),
        /// A parameter was named twice.
        #[error("the startup message names the parameter {0} twice")]
        Twice(String),
    }
}

/// The length of the startup packet that `bytes` begin, read from its
/// first four bytes, or `None` before they have arrived.
///
/// # Errors
///
/// [`Error::Length`] for a length below 8 or above [`LONGEST`].
pub fn length(bytes: &[u8]) -> Result<Option<usize>, Error> {
    let Some(&[a, b, c, d]) = bytes.get(..4) else {
        return Ok(None);
    };
    let length = u32::from_be_bytes([a, b, c, d]);
    let size = length as usize;
    if !(8..=LONGEST).contains(&size) {
        return Err(Error::Length(length));
    }
    Ok(Some(size))
}

/// A whole startup packet, its length included, read.
///
/// # Errors
///
/// [`Error`] for each way a packet does not read.
pub fn read(packet: &[u8]) -> Result<Packet, Error> {
    let said = length(packet)?.ok_or(Error::Size {
        said: 0,
        found: packet.len(),
    })?;
    if said != packet.len() {
        return Err(Error::Size {
            said,
            found: packet.len(),
        });
    }
    let code = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    let minor = u16::from_be_bytes([packet[6], packet[7]]);
    let rest = &packet[8..];
    match code {
        TLS | GSSAPI if !rest.is_empty() => Err(Error::Trailing),
        TLS => Ok(Packet::Tls),
        GSSAPI => Ok(Packet::Gssapi),
        CANCEL => {
            let Some((process, key)) = rest.split_first_chunk::<4>() else {
                return Err(Error::Key(0));
            };
            let key = CancelKey::new(key).ok_or(Error::Key(key.len()))?;
            Ok(Packet::Cancel(Cancel {
                process: u32::from_be_bytes(*process),
                key,
            }))
        }
        _ if code >> 16 == 3 => Ok(Packet::Startup(Startup {
            version: Version { major: 3, minor },
            parameters: parameters(rest)?,
        })),
        _ => Err(Error::Code(code)),
    }
}

/// A startup message's parameters: pairs of strings ended by an empty name.
fn parameters(body: &[u8]) -> Result<Vec<(String, String)>, Error> {
    let mut reader = Reader::new(0, body);
    let mut parameters: Vec<(String, String)> = Vec::new();
    loop {
        let name = reader
            .string("name")
            .map_err(|_| Error::Parameters("a name has no zero byte"))?;
        if name.is_empty() {
            break;
        }
        let value = reader
            .string("value")
            .map_err(|_| Error::Parameters("a value has no zero byte"))?;
        let name = text(name)?;
        if parameters.iter().any(|(given, _)| *given == name) {
            return Err(Error::Twice(name));
        }
        parameters.push((name, text(value)?));
    }
    if !reader.is_empty() {
        return Err(Error::Parameters(
            "bytes follow the empty name that ends them",
        ));
    }
    Ok(parameters)
}

/// A parameter's name or value as text.
fn text(bytes: &[u8]) -> Result<String, Error> {
    String::from_utf8(bytes.to_vec()).map_err(|_| Error::Parameters("a name or value is no UTF-8"))
}

/// A startup message written, as the pooler opens a server connection with
/// it.
///
/// # Panics
///
/// Where a parameter holds a zero byte: the pooler writes names and values
/// it read as strings, which cannot.
#[must_use]
pub fn write(startup: &Startup) -> Vec<u8> {
    let mut writer = Writer::default();
    writer.u32(startup.version.code());
    for (name, value) in &startup.parameters {
        assert!(
            !name.contains('\0') && !value.contains('\0'),
            "a startup parameter written holds no zero byte"
        );
        writer.string(name.as_bytes()).string(value.as_bytes());
    }
    writer.byte(0);
    packet(&writer.into_body())
}

/// A cancel request written, as the pooler sends it to the server whose
/// query a client cancels.
#[must_use]
pub fn write_cancel(cancel: &Cancel) -> Vec<u8> {
    let mut writer = Writer::default();
    writer
        .u32(CANCEL)
        .u32(cancel.process)
        .bytes(cancel.key.bytes());
    packet(&writer.into_body())
}

/// A request for TLS written.
#[must_use]
pub fn write_tls() -> Vec<u8> {
    let mut writer = Writer::default();
    writer.u32(TLS);
    packet(&writer.into_body())
}

/// A packet: its length, which counts itself, then its body.
fn packet(body: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(4 + body.len());
    packet.extend_from_slice(&crate::frame::length(body.len()).to_be_bytes());
    packet.extend_from_slice(body);
    packet
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{
        Cancel, CancelKey, Error, LONGEST, Packet, Startup, Version, length, read, write,
        write_cancel, write_tls,
    };

    fn startup(parameters: &[(&str, &str)]) -> Startup {
        Startup {
            version: Version::V3_2,
            parameters: parameters
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        }
    }

    #[test]
    fn a_startup_message_is_read_back_whole() {
        let sent = startup(&[
            ("user", "app_runtime"),
            ("database", "app"),
            ("_pq_.atomos.resync", "on"),
        ]);
        let written = write(&sent);
        assert_eq!(length(&written), Ok(Some(written.len())));
        let Ok(Packet::Startup(read)) = read(&written) else {
            panic!("a startup message reads as one");
        };
        assert_eq!(read.parameter("database"), Some("app"));
        assert_eq!(read.parameter("options"), None);
        assert_eq!(read, sent);
    }

    #[test]
    fn requests_for_encryption_are_read() {
        assert_eq!(read(&write_tls()), Ok(Packet::Tls));
        assert_eq!(read(b"\0\0\0\x08\x04\xd2\x16\x30"), Ok(Packet::Gssapi));
        assert_eq!(read(b"\0\0\0\x09\x04\xd2\x16\x2f\0"), Err(Error::Trailing));
    }

    #[test]
    fn a_cancel_key_is_four_to_two_hundred_fifty_six_bytes() {
        for size in [4, 32, 256] {
            let cancel = Cancel {
                process: 42,
                key: CancelKey::new(&vec![7; size]).unwrap(),
            };
            assert_eq!(read(&write_cancel(&cancel)), Ok(Packet::Cancel(cancel)));
        }
        assert_eq!(CancelKey::new(&[1, 2, 3]), None);
        assert_eq!(CancelKey::new(&[0; 257]), None);
        let mut short = write_cancel(&Cancel {
            process: 1,
            key: CancelKey::new(&[1; 4]).unwrap(),
        });
        short.truncate(14);
        short[3] = 14;
        assert_eq!(read(&short), Err(Error::Key(2)));
        assert_eq!(read(b"\0\0\0\x0a\x04\xd2\x16\x2e\0\0"), Err(Error::Key(0)));
    }

    #[test]
    fn a_cancel_key_is_never_printed() {
        let key = CancelKey::new(b"secret-key").unwrap();
        assert_eq!(format!("{key:?}"), "CancelKey(10 bytes)");
        assert_eq!(key.bytes(), b"secret-key");
    }

    #[test]
    fn a_version_is_negotiated_down_to_one_spoken() {
        let version = |minor| Version { major: 3, minor };
        assert_eq!(version(0).negotiated(), Some(Version::V3_0));
        assert_eq!(version(1).negotiated(), Some(Version::V3_0));
        assert_eq!(version(2).negotiated(), Some(Version::V3_2));
        assert_eq!(version(9).negotiated(), Some(Version::V3_2));
        assert_eq!(Version { major: 2, minor: 0 }.negotiated(), None);
        assert_eq!(Version::V3_2.to_string(), "3.2");
    }

    #[test]
    fn lengths_outside_the_bounds_are_refused() {
        assert_eq!(length(b"\0\0"), Ok(None));
        assert_eq!(length(b"\0\0\0\x07"), Err(Error::Length(7)));
        let long = u32::try_from(LONGEST + 1).unwrap().to_be_bytes();
        assert_eq!(length(&long), Err(Error::Length(10_001)));
        assert_eq!(read(b"\0\0"), Err(Error::Size { said: 0, found: 2 }));
        assert_eq!(
            read(b"\0\0\0\x09\0\x03\0\0"),
            Err(Error::Size { said: 9, found: 8 })
        );
        assert_eq!(
            read(b"\0\0\0\x08\x12\x34\x56\x78"),
            Err(Error::Code(0x1234_5678))
        );
    }

    #[test]
    fn parameters_that_do_not_read_are_refused() {
        let packet = |body: &[u8]| {
            let mut packet = (u32::try_from(body.len()).unwrap() + 8)
                .to_be_bytes()
                .to_vec();
            packet.extend_from_slice(&[0, 3, 0, 0]);
            packet.extend_from_slice(body);
            read(&packet)
        };
        assert_eq!(
            packet(b"user"),
            Err(Error::Parameters("a name has no zero byte"))
        );
        assert_eq!(
            packet(b"user\0app"),
            Err(Error::Parameters("a value has no zero byte"))
        );
        assert_eq!(
            packet(b"user\0a\0\0x"),
            Err(Error::Parameters(
                "bytes follow the empty name that ends them"
            ))
        );
        assert_eq!(
            packet(b"us\xffer\0a\0\0"),
            Err(Error::Parameters("a name or value is no UTF-8"))
        );
        assert_eq!(
            packet(b"user\0a\0user\0b\0\0"),
            Err(Error::Twice("user".to_owned()))
        );
        assert_eq!(
            Error::Twice("user".to_owned()).to_string(),
            "the startup message names the parameter user twice"
        );
    }

    #[test]
    #[should_panic(expected = "holds no zero byte")]
    fn a_parameter_with_a_zero_byte_is_never_written() {
        let _ = write(&startup(&[("user", "a\0b")]));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_packet_is_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let mut packet = u32::try_from(bytes.len() + 4).unwrap().to_be_bytes().to_vec();
            packet.extend_from_slice(&bytes);
            if let Ok(Packet::Startup(startup)) = read(&packet) {
                proptest::prop_assert_eq!(write(&startup), packet);
            }
        }
    }
}
