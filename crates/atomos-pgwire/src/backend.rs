// SPDX-License-Identifier: Apache-2.0

//! The messages a server sends (PostgreSQL's protocol, "Message Formats",
//! those marked B), read from a [`Frame`](crate::frame::Frame)'s body, and
//! those the pooler itself says to a client, written.
//!
//! A message the pooler forwards is read as far as its fields are checked;
//! its bytes are forwarded as they came.

use crate::body::{Error, Reader, Writer};
use crate::startup::{CancelKey, Version};

/// The transaction status a `ReadyForQuery` reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Status {
    /// `I`: no transaction is open.
    Idle,
    /// `T`: a transaction is open.
    Transaction,
    /// `E`: a transaction is open and has failed; only its end is taken.
    Failed,
}

impl Status {
    /// The byte the status is written with.
    #[must_use]
    pub fn byte(self) -> u8 {
        match self {
            Status::Idle => b'I',
            Status::Transaction => b'T',
            Status::Failed => b'E',
        }
    }
}

/// What an `Authentication` message asks for, or that it succeeded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authentication<'a> {
    /// 0: the client is authenticated.
    Ok,
    /// 3: a password in clear text.
    Cleartext,
    /// 5: a password hashed with MD5 and this salt.
    Md5 {
        /// The salt.
        salt: [u8; 4],
    },
    /// 10: SASL, with the mechanisms the server offers.
    Sasl {
        /// The mechanisms, `SCRAM-SHA-256-PLUS` and `SCRAM-SHA-256`.
        mechanisms: Vec<&'a [u8]>,
    },
    /// 11: the server's next SASL message.
    SaslContinue {
        /// The message.
        data: &'a [u8],
    },
    /// 12: the server's last SASL message.
    SaslFinal {
        /// The message.
        data: &'a [u8],
    },
    /// 2, 7, 8 or 9: Kerberos 5, GSSAPI or SSPI, which the pooler never
    /// answers.
    Other {
        /// The request's code.
        code: u32,
    },
}

/// The fields of an `ErrorResponse` or `NoticeResponse`, each its code and
/// its text, in the order the server sent them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fields<'a>(Vec<(u8, &'a [u8])>);

impl<'a> Fields<'a> {
    /// The field of this code: `b'C'` for the SQLSTATE, `b'M'` for the
    /// message, `b'V'` for the severity that is never translated.
    #[must_use]
    pub fn get(&self, code: u8) -> Option<&'a [u8]> {
        self.0
            .iter()
            .find(|(given, _)| *given == code)
            .map(|(_, text)| *text)
    }

    /// The SQLSTATE, `08P01` for a protocol violation.
    #[must_use]
    pub fn code(&self) -> Option<&'a [u8]> {
        self.get(b'C')
    }
}

/// One message a server sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message<'a> {
    /// `R`: a step of authentication.
    Authentication(Authentication<'a>),
    /// `K`: the process and key a cancel request names.
    BackendKeyData {
        /// The process.
        process: u32,
        /// The key: four bytes in protocol 3.0, up to 256 in 3.2 -- a
        /// credential, never printed.
        key: CancelKey,
    },
    /// `S`: a reported run-time setting's value.
    ParameterStatus {
        /// The setting's name.
        name: &'a [u8],
        /// Its value.
        value: &'a [u8],
    },
    /// `Z`: the server waits for the next query.
    ReadyForQuery {
        /// The transaction's status.
        status: Status,
    },
    /// `E`: an error.
    ErrorResponse(Fields<'a>),
    /// `N`: a notice.
    NoticeResponse(Fields<'a>),
    /// `C`: a statement ended.
    CommandComplete {
        /// The command tag, `INSERT 0 1`.
        tag: &'a [u8],
    },
    /// `T`: the columns of the rows that follow.
    RowDescription {
        /// How many columns.
        columns: usize,
    },
    /// `D`: one row.
    DataRow {
        /// Each column's value, `None` for NULL.
        values: Vec<Option<&'a [u8]>>,
    },
    /// `1`: a `Parse` succeeded.
    ParseComplete,
    /// `2`: a `Bind` succeeded.
    BindComplete,
    /// `3`: a `Close` succeeded.
    CloseComplete,
    /// `n`: what was described returns no rows.
    NoData,
    /// `t`: a statement's parameters' types.
    ParameterDescription {
        /// How many parameters.
        parameters: usize,
    },
    /// `s`: an `Execute` reached its row limit.
    PortalSuspended,
    /// `I`: the query was empty.
    EmptyQueryResponse,
    /// `G`: the server takes `COPY` data.
    CopyInResponse,
    /// `H`: the server sends `COPY` data.
    CopyOutResponse,
    /// `W`: `COPY` data both ways, for replication.
    CopyBothResponse,
    /// `d`: `COPY` data.
    CopyData,
    /// `c`: the end of `COPY` data.
    CopyDone,
    /// `A`: a notification of a channel the session listens on.
    NotificationResponse {
        /// The notifying process.
        process: u32,
        /// The channel.
        channel: &'a [u8],
        /// The payload.
        payload: &'a [u8],
    },
    /// `v`: the server speaks an older minor version, or not every
    /// protocol option asked for.
    NegotiateProtocolVersion {
        /// The newest minor version the server speaks.
        minor: u32,
        /// The `_pq_.` options it did not recognise.
        options: Vec<&'a [u8]>,
    },
    /// `V`: a fast-path function call's result.
    FunctionCallResponse,
}

/// The message of type `tag` with this body, read.
///
/// # Errors
///
/// [`Error`] for a type no server sends, and for a body that does not read
/// as its type's.
pub fn read(tag: u8, body: &[u8]) -> Result<Message<'_>, Error> {
    let mut reader = Reader::new(tag, body);
    let message = match tag {
        b'R' => Message::Authentication(authentication(&mut reader)?),
        b'K' => {
            let process = reader.u32("process")?;
            let Some(key) = CancelKey::new(reader.rest()) else {
                return Err(reader.value("key"));
            };
            Message::BackendKeyData { process, key }
        }
        b'S' => Message::ParameterStatus {
            name: reader.string("name")?,
            value: reader.string("value")?,
        },
        b'Z' => Message::ReadyForQuery {
            status: match reader.byte("status")? {
                b'I' => Status::Idle,
                b'T' => Status::Transaction,
                b'E' => Status::Failed,
                _ => return Err(reader.value("status")),
            },
        },
        b'E' => Message::ErrorResponse(fields(&mut reader)?),
        b'N' => Message::NoticeResponse(fields(&mut reader)?),
        b'C' => Message::CommandComplete {
            tag: reader.string("command tag")?,
        },
        b'T' => {
            let columns = reader.count("count of columns")?;
            for _ in 0..columns {
                reader.string("column name")?;
                reader.bytes(18, "column description")?;
            }
            Message::RowDescription { columns }
        }
        b'D' => {
            let count = reader.count("count of values")?;
            let mut values = Vec::with_capacity(count.min(body.len() / 4));
            for _ in 0..count {
                values.push(value(&mut reader)?);
            }
            Message::DataRow { values }
        }
        b'1' => Message::ParseComplete,
        b'2' => Message::BindComplete,
        b'3' => Message::CloseComplete,
        b'n' => Message::NoData,
        b't' => {
            let parameters = reader.count("count of parameters")?;
            reader.bytes(parameters * 4, "parameter types")?;
            Message::ParameterDescription { parameters }
        }
        b's' => Message::PortalSuspended,
        b'I' => Message::EmptyQueryResponse,
        b'G' | b'H' | b'W' => {
            reader.byte("format")?;
            let columns = reader.count("count of columns")?;
            reader.bytes(columns * 2, "column formats")?;
            match tag {
                b'G' => Message::CopyInResponse,
                b'H' => Message::CopyOutResponse,
                _ => Message::CopyBothResponse,
            }
        }
        b'd' => {
            reader.rest();
            Message::CopyData
        }
        b'c' => Message::CopyDone,
        b'A' => Message::NotificationResponse {
            process: reader.u32("process")?,
            channel: reader.string("channel")?,
            payload: reader.string("payload")?,
        },
        b'v' => {
            let minor = reader.u32("minor version")?;
            let count = reader.u32("count of options")?;
            let mut options = Vec::new();
            for _ in 0..count {
                options.push(reader.string("option")?);
            }
            Message::NegotiateProtocolVersion { minor, options }
        }
        b'V' => {
            value(&mut reader)?;
            Message::FunctionCallResponse
        }
        _ => return Err(Error::Unknown { tag: reader.tag() }),
    };
    reader.end()?;
    Ok(message)
}

/// An `Authentication` message's request.
fn authentication<'a>(reader: &mut Reader<'a>) -> Result<Authentication<'a>, Error> {
    let code = reader.u32("authentication code")?;
    Ok(match code {
        0 => Authentication::Ok,
        3 => Authentication::Cleartext,
        5 => {
            let salt = reader.bytes(4, "salt")?;
            Authentication::Md5 {
                salt: [salt[0], salt[1], salt[2], salt[3]],
            }
        }
        10 => {
            let mut mechanisms = Vec::new();
            loop {
                let mechanism = reader.string("mechanism")?;
                if mechanism.is_empty() {
                    break;
                }
                mechanisms.push(mechanism);
            }
            Authentication::Sasl { mechanisms }
        }
        11 => Authentication::SaslContinue {
            data: reader.rest(),
        },
        12 => Authentication::SaslFinal {
            data: reader.rest(),
        },
        2 | 7 | 9 => Authentication::Other { code },
        8 => {
            reader.rest();
            Authentication::Other { code }
        }
        _ => return Err(reader.value("authentication code")),
    })
}

/// An error's or notice's fields, ended by a zero code.
fn fields<'a>(reader: &mut Reader<'a>) -> Result<Fields<'a>, Error> {
    let mut fields = Vec::new();
    loop {
        let code = reader.byte("field code")?;
        if code == 0 {
            return Ok(Fields(fields));
        }
        fields.push((code, reader.string("field")?));
    }
}

/// A value: its length, -1 for NULL, and its bytes.
fn value<'a>(reader: &mut Reader<'a>) -> Result<Option<&'a [u8]>, Error> {
    let length = reader.i32("value's length")?;
    if length == -1 {
        return Ok(None);
    }
    let length = usize::try_from(length).map_err(|_| reader.value("value's length"))?;
    reader.bytes(length, "value").map(Some)
}

/// How severe an error the pooler says is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// `ERROR`: the statement failed and the session goes on.
    Error,
    /// `FATAL`: the session ends.
    Fatal,
}

impl Severity {
    /// The word the protocol writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Severity::Error => "ERROR",
            Severity::Fatal => "FATAL",
        }
    }
}

/// An `ErrorResponse` the pooler says: its severity, its SQLSTATE and its
/// message.
///
/// # Panics
///
/// Where the code or message holds a zero byte: the pooler says fixed codes
/// and messages of its own.
#[must_use]
pub fn write_error(severity: Severity, code: &str, message: &str) -> Vec<u8> {
    assert!(
        !code.contains('\0') && !message.contains('\0'),
        "an error the pooler says holds no zero byte"
    );
    let mut writer = Writer::default();
    writer
        .byte(b'S')
        .string(severity.word().as_bytes())
        .byte(b'V')
        .string(severity.word().as_bytes())
        .byte(b'C')
        .string(code.as_bytes())
        .byte(b'M')
        .string(message.as_bytes())
        .byte(0);
    writer.message(b'E')
}

/// `AuthenticationOk` written.
#[must_use]
pub fn write_authentication_ok() -> Vec<u8> {
    let mut writer = Writer::default();
    writer.u32(0);
    writer.message(b'R')
}

/// `BackendKeyData` written.
#[must_use]
pub fn write_backend_key_data(process: u32, key: &[u8]) -> Vec<u8> {
    let mut writer = Writer::default();
    writer.u32(process).bytes(key);
    writer.message(b'K')
}

/// `ParameterStatus` written.
#[must_use]
pub fn write_parameter_status(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut writer = Writer::default();
    writer.string(name).string(value);
    writer.message(b'S')
}

/// `ReadyForQuery` written.
#[must_use]
pub fn write_ready_for_query(status: Status) -> Vec<u8> {
    let mut writer = Writer::default();
    writer.byte(status.byte());
    writer.message(b'Z')
}

/// `NegotiateProtocolVersion` written: the version spoken and the options
/// not recognised.
///
/// # Panics
///
/// Where an option holds a zero byte: the options written are names a
/// startup message carried, which cannot.
#[must_use]
pub fn write_negotiate_protocol_version(version: Version, options: &[&str]) -> Vec<u8> {
    let mut writer = Writer::default();
    writer
        .u32(u32::from(version.minor))
        .u32(u32::try_from(options.len()).unwrap_or(u32::MAX));
    for option in options {
        assert!(
            !option.contains('\0'),
            "an option written holds no zero byte"
        );
        writer.string(option.as_bytes());
    }
    writer.message(b'v')
}

/// `ParseComplete` written, for a `Parse` the pooler answers itself.
#[must_use]
pub fn write_parse_complete() -> Vec<u8> {
    Writer::default().message(b'1')
}

/// `CloseComplete` written, for a `Close` the pooler answers itself.
#[must_use]
pub fn write_close_complete() -> Vec<u8> {
    Writer::default().message(b'3')
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{
        Authentication, Message, Severity, Status, read, write_authentication_ok,
        write_backend_key_data, write_close_complete, write_error,
        write_negotiate_protocol_version, write_parameter_status, write_parse_complete,
        write_ready_for_query,
    };
    use crate::body::{Error, Tag};
    use crate::frame::{LONGEST, Next, next};
    use crate::startup::{CancelKey, Version};

    fn back(written: &[u8]) -> Message<'_> {
        let Next::Whole(frame) = next(written, LONGEST).unwrap() else {
            panic!("a whole message");
        };
        read(frame.tag, frame.body).unwrap()
    }

    #[test]
    fn a_backend_key_is_never_printed_with_its_message() {
        // Requirement: a cancel key is a credential, never printed
        // (decision 0156, CONTRIBUTING §5d rule 48). Technique: error
        // guessing on the message's Debug; oracle: the key's bytes are in
        // neither printing, its length is.
        let written = write_backend_key_data(7, &[0xab; 16]);
        let message = back(&written);
        for printed in [format!("{message:?}"), format!("{message:#?}")] {
            assert!(!printed.contains("171"), "{printed}");
            assert!(printed.contains("CancelKey(16 bytes)"), "{printed}");
        }
    }

    #[test]
    fn every_message_the_pooler_says_is_read_back() {
        assert_eq!(
            back(&write_authentication_ok()),
            Message::Authentication(Authentication::Ok)
        );
        assert_eq!(
            back(&write_backend_key_data(7, &[1; 32])),
            Message::BackendKeyData {
                process: 7,
                key: CancelKey::new(&[1; 32]).expect("a key")
            }
        );
        assert_eq!(
            back(&write_parameter_status(b"TimeZone", b"UTC")),
            Message::ParameterStatus {
                name: b"TimeZone",
                value: b"UTC"
            }
        );
        for status in [Status::Idle, Status::Transaction, Status::Failed] {
            assert_eq!(
                back(&write_ready_for_query(status)),
                Message::ReadyForQuery { status }
            );
        }
        assert_eq!(
            back(&write_negotiate_protocol_version(
                Version::V3_2,
                &["_pq_.x"]
            )),
            Message::NegotiateProtocolVersion {
                minor: 2,
                options: vec![b"_pq_.x"]
            }
        );
        assert_eq!(back(&write_parse_complete()), Message::ParseComplete);
        assert_eq!(back(&write_close_complete()), Message::CloseComplete);
        let error = write_error(Severity::Fatal, "57P01", "ended");
        let Message::ErrorResponse(fields) = back(&error) else {
            panic!("an error reads as one");
        };
        assert_eq!(fields.code(), Some(&b"57P01"[..]));
        assert_eq!(fields.get(b'V'), Some(&b"FATAL"[..]));
        assert_eq!(fields.get(b'M'), Some(&b"ended"[..]));
        assert_eq!(fields.get(b'H'), None);
        assert_eq!(Severity::Error.word(), "ERROR");
    }

    #[test]
    fn every_message_a_server_sends_is_read() {
        let cases: &[(u8, &[u8], Message<'_>)] = &[
            (
                b'R',
                b"\0\0\0\x03",
                Message::Authentication(Authentication::Cleartext),
            ),
            (
                b'R',
                b"\0\0\0\x05salt",
                Message::Authentication(Authentication::Md5 { salt: *b"salt" }),
            ),
            (
                b'R',
                b"\0\0\0\x0aSCRAM-SHA-256\0\0",
                Message::Authentication(Authentication::Sasl {
                    mechanisms: vec![b"SCRAM-SHA-256"],
                }),
            ),
            (
                b'R',
                b"\0\0\0\x0br=1",
                Message::Authentication(Authentication::SaslContinue { data: b"r=1" }),
            ),
            (
                b'R',
                b"\0\0\0\x0cv=1",
                Message::Authentication(Authentication::SaslFinal { data: b"v=1" }),
            ),
            (
                b'R',
                b"\0\0\0\x07",
                Message::Authentication(Authentication::Other { code: 7 }),
            ),
            (
                b'R',
                b"\0\0\0\x08tok",
                Message::Authentication(Authentication::Other { code: 8 }),
            ),
            (
                b'N',
                b"SWARNING\0Mmind\0\0",
                Message::NoticeResponse(super::Fields(vec![(b'S', b"WARNING"), (b'M', b"mind")])),
            ),
            (
                b'C',
                b"INSERT 0 1\0",
                Message::CommandComplete { tag: b"INSERT 0 1" },
            ),
            (
                b'T',
                b"\0\x01a\0\0\0\0\0\0\0\0\0\0\x17\0\x04\xff\xff\xff\xff\0\0",
                Message::RowDescription { columns: 1 },
            ),
            (
                b'D',
                b"\0\x02\xff\xff\xff\xff\0\0\0\x01x",
                Message::DataRow {
                    values: vec![None, Some(b"x")],
                },
            ),
            (b'2', b"", Message::BindComplete),
            (b'n', b"", Message::NoData),
            (
                b't',
                b"\0\x01\0\0\0\x17",
                Message::ParameterDescription { parameters: 1 },
            ),
            (b's', b"", Message::PortalSuspended),
            (b'I', b"", Message::EmptyQueryResponse),
            (b'G', b"\0\0\x01\0\0", Message::CopyInResponse),
            (b'H', b"\0\0\0", Message::CopyOutResponse),
            (b'W', b"\0\0\0", Message::CopyBothResponse),
            (b'd', b"row\n", Message::CopyData),
            (b'c', b"", Message::CopyDone),
            (
                b'A',
                b"\0\0\0\x09jobs\0new\0",
                Message::NotificationResponse {
                    process: 9,
                    channel: b"jobs",
                    payload: b"new",
                },
            ),
            (b'V', b"\xff\xff\xff\xff", Message::FunctionCallResponse),
        ];
        for (tag, body, message) in cases {
            assert_eq!(&read(*tag, body).unwrap(), message, "{}", char::from(*tag));
        }
    }

    #[test]
    fn a_malformed_message_is_refused() {
        let refused: &[(u8, &[u8], Error)] = &[
            (b'?', b"", Error::Unknown { tag: Tag(b'?') }),
            (
                b'K',
                b"\0\0\0\x01abc",
                Error::Value {
                    tag: Tag(b'K'),
                    field: "key",
                },
            ),
            (
                b'Z',
                b"X",
                Error::Value {
                    tag: Tag(b'Z'),
                    field: "status",
                },
            ),
            (
                b'R',
                b"\0\0\0\x63",
                Error::Value {
                    tag: Tag(b'R'),
                    field: "authentication code",
                },
            ),
            (
                b'E',
                b"Mx",
                Error::Unterminated {
                    tag: Tag(b'E'),
                    field: "field",
                },
            ),
            (
                b'D',
                b"\0\x01\x80\0\0\0",
                Error::Value {
                    tag: Tag(b'D'),
                    field: "value's length",
                },
            ),
            (
                b'1',
                b"x",
                Error::Trailing {
                    tag: Tag(b'1'),
                    bytes: 1,
                },
            ),
            (
                b'v',
                b"\0\0\0\x02\0\0\0\x01",
                Error::Unterminated {
                    tag: Tag(b'v'),
                    field: "option",
                },
            ),
        ];
        for (tag, body, error) in refused {
            assert_eq!(
                &read(*tag, body).unwrap_err(),
                error,
                "{}",
                char::from(*tag)
            );
        }
    }

    #[test]
    #[should_panic(expected = "holds no zero byte")]
    fn an_error_with_a_zero_byte_is_never_written() {
        let _ = write_error(Severity::Error, "XX000", "a\0b");
    }

    #[test]
    #[should_panic(expected = "option written holds no zero byte")]
    fn an_option_with_a_zero_byte_is_never_written() {
        let _ = write_negotiate_protocol_version(Version::V3_0, &["a\0"]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_body_is_read_or_refused(tag in any::<u8>(), body in proptest::collection::vec(any::<u8>(), 0..48)) {
            let _ = read(tag, &body);
        }
    }
}
