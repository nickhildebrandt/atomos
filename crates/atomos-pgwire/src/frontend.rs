// SPDX-License-Identifier: Apache-2.0

//! The messages a client sends once its connection has started
//! (PostgreSQL's protocol, "Message Formats", those marked F), read from a
//! [`Frame`](crate::frame::Frame)'s body and written.
//!
//! Strings are bytes: a query's text is in the session's client encoding,
//! which need not be UTF-8. A message the pooler only forwards is read as
//! far as its fields are checked, and its bytes are forwarded as they came.

use crate::body::{Error, Reader, Writer};

/// What a `Describe` or `Close` names: a prepared statement or a portal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Target {
    /// A prepared statement, `S`.
    Statement,
    /// A portal, `P`.
    Portal,
}

impl Target {
    /// The byte the target is written with.
    fn byte(self) -> u8 {
        match self {
            Target::Statement => b'S',
            Target::Portal => b'P',
        }
    }
}

/// One message a client sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message<'a> {
    /// `Q`: a simple query, one or more statements.
    Query {
        /// The statements' text.
        sql: &'a [u8],
    },
    /// `P`: a statement prepared under a name, empty for the unnamed one.
    Parse {
        /// The statement's name.
        statement: &'a [u8],
        /// The statement's text.
        sql: &'a [u8],
        /// The type of each parameter the client fixes, 0 where it does not.
        types: Vec<u32>,
    },
    /// `B`: a portal bound to a prepared statement.
    Bind {
        /// The portal's name.
        portal: &'a [u8],
        /// The statement's name.
        statement: &'a [u8],
        /// Everything after the two names, checked and forwarded as it is:
        /// the parameters' formats and values and the results' formats.
        rest: &'a [u8],
    },
    /// `D`: the description of a statement or a portal asked for.
    Describe {
        /// What is described.
        target: Target,
        /// Its name.
        name: &'a [u8],
    },
    /// `E`: a portal run.
    Execute {
        /// The portal's name.
        portal: &'a [u8],
        /// The most rows to return, 0 or less for all.
        rows: i32,
    },
    /// `C`: a statement or a portal closed.
    Close {
        /// What is closed.
        target: Target,
        /// Its name.
        name: &'a [u8],
    },
    /// `S`: the end of an extended-query cycle.
    Sync,
    /// `H`: the server asked to send what it has.
    Flush,
    /// `X`: the end of the session.
    Terminate,
    /// `d`: data of a `COPY FROM STDIN`.
    CopyData,
    /// `c`: the end of a `COPY FROM STDIN`.
    CopyDone,
    /// `f`: a `COPY FROM STDIN` abandoned.
    CopyFail {
        /// The client's reason.
        reason: &'a [u8],
    },
    /// `F`: a function called by its object identifier, the fast path.
    FunctionCall {
        /// The function's object identifier.
        function: u32,
    },
    /// `p`: a password, a SASL message, or a GSSAPI or SSPI token, as the
    /// authentication in progress expects.
    Authentication {
        /// The response's bytes.
        response: &'a [u8],
    },
}

/// The longest body PostgreSQL takes of a message that carries no data
/// of its own -- `Describe`, `Close`, `Execute`, `Flush`, `Sync`,
/// `Terminate`, `CopyDone`, `CopyFail` -- or of a type it does not know:
/// `PQ_SMALL_MESSAGE_LIMIT`, 10,000 bytes, which counts the length's own
/// four.
pub const SHORT: usize = 9_996;

/// The longest body taken of a message of type `tag`, as PostgreSQL bounds
/// it: `long` for a query, a `Parse`, a `Bind`, a fast-path call and copy
/// data, [`SHORT`] for every other.
#[must_use]
pub fn longest(tag: u8, long: usize) -> usize {
    match tag {
        b'Q' | b'P' | b'B' | b'F' | b'd' => long,
        _ => SHORT,
    }
}

/// The message of type `tag` with this body, read.
///
/// # Errors
///
/// [`Error`] for a type no client sends, and for a body that does not
/// read as its type's.
pub fn read(tag: u8, body: &[u8]) -> Result<Message<'_>, Error> {
    let mut reader = Reader::new(tag, body);
    let message = match tag {
        b'Q' => Message::Query {
            sql: reader.string("query")?,
        },
        b'P' => {
            let statement = reader.string("statement name")?;
            let sql = reader.string("query")?;
            let count = reader.count("count of parameter types")?;
            let mut types = Vec::with_capacity(count.min(body.len() / 4));
            for _ in 0..count {
                types.push(reader.u32("parameter type")?);
            }
            Message::Parse {
                statement,
                sql,
                types,
            }
        }
        b'B' => {
            let portal = reader.string("portal name")?;
            let statement = reader.string("statement name")?;
            let rest = reader.rest();
            bound(&mut Reader::new(tag, rest))?;
            Message::Bind {
                portal,
                statement,
                rest,
            }
        }
        b'D' => Message::Describe {
            target: target(&mut reader)?,
            name: reader.string("name")?,
        },
        b'E' => Message::Execute {
            portal: reader.string("portal name")?,
            rows: reader.i32("row limit")?,
        },
        b'C' => Message::Close {
            target: target(&mut reader)?,
            name: reader.string("name")?,
        },
        b'S' => Message::Sync,
        b'H' => Message::Flush,
        b'X' => Message::Terminate,
        b'd' => {
            reader.rest();
            Message::CopyData
        }
        b'c' => Message::CopyDone,
        b'f' => Message::CopyFail {
            reason: reader.string("reason")?,
        },
        b'F' => {
            let function = reader.u32("function")?;
            called(&mut reader)?;
            Message::FunctionCall { function }
        }
        b'p' => Message::Authentication {
            response: reader.rest(),
        },
        _ => return Err(Error::Unknown { tag: reader.tag() }),
    };
    reader.end()?;
    Ok(message)
}

/// The byte that says what a `Describe` or `Close` names.
fn target(reader: &mut Reader<'_>) -> Result<Target, Error> {
    match reader.byte("target")? {
        b'S' => Ok(Target::Statement),
        b'P' => Ok(Target::Portal),
        _ => Err(reader.value("target")),
    }
}

/// A `Bind`'s fields after its names: formats, values, result formats.
fn bound(reader: &mut Reader<'_>) -> Result<(), Error> {
    formats(reader, "count of parameter formats", "parameter format")?;
    values(reader, "count of parameters")?;
    formats(reader, "count of result formats", "result format")?;
    reader.end()
}

/// A `FunctionCall`'s fields after the function: formats, arguments, the
/// result's format.
fn called(reader: &mut Reader<'_>) -> Result<(), Error> {
    formats(reader, "count of argument formats", "argument format")?;
    values(reader, "count of arguments")?;
    format(reader, "result format")
}

/// A count, then that many formats.
fn formats(reader: &mut Reader<'_>, count: &'static str, field: &'static str) -> Result<(), Error> {
    for _ in 0..reader.count(count)? {
        format(reader, field)?;
    }
    Ok(())
}

/// One format code: 0 for text, 1 for binary.
fn format(reader: &mut Reader<'_>, field: &'static str) -> Result<(), Error> {
    match reader.u16(field)? {
        0 | 1 => Ok(()),
        _ => Err(reader.value(field)),
    }
}

/// A count, then that many values, each its length -- -1 for NULL -- and
/// its bytes.
fn values(reader: &mut Reader<'_>, count: &'static str) -> Result<(), Error> {
    for _ in 0..reader.count(count)? {
        let length = reader.i32("value's length")?;
        if length == -1 {
            continue;
        }
        let length = usize::try_from(length).map_err(|_| reader.value("value's length"))?;
        reader.bytes(length, "value")?;
    }
    Ok(())
}

/// A simple query written.
#[must_use]
pub fn write_query(sql: &[u8]) -> Vec<u8> {
    let mut writer = Writer::default();
    writer.string(sql);
    writer.message(b'Q')
}

/// A `Parse` written.
///
/// # Panics
///
/// Where `types` are more than a count holds: every caller writes those of a
/// `Parse` it read.
#[must_use]
pub fn write_parse(statement: &[u8], sql: &[u8], types: &[u32]) -> Vec<u8> {
    let mut writer = Writer::default();
    writer.string(statement).string(sql);
    writer.u16(u16::try_from(types.len()).unwrap_or_else(|_| {
        unreachable!("a Parse written carries the types of one read, at most 65535")
    }));
    for &kind in types {
        writer.u32(kind);
    }
    writer.message(b'P')
}

/// A `Bind` written: `rest` as a `Bind` read carries it, behind the names.
#[must_use]
pub fn write_bind(portal: &[u8], statement: &[u8], rest: &[u8]) -> Vec<u8> {
    let mut writer = Writer::default();
    writer.string(portal).string(statement).bytes(rest);
    writer.message(b'B')
}

/// A `Describe` written.
#[must_use]
pub fn write_describe(target: Target, name: &[u8]) -> Vec<u8> {
    let mut writer = Writer::default();
    writer.byte(target.byte()).string(name);
    writer.message(b'D')
}

/// An `Execute` written.
#[must_use]
pub fn write_execute(portal: &[u8], rows: i32) -> Vec<u8> {
    let mut writer = Writer::default();
    writer.string(portal).u32(rows.cast_unsigned());
    writer.message(b'E')
}

/// A `Close` written.
#[must_use]
pub fn write_close(target: Target, name: &[u8]) -> Vec<u8> {
    let mut writer = Writer::default();
    writer.byte(target.byte()).string(name);
    writer.message(b'C')
}

/// A `Sync` written.
#[must_use]
pub fn write_sync() -> Vec<u8> {
    Writer::default().message(b'S')
}

/// A `Flush` written: the server sends what it has written so far.
#[must_use]
pub fn write_flush() -> Vec<u8> {
    Writer::default().message(b'H')
}

/// A `Terminate` written.
#[must_use]
pub fn write_terminate() -> Vec<u8> {
    Writer::default().message(b'X')
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{
        Message, SHORT, Target, longest, read, write_bind, write_close, write_describe,
        write_execute, write_flush, write_parse, write_query, write_sync, write_terminate,
    };
    use crate::body::{Error, Tag};
    use crate::frame::{LONGEST, Next, next};

    /// The message `written` read back through its frame.
    fn back(written: &[u8]) -> Result<Message<'_>, Error> {
        let Next::Whole(frame) = next(written, LONGEST).unwrap() else {
            panic!("a whole message");
        };
        read(frame.tag, frame.body)
    }

    /// A `Bind`'s fields after its names: one text format, two values -- a
    /// NULL and three bytes -- and one binary result format.
    const BOUND: &[u8] = b"\0\x01\0\0\0\x02\xff\xff\xff\xff\0\0\0\x03abc\0\x01\0\x01";

    #[test]
    fn every_message_written_is_read_back() {
        assert_eq!(
            back(&write_query(b"SELECT 1")),
            Ok(Message::Query { sql: b"SELECT 1" })
        );
        assert_eq!(
            back(&write_parse(b"s1", b"SELECT $1", &[23])),
            Ok(Message::Parse {
                statement: b"s1",
                sql: b"SELECT $1",
                types: vec![23]
            })
        );
        assert_eq!(
            back(&write_bind(b"", b"s1", BOUND)),
            Ok(Message::Bind {
                portal: b"",
                statement: b"s1",
                rest: BOUND
            })
        );
        assert_eq!(
            back(&write_describe(Target::Statement, b"s1")),
            Ok(Message::Describe {
                target: Target::Statement,
                name: b"s1"
            })
        );
        assert_eq!(
            back(&write_execute(b"p", -1)),
            Ok(Message::Execute {
                portal: b"p",
                rows: -1
            })
        );
        assert_eq!(
            back(&write_close(Target::Portal, b"p")),
            Ok(Message::Close {
                target: Target::Portal,
                name: b"p"
            })
        );
        assert_eq!(back(&write_sync()), Ok(Message::Sync));
        assert_eq!(back(&write_flush()), Ok(Message::Flush));
        assert_eq!(back(&write_terminate()), Ok(Message::Terminate));
    }

    #[test]
    fn the_messages_the_pooler_only_forwards_are_read() {
        assert_eq!(read(b'H', b""), Ok(Message::Flush));
        assert_eq!(read(b'd', b"1\t2\n"), Ok(Message::CopyData));
        assert_eq!(read(b'c', b""), Ok(Message::CopyDone));
        assert_eq!(
            read(b'f', b"gave up\0"),
            Ok(Message::CopyFail { reason: b"gave up" })
        );
        assert_eq!(
            read(b'F', b"\0\0\x03\xe8\0\0\0\x01\0\0\0\x01x\0\0"),
            Ok(Message::FunctionCall { function: 1000 })
        );
        assert_eq!(
            read(b'p', b"SCRAM-SHA-256\0"),
            Ok(Message::Authentication {
                response: b"SCRAM-SHA-256\0"
            })
        );
    }

    #[test]
    fn a_malformed_body_is_refused_with_its_field() {
        assert_eq!(read(b'Z', b""), Err(Error::Unknown { tag: Tag(b'Z') }));
        assert_eq!(
            read(b'S', b"x"),
            Err(Error::Trailing {
                tag: Tag(b'S'),
                bytes: 1
            })
        );
        assert_eq!(
            read(b'D', b"Xname\0"),
            Err(Error::Value {
                tag: Tag(b'D'),
                field: "target"
            })
        );
        assert_eq!(
            read(b'B', b"\0s\0\0\x01\0\x02\0\0\0\0"),
            Err(Error::Value {
                tag: Tag(b'B'),
                field: "parameter format"
            })
        );
        assert_eq!(
            read(b'B', b"\0s\0\0\0\0\x01\xff\xff\xff\xfe\0\0"),
            Err(Error::Value {
                tag: Tag(b'B'),
                field: "value's length"
            })
        );
        assert_eq!(
            read(b'B', b"\0s\0\0\0\0\x01\0\0\0\x05ab\0\0"),
            Err(Error::Truncated {
                tag: Tag(b'B'),
                field: "value"
            })
        );
        assert_eq!(
            read(b'B', b"\0s\0\0\0\0\0\0\0\x07"),
            Err(Error::Trailing {
                tag: Tag(b'B'),
                bytes: 1
            })
        );
        assert_eq!(
            read(b'P', b"s\0q\0\0\x02\0\0\0\x17"),
            Err(Error::Truncated {
                tag: Tag(b'P'),
                field: "parameter type"
            })
        );
        assert_eq!(
            read(b'F', b"\0\0\x03\xe8\0\0\0\0\0\x07"),
            Err(Error::Value {
                tag: Tag(b'F'),
                field: "result format"
            })
        );
    }

    #[test]
    fn a_parse_carries_each_parameter_type_in_order() {
        let written = write_parse(b"", b"SELECT $1, $2", &[23, 25]);
        assert!(written.ends_with(b"\0\x02\0\0\0\x17\0\0\0\x19"));
        assert_eq!(
            back(&written),
            Ok(Message::Parse {
                statement: b"",
                sql: b"SELECT $1, $2",
                types: vec![23, 25]
            })
        );
    }

    #[test]
    fn only_messages_that_carry_data_are_long() {
        for tag in *b"QPBFd" {
            assert_eq!(longest(tag, 1 << 20), 1 << 20, "{}", char::from(tag));
        }
        for tag in *b"CDEHSXcfpz" {
            assert_eq!(longest(tag, 1 << 20), SHORT, "{}", char::from(tag));
        }
    }

    #[test]
    #[should_panic(expected = "at most 65535")]
    fn a_parse_with_too_many_types_is_never_written() {
        let _ = write_parse(b"s", b"q", &vec![0; 65_536]);
    }

    #[test]
    fn a_parse_with_more_than_32767_types_is_read_and_written_again() {
        let types = vec![23; 40_000];
        let written = write_parse(b"s", b"q", &types);
        assert_eq!(
            back(&written),
            Ok(Message::Parse {
                statement: b"s",
                sql: b"q",
                types,
            })
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_body_is_read_or_refused(tag in any::<u8>(), body in proptest::collection::vec(any::<u8>(), 0..48)) {
            let _ = read(tag, &body);
        }

        #[test]
        fn a_bind_renamed_keeps_its_values(statement in proptest::collection::vec(1_u8..=255, 0..16)) {
            let written = write_bind(b"p", &statement, BOUND);
            let read = back(&written).unwrap();
            proptest::prop_assert_eq!(read, Message::Bind { portal: b"p", statement: &statement, rest: BOUND });
        }
    }
}
