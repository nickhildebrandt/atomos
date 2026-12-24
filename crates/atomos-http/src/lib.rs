// SPDX-License-Identifier: Apache-2.0

//! HTTP/1.1's message heads (RFC 9112), read and written without any input
//! or output: a request's line and fields, a response's status line and
//! fields, every length bounded ([`Limits`]), and a request's framing of
//! its body (RFC 9112 section 6.3). The one reader of a head in atomos
//! (decision 0336): the HTTPS client's proxy, the test daemon's servers and
//! checkers, and the harness's servers read and write by it.
//!
//! A head is read strictly, as RFC 9112 lets a recipient read it and as a
//! server that must not be told one request for another reads it: a line
//! ends in a carriage return and a line feed, and a line feed alone, which
//! section 2.2 lets a recipient take for an end, is refused, as a carriage
//! return that no line feed follows must be; a field folded over lines
//! (`obs-fold`, section 5.2) is refused, and so is white space after the
//! start line or before a field's colon; a method and a field's name are
//! tokens, a request target visible ASCII, a value text. Two parties that
//! read a head differently are how one request is smuggled inside another
//! (RFC 9112 section 11.2); the strict reading is the one every reader
//! agrees with.
//!
//! Every reader is total -- each input is read, refused, or waited for
//! more of -- and a reading is judged only on lines that have ended, so
//! that any beginning of a head that reads is waited for, never refused.
//! A value built here is a head that reads: the constructors hold what
//! they are given to the grammar the readers hold what they read to, and
//! what is written reads back as itself within limits that hold its
//! length. The limits are a reader's, not a value's: a field is written
//! with a space after its colon, so a head read at the edge of a limit
//! may be written a few bytes past it.
//!
//! [`receive`] takes a head off any stream, a byte at a time, so that what
//! follows it -- a body, a tunnel, the next request -- is left in the
//! stream for whoever reads it.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod grammar;
mod request;
mod response;

use std::fmt;

pub use request::{Body, Request, RequestLine, Unframed};
pub use response::{Response, StatusLine};

/// How long a head may be, and of how many fields: what a reader takes
/// before it refuses, never more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most bytes a line may hold, its end not counted.
    pub line: usize,
    /// The most fields a head may hold.
    pub fields: usize,
    /// The most bytes a head may hold, from its first byte to the end of
    /// the empty line that ends it.
    pub head: usize,
}

impl Limits {
    /// A line of 8 KiB, 100 fields and a head of 64 KiB: nginx's line
    /// (`large_client_header_buffers`), the fields of hyper and Go, and
    /// more than any head atomos or the servers it asks write.
    pub const STANDARD: Self = Self {
        line: 8 << 10,
        fields: 100,
        head: 64 << 10,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::STANDARD
    }
}

/// The version of HTTP a head names: 1.0 or 1.1, the two RFC 9112 reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Version {
    /// `HTTP/1.0`.
    Http10,
    /// `HTTP/1.1`.
    Http11,
}

impl Version {
    /// The word a head writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Http10 => "HTTP/1.0",
            Self::Http11 => "HTTP/1.1",
        }
    }

    /// The version `bytes` names: `HTTP/1.0` or `HTTP/1.1`; none where
    /// they are no `HTTP-version` at all (RFC 9112 section 2.3).
    ///
    /// # Errors
    ///
    /// [`Error::Version`] for an `HTTP-version` of another number.
    fn read(bytes: &[u8]) -> Result<Option<Self>, Error> {
        match bytes {
            b"HTTP/1.0" => Ok(Some(Self::Http10)),
            b"HTTP/1.1" => Ok(Some(Self::Http11)),
            [b'H', b'T', b'T', b'P', b'/', major, b'.', minor]
                if major.is_ascii_digit() && minor.is_ascii_digit() =>
            {
                Err(Error::Version)
            }
            _ => Ok(None),
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// Why what was read is no head, named by the line it fails at, the first
/// line 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line longer than the limit.
    #[error("line {line} is longer than {most} bytes")]
    Long {
        /// The line.
        line: usize,
        /// The limit.
        most: usize,
    },
    /// A head longer than the limit.
    #[error("the head is longer than {most} bytes")]
    Large {
        /// The limit.
        most: usize,
    },
    /// More fields than the limit.
    #[error("the head holds more than {most} fields")]
    Crowded {
        /// The limit.
        most: usize,
    },
    /// A line ended by a line feed alone.
    #[error(
        "line {line} ends in a line feed alone, where a line ends in a carriage return and a line feed (RFC 9112 section 2.2)"
    )]
    BareLineFeed {
        /// The line.
        line: usize,
    },
    /// A carriage return that no line feed follows.
    #[error("line {line} holds a carriage return that no line feed follows (RFC 9112 section 2.2)")]
    BareCarriageReturn {
        /// The line.
        line: usize,
    },
    /// A line after the start line that begins with white space: a field
    /// folded over lines, or white space before the first field.
    #[error(
        "line {line} begins with white space, a field folded over lines, which RFC 9112 sections 2.2 and 5.2 refuse"
    )]
    Folded {
        /// The line.
        line: usize,
    },
    /// The first line is no request line.
    #[error(
        "the first line is no request line, `method SP request-target SP HTTP-version` (RFC 9112 section 3)"
    )]
    RequestLine,
    /// The first line is no status line.
    #[error(
        "the first line is no status line, `HTTP-version SP status-code SP reason-phrase` (RFC 9112 section 4)"
    )]
    StatusLine,
    /// A method that is no token.
    #[error("the method is no token (RFC 9110 section 9.1)")]
    Method,
    /// A request target that is not visible ASCII.
    #[error(
        "the request target is empty or holds a byte that is not visible ASCII (RFC 9112 section 3.2)"
    )]
    Target,
    /// A version of HTTP other than 1.0 and 1.1.
    #[error("the version is neither HTTP/1.0 nor HTTP/1.1")]
    Version,
    /// A status that is not three digits from 100 to 599.
    #[error("the status is not three digits from 100 to 599 (RFC 9110 section 15)")]
    Status,
    /// A reason phrase that holds a control character.
    #[error("the reason phrase holds a control character (RFC 9112 section 4)")]
    Reason,
    /// A line that is no field line.
    #[error("line {line} is no field line, `field-name: field-value` (RFC 9112 section 5)")]
    FieldLine {
        /// The line.
        line: usize,
    },
    /// A field's name that is no token, or white space before its colon.
    #[error(
        "line {line} names its field with no token, or with white space before its colon (RFC 9112 section 5.1)"
    )]
    FieldName {
        /// The line.
        line: usize,
    },
    /// A field's value that holds a control character.
    #[error(
        "line {line} gives its field a value that holds a control character (RFC 9110 section 5.5)"
    )]
    FieldValue {
        /// The line.
        line: usize,
    },
}

/// Why a part of a head cannot be built as it was given: it would not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Invalid {
    /// A method that is no token.
    #[error("a method is a token (RFC 9110 section 9.1)")]
    Method,
    /// A request target that is not visible ASCII.
    #[error("a request target is visible ASCII, one character or more (RFC 9112 section 3.2)")]
    Target,
    /// A status that is not from 100 to 599.
    #[error("a status is from 100 to 599 (RFC 9110 section 15)")]
    Status,
    /// A reason phrase that holds a control character.
    #[error("a reason phrase holds no control character (RFC 9112 section 4)")]
    Reason,
    /// A field's name that is no token.
    #[error("a field's name is a token (RFC 9110 section 5.1)")]
    FieldName,
    /// A field's value with a control character, or white space around it.
    #[error(
        "a field's value holds no control character and no white space before or after it (RFC 9110 section 5.5)"
    )]
    FieldValue,
}

/// A field of a head: its name, a token, and its value, without the white
/// space around it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    name: String,
    value: Vec<u8>,
}

impl Field {
    /// The field `name: value`.
    ///
    /// # Errors
    ///
    /// [`Invalid::FieldName`] for a name that is no token,
    /// [`Invalid::FieldValue`] for a value with a control character or
    /// white space before or after it.
    pub fn new(name: &str, value: impl AsRef<[u8]>) -> Result<Self, Invalid> {
        let value = value.as_ref();
        if !grammar::token(name.as_bytes()) {
            return Err(Invalid::FieldName);
        }
        if !grammar::value(value) {
            return Err(Invalid::FieldValue);
        }
        Ok(Self::trusted(name.to_owned(), value.to_vec()))
    }

    /// The field `name: value`, both held to the grammar already.
    fn trusted(name: String, value: Vec<u8>) -> Self {
        Self { name, value }
    }

    /// Its name, as it was written.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Its value.
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// Its value as text, where it is UTF-8.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        std::str::from_utf8(&self.value).ok()
    }

    /// Whether it is named `name`: a field's name is matched without
    /// regard to case (RFC 9110 section 5.1).
    #[must_use]
    pub fn named(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }
}

/// The fields of a head, in the order they were written.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Fields(Vec<Field>);

impl Fields {
    /// `fields`, each held to the grammar already.
    fn of(fields: Vec<Field>) -> Self {
        Self(fields)
    }

    /// `field` after the others.
    fn push(&mut self, field: Field) {
        self.0.push(field);
    }

    /// Each field, in order.
    pub fn iter(&self) -> std::slice::Iter<'_, Field> {
        self.0.iter()
    }

    /// How many fields there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The value of the first field named `name`, in any case.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|field| field.named(name))
            .map(Field::value)
    }

    /// The value of the first field named `name`, in any case, as text,
    /// where there is one and it is UTF-8.
    #[must_use]
    pub fn text(&self, name: &str) -> Option<&str> {
        self.get(name)
            .and_then(|value| std::str::from_utf8(value).ok())
    }

    /// The values of every field named `name`, in any case, in order.
    pub fn all<'fields>(&'fields self, name: &'fields str) -> impl Iterator<Item = &'fields [u8]> {
        self.0
            .iter()
            .filter(move |field| field.named(name))
            .map(Field::value)
    }

    /// The fields written, each `name: value` and its line's end.
    fn write(&self, out: &mut Vec<u8>) {
        for field in &self.0 {
            out.extend_from_slice(field.name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(&field.value);
            out.extend_from_slice(b"\r\n");
        }
    }
}

impl<'fields> IntoIterator for &'fields Fields {
    type Item = &'fields Field;
    type IntoIter = std::slice::Iter<'fields, Field>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// A head read whole, and how many bytes of the input it took, the empty
/// line that ends it included: what follows is its body, or the next
/// message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Whole<T> {
    /// The head.
    pub head: T,
    /// How many bytes it took.
    pub length: usize,
}

/// A head: a request's or a response's, read and written alike.
pub trait Head: Sized {
    /// The head that begins `input`, held to `limits`; none where it has
    /// not ended yet.
    ///
    /// # Errors
    ///
    /// [`Error`]: what has been read of it is no such head.
    fn read(input: &[u8], limits: &Limits) -> Result<Option<Whole<Self>>, Error>;

    /// It as it is sent, the empty line that ends it included.
    fn written(&self) -> Vec<u8>;
}

/// Why no head was taken off a stream.
#[derive(Debug, thiserror::Error)]
pub enum Unreceived {
    /// The stream ended inside a head.
    #[error("the stream ended after {read} bytes of a head")]
    Ended {
        /// How many bytes of it had come.
        read: usize,
    },
    /// What came is no head.
    #[error("what came is no head")]
    Malformed(#[source] Error),
    /// The stream could not be read.
    #[error("the head could not be read")]
    Unread(#[source] std::io::Error),
}

/// The head that comes next on `stream`, held to `limits`: read a byte at a
/// time, so that nothing after it is taken; none where the stream ends
/// before its first byte -- a connection closed between requests.
///
/// # Errors
///
/// [`Unreceived`]: the stream ended inside the head, what came is no head,
/// or the stream could not be read. A read a signal interrupts is made
/// again, as the standard library's whole reads make it.
pub fn receive<H: Head>(
    stream: &mut impl std::io::Read,
    limits: &Limits,
) -> Result<Option<H>, Unreceived> {
    let mut head = Vec::new();
    // Where the line being read began: a head is judged at each line's
    // end, and where a line or the head outgrows its limit.
    let mut line = 0;
    let mut byte = [0u8];
    loop {
        match stream.read(&mut byte) {
            Ok(0) if head.is_empty() => return Ok(None),
            Ok(0) => return Err(Unreceived::Ended { read: head.len() }),
            Ok(_) => head.push(byte[0]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(Unreceived::Unread(error)),
        }
        let ended = byte[0] == b'\n';
        if (ended || head.len() - line > limits.line + 1 || head.len() >= limits.head)
            && let Some(whole) = H::read(&head, limits).map_err(Unreceived::Malformed)?
        {
            return Ok(Some(whole.head));
        }
        if ended {
            line = head.len();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::{
        Error, Field, Fields, Invalid, Limits, Request, Response, Unreceived, Version, receive,
    };

    #[test]
    fn a_version_is_read_as_one_of_two_and_named_by_its_word() {
        // Partition: the two versions, another number, no version at all.
        assert_eq!(Version::read(b"HTTP/1.0"), Ok(Some(Version::Http10)));
        assert_eq!(Version::read(b"HTTP/1.1"), Ok(Some(Version::Http11)));
        assert_eq!(Version::read(b"HTTP/2.0"), Err(Error::Version));
        assert_eq!(Version::read(b"HTTP/0.9"), Err(Error::Version));
        assert_eq!(Version::read(b"HTTP/1.10"), Ok(None));
        assert_eq!(Version::read(b"http/1.1"), Ok(None));
        assert_eq!(Version::Http11.to_string(), "HTTP/1.1");
        assert_eq!(Version::Http10.word(), "HTTP/1.0");
        assert_eq!(Limits::default(), Limits::STANDARD);
    }

    #[test]
    fn a_field_is_built_only_as_it_reads_and_is_found_by_its_name_in_any_case() {
        assert_eq!(Field::new("Bad Name", "x"), Err(Invalid::FieldName));
        assert_eq!(Field::new("", "x"), Err(Invalid::FieldName));
        assert_eq!(Field::new("Name", " x"), Err(Invalid::FieldValue));
        assert_eq!(Field::new("Name", "x\r\ny: z"), Err(Invalid::FieldValue));
        let field = Field::new("Content-Type", "text/plain").expect("a field");
        assert_eq!(field.name(), "Content-Type");
        assert_eq!(field.value(), b"text/plain");
        assert_eq!(field.text(), Some("text/plain"));
        assert!(field.named("content-TYPE"));
        let opaque = Field::new("X", b"\xff").expect("obs-text is a value");
        assert_eq!(opaque.text(), None);

        let mut fields = Fields::default();
        assert!(fields.is_empty());
        fields.push(field);
        fields.push(Field::new("content-type", "second").expect("a field"));
        fields.push(Field::new("X", b"\xff").expect("a field"));
        assert_eq!(fields.len(), 3);
        assert_eq!(fields.get("CONTENT-TYPE"), Some(&b"text/plain"[..]));
        assert_eq!(fields.text("x"), None);
        assert_eq!(fields.text("absent"), None);
        assert_eq!(
            fields.all("Content-Type").collect::<Vec<_>>(),
            [&b"text/plain"[..], b"second"]
        );
        assert_eq!((&fields).into_iter().count(), 3);
    }

    #[test]
    fn every_refusal_says_what_and_where() {
        // The words a person is shown, one per variant.
        let said = [
            (
                Error::Long { line: 2, most: 8 }.to_string(),
                "line 2 is longer than 8 bytes",
            ),
            (
                Error::Large { most: 9 }.to_string(),
                "the head is longer than 9 bytes",
            ),
            (
                Error::Crowded { most: 1 }.to_string(),
                "the head holds more than 1 fields",
            ),
        ];
        for (said, expected) in said {
            assert_eq!(said, expected);
        }
        for error in [
            Error::BareLineFeed { line: 3 },
            Error::BareCarriageReturn { line: 3 },
            Error::Folded { line: 3 },
            Error::FieldLine { line: 3 },
            Error::FieldName { line: 3 },
            Error::FieldValue { line: 3 },
        ] {
            let said = error.to_string();
            assert!(said.starts_with("line 3 "), "{said}");
        }
        for error in [
            Error::RequestLine,
            Error::StatusLine,
            Error::Method,
            Error::Target,
            Error::Version,
            Error::Status,
            Error::Reason,
        ] {
            let said = error.to_string();
            assert!(said.starts_with("the "), "{said}");
        }
        for invalid in [
            Invalid::Method,
            Invalid::Target,
            Invalid::Status,
            Invalid::Reason,
            Invalid::FieldName,
            Invalid::FieldValue,
        ] {
            let said = invalid.to_string();
            assert!(said.starts_with("a "), "{said}");
        }
    }

    /// A stream that gives `bytes`, then fails as `failure` says, a read a
    /// signal interrupted coming before every byte.
    struct Stream {
        bytes: Vec<u8>,
        given: usize,
        interrupted: bool,
        failure: Option<std::io::ErrorKind>,
    }

    impl Read for Stream {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.interrupted = !self.interrupted;
            if self.interrupted {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            match self.bytes.get(self.given) {
                Some(&byte) => {
                    buffer[0] = byte;
                    self.given += 1;
                    Ok(1)
                }
                None => self.failure.map_or(Ok(0), |kind| Err(kind.into())),
            }
        }
    }

    fn stream(bytes: &[u8], failure: Option<std::io::ErrorKind>) -> Stream {
        Stream {
            bytes: bytes.to_vec(),
            given: 0,
            interrupted: false,
            failure,
        }
    }

    #[test]
    fn a_head_is_received_to_its_end_and_nothing_after_it_is_taken() {
        // State transition: the stream's bytes, read one by one, the head
        // judged at each line's end; what follows stays in the stream.
        let mut given = stream(b"GET / HTTP/1.1\r\nHost: a\r\n\r\nBODY", None);
        let request: Request = receive(&mut given, &Limits::STANDARD)
            .expect("a head")
            .expect("one came");
        assert_eq!(request.target(), "/");
        assert_eq!(&given.bytes[given.given..], b"BODY");

        let mut closed = stream(b"", None);
        assert!(matches!(
            receive::<Request>(&mut closed, &Limits::STANDARD),
            Ok(None)
        ));
        let mut cut = stream(b"HTTP/1.1 200 OK\r\n", None);
        assert!(matches!(
            receive::<Response>(&mut cut, &Limits::STANDARD),
            Err(Unreceived::Ended { read: 17 })
        ));
        let mut failing = stream(b"GET", Some(std::io::ErrorKind::ConnectionReset));
        let Err(Unreceived::Unread(error)) = receive::<Request>(&mut failing, &Limits::STANDARD)
        else {
            panic!("a failed read is said as one");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        let mut bare = stream(b"GET / HTTP/1.1\nHost: a\n\n", None);
        assert!(matches!(
            receive::<Request>(&mut bare, &Limits::STANDARD),
            Err(Unreceived::Malformed(Error::BareLineFeed { line: 1 }))
        ));
    }

    #[test]
    fn a_line_or_a_head_past_its_limit_is_refused_before_its_end_comes() {
        // Boundary: a peer that never ends a line is refused once the line
        // is past its limit, not when the stream ends.
        let limits = Limits {
            line: 16,
            fields: 4,
            head: 64,
        };
        let mut endless = stream(&[b'A'; 200], None);
        assert!(matches!(
            receive::<Request>(&mut endless, &limits),
            Err(Unreceived::Malformed(Error::Long { line: 1, most: 16 }))
        ));
        assert!(endless.given <= 18, "{}", endless.given);
        let many: Vec<u8> = b"GET / HTTP/1.1\r\n"
            .iter()
            .chain(b"A: 1\r\n".repeat(20).iter())
            .copied()
            .collect();
        let mut large = stream(&many, None);
        assert!(matches!(
            receive::<Request>(&mut large, &limits),
            Err(Unreceived::Malformed(
                Error::Crowded { most: 4 } | Error::Large { most: 64 }
            ))
        ));
        assert!(large.given <= 64, "{}", large.given);
    }
}
