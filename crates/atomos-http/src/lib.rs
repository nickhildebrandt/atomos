// SPDX-License-Identifier: Apache-2.0

//! Follows `ureq-proto`: `src/lib.rs`, `src/ext.rs`; the message model, its
//! grammar and its limits are atomos's own.
//!
//! HTTP/1.1 (RFC 9112) read and written without any input or output: its
//! heads -- a request's line and fields, a response's status line and
//! fields -- every length bounded ([`Limits`]); its messages' framing and
//! content -- a length, chunks with their extensions and trailers, a
//! response read to the connection's close ([`Framing`], [`Decoder`],
//! [`Encoder`]); the request's authority ([`Authority`]); a field value's
//! parameters, a media type and the challenges an authentication field
//! lists ([`parameters`], [`MediaType`], [`challenges`]); a
//! `multipart/form-data` body read over a stream ([`multipart`]); the two
//! parties' state machines, the [`server`]'s and the [`client`]'s, with an
//! intermediary's rules ([`forwarding`]), adopted from ureq-proto (its
//! `ATTRIBUTION.md`); and the content codings, their words, their fields
//! and a body coded and decoded by atomos's one encoder and decoder
//! ([`coding`]). The one reader of HTTP/1.1 in atomos (decisions 0336
//! and 0395): every client, server and proxy reads and writes by it.
//!
//! A head is read strictly, as RFC 9112 lets a recipient read it and as a
//! server that must not be told one request for another reads it: a line
//! ends in a carriage return and a line feed, and a line feed alone, which
//! section 2.2 lets a recipient take for an end, is refused, as a carriage
//! return that no line feed follows must be; a field folded over lines
//! (`obs-fold`, section 5.2) is refused, and so is white space after the
//! start line or before a field's colon; a method and a field's name are
//! tokens, a request target a URI's characters, a value text. HTTP/1.1 is the
//! only version read and the only one written: a head of HTTP/1.0 is
//! refused, and a server answers it `505` (the owner, D-20261226-1648). Two
//! parties that read a message differently are how one request is smuggled
//! inside another (RFC 9112 section 11.2); the strict reading is the one
//! every reader agrees with.
//!
//! Every reader is total -- each input is read, refused, or waited for
//! more of -- and a reading is judged only on lines that have ended, so
//! that any beginning of a message that reads is waited for, never
//! refused. A value built here is one that reads: the constructors hold
//! what they are given to the grammar the readers hold what they read to,
//! and what is written reads back as itself within limits that hold its
//! length. The limits are a reader's, not a value's: a field is written
//! with a space after its colon, so a head read at the edge of a limit may
//! be written a few bytes past it.
//!
//! Nothing here reads a socket, keeps a clock or starts a thread: the
//! machines take the bytes their driver read and say how many they used,
//! and write into a buffer their driver sends. [`receive`] alone takes a
//! head off any stream, a byte at a time, so that what follows it -- a
//! body, a tunnel, the next request -- is left in the stream for whoever
//! reads it.
//!
//! An [`observer`] of a connection's two directions -- the intrusion
//! detection engine -- reads what this reading refuses, as a lenient
//! server would read it, and says each reading two parties might not share
//! instead of refusing: what a client sent reached its server whatever a
//! reader of the wire thinks of it.
//!
//! An HTTP date and a `Retry-After` are read here too, by the one reader of
//! them in atomos, told the moment it is read at ([`http_date`],
//! [`imf_fixdate`], [`retry_after`]), and the date a server sends is written
//! by jiff's printer of it ([`imf_fixdate_written`]): a client and a server
//! need nothing else for a date.

#![forbid(unsafe_code)]

mod authority;
pub mod client;
pub mod coding;
mod content;
mod date;
pub mod forwarding;
mod framing;
mod grammar;
pub mod http2;
pub mod multipart;
pub mod observer;
mod parameter;
mod request;
mod response;
pub mod server;

use std::fmt;
use std::ops::Range;
use std::sync::Arc;

pub use authority::{Authority, Hostless, Scheme, Target};
pub use content::{Decoder, Encoder, Malformed, Piece, Unwritten};
pub use date::{http_date, imf_fixdate, imf_fixdate_written, retry_after};
pub use framing::{Delimitation, Framing, Unframed};
pub use parameter::{
    Challenge, MediaType, Parameter, Unreadable, challenge_list, challenges, parameter_list,
    parameters, quote,
};
pub use request::{Request, RequestLine};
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

/// How much of a message a party takes before it refuses: its head's
/// [`Limits`], and the bounds of its content, each the caller's value --
/// there is no default but [`Limits::STANDARD`] for a head, since what a
/// server of uploads and a client of small answers take differ by orders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageLimits {
    /// The head's, and the trailers' number of fields.
    pub head: Limits,
    /// The most bytes of content: a `Content-Length` above it is refused
    /// before a byte of the content is read, chunks that add up past it as
    /// the chunk that would pass it is announced, a content to the close
    /// as the bytes that pass it come.
    pub length: u64,
    /// The most bytes chunk extensions may hold over a whole content, each
    /// chunk's counted from its size's last digit to its line's end, the
    /// white space before its first `;` included: a peer that
    /// sends chunks of one byte, each with a long extension, would
    /// otherwise make a small content cost a large reading (hyper's bound).
    pub extension: usize,
    /// The most bytes the trailer section may hold, the empty line that
    /// ends it included.
    pub trailers: usize,
    /// The most interim responses (`1xx`) a client reads before the final
    /// one.
    pub interim: usize,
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
    /// A request target that holds a character no request target holds.
    #[error(
        "the request target is empty or holds a character no request target holds (RFC 9112 section 3.2, RFC 3986 section 2)"
    )]
    Target,
    /// A version of HTTP other than 1.1: HTTP/1.0 among them, which atomos
    /// neither reads nor writes (the owner, D-20261226-1648).
    #[error("the version is not HTTP/1.1, the one version atomos speaks over HTTP/1's syntax")]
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

/// Why a part of a message cannot be built as it was given: it would not
/// read, or would say what its machine says itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Invalid {
    /// A method that is no token.
    #[error("a method is a token (RFC 9110 section 9.1)")]
    Method,
    /// A request target that holds a character no request target holds.
    #[error(
        "a request target is one character or more of those a URI holds, no fragment's (RFC 9112 section 3.2)"
    )]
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
    /// A field that frames the message or rules its connection --
    /// `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`,
    /// `Expect`, `TE`, `Trailer`, `Keep-Alive`, `Proxy-Connection` --
    /// given by a caller: the machine that sends the message writes them
    /// from what it is told, so that what is said and what is sent cannot
    /// differ.
    #[error(
        "the field {name} frames the message or rules its connection, and the machine that sends it writes it"
    )]
    Framing {
        /// The field, as RFC 9110 spells it.
        name: &'static str,
    },
    /// A field that says whom a forwarded request asks or which proxies
    /// it came through -- `Host`, `Via` -- given by a caller: the
    /// forwarding machine writes them from what the server read and the
    /// proxy's pseudonym, so that the next hop is told no other host and
    /// no other path than the proxy judged.
    #[error(
        "the field {name} says whom a forwarded request asks or which proxies it came through, and the forwarding machine writes it"
    )]
    Forwarding {
        /// The field, as RFC 9110 spells it.
        name: &'static str,
    },
    /// A proxy's pseudonym in `Via` that is no token.
    #[error("a proxy's pseudonym in Via is a token (RFC 9110 section 7.6.3)")]
    Pseudonym,
}

/// A field of a head: its name, a token, and its value, without the white
/// space around it -- the name's bytes before the value's in one
/// allocation, its own or the one every field of a message read from
/// HTTP/2 shares, so that reading a message costs one allocation for all
/// its fields and a field's copy none.
#[derive(Clone)]
pub struct Field {
    bytes: Arc<[u8]>,
    /// Where the name begins.
    start: usize,
    /// Where the name ends and the value begins.
    name: usize,
    /// Where the value ends.
    end: usize,
}

impl PartialEq for Field {
    fn eq(&self, other: &Self) -> bool {
        self.bytes[self.start..self.end] == other.bytes[other.start..other.end]
            && self.name - self.start == other.name - other.start
    }
}

impl Eq for Field {}

impl fmt::Debug for Field {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Field")
            .field("name", &self.name())
            .field("value", &String::from_utf8_lossy(self.value()))
            .finish()
    }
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
        Ok(Self::trusted(name.as_bytes(), value))
    }

    /// The field `name: value`, both held to the grammar already: one
    /// allocation of its own.
    fn trusted(name: &[u8], value: &[u8]) -> Self {
        // Allocated once at its length, then copied into as two slices: an
        // iterator of the bytes themselves copies them one by one.
        let mut bytes: Arc<[u8]> = std::iter::repeat_n(0, name.len() + value.len()).collect();
        let (head, tail) = Arc::make_mut(&mut bytes).split_at_mut(name.len());
        head.copy_from_slice(name);
        tail.copy_from_slice(value);
        Self {
            bytes,
            start: 0,
            name: name.len(),
            end: name.len() + value.len(),
        }
    }

    /// The field whose name is `name` of `bytes` and whose value is the
    /// bytes after it up to `end`, both held to the grammar already: the
    /// allocation shared, none of its own.
    fn shared(bytes: &Arc<[u8]>, name: Range<usize>, end: usize) -> Self {
        Self {
            bytes: Arc::clone(bytes),
            start: name.start,
            name: name.end,
            end,
        }
    }

    /// Its name's bytes, as it was written.
    fn name_bytes(&self) -> &[u8] {
        &self.bytes[self.start..self.name]
    }

    /// Its name, as it was written.
    #[must_use]
    pub fn name(&self) -> &str {
        // A token is ASCII, and so UTF-8.
        std::str::from_utf8(self.name_bytes()).unwrap_or_default()
    }

    /// Its value.
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.bytes[self.name..self.end]
    }

    /// Its value as text, where it is UTF-8.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        std::str::from_utf8(self.value()).ok()
    }

    /// Whether it is named `name`: a field's name is matched without
    /// regard to case (RFC 9110 section 5.1).
    #[must_use]
    pub fn named(&self, name: &str) -> bool {
        self.name_bytes().eq_ignore_ascii_case(name.as_bytes())
    }
}

/// The fields of a head, or of a trailer section, in the order they were
/// written.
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

    /// The same, with the field `name: value` after its others: how a
    /// trailer section is built.
    ///
    /// # Errors
    ///
    /// [`Invalid`]: the field would not read ([`Field::new`]).
    pub fn with(mut self, name: &str, value: impl AsRef<[u8]>) -> Result<Self, Invalid> {
        self.push(Field::new(name, value)?);
        Ok(self)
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

    /// How many fields are named `name`, in any case.
    #[must_use]
    pub fn count(&self, name: &str) -> usize {
        self.0.iter().filter(|field| field.named(name)).count()
    }

    /// Whether a field named `name` lists `element` (RFC 9110 section
    /// 5.6.1): its values cut at their commas, each element without the
    /// white space around it, matched without regard to case.
    #[must_use]
    pub fn lists(&self, name: &str, element: &str) -> bool {
        self.elements(name)
            .any(|listed| listed.eq_ignore_ascii_case(element.as_bytes()))
    }

    /// The elements of every field named `name` (RFC 9110 section 5.6.1),
    /// the empty ones passed over.
    fn elements<'fields>(&'fields self, name: &'fields str) -> impl Iterator<Item = &'fields [u8]> {
        grammar::elements(self.all(name))
    }

    /// The fields written, each `name: value` and its line's end.
    fn write(&self, out: &mut Vec<u8>) {
        for field in &self.0 {
            write_field(out, field.name_bytes(), field.value());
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

/// The field line `name: value` and its end, written after `out`.
fn write_field(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    out.reserve(name.len() + value.len() + 4);
    out.extend_from_slice(name);
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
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
        if (ended || head.len() - line > limits.line.saturating_add(1) || head.len() >= limits.head)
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

    use super::{Error, Field, Fields, Invalid, Limits, Request, Response, Unreceived, receive};

    /// Verifies: REQ-HTTP-14. Technique: partition. Oracle: specification.
    #[test]
    fn the_standard_limits_are_the_default() {
        assert_eq!(Limits::default(), Limits::STANDARD);
    }

    /// Verifies: REQ-HTTP-3, REQ-HTTP-7. Technique: partition. Oracle: specification.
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
        // Shown as its name and value, not its one allocation's bytes.
        assert_eq!(
            format!("{field:?}"),
            r#"Field { name: "Content-Type", value: "text/plain" }"#
        );
        assert_eq!(
            format!("{opaque:?}"),
            "Field { name: \"X\", value: \"\u{fffd}\" }"
        );

        let mut fields = Fields::default();
        assert!(fields.is_empty());
        fields.push(field);
        fields.push(Field::new("content-type", "second").expect("a field"));
        fields.push(Field::new("X", b"\xff").expect("a field"));
        assert_eq!(fields.len(), 3);
        assert_eq!(fields.count("Content-type"), 2);
        assert_eq!(fields.get("CONTENT-TYPE"), Some(&b"text/plain"[..]));
        assert_eq!(fields.text("x"), None);
        assert_eq!(fields.text("absent"), None);
        assert_eq!(
            fields.all("Content-Type").collect::<Vec<_>>(),
            [&b"text/plain"[..], b"second"]
        );
        assert_eq!((&fields).into_iter().count(), 3);
        assert!(Fields::default().with("Bad Name", "x").is_err());
    }

    /// Verifies: REQ-HTTP-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_listed_element_is_found_in_any_field_of_the_name_in_any_case() {
        // Partition of RFC 9110 section 5.6.1's lists: one element, several
        // in one field, several fields, empty elements, a near miss.
        let fields = Fields::default()
            .with("Connection", "keep-alive, , Upgrade")
            .and_then(|fields| fields.with("connection", "Close"))
            .expect("fields");
        assert!(fields.lists("Connection", "upgrade"));
        assert!(fields.lists("CONNECTION", "close"));
        assert!(fields.lists("Connection", "keep-alive"));
        assert!(!fields.lists("Connection", "clos"));
        assert!(!fields.lists("Upgrade", "upgrade"));
        assert_eq!(
            fields.elements("connection").collect::<Vec<_>>(),
            [&b"keep-alive"[..], b"Upgrade", b"Close"]
        );
        // A byte past ASCII hides no element beside it, and white space
        // past ASCII is none: 0.7.3's case of ureq-proto issue 78 (ext.rs,
        // `HeaderIterExt::has`), where an element that was no UTF-8 hid
        // `close`.
        let foreign = Fields::default()
            .with("Connection", b"Close, \xe9, \xc2\xa0keep-alive")
            .expect("obs-text is a field value's");
        assert!(foreign.lists("Connection", "close"));
        assert!(!foreign.lists("Connection", "keep-alive"));
    }

    /// Verifies: REQ-HTTP-31. Technique: partition. Oracle: specification.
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
            (
                Invalid::Framing {
                    name: "Content-Length",
                }
                .to_string(),
                "the field Content-Length frames the message or rules its connection, and the machine that sends it writes it",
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

    /// Verifies: REQ-HTTP-30, REQ-HTTP-1. Technique: state-transition, fault-injection.
    /// Oracle: specification.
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

    /// Verifies: REQ-HTTP-30, REQ-HTTP-2. Technique: boundary. Oracle: specification.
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
