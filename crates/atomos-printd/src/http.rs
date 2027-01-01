// SPDX-License-Identifier: Apache-2.0

//! HTTP/1.1 as IPP rides it on the service's socket (RFC 8010 section 4,
//! RFC 9112): a request's head read, its body read as its framing says,
//! and an answer written.
//!
//! **What a caller may send is bounded before it is held.** A head is at
//! most [`LONGEST_HEAD`] bytes of at most [`MOST_FIELDS`] fields; a body
//! is framed by one `Content-Length` or by `Transfer-Encoding: chunked`
//! alone -- both at once, two lengths, or any other coding is refused, as
//! RFC 9112 section 6.1 asks of a server that would otherwise read a
//! request two ways; a chunk's size line is at most [`LONGEST_CHUNK_LINE`]
//! bytes, and a chunked body's trailer is held to the head's bounds.
//! Every refusal is a [`Refused`], which names the answer's status.
//!
//! **Keeping the connection.** HTTP/1.1 keeps a connection open unless a
//! side says `Connection: close`; libcups asks one request after another
//! on one connection, and the service answers each in turn
//! ([`Head::closes`]). A caller that sends `Expect: 100-continue` before a
//! large body is told to go on ([`Head::expects_continue`]).

use std::fmt::Write as _;
use std::io::{BufRead, Read, Write};

use atomos_http::MediaType;

/// The longest head read, request line and fields together, in bytes.
pub const LONGEST_HEAD: usize = 16 * 1024;

/// The most fields a head may hold.
pub const MOST_FIELDS: usize = 64;

/// The longest line of a chunk's size, its extensions among it, in bytes.
pub const LONGEST_CHUNK_LINE: usize = 1024;

/// What a request asks, as its head says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// Its method: `POST` for IPP, `GET` for what libcups fetches beside
    /// it.
    pub method: String,
    /// Its target: the path the request names.
    pub target: String,
    /// How its body is framed.
    pub framing: Framing,
    /// Whether the caller waits to be told to send its body.
    pub expects_continue: bool,
    /// Whether the caller closes the connection after the answer.
    pub closes: bool,
    /// Its `Content-Type`, in lower case and without parameters, where it
    /// names one.
    pub content_type: Option<String>,
}

/// How a request's body is framed (RFC 9112 section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// No body.
    Empty,
    /// A body of this many bytes.
    Length(u64),
    /// A body in chunks.
    Chunked,
}

atomos_error::error! {
    /// Why a request was refused: each names the status it is answered with.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// The request is no HTTP/1.1 request: a line that is none, a field
        /// without a name, a framing that cannot be read.
        #[error("the request is malformed: {0}")]
        Malformed(&'static str),
        /// The head is longer than [`LONGEST_HEAD`] or holds more than
        /// [`MOST_FIELDS`] fields.
        #[error("the request's head is too large")]
        HeadTooLarge,
        /// The request speaks another version of HTTP than 1.1 and 1.0.
        #[error("the request speaks another version of HTTP than 1.1")]
        Version,
        /// The body is coded in another way than chunked.
        #[error("the request's body is coded in a way the service does not read")]
        Coding,
        /// The body is longer than the service takes.
        #[error("the request's body is longer than the service takes")]
        BodyTooLarge,
    }
}

impl Refused {
    /// The status and its reason phrase the request is answered with.
    #[must_use]
    pub fn status(&self) -> (u16, &'static str) {
        match self {
            Self::Malformed(_) => (400, "Bad Request"),
            Self::HeadTooLarge => (431, "Request Header Fields Too Large"),
            Self::Version => (505, "HTTP Version Not Supported"),
            Self::Coding => (501, "Not Implemented"),
            Self::BodyTooLarge => (413, "Content Too Large"),
        }
    }
}

/// The next request's head on `reader`; none where the caller closed the
/// connection before a byte of it.
///
/// # Errors
///
/// [`Refused`] where the head is no HTTP/1.1 request's, or is past its
/// bounds; an input error as [`Refused::Malformed`], since what was read
/// cannot be answered.
pub fn read_head(reader: &mut impl BufRead) -> Result<Option<Head>, Refused> {
    let mut read = 0;
    let Some(request_line) = line(reader, &mut read, LONGEST_HEAD)? else {
        return Ok(None);
    };
    let mut words = request_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err(Refused::Malformed(
            "the request line is no method, target and version",
        ));
    };
    if method.is_empty() || !method.bytes().all(|byte| byte.is_ascii_uppercase()) {
        return Err(Refused::Malformed("the method is no method"));
    }
    if !target.starts_with('/') || !target.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(Refused::Malformed("the target is no path"));
    }
    let older = match version {
        "HTTP/1.1" => false,
        "HTTP/1.0" => true,
        _ => return Err(Refused::Version),
    };
    let fields = fields(reader, &mut read)?;
    let mut length: Option<u64> = None;
    let mut chunked = false;
    let mut head = Head {
        method: method.to_owned(),
        target: target.to_owned(),
        framing: Framing::Empty,
        expects_continue: false,
        closes: older,
        content_type: None,
    };
    for (name, value) in fields {
        match name.as_str() {
            "content-length" => {
                if length.is_some()
                    || value.is_empty()
                    || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(Refused::Malformed("the length is no single number"));
                }
                length = Some(value.parse().map_err(|_| Refused::BodyTooLarge)?);
            }
            "transfer-encoding" => {
                if chunked || !value.eq_ignore_ascii_case("chunked") {
                    return Err(Refused::Coding);
                }
                chunked = true;
            }
            "expect" => head.expects_continue = value.eq_ignore_ascii_case("100-continue"),
            "connection" => {
                for option in value.split(',').map(str::trim) {
                    if option.eq_ignore_ascii_case("close") {
                        head.closes = true;
                    } else if option.eq_ignore_ascii_case("keep-alive") {
                        head.closes = false;
                    }
                }
            }
            "content-type" => {
                // Read by the one reader of a media type; one it does not
                // read names no type the service serves.
                head.content_type = MediaType::read(&value).ok().map(|media| {
                    format!("{}/{}", media.top_level(), media.subtype()).to_ascii_lowercase()
                });
            }
            _ => {}
        }
    }
    head.framing = match (length, chunked) {
        (Some(_), true) => {
            return Err(Refused::Malformed(
                "the body is framed both by a length and in chunks",
            ));
        }
        (Some(0) | None, false) => Framing::Empty,
        (Some(length), false) => Framing::Length(length),
        (None, true) => Framing::Chunked,
    };
    Ok(Some(head))
}

/// The fields of a head, each name in lower case and each value trimmed,
/// up to the empty line that ends them.
fn fields(reader: &mut impl BufRead, read: &mut usize) -> Result<Vec<(String, String)>, Refused> {
    let mut fields = Vec::new();
    loop {
        let Some(field) = line(reader, read, LONGEST_HEAD)? else {
            return Err(Refused::Malformed("the head ends before its empty line"));
        };
        if field.is_empty() {
            return Ok(fields);
        }
        if fields.len() == MOST_FIELDS {
            return Err(Refused::HeadTooLarge);
        }
        let Some((name, value)) = field.split_once(':') else {
            return Err(Refused::Malformed("a field is no name and value"));
        };
        if name.is_empty() || !name.bytes().all(is_token) {
            return Err(Refused::Malformed("a field's name is no token"));
        }
        fields.push((name.to_ascii_lowercase(), value.trim().to_owned()));
    }
}

/// Whether `byte` is one of a token's (RFC 9110 section 5.6.2).
fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// The next line on `reader`, without its CRLF, where `read` bytes were
/// read before it and `longest` may be read in all; none at the input's
/// end before a byte of it.
fn line(
    reader: &mut impl BufRead,
    read: &mut usize,
    longest: usize,
) -> Result<Option<String>, Refused> {
    let mut bytes = Vec::new();
    let left = longest.saturating_sub(*read);
    let taken = reader
        .take(u64::try_from(left).unwrap_or(u64::MAX).saturating_add(1))
        .read_until(b'\n', &mut bytes)
        .map_err(|_| Refused::Malformed("the request could not be read"))?;
    *read += taken;
    if taken == 0 {
        return Ok(None);
    }
    if *read > longest {
        return Err(Refused::HeadTooLarge);
    }
    let Some(bytes) = bytes.strip_suffix(b"\r\n") else {
        return Err(Refused::Malformed("a line ends without CRLF"));
    };
    if bytes
        .iter()
        .any(|byte| byte.is_ascii_control() && *byte != b'\t')
    {
        return Err(Refused::Malformed("a line holds a control character"));
    }
    String::from_utf8(bytes.to_vec())
        .map(Some)
        .map_err(|_| Refused::Malformed("a line is no UTF-8"))
}

/// A request's body, read as its [`Framing`] says, held to `longest`
/// bytes.
#[derive(Debug)]
pub struct Body<'a, R> {
    reader: &'a mut R,
    framing: Framing,
    /// Bytes left of the length, or of the chunk being read.
    left: u64,
    /// Bytes of the body read so far.
    read: u64,
    longest: u64,
    /// Whether the last chunk and its trailer were read.
    ended: bool,
    /// Whether a read of it failed: no read after it can succeed, its
    /// framing lost.
    broken: bool,
}

impl<'a, R: BufRead> Body<'a, R> {
    /// The body `framing` frames on `reader`, at most `longest` bytes of
    /// it.
    pub fn new(reader: &'a mut R, framing: Framing, longest: u64) -> Self {
        let (left, ended) = match framing {
            Framing::Empty => (0, true),
            Framing::Length(length) => (length, false),
            Framing::Chunked => (0, false),
        };
        Self {
            reader,
            framing,
            left,
            read: 0,
            longest,
            ended,
            broken: false,
        }
    }

    /// The reader beneath the body, to bound its reads anew.
    pub fn get_mut(&mut self) -> &mut R {
        self.reader
    }

    /// Whether the body was read to its end.
    #[must_use]
    pub fn is_ended(&self) -> bool {
        self.ended
    }

    /// The rest of the body read and dropped, so that the connection's
    /// next request can be read -- within the same bound.
    ///
    /// # Errors
    ///
    /// The input's error, or the bound's.
    pub fn drain(&mut self) -> Result<(), std::io::Error> {
        std::io::copy(self, &mut std::io::sink()).map(|_| ())
    }

    /// The size of the next chunk; the trailer read where it is the last.
    fn next_chunk(&mut self) -> Result<u64, std::io::Error> {
        let mut read = 0;
        let size_line = line(self.reader, &mut read, LONGEST_CHUNK_LINE)
            .map_err(invalid)?
            .ok_or_else(|| invalid(Refused::Malformed("the body ends inside its chunks")))?;
        let digits = size_line.split(';').next().unwrap_or_default().trim();
        // Hexadecimal digits alone, which `from_str_radix` holds to but for
        // a sign it lets through, and 15 at most: the size fits.
        let size = u64::from_str_radix(digits, 16)
            .ok()
            .filter(|_| digits.len() <= 15 && digits.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| invalid(Refused::Malformed("a chunk's size is no number")))?;
        if size == 0 {
            // The trailer: fields up to an empty line, held to a head's
            // bounds and dropped.
            let mut read = 0;
            fields(self.reader, &mut read).map_err(invalid)?;
            self.ended = true;
        }
        Ok(size)
    }

    /// The CRLF that ends a chunk's data.
    fn chunk_end(&mut self) -> Result<(), std::io::Error> {
        let mut end = [0; 2];
        self.reader.read_exact(&mut end)?;
        if end == *b"\r\n" {
            Ok(())
        } else {
            Err(invalid(Refused::Malformed(
                "a chunk's data does not end in CRLF",
            )))
        }
    }
}

impl<R: BufRead> Read for Body<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
        if self.broken {
            return Err(invalid(Refused::Malformed(
                "the body broke off before, and is read no further",
            )));
        }
        let read = self.filled(buffer);
        self.broken = read.is_err();
        read
    }
}

impl<R: BufRead> Body<'_, R> {
    /// `buffer` filled from the body, as its framing says.
    fn filled(&mut self, buffer: &mut [u8]) -> Result<usize, std::io::Error> {
        if self.ended || buffer.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            // Only a chunked body comes here unended with nothing left.
            if self.read > 0 {
                self.chunk_end()?;
            }
            self.left = self.next_chunk()?;
            if self.ended {
                return Ok(0);
            }
        }
        let wanted = usize::try_from(self.left).map_or(buffer.len(), |left| left.min(buffer.len()));
        let count = self.reader.read(&mut buffer[..wanted])?;
        if count == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        let count_wide = u64::try_from(count).unwrap_or(u64::MAX);
        self.left -= count_wide;
        self.read = self.read.saturating_add(count_wide);
        if self.read > self.longest {
            return Err(invalid(Refused::BodyTooLarge));
        }
        if self.left == 0 && self.framing != Framing::Chunked {
            self.ended = true;
        }
        Ok(count)
    }
}

/// `refused` as an input error, which the body's reader hands up.
fn invalid(refused: Refused) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, refused)
}

/// The refusal an error of a [`Body`] carries, where it carries one.
#[must_use]
pub fn refusal(error: &std::io::Error) -> Option<&Refused> {
    error.get_ref()?.downcast_ref::<Refused>()
}

/// An answer written to `writer`: its status and reason, its body of
/// `content_type` where there is one, and whether the connection closes
/// after it.
///
/// # Errors
///
/// The output's error.
pub fn answer(
    writer: &mut impl Write,
    (status, reason): (u16, &str),
    body: Option<(&str, &[u8])>,
    closes: bool,
) -> Result<(), std::io::Error> {
    let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
    match body {
        Some((kind, bytes)) => {
            let _ = write!(
                head,
                "Content-Type: {kind}\r\nContent-Length: {}\r\n",
                bytes.len()
            );
        }
        None => head.push_str("Content-Length: 0\r\n"),
    }
    if closes {
        head.push_str("Connection: close\r\n");
    }
    head.push_str("\r\n");
    writer.write_all(head.as_bytes())?;
    if let Some((_, bytes)) = body {
        writer.write_all(bytes)?;
    }
    writer.flush()
}

/// The interim answer that tells a caller waiting on `Expect:
/// 100-continue` to send its body.
///
/// # Errors
///
/// The output's error.
pub fn go_on(writer: &mut impl Write) -> Result<(), std::io::Error> {
    writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use proptest::prelude::*;

    use super::{
        Body, Framing, Head, LONGEST_CHUNK_LINE, LONGEST_HEAD, MOST_FIELDS, Refused, answer, go_on,
        read_head, refusal,
    };

    /// The head `text` holds, read.
    fn head(text: &str) -> Result<Option<Head>, Refused> {
        read_head(&mut text.as_bytes())
    }

    /// The body of `framing` on `bytes`, read whole within `longest`.
    fn body(bytes: &[u8], framing: Framing, longest: u64) -> Result<Vec<u8>, std::io::Error> {
        let mut reader = bytes;
        let mut body = Body::new(&mut reader, framing, longest);
        let mut read = Vec::new();
        body.read_to_end(&mut read)?;
        assert!(body.is_ended());
        Ok(read)
    }

    /// Verifies: RFC 9112 section 3 and 6 (a request's head as libcups
    /// writes one). Technique: equivalence partitioning of the framing.
    /// Oracle: the fields RFC 9112 names.
    #[test]
    fn a_head_as_libcups_writes_one_is_read_with_its_framing() {
        let read = head(
            "POST /printers/office HTTP/1.1\r\nHost: localhost:631\r\n\
             Content-Type: application/ipp; charset=binary\r\nTransfer-Encoding: chunked\r\n\
             Expect: 100-continue\r\n\r\n",
        )
        .expect("read")
        .expect("a head");
        assert_eq!(
            read,
            Head {
                method: "POST".to_owned(),
                target: "/printers/office".to_owned(),
                framing: Framing::Chunked,
                expects_continue: true,
                closes: false,
                content_type: Some("application/ipp".to_owned()),
            }
        );
        let read = head("GET / HTTP/1.0\r\nContent-Length: 0\r\n\r\n")
            .expect("read")
            .expect("a head");
        assert_eq!(read.framing, Framing::Empty);
        assert!(read.closes, "HTTP/1.0 closes unless asked");
        let read = head("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n")
            .expect("read")
            .expect("a head");
        assert!(!read.closes);
        let read = head("POST / HTTP/1.1\r\nConnection: close\r\nContent-Length: 12\r\n\r\n")
            .expect("read")
            .expect("a head");
        assert_eq!(read.framing, Framing::Length(12));
        assert!(read.closes);
        assert_eq!(head(""), Ok(None));
        for (said, kind) in [
            ("Application/IPP ;charset=\"a;b\"", Some("application/ipp")),
            ("application/ipp x", None),
            ("application/ipp, text/html", None),
        ] {
            let read = head(&format!(
                "POST / HTTP/1.1\r\nContent-Type: {said}\r\nContent-Length: 0\r\n\r\n"
            ))
            .expect("read")
            .expect("a head");
            assert_eq!(read.content_type.as_deref(), kind, "{said}");
        }
    }

    /// Verifies: RFC 9112 section 6.1 (a body framed two ways, or in a way
    /// not read, is refused) and the head's bounds. Technique: boundary
    /// value analysis and error guessing. Oracle: the refusal and its
    /// status, RFC 9110's.
    #[test]
    fn a_head_past_its_bounds_or_framed_two_ways_is_refused_with_its_status() {
        let refused = |text: &str| head(text).expect_err("refused");
        assert_eq!(
            refused("POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n"),
            Refused::Malformed("the body is framed both by a length and in chunks")
        );
        assert_eq!(
            refused("POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\n"),
            Refused::Malformed("the length is no single number")
        );
        assert_eq!(
            refused("POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n"),
            Refused::Malformed("the length is no single number")
        );
        assert_eq!(
            refused("POST / HTTP/1.1\r\nContent-Length: 99999999999999999999999\r\n\r\n"),
            Refused::BodyTooLarge
        );
        assert_eq!(
            refused("POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"),
            Refused::Coding
        );
        assert_eq!(
            refused(
                "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"
            ),
            Refused::Coding
        );
        assert_eq!(refused("POST / HTTP/2\r\n\r\n"), Refused::Version);
        assert_eq!(
            refused("POST /\r\n\r\n"),
            Refused::Malformed("the request line is no method, target and version")
        );
        assert_eq!(
            refused("post / HTTP/1.1\r\n\r\n"),
            Refused::Malformed("the method is no method")
        );
        assert_eq!(
            refused("POST printers HTTP/1.1\r\n\r\n"),
            Refused::Malformed("the target is no path")
        );
        assert_eq!(
            refused("POST / HTTP/1.1\r\nHost localhost\r\n\r\n"),
            Refused::Malformed("a field is no name and value")
        );
        assert_eq!(
            refused("POST / HTTP/1.1\r\nHo st: localhost\r\n\r\n"),
            Refused::Malformed("a field's name is no token")
        );
        assert_eq!(
            refused("POST / HTTP/1.1\nHost: localhost\r\n\r\n"),
            Refused::Malformed("a line ends without CRLF")
        );
        assert_eq!(
            refused("POST / HTTP/1.1\r\nHost: local\u{1}host\r\n\r\n"),
            Refused::Malformed("a line holds a control character")
        );
        assert_eq!(
            read_head(&mut &b"POST / HTTP/1.1\r\nHost: \xff\r\n\r\n"[..]),
            Err(Refused::Malformed("a line is no UTF-8"))
        );
        assert_eq!(
            refused("POST / HTTP/1.1\r\nHost: localhost\r\n"),
            Refused::Malformed("the head ends before its empty line")
        );
        // At the bound a head is read; past it, refused.
        let line = "X: y\r\n";
        let most = format!("GET / HTTP/1.1\r\n{}\r\n", line.repeat(MOST_FIELDS));
        assert!(head(&most).is_ok());
        let more = format!("GET / HTTP/1.1\r\n{}\r\n", line.repeat(MOST_FIELDS + 1));
        assert_eq!(head(&more), Err(Refused::HeadTooLarge));
        let start = "GET / HTTP/1.1\r\nX: ";
        let filled = format!(
            "{start}{}\r\n\r\n",
            "y".repeat(LONGEST_HEAD - start.len() - 4)
        );
        assert_eq!(filled.len(), LONGEST_HEAD);
        assert!(head(&filled).is_ok());
        let over = format!(
            "{start}{}\r\n\r\n",
            "y".repeat(LONGEST_HEAD - start.len() - 3)
        );
        assert_eq!(head(&over), Err(Refused::HeadTooLarge));
        for (refusal, status) in [
            (Refused::Malformed("x"), 400),
            (Refused::HeadTooLarge, 431),
            (Refused::Version, 505),
            (Refused::Coding, 501),
            (Refused::BodyTooLarge, 413),
        ] {
            assert_eq!(refusal.status().0, status);
        }
    }

    /// Verifies: RFC 9112 section 7.1 (a chunked body, its extensions and
    /// trailer) and the body's bound. Technique: equivalence partitioning
    /// and boundary value analysis. Oracle: the bytes the chunks carry.
    #[test]
    fn a_body_is_read_as_its_framing_says_within_its_bound() {
        assert_eq!(
            body(b"hello world", Framing::Length(5), 64).expect("read"),
            b"hello"
        );
        assert_eq!(body(b"", Framing::Empty, 64).expect("read"), b"");
        let chunked = b"5;name=value\r\nhello\r\n6\r\n world\r\n0\r\nTrailer: yes\r\n\r\nnext";
        assert_eq!(
            body(chunked, Framing::Chunked, 64).expect("read"),
            b"hello world"
        );
        assert_eq!(body(b"0\r\n\r\n", Framing::Chunked, 64).expect("read"), b"");
        // At the bound it is read; past it, refused.
        assert_eq!(body(b"abcd", Framing::Length(4), 4).expect("read"), b"abcd");
        let error = body(b"abcde", Framing::Length(5), 4).expect_err("refused");
        assert_eq!(refusal(&error), Some(&Refused::BodyTooLarge));
        let error = body(b"5\r\nhello\r\n0\r\n\r\n", Framing::Chunked, 4).expect_err("refused");
        assert_eq!(refusal(&error), Some(&Refused::BodyTooLarge));
        for (bytes, why) in [
            (
                &b"x\r\nhello\r\n0\r\n\r\n"[..],
                "a chunk's size is no number",
            ),
            (b"\r\n", "a chunk's size is no number"),
            (b"1000000000000000\r\n", "a chunk's size is no number"),
            (b"+5\r\nhello\r\n0\r\n\r\n", "a chunk's size is no number"),
            (
                b"5\r\nhelloXX0\r\n\r\n",
                "a chunk's data does not end in CRLF",
            ),
            (b"", "the body ends inside its chunks"),
        ] {
            let error = body(bytes, Framing::Chunked, 64).expect_err("refused");
            assert_eq!(refusal(&error), Some(&Refused::Malformed(why)), "{bytes:?}");
        }
        let long = format!("5;{}\r\nhello\r\n0\r\n\r\n", "x".repeat(LONGEST_CHUNK_LINE));
        let error = body(long.as_bytes(), Framing::Chunked, 64).expect_err("refused");
        assert_eq!(refusal(&error), Some(&Refused::HeadTooLarge));
        // A body cut short is an error, and none the service refuses.
        let error = body(b"abc", Framing::Length(5), 64).expect_err("cut");
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        assert_eq!(refusal(&error), None);
        // A body that broke off is read no further: draining it ends at
        // once, its framing lost, and the connection with it.
        let mut reader = &b"zz\r\n5\r\nhello\r\n0\r\n\r\n"[..];
        let mut broken = Body::new(&mut reader, Framing::Chunked, 64);
        let error = broken.read(&mut [0; 8]).expect_err("broken");
        assert_eq!(
            refusal(&error),
            Some(&Refused::Malformed("a chunk's size is no number"))
        );
        let error = broken.drain().expect_err("still broken");
        assert_eq!(
            refusal(&error),
            Some(&Refused::Malformed(
                "the body broke off before, and is read no further"
            ))
        );
        assert_eq!(reader, b"5\r\nhello\r\n0\r\n\r\n");
        // What is left of a body is drained within its bound.
        let mut reader = &b"5\r\nhello\r\n0\r\n\r\nGET"[..];
        let mut drained = Body::new(&mut reader, Framing::Chunked, 64);
        drained.drain().expect("drained");
        assert_eq!(reader, b"GET");
        let mut nothing = [0_u8; 0];
        let mut reader = &b"abc"[..];
        assert_eq!(
            Body::new(&mut reader, Framing::Length(3), 64)
                .read(&mut nothing)
                .expect("read"),
            0
        );
    }

    /// Verifies: RFC 9112 section 4 (an answer's status line, its framing
    /// by length, and the connection's end said). Technique: specification
    /// based. Oracle: the bytes RFC 9112 writes.
    #[test]
    fn an_answer_is_written_with_its_length_and_its_end_said() {
        let mut written = Vec::new();
        answer(
            &mut written,
            (200, "OK"),
            Some(("application/ipp", b"abc")),
            false,
        )
        .expect("written");
        assert_eq!(
            written,
            b"HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: 3\r\n\r\nabc"
        );
        let mut written = Vec::new();
        answer(&mut written, (404, "Not Found"), None, true).expect("written");
        assert_eq!(
            written,
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let mut written = Vec::new();
        go_on(&mut written).expect("written");
        assert_eq!(written, b"HTTP/1.1 100 Continue\r\n\r\n");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: §7 (a reader of what a caller sends never panics, a
        /// head it reads names a path, and a body is never read past its
        /// bound). Technique: property, any bytes. Oracle: those
        /// invariants.
        #[test]
        fn any_bytes_are_read_or_refused_within_the_bounds(
            bytes in proptest::collection::vec(any::<u8>(), 0..512),
            chunked in any::<bool>(),
        ) {
            let mut reader = &bytes[..];
            if let Ok(Some(head)) = read_head(&mut reader) {
                prop_assert!(head.target.starts_with('/'));
            }
            let framing = if chunked { Framing::Chunked } else { Framing::Length(64) };
            let mut reader = &bytes[..];
            let mut read = Vec::new();
            let _ = Body::new(&mut reader, framing, 32).read_to_end(&mut read);
            prop_assert!(read.len() <= 32);
        }

        /// Verifies: RFC 9112 section 7.1 (a body in chunks reads back as
        /// what was chunked). Technique: property, round trip. Oracle: the
        /// bytes chunked.
        #[test]
        fn a_body_written_in_chunks_reads_back_as_itself(
            pieces in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..40), 0..8),
        ) {
            let mut chunked = Vec::new();
            for piece in &pieces {
                chunked.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
                chunked.extend_from_slice(piece);
                chunked.extend_from_slice(b"\r\n");
            }
            chunked.extend_from_slice(b"0\r\n\r\n");
            let read = body(&chunked, Framing::Chunked, 1024).expect("read");
            prop_assert_eq!(read, pieces.concat());
        }
    }

    /// A reader whose every read fails, as a connection reset does.
    struct Reset;

    impl std::io::Read for Reset {
        fn read(&mut self, _: &mut [u8]) -> Result<usize, std::io::Error> {
            Err(std::io::ErrorKind::ConnectionReset.into())
        }
    }

    /// Verifies: RFC 9112 section 9.6 (a connection's options read: close,
    /// keep-alive, others passed over) and §6 (a head that cannot be read
    /// refused). Technique: equivalence partitioning. Oracle: the RFC's
    /// options, and the refusal.
    #[test]
    fn a_connection_s_other_options_are_passed_over_and_an_unread_head_refused() {
        let upgraded = head("POST / HTTP/1.1\r\nConnection: Upgrade, close\r\n\r\n")
            .expect("read")
            .expect("a head");
        assert!(upgraded.closes);
        let kept = head("POST / HTTP/1.1\r\nConnection: Upgrade\r\n\r\n")
            .expect("read")
            .expect("a head");
        assert!(!kept.closes);
        assert_eq!(
            read_head(&mut std::io::BufReader::new(Reset)).map(|head| head.is_some()),
            Err(Refused::Malformed("the request could not be read"))
        );
    }
}
