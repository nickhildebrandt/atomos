// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A response's head: its status line, `HTTP-version SP status-code SP
//! reason-phrase` (RFC 9112 section 4), and its fields.

use std::borrow::Cow;
use std::fmt;

use crate::grammar::{self, Lines};
use crate::{Error, Field, Fields, Head, Invalid, Limits, Whole};

/// A status line of HTTP/1.1: the status and its reason phrase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusLine {
    status: u16,
    /// The phrase, borrowed where it is the status's own.
    reason: Cow<'static, [u8]>,
}

impl StatusLine {
    /// The line that answers with `status`, the reason phrase
    /// RFC 9110 section 15 gives it -- none for a status it names not.
    ///
    /// # Errors
    ///
    /// [`Invalid::Status`] for a status not from 100 to 599.
    pub fn new(status: u16) -> Result<Self, Invalid> {
        if !(100..=599).contains(&status) {
            return Err(Invalid::Status);
        }
        Ok(Self {
            status,
            reason: Cow::Borrowed(phrase(status).as_bytes()),
        })
    }

    /// The same line with `reason` for its reason phrase.
    ///
    /// # Errors
    ///
    /// [`Invalid::Reason`] for a phrase that holds a control character.
    pub fn with_reason(self, reason: impl AsRef<[u8]>) -> Result<Self, Invalid> {
        let reason = reason.as_ref();
        if !grammar::reason(reason) {
            return Err(Invalid::Reason);
        }
        Ok(Self {
            reason: Cow::Owned(reason.to_vec()),
            ..self
        })
    }

    /// The status line that begins `input`, held to `limits`; none where
    /// it has not ended yet.
    ///
    /// # Errors
    ///
    /// [`Error`]: the line is no status line, its version not 1.1, its
    /// status not from 100 to 599, its reason phrase not text, or it
    /// breaks a limit or how a line ends.
    pub fn read(input: &[u8], limits: &Limits) -> Result<Option<Whole<Self>>, Error> {
        let mut lines = Lines::new(input, limits);
        let Some(content) = lines.next()? else {
            return Ok(None);
        };
        Ok(Some(Whole {
            head: Self::of(content)?,
            length: lines.taken(),
        }))
    }

    /// The status line `content` is. A line that ends after its status,
    /// without the space before an empty reason phrase, is read too, as
    /// every client reads it.
    fn of(content: &[u8]) -> Result<Self, Error> {
        let line = grammar::status_line(content);
        // A version is its first eight bytes: another version there is
        // refused as one, more bytes after it as no status line.
        let version = line.version.get(..8).unwrap_or(line.version);
        if line.indented || !grammar::version(version)? || version.len() != line.version.len() {
            return Err(Error::StatusLine);
        }
        // One space before the status: another white space there is no
        // status line, more white space one whose status is none.
        match line.gap {
            b" " => {}
            [b' ', ..] => return Err(Error::Status),
            _ => return Err(Error::StatusLine),
        }
        let status = match line.status {
            &[a, b, c] if [a, b, c].iter().all(u8::is_ascii_digit) => {
                u16::from(a - b'0') * 100 + u16::from(b - b'0') * 10 + u16::from(c - b'0')
            }
            _ => return Err(Error::Status),
        };
        if !(100..=599).contains(&status) || line.separator.is_some_and(|byte| byte != b' ') {
            return Err(Error::Status);
        }
        let reason = line.reason;
        if !grammar::reason(reason) {
            return Err(Error::Reason);
        }
        let own = phrase(status).as_bytes();
        Ok(Self {
            status,
            reason: if reason == own {
                Cow::Borrowed(own)
            } else {
                Cow::Owned(reason.to_vec())
            },
        })
    }

    /// The status.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.status
    }

    /// The reason phrase, which a client ignores (RFC 9112 section 4).
    #[must_use]
    pub fn reason(&self) -> &[u8] {
        &self.reason
    }

    /// The line as it is sent, its end included.
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    /// The line written after `out`.
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        out.reserve(self.reason.len() + 15);
        out.extend_from_slice(grammar::VERSION);
        out.push(b' ');
        out.extend_from_slice(&digits(self.status));
        out.push(b' ');
        out.extend_from_slice(&self.reason);
        out.extend_from_slice(b"\r\n");
    }
}

impl fmt::Display for StatusLine {
    /// The line as a person reads it: its version, its status, and its
    /// reason phrase where it has one, escaped -- a byte past ASCII or a
    /// tab said, never passed on to a terminal or a log as it came.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = String::from_utf8_lossy(&self.reason);
        if reason.is_empty() {
            write!(formatter, "HTTP/1.1 {}", self.status)
        } else {
            write!(
                formatter,
                "HTTP/1.1 {} {}",
                self.status,
                reason.escape_default()
            )
        }
    }
}

/// The three digits of `status`, one from 100 to 999.
pub(crate) fn digits(status: u16) -> [u8; 3] {
    // Each digit is below ten, and so fits a byte.
    let digit = |value: u16| b'0' + u8::try_from(value % 10).unwrap_or(0);
    [digit(status / 100), digit(status / 10), digit(status)]
}

/// The reason phrase RFC 9110 section 15 or RFC 6585 gives `status`;
/// none for one they name not.
pub(crate) fn phrase(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        305 => "Use Proxy",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        417 => "Expectation Failed",
        421 => "Misdirected Request",
        422 => "Unprocessable Content",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        511 => "Network Authentication Required",
        _ => "",
    }
}

/// A response's head: its status line and its fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    line: StatusLine,
    fields: Fields,
}

impl Response {
    /// A response of `line` and no fields.
    #[must_use]
    pub fn new(line: StatusLine) -> Self {
        Self {
            line,
            fields: Fields::default(),
        }
    }

    /// The same, with the field `name: value` after its others.
    ///
    /// # Errors
    ///
    /// [`Invalid`]: the field would not read ([`Field::new`]).
    pub fn with(mut self, name: &str, value: impl AsRef<[u8]>) -> Result<Self, Invalid> {
        self.fields.push(Field::new(name, value)?);
        Ok(self)
    }

    /// Its line.
    #[must_use]
    pub fn line(&self) -> &StatusLine {
        &self.line
    }

    /// Its status.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.line.status()
    }

    /// Its fields.
    #[must_use]
    pub fn fields(&self) -> &Fields {
        &self.fields
    }
}

impl Head for Response {
    /// The response head that begins `input`, held to `limits`; none where
    /// it has not ended yet.
    ///
    /// # Errors
    ///
    /// [`Error`]: its line or a field does not read, or it breaks a limit
    /// or how a line ends.
    fn read(input: &[u8], limits: &Limits) -> Result<Option<Whole<Self>>, Error> {
        let mut lines = Lines::new(input, limits);
        let Some(content) = lines.next()? else {
            return Ok(None);
        };
        let line = StatusLine::of(content)?;
        Ok(lines.fields()?.map(|fields| Whole {
            head: Self { line, fields },
            length: lines.taken(),
        }))
    }

    fn written(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write_open(&mut out);
        out.extend_from_slice(b"\r\n");
        out
    }
}

impl Response {
    /// It as it is sent, without the empty line that ends its head: what
    /// the machine that sends it writes its own fields after.
    pub(crate) fn write_open(&self, out: &mut Vec<u8>) {
        self.line.write(out);
        self.fields.write(out);
    }

    /// Its line and fields, to be made into another response: a
    /// forwarded one.
    pub(crate) fn into_parts(self) -> (StatusLine, Fields) {
        (self.line, self.fields)
    }

    /// A response of `line` and `fields`, each held to the grammar
    /// already.
    pub(crate) fn of(line: StatusLine, fields: Fields) -> Self {
        Self { line, fields }
    }
}

#[cfg(test)]
mod tests {
    use super::{Response, StatusLine, digits, phrase};
    use crate::{Error, Head, Invalid, Limits, Whole};

    fn read(input: &[u8]) -> Result<Option<Whole<Response>>, Error> {
        Response::read(input, &Limits::STANDARD)
    }

    /// Verifies: REQ-HTTP-1, REQ-HTTP-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_response_is_read_with_its_status_line_and_fields() {
        let input = b"HTTP/1.1 404 Not Found\r\nServer: x\r\n\r\nbody";
        let Whole { head, length } = read(input).expect("it reads").expect("it is whole");
        assert_eq!(length, input.len() - 4);
        assert_eq!(head.status(), 404);
        assert_eq!(head.line().reason(), b"Not Found");
        assert_eq!(head.fields().text("server"), Some("x"));
    }

    /// Verifies: REQ-HTTP-1, REQ-HTTP-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_status_line_with_no_reason_or_no_space_before_none_reads() {
        for (input, reason) in [
            (&b"HTTP/1.1 204 \r\n\r\n"[..], &b""[..]),
            (b"HTTP/1.1 204\r\n\r\n", b""),
            (b"HTTP/1.1 200 OK \xe4\t\r\n\r\n", b"OK \xe4\t"),
        ] {
            let head = read(input).expect("it reads").expect("it is whole").head;
            assert_eq!(head.line().reason(), reason);
        }
    }

    /// Verifies: REQ-HTTP-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_response_is_waited_for_until_its_status_line_and_its_empty_line_come() {
        for input in [
            &b""[..],
            b"HTTP/1.1 200",
            b"HTTP/1.1 200 OK\r",
            b"HTTP/1.1 200 OK\r\n",
            b"HTTP/1.1 200 OK\r\nServer: x\r\n\r",
        ] {
            assert_eq!(read(input), Ok(None), "{input:?}");
        }
    }

    /// Verifies: REQ-HTTP-31. Technique: partition. Oracle: specification.
    #[test]
    fn a_status_line_is_said_with_its_reason_escaped_and_without_one_bare() {
        for (input, said) in [
            (
                &b"HTTP/1.1 403 Forbidden\r\n\r\n"[..],
                "HTTP/1.1 403 Forbidden",
            ),
            (b"HTTP/1.1 204\r\n\r\n", "HTTP/1.1 204"),
            (
                b"HTTP/1.1 200 OK \xe4\t\r\n\r\n",
                "HTTP/1.1 200 OK \\u{fffd}\\t",
            ),
        ] {
            let head = read(input).expect("it reads").expect("it is whole").head;
            assert_eq!(head.line().to_string(), said);
        }
    }

    /// Verifies: REQ-HTTP-1, REQ-HTTP-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn every_malformed_status_line_is_refused() {
        // Partition of the status line's faults; the fields are the
        // request's, read by the same lines.
        let cases: [(&[u8], Error); 17] = [
            (b"HTTP/1.1\r\n\r\n", Error::StatusLine),
            (b"HTTP/1.1  200 OK\r\n\r\n", Error::Status),
            (b"HTTP/1.1 \r\n\r\n", Error::Status),
            (b" HTTP/1.1 200 OK\r\n\r\n", Error::StatusLine),
            (b" 200 OK\r\n\r\n", Error::StatusLine),
            (b"HTTP/1.1 20\r\n\r\n", Error::Status),
            (b"HTTP/1.1 2000 OK\r\n\r\n", Error::Status),
            (b"HTTP/1.1 099 OK\r\n\r\n", Error::Status),
            (b"HTTP/1.1 600 OK\r\n\r\n", Error::Status),
            (b"HTTP/1.1 2x0 OK\r\n\r\n", Error::Status),
            (b"HTTP/1.1 200 O\x01K\r\n\r\n", Error::Reason),
            (b"HTTP/2.0 200 OK\r\n\r\n", Error::Version),
            (b"HTTP/1.0 200 OK\r\n\r\n", Error::Version),
            (b"HTTP/1.0x 200 OK\r\n\r\n", Error::Version),
            (b"HTTP/1.1x 200 OK\r\n\r\n", Error::StatusLine),
            (b"SSH-2.0-OpenSSH_9.9\r\n", Error::StatusLine),
            (
                b"HTTP/1.1 200 OK\nServer: x\n\n",
                Error::BareLineFeed { line: 1 },
            ),
        ];
        for (input, error) in cases {
            assert_eq!(
                read(input),
                Err(error),
                "{:?}",
                String::from_utf8_lossy(input)
            );
        }
        assert_eq!(read(b"HTTP/1.1 200 OK\r\nServer: x\r\n"), Ok(None));
    }

    /// Verifies: REQ-HTTP-1, REQ-HTTP-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_status_line_is_read_alone_to_its_end() {
        assert_eq!(
            StatusLine::read(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nPro",
                &Limits::STANDARD
            ),
            Ok(Some(Whole {
                head: StatusLine::new(407).expect("a status"),
                length: 44
            }))
        );
        assert_eq!(
            StatusLine::read(b"HTTP/1.1 407", &Limits::STANDARD),
            Ok(None)
        );
    }

    /// Verifies: REQ-HTTP-3. Technique: partition, boundary.
    /// Oracle: relation (the written response reads back as itself).
    #[test]
    fn a_response_is_built_only_as_it_reads_and_written_as_it_reads_back() {
        assert_eq!(StatusLine::new(99), Err(Invalid::Status));
        assert_eq!(StatusLine::new(600), Err(Invalid::Status));
        let line = StatusLine::new(299).expect("a status no phrase names");
        assert_eq!(line.written(), b"HTTP/1.1 299 \r\n");
        assert_eq!(line.clone().with_reason("A\r\n"), Err(Invalid::Reason));
        let line = line.with_reason("Fine").expect("a phrase");
        assert_eq!(line.written(), b"HTTP/1.1 299 Fine\r\n");
        let response = Response::new(StatusLine::new(503).expect("a status"))
            .with("Retry-After", "3")
            .expect("a field");
        let written = response.written();
        assert_eq!(
            written,
            b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 3\r\n\r\n"
        );
        assert_eq!(
            read(&written),
            Ok(Some(Whole {
                head: response.clone(),
                length: written.len()
            }))
        );
        assert!(response.with("Bad Name", "x").is_err());
    }

    /// Verifies: REQ-HTTP-3. Technique: boundary. Oracle: specification.
    #[test]
    fn a_status_is_written_as_its_three_digits() {
        // Boundary: the first and last status, a zero inside.
        assert_eq!(digits(100), *b"100");
        assert_eq!(digits(599), *b"599");
        assert_eq!(digits(404), *b"404");
    }

    /// Verifies: REQ-HTTP-3. Technique: exhaustive.
    /// Oracle: specification (RFC 9110's and RFC 6585's phrases).
    #[test]
    fn every_status_rfc_9110_and_rfc_6585_name_has_its_phrase_and_others_none() {
        for status in 100..=599 {
            let phrase = phrase(status);
            assert!(
                phrase
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() || byte == b' ')
            );
        }
        assert_eq!(phrase(200), "OK");
        assert_eq!(phrase(413), "Content Too Large");
        assert_eq!(phrase(418), "");
        let named = (100..=599)
            .filter(|&status| !phrase(status).is_empty())
            .count();
        assert_eq!(named, 48);
    }
}
