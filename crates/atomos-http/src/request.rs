// SPDX-License-Identifier: Apache-2.0

//! A request's head: its request line, `method SP request-target SP
//! HTTP-version` (RFC 9112 section 3), its fields, and how its body is
//! framed (section 6.3).

use crate::grammar::{self, Lines};
use crate::{Error, Field, Fields, Head, Invalid, Limits, Version, Whole};

/// A request line: the method, the target and the version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestLine {
    method: String,
    target: String,
    version: Version,
}

impl RequestLine {
    /// The line that asks `target` by `method` in `version`.
    ///
    /// # Errors
    ///
    /// [`Invalid::Method`] for a method that is no token,
    /// [`Invalid::Target`] for a target that is not visible ASCII.
    pub fn new(method: &str, target: &str, version: Version) -> Result<Self, Invalid> {
        if !grammar::token(method.as_bytes()) {
            return Err(Invalid::Method);
        }
        if !grammar::target(target.as_bytes()) {
            return Err(Invalid::Target);
        }
        Ok(Self {
            method: method.to_owned(),
            target: target.to_owned(),
            version,
        })
    }

    /// The request line `input` begins with, held to `limits`; none where
    /// it has not ended yet. The line is the input's first: what forwards
    /// a request rewrites the line it begins with, and nothing before it.
    ///
    /// # Errors
    ///
    /// [`Error`]: the line is no request line, its method no token, its
    /// target not visible ASCII, its version neither 1.0 nor 1.1, or it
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

    /// The request line `lines` begin with, one empty line before it
    /// passed over: a server SHOULD pass over at least one (RFC 9112
    /// section 2.2), and passes over that one alone. A second is no
    /// request line: a peer that sends empty lines without end would have
    /// every line read again at each one that comes, its head's limit the
    /// only bound.
    fn first(lines: &mut Lines<'_>) -> Result<Option<Self>, Error> {
        for _ in 0..2 {
            let Some(content) = lines.next()? else {
                return Ok(None);
            };
            if !content.is_empty() {
                return Self::of(content).map(Some);
            }
        }
        Err(Error::RequestLine)
    }

    /// The request line `content` is.
    fn of(content: &[u8]) -> Result<Self, Error> {
        let mut words = content.split(|&byte| byte == b' ');
        let (Some(method), Some(target), Some(version), None) =
            (words.next(), words.next(), words.next(), words.next())
        else {
            return Err(Error::RequestLine);
        };
        let version = Version::read(version)?.ok_or(Error::RequestLine)?;
        if !grammar::token(method) {
            return Err(Error::Method);
        }
        if !grammar::target(target) {
            return Err(Error::Target);
        }
        // Both are ASCII now, and so text.
        Ok(Self {
            method: String::from_utf8_lossy(method).into_owned(),
            target: String::from_utf8_lossy(target).into_owned(),
            version,
        })
    }

    /// The method.
    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    /// The target.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The version.
    #[must_use]
    pub fn version(&self) -> Version {
        self.version
    }

    /// The same line with `target` for its target.
    ///
    /// # Errors
    ///
    /// [`Invalid::Target`] for a target that is not visible ASCII.
    pub fn targeting(self, target: &str) -> Result<Self, Invalid> {
        Self::new(&self.method, target, self.version)
    }

    /// The line as it is sent, its end included.
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    /// The line written after `out`.
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.method.as_bytes());
        out.push(b' ');
        out.extend_from_slice(self.target.as_bytes());
        out.push(b' ');
        out.extend_from_slice(self.version.word().as_bytes());
        out.extend_from_slice(b"\r\n");
    }
}

/// A request's head: its line and its fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    line: RequestLine,
    fields: Fields,
}

/// How a request's body is framed (RFC 9112 section 6.3): what a server
/// reads of the connection after the head before the next request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    /// No body: neither `Content-Length` nor `Transfer-Encoding`.
    Empty,
    /// `Content-Length`'s bytes.
    Length(u64),
    /// Chunks, to the last (`Transfer-Encoding: chunked`).
    Chunked,
}

/// Why a request's body has no framing a server may read it by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unframed {
    /// Both `Transfer-Encoding` and `Content-Length`: a request that could
    /// be smuggled (RFC 9112 section 6.3, rule 3).
    #[error("the request names both Transfer-Encoding and Content-Length (RFC 9112 section 6.3)")]
    Both,
    /// A `Transfer-Encoding` that does not end in `chunked`, or one in a
    /// request of HTTP/1.0.
    #[error(
        "the request's Transfer-Encoding does not end in chunked, or is sent in HTTP/1.0 (RFC 9112 section 6.1)"
    )]
    Coding,
    /// A `Content-Length` that is no number of digits, or two that differ.
    #[error(
        "the request's Content-Length is no number, or its values differ (RFC 9110 section 8.6)"
    )]
    Length,
}

impl Request {
    /// A request of `line` and no fields.
    #[must_use]
    pub fn new(line: RequestLine) -> Self {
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
    pub fn line(&self) -> &RequestLine {
        &self.line
    }

    /// Its method.
    #[must_use]
    pub fn method(&self) -> &str {
        self.line.method()
    }

    /// Its target.
    #[must_use]
    pub fn target(&self) -> &str {
        self.line.target()
    }

    /// Its version.
    #[must_use]
    pub fn version(&self) -> Version {
        self.line.version()
    }

    /// Its fields.
    #[must_use]
    pub fn fields(&self) -> &Fields {
        &self.fields
    }

    /// How its body is framed (RFC 9112 section 6.3): chunked where its
    /// `Transfer-Encoding` ends in `chunked`, `Content-Length`'s bytes,
    /// or none.
    ///
    /// # Errors
    ///
    /// [`Unframed`]: both are named, the coding does not end in `chunked`
    /// or is sent in HTTP/1.0, or the length is no number or differs from
    /// another the request names.
    pub fn body(&self) -> Result<Body, Unframed> {
        // Each field's list, its empty elements passed over (RFC 9110
        // section 5.6.1.2); none where the field is not named at all, so
        // that a field named with nothing in it frames nothing.
        let listed = |name: &'static str| {
            self.fields.get(name)?;
            Some(
                self.fields
                    .all(name)
                    .flat_map(|value| value.split(|&byte| byte == b','))
                    .map(<[u8]>::trim_ascii)
                    .filter(|element| !element.is_empty())
                    .collect::<Vec<_>>(),
            )
        };
        match (listed("Transfer-Encoding"), listed("Content-Length")) {
            (Some(_), Some(_)) => Err(Unframed::Both),
            (Some(codings), None) => {
                if codings
                    .last()
                    .is_some_and(|last| last.eq_ignore_ascii_case(b"chunked"))
                    && self.version() == Version::Http11
                {
                    Ok(Body::Chunked)
                } else {
                    Err(Unframed::Coding)
                }
            }
            (None, Some(lengths)) => {
                let first = lengths.first().ok_or(Unframed::Length)?;
                if lengths.iter().any(|length| length != first) {
                    return Err(Unframed::Length);
                }
                decimal(first).map(Body::Length).ok_or(Unframed::Length)
            }
            (None, None) => Ok(Body::Empty),
        }
    }
}

/// The number `digits` writes in decimal digits alone, where it fits.
fn decimal(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

impl Head for Request {
    /// The request head that begins `input`, held to `limits`; none where
    /// it has not ended yet.
    ///
    /// # Errors
    ///
    /// [`Error`]: its line or a field does not read, or it breaks a limit
    /// or how a line ends.
    fn read(input: &[u8], limits: &Limits) -> Result<Option<Whole<Self>>, Error> {
        let mut lines = Lines::new(input, limits);
        let Some(line) = RequestLine::first(&mut lines)? else {
            return Ok(None);
        };
        Ok(lines.fields()?.map(|fields| Whole {
            head: Self { line, fields },
            length: lines.taken(),
        }))
    }

    fn written(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.line.write(&mut out);
        self.fields.write(&mut out);
        out.extend_from_slice(b"\r\n");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{Body, Request, RequestLine, Unframed, decimal};
    use crate::{Error, Head, Invalid, Limits, Version, Whole};

    fn read(input: &[u8]) -> Result<Option<Whole<Request>>, Error> {
        Request::read(input, &Limits::STANDARD)
    }

    fn head(input: &[u8]) -> Request {
        read(input).expect("it reads").expect("it is whole").head
    }

    #[test]
    fn a_request_is_read_with_its_line_and_fields_and_the_bytes_it_took() {
        let input = b"GET /a?b=1 HTTP/1.1\r\nHost: x.test\r\nAccept:\t*/*  \r\nEmpty:\r\n\r\nBODY";
        let Whole { head, length } = read(input).expect("it reads").expect("it is whole");
        assert_eq!(length, input.len() - 4);
        assert_eq!(head.method(), "GET");
        assert_eq!(head.target(), "/a?b=1");
        assert_eq!(head.version(), Version::Http11);
        assert_eq!(head.line().method(), "GET");
        assert_eq!(head.fields().text("host"), Some("x.test"));
        assert_eq!(head.fields().get("Accept"), Some(&b"*/*"[..]));
        assert_eq!(head.fields().get("Empty"), Some(&b""[..]));
        assert_eq!(head.fields().len(), 3);
    }

    #[test]
    fn one_empty_line_before_a_request_is_passed_over_and_counted_and_a_second_refused() {
        let Whole { head, length } = read(b"\r\nHEAD / HTTP/1.0\r\n\r\n")
            .expect("it reads")
            .expect("it is whole");
        assert_eq!(head.method(), "HEAD");
        assert_eq!(head.version(), Version::Http10);
        assert_eq!(length, 21);
        // Boundary: the one passed over is waited on, a second refused
        // as it ends.
        assert_eq!(read(b"\r\n"), Ok(None));
        assert_eq!(read(b"\r\n\r"), Ok(None));
        assert_eq!(read(b"\r\n\r\n"), Err(Error::RequestLine));
        assert_eq!(
            read(b"\r\n\r\nHEAD / HTTP/1.0\r\n\r\n"),
            Err(Error::RequestLine)
        );
    }

    #[test]
    fn every_malformed_request_is_refused_at_its_line() {
        // Partition of the request line's and a field line's faults, each
        // named by the error RFC 9112's rule gives.
        let cases: [(&[u8], Error); 16] = [
            (b"GET / HTTP/1.1\n\n", Error::BareLineFeed { line: 1 }),
            (
                b"GET / HTTP/1.1\r\nA: 1\n\r\n",
                Error::BareLineFeed { line: 2 },
            ),
            (
                b"GET /\r HTTP/1.1\r\n\r\n",
                Error::BareCarriageReturn { line: 1 },
            ),
            (
                b"GET / HTTP/1.1\r\nA: 1\r\n  2\r\n\r\n",
                Error::Folded { line: 3 },
            ),
            (
                b"GET / HTTP/1.1\r\n Host: x\r\n\r\n",
                Error::Folded { line: 2 },
            ),
            (
                b"GET / HTTP/1.1\r\nHost : x\r\n\r\n",
                Error::FieldName { line: 2 },
            ),
            (
                b"GET / HTTP/1.1\r\n: x\r\n\r\n",
                Error::FieldName { line: 2 },
            ),
            (
                b"GET / HTTP/1.1\r\nHost\r\n\r\n",
                Error::FieldLine { line: 2 },
            ),
            (
                b"GET / HTTP/1.1\r\nA: b\x00c\r\n\r\n",
                Error::FieldValue { line: 2 },
            ),
            (b"GET  / HTTP/1.1\r\n\r\n", Error::RequestLine),
            (b"GET / HTTP/1.1 x\r\n\r\n", Error::RequestLine),
            (b"GET /\r\n\r\n", Error::RequestLine),
            (b"GET / http/1.1\r\n\r\n", Error::RequestLine),
            (b"G(T / HTTP/1.1\r\n\r\n", Error::Method),
            (b"GET /\x7f HTTP/1.1\r\n\r\n", Error::Target),
            (b"GET / HTTP/2.0\r\n\r\n", Error::Version),
        ];
        for (input, error) in cases {
            assert_eq!(
                read(input),
                Err(error),
                "{:?}",
                String::from_utf8_lossy(input)
            );
        }
    }

    #[test]
    fn a_head_read_at_its_line_limit_is_written_past_it_and_reads_within_its_length() {
        // Boundary: a field line of exactly the limit, its colon bare; the
        // writer puts a space after the colon, one byte past the limit.
        let limits = Limits {
            line: 16,
            ..Limits::STANDARD
        };
        let input = format!("GET / HTTP/1.1\r\nX:{}\r\n\r\n", "v".repeat(14));
        let whole = Request::read(input.as_bytes(), &limits)
            .expect("it reads")
            .expect("it is whole");
        let written = whole.head.written();
        assert_eq!(
            Request::read(&written, &limits),
            Err(Error::Long { line: 2, most: 16 })
        );
        let holding = Limits {
            line: written.len(),
            head: written.len(),
            ..limits
        };
        let again = Request::read(&written, &holding)
            .expect("it reads")
            .expect("it is whole");
        assert_eq!(again.head, whole.head);
        assert_eq!(again.length, written.len());
    }

    #[test]
    fn a_head_is_waited_for_until_its_empty_line_comes() {
        for input in [
            &b""[..],
            b"GET",
            b"GET / HTTP/1.1\r",
            b"GET / HTTP/1.1\r\n",
            b"GET / HTTP/1.1\r\nHost: x\r\n",
            b"GET / HTTP/1.1\r\nHost: x\r\n\r",
        ] {
            assert_eq!(read(input), Ok(None), "{input:?}");
        }
        // A carriage return inside a line not ended yet is refused at once,
        // whatever comes after it; one last may still be followed by its
        // line feed.
        assert_eq!(
            read(b"GET / HT\rTP/1.1"),
            Err(Error::BareCarriageReturn { line: 1 })
        );
        assert_eq!(
            read(b"GET / HTTP/1.1\r\nA: \rb"),
            Err(Error::BareCarriageReturn { line: 2 })
        );
    }

    #[test]
    fn the_limits_hold_at_their_boundaries() {
        // Boundary: at the limit read, one past it refused.
        let limits = Limits {
            line: 14,
            fields: 1,
            head: 30,
        };
        let at = b"GET / HTTP/1.1\r\nA: 1\r\n\r\n";
        assert!(matches!(Request::read(at, &limits), Ok(Some(_))));
        assert_eq!(
            Request::read(b"GET /a HTTP/1.1\r\n\r\n", &limits),
            Err(Error::Long { line: 1, most: 14 })
        );
        assert_eq!(
            Request::read(b"GET /a HTTP/1.1", &limits),
            Err(Error::Long { line: 1, most: 14 })
        );
        assert_eq!(
            Request::read(b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\n\r\n", &limits),
            Err(Error::Crowded { most: 1 })
        );
        let tight = Limits {
            head: at.len() - 1,
            ..limits
        };
        assert_eq!(Request::read(at, &tight), Err(Error::Large { most: 23 }));
        assert_eq!(
            Request::read(&at[..23], &tight),
            Err(Error::Large { most: 23 })
        );
        assert_eq!(Request::read(&at[..22], &tight), Ok(None));
    }

    #[test]
    fn a_request_is_built_only_as_it_reads_and_written_as_it_reads_back() {
        assert_eq!(
            RequestLine::new("G T", "/", Version::Http11),
            Err(Invalid::Method)
        );
        assert_eq!(
            RequestLine::new("GET", "", Version::Http11),
            Err(Invalid::Target)
        );
        assert_eq!(
            RequestLine::new("GET", "/a b", Version::Http11),
            Err(Invalid::Target)
        );
        let line = RequestLine::new("GET", "/x", Version::Http10).expect("a line");
        assert_eq!(line.written(), b"GET /x HTTP/1.0\r\n");
        let moved = line
            .clone()
            .targeting("http://a.test/x")
            .expect("an absolute target");
        assert_eq!(moved.written(), b"GET http://a.test/x HTTP/1.0\r\n");
        assert_eq!(line.clone().targeting("x y"), Err(Invalid::Target));
        assert_eq!(
            RequestLine::read(b"GET /x HTTP/1.0\r\nHost: a\r\n", &Limits::STANDARD),
            Ok(Some(Whole {
                head: line.clone(),
                length: 17
            }))
        );
        assert_eq!(
            RequestLine::read(b"\r\nGET /x HTTP/1.0\r\n", &Limits::STANDARD),
            Err(Error::RequestLine)
        );
        assert_eq!(RequestLine::read(b"GET /x", &Limits::STANDARD), Ok(None));
        let request = Request::new(line)
            .with("Host", "a.test")
            .and_then(|request| request.with("Accept", "*/*"))
            .expect("a request");
        assert_eq!(
            request.written(),
            b"GET /x HTTP/1.0\r\nHost: a.test\r\nAccept: */*\r\n\r\n"
        );
        assert_eq!(head(&request.written()), request);
        assert!(
            Request::new(request.line().clone())
                .with("A", "\n")
                .is_err()
        );
    }

    #[test]
    fn a_body_is_framed_by_one_length_or_by_chunks_and_never_by_both() {
        // Partition of RFC 9112 section 6.3's rules for a request.
        let framed =
            |fields: &str| head(format!("POST / HTTP/1.1\r\n{fields}\r\n").as_bytes()).body();
        assert_eq!(framed(""), Ok(Body::Empty));
        assert_eq!(framed("Content-Length: 12\r\n"), Ok(Body::Length(12)));
        assert_eq!(
            framed("Content-Length: 12, 12\r\nContent-Length: 12\r\n"),
            Ok(Body::Length(12))
        );
        assert_eq!(
            framed("Content-Length: 12\r\nContent-Length: 13\r\n"),
            Err(Unframed::Length)
        );
        assert_eq!(framed("Content-Length: +12\r\n"), Err(Unframed::Length));
        assert_eq!(framed("Content-Length:\r\n"), Err(Unframed::Length));
        assert_eq!(framed("Transfer-Encoding:\r\n"), Err(Unframed::Coding));
        // Empty elements of a list passed over, a list of none framing
        // nothing (RFC 9110 section 5.6.1.2).
        assert_eq!(framed("Content-Length: 12,\r\n"), Ok(Body::Length(12)));
        assert_eq!(framed("Content-Length: , 12 ,,\r\n"), Ok(Body::Length(12)));
        assert_eq!(framed("Content-Length: ,\r\n"), Err(Unframed::Length));
        assert_eq!(
            framed("Transfer-Encoding: gzip, chunked,\r\n"),
            Ok(Body::Chunked)
        );
        assert_eq!(framed("Transfer-Encoding: ,\r\n"), Err(Unframed::Coding));
        assert_eq!(
            framed("Transfer-Encoding: ,\r\nContent-Length: 3\r\n"),
            Err(Unframed::Both)
        );
        assert_eq!(
            framed("Transfer-Encoding: gzip, Chunked\r\n"),
            Ok(Body::Chunked)
        );
        assert_eq!(
            framed("Transfer-Encoding: chunked, gzip\r\n"),
            Err(Unframed::Coding)
        );
        assert_eq!(
            framed("Transfer-Encoding: chunked\r\nContent-Length: 3\r\n"),
            Err(Unframed::Both)
        );
        let old = head(b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n");
        assert_eq!(old.body(), Err(Unframed::Coding));
        assert_eq!(decimal(b"18446744073709551616"), None);
        assert_eq!(decimal(b"18446744073709551615"), Some(u64::MAX));
        for unframed in [Unframed::Both, Unframed::Coding, Unframed::Length] {
            let said = unframed.to_string();
            assert!(said.starts_with("the request"), "{said}");
        }
    }
}
