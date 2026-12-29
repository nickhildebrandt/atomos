// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A request's head: its request line, `method SP request-target SP
//! HTTP-version` (RFC 9112 section 3), and its fields.

use std::borrow::Cow;

use crate::framing::{Framing, Unframed};
use crate::grammar::{self, Lines};
use crate::{Error, Field, Fields, Head, Invalid, Limits, Whole};

/// A request line of HTTP/1.1: the method and the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestLine {
    /// The method, borrowed where it is one RFC 9110 or RFC 5789 names.
    method: Cow<'static, str>,
    target: String,
}

/// The methods RFC 9110 section 9 and RFC 5789 name, which a request line
/// holds without an allocation of its own.
const METHODS: [&str; 9] = [
    "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH",
];

/// `method`, a token, borrowed where it is one of [`METHODS`].
fn method(method: &[u8]) -> Cow<'static, str> {
    match METHODS.iter().find(|known| known.as_bytes() == method) {
        Some(known) => Cow::Borrowed(known),
        // A token is ASCII, and so UTF-8.
        None => Cow::Owned(std::str::from_utf8(method).unwrap_or_default().to_owned()),
    }
}

impl RequestLine {
    /// The line that asks `target` by `method`.
    ///
    /// # Errors
    ///
    /// [`Invalid::Method`] for a method that is no token,
    /// [`Invalid::Target`] for a target that holds a character no request
    /// target holds.
    pub fn new(method: &str, target: &str) -> Result<Self, Invalid> {
        if !grammar::token(method.as_bytes()) {
            return Err(Invalid::Method);
        }
        if !grammar::target(target.as_bytes()) {
            return Err(Invalid::Target);
        }
        Ok(Self {
            method: self::method(method.as_bytes()),
            target: target.to_owned(),
        })
    }

    /// The request line `input` begins with, held to `limits`; none where
    /// it has not ended yet. The line is the input's first: what forwards
    /// a request rewrites the line it begins with, and nothing before it.
    ///
    /// # Errors
    ///
    /// [`Error`]: the line is no request line, its method no token, its
    /// target not of a URI's characters, its version not 1.1, or it breaks a limit
    /// or how a line ends.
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
        // A method of none, before the line's first space: the line's
        // three parts all the same, the first empty -- the target after it
        // and the version, one space apart, or the version alone after a
        // second space.
        if let Some(rest) = content.strip_prefix(b" ") {
            let version = match rest.strip_prefix(b" ") {
                Some(version) => (!version.contains(&b' ')).then_some(version),
                None => match grammar::request_line(rest) {
                    grammar::RequestLine {
                        target: b"",
                        version: Some(version),
                        spaced: false,
                        ..
                    } => Some(version),
                    _ => None,
                },
            };
            if let Some(version) = version {
                return Err(if grammar::version(version)? {
                    Error::Method
                } else {
                    Error::RequestLine
                });
            }
        }
        // The grammar's three parts, one space between each and white space
        // nowhere else; a line of no version is no request line, an empty
        // target no target.
        let grammar::RequestLine {
            method,
            target,
            version: Some(version),
            spaced,
        } = grammar::request_line(content)
        else {
            return Err(Error::RequestLine);
        };
        // Cut without a deviation and with a target of no space, the line
        // is the three parts one space apart; a target of none is three
        // parts only between two spaces. White space other than one space
        // between the parts, a tab among them, is no request line's form
        // whatever its parts, so refused as the line.
        let words = if target.is_empty() {
            content.len() == method.len() + version.len() + 2
                && content.starts_with(method)
                && content.get(method.len()..method.len() + 2) == Some(&b"  "[..])
        } else {
            !spaced && !target.contains(&b' ')
        };
        if !words || !grammar::version(version)? {
            return Err(Error::RequestLine);
        }
        if !grammar::token(method) {
            return Err(Error::Method);
        }
        if !grammar::target(target) {
            return Err(Error::Target);
        }
        // The target is ASCII now, and so UTF-8.
        Ok(Self {
            method: self::method(method),
            target: std::str::from_utf8(target).unwrap_or_default().to_owned(),
        })
    }

    /// `line`'s method with `target`, a target of a request read: both
    /// of the grammar already.
    pub(crate) fn trusted(line: &Self, target: String) -> Self {
        Self {
            method: line.method.clone(),
            target,
        }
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

    /// Its target's path and query, where the target is in the origin
    /// form, `absolute-path [ "?" query ]` (RFC 9112 section 3.2.1): the
    /// path to the first `?` and the query after it, each as written; none
    /// for a target of another form. The origin form is no URI reference:
    /// `//a/b` is the path of two segments after an empty one, never the
    /// authority `a`.
    #[must_use]
    pub fn origin(&self) -> Option<(&str, Option<&str>)> {
        if !self.target.starts_with('/') {
            return None;
        }
        Some(match self.target.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (self.target.as_str(), None),
        })
    }

    /// The same line with `target` for its target.
    ///
    /// # Errors
    ///
    /// [`Invalid::Target`] for a target that holds a character no request
    /// target holds.
    pub fn targeting(self, target: &str) -> Result<Self, Invalid> {
        if !grammar::target(target.as_bytes()) {
            return Err(Invalid::Target);
        }
        Ok(Self {
            target: target.to_owned(),
            ..self
        })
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
        out.reserve(self.method.len() + self.target.len() + 12);
        out.extend_from_slice(self.method.as_bytes());
        out.push(b' ');
        out.extend_from_slice(self.target.as_bytes());
        out.push(b' ');
        out.extend_from_slice(grammar::VERSION);
        out.extend_from_slice(b"\r\n");
    }
}

/// A request's head: its line and its fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    line: RequestLine,
    fields: Fields,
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

    /// Its fields.
    #[must_use]
    pub fn fields(&self) -> &Fields {
        &self.fields
    }

    /// How its content is framed (RFC 9112 section 6.3), a length above
    /// `most` refused: by its fields alone, whatever its method -- as the
    /// [`crate::server`]'s machine frames it.
    ///
    /// # Errors
    ///
    /// [`Unframed`]: both framing fields, a coding other than `chunked`
    /// alone, a length other than one number, or one above `most`.
    pub fn framing(&self, most: u64) -> Result<Framing, Unframed> {
        crate::framing::request(&self.fields, most)
    }

    /// A request of `line` and `fields`, each held to the grammar already.
    pub(crate) fn of(line: RequestLine, fields: Fields) -> Self {
        Self { line, fields }
    }

    /// It as it is sent, without the empty line that ends its head: what
    /// the machine that sends it writes its own fields after.
    pub(crate) fn write_open(&self, out: &mut Vec<u8>) {
        self.line.write(out);
        self.fields.write(out);
    }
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
    use super::{Request, RequestLine};
    use crate::{Error, Head, Invalid, Limits, Whole};

    fn read(input: &[u8]) -> Result<Option<Whole<Request>>, Error> {
        Request::read(input, &Limits::STANDARD)
    }

    fn head(input: &[u8]) -> Request {
        read(input).expect("it reads").expect("it is whole").head
    }

    /// Verifies: REQ-HTTP-1, REQ-HTTP-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_request_is_read_with_its_line_and_fields_and_the_bytes_it_took() {
        let input = b"GET /a?b=1 HTTP/1.1\r\nHost: x.test\r\nAccept:\t*/*  \r\nEmpty:\r\n\r\nBODY";
        let Whole { head, length } = read(input).expect("it reads").expect("it is whole");
        assert_eq!(length, input.len() - 4);
        assert_eq!(head.method(), "GET");
        assert_eq!(head.target(), "/a?b=1");
        assert_eq!(head.line().method(), "GET");
        assert_eq!(head.fields().text("host"), Some("x.test"));
        assert_eq!(head.fields().get("Accept"), Some(&b"*/*"[..]));
        assert_eq!(head.fields().get("Empty"), Some(&b""[..]));
        assert_eq!(head.fields().len(), 3);
    }

    /// Verifies: REQ-HTTP-2, REQ-HTTP-1. Technique: boundary. Oracle: specification.
    #[test]
    fn an_origin_form_s_path_and_query_are_its_target_cut_at_its_first_question_mark() {
        // Partition of RFC 9112 section 3.2's forms: the origin form with
        // a query, an empty one, none, a second question mark in the query,
        // an empty first segment; the absolute, authority and asterisk
        // forms, which have none.
        for (target, origin) in [
            ("/a/b?c=1", Some(("/a/b", Some("c=1")))),
            ("/?", Some(("/", Some("")))),
            ("/a", Some(("/a", None))),
            ("/a?b?c", Some(("/a", Some("b?c")))),
            ("//a/b", Some(("//a/b", None))),
            ("http://a.test/b?c", None),
            ("a.test:443", None),
            ("*", None),
        ] {
            let line = RequestLine::new("GET", target).expect("a line");
            assert_eq!(line.origin(), origin, "{target}");
        }
    }

    #[test]
    fn one_empty_line_before_a_request_is_passed_over_and_counted_and_a_second_refused() {
        let Whole { head, length } = read(b"\r\nHEAD / HTTP/1.1\r\n\r\n")
            .expect("it reads")
            .expect("it is whole");
        assert_eq!(head.method(), "HEAD");
        assert_eq!(length, 21);
        // Boundary: the one passed over is waited on, a second refused
        // as it ends.
        assert_eq!(read(b"\r\n"), Ok(None));
        assert_eq!(read(b"\r\n\r"), Ok(None));
        assert_eq!(read(b"\r\n\r\n"), Err(Error::RequestLine));
        assert_eq!(
            read(b"\r\n\r\nHEAD / HTTP/1.1\r\n\r\n"),
            Err(Error::RequestLine)
        );
    }

    /// Verifies: REQ-HTTP-1, REQ-HTTP-4, REQ-HTTP-5. Technique: partition. Oracle: specification.
    #[test]
    fn every_malformed_request_is_refused_at_its_line() {
        // Partition of the request line's and a field line's faults, each
        // named by the error RFC 9112's rule gives.
        let cases: [(&[u8], Error); 35] = [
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
            (b" / HTTP/1.1\r\n\r\n", Error::Method),
            (b" / HTTP/1.0\r\n\r\n", Error::Version),
            (b" / http/1.1\r\n\r\n", Error::RequestLine),
            (b" / x HTTP/1.1\r\n\r\n", Error::RequestLine),
            (b"  HTTP/1.1\r\n\r\n", Error::Method),
            (b"  HTTP/2.0\r\n\r\n", Error::Version),
            (b"  x\r\n\r\n", Error::RequestLine),
            (b"   HTTP/1.1\r\n\r\n", Error::RequestLine),
            (b"GET HTTP/1.1\r\n\r\n", Error::RequestLine),
            (b"GET  HTTP/1.1\r\n\r\n", Error::Target),
            (b"GET / \r\n\r\n", Error::RequestLine),
            (b"GET / HTTP/1.1 \r\n\r\n", Error::RequestLine),
            (b"GET / HTTP/1.1 HTTP/1.1\r\n\r\n", Error::RequestLine),
            (b"GET\t\tHTTP/1.1\r\n\r\n", Error::RequestLine),
            (b"GET / x HTTP/1.1\r\n\r\n", Error::RequestLine),
            (b"GET / x HTTP/2.0\r\n\r\n", Error::RequestLine),
            (b"G(T / x HTTP/1.1\r\n\r\n", Error::RequestLine),
            (b"G\tT / HTTP/1.1\r\n\r\n", Error::RequestLine),
            (b"GET /\x7f HTTP/1.1\r\n\r\n", Error::Target),
            (b"GET / HTTP/2.0\r\n\r\n", Error::Version),
            (b"GET / HTTP/1.0\r\n\r\n", Error::Version),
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

    /// Verifies: REQ-HTTP-3, REQ-HTTP-2. Technique: boundary.
    /// Oracle: relation (the written head reads back as the head read).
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

    /// Verifies: REQ-HTTP-2, REQ-HTTP-1. Technique: partition. Oracle: specification.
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

    /// Verifies: REQ-HTTP-2, REQ-HTTP-14. Technique: boundary. Oracle: specification.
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

    /// Verifies: REQ-HTTP-3. Technique: partition.
    /// Oracle: relation (the written request reads back as itself).
    #[test]
    fn a_request_is_built_only_as_it_reads_and_written_as_it_reads_back() {
        assert_eq!(RequestLine::new("G T", "/"), Err(Invalid::Method));
        assert_eq!(RequestLine::new("GET", ""), Err(Invalid::Target));
        assert_eq!(RequestLine::new("GET", "/a b"), Err(Invalid::Target));
        let line = RequestLine::new("GET", "/x").expect("a line");
        assert_eq!(line.written(), b"GET /x HTTP/1.1\r\n");
        let moved = line
            .clone()
            .targeting("http://a.test/x")
            .expect("an absolute target");
        assert_eq!(moved.written(), b"GET http://a.test/x HTTP/1.1\r\n");
        assert_eq!(line.clone().targeting("x y"), Err(Invalid::Target));
        assert_eq!(
            RequestLine::read(b"GET /x HTTP/1.1\r\nHost: a\r\n", &Limits::STANDARD),
            Ok(Some(Whole {
                head: line.clone(),
                length: 17
            }))
        );
        assert_eq!(
            RequestLine::read(b"\r\nGET /x HTTP/1.1\r\n", &Limits::STANDARD),
            Err(Error::RequestLine)
        );
        assert_eq!(RequestLine::read(b"GET /x", &Limits::STANDARD), Ok(None));
        let request = Request::new(line)
            .with("Host", "a.test")
            .and_then(|request| request.with("Accept", "*/*"))
            .expect("a request");
        assert_eq!(
            request.written(),
            b"GET /x HTTP/1.1\r\nHost: a.test\r\nAccept: */*\r\n\r\n"
        );
        assert_eq!(head(&request.written()), request);
        assert!(
            Request::new(request.line().clone())
                .with("A", "\n")
                .is_err()
        );
    }
}
