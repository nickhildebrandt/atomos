// SPDX-License-Identifier: Apache-2.0

//! HTTP/1.1's requests and answers (RFC 9112) as a flow carries them,
//! written by `atomos-http`, the one writer of HTTP/1.1 (decision 0336):
//! a head of the caller's fields with the field that frames its body
//! added, and the body after it, framed by its length or cut into chunks
//! of the sizes a case asks for (RFC 9112 sections 6 and 7) -- an
//! answer's body compressed by gzip first where it is coded so (RFC 9110
//! section 8.4.1.3), by `atomos-archive-encoder`, the one writer of gzip
//! (decision 0039).
//!
//! No head is written here by hand: its line, its fields and its framing
//! field are each built by `atomos-http`'s types, which refuse what would
//! not read, and its body by `atomos-http`'s [`atomos_http::Encoder`].

use std::borrow::Cow;
use std::io::Write as _;

use atomos_archive_encoder::Encoding;

/// The level of gzip a body is compressed at: zlib's own default, what a
/// server compresses at unless told otherwise.
pub const GZIP_LEVEL: u32 = 6;

/// How a body is framed (RFC 9112 section 6.3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Framing {
    /// By `Content-Length`: the body's length. A request's empty body has
    /// neither the field nor a byte of body, as a client sends a `GET`.
    Length,
    /// By `Transfer-Encoding: chunked` (RFC 9112 section 7.1): chunks of
    /// these sizes in order, the last taking what is left of the body --
    /// a size past the body's end cut to it, a chunk of nought bytes
    /// skipped, since an empty chunk would end the body early; no sizes,
    /// one chunk of the whole body.
    Chunked(Vec<usize>),
}

/// How a body is coded (RFC 9110 section 8.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Coding {
    /// As it is.
    Identity,
    /// Compressed by gzip (RFC 1952), and said by `Content-Encoding: gzip`.
    Gzip,
}

/// A request as a case asks for it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Request {
    /// The method, a token.
    pub method: String,
    /// The request target.
    pub target: String,
    /// The fields, in order, but the one that frames the body: its framing
    /// adds that.
    pub fields: Vec<(String, Vec<u8>)>,
    /// The body.
    pub body: Vec<u8>,
    /// How the body is framed.
    pub framing: Framing,
}

impl Request {
    /// A request of `target` by `method`, of no field and an empty body,
    /// framed by its length.
    #[must_use]
    pub fn new(method: &str, target: &str) -> Self {
        Self {
            method: method.to_owned(),
            target: target.to_owned(),
            fields: Vec::new(),
            body: Vec::new(),
            framing: Framing::Length,
        }
    }

    /// The same, with the field `name: value` after its others.
    #[must_use]
    pub fn with(mut self, name: &str, value: &[u8]) -> Self {
        self.fields.push((name.to_owned(), value.to_vec()));
        self
    }
}

/// An answer as a case asks for it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Response {
    /// The status, from 100 to 599.
    pub status: u16,
    /// The fields, in order, but the ones its coding and its framing add.
    pub fields: Vec<(String, Vec<u8>)>,
    /// The body, before it is coded.
    pub body: Vec<u8>,
    /// How the body is framed.
    pub framing: Framing,
    /// How the body is coded.
    pub coding: Coding,
}

impl Response {
    /// An answer of `status`, of no field and an empty body, framed by its
    /// length and coded as it is.
    #[must_use]
    pub fn new(status: u16) -> Self {
        Self {
            status,
            fields: Vec::new(),
            body: Vec::new(),
            framing: Framing::Length,
            coding: Coding::Identity,
        }
    }

    /// The same, with the field `name: value` after its others.
    #[must_use]
    pub fn with(mut self, name: &str, value: &[u8]) -> Self {
        self.fields.push((name.to_owned(), value.to_vec()));
        self
    }
}

atomos_error::error! {
    /// Why a message could not be written.
    #[derive(Debug)]
    pub enum Unwritten {
        /// Its head would not read: a method that is no token, a target of a
        /// character no target holds, a status out of range, a field's name
        /// or value of the wrong characters.
        #[error("the message's head would not read as HTTP/1.1")]
        Head(#[source] atomos_http::Invalid),
        /// Its body could not be framed as its framing says.
        #[error("the message's body could not be framed")]
        Body(#[source] atomos_http::Unwritten),
        /// Its body could not be compressed by gzip.
        #[error("the message's body could not be compressed by gzip")]
        Gzip(#[source] std::io::Error),
    }
}

/// `request` as it is sent: its head, with `Content-Length` or
/// `Transfer-Encoding: chunked` added as its framing says, and its body
/// framed so.
///
/// # Errors
///
/// [`Unwritten::Head`] for a method, a target or a field that would not
/// read; [`Unwritten::Body`] where the body could not be framed.
pub fn request(request: &Request) -> Result<Vec<u8>, Unwritten> {
    let line =
        atomos_http::RequestLine::new(&request.method, &request.target).map_err(Unwritten::Head)?;
    let mut head = atomos_http::Request::new(line);
    for (name, value) in &request.fields {
        head = head.with(name, value).map_err(Unwritten::Head)?;
    }
    // A request's empty body framed by its length is no body at all.
    let delimited = match request.framing {
        Framing::Length if request.body.is_empty() => atomos_http::Framing::Empty,
        _ => delimitation(&request.framing, request.body.len()),
    };
    if let Some((name, value)) = framing_field(delimited) {
        head = head.with(name, value).map_err(Unwritten::Head)?;
    }
    let mut out = atomos_http::Head::written(&head);
    framed(&request.body, &request.framing, delimited, &mut out)?;
    Ok(out)
}

/// `response` as it is sent: its head, with `Content-Encoding: gzip`
/// added where it is coded by gzip and `Content-Length` or
/// `Transfer-Encoding: chunked` as its framing says, and its body --
/// compressed first where it is coded by gzip -- framed so. An empty body
/// framed by its length on a `1xx` or a `204`, which never have one (RFC
/// 9110 section 8.6), has no `Content-Length`.
///
/// # Errors
///
/// [`Unwritten::Head`] for a status or a field that would not read;
/// [`Unwritten::Gzip`] where the body could not be compressed;
/// [`Unwritten::Body`] where it could not be framed.
pub fn response(response: &Response) -> Result<Vec<u8>, Unwritten> {
    let line = atomos_http::StatusLine::new(response.status).map_err(Unwritten::Head)?;
    let mut head = atomos_http::Response::new(line);
    for (name, value) in &response.fields {
        head = head.with(name, value).map_err(Unwritten::Head)?;
    }
    let body = match response.coding {
        Coding::Identity => Cow::Borrowed(response.body.as_slice()),
        Coding::Gzip => {
            head = head
                .with("Content-Encoding", "gzip")
                .map_err(Unwritten::Head)?;
            Cow::Owned(gzip(&response.body)?)
        }
    };
    let bodiless = response.status < 200 || response.status == 204;
    let delimited = match response.framing {
        Framing::Length if bodiless && body.is_empty() => atomos_http::Framing::Empty,
        _ => delimitation(&response.framing, body.len()),
    };
    if let Some((name, value)) = framing_field(delimited) {
        head = head.with(name, value).map_err(Unwritten::Head)?;
    }
    let mut out = atomos_http::Head::written(&head);
    framed(&body, &response.framing, delimited, &mut out)?;
    Ok(out)
}

/// `bytes` compressed by gzip (RFC 1952) at [`GZIP_LEVEL`]: the same
/// bytes for the same input, its header naming no time.
///
/// # Errors
///
/// [`Unwritten::Gzip`] where the encoder failed.
pub fn gzip(bytes: &[u8]) -> Result<Vec<u8>, Unwritten> {
    let mut encoder = atomos_archive_encoder::Encoder::new(
        Encoding::Gzip(atomos_archive_methods::Gzip(GZIP_LEVEL)),
        Vec::new(),
    )
    .map_err(Unwritten::Gzip)?;
    encoder.write_all(bytes).map_err(Unwritten::Gzip)?;
    encoder.finish().map_err(Unwritten::Gzip)
}

/// How a body of `length` bytes is delimited as `framing` says.
fn delimitation(framing: &Framing, length: usize) -> atomos_http::Framing {
    match framing {
        // A body is held in memory, so its length fits sixty-four bits.
        Framing::Length => atomos_http::Framing::Length(u64::try_from(length).unwrap_or(u64::MAX)),
        Framing::Chunked(_) => atomos_http::Framing::Chunked,
    }
}

/// The field that says `delimited`: none for no body.
fn framing_field(delimited: atomos_http::Framing) -> Option<(&'static str, String)> {
    match delimited {
        atomos_http::Framing::Empty => None,
        atomos_http::Framing::Length(length) => Some(("Content-Length", length.to_string())),
        atomos_http::Framing::Chunked => Some(("Transfer-Encoding", "chunked".to_owned())),
    }
}

/// `body` framed as `delimited` says, written after `out`: at once for a
/// length, in the chunks `framing` asks for otherwise, then the last
/// chunk.
fn framed(
    body: &[u8],
    framing: &Framing,
    delimited: atomos_http::Framing,
    out: &mut Vec<u8>,
) -> Result<(), Unwritten> {
    let sizes = match framing {
        Framing::Length => &[][..],
        Framing::Chunked(sizes) => sizes.as_slice(),
    };
    let mut encoder = atomos_http::Encoder::new(delimited);
    // The encoder writes nothing for an empty piece: no empty chunk ends
    // the body early.
    for piece in crate::cut(body, sizes) {
        encoder.write(piece, out).map_err(Unwritten::Body)?;
    }
    encoder
        .finish(&atomos_http::Fields::default(), out)
        .map_err(Unwritten::Body)
}

#[cfg(test)]
mod tests {
    //! Messages read back by `atomos-http`'s own readers.

    use atomos_http::{Decoder, Delimitation, Fields, Head, Limits, MessageLimits, Piece};
    use proptest::prelude::*;

    use super::{Coding, Framing, Request, Response, Unwritten, gzip, request, response};

    /// What a reader takes: more than any message here.
    const LIMITS: MessageLimits = MessageLimits {
        head: Limits::STANDARD,
        length: 1 << 24,
        extension: 64,
        trailers: 256,
        interim: 4,
    };

    /// How the fields frame a body (RFC 9112 section 6.3): chunks for
    /// `Transfer-Encoding: chunked`, `Content-Length`'s number otherwise,
    /// no body for neither -- never both.
    fn framing_of(fields: &Fields) -> atomos_http::Framing {
        let coding = fields.get("Transfer-Encoding");
        let length = fields.text("Content-Length");
        assert!(coding.is_none() || length.is_none(), "both framing fields");
        match (coding, length) {
            (Some(coding), _) => {
                assert_eq!(coding, b"chunked");
                atomos_http::Framing::Chunked
            }
            (None, Some(length)) => {
                atomos_http::Framing::Length(length.parse().expect("a length of digits"))
            }
            (None, None) => atomos_http::Framing::Empty,
        }
    }

    /// The body `input` holds as `fields` frame it, read whole to its end,
    /// and nothing after it.
    fn body_of(fields: &Fields, input: &[u8]) -> Vec<u8> {
        let mut decoder = Decoder::new(Delimitation::Framed(framing_of(fields)), LIMITS);
        let mut content = Vec::new();
        let mut at = 0;
        while !decoder.ended() {
            let Piece {
                taken,
                content: range,
            } = decoder.read(&input[at..]).expect("framed");
            assert!(taken > 0, "the body ends within its input");
            content.extend_from_slice(&input[at..][range]);
            at += taken;
        }
        assert_eq!(at, input.len(), "nothing after the body");
        content
    }

    /// A request read back: its head, and the bytes after it.
    fn read_request(bytes: &[u8]) -> (atomos_http::Request, Vec<u8>) {
        let whole = <atomos_http::Request as Head>::read(bytes, &Limits::STANDARD)
            .expect("a request's head")
            .expect("a whole head");
        (whole.head, bytes[whole.length..].to_vec())
    }

    /// A response read back: its head, and the bytes after it.
    fn read_response(bytes: &[u8]) -> (atomos_http::Response, Vec<u8>) {
        let whole = <atomos_http::Response as Head>::read(bytes, &Limits::STANDARD)
            .expect("a response's head")
            .expect("a whole head");
        (whole.head, bytes[whole.length..].to_vec())
    }

    /// Each field's name and value, in order.
    fn pairs(fields: &Fields) -> Vec<(String, Vec<u8>)> {
        fields
            .iter()
            .map(|field| (field.name().to_owned(), field.value().to_vec()))
            .collect()
    }

    /// Verifies: REQ-IDS-35. Technique: example. Oracle: specification
    /// (RFC 9112 section 3's request line, section 5's fields and section
    /// 6.3's framing by `Content-Length`; RFC 9110 section 8.6: no length
    /// where a request has no body).
    #[test]
    fn a_request_reads_back_with_its_fields_and_its_length_framed_body() {
        let asked = Request {
            body: b"name=value".to_vec(),
            ..Request::new("POST", "/form?a=1")
                .with("Host", b"example.test")
                .with("Content-Type", b"application/x-www-form-urlencoded")
        };
        let (head, after) = read_request(&request(&asked).expect("written"));
        assert_eq!((head.method(), head.target()), ("POST", "/form?a=1"));
        assert_eq!(
            pairs(head.fields()),
            [
                ("Host".to_owned(), b"example.test".to_vec()),
                (
                    "Content-Type".to_owned(),
                    b"application/x-www-form-urlencoded".to_vec()
                ),
                ("Content-Length".to_owned(), b"10".to_vec()),
            ]
        );
        assert_eq!(body_of(head.fields(), &after), b"name=value");

        let bare =
            request(&Request::new("GET", "/").with("Host", b"example.test")).expect("written");
        assert_eq!(bare, b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n");
    }

    /// Verifies: REQ-IDS-35. Technique: partition. Oracle: specification
    /// (RFC 9112 section 7.1: each chunk its size in hexadecimal, its line's
    /// end, its data and another line's end; the last chunk of size nought
    /// and the empty line).
    #[test]
    fn a_chunked_body_is_cut_into_the_chunks_asked_for() {
        let asked = Request {
            body: b"abcdefghij".to_vec(),
            framing: Framing::Chunked(vec![3, 0, 2, 100]),
            ..Request::new("PUT", "/upload")
        };
        let (head, after) = read_request(&request(&asked).expect("written"));
        assert_eq!(
            head.fields().get("Transfer-Encoding"),
            Some(&b"chunked"[..])
        );
        assert_eq!(head.fields().get("Content-Length"), None);
        // The size of nought skipped; a size past the end cut to it.
        assert_eq!(after, b"3\r\nabc\r\n2\r\nde\r\n5\r\nfghij\r\n0\r\n\r\n");
        assert_eq!(body_of(head.fields(), &after), b"abcdefghij");

        // Sizes past the body's end: cut to it, the rest skipped.
        let short = Request {
            body: b"xy".to_vec(),
            framing: Framing::Chunked(vec![1, 9, 9]),
            ..Request::new("POST", "/")
        };
        let (_, after) = read_request(&request(&short).expect("written"));
        assert_eq!(after, b"1\r\nx\r\n1\r\ny\r\n0\r\n\r\n");

        // No sizes: one chunk; no body: the last chunk alone.
        let whole = Request {
            body: vec![b'z'; 20],
            framing: Framing::Chunked(Vec::new()),
            ..Request::new("POST", "/")
        };
        let (_, after) = read_request(&request(&whole).expect("written"));
        assert!(after.starts_with(b"14\r\n"));
        let empty = Request {
            framing: Framing::Chunked(vec![4]),
            ..Request::new("POST", "/")
        };
        let (_, after) = read_request(&request(&empty).expect("written"));
        assert_eq!(after, b"0\r\n\r\n");
    }

    /// Verifies: REQ-IDS-35. Technique: example. Oracle: specification
    /// (RFC 1952 sections 2.2 and 2.3: a member begins 1f 8b and the method
    /// 8, deflate, and ends with ISIZE, the input's length modulo 2^32,
    /// little-endian; RFC 9110 section 8.4: `Content-Encoding: gzip`).
    #[test]
    fn a_gzip_coded_answer_carries_its_body_compressed_and_names_its_coding() {
        let original = b"<html>a page, a page, a page, a page</html>".repeat(8);
        let asked = Response {
            body: original.clone(),
            coding: Coding::Gzip,
            ..Response::new(200).with("Content-Type", b"text/html")
        };
        let (head, after) = read_response(&response(&asked).expect("written"));
        assert_eq!(head.status(), 200);
        assert_eq!(head.fields().get("Content-Encoding"), Some(&b"gzip"[..]));
        let body = body_of(head.fields(), &after);
        assert_eq!(body.get(..3), Some(&[0x1f, 0x8b, 0x08][..]));
        let size = u32::try_from(original.len()).expect("small");
        assert_eq!(body.get(body.len() - 4..), Some(&size.to_le_bytes()[..]));
        assert!(body.len() < original.len(), "compressed");
        assert_eq!(gzip(&original).expect("compressed"), body);

        // Chunked after it is coded: the chunks are the compressed bytes',
        // the first of five.
        let chunked = Response {
            framing: Framing::Chunked(vec![5, 1]),
            ..asked
        };
        let (head, after) = read_response(&response(&chunked).expect("written"));
        assert!(after.starts_with(b"5\r\n\x1f\x8b\x08"));
        assert_eq!(body_of(head.fields(), &after), body);
    }

    /// Verifies: REQ-IDS-35. Technique: boundary. Oracle: specification
    /// (RFC 9110 section 8.6: an answer's empty body says its length of
    /// nought, but a `1xx` or a `204` never has a `Content-Length`).
    #[test]
    fn an_empty_answer_says_its_length_but_where_it_never_has_a_body() {
        let (head, after) = read_response(&response(&Response::new(404)).expect("written"));
        assert_eq!(head.fields().get("Content-Length"), Some(&b"0"[..]));
        assert_eq!(after.len(), 0);
        for status in [101, 204] {
            let (head, after) = read_response(&response(&Response::new(status)).expect("written"));
            assert_eq!(head.status(), status);
            assert!(head.fields().is_empty());
            assert_eq!(after.len(), 0);
        }
    }

    /// Verifies: REQ-IDS-35. Technique: partition. Oracle: specification
    /// (RFC 9110 section 9.1: a method is a token; RFC 9112 section 3.2:
    /// a target holds no space; RFC 9110 section 15: a status is three
    /// digits from 100; section 5.5: a value holds no line feed).
    #[test]
    fn a_head_that_would_not_read_is_refused() {
        let refused = |result: Result<Vec<u8>, Unwritten>| match result {
            Err(Unwritten::Head(invalid)) => invalid,
            other => panic!("not refused for its head: {other:?}"),
        };
        assert_eq!(
            refused(request(&Request::new("GE T", "/"))),
            atomos_http::Invalid::Method
        );
        assert_eq!(
            refused(request(&Request::new("GET", "/a b"))),
            atomos_http::Invalid::Target
        );
        assert_eq!(
            refused(request(&Request::new("GET", "/").with("Bad Name", b"x"))),
            atomos_http::Invalid::FieldName
        );
        assert_eq!(
            refused(response(&Response::new(200).with("X-Split", b"a\nb"))),
            atomos_http::Invalid::FieldValue
        );
        assert_eq!(
            refused(response(&Response::new(99))),
            atomos_http::Invalid::Status
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-IDS-35. Technique: property. Oracle:
        /// specification (RFC 9112 sections 3, 6.3 and 7.1: any request of
        /// a token's method, a target of a URI's characters, any body and
        /// any chunking reads back as the method, the target and the body
        /// asked for, in no more chunks than were asked and one of what
        /// is left).
        #[test]
        fn any_request_reads_back_as_it_was_asked(
            method in proptest::sample::select(vec!["GET", "POST", "PUT", "PATCH", "PROPFIND"]),
            target in "/[A-Za-z0-9._~!$&'()*+,;=:@/?%-]{0,40}",
            body in proptest::collection::vec(any::<u8>(), 0..300),
            sizes in proptest::option::of(proptest::collection::vec(0_usize..64, 0..6)),
        ) {
            let framing = sizes.clone().map_or(Framing::Length, Framing::Chunked);
            let asked = Request {
                body: body.clone(),
                framing,
                ..Request::new(method, &target).with("Host", b"example.test")
            };
            let (head, after) = read_request(&request(&asked).expect("written"));
            prop_assert_eq!(head.method(), method);
            prop_assert_eq!(head.target(), target.as_str());
            prop_assert_eq!(head.fields().get("Host"), Some(&b"example.test"[..]));
            prop_assert_eq!(body_of(head.fields(), &after), body);
            if let Some(sizes) = sizes {
                // Each chunk's line ends in a carriage return and a line
                // feed: count the chunks of data by their lines.
                let mut chunks = 0;
                let mut rest = after.as_slice();
                loop {
                    let end = rest
                        .windows(2)
                        .position(|pair| pair == b"\r\n")
                        .expect("a chunk's line");
                    let size = usize::from_str_radix(
                        std::str::from_utf8(&rest[..end]).expect("digits"),
                        16,
                    )
                    .expect("a size");
                    if size == 0 {
                        break;
                    }
                    chunks += 1;
                    rest = &rest[end + 2 + size + 2..];
                }
                prop_assert!(chunks <= sizes.len() + 1);
            }
        }
    }
}
