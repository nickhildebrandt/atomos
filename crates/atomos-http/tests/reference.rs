// SPDX-License-Identifier: Apache-2.0

//! The reader held to a reference implementation (§4: what atomos builds
//! itself is tested against one; decision 0336): `httparse`, the reader of
//! hyper and of `ureq`'s own protocol crate. Wherever this reader takes a
//! head, httparse takes the same -- the same method, target, version,
//! status, fields and length -- so that atomos never reads a head another
//! reader would read otherwise. Where httparse takes a head this reader
//! refuses, the refusal is one this reader makes on purpose: a line feed
//! alone, a carriage return alone, white space before a field, a request's
//! target beyond ASCII or of a character no URI holds or a fragment, a
//! status outside 100 to 599, HTTP/1.0 (the owner, D-20261226-1648). Its
//! values are
//! compared without the white space around them, which RFC 9110 section
//! 5.5 leaves out of a value and httparse leaves in. A chunk's line is
//! held to httparse's `parse_chunk_size` alike: where this reader takes
//! one, httparse takes the same line to the same size, and where it
//! refuses one httparse takes, the refusal is RFC 9112 section 7.1's
//! stricter reading -- no size at all, an extension or white space not of
//! its grammar, a line feed or carriage return alone, a bound. And the
//! speed of both on the same heads, measured.

use std::time::Instant;

use atomos_http::{
    Decoder, Delimitation, Error, Framing, Head, Limits, Malformed, MessageLimits, Request,
    Response,
};
use proptest::prelude::*;

/// How many fields httparse is given room for: more than [`Limits`] lets
/// this reader take.
const ROOM: usize = 128;

/// Fields as httparse lists them: each name and value.
type Listed = Vec<(String, Vec<u8>)>;

/// A request's method, target, minor version, fields and length.
type RequestParts = (String, String, u8, Listed, usize);

/// A response's status, minor version, fields and length.
type ResponseParts = (u16, u8, Listed, usize);

/// What httparse reads of a request: its parts and length, none where it
/// waits for more, or its refusal.
fn reference_request(input: &[u8]) -> Result<Option<RequestParts>, httparse::Error> {
    let mut fields = [httparse::EMPTY_HEADER; ROOM];
    let mut request = httparse::Request::new(&mut fields);
    Ok(match request.parse(input)? {
        httparse::Status::Partial => None,
        httparse::Status::Complete(length) => Some((
            request.method.unwrap_or_default().to_owned(),
            request.path.unwrap_or_default().to_owned(),
            request.version.unwrap_or_default(),
            request
                .headers
                .iter()
                .map(|field| (field.name.to_owned(), field.value.trim_ascii().to_vec()))
                .collect(),
            length,
        )),
    })
}

/// What httparse reads of a response, as [`reference_request`] does.
fn reference_response(input: &[u8]) -> Result<Option<ResponseParts>, httparse::Error> {
    let mut fields = [httparse::EMPTY_HEADER; ROOM];
    let mut response = httparse::Response::new(&mut fields);
    Ok(match response.parse(input)? {
        httparse::Status::Partial => None,
        httparse::Status::Complete(length) => Some((
            response.code.unwrap_or_default(),
            response.version.unwrap_or_default(),
            response
                .headers
                .iter()
                .map(|field| (field.name.to_owned(), field.value.trim_ascii().to_vec()))
                .collect(),
            length,
        )),
    })
}

/// The minor version httparse names HTTP/1.1 by, the one this reader
/// reads.
const MINOR: u8 = 1;

/// The fields of a head as httparse lists them.
fn listed(fields: &atomos_http::Fields) -> Listed {
    fields
        .iter()
        .map(|field| (field.name().to_owned(), field.value().to_vec()))
        .collect()
}

/// Whether `error`, this reader's refusal, is one it makes where httparse
/// reads on: RFC 9112's stricter readings, chosen (decision 0336).
fn stricter(error: Error) -> bool {
    matches!(
        error,
        Error::BareLineFeed { .. }
            | Error::BareCarriageReturn { .. }
            | Error::Folded { .. }
            | Error::Target
            | Error::FieldName { .. }
            | Error::FieldValue { .. }
            | Error::Reason
            | Error::Status
            | Error::Version
    )
}

/// Bytes a head is made of, its line ends and separators among them often.
fn bytes(start: &'static [u8]) -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(
        prop_oneof![
            6 => 0x21_u8..=0x7e,
            2 => Just(b' '),
            1 => Just(b'\t'),
            3 => Just(b'\r'),
            3 => Just(b'\n'),
            2 => Just(b':'),
            1 => any::<u8>(),
        ],
        0..160,
    )
    .prop_map(move |rest| [start, &rest].concat())
}

/// The bounds a chunk's line is read under: a content of 64 KiB at most,
/// extensions well past any line made below.
const CHUNKS: MessageLimits = MessageLimits {
    head: Limits::STANDARD,
    length: 1 << 16,
    extension: 256,
    trailers: 1 << 10,
    interim: 4,
};

/// A chunk's line as httparse reads it at the start of `input`: how many
/// bytes the line takes and the size it says, none where it waits, or its
/// refusal.
fn reference_chunk(input: &[u8]) -> Result<Option<(usize, u64)>, httparse::InvalidChunkSize> {
    Ok(match httparse::parse_chunk_size(input)? {
        httparse::Status::Partial => None,
        httparse::Status::Complete(read) => Some(read),
    })
}

/// A chunk's line as this reader reads it at the start of `input`, which
/// holds more than the size it may say after the line: how many bytes the
/// line takes and the size it says, none where it waits, or its refusal.
fn this_chunk(input: &[u8]) -> Result<Option<(usize, u64)>, Malformed> {
    let mut decoder = Decoder::new(Delimitation::Framed(Framing::Chunked), CHUNKS);
    let piece = decoder.read(input)?;
    if piece.taken == 0 {
        return Ok(None);
    }
    // A line taken ended at the first line feed; a size of none reads on
    // into the trailer section, which tells nothing of the line.
    let line = input
        .iter()
        .position(|&byte| byte == b'\n')
        .map_or(input.len(), |end| end + 1);
    assert!(
        piece.content.is_empty() || piece.content.start == line,
        "a content at {:?} after a line of {line} bytes",
        piece.content
    );
    Ok(Some((line, piece.content.len() as u64)))
}

/// Whether `why`, this reader's refusal of `input`'s chunk line, is one it
/// makes where httparse reads the line to `size`: RFC 9112 section 7.1's
/// stricter readings, and the bounds.
fn stricter_chunk(why: Malformed, input: &[u8], size: u64) -> bool {
    let line = input
        .iter()
        .position(|&byte| byte == b'\r' || byte == b'\n')
        .map_or(input, |end| &input[..end]);
    match why {
        // No digits at all, or bytes after them that are no extension of
        // the grammar (httparse passes over white space and any byte of an
        // extension).
        Malformed::ChunkLine => line.is_empty() || !line.iter().all(u8::is_ascii_hexdigit),
        Malformed::BareLineFeed | Malformed::BareCarriageReturn | Malformed::Extensions { .. } => {
            true
        }
        Malformed::Long { most } => size > most,
        _ => false,
    }
}

/// A chunk's line, a size of hexadecimal digits often, then anything of
/// what an extension and its faults are made of.
fn chunk_line() -> impl Strategy<Value = Vec<u8>> {
    let digit = prop_oneof![b'0'..=b'9', b'a'..=b'f', b'A'..=b'F'];
    let after = prop_oneof![
        3 => digit.clone(),
        3 => Just(b';'),
        2 => Just(b'='),
        1 => Just(b'"'),
        1 => Just(b'\\'),
        2 => Just(b' '),
        1 => Just(b'\t'),
        3 => b'g'..=b'z',
        1 => Just(b'\r'),
        1 => Just(b'\n'),
        1 => any::<u8>(),
    ];
    (
        proptest::collection::vec(digit, 0..6),
        proptest::collection::vec(after, 0..24),
    )
        .prop_map(|(size, rest)| [size, rest].concat())
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-HTTP-11. Technique: differential, property. Oracle: reference (httparse).
    #[test]
    fn a_chunk_s_line_this_reader_takes_httparse_takes_alike(line in chunk_line()) {
        // The line, its end, an empty trailer section for a size of none,
        // and more bytes than any size the bounds let a line say.
        let input = [&line[..], b"\r\n\r\n", &vec![b'x'; 1 << 16]].concat();
        let reference = reference_chunk(&input).ok().flatten();
        match this_chunk(&input) {
            Ok(Some(read)) => prop_assert_eq!(reference, Some(read), "{:?}", String::from_utf8_lossy(&line)),
            Ok(None) => prop_assert!(false, "{:?} was waited on", String::from_utf8_lossy(&line)),
            // A size of none read, and the trailer section after it
            // refused: the line was taken, as httparse takes it.
            Err(Malformed::Trailers(_) | Malformed::Untrailed { .. }) => {
                let end = input.iter().position(|&byte| byte == b'\n').map_or(0, |end| end + 1);
                prop_assert_eq!(reference, Some((end, 0)), "{:?}", String::from_utf8_lossy(&line));
            }
            Err(why) => {
                if let Some((_, size)) = reference {
                    prop_assert!(
                        stricter_chunk(why, &input, size),
                        "{}: {:?}",
                        atomos_error::said(&why),
                        String::from_utf8_lossy(&line)
                    );
                }
            }
        }
    }

    /// Verifies: REQ-HTTP-6. Technique: differential, property. Oracle: reference (httparse).
    #[test]
    fn a_request_this_reader_takes_httparse_takes_alike(
        input in prop_oneof![bytes(b"GET /"), bytes(b"POST /a HTTP/1.1\r\n"), bytes(b"")],
    ) {
        match Request::read(&input, &Limits::STANDARD) {
            Ok(Some(whole)) => {
                let head = &whole.head;
                let reference = reference_request(&input)
                    .map_err(|error| TestCaseError::fail(atomos_error::said(&error)))?;
                prop_assert_eq!(
                    reference,
                    Some((
                        head.method().to_owned(),
                        head.target().to_owned(),
                        MINOR,
                        listed(head.fields()),
                        whole.length,
                    ))
                );
            }
            Ok(None) => prop_assert!(!matches!(reference_request(&input), Ok(Some(_)))),
            Err(error) => {
                // httparse passes over any number of empty lines before a
                // request line; this reader over one alone.
                let empty = error == Error::RequestLine && input.starts_with(b"\r\n\r\n");
                if let Ok(Some(_)) = reference_request(&input) {
                    prop_assert!(stricter(error) || empty, "{}: {:?}", atomos_error::said(&error), String::from_utf8_lossy(&input));
                }
            }
        }
    }

    /// Verifies: REQ-HTTP-6. Technique: differential, property. Oracle: reference (httparse).
    #[test]
    fn a_response_this_reader_takes_httparse_takes_alike(
        input in prop_oneof![bytes(b"HTTP/1.1 200"), bytes(b"HTTP/1.0 404 Not Found\r\n"), bytes(b"")],
    ) {
        match Response::read(&input, &Limits::STANDARD) {
            Ok(Some(whole)) => {
                let head = &whole.head;
                let reference = reference_response(&input)
                    .map_err(|error| TestCaseError::fail(atomos_error::said(&error)))?;
                prop_assert_eq!(
                    reference,
                    Some((head.status(), MINOR, listed(head.fields()), whole.length))
                );
            }
            Ok(None) => prop_assert!(!matches!(reference_response(&input), Ok(Some(_)))),
            Err(error) => {
                if let Ok(Some(_)) = reference_response(&input) {
                    prop_assert!(stricter(error), "{}: {:?}", atomos_error::said(&error), String::from_utf8_lossy(&input));
                }
            }
        }
    }
}

/// Heads as clients and servers send them: a browser's request, `ureq`'s,
/// a CDN's answer.
const HEADS: [&[u8]; 3] = [
    b"GET /debian/dists/trixie/InRelease HTTP/1.1\r\nHost: deb.debian.org\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-GB,en;q=0.5\r\nAccept-Encoding: gzip, deflate, br\r\nConnection: keep-alive\r\nIf-Modified-Since: Tue, 22 Dec 2026 08:12:31 GMT\r\nCache-Control: max-age=0\r\n\r\n",
    b"GET /v2/library/debian/manifests/trixie HTTP/1.1\r\nHost: registry-1.docker.io\r\nUser-Agent: ureq/3.1.4\r\nAccept: application/vnd.oci.image.index.v1+json\r\nAccept-Encoding: gzip\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 162030\r\nContent-Type: application/octet-stream\r\nLast-Modified: Tue, 22 Dec 2026 08:12:31 GMT\r\nETag: \"278ee-62f1e8c5a3b40\"\r\nAccept-Ranges: bytes\r\nAge: 1834\r\nDate: Thu, 24 Dec 2026 04:40:12 GMT\r\nVia: 1.1 varnish, 1.1 varnish\r\nX-Served-By: cache-fra-etou8220123-FRA, cache-fra-etou8220099-FRA\r\nX-Cache: HIT, HIT\r\n\r\n",
];

/// Verifies: REQ-HTTP-6. Technique: differential. Oracle: reference (httparse reads each head
/// to the same length).
#[test]
#[ignore = "a measurement: run it with --ignored when this reader or httparse changes"]
fn this_reader_and_httparse_read_the_same_heads_at_a_measured_speed() {
    const ROUNDS: u32 = 200_000;
    let bytes: usize = HEADS.iter().map(|head| head.len()).sum();
    let ours = Instant::now();
    for _ in 0..ROUNDS {
        for (index, head) in HEADS.iter().enumerate() {
            let length = if index == 2 {
                Response::read(std::hint::black_box(head), &Limits::STANDARD)
                    .map(|read| read.map(|whole| whole.length))
            } else {
                Request::read(std::hint::black_box(head), &Limits::STANDARD)
                    .map(|read| read.map(|whole| whole.length))
            };
            assert_eq!(length, Ok(Some(head.len())));
        }
    }
    let ours = ours.elapsed();
    let theirs = Instant::now();
    for _ in 0..ROUNDS {
        for (index, head) in HEADS.iter().enumerate() {
            let length = if index == 2 {
                reference_response(std::hint::black_box(head)).map(|read| read.map(|parts| parts.3))
            } else {
                reference_request(std::hint::black_box(head)).map(|read| read.map(|parts| parts.4))
            };
            assert_eq!(length, Ok(Some(head.len())));
        }
    }
    let theirs = theirs.elapsed();
    let bytes = f64::from(u32::try_from(bytes).expect("a few hundred bytes"));
    let rate = |taken: std::time::Duration| {
        f64::from(ROUNDS) * bytes / taken.as_secs_f64() / f64::from(1_u32 << 20)
    };
    let each = |taken: std::time::Duration| taken.as_secs_f64() * 1e9 / f64::from(ROUNDS * 3);
    println!(
        "atomos-http: {:.0} MiB/s, {:.0} ns a head; httparse: {:.0} MiB/s, {:.0} ns a head",
        rate(ours),
        each(ours),
        rate(theirs),
        each(theirs),
    );
}
