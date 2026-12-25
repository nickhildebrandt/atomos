// SPDX-License-Identifier: Apache-2.0

//! The reader held to a reference implementation (§4: what atomos builds
//! itself is tested against one; decision 0336): `httparse`, the reader of
//! hyper and of `ureq`'s own protocol crate. Wherever this reader takes a
//! head, httparse takes the same -- the same method, target, version,
//! status, fields and length -- so that atomos never reads a head another
//! reader would read otherwise. Where httparse takes a head this reader
//! refuses, the refusal is one this reader makes on purpose: a line feed
//! alone, a carriage return alone, white space before a field, a request's
//! target beyond ASCII, a status outside 100 to 599. Its values are
//! compared without the white space around them, which RFC 9110 section
//! 5.5 leaves out of a value and httparse leaves in. And the speed of
//! both on the same heads, measured.

use std::time::Instant;

use atomos_http::{Error, Head, Limits, Request, Response};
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

/// The minor version httparse names a version by.
fn minor(version: atomos_http::Version) -> u8 {
    match version {
        atomos_http::Version::Http10 => 0,
        atomos_http::Version::Http11 => 1,
    }
}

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

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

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
                        minor(head.version()),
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
                    Some((head.status(), minor(head.version()), listed(head.fields()), whole.length))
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
