// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The observer held to RFC 9112's messages read as a lenient server
//! reads them: what a strict writer wrote read back alike however it is
//! split, and every reading two parties might not share said.

use proptest::prelude::*;

use super::uri::{absolute, authority_host};
use super::{Ambiguity, Bounds, Field, Observed, Observer, Personality, Sender, host};
use crate::{Head as _, Request, RequestLine};

/// What an observer of `personality` sees of `client`'s bytes, then of
/// `server`'s, then of both ends' close.
fn seen(personality: Personality, client: &[u8], server: &[u8]) -> Vec<Observed> {
    let mut observer = Observer::new(personality, Bounds::STANDARD);
    let mut out = Vec::new();
    observer.read(Sender::Client, client, &mut out);
    observer.read(Sender::Server, server, &mut out);
    observer.close(Sender::Client, &mut out);
    observer.close(Sender::Server, &mut out);
    out
}

/// The ambiguities among `observed`.
fn ambiguities(observed: &[Observed]) -> Vec<Ambiguity> {
    observed
        .iter()
        .filter_map(|seen| match seen {
            Observed::Ambiguity { ambiguity, .. } => Some(*ambiguity),
            _ => None,
        })
        .collect()
}

/// The request heads among `observed`.
fn requests(observed: &[Observed]) -> Vec<&super::RequestHead> {
    observed
        .iter()
        .filter_map(|seen| match seen {
            Observed::Request { head, .. } => Some(head),
            _ => None,
        })
        .collect()
}

/// The ambiguities among `observed` said of `exchange`.
fn said_of(observed: &[Observed], exchange: usize) -> Vec<Ambiguity> {
    observed
        .iter()
        .filter_map(|seen| match seen {
            Observed::Ambiguity {
                exchange: of,
                ambiguity,
                ..
            } if usize::try_from(*of) == Ok(exchange) => Some(*ambiguity),
            _ => None,
        })
        .collect()
}

/// Whether `bytes` are white space alone, `u8::is_ascii_whitespace`'s: no
/// byte of a message. The strict reader refuses them where they pass what
/// it passes over before a start line -- one empty line before a
/// request, none before a response -- or where a carriage return or a
/// line feed stands without the other; the observer holds them, waiting
/// for a start line that never comes, and at the connection's end has no
/// message to say anything of ([`Observer::close`]). Neither reads a
/// message there, so the two cannot read one apart.
fn blank(bytes: &[u8]) -> bool {
    bytes.iter().all(u8::is_ascii_whitespace)
}

/// The request heads the strict reader takes off `bytes` one after
/// another, each where the one before it ended, where the last ended,
/// and its refusal of the bytes after it, none where it waits for more: a
/// request of none of the fields that frame a content has none, and what
/// follows its head is the next request (RFC 9112 section 6.3, item 7).
fn strictly(bytes: &[u8]) -> (Vec<Request>, usize, Option<crate::Error>) {
    let mut heads = Vec::new();
    let mut at = 0;
    loop {
        match Request::read(&bytes[at..], &crate::Limits::STANDARD) {
            Ok(Some(whole)) => {
                at += whole.length;
                heads.push(whole.head);
            }
            Ok(None) => return (heads, at, None),
            Err(refusal) => return (heads, at, Some(refusal)),
        }
    }
}

/// The contents among `observed`: exchange, sender, bytes, length.
fn contents(observed: &[Observed]) -> Vec<(u64, Sender, Vec<u8>, u64)> {
    observed
        .iter()
        .filter_map(|seen| match seen {
            Observed::Content {
                exchange,
                sender,
                bytes,
                length,
            } => Some((*exchange, *sender, bytes.clone(), *length)),
            _ => None,
        })
        .collect()
}

/// The status codes of the responses among `observed`, with their
/// exchanges.
fn statuses(observed: &[Observed]) -> Vec<(u64, u16)> {
    observed
        .iter()
        .filter_map(|seen| match seen {
            Observed::Response { exchange, head } => Some((*exchange, head.status)),
            _ => None,
        })
        .collect()
}

/// The target `target` normalizes to under `personality`, and what was
/// said of it.
fn normalized(personality: Personality, target: &str) -> (String, Vec<Ambiguity>) {
    let request = format!("GET {target} HTTP/1.1\r\nHost: a.test\r\n\r\n");
    let observed = seen(personality, request.as_bytes(), b"");
    let head = requests(&observed)[0].clone();
    (
        String::from_utf8_lossy(&head.normalized).into_owned(),
        ambiguities(&observed),
    )
}

/// Verifies: REQ-IDS-24. Technique: scenario. Oracle: specification.
#[test]
fn a_request_and_its_response_are_read_with_their_contents() {
    let observed = seen(
        Personality::Rfc,
        b"POST /form?a=1 HTTP/1.1\r\nHost: Example.TEST:8080\r\nContent-Length: 5\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nServer: s\r\nContent-Length: 3\r\n\r\nyes",
    );
    assert_eq!(ambiguities(&observed), []);
    let request = requests(&observed)[0];
    assert_eq!(request.method, b"POST");
    assert_eq!(request.target, b"/form?a=1");
    assert_eq!(request.normalized, b"/form?a=1");
    assert_eq!(request.version.as_deref(), Some(&b"HTTP/1.1"[..]));
    assert_eq!(request.host.as_deref(), Some(&b"example.test"[..]));
    assert_eq!(request.line, b"POST /form?a=1 HTTP/1.1");
    assert_eq!(request.field("content-length"), Some(&b"5"[..]));
    assert_eq!(request.field("cookie"), None);
    assert_eq!(
        request.raw,
        b"Host: Example.TEST:8080\r\nContent-Length: 5\r\n\r\n"
    );
    assert_eq!(
        contents(&observed),
        [
            (0, Sender::Client, b"hello".to_vec(), 5),
            (0, Sender::Server, b"yes".to_vec(), 3)
        ]
    );
    let Some(Observed::Response { head, .. }) = observed
        .iter()
        .find(|seen| matches!(seen, Observed::Response { .. }))
    else {
        panic!("a response")
    };
    assert_eq!(head.status, 200);
    assert_eq!(head.reason, b"OK");
    assert_eq!(head.version, b"HTTP/1.1");
    assert_eq!(head.line, b"HTTP/1.1 200 OK");
    assert_eq!(head.field("SERVER"), Some(&b"s"[..]));
    assert_eq!(head.raw, b"Server: s\r\nContent-Length: 3\r\n\r\n");
}

/// Verifies: REQ-IDS-24. Technique: scenario. Oracle: specification.
#[test]
fn pipelined_requests_are_answered_in_order_and_some_answers_have_no_content() {
    // Partition of the answers that have none: to HEAD, 204, 304; and an
    // interim 100 before a final answer, which answers the same request.
    let observed = seen(
        Personality::Rfc,
        b"HEAD / HTTP/1.1\r\n\r\nGET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\nPUT /c HTTP/1.1\r\nContent-Length: 1\r\n\r\nx",
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nHTTP/1.1 204 No Content\r\n\r\nHTTP/1.1 304 Not Modified\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok",
    );
    assert_eq!(ambiguities(&observed), []);
    assert_eq!(
        statuses(&observed),
        [(0, 200), (1, 204), (2, 304), (3, 100), (3, 201)]
    );
    assert_eq!(
        contents(&observed),
        [
            (3, Sender::Client, b"x".to_vec(), 1),
            (3, Sender::Server, b"ok".to_vec(), 2)
        ]
    );
}

/// Verifies: REQ-IDS-27. Technique: scenario. Oracle: specification.
#[test]
fn chunks_are_joined_and_their_trailers_read() {
    let observed = seen(
        Personality::Rfc,
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3;name=value\r\nabc\r\n2\r\nde\r\n0\r\nChecksum: 1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n1\r\nz\r\n0\r\n\r\n",
    );
    assert_eq!(ambiguities(&observed), [Ambiguity::TransferCodingUnknown]);
    assert_eq!(
        contents(&observed),
        [
            (0, Sender::Client, b"abcde".to_vec(), 5),
            (0, Sender::Server, b"z".to_vec(), 1)
        ]
    );
    assert!(observed.contains(&Observed::Trailers {
        exchange: 0,
        sender: Sender::Client,
        fields: vec![Field {
            name: b"Checksum".to_vec(),
            value: b"1".to_vec()
        }],
    }));
}

/// Verifies: REQ-IDS-24. Technique: partition. Oracle: specification.
#[test]
fn every_lenient_reading_of_chunks_is_said() {
    // A line feed alone after a size and after data; white space around a
    // size; data that no line end follows, read on as the next size.
    let observed = seen(
        Personality::Rfc,
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n 2 \nab\n1 ;x\r\ncX0\r\n\r\n",
        b"",
    );
    assert_eq!(
        ambiguities(&observed),
        [
            Ambiguity::BareLineFeed,
            Ambiguity::ChunkSizeWhiteSpace,
            Ambiguity::BareLineFeed,
            Ambiguity::ChunkSizeWhiteSpace,
            Ambiguity::ChunkEndMissing,
            Ambiguity::ChunkSizeInvalid,
        ]
    );
    assert_eq!(
        contents(&observed),
        [(0, Sender::Client, b"abc".to_vec(), 3)]
    );
    // A size of no digit, one past 64 bits, and one followed by what is no
    // extension: each ends the reading.
    for size in [&b"zz"[..], b"10000000000000000", b"1 x"] {
        let mut request = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        request.extend_from_slice(size);
        request.extend_from_slice(b"\r\nGET / HTTP/1.1\r\n\r\n");
        let observed = seen(Personality::Rfc, &request, b"");
        assert_eq!(
            ambiguities(&observed),
            [Ambiguity::ChunkSizeInvalid],
            "{size:?}"
        );
        assert_eq!(requests(&observed).len(), 1, "{size:?}");
    }
    // A size of leading zeros is no longer than its value.
    let observed = seen(
        Personality::Rfc,
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n00000000000000000001\r\nq\r\n0\r\n\r\n",
        b"",
    );
    assert_eq!(contents(&observed), [(0, Sender::Client, b"q".to_vec(), 1)]);
}

/// Verifies: REQ-IDS-24. Technique: decision-table. Oracle: specification.
#[test]
fn every_framing_two_parties_might_read_apart_is_said() {
    // Partition of the framing fields: chunked beside a length; a coding
    // that is not chunked, of a request (refused, read no further) and of
    // a response (to the close); chunked twice; an empty coding; a length
    // that is no number, two that differ, none among its elements, one
    // twice, zero.
    let cases: [(&[u8], &[Ambiguity], usize); 9] = [
        (
            b"Transfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n1\r\na\r\n0\r\n\r\n",
            &[Ambiguity::LengthAndChunked],
            2,
        ),
        (
            b"Transfer-Encoding: gzip\r\n\r\n",
            &[Ambiguity::TransferCodingUnknown],
            1,
        ),
        (
            b"Transfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
            &[Ambiguity::ChunkedTwice],
            2,
        ),
        (
            b"Transfer-Encoding: ,\r\n\r\n",
            &[Ambiguity::TransferCodingUnknown],
            1,
        ),
        (
            b"Content-Length: 1x\r\n\r\n",
            &[Ambiguity::LengthInvalid],
            1,
        ),
        (
            b"Content-Length: 1, 2\r\n\r\n",
            &[Ambiguity::LengthsDiffer],
            1,
        ),
        (b"Content-Length: ,\r\n\r\n", &[Ambiguity::LengthInvalid], 1),
        (
            b"Content-Length: 1\r\nContent-Length: 1\r\n\r\na",
            &[Ambiguity::LengthRepeated],
            2,
        ),
        (b"Content-Length: 0\r\n\r\n", &[], 2),
    ];
    for (fields, said, read) in cases {
        let mut request = b"POST / HTTP/1.1\r\n".to_vec();
        request.extend_from_slice(fields);
        request.extend_from_slice(b"GET /next HTTP/1.1\r\n\r\n");
        let observed = seen(Personality::Rfc, &request, b"");
        assert_eq!(
            ambiguities(&observed),
            said,
            "{:?}",
            String::from_utf8_lossy(fields)
        );
        assert_eq!(
            requests(&observed).len(),
            read,
            "{:?}",
            String::from_utf8_lossy(fields)
        );
    }
    // A response's: a coding not chunked, a length that is no number, two
    // lengths that differ, and none at all are read to the close.
    for fields in [
        &b"Transfer-Encoding: gzip\r\n"[..],
        b"Content-Length: x\r\n",
        b"Content-Length:\r\n",
        b"Content-Length: 1\r\nContent-Length: 2\r\n",
        b"",
    ] {
        let mut response = b"HTTP/1.1 200 OK\r\n".to_vec();
        response.extend_from_slice(fields);
        response.extend_from_slice(b"\r\nall of it");
        let observed = seen(Personality::Rfc, b"GET / HTTP/1.1\r\n\r\n", &response);
        assert_eq!(
            contents(&observed),
            [(0, Sender::Server, b"all of it".to_vec(), 9)],
            "{:?}",
            String::from_utf8_lossy(fields)
        );
    }
}

/// Verifies: REQ-IDS-24. Technique: partition. Oracle: specification.
#[test]
fn every_lenient_reading_of_a_head_is_said() {
    let cases: [(&[u8], &[Ambiguity]); 10] = [
        (b"GET / HTTP/1.1\nA: b\n\n", &[Ambiguity::BareLineFeed]),
        (
            b"GET / HTTP/1.1\r\nA: b\rc\r\n\r\n",
            &[Ambiguity::BareCarriageReturn, Ambiguity::FieldValueInvalid],
        ),
        (
            b"GET / HTTP/1.1\r\nA: b\r\n  c\r\n\r\n",
            &[Ambiguity::Folded],
        ),
        (
            b"GET / HTTP/1.1\r\n x\r\nA: b\r\n\r\n",
            &[Ambiguity::Folded],
        ),
        (
            b"GET / HTTP/1.1\r\nno colon\r\n\r\n",
            &[Ambiguity::FieldLineInvalid],
        ),
        (
            b"GET / HTTP/1.1\r\nA : b\r\n\r\n",
            &[Ambiguity::FieldNameWhiteSpace],
        ),
        (
            b"GET / HTTP/1.1\r\nA(b): c\r\n\r\n",
            &[Ambiguity::FieldNameInvalid],
        ),
        (
            b"GET / HTTP/1.1\r\n: c\r\n\r\n",
            &[Ambiguity::FieldNameInvalid],
        ),
        (
            b"GET / HTTP/1.1\r\nA: b\x01\r\n\r\n",
            &[Ambiguity::FieldValueInvalid],
        ),
        (
            b"GET / HTTP/1.1\r\nA: \x7f\r\n\r\n",
            &[Ambiguity::FieldValueInvalid],
        ),
    ];
    for (request, said) in cases {
        let saw = seen(Personality::Rfc, request, b"");
        assert_eq!(
            ambiguities(&saw),
            said,
            "{:?}",
            String::from_utf8_lossy(request)
        );
        assert_eq!(requests(&saw).len(), 1);
    }
    // A folded value joined by one space.
    let saw = seen(
        Personality::Rfc,
        b"GET / HTTP/1.1\r\nA: b\r\n \t c \r\n\r\n",
        b"",
    );
    assert_eq!(requests(&saw)[0].field("a"), Some(&b"b c"[..]));
}

/// Verifies: REQ-IDS-24. Technique: boundary. Oracle: specification.
#[test]
fn fields_past_their_bound_are_said_and_those_that_frame_are_kept() {
    // More fields than kept.
    let mut observer = Observer::new(
        Personality::Rfc,
        Bounds {
            fields: 1,
            ..Bounds::STANDARD
        },
    );
    let mut out = Vec::new();
    observer.read(
        Sender::Client,
        b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\n\r\n",
        &mut out,
    );
    assert_eq!(ambiguities(&out), [Ambiguity::FieldsMany]);
    assert_eq!(requests(&out)[0].fields.len(), 1);
    // Past the bound the fields that frame the message and name its host
    // are kept still, a fold of a field not kept joins none, and the
    // content is framed as a server that keeps every field frames it.
    let mut observer = Observer::new(
        Personality::Rfc,
        Bounds {
            fields: 1,
            ..Bounds::STANDARD
        },
    );
    let mut out = Vec::new();
    observer.read(
        Sender::Client,
        b"POST / HTTP/1.1\r\nA: 1\r\nB: 2\r\n folded\r\nHost: a.test\r\n\
          Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        &mut out,
    );
    assert_eq!(
        ambiguities(&out),
        [Ambiguity::FieldsMany, Ambiguity::Folded]
    );
    let names: Vec<&[u8]> = requests(&out)[0]
        .fields
        .iter()
        .map(|field| field.name.as_slice())
        .collect();
    assert_eq!(names, [&b"A"[..], b"Host", b"Transfer-Encoding"]);
    assert_eq!(requests(&out)[0].field("a"), Some(&b"1"[..]));
    assert_eq!(contents(&out), [(0, Sender::Client, b"abc".to_vec(), 3)]);
    // Of each such field no more than two are kept past the bound.
    let mut observer = Observer::new(
        Personality::Rfc,
        Bounds {
            fields: 1,
            ..Bounds::STANDARD
        },
    );
    let mut out = Vec::new();
    let mut request = b"GET / HTTP/1.1\r\nA: 1\r\n".to_vec();
    for _ in 0..1000 {
        request.extend_from_slice(b"Host: a.test\r\n");
    }
    request.extend_from_slice(b"\r\n");
    observer.read(Sender::Client, &request, &mut out);
    assert_eq!(requests(&out)[0].fields.len(), 3);
    assert_eq!(
        ambiguities(&out),
        [Ambiguity::FieldsMany, Ambiguity::HostRepeated]
    );
}

/// A request line, and its method, target, version and ambiguities as
/// read.
type Line<'a> = (
    &'a [u8],
    &'a [u8],
    &'a [u8],
    Option<&'a [u8]>,
    &'a [Ambiguity],
);

/// That each of `cases`, a request line and the empty line after it, is
/// read as its method, target and version, and has said of it what it
/// names.
fn read_as_said(cases: &[Line<'_>]) {
    for (line, method, target, version, said) in cases.iter().copied() {
        let mut request = line.to_vec();
        request.extend_from_slice(b"\r\n\r\n");
        let observed = seen(Personality::Rfc, &request, b"");
        let head = requests(&observed)[0];
        assert_eq!(head.method, method, "{:?}", String::from_utf8_lossy(line));
        assert_eq!(head.target, target, "{:?}", String::from_utf8_lossy(line));
        assert_eq!(
            head.version.as_deref(),
            version,
            "{:?}",
            String::from_utf8_lossy(line)
        );
        assert_eq!(
            ambiguities(&observed),
            said,
            "{:?}",
            String::from_utf8_lossy(line)
        );
    }
}

/// Verifies: REQ-IDS-24. Technique: partition. Oracle: specification.
#[test]
fn a_request_line_of_an_empty_or_a_doubled_part_is_read_and_said() {
    // Partition of each part empty or doubled: an empty target between
    // two spaces, which no form of RFC 9112 section 3.2 is; an empty
    // version after a space; a version or a method written twice, the
    // target holding the space between them. The strict reader refuses
    // each (request.rs).
    let cases: [Line<'_>; 4] = [
        (
            b"GET  HTTP/1.1",
            b"GET",
            b"",
            Some(b"HTTP/1.1"),
            &[Ambiguity::StartLineWhiteSpace, Ambiguity::TargetInvalid],
        ),
        (
            b"GET / ",
            b"GET",
            b"/",
            None,
            &[Ambiguity::StartLineWhiteSpace, Ambiguity::VersionMissing],
        ),
        (
            b"GET / HTTP/1.1 HTTP/1.1",
            b"GET",
            b"/ HTTP/1.1",
            Some(b"HTTP/1.1"),
            &[Ambiguity::TargetWhiteSpace],
        ),
        (
            b"GET GET / HTTP/1.1",
            b"GET",
            b"GET /",
            Some(b"HTTP/1.1"),
            &[Ambiguity::TargetWhiteSpace],
        ),
    ];
    read_as_said(&cases);
}

/// Verifies: REQ-IDS-24. Technique: partition. Oracle: specification.
#[test]
fn a_request_line_is_read_as_a_lenient_server_reads_it() {
    // Partition: white space around and between its parts; inside the
    // target; no version (HTTP/0.9's form); another version, in another
    // case; no target; a method that is no token; a target of a byte no
    // target holds, of a backslash in its query; a carriage return in the
    // line.
    let cases: [Line<'_>; 11] = [
        (
            b" GET  /a\tHTTP/1.1 ",
            b"GET",
            b"/a",
            Some(b"HTTP/1.1"),
            &[Ambiguity::StartLineWhiteSpace],
        ),
        (
            b"GET /a b HTTP/1.1",
            b"GET",
            b"/a b",
            Some(b"HTTP/1.1"),
            &[Ambiguity::TargetWhiteSpace],
        ),
        (
            b"GET /a  HTTP/1.1",
            b"GET",
            b"/a",
            Some(b"HTTP/1.1"),
            &[Ambiguity::StartLineWhiteSpace],
        ),
        (b"GET /a", b"GET", b"/a", None, &[Ambiguity::VersionMissing]),
        (
            b"GET /a http/1.1",
            b"GET",
            b"/a",
            Some(b"http/1.1"),
            &[Ambiguity::VersionUnusual],
        ),
        (b"GET /a HTTP/1.0", b"GET", b"/a", Some(b"HTTP/1.0"), &[]),
        (
            b"GET HTTP/1.1",
            b"GET",
            b"",
            Some(b"HTTP/1.1"),
            &[Ambiguity::TargetInvalid],
        ),
        (
            b"GET /a\x7f HTTP/1.1",
            b"GET",
            b"/a\x7f",
            Some(b"HTTP/1.1"),
            &[Ambiguity::TargetInvalid],
        ),
        (
            b"GET /?a\\b HTTP/1.1",
            b"GET",
            b"/?a\\b",
            Some(b"HTTP/1.1"),
            &[Ambiguity::TargetInvalid],
        ),
        (
            b"GET /a\rb HTTP/1.1",
            b"GET",
            b"/a\rb",
            Some(b"HTTP/1.1"),
            &[Ambiguity::BareCarriageReturn],
        ),
        (
            b"G(T / HTTP/2",
            b"G(T",
            b"/",
            Some(b"HTTP/2"),
            &[Ambiguity::MethodInvalid, Ambiguity::VersionUnusual],
        ),
    ];
    read_as_said(&cases);
    // Empty lines before a request are passed over (RFC 9112 section 2.2);
    // past the one a strict reader passes over, said.
    let observed = seen(Personality::Rfc, b"\r\nGET / HTTP/1.1\r\n\r\n", b"");
    assert_eq!(requests(&observed).len(), 1);
    assert_eq!(ambiguities(&observed), []);
    let observed = seen(Personality::Rfc, b"\r\n\n\r\nGET / HTTP/1.1\r\n\r\n", b"");
    assert_eq!(requests(&observed).len(), 1);
    assert_eq!(
        ambiguities(&observed),
        [Ambiguity::EmptyLinesBefore, Ambiguity::BareLineFeed]
    );
}

/// Verifies: REQ-IDS-25. Technique: decision-table. Oracle: specification.
#[test]
fn a_target_is_normalized_as_each_personality_s_server_reads_it() {
    // Dot segments, doubled slashes, an escape of a letter and of a
    // space in the query.
    let target = "/a/./b/../c//d/%41?q=%20";
    assert_eq!(normalized(Personality::Rfc, target).0, "/a/c//d/A?q= ");
    assert_eq!(normalized(Personality::Apache, target).0, "/a/c/d/A?q= ");
    assert_eq!(normalized(Personality::Nginx, target).0, "/a/c/d/A?q= ");
    assert_eq!(normalized(Personality::Iis, "/A/B%u0043\\d").0, "/a/bc/d");
    // Each encoding servers read apart said, whoever reads it.
    for personality in [
        Personality::Rfc,
        Personality::Apache,
        Personality::Nginx,
        Personality::Iis,
    ] {
        assert_eq!(
            normalized(personality, "/a%2Fb").1,
            [Ambiguity::PercentSeparator]
        );
        assert_eq!(
            normalized(personality, "/a%5cb").1,
            [Ambiguity::PercentSeparator, Ambiguity::Backslash]
        );
        assert_eq!(normalized(personality, "/a%00").1, [Ambiguity::PercentNul]);
        assert_eq!(
            normalized(personality, "/a%zz%4").1,
            [Ambiguity::PercentInvalid, Ambiguity::PercentInvalid]
        );
        assert_eq!(normalized(personality, "/a%u00e9").1, [Ambiguity::PercentU]);
        // A backslash is no character of a URI, and in a path a
        // separator to IIS alone: two readings, each said.
        assert_eq!(
            normalized(personality, "/a\\b").1,
            [Ambiguity::TargetInvalid, Ambiguity::Backslash]
        );
        assert_eq!(
            normalized(personality, "/a#f").1,
            [Ambiguity::TargetFragment]
        );
        assert_eq!(normalized(personality, "/a#f").0, "/a");
    }
    assert_eq!(normalized(Personality::Rfc, "/a%u00e9").0, "/a%u00e9");
    assert_eq!(normalized(Personality::Iis, "/a%u00e9").0, "/a\u{fffd}");
    assert_eq!(normalized(Personality::Iis, "/a%u4e2d").0, "/a?");
    // Boundaries of dot segments: the root, a directory left, a parent
    // above the root, a trailing slash, an empty path.
    for (target, path) in [
        ("/", "/"),
        ("/.", "/"),
        ("/..", "/"),
        ("/a/..", "/"),
        ("/a/b/..", "/a/"),
        ("/a/b/.", "/a/b/"),
        ("/a/", "/a/"),
        ("/../../a", "/a"),
        ("*", "*"),
        ("?x", "?x"),
    ] {
        assert_eq!(normalized(Personality::Rfc, target).0, path, "{target}");
    }
    assert_eq!(normalized(Personality::Nginx, "/a//").0, "/a/");
}

/// Verifies: REQ-IDS-24. Technique: differential. Oracle: specification.
/// The class the request property found its oracle wrong in (kept in
/// `tests.proptest-regressions`): an empty field line ends a head (RFC
/// 9112 section 2.1), and the line after it begins the next request,
/// which both readers refuse -- the observer's words are of that next
/// request, and neither reads the bytes as one head the other reads
/// apart.
#[test]
fn a_head_an_empty_field_line_ends_is_one_request_and_the_line_after_it_the_next() {
    let bytes = b"GET / HTTP/1.1\r\n\r\nAccept: \r\n\r\n";
    let (strict, taken, refusal) = strictly(bytes);
    assert_eq!(
        strict,
        [Request::new(RequestLine::new("GET", "/").expect("a line"))]
    );
    assert_eq!((taken, refusal), (18, Some(crate::Error::RequestLine)));
    let saw = seen(Personality::Rfc, bytes, b"");
    assert_eq!(said_of(&saw, 0), []);
    assert_eq!(requests(&saw)[0].target, b"/");
    assert_eq!(requests(&saw)[1].method, b"Accept:");
    assert_eq!(
        said_of(&saw, 1),
        [
            Ambiguity::StartLineWhiteSpace,
            Ambiguity::TargetInvalid,
            Ambiguity::MethodInvalid,
            Ambiguity::VersionMissing,
        ]
    );
}

/// Verifies: REQ-IDS-24. Technique: partition. Oracle: specification.
#[test]
fn an_authority_and_an_absolute_target_are_cut_as_a_server_cuts_them() {
    // Partition: a name with a port, user information, an IP literal
    // with a port, unclosed, followed by what is no port; a target of
    // the absolute form, of another scheme, of none.
    assert_eq!(authority_host(b"a.test:80"), b"a.test");
    assert_eq!(authority_host(b"u:p@a.test"), b"a.test");
    assert_eq!(authority_host(b"u@v@a.test:1"), b"a.test");
    assert_eq!(authority_host(b"[::1]:8"), b"[::1]");
    assert_eq!(authority_host(b"[::1"), b"[::1");
    assert_eq!(authority_host(b"[::1]x"), b"[::1]");
    assert_eq!(
        absolute(b"http://a.test:80/x?y"),
        Some((&b"http"[..], &b"a.test:80"[..], 16))
    );
    assert_eq!(
        absolute(b"git+ssh://h#f"),
        Some((&b"git+ssh"[..], &b"h"[..], 11))
    );
    assert_eq!(absolute(b"/a:b"), None);
    assert_eq!(absolute(b"http:/a"), None);
    assert_eq!(absolute(b"://a"), None);
    assert_eq!(absolute(b"/"), None);
}

/// Verifies: REQ-IDS-25. Technique: partition. Oracle: specification.
#[test]
fn the_host_is_the_absolute_target_s_or_the_field_s_and_two_that_differ_are_said() {
    let observed = seen(
        Personality::Rfc,
        b"GET HTTP://User@Proxy.Test:3128/x?y HTTP/1.1\r\nHost: other.test\r\n\r\n",
        b"",
    );
    let head = requests(&observed)[0];
    assert_eq!(head.host.as_deref(), Some(&b"proxy.test"[..]));
    assert_eq!(head.normalized, b"/x?y");
    assert_eq!(ambiguities(&observed), [Ambiguity::HostsDiffer]);
    let observed = seen(
        Personality::Rfc,
        b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        b"",
    );
    assert_eq!(ambiguities(&observed), [Ambiguity::HostRepeated]);
    assert_eq!(requests(&observed)[0].host.as_deref(), Some(&b"a"[..]));
    let observed = seen(
        Personality::Rfc,
        b"GET http://a.test HTTP/1.1\r\nHost: A.test\r\n\r\n",
        b"",
    );
    assert_eq!(ambiguities(&observed), []);
    assert_eq!(requests(&observed)[0].normalized, b"");
    // An address of IPv6 keeps its brackets; a port goes.
    assert_eq!(host(b" [::1]:80 "), b"[::1]");
    assert_eq!(host(b"[::1"), b"[::1");
    assert_eq!(host(b"A.Test"), b"a.test");
    // A scheme that is no scheme leaves the target as it is.
    assert_eq!(normalized(Personality::Rfc, "/a://b").0, "/a://b");
    assert_eq!(normalized(Personality::Rfc, "://b").0, "://b");
}

/// Verifies: REQ-IDS-24. Technique: partition. Oracle: specification.
#[test]
fn responses_that_end_the_reading_or_answer_nothing_are_said() {
    // An upgrade ends both directions; so does a tunnel's 2xx to CONNECT.
    let saw = seen(
        Personality::Rfc,
        b"GET / HTTP/1.1\r\nUpgrade: websocket\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\n\r\nbinary frames",
    );
    assert_eq!(statuses(&saw), [(0, 101)]);
    assert_eq!(contents(&saw), []);
    let mut observer = Observer::new(Personality::Rfc, Bounds::STANDARD);
    let mut out = Vec::new();
    observer.read(
        Sender::Client,
        b"CONNECT a.test:443 HTTP/1.1\r\n\r\n",
        &mut out,
    );
    observer.read(Sender::Server, b"HTTP/1.1 200 OK\r\n\r\n", &mut out);
    assert!(observer.ended(Sender::Client) && observer.ended(Sender::Server));
    observer.read(Sender::Client, b"\x16\x03\x01", &mut out);
    assert_eq!(out.len(), 2);
    // A response to no request; a status line that is none; bytes that
    // are no response.
    let saw = seen(
        Personality::Rfc,
        b"",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(ambiguities(&saw), [Ambiguity::ResponseUnasked]);
    assert_eq!(statuses(&saw), [(0, 200)]);
    let saw = seen(Personality::Rfc, b"", b"HTTP/1.1 100 Continue\r\n\r\n");
    assert_eq!(ambiguities(&saw), [Ambiguity::ResponseUnasked]);
    for response in [&b"HTTP/1.1 2x0 OK\r\n\r\n"[..], b"SSH-2.0-x\r\n", b"HT"] {
        let saw = seen(Personality::Rfc, b"GET / HTTP/1.1\r\n\r\n", response);
        let said = ambiguities(&saw);
        assert!(
            said == [Ambiguity::StatusLineInvalid]
                || response == b"HT" && said == [Ambiguity::HeadUnended],
            "{said:?}"
        );
    }
    let saw = seen(
        Personality::Rfc,
        b"GET / HTTP/1.1\r\n\r\n",
        b" HTTP/1.1  200 OK\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(ambiguities(&saw), [Ambiguity::StatusLineInvalid]);
    let saw = seen(
        Personality::Rfc,
        b"GET / HTTP/1.1\r\n\r\n",
        b"HTTP/1.1  200 OK\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(ambiguities(&saw), [Ambiguity::StartLineWhiteSpace]);
    let saw = seen(
        Personality::Rfc,
        b"GET / HTTP/1.1\r\n\r\n",
        b"HTTP/2.0 200 OK\r\n\r\n",
    );
    assert_eq!(ambiguities(&saw), [Ambiguity::VersionUnusual]);
    // A status outside 100 to 599, a reason with a control in it, a
    // carriage return inside the status line: each refused by the strict
    // reader, so said.
    for (response, said) in [
        (&b"HTTP/1.1 600 OK\r\n\r\n"[..], Ambiguity::StatusInvalid),
        (b"HTTP/1.1 099 OK\r\n\r\n", Ambiguity::StatusInvalid),
        (b"HTTP/1.1 200 O\x01K\r\n\r\n", Ambiguity::ReasonInvalid),
    ] {
        let saw = seen(Personality::Rfc, b"GET / HTTP/1.1\r\n\r\n", response);
        assert_eq!(ambiguities(&saw), [said], "{response:?}");
    }
    let saw = seen(
        Personality::Rfc,
        b"GET / HTTP/1.1\r\n\r\n",
        b"HTTP/1.1 200 O\rK\r\n\r\n",
    );
    assert_eq!(
        ambiguities(&saw),
        [Ambiguity::BareCarriageReturn, Ambiguity::ReasonInvalid]
    );
}

/// Verifies: REQ-IDS-24, REQ-IDS-32. Technique: partition. Oracle: specification.
#[test]
fn an_upgrade_lets_the_client_go_and_empty_lines_before_a_status_line_are_passed_over() {
    // An upgrade answered while the request's content still came: the
    // content ends short, what the client held let go; an upgrade asked
    // with frames already sent after it holds nothing of them.
    let mut observer = Observer::new(Personality::Rfc, Bounds::STANDARD);
    let mut out = Vec::new();
    observer.read(
        Sender::Client,
        b"POST / HTTP/1.1\r\nUpgrade: x\r\nContent-Length: 9\r\n\r\nabc",
        &mut out,
    );
    observer.read(Sender::Server, b"HTTP/1.1 101 Switching\r\n\r\n", &mut out);
    assert_eq!(ambiguities(&out), [Ambiguity::ContentShort]);
    assert_eq!(contents(&out), [(0, Sender::Client, b"abc".to_vec(), 3)]);
    assert!(observer.ended(Sender::Client));
    let frames = vec![b'x'; 1000];
    for (client, server) in [
        (
            [&b"GET / HTTP/1.1\r\nUpgrade: x\r\n\r\n"[..], &frames].concat(),
            &b"HTTP/1.1 101 Switching\r\n\r\n"[..],
        ),
        (
            [
                &b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n7d0\r\n"[..],
                &frames,
            ]
            .concat(),
            b"HTTP/1.1 101 Switching\r\n\r\n",
        ),
    ] {
        let mut observer = Observer::new(Personality::Rfc, Bounds::STANDARD);
        let mut out = Vec::new();
        observer.read(Sender::Client, &client, &mut out);
        assert!(observer.held() >= 1000);
        observer.read(Sender::Server, server, &mut out);
        assert!(observer.held() < 1000, "{}", observer.held());
        assert!(observer.ended(Sender::Client));
    }
    // Empty lines before a status line are passed over, and said: a
    // strict reader passes over none.
    let saw = seen(
        Personality::Rfc,
        b"GET / HTTP/1.1\r\n\r\nGET / HTTP/1.1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok\r\n\r\nHTTP/1.1 204 No\r\n\r\n",
    );
    assert_eq!(statuses(&saw), [(0, 200), (1, 204)]);
    assert_eq!(ambiguities(&saw), [Ambiguity::EmptyLinesBefore]);
    let mut observer = Observer::new(Personality::Rfc, Bounds::STANDARD);
    let mut out = Vec::new();
    observer.read(Sender::Server, b"\r\n\r\n", &mut out);
    observer.read(Sender::Server, b"HTTP/1.1 200 OK\r\n\r\n", &mut out);
    assert_eq!(statuses(&out), [(0, 200)]);
}

/// Verifies: REQ-IDS-24, REQ-IDS-32. Technique: partition. Oracle: specification.
#[test]
fn a_message_in_pieces_is_read_as_it_is_whole_and_its_held_bytes_given_back() {
    // A chunk's size line, its data's line end and its trailers, each cut.
    let mut observer = Observer::new(Personality::Rfc, Bounds::STANDARD);
    let mut out = Vec::new();
    for piece in [
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
        b"3",
        b"\r",
        b"\nab",
        b"c\r",
        b"\n0\r\nX: ",
        b"y\r\n",
        b"\r\n",
    ] {
        observer.read(Sender::Server, piece, &mut out);
    }
    assert_eq!(ambiguities(&out), [Ambiguity::ResponseUnasked]);
    assert_eq!(contents(&out), [(0, Sender::Server, b"abc".to_vec(), 3)]);
    assert!(
        out.iter()
            .any(|seen| matches!(seen, Observed::Trailers { .. }))
    );
    // A status line ended by a line feed alone.
    let mut out = Vec::new();
    observer.read(Sender::Server, b"HTTP/1.1 204 No\nX: y\n\n", &mut out);
    assert_eq!(statuses(&out), [(1, 204)]);
    // A segment past the head's bound after a head begun: the direction
    // read no further, what it held given back.
    let mut observer = Observer::new(Personality::Rfc, Bounds::STANDARD);
    let mut out = Vec::new();
    observer.read(Sender::Client, b"GET / HTTP/1.1\r\n", &mut out);
    observer.read(
        Sender::Client,
        &vec![b'a'; Bounds::STANDARD.head + 1],
        &mut out,
    );
    assert_eq!(ambiguities(&out), [Ambiguity::HeadLong]);
    assert!(observer.ended(Sender::Client));
    assert!(observer.held() < 4096, "{}", observer.held());
    // Many whole responses in one segment after a head begun: what is
    // left held shrinks back to the head's bound.
    let mut observer = Observer::new(
        Personality::Rfc,
        Bounds {
            pending: 5000,
            ..Bounds::STANDARD
        },
    );
    let mut out = Vec::new();
    observer.read(Sender::Server, b"HTTP/1.1 200 OK\r\n", &mut out);
    let mut segment = b"Content-Length: 0\r\n\r\n".to_vec();
    for _ in 0..4000 {
        segment.extend_from_slice(b"HTTP/1.1 204 No\r\n\r\n");
    }
    segment.extend_from_slice(b"HTTP/1.1 2");
    observer.read(Sender::Server, &segment, &mut out);
    assert_eq!(statuses(&out).len(), 4001);
    assert!(
        observer.held() <= Bounds::STANDARD.head + 4096,
        "{}",
        observer.held()
    );
    // A content's segment after a head begun is taken in no further than
    // the head: the content is read from the segment, never held whole.
    let mut observer = Observer::new(Personality::Rfc, Bounds::STANDARD);
    let mut out = Vec::new();
    observer.read(Sender::Server, b"HTTP/1.1 200 OK\r\n", &mut out);
    let mut segment = b"Content-Length: 300000\r\n\r\n".to_vec();
    segment.extend(std::iter::repeat_n(b'x', 300_000));
    observer.read(Sender::Server, &segment, &mut out);
    let read = contents(&out);
    assert_eq!(read.len(), 1);
    assert_eq!(read[0].2.len(), Bounds::STANDARD.content);
    assert_eq!(read[0].3, 300_000);
    assert!(observer.held() < 4096, "{}", observer.held());
    // A line of carriage returns alone before a status line is passed
    // over, and said: its carriage return, and that a strict reader
    // passes over no line there.
    let saw = seen(
        Personality::Rfc,
        b"GET / HTTP/1.1\r\n\r\n",
        b"\r\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc",
    );
    assert_eq!(statuses(&saw), [(0, 200)]);
    assert_eq!(
        ambiguities(&saw),
        [Ambiguity::BareCarriageReturn, Ambiguity::EmptyLinesBefore]
    );
}

/// Verifies: REQ-IDS-24. Technique: partition. Oracle: relation.
#[test]
fn a_response_that_begins_no_status_line_is_refused_however_it_comes() {
    // In pieces as whole: its first byte, or its first after empty lines,
    // in a segment of its own.
    for pieces in [&[&b"H"[..], b"ELLO"][..], &[b"\r\n", b"X"], &[b"HELLO"]] {
        let mut observer = Observer::new(Personality::Rfc, Bounds::STANDARD);
        let mut out = Vec::new();
        for piece in pieces {
            observer.read(Sender::Server, piece, &mut out);
        }
        assert_eq!(ambiguities(&out), [Ambiguity::StatusLineInvalid]);
        assert!(observer.ended(Sender::Server));
    }
    // One that begins a status line is read on, in as many pieces.
    let mut observer = Observer::new(Personality::Rfc, Bounds::STANDARD);
    let mut out = Vec::new();
    for piece in [&b"HT"[..], b"TP/1.1 2", b"04 N\r\n\r\n"] {
        observer.read(Sender::Server, piece, &mut out);
    }
    assert_eq!(ambiguities(&out), [Ambiguity::ResponseUnasked]);
    assert_eq!(statuses(&out), [(0, 204)]);
}

/// Verifies: REQ-IDS-24. Technique: partition. Oracle: specification.
#[test]
fn a_connection_closed_within_a_message_says_so() {
    // Within a content of a length; within chunks; within a head; at a
    // head's end alone, which is no message.
    let observed = seen(
        Personality::Rfc,
        b"POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\nabc",
        b"",
    );
    assert_eq!(ambiguities(&observed), [Ambiguity::ContentShort]);
    assert_eq!(
        contents(&observed),
        [(0, Sender::Client, b"abc".to_vec(), 3)]
    );
    let observed = seen(
        Personality::Rfc,
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
        b"",
    );
    assert_eq!(ambiguities(&observed), [Ambiguity::ContentShort]);
    let observed = seen(Personality::Rfc, b"GET / HTTP/1.1\r\nHost", b"");
    assert_eq!(ambiguities(&observed), [Ambiguity::HeadUnended]);
    // A head not ended after a request read whole is the next request's:
    // said of the exchange it begins, never of the one before.
    let observed = seen(
        Personality::Rfc,
        b"GET / HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\nHost",
        b"",
    );
    assert_eq!(said_of(&observed, 0), []);
    assert_eq!(said_of(&observed, 1), [Ambiguity::HeadUnended]);
    let observed = seen(Personality::Rfc, b"GET / HTTP/1.1\r\n\r\n\r\n", b"");
    assert_eq!(ambiguities(&observed), []);
}

/// Verifies: REQ-IDS-27, REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn what_passes_a_bound_is_said_and_a_content_kept_to_its_bound() {
    let bounds = Bounds {
        line: 20,
        head: 40,
        fields: 4,
        content: 4,
        pending: 1,
    };
    let read = |client: &[u8], server: &[u8]| {
        let mut observer = Observer::new(Personality::Rfc, bounds);
        let mut out = Vec::new();
        observer.read(Sender::Client, client, &mut out);
        observer.read(Sender::Server, server, &mut out);
        out
    };
    assert_eq!(
        ambiguities(&read(b"GET /12345678901234567890", b"")),
        [Ambiguity::HeadLong]
    );
    assert_eq!(
        ambiguities(&read(b"GET /1234567890123456 HTTP/1.1\r\n", b"")),
        [Ambiguity::HeadLong]
    );
    assert_eq!(
        ambiguities(&read(
            b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\nE: 5\r\n",
            b""
        )),
        [Ambiguity::HeadLong]
    );
    assert_eq!(
        ambiguities(&read(b"GET / HTTP/1.1\r\n\r\nGET / HTTP/1.1\r\n\r\n", b"")),
        [Ambiguity::RequestsMany]
    );
    assert_eq!(
        ambiguities(&read(
            b"GET / HTTP/1.1\r\n\r\n",
            b"HTTP/1.1 200 OK OK OK OK OK\r\n"
        )),
        [Ambiguity::HeadLong]
    );
    let out = read(b"POST / HTTP/1.1\r\nA: 1\r\n\r\n", b"");
    assert_eq!(requests(&out).len(), 1);
    // A content longer than kept: its first bytes and its whole length.
    let mut observer = Observer::new(Personality::Rfc, bounds);
    let mut out = Vec::new();
    observer.read(
        Sender::Server,
        b"HTTP/1.1 200 OK\r\n\r\n0123456789",
        &mut out,
    );
    observer.close(Sender::Server, &mut out);
    assert_eq!(contents(&out), [(0, Sender::Server, b"0123".to_vec(), 10)]);
    // A size line or trailers longer than their bound.
    let chunked = |rest: &[u8]| {
        let mut observer = Observer::new(
            Personality::Rfc,
            Bounds {
                line: 32,
                head: 64,
                ..Bounds::STANDARD
            },
        );
        let mut out = Vec::new();
        observer.read(
            Sender::Server,
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            &mut Vec::new(),
        );
        observer.read(Sender::Server, rest, &mut out);
        ambiguities(&out)
    };
    assert_eq!(chunked(&[b'0'; 33]), [Ambiguity::ChunkSizeInvalid]);
    let mut trailer = b"0\r\nA: ".to_vec();
    trailer.extend_from_slice(&[b'1'; 40]);
    assert_eq!(chunked(&trailer), [Ambiguity::HeadLong]);
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn responses_past_the_bound_of_those_that_answer_none_are_said() {
    // Past the bound of responses that answer no request, or none yet:
    // said, and the responses read no further; a request begins the
    // count again.
    let bounds = Bounds {
        pending: 1,
        ..Bounds::STANDARD
    };
    let read = |client: &[u8], server: &[u8]| {
        let mut observer = Observer::new(Personality::Rfc, bounds);
        let mut out = Vec::new();
        observer.read(Sender::Client, client, &mut out);
        observer.read(Sender::Server, server, &mut out);
        out
    };
    assert_eq!(
        ambiguities(&read(b"", b"HTTP/1.1 204 N\r\n\r\nHTTP/1.1 204 N\r\n\r\n")),
        [Ambiguity::ResponseUnasked, Ambiguity::ResponsesMany]
    );
    let out = read(
        b"GET / HTTP/1.1\r\n\r\n",
        b"HTTP/1.1 100 C\r\n\r\nHTTP/1.1 100 C\r\n\r\nHTTP/1.1 204 N\r\n\r\n",
    );
    assert_eq!(ambiguities(&out), [Ambiguity::ResponsesMany]);
    assert_eq!(statuses(&out), [(0, 100)]);
    let mut observer = Observer::new(Personality::Rfc, bounds);
    let mut out = Vec::new();
    for (sender, bytes) in [
        (Sender::Client, &b"GET / HTTP/1.1\r\n\r\n"[..]),
        (
            Sender::Server,
            b"HTTP/1.1 100 C\r\n\r\nHTTP/1.1 204 N\r\n\r\n",
        ),
        (Sender::Client, b"GET / HTTP/1.1\r\n\r\n"),
        (
            Sender::Server,
            b"HTTP/1.1 100 C\r\n\r\nHTTP/1.1 204 N\r\n\r\n",
        ),
    ] {
        observer.read(sender, bytes, &mut out);
    }
    assert_eq!(ambiguities(&out), []);
    assert_eq!(statuses(&out), [(0, 100), (0, 204), (1, 100), (1, 204)]);
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn it_holds_only_what_a_head_needs_and_gives_it_back() {
    let mut observer = Observer::new(Personality::Rfc, Bounds::STANDARD);
    let mut out = Vec::new();
    assert_eq!(observer.held(), 0);
    observer.read(Sender::Client, b"POST / HTTP/1.1\r\nContent-Len", &mut out);
    assert!(observer.held() >= 28, "{}", observer.held());
    observer.read(Sender::Client, b"gth: 100000\r\n\r\n", &mut out);
    observer.read(Sender::Client, &vec![b'x'; 100_000], &mut out);
    assert!(observer.held() < 4096, "{}", observer.held());
    assert!(!observer.ended(Sender::Client));
    assert_eq!(contents(&out)[0].3, 100_000);
}

/// Verifies: REQ-IDS-24. Technique: exhaustive. Oracle: invariant.
#[test]
fn each_ambiguity_and_personality_has_a_name_of_its_own() {
    let ambiguities = [
        Ambiguity::BareLineFeed,
        Ambiguity::BareCarriageReturn,
        Ambiguity::EmptyLinesBefore,
        Ambiguity::Folded,
        Ambiguity::FieldLineInvalid,
        Ambiguity::FieldNameWhiteSpace,
        Ambiguity::FieldNameInvalid,
        Ambiguity::FieldValueInvalid,
        Ambiguity::FieldsMany,
        Ambiguity::StartLineWhiteSpace,
        Ambiguity::TargetWhiteSpace,
        Ambiguity::TargetInvalid,
        Ambiguity::TargetFragment,
        Ambiguity::PercentNul,
        Ambiguity::PercentSeparator,
        Ambiguity::PercentU,
        Ambiguity::PercentInvalid,
        Ambiguity::Backslash,
        Ambiguity::MethodInvalid,
        Ambiguity::VersionMissing,
        Ambiguity::VersionUnusual,
        Ambiguity::HostRepeated,
        Ambiguity::HostsDiffer,
        Ambiguity::LengthAndChunked,
        Ambiguity::TransferCodingUnknown,
        Ambiguity::ChunkedTwice,
        Ambiguity::LengthInvalid,
        Ambiguity::LengthsDiffer,
        Ambiguity::LengthRepeated,
        Ambiguity::ChunkSizeWhiteSpace,
        Ambiguity::ChunkSizeInvalid,
        Ambiguity::ChunkEndMissing,
        Ambiguity::HeadLong,
        Ambiguity::StatusLineInvalid,
        Ambiguity::StatusInvalid,
        Ambiguity::ReasonInvalid,
        Ambiguity::ResponseUnasked,
        Ambiguity::RequestsMany,
        Ambiguity::ResponsesMany,
        Ambiguity::ContentShort,
        Ambiguity::HeadUnended,
    ];
    let mut words: Vec<&str> = ambiguities
        .iter()
        .map(|ambiguity| ambiguity.word())
        .collect();
    words.extend(
        [
            Personality::Rfc,
            Personality::Apache,
            Personality::Nginx,
            Personality::Iis,
        ]
        .map(Personality::word),
    );
    let count = words.len();
    words.sort_unstable();
    words.dedup();
    assert_eq!(words.len(), count);
    assert_eq!(Personality::default(), Personality::Rfc);
    assert_eq!(Bounds::default(), Bounds::STANDARD);
}

/// A method, a target of path segments and a query, and fields of
/// tokens and text: a request `atomos-http`'s strict writer writes.
fn written() -> impl Strategy<Value = (String, String, Vec<(String, String)>)> {
    (
        prop::sample::select(vec!["GET", "POST", "PUT", "DELETE", "OPTIONS"]),
        prop::collection::vec("[a-z0-9._~-]{1,8}", 0..4),
        proptest::option::of("[a-z0-9=&]{0,12}"),
        prop::collection::vec(("[A-Za-z][A-Za-z0-9-]{0,10}", "[ -~]{0,20}"), 0..6),
    )
        .prop_map(|(method, segments, query, fields)| {
            let mut target = format!("/{}", segments.join("/"));
            if let Some(query) = query {
                target.push('?');
                target.push_str(&query);
            }
            let fields = fields
                .into_iter()
                .map(|(name, value)| (name, value.trim().to_owned()))
                .filter(|(name, _)| {
                    !name.eq_ignore_ascii_case("content-length")
                        && !name.eq_ignore_ascii_case("transfer-encoding")
                        && !name.eq_ignore_ascii_case("host")
                })
                .collect();
            (method.to_owned(), target, fields)
        })
}

/// The characters a target is made of in the differential properties:
/// those of a URI's but the percent sign, whose escapes the observer reads
/// as a server does and says where two servers read them apart -- a
/// target's reading, not its grammar.
const TARGET: &[u8; 12] = b"az/.?=&:@~ \\";

/// A field line as a peer might send it: within the grammar or beside it
/// -- white space before the colon or the line, no colon, a name that is
/// no token, a control in the value, a carriage return alone -- none of
/// the fields a message's framing or its host are judged by, which the
/// framing judges, not the grammar.
fn field_line() -> impl Strategy<Value = Vec<u8>> {
    (
        prop::sample::select(vec![
            "Accept", "X-A", "a!#$", "A b", "A(b)", " A", "", "Folded",
        ]),
        prop::sample::select(vec![": ", ":", " : ", ":\t", "", "::"]),
        prop::collection::vec(
            prop::sample::select(vec![b'v', b' ', b'\t', 0xe4, 0x01, 0x7f, b'\r', b':']),
            0..6,
        ),
    )
        .prop_map(|(name, colon, value)| {
            let mut line = format!("{name}{colon}").into_bytes();
            line.extend(value);
            line
        })
}

/// The names and values of the observer's `fields`.
fn named(fields: &[Field]) -> Vec<(Vec<u8>, Vec<u8>)> {
    fields
        .iter()
        .map(|field| (field.name.clone(), field.value.clone()))
        .collect()
}

/// The names and values of the strict reader's `fields`.
fn named_strictly(fields: &crate::Fields) -> Vec<(Vec<u8>, Vec<u8>)> {
    fields
        .iter()
        .map(|field| (field.name().as_bytes().to_vec(), field.value().to_vec()))
        .collect()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-IDS-24. Technique: property. Oracle: relation.
    /// What `atomos-http`'s strict writer writes, the observer reads as
    /// its parts, with nothing said, however the bytes are split.
    #[test]
    fn a_written_request_is_read_back_whole_however_it_is_split(
        (method, target, fields) in written(),
        cuts in prop::collection::vec(any::<prop::sample::Index>(), 0..5),
    ) {
        let mut request = Request::new(RequestLine::new(&method, &target).expect("a line"));
        for (name, value) in &fields {
            request = request.with(name, value).expect("a field");
        }
        let bytes = request.written();
        let whole = seen(Personality::Rfc, &bytes, b"");
        prop_assert_eq!(ambiguities(&whole), Vec::<Ambiguity>::new());
        let head = requests(&whole)[0];
        prop_assert_eq!(&head.method, method.as_bytes());
        prop_assert_eq!(&head.target, target.as_bytes());
        prop_assert_eq!(
            head.fields.iter().map(|field| (field.name.clone(), field.value.clone())).collect::<Vec<_>>(),
            fields.iter().map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec())).collect::<Vec<_>>()
        );
        let mut cuts: Vec<usize> = cuts.iter().map(|cut| cut.index(bytes.len() + 1)).collect();
        cuts.sort_unstable();
        let mut observer = Observer::new(Personality::Rfc, Bounds::STANDARD);
        let mut split = Vec::new();
        let mut from = 0;
        for cut in cuts.into_iter().chain([bytes.len()]) {
            observer.read(Sender::Client, &bytes[from..cut], &mut split);
            from = cut;
        }
        observer.read(Sender::Server, b"", &mut split);
        observer.close(Sender::Client, &mut split);
        observer.close(Sender::Server, &mut split);
        prop_assert_eq!(split, whole);
    }

    /// Verifies: REQ-IDS-24. Technique: property. Oracle: relation.
    /// Whatever request heads the strict reader takes, one after another,
    /// the observer reads alike -- method, target, version, every field --
    /// and says nothing of: both read them by the one tokenizer, the
    /// observer only reporting what the strict reader refuses. An empty
    /// field line ends a head, and the lines after it are the next
    /// request's. Whatever the strict reader refuses, the observer says
    /// something of -- but HTTP/1.0, which the strict reader refuses by its
    /// version alone and the observer reads as it is, and line ends that
    /// hold no message ([`blank`]). Every part of the request line and
    /// of a field line comes empty or doubled often: the target is empty in
    /// half the lines that have no slash before it.
    #[test]
    fn a_request_head_the_strict_reader_takes_the_observer_reads_alike(
        line in (
            prop::sample::select(vec!["GET", "POST", "M-SEARCH", "G(T", "", "GET GET"]),
            prop::sample::select(vec![" ", "  ", "\t", ""]),
            prop::sample::select(vec!["/", ""]),
            prop_oneof![
                Just(Vec::new()),
                prop::collection::vec(prop::sample::select(TARGET.to_vec()), 1..12),
            ],
            prop::sample::select(vec![
                " HTTP/1.1", " HTTP/1.0", " http/1.1", "  HTTP/1.1", " HTTP/1.1 ", "", " ",
                " HTTP/1.1 HTTP/1.1",
            ]),
        ),
        fields in prop::collection::vec(field_line(), 0..5),
        ends in prop::sample::select(vec!["\r\n", "\n"]),
    ) {
        let (method, gap, slash, target, version) = line;
        let mut bytes = format!("{method}{gap}{slash}").into_bytes();
        bytes.extend(target);
        bytes.extend_from_slice(version.as_bytes());
        bytes.extend_from_slice(b"\r\n");
        for field in &fields {
            bytes.extend_from_slice(field);
            bytes.extend_from_slice(ends.as_bytes());
        }
        bytes.extend_from_slice(b"\r\n");
        let (strict, taken, refusal) = strictly(&bytes);
        let saw = seen(Personality::Rfc, &bytes, b"");
        let heads = requests(&saw);
        for (exchange, strict) in strict.iter().enumerate() {
            prop_assert_eq!(said_of(&saw, exchange), Vec::<Ambiguity>::new());
            let head = heads[exchange];
            prop_assert_eq!(&head.method, strict.method().as_bytes());
            prop_assert_eq!(&head.target, strict.target().as_bytes());
            prop_assert_eq!(head.version.as_deref(), Some(&b"HTTP/1.1"[..]));
            prop_assert_eq!(named(&head.fields), named_strictly(strict.fields()));
        }
        let spoken = strict.is_empty() && version == " HTTP/1.0" && refusal == Some(crate::Error::Version);
        if refusal.is_some() && !spoken && !blank(&bytes[taken..]) {
            prop_assert!(!said_of(&saw, strict.len()).is_empty());
        }
    }

    /// Verifies: REQ-IDS-24. Technique: property. Oracle: relation.
    /// Whatever response head the strict reader takes, the observer reads
    /// alike -- status, reason, every field -- and says nothing of, its
    /// bytes alone: an empty field line ends the head, and what follows is
    /// a content or the next response, not this head; whatever it
    /// refuses, the observer says something of the first response -- but
    /// HTTP/1.0, refused by its version alone, and line ends that hold no
    /// message ([`blank`]). Every part of the status line comes empty
    /// or doubled often.
    #[test]
    fn a_response_head_the_strict_reader_takes_the_observer_reads_alike(
        line in (
            prop::sample::select(vec!["HTTP/1.1", "HTTP/1.0", " HTTP/1.1", "HTTP/1.1x", "", "HTTP/1.1 HTTP/1.1"]),
            prop::sample::select(vec![" ", "  ", "\t", ""]),
            prop::sample::select(vec!["200", "404", "599", "100", "2x0", "20", "600", "", "200 200"]),
            prop::sample::select(vec!["", " ", "\t", "  "]),
            prop::collection::vec(prop::sample::select(vec![b'O', b'K', b' ', b'\t', 0xe4, 0x01]), 0..6),
        ),
        fields in prop::collection::vec(field_line(), 0..5),
    ) {
        let (version, gap, status, separator, reason) = line;
        let mut bytes = format!("{version}{gap}{status}{separator}").into_bytes();
        bytes.extend(reason);
        bytes.extend_from_slice(b"\r\n");
        for field in &fields {
            bytes.extend_from_slice(field);
            bytes.extend_from_slice(b"\r\n");
        }
        bytes.extend_from_slice(b"\r\n");
        let read = crate::Response::read(&bytes, &crate::Limits::STANDARD);
        if let Ok(Some(strict)) = read {
            let saw = seen(Personality::Rfc, b"GET / HTTP/1.1\r\n\r\n", &bytes[..strict.length]);
            prop_assert_eq!(ambiguities(&saw), Vec::<Ambiguity>::new());
            let head = saw.iter().find_map(|seen| match seen {
                Observed::Response { head, .. } => Some(head),
                _ => None,
            });
            let head = head.expect("a response");
            prop_assert_eq!(&head.version, b"HTTP/1.1");
            prop_assert_eq!(head.status, strict.head.status());
            prop_assert_eq!(&head.reason[..], strict.head.line().reason());
            prop_assert_eq!(named(&head.fields), named_strictly(strict.head.fields()));
        } else if read.is_err()
            && !(version == "HTTP/1.0" && matches!(read, Err(crate::Error::Version)))
            && !blank(&bytes)
        {
            let saw = seen(Personality::Rfc, b"GET / HTTP/1.1\r\n\r\n", &bytes);
            prop_assert!(!said_of(&saw, 0).is_empty());
        }
    }

    /// Verifies: REQ-IDS-24. Technique: property. Oracle: invariant.
    /// No bytes make the observer panic, from either side, split
    /// anywhere.
    #[test]
    fn any_bytes_are_read_or_said_never_a_panic(
        client in prop::collection::vec(any::<u8>(), 0..300),
        server in prop::collection::vec(any::<u8>(), 0..300),
        cut in any::<prop::sample::Index>(),
        personality in prop::sample::select(vec![Personality::Rfc, Personality::Apache, Personality::Nginx, Personality::Iis]),
    ) {
        let mut observer = Observer::new(personality, Bounds::STANDARD);
        let mut out = Vec::new();
        let at = cut.index(client.len() + 1);
        observer.read(Sender::Client, &client[..at], &mut out);
        observer.read(Sender::Server, &server, &mut out);
        observer.read(Sender::Client, &client[at..], &mut out);
        observer.close(Sender::Client, &mut out);
        observer.close(Sender::Server, &mut out);
    }
}
