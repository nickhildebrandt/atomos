// SPDX-License-Identifier: Apache-2.0

//! HTTP's buffers made from the observer's reading: every buffer of a
//! request and a response, a response's content coding decoded within its
//! bound, and every flow within its budget.

use std::io::Write as _;

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Gzip;
use atomos_budget::{Budget, Limits};
use atomos_http::observer::{Ambiguity, Personality};

use super::Flow;
use crate::buffer::{Buffer, Inspected};
use crate::event::Event;
use crate::{Bounds, Direction, Output};

/// The events of `out`, without where each was seen.
fn events(out: &Output) -> Vec<Event> {
    out.events.iter().map(|noted| noted.event).collect()
}

/// What a flow of `personality` makes of `client`'s bytes, then of
/// `server`'s, then of the server's close.
fn flow(personality: Personality, client: &[u8], server: &[u8]) -> Output {
    let mut flow = Flow::with(
        Budget::new(Limits::UNLIMITED),
        Bounds::STANDARD,
        personality,
    );
    let mut out = Output::default();
    flow.read(Direction::ToServer, client, &mut out);
    flow.read(Direction::ToClient, server, &mut out);
    flow.close(Direction::ToClient, &mut out);
    out
}

/// The bytes of every buffer `buffer` of `direction` in `out`, in order.
fn buffers(out: &Output, direction: Direction, buffer: Buffer) -> Vec<String> {
    out.buffers
        .iter()
        .filter(|inspected| inspected.direction == direction && inspected.buffer == buffer)
        .map(|inspected| String::from_utf8_lossy(&inspected.bytes).into_owned())
        .collect()
}

/// `bytes` compressed by gzip.
fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = Encoder::new(Encoding::Gzip(Gzip(6)), Vec::new()).expect("an encoder");
    encoder.write_all(bytes).expect("written");
    encoder.finish().expect("finished")
}

/// `bytes` as one stored block of raw deflate (RFC 1951 section 3.2.4).
fn stored(bytes: &[u8]) -> Vec<u8> {
    let length = u16::try_from(bytes.len()).expect("short");
    let mut out = vec![1];
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&(!length).to_le_bytes());
    out.extend_from_slice(bytes);
    out
}

/// `bytes` in zlib's format (RFC 1950): a header, a stored block and the
/// Adler-32 of the bytes.
fn zlib(bytes: &[u8]) -> Vec<u8> {
    let (mut a, mut b) = (1_u32, 0_u32);
    for &byte in bytes {
        a = (a + u32::from(byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    let mut out = vec![0x78, 0x01];
    out.extend(stored(bytes));
    out.extend_from_slice(&(b << 16 | a).to_be_bytes());
    out
}

/// A response of `coding` whose content is `content`.
fn coded(coding: &str, content: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: {coding}\r\nContent-Length: {}\r\n\r\n",
        content.len()
    )
    .into_bytes();
    response.extend_from_slice(content);
    response
}

/// Verifies: REQ-IDS-26. Technique: scenario. Oracle: specification.
#[test]
fn a_request_and_its_response_give_every_buffer_of_their_heads() {
    let out = flow(
        Personality::Rfc,
        b"GET /a/../b%41?x=1 HTTP/1.1\r\nHost: Www.Example.test:8080\r\nUser-Agent: agent\r\n\
          Cookie: c=1\r\nAccept: */*\r\nAccept-Encoding: gzip\r\nAccept-Language: de\r\n\
          Referer: http://r.test/\r\nConnection: close\r\nX-A: 1\r\nX-A: 2\r\n\r\n",
        b"HTTP/1.1 302 Found\r\nServer: srv\r\nLocation: /elsewhere\r\nSet-Cookie: s=2\r\n\
          Content-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi",
    );
    let request = |buffer| buffers(&out, Direction::ToServer, buffer);
    let response = |buffer| buffers(&out, Direction::ToClient, buffer);
    assert_eq!(request(Buffer::HttpMethod), ["GET"]);
    assert_eq!(request(Buffer::HttpUri), ["/bA?x=1"]);
    assert_eq!(request(Buffer::HttpUriRaw), ["/a/../b%41?x=1"]);
    assert_eq!(request(Buffer::HttpProtocol), ["HTTP/1.1"]);
    assert_eq!(
        request(Buffer::HttpRequestLine),
        ["GET /a/../b%41?x=1 HTTP/1.1"]
    );
    assert_eq!(request(Buffer::HttpHost), ["www.example.test"]);
    assert_eq!(request(Buffer::HttpHostRaw), ["Www.Example.test:8080"]);
    assert_eq!(request(Buffer::HttpUserAgent), ["agent"]);
    assert_eq!(request(Buffer::HttpCookie), ["c=1"]);
    assert_eq!(request(Buffer::HttpAccept), ["*/*"]);
    assert_eq!(request(Buffer::HttpAcceptEnc), ["gzip"]);
    assert_eq!(request(Buffer::HttpAcceptLang), ["de"]);
    assert_eq!(request(Buffer::HttpReferer), ["http://r.test/"]);
    assert_eq!(request(Buffer::HttpConnection), ["close"]);
    assert_eq!(
        request(Buffer::HttpHeaderNames),
        [
            "\r\nHost\r\nUser-Agent\r\nCookie\r\nAccept\r\nAccept-Encoding\r\nAccept-Language\r\nReferer\r\nConnection\r\nX-A\r\n\r\n"
        ]
    );
    assert!(request(Buffer::HttpHeader)[0].ends_with("Connection: close\r\nX-A: 1, 2\r\n"));
    assert!(request(Buffer::HttpHeaderRaw)[0].ends_with("X-A: 1\r\nX-A: 2\r\n\r\n"));
    assert!(request(Buffer::HttpStart)[0].starts_with("GET /a/../b%41?x=1 HTTP/1.1\r\nHost: "));
    assert_eq!(request(Buffer::HttpRequestHeader).len(), 9);
    assert_eq!(request(Buffer::HttpRequestHeader)[8], "X-A: 1, 2");
    assert_eq!(response(Buffer::HttpStatusCode), ["302"]);
    assert_eq!(response(Buffer::HttpStatusMessage), ["Found"]);
    assert_eq!(response(Buffer::HttpResponseLine), ["HTTP/1.1 302 Found"]);
    assert_eq!(response(Buffer::HttpProtocol), ["HTTP/1.1"]);
    assert_eq!(response(Buffer::HttpServer), ["srv"]);
    assert_eq!(response(Buffer::HttpLocation), ["/elsewhere"]);
    assert_eq!(response(Buffer::HttpCookie), ["s=2"]);
    assert_eq!(response(Buffer::HttpContentType), ["text/plain"]);
    assert_eq!(response(Buffer::HttpContentLen), ["2"]);
    assert_eq!(response(Buffer::HttpResponseHeader).len(), 5);
    assert_eq!(response(Buffer::HttpResponseBody), ["hi"]);
    assert_eq!(response(Buffer::FileData), ["hi"]);
    assert_eq!(events(&out), []);
    assert!(
        out.buffers
            .iter()
            .all(|inspected| inspected.transaction == 0)
    );
}

/// Verifies: REQ-IDS-24, REQ-IDS-26. Technique: partition. Oracle: specification.
#[test]
fn a_request_s_content_and_its_ambiguities_are_handed_on() {
    let out = flow(
        Personality::Iis,
        b"POST /A\\B HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc",
        b"",
    );
    assert_eq!(
        buffers(&out, Direction::ToServer, Buffer::HttpUri),
        ["/a/b"]
    );
    assert_eq!(
        buffers(&out, Direction::ToServer, Buffer::HttpRequestBody),
        ["abc"]
    );
    assert_eq!(
        events(&out),
        [
            Event::Http(Ambiguity::TargetInvalid),
            Event::Http(Ambiguity::Backslash),
            Event::Http(Ambiguity::LengthRepeated)
        ]
    );
    // A request of no host, no version.
    let out = flow(Personality::Rfc, b"GET /\r\n\r\n", b"");
    assert_eq!(
        buffers(&out, Direction::ToServer, Buffer::HttpProtocol),
        [""]
    );
    assert_eq!(
        buffers(&out, Direction::ToServer, Buffer::HttpHost),
        [] as [String; 0]
    );
    assert_eq!(
        buffers(&out, Direction::ToServer, Buffer::HttpHostRaw),
        [] as [String; 0]
    );
    // The default reading is RFC 3986's.
    let mut flow = Flow::new(Budget::new(Limits::UNLIMITED), Bounds::STANDARD);
    let mut out = Output::default();
    flow.read(Direction::ToServer, b"GET //a HTTP/1.1\r\n\r\n", &mut out);
    assert_eq!(buffers(&out, Direction::ToServer, Buffer::HttpUri), ["//a"]);
}

/// Verifies: REQ-IDS-27. Technique: partition. Oracle: specification.
#[test]
fn a_response_s_content_coding_is_decoded_for_its_body_and_file() {
    let content = b"the content of a file".repeat(40);
    for (coding, coded_content) in [
        ("gzip", gzip(&content)),
        ("x-gzip", gzip(&content)),
        ("deflate", zlib(&content)),
        ("deflate", stored(&content)),
        ("gzip, gzip", gzip(&gzip(&content))),
        ("identity", content.clone()),
    ] {
        let out = flow(
            Personality::Rfc,
            b"GET / HTTP/1.1\r\n\r\n",
            &coded(coding, &coded_content),
        );
        assert_eq!(
            buffers(&out, Direction::ToClient, Buffer::FileData),
            [String::from_utf8_lossy(&content)],
            "{coding}"
        );
        assert_eq!(
            buffers(&out, Direction::ToClient, Buffer::HttpResponseBody),
            [String::from_utf8_lossy(&content)],
            "{coding}"
        );
        assert!(out.events.is_empty(), "{coding}: {:?}", out.events);
    }
}

/// Verifies: REQ-IDS-27. Technique: boundary. Oracle: specification.
#[test]
fn a_content_that_does_not_decode_or_passes_its_bound_keeps_what_decoded() {
    let content = b"0123456789".repeat(100);
    // Cut short: what decoded, and said.
    let whole = gzip(&content);
    let out = flow(
        Personality::Rfc,
        b"GET / HTTP/1.1\r\n\r\n",
        &coded("gzip", &whole[..whole.len() - 12]),
    );
    assert_eq!(events(&out), [Event::HttpBodyUndecoded]);
    assert!(
        content.starts_with(buffers(&out, Direction::ToClient, Buffer::FileData)[0].as_bytes())
    );
    // A coding the observer does not decode: kept as it came.
    let out = flow(
        Personality::Rfc,
        b"GET / HTTP/1.1\r\n\r\n",
        &coded("br", b"\x0b\x02"),
    );
    assert_eq!(events(&out), [Event::HttpCodingUnknown]);
    assert_eq!(
        buffers(&out, Direction::ToClient, Buffer::FileData).len(),
        1
    );
    // Past the bound of what it decodes to.
    let bounds = Bounds {
        decoded: atomos_archive_decoder::Bounds {
            expanded_bytes: 100,
            memory_bytes: 256 << 10,
        },
        ..Bounds::STANDARD
    };
    let mut bounded = Flow::with(Budget::new(Limits::UNLIMITED), bounds, Personality::Rfc);
    let mut out = Output::default();
    bounded.read(Direction::ToServer, b"GET / HTTP/1.1\r\n\r\n", &mut out);
    bounded.read(
        Direction::ToClient,
        &coded("gzip", &gzip(&content)),
        &mut out,
    );
    assert_eq!(events(&out), [Event::HttpBodyCut]);
    assert_eq!(
        buffers(&out, Direction::ToClient, Buffer::FileData)[0].len(),
        100
    );
    // A content longer than the observer keeps, of a request and of a
    // response.
    let bounds = Bounds {
        http: atomos_http::observer::Bounds {
            content: 4,
            ..atomos_http::observer::Bounds::STANDARD
        },
        ..Bounds::STANDARD
    };
    let mut bounded = Flow::with(Budget::new(Limits::UNLIMITED), bounds, Personality::Rfc);
    let mut out = Output::default();
    bounded.read(
        Direction::ToServer,
        b"POST / HTTP/1.1\r\nContent-Length: 6\r\n\r\n123456",
        &mut out,
    );
    bounded.read(
        Direction::ToClient,
        b"HTTP/1.1 200 OK\r\n\r\nabcdef",
        &mut out,
    );
    bounded.close(Direction::ToClient, &mut out);
    assert_eq!(events(&out), [Event::HttpBodyCut, Event::HttpBodyCut]);
    assert_eq!(
        buffers(&out, Direction::ToServer, Buffer::HttpRequestBody),
        ["1234"]
    );
    assert_eq!(
        buffers(&out, Direction::ToClient, Buffer::HttpResponseBody),
        ["abcd"]
    );
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_flow_whose_budget_is_spent_is_read_no_further() {
    // Work: fewer units than the bytes handed.
    let mut flow = Flow::new(
        Budget::new(Limits {
            bytes: u64::MAX,
            work: 10,
        }),
        Bounds::STANDARD,
    );
    let mut out = Output::default();
    flow.read(Direction::ToServer, b"GET / HTTP/1.1\r\n\r\n", &mut out);
    assert_eq!(events(&out), [Event::Exhausted]);
    flow.read(Direction::ToServer, b"GET / HTTP/1.1\r\n\r\n", &mut out);
    flow.close(Direction::ToServer, &mut out);
    assert_eq!(events(&out), [Event::Exhausted]);
    assert_eq!(out.buffers, []);
    // Memory: too little for what the observer may hold.
    let mut flow = Flow::new(
        Budget::new(Limits {
            bytes: 16,
            work: u64::MAX,
        }),
        Bounds::STANDARD,
    );
    let mut out = Output::default();
    flow.read(Direction::ToServer, b"GET / HTTP/1.1\r\n\r\n", &mut out);
    assert_eq!(events(&out), [Event::Exhausted]);
    // A decoding: its memory reserved before it decodes, what it gave
    // spent as work.
    let content = b"0123456789".repeat(1000);
    let response = coded("gzip", &gzip(&content));
    for (limits, buffers_given) in [
        (
            Limits {
                bytes: 200 << 10,
                work: u64::MAX,
            },
            0,
        ),
        (
            Limits {
                bytes: u64::MAX,
                work: (response.len() + 100) as u64,
            },
            0,
        ),
        (
            Limits {
                bytes: u64::MAX,
                work: (response.len() + 100 + content.len()) as u64,
            },
            2,
        ),
    ] {
        let mut flow = Flow::new(Budget::new(limits), Bounds::STANDARD);
        let mut out = Output::default();
        flow.read(Direction::ToServer, b"GET / HTTP/1.1\r\n\r\n", &mut out);
        flow.read(Direction::ToClient, &response, &mut out);
        let decoded = out
            .buffers
            .iter()
            .filter(|inspected| inspected.direction == Direction::ToClient)
            .filter(|inspected| {
                matches!(
                    inspected.buffer,
                    Buffer::FileData | Buffer::HttpResponseBody
                )
            })
            .count();
        assert_eq!(decoded, buffers_given, "{limits:?}");
        assert_eq!(
            events(&out),
            if buffers_given == 0 {
                vec![Event::Exhausted]
            } else {
                Vec::new()
            },
            "{limits:?}"
        );
    }
}

/// Verifies: REQ-IDS-27, REQ-IDS-32. Technique: partition. Oracle: specification.
#[test]
fn a_response_s_codings_are_its_own_and_no_more_than_their_bound() {
    let content = b"the content of a file".repeat(40);
    // More codings than are decoded: kept as it came, and said.
    let thrice = gzip(&gzip(&gzip(&content)));
    let out = flow(
        Personality::Rfc,
        b"GET / HTTP/1.1\r\n\r\n",
        &coded("gzip, gzip, gzip", &thrice),
    );
    assert_eq!(events(&out), [Event::HttpBodyUndecoded]);
    assert_eq!(
        buffers(&out, Direction::ToClient, Buffer::FileData),
        [String::from_utf8_lossy(&thrice)]
    );
    // The codings of a response with no content are not the next one's.
    let out = flow(
        Personality::Rfc,
        b"HEAD / HTTP/1.1\r\n\r\nGET / HTTP/1.1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 9\r\n\r\n\
          HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nplain",
    );
    assert!(out.events.is_empty(), "{:?}", out.events);
    assert_eq!(
        buffers(&out, Direction::ToClient, Buffer::FileData),
        ["plain"]
    );
    // An interim answer names no codings of the final one's; chunks and
    // their trailers are the content the codings are taken off.
    let mut chunked = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\
          Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"
        .to_vec();
    let zipped = gzip(&content);
    chunked.extend_from_slice(format!("{:x}\r\n", zipped.len()).as_bytes());
    chunked.extend_from_slice(&zipped);
    chunked.extend_from_slice(b"\r\n0\r\nX-Trailer: 1\r\n\r\n");
    let out = flow(Personality::Rfc, b"GET / HTTP/1.1\r\n\r\n", &chunked);
    assert_eq!(events(&out), []);
    assert_eq!(
        buffers(&out, Direction::ToClient, Buffer::FileData),
        [String::from_utf8_lossy(&content)]
    );
    // A coded content cut by the observer's bound: its cut said once.
    let bounds = Bounds {
        http: atomos_http::observer::Bounds {
            content: 64,
            ..atomos_http::observer::Bounds::STANDARD
        },
        ..Bounds::STANDARD
    };
    let mut bounded = Flow::with(Budget::new(Limits::UNLIMITED), bounds, Personality::Rfc);
    let mut out = Output::default();
    bounded.read(Direction::ToServer, b"GET / HTTP/1.1\r\n\r\n", &mut out);
    let noise: Vec<u8> = (0..4000_u32).map(|at| (at * 7919 % 251) as u8).collect();
    bounded.read(Direction::ToClient, &coded("gzip", &gzip(&noise)), &mut out);
    assert_eq!(events(&out), [Event::HttpBodyCut]);
}

/// Verifies: REQ-IDS-26. Technique: scenario. Oracle: specification.
#[test]
fn every_response_of_a_pipeline_names_its_own_exchange() {
    let out = flow(
        Personality::Rfc,
        b"GET /1 HTTP/1.1\r\n\r\nGET /2 HTTP/1.1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\nHTTP/1.1 404 Not Found\r\n\r\nno",
    );
    let codes: Vec<(u64, Vec<u8>)> = out
        .buffers
        .iter()
        .filter(|inspected| inspected.buffer == Buffer::HttpStatusCode)
        .map(
            |Inspected {
                 transaction, bytes, ..
             }| (*transaction, bytes.clone()),
        )
        .collect();
    assert_eq!(codes, [(0, b"200".to_vec()), (1, b"404".to_vec())]);
    assert_eq!(buffers(&out, Direction::ToClient, Buffer::FileData), ["no"]);
}
