// SPDX-License-Identifier: Apache-2.0

//! How the one HTTPS client reads an answer's head and frames its body,
//! against a server of plain HTTP of the test's own at the loopback that
//! writes each answer byte for byte and counts the requests each of its
//! connections carried: an answer whose body is framed in more than one
//! way, or in none the client reads, refused with its connection closed
//! (RFC 9112 section 6.3); and where the HTTP library's reading of a head
//! is laxer than `atomos-http`'s, today's answer, each held so that the
//! day it changes is seen (roadmap M3.261).

use std::fmt::Write as _;
use std::io::{BufReader, Write as _};
use std::net::TcpListener;
use std::thread::JoinHandle;

use atomos_cryptography::tls::Uninterrupted;
use atomos_https::{Client, Configuration, Error, Timeouts, Unframed};
use atomos_testkit::timeout::Timeout;

/// The test's server: its base address, and its thread, which hands back
/// how many requests each connection carried, in the order they were
/// made. Each connection of `connections` writes its answers in turn, each
/// after a request's head, and then waits for one more request -- counted,
/// and never answered -- or for the client to close it.
fn counting_server(connections: Vec<Vec<Vec<u8>>>) -> (String, JoinHandle<Vec<usize>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = listener.local_addr().expect("its address").port();
    let thread = std::thread::spawn(move || {
        connections
            .into_iter()
            .map(|answers| {
                let (stream, _) = listener.accept().expect("a connection");
                let within = Timeout::Answer.duration();
                let mut reader = BufReader::new(Uninterrupted::new(
                    stream.try_clone().expect("a clone"),
                    within,
                ));
                let mut writer = Uninterrupted::new(stream, within);
                let mut asked = 0;
                for answer in answers {
                    if !headed(&mut reader) {
                        return asked;
                    }
                    asked += 1;
                    writer.write_all(&answer).expect("answered");
                }
                asked + usize::from(headed(&mut reader))
            })
            .collect()
    });
    (format!("http://127.0.0.1:{port}/"), thread)
}

/// Whether a request's head was read whole from `reader`: none where the
/// client closed the connection first.
fn headed(reader: &mut impl std::io::BufRead) -> bool {
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return false;
        }
        if line == "\r\n" {
            return true;
        }
    }
}

/// A client given an answer's patience for the whole of each request.
fn bounded_client() -> Client {
    Client::new(Configuration {
        timeouts: Timeouts {
            whole: Some(Timeout::Answer.duration()),
            ..Timeouts::default()
        },
        ..Configuration::default()
    })
}

/// An answer of `ok`, framed by its length, its connection kept.
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

/// What `client` read of a `GET` of `address`: the body, or the error.
fn read(client: &Client, address: &str) -> Result<String, Error> {
    client
        .get(address)
        .call()
        .and_then(|mut answer| answer.text(u64::MAX))
}

// Requirement: an answer whose body could be read to two ends -- by both
// `Transfer-Encoding` and `Content-Length`, by a coding that is not
// chunked last or in HTTP/1.0, by lengths that differ or are no number --
// is refused, said as the framing it lacks, and its connection is never
// asked again: the next request opens one of its own (the coordinator,
// 2026-12-24; RFC 9112 sections 6.1 and 6.3, RFC 9110 section 8.6).
// Technique: equivalence partitioning of the framing fields, with the
// boundaries of a list (an empty element, the case of `chunked`), of the
// version, and of a status taken for an error; oracle the RFC's rules and
// the server's count of requests per connection.
#[test]
fn an_answer_framed_more_than_one_way_or_in_none_is_refused_and_its_connection_closed() {
    let rows: [(&[u8], Unframed, &str); 11] = [
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            Unframed::Both,
            "both a length and chunks",
        ),
        (
            b"HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
            Unframed::Both,
            "both, in an answer whose status is an error: the framing judged first",
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            Unframed::Coding,
            "chunked, but not last",
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            Unframed::Coding,
            "a coding before chunked, which atomos does not read",
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            Unframed::Coding,
            "two fields of codings, of which the HTTP library reads the first alone",
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nConnection: close\r\n\r\nhello",
            Unframed::Coding,
            "a coding without chunks, ended by the connection",
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: ,\r\n\r\nhello",
            Unframed::Coding,
            "a coding field of empty elements alone",
        ),
        (
            b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            Unframed::Coding,
            "chunks in HTTP/1.0, which has none",
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello",
            Unframed::Length,
            "two lengths that differ",
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 5, 6\r\n\r\nhello",
            Unframed::Length,
            "two lengths that differ, in one field",
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello",
            Unframed::Length,
            "a length that is no number of digits",
        ),
    ];
    for (answer, unframed, row) in rows {
        let (address, server) = counting_server(vec![vec![answer.to_vec()], vec![OK.to_vec()]]);
        let client = bounded_client();
        let error = read(&client, &address).expect_err(row);
        assert!(
            matches!(error, Error::Unframed(kind) if kind == unframed),
            "{row}: {}",
            atomos_error::said(&error)
        );
        assert_eq!(error.to_string(), unframed.to_string(), "{row}");
        assert_eq!(read(&client, &address).expect(row), "ok", "{row}");
        drop(client);
        assert_eq!(
            server.join().expect("the server ended"),
            [1, 1],
            "{row}: the refused answer's connection asked again"
        );
    }
}

// Requirement: an answer framed one way alone is read whole whatever its
// status or the spelling of its fields, and its connection asked again;
// and an answer that has no body -- to a `HEAD`, or of 204 or 304 -- is
// taken whatever its framing fields say, which frame nothing there (RFC
// 9112 section 6.3, rule 1).
// Technique: the valid partitions beside the refused ones above, at the
// boundaries of a list (empty elements, the case of `chunked`) and of the
// answers without a body; oracle the body and the count of requests on
// the one connection.
#[test]
fn an_answer_framed_one_way_or_without_a_body_is_read_and_its_connection_asked_again() {
    let rows: [(&str, &[u8], &str, &str); 7] = [
        (
            "GET",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: ,chunked,\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            "hello",
            "chunked, among empty elements",
        ),
        (
            "GET",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            "hello",
            "chunked, in another case",
        ),
        (
            "GET",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\nhello",
            "hello",
            "a length said twice alike",
        ),
        (
            "GET",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            "",
            "an empty body",
        ),
        (
            "HEAD",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
            "",
            "a HEAD's answer, with both fields",
        ),
        (
            "GET",
            b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: gzip\r\n\r\n",
            "",
            "204, with a coding",
        ),
        (
            "GET",
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
            "",
            "304, with both fields",
        ),
    ];
    for (method, answer, body, row) in rows {
        let (address, server) = counting_server(vec![vec![answer.to_vec(), OK.to_vec()]]);
        let client = bounded_client();
        let asked = match method {
            "HEAD" => client.head(&address),
            _ => client.get(&address),
        };
        let read_first = asked.call().and_then(|mut answer| answer.text(u64::MAX));
        assert_eq!(read_first.expect(row), body, "{row}");
        assert_eq!(read(&client, &address).expect(row), "ok", "{row}");
        drop(client);
        assert_eq!(server.join().expect("the server ended"), [2], "{row}");
    }
}

// Requirement (roadmap M3.261, today's answer): a redirect the client
// follows is framed by the HTTP library, which reads its body and follows
// it -- the judgement above is the final answer's alone. Harmless while
// the writer of both answers is the same server, and held here so that
// the day the client follows redirects itself is seen.
// Technique: one case, the boundary of the judgement's reach; oracle the
// body of the answer redirected to.
#[test]
fn a_redirect_followed_is_framed_by_the_library_today() {
    let redirect = b"HTTP/1.1 302 Found\r\nLocation: /next\r\nConnection: close\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let (address, server) = counting_server(vec![vec![redirect.to_vec()], vec![OK.to_vec()]]);
    let client = bounded_client();
    assert_eq!(read(&client, &address).expect("followed"), "ok");
    drop(client);
    assert_eq!(server.join().expect("the server ended"), [1, 1]);
}

// Requirement: bytes a server writes past an answer's end -- an answer
// more, unasked -- are never read as the next request's answer: the
// connection they wait on is closed, the next request asked over one of
// its own. Bytes that arrive later than the look the client takes before
// it asks again are read as the next answer; their writer is the same
// server, which could have answered so anyway (roadmap M3.261).
// Technique: one case, the tail written with the answer; oracle the count
// of requests per connection.
#[test]
fn bytes_past_an_answer_s_end_close_its_connection() {
    let tailed = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nfake";
    let (address, server) = counting_server(vec![vec![tailed.to_vec()], vec![OK.to_vec()]]);
    let client = bounded_client();
    assert_eq!(read(&client, &address).expect("the first"), "hello");
    assert_eq!(read(&client, &address).expect("the second"), "ok");
    drop(client);
    assert_eq!(server.join().expect("the server ended"), [1, 1]);
}

/// Whether an error is the refusal a row expects.
type Refusal = fn(&Error) -> bool;

/// An answer of `ok` whose head holds `fields` fields more, each of
/// `width` bytes of value, and ends each line with `end`.
fn widened(fields: usize, width: usize, end: &str) -> Vec<u8> {
    let value = "v".repeat(width);
    let fields = (0..fields).fold(String::new(), |mut head, field| {
        write!(head, "X-Field-{field}: {value}{end}").expect("a string takes any text");
        head
    });
    format!("HTTP/1.1 200 OK{end}Content-Length: 2{end}{fields}{end}ok").into_bytes()
}

// Requirement (roadmap M3.261, today's answers): where the HTTP library
// reads a head more laxly than `atomos-http` -- a line ended by a line
// feed alone (RFC 9112 section 2.2), more than `atomos-http`'s 100 fields,
// a line longer than its 8 KiB -- the client takes the answer today; where
// it is as strict -- a folded field (RFC 9112 section 5.2), its own bounds
// of 128 fields and a 64 KiB head -- it refuses it. Each held, so that the
// day the client's heads are read by `atomos-http` is seen.
// Technique: boundary-value analysis at each limit, and one case of each
// line ending's partition; oracle the body read, or the kind of the
// refusal.
#[test]
fn the_client_reads_a_head_as_the_library_reads_it_today() {
    let taken: [(Vec<u8>, &str); 4] = [
        (widened(0, 0, "\n"), "lines ended by a line feed alone"),
        (widened(100, 8, "\r\n"), "101 fields"),
        (widened(1, 9 * 1024, "\r\n"), "a field of 9 KiB"),
        (widened(127, 8, "\r\n"), "128 fields"),
    ];
    for (answer, row) in taken {
        let (address, server) = counting_server(vec![vec![answer]]);
        assert_eq!(read(&bounded_client(), &address).expect(row), "ok", "{row}");
        server.join().expect("the server ended");
    }
    let folded = b"HTTP/1.1 200 OK\r\nX-Folded: a\r\n b\r\nContent-Length: 2\r\n\r\nok".to_vec();
    let refused: [(Vec<u8>, Refusal, &str); 3] = [
        (
            folded,
            |error| matches!(error, Error::Protocol),
            "a folded field",
        ),
        (
            widened(128, 8, "\r\n"),
            |error| matches!(error, Error::Protocol),
            "129 fields",
        ),
        (
            widened(9, 8 * 1024, "\r\n"),
            |error| matches!(error, Error::HeadTooLong),
            "a head of more than 64 KiB",
        ),
    ];
    for (answer, kind, row) in refused {
        let (address, server) = counting_server(vec![vec![answer]]);
        let error = read(&bounded_client(), &address).expect_err(row);
        assert!(kind(&error), "{row}: {}", atomos_error::said(&error));
        server.join().expect("the server ended");
    }
}

/// The requests a server of the test's own read on `count` connections,
/// each read to the end of its chunked body and answered `ok`, its
/// connection closed: its base address, and its thread, which hands back
/// each request's bytes.
fn chunk_reading_server(count: usize) -> (String, JoinHandle<Vec<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = listener.local_addr().expect("its address").port();
    let thread = std::thread::spawn(move || {
        (0..count)
            .map(|_| {
                let (stream, _) = listener.accept().expect("a connection");
                let mut stream = Uninterrupted::new(stream, Timeout::Answer.duration());
                let mut asked = Vec::new();
                let mut buffer = [0; 1024];
                while !asked.ends_with(b"\r\n0\r\n\r\n") {
                    let read = std::io::Read::read(&mut stream, &mut buffer).expect("read");
                    assert_ne!(read, 0, "the request ended early");
                    asked.extend_from_slice(&buffer[..read]);
                }
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .expect("answered");
                asked
            })
            .collect()
    });
    (format!("http://127.0.0.1:{port}/"), thread)
}

// Requirement: a body streamed is copied into the request as it is read,
// never held whole -- in chunks (RFC 9112 section 7.1), as a document a
// printer is sent goes (decision 0249) -- by a method with a body and by
// one without alike. Technique: specification; oracle the request's bytes
// as the server read them, and the answer.
#[test]
fn a_body_streamed_is_sent_in_chunks_as_it_is_read() {
    let (base, server) = chunk_reading_server(2);
    let client = bounded_client();
    for request in [client.post(&base), client.get(&base)] {
        let mut answer = request.stream(&mut &b"a document"[..]).expect("answered");
        assert_eq!(answer.text(2).expect("its body"), "ok");
    }
    let asked = server.join().expect("the server");
    for (request, method) in asked.iter().zip(["POST", "GET"]) {
        let text = String::from_utf8_lossy(request).to_ascii_lowercase();
        assert!(text.starts_with(&method.to_ascii_lowercase()), "{text}");
        assert!(
            text.contains("\r\ntransfer-encoding: chunked\r\n"),
            "{text}"
        );
        assert!(
            text.ends_with("\r\n\r\na\r\na document\r\n0\r\n\r\n"),
            "{text}"
        );
    }
}
