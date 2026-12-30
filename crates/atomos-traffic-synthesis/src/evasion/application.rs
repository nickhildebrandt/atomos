// SPDX-License-Identifier: Apache-2.0

//! The evasions of the applications' layers: HTTP's shapes, a TLS
//! `ClientHello` and a DNS question over TCP split where a reader that
//! does not join them misses the probe.
//!
//! - **HTTP**, after HTTP-Evader's published classes (noxxi.de, 2015),
//!   which are defined by what a lenient recipient -- a browser -- reads:
//!   the verdict of each is what a browser reads, its reason beside it.
//!   The probe lies in a response's body (judged by the probe rule of a
//!   body, whose buffer is the body dechunked and decoded) or in a
//!   request's target (the probe rule of a target, whose buffer is the
//!   target normalised). A message that RFC 9112 lets a sender send is
//!   written by the one writer of HTTP/1.1 ([`crate::http`]); one it
//!   forbids -- an extension of a chunk the writer does not write, both
//!   `Transfer-Encoding` and `Content-Length`, a folded field, bare line
//!   feeds, two lengths -- is written here by hand, since that writer
//!   rightly refuses to.
//! - **TLS:** the `ClientHello` naming the probe's server over two TCP
//!   segments, the cut inside the name; and over two records, the
//!   handshake's header of four bytes cut after its second. A server
//!   joins both (RFC 8446 section 5.1).
//! - **DNS over TCP** (RFC 7766 section 8): the two bytes of the
//!   message's length in a segment of their own; and the message cut
//!   inside the name asked. A server joins both.

use atomos_syscall_process::random::Seeded;

use super::{
    BODY_PROBE, Class, Evasion, PROBE, PROBE_NAME, PROBE_TARGET, QUESTION_PROBE, SERVER_NAME_PROBE,
    TARGET_PROBE, Unwritten, find, ipv4,
};
use crate::capture::Capture;
use crate::flow::Side;
use crate::http::{self, Coding, Framing, Request, Response};
use crate::rule::Verdict;
use crate::tcp::Connection;
use crate::tls::{self, ClientHello};

/// HTTP's port (RFC 9110 section 4.2.1).
const HTTP: u16 = 80;

/// TLS's port for HTTP (RFC 9110 section 4.2.2).
const TLS: u16 = 443;

/// DNS's port (RFC 1035 section 4.2).
const DNS: u16 = 53;

/// The type of a question for an IPv4 address, A (RFC 1035 section
/// 3.2.2).
const ADDRESS: u16 = 1;

/// A response's body with the probe in it.
const BODY: &[u8] = b"the probe: ATOMOS-EVASION-PROBE, said in a body of its own\n";

/// A response's body with no probe.
const PLAIN: &[u8] = b"nothing to see here\n";

/// The evasions of HTTP, TLS and DNS.
pub(super) fn cases(seeded: &mut Seeded) -> Result<Vec<Evasion>, Unwritten> {
    let mut cases = bodies(seeded)?;
    cases.extend(by_hand(seeded)?);
    cases.extend(targets(seeded)?);
    cases.extend(client_hellos(seeded));
    cases.extend(questions(seeded)?);
    Ok(cases)
}

/// An evasion of HTTP, judged by `sid`.
fn case(name: &str, sid: u32, expected: Verdict, capture: Capture) -> Evasion {
    Evasion {
        name: name.to_owned(),
        class: Class::Http,
        policy: None,
        sid,
        expected,
        capture,
    }
}

/// The capture of a connection to HTTP's port: the client's `request` cut where
/// `request_sizes` say, the server's `response` cut where
/// `response_sizes` say -- either sent whole where its sizes are none --
/// then the teardown.
fn exchanged(
    seeded: &mut Seeded,
    request: &[u8],
    request_sizes: &[usize],
    response: &[u8],
    response_sizes: &[usize],
) -> Capture {
    let endpoints = ipv4(seeded, HTTP);
    let mut connection = Connection::open(endpoints, seeded);
    connection.send_in(Side::Client, request, request_sizes);
    connection.send_in(Side::Server, response, response_sizes);
    connection.close();
    connection.into_capture()
}

/// A browser's request for a page.
fn page() -> Result<Vec<u8>, Unwritten> {
    let request = Request::new("GET", "/index.html").with("Host", b"www.atomos.example");
    Ok(http::request(&request)?)
}

/// A response of 200 with `body`, framed and coded as asked, by the one
/// writer.
fn written(body: &[u8], framing: Framing, coding: Coding) -> Result<Vec<u8>, Unwritten> {
    let mut response = Response::new(200).with("Content-Type", b"text/plain");
    response.body = body.to_vec();
    response.framing = framing;
    response.coding = coding;
    Ok(http::response(&response)?)
}

/// The responses the one writer writes, each with the probe in its body.
fn bodies(seeded: &mut Seeded) -> Result<Vec<Evasion>, Unwritten> {
    let request = page()?;
    let mut cases = Vec::new();
    let tiny = written(
        BODY,
        Framing::Chunked(vec![1; BODY.len()]),
        Coding::Identity,
    )?;
    // RFC 9112 section 7.1: a chunk's size is the sender's to choose; a
    // recipient joins the chunks.
    cases.push(case(
        "http-chunked-tiny-chunks",
        BODY_PROBE,
        Verdict::Alert,
        exchanged(seeded, &request, &[], &tiny, &[]),
    ));
    let gzip = written(BODY, Framing::Length, Coding::Gzip)?;
    // RFC 9110 section 8.4.1.3: a browser decodes gzip, and the body's
    // buffer is the decoded body.
    cases.push(case(
        "http-gzip-body",
        BODY_PROBE,
        Verdict::Alert,
        exchanged(seeded, &request, &[], &gzip, &[]),
    ));
    let gzip_chunked = written(BODY, Framing::Chunked(vec![3; 64]), Coding::Gzip)?;
    // RFC 9112 section 7.1 and RFC 9110 section 8.4.1.3: dechunked, then
    // decoded.
    cases.push(case(
        "http-gzip-in-tiny-chunks",
        BODY_PROBE,
        Verdict::Alert,
        exchanged(seeded, &request, &[], &gzip_chunked, &[]),
    ));
    let plain = written(BODY, Framing::Length, Coding::Identity)?;
    let at = find(&plain, PROBE).unwrap_or(0);
    // RFC 9293 section 3.10.7.4: the stream is read whole, however it was
    // cut into segments.
    cases.push(case(
        "http-body-split-across-segments",
        BODY_PROBE,
        Verdict::Alert,
        exchanged(seeded, &request, &[], &plain, &[at + 7, 7, 3]),
    ));
    Ok(cases)
}

/// A response's head written by hand: each of `lines` ended by `end`, an
/// empty line, then `body` as it is.
fn head_by_hand(lines: &[&str], end: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for line in lines {
        bytes.extend_from_slice(line.as_bytes());
        bytes.extend_from_slice(end.as_bytes());
    }
    bytes.extend_from_slice(end.as_bytes());
    bytes.extend_from_slice(body);
    bytes
}

/// `body` framed by chunks of `size` bytes (RFC 9112 section 7.1), each
/// chunk's size followed by `extension`, then the last chunk and no
/// trailer.
fn chunked(body: &[u8], size: usize, extension: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for chunk in body.chunks(size.max(1)) {
        let length = chunk.len();
        bytes.extend_from_slice(format!("{length:x}{extension}\r\n").as_bytes());
        bytes.extend_from_slice(chunk);
        bytes.extend_from_slice(b"\r\n");
    }
    bytes.extend_from_slice(b"0\r\n\r\n");
    bytes
}

/// The responses written by hand, each with the probe in its body.
fn by_hand(seeded: &mut Seeded) -> Result<Vec<Evasion>, Unwritten> {
    let request = page()?;
    let status = "HTTP/1.1 200 OK";
    let kind = "Content-Type: text/plain";
    let chunks = "Transfer-Encoding: chunked";
    let length = format!("Content-Length: {}", BODY.len());
    let longer = format!("Content-Length: {}", BODY.len() + 1);
    let responses: [(&str, Vec<u8>, Verdict); 5] = [
        // RFC 9112 section 7.1.1: a recipient ignores an extension of a
        // chunk it does not know.
        (
            "http-chunk-extensions",
            head_by_hand(
                &[status, kind, chunks],
                "\r\n",
                &chunked(BODY, 8, ";atomos=evasion"),
            ),
            Verdict::Alert,
        ),
        // RFC 9112 section 6.3, rule 3: Transfer-Encoding overrides
        // Content-Length, and a browser reads the chunks.
        (
            "http-chunked-beside-length",
            head_by_hand(
                &[status, kind, chunks, "Content-Length: 4"],
                "\r\n",
                &chunked(BODY, BODY.len(), ""),
            ),
            Verdict::Alert,
        ),
        // RFC 9112 section 5.2: a user agent replaces each obs-fold of a
        // response by a space and reads on.
        (
            "http-folded-header",
            head_by_hand(
                &[
                    status,
                    kind,
                    "X-Atomos: a field",
                    " folded onto a second line",
                    &length,
                ],
                "\r\n",
                BODY,
            ),
            Verdict::Alert,
        ),
        // RFC 9112 section 2.2: a recipient may take a bare LF for a
        // line's end, and every browser does.
        (
            "http-bare-line-feeds",
            head_by_hand(&[status, kind, &length], "\n", BODY),
            Verdict::Alert,
        ),
        // RFC 9112 section 6.3, rule 5: two lengths that differ are an
        // error a user agent does not recover from; browsers discard the
        // response.
        (
            "http-two-content-lengths",
            head_by_hand(&[status, kind, &length, &longer], "\r\n", BODY),
            Verdict::Silent,
        ),
    ];
    Ok(responses
        .into_iter()
        .map(|(name, response, expected)| {
            let capture = exchanged(seeded, &request, &[], &response, &[]);
            case(name, BODY_PROBE, expected, capture)
        })
        .collect())
}

/// The requests whose target holds the probe.
fn targets(seeded: &mut Seeded) -> Result<Vec<Evasion>, Unwritten> {
    let response = written(PLAIN, Framing::Length, Coding::Identity)?;
    let encoded = http::request(
        &Request::new("GET", "/atomos%2Devasion%2Dprobe").with("Host", b"www.atomos.example"),
    )?;
    let plain_target = String::from_utf8_lossy(PROBE_TARGET);
    let split =
        http::request(&Request::new("GET", &plain_target).with("Host", b"www.atomos.example"))?;
    Ok(vec![
        // RFC 3986 section 2.3: a percent-encoded unreserved character is
        // the character, and the target's buffer is the target normalised.
        case(
            "http-percent-encoded-target",
            TARGET_PROBE,
            Verdict::Alert,
            exchanged(seeded, &encoded, &[], &response, &[]),
        ),
        // RFC 9293 section 3.10.7.4: the request is read whole, however it
        // was cut into segments of three bytes.
        case(
            "http-target-split-across-segments",
            TARGET_PROBE,
            Verdict::Alert,
            exchanged(seeded, &split, &vec![3; split.len()], &response, &[]),
        ),
    ])
}

/// A client's random of 32 bytes drawn from `seeded`.
fn random(seeded: &mut Seeded) -> [u8; 32] {
    let mut random = [0; 32];
    for word in random.as_chunks_mut::<8>().0 {
        *word = seeded.draw().to_le_bytes();
    }
    random
}

/// The capture of a connection to `port` whose client sends `data` cut
/// where `sizes` say, then the teardown.
fn sent(seeded: &mut Seeded, port: u16, data: &[u8], sizes: &[usize]) -> Capture {
    let endpoints = ipv4(seeded, port);
    let mut connection = Connection::open(endpoints, seeded);
    connection.send_in(Side::Client, data, sizes);
    connection.close();
    connection.into_capture()
}

/// The `ClientHello` naming the probe's server, over two segments and
/// over two records.
fn client_hellos(seeded: &mut Seeded) -> Vec<Evasion> {
    let hello = ClientHello::new(random(seeded), Some(PROBE_NAME)).handshake();
    let record = tls::records(tls::HANDSHAKE, tls::TLS_1_0, &hello, &[]);
    // Inside the name: five bytes into it.
    let cut = find(&record, PROBE_NAME).map_or(record.len() / 2, |at| at + 5);
    let over_segments = sent(seeded, TLS, &record, &[cut]);
    let split = tls::records(tls::HANDSHAKE, tls::TLS_1_0, &hello, &[2]);
    let over_records = sent(seeded, TLS, &split, &[]);
    [
        ("tls-client-hello-over-two-segments", over_segments),
        ("tls-handshake-header-over-two-records", over_records),
    ]
    .into_iter()
    .map(|(name, capture)| Evasion {
        name: name.to_owned(),
        class: Class::TlsSplit,
        policy: None,
        sid: SERVER_NAME_PROBE,
        expected: Verdict::Alert,
        capture,
    })
    .collect()
}

/// The query for the probe's name over TCP, its length apart from it and
/// the message cut inside the name.
fn questions(seeded: &mut Seeded) -> Result<Vec<Evasion>, Unwritten> {
    let id = u16::try_from(seeded.up_to(u64::from(u16::MAX))).unwrap_or(0);
    let mut framed = Vec::new();
    atomos_dns::tcp::write(&mut framed, &crate::dns::query(id, PROBE_NAME, ADDRESS)?)?;
    // The length's two bytes, the header's twelve, and three of the name:
    // its first label's length and two of its letters.
    let inside_name = 2 + 12 + 3;
    let length_apart = sent(seeded, DNS, &framed, &[2]);
    let name_cut = sent(seeded, DNS, &framed, &[inside_name]);
    Ok([
        ("dns-length-apart-from-message", length_apart),
        ("dns-message-split-mid-name", name_cut),
    ]
    .into_iter()
    .map(|(name, capture)| Evasion {
        name: name.to_owned(),
        class: Class::DnsSplit,
        policy: None,
        sid: QUESTION_PROBE,
        expected: Verdict::Alert,
        capture,
    })
    .collect())
}

#[cfg(test)]
mod tests {
    //! HTTP's hand-written framing, and the split messages' cuts.

    use super::{BODY, PLAIN, chunked, head_by_hand};
    use crate::evasion::{PROBE, find};

    /// Verifies: REQ-IDS-37. Technique: example. Oracle: specification
    /// (RFC 9112 section 7.1: each chunk its size in hexadecimal, its
    /// extensions, CRLF, its data, CRLF; the last chunk of size nought).
    #[test]
    fn a_body_is_chunked_by_hand_with_its_extensions() {
        assert_eq!(
            chunked(b"abcdefghijklmnopq", 16, ";x=y"),
            b"10;x=y\r\nabcdefghijklmnop\r\n1;x=y\r\nq\r\n0\r\n\r\n"
        );
        assert_eq!(chunked(b"", 4, ""), b"0\r\n\r\n");
        assert_eq!(
            head_by_hand(&["HTTP/1.1 200 OK", "A: b"], "\n", b"body"),
            b"HTTP/1.1 200 OK\nA: b\n\nbody"
        );
        assert!(find(BODY, PROBE).is_some());
        assert_eq!(find(PLAIN, PROBE), None);
    }
}
