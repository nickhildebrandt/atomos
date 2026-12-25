// SPDX-License-Identifier: Apache-2.0

//! A flow's application layer whole: its protocol found on any port from
//! either direction's first bytes, the bytes held while it is probed
//! handed on once it is found, each protocol's buffers, and every flow
//! within its bounds and budget.

use atomos_budget::{Budget, Limits};
use atomos_dns::message::{self, Flag, Flags, Message, Question};
use atomos_http::observer::Personality;

use crate::buffer::Buffer;
use crate::detect::{Protocol, Transport};
use crate::event::{Event, Noted};
use crate::tls::hello::ClientHello;
use crate::tls::tests::{alpn, client, server, server_name};
use crate::{Application, Bounds, Direction, Output};

/// The events of `out`, without where each was seen.
fn events(out: &Output) -> Vec<Event> {
    out.events.iter().map(|noted| noted.event).collect()
}

fn unbounded(transport: Transport) -> Application {
    Application::new(transport, Budget::new(Limits::UNLIMITED), Bounds::STANDARD)
}

/// The bytes of every buffer `buffer` in `out`, in order.
fn buffers(out: &Output, buffer: Buffer) -> Vec<Vec<u8>> {
    out.buffers
        .iter()
        .filter(|inspected| inspected.buffer == buffer)
        .map(|inspected| inspected.bytes.clone())
        .collect()
}

/// A record of TLS holding the handshake message of `kind` with `body`.
fn handshake(kind: u8, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len()).expect("short").to_be_bytes();
    let mut message = vec![kind, length[1], length[2], length[3]];
    message.extend_from_slice(body);
    let mut out = vec![22, 3, 1];
    out.extend_from_slice(&u16::try_from(message.len()).expect("short").to_be_bytes());
    out.extend_from_slice(&message);
    out
}

/// A query for `a.test`'s address, or its answer.
fn dns(response: bool) -> Vec<u8> {
    Message {
        id: 9,
        flags: Flags::default().with(Flag::Response, response),
        questions: vec![Question {
            name: "a.test".parse().expect("a name"),
            kind: message::TYPE_A,
            class: message::CLASS_IN,
        }],
        ..Message::default()
    }
    .bytes()
    .expect("written")
}

/// Verifies: REQ-IDS-23. Technique: partition. Oracle: specification.
#[test]
fn http_on_any_port_is_found_and_its_held_bytes_read_once_found() {
    let mut application = unbounded(Transport::Stream);
    let mut out = Output::default();
    application.read(Direction::ToServer, b"GE", &mut out);
    assert_eq!(application.protocol(), None);
    assert!(!application.unknown());
    application.read(Direction::ToServer, b"T /x HTTP/1.1\r\n\r\n", &mut out);
    assert_eq!(application.protocol(), Some(Protocol::Http));
    application.read(
        Direction::ToClient,
        b"HTTP/1.1 200 OK\r\n\r\nbody",
        &mut out,
    );
    application.close(Direction::ToClient, &mut out);
    assert_eq!(buffers(&out, Buffer::HttpUri), [b"/x".to_vec()]);
    assert_eq!(buffers(&out, Buffer::FileData), [b"body".to_vec()]);
    assert_eq!(events(&out), []);
}

/// Verifies: REQ-IDS-23. Technique: scenario. Oracle: specification.
#[test]
fn a_server_that_speaks_first_waits_for_its_client_and_two_protocols_are_said() {
    // The server's first bytes are no protocol read here; the client's
    // then are HTTP: both handed on, the server's said by HTTP's reading.
    let mut application = unbounded(Transport::Stream);
    let mut out = Output::default();
    application.read(Direction::ToClient, b"220 hello\r\n", &mut out);
    assert_eq!(application.protocol(), None);
    application.read(Direction::ToServer, b"GET / HTTP/1.1\r\n\r\n", &mut out);
    assert_eq!(application.protocol(), Some(Protocol::Http));
    assert!(events(&out).contains(&Event::Http(
        atomos_http::observer::Ambiguity::StatusLineInvalid
    )));
    // A client of HTTP whose server answers in TLS.
    let mut application = unbounded(Transport::Stream);
    let mut out = Output::default();
    application.read(Direction::ToServer, b"GET / HTTP/1.1\r\n\r\n", &mut out);
    application.read(Direction::ToClient, &[22, 3, 3, 0, 40, 2], &mut out);
    assert_eq!(out.events[0].event, Event::ProtocolsDisagree);
    // Only the first bytes are probed so.
    let mut later = Output::default();
    application.read(Direction::ToClient, &[22, 3, 3, 0, 40, 2], &mut later);
    assert!(!events(&later).contains(&Event::ProtocolsDisagree));
    // A server whose first bytes are HTTP's, then its client's: found by
    // the server's, the client's probed and agreeing.
    let mut application = unbounded(Transport::Stream);
    let mut out = Output::default();
    application.read(
        Direction::ToClient,
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        &mut out,
    );
    assert_eq!(application.protocol(), Some(Protocol::Http));
    application.read(Direction::ToServer, b"GET /late HTTP/1.1\r\n\r\n", &mut out);
    assert_eq!(
        events(&out),
        [Event::Http(
            atomos_http::observer::Ambiguity::ResponseUnasked
        )]
    );
    assert_eq!(buffers(&out, Buffer::HttpUri), [b"/late".to_vec()]);
}

/// Verifies: REQ-IDS-23. Technique: partition. Oracle: specification.
#[test]
fn what_is_no_protocol_read_here_is_unknown_and_read_no_further() {
    let mut application = unbounded(Transport::Stream);
    let mut out = Output::default();
    application.read(Direction::ToServer, b"SSH-2.0-x\r\n", &mut out);
    assert!(application.unknown());
    application.read(Direction::ToServer, b"GET / HTTP/1.1\r\n\r\n", &mut out);
    application.close(Direction::ToServer, &mut out);
    assert_eq!(out, Output::default());
    // A beginning that asks for more than the probe's bound: a record of
    // TLS not yet whole.
    let mut application = Application::new(
        Transport::Stream,
        Budget::new(Limits::UNLIMITED),
        Bounds {
            probe: 3,
            ..Bounds::STANDARD
        },
    );
    application.read(Direction::ToServer, &[22, 3], &mut out);
    application.read(Direction::ToServer, &[1, 0], &mut out);
    assert!(application.unknown());
    // A server's bytes past the bound.
    let mut application = Application::new(
        Transport::Stream,
        Budget::new(Limits::UNLIMITED),
        Bounds {
            probe: 3,
            ..Bounds::STANDARD
        },
    );
    application.read(Direction::ToClient, b"2200", &mut out);
    assert!(application.unknown());
    // A datagram of no DNS.
    let mut application = unbounded(Transport::Datagram);
    application.read(Direction::ToServer, b"\x01\x02", &mut out);
    assert!(application.unknown());
    assert_eq!(out, Output::default());
}

/// Verifies: REQ-IDS-23, REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_segment_longer_than_the_probe_is_probed_by_its_first_bytes_and_read_whole() {
    let bounded = || {
        Application::new(
            Transport::Stream,
            Budget::new(Limits::UNLIMITED),
            Bounds {
                probe: 8,
                ..Bounds::STANDARD
            },
        )
    };
    // The client's request found by its first eight bytes, after two held.
    let mut application = bounded();
    let mut out = Output::default();
    application.read(Direction::ToServer, b"GE", &mut out);
    application.read(
        Direction::ToServer,
        b"T /a-long-path HTTP/1.1\r\n\r\n",
        &mut out,
    );
    assert_eq!(application.protocol(), Some(Protocol::Http));
    assert_eq!(buffers(&out, Buffer::HttpUri), [b"/a-long-path".to_vec()]);
    // What may still be a protocol when the bound is reached is none --
    // but a request line not yet ended.
    let mut application = bounded();
    application.read(
        Direction::ToServer,
        &[0xff, 0xff, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0],
        &mut out,
    );
    assert!(application.unknown());
    let mut application = bounded();
    application.read(Direction::ToServer, b"PROPPATCH /x HTTP/1.1\r\n", &mut out);
    assert_eq!(application.protocol(), Some(Protocol::Http));
}

/// Verifies: REQ-IDS-23. Technique: boundary. Oracle: specification.
#[test]
fn a_request_line_padded_past_the_probe_is_read_as_http() {
    // A method the probe does not know, its line past the probe's bound:
    // whole in one segment, and in two whose first ends at the bound.
    let mut request = b"REPORT /".to_vec();
    request.extend(std::iter::repeat_n(b'a', 5000));
    request.extend_from_slice(b" HTTP/1.1\r\nHost: a.test\r\n\r\n");
    for cut in [request.len(), Bounds::STANDARD.probe, 7] {
        let mut application = unbounded(Transport::Stream);
        let mut out = Output::default();
        application.read(Direction::ToServer, &request[..cut], &mut out);
        application.read(Direction::ToServer, &request[cut..], &mut out);
        assert_eq!(application.protocol(), Some(Protocol::Http), "{cut}");
        assert_eq!(buffers(&out, Buffer::HttpMethod), [b"REPORT".to_vec()]);
        assert_eq!(events(&out), []);
    }
    // Past the line's bound the client waits, its bytes not held, for the
    // server's first bytes: they prove HTTP, and the line is said too long.
    let mut application = unbounded(Transport::Stream);
    let mut out = Output::default();
    let mut padded = b"REPORT /".to_vec();
    padded.extend(std::iter::repeat_n(b'a', Bounds::STANDARD.http.line + 10));
    application.read(Direction::ToServer, &padded, &mut out);
    application.read(Direction::ToServer, b"aaaa", &mut out);
    assert_eq!(application.protocol(), None);
    assert!(!application.unknown());
    application.read(
        Direction::ToClient,
        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
        &mut out,
    );
    assert_eq!(application.protocol(), Some(Protocol::Http));
    assert!(events(&out).contains(&Event::Http(atomos_http::observer::Ambiguity::HeadLong)));
    assert_eq!(buffers(&out, Buffer::HttpStatusCode), [b"400".to_vec()]);
}

/// Verifies: REQ-IDS-24. Technique: partition. Oracle: specification.
#[test]
fn a_flow_reads_its_targets_as_its_server_s_personality_does() {
    // IIS takes a backslash for a slash: its dot segments climb out of
    // `/scripts`, where RFC 3986 keeps the backslashes.
    let request = b"GET /scripts/..%5c..%5cwinnt/cmd.exe HTTP/1.1\r\nHost: a.test\r\n\r\n";
    for (personality, uri) in [
        (Personality::Iis, &b"/winnt/cmd.exe"[..]),
        (Personality::Rfc, b"/scripts/..\\..\\winnt/cmd.exe"),
    ] {
        let mut application = Application::with(
            Transport::Stream,
            Budget::new(Limits::UNLIMITED),
            Bounds::STANDARD,
            personality,
        );
        let mut out = Output::default();
        application.read(Direction::ToServer, request, &mut out);
        assert_eq!(
            buffers(&out, Buffer::HttpUri),
            [uri.to_vec()],
            "{personality:?}"
        );
    }
}

/// Verifies: REQ-IDS-24, REQ-IDS-28. Technique: partition. Oracle: specification.
#[test]
fn every_event_names_its_transaction_and_its_direction() {
    // A smuggling head in the third of pipelined requests, a response to
    // none, a DNS message that does not read.
    let mut application = unbounded(Transport::Stream);
    let mut out = Output::default();
    application.read(
        Direction::ToServer,
        b"GET / HTTP/1.1\r\n\r\nGET / HTTP/1.1\r\n\r\n\
          POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        &mut out,
    );
    assert_eq!(
        out.events,
        [Noted {
            transaction: 2,
            direction: Direction::ToServer,
            event: Event::Http(atomos_http::observer::Ambiguity::LengthAndChunked),
        }]
    );
    let mut application = unbounded(Transport::Stream);
    let mut out = Output::default();
    application.read(Direction::ToClient, b"HTTP/1.1 204 No\r\n\r\n", &mut out);
    assert_eq!(
        out.events,
        [Noted {
            transaction: 0,
            direction: Direction::ToClient,
            event: Event::Http(atomos_http::observer::Ambiguity::ResponseUnasked),
        }]
    );
    let mut application = unbounded(Transport::Datagram);
    let mut out = Output::default();
    application.read(Direction::ToServer, &dns(false), &mut out);
    let mut broken = dns(true);
    broken.truncate(14);
    application.read(Direction::ToClient, &broken, &mut out);
    assert_eq!(
        out.events,
        [Noted {
            transaction: 1,
            direction: Direction::ToClient,
            event: Event::DnsMalformed,
        }]
    );
}

/// Verifies: REQ-IDS-32. Technique: boundary. Oracle: specification.
#[test]
fn a_probe_whose_budget_is_spent_is_said() {
    let mut application = Application::new(
        Transport::Stream,
        Budget::new(Limits {
            bytes: 1,
            work: u64::MAX,
        }),
        Bounds::STANDARD,
    );
    let mut out = Output::default();
    application.read(Direction::ToServer, b"GE", &mut out);
    assert_eq!(events(&out), [Event::Exhausted]);
    assert!(application.unknown());
    // A datagram's probe is work too.
    let mut application = Application::new(
        Transport::Datagram,
        Budget::new(Limits {
            bytes: u64::MAX,
            work: 1,
        }),
        Bounds::STANDARD,
    );
    let mut out = Output::default();
    application.read(Direction::ToServer, &dns(false), &mut out);
    assert_eq!(events(&out), [Event::Exhausted]);
    assert!(application.unknown());
    // The other direction's first bytes, probed once the protocol is
    // found, are work too: the request's probe and reading paid, the
    // response's probe not.
    let request = b"GET / HTTP/1.1\r\n\r\n";
    let mut application = Application::new(
        Transport::Stream,
        Budget::new(Limits {
            bytes: u64::MAX,
            work: 2 * request.len() as u64,
        }),
        Bounds::STANDARD,
    );
    let mut out = Output::default();
    application.read(Direction::ToServer, request, &mut out);
    assert_eq!(application.protocol(), Some(Protocol::Http));
    application.read(Direction::ToClient, b"HTTP/1.1 200 OK\r\n\r\n", &mut out);
    assert_eq!(events(&out), [Event::Exhausted]);
    assert!(application.unknown());
}

/// Self-signed Ed25519 certificates of `CN=<name>`, serial `0x0102`,
/// valid from 2026-12-21 for a day, by name: frozen, certificates alone,
/// each key thrown away once it signed. Only atomos-pki's profiles and
/// the cryptography's own tests call the encoder, and no profile writes a
/// serial its caller chooses (decision 0346). OpenSSL 3.5.10 made each:
///
/// ```text
/// openssl genpkey -algorithm ed25519 -out key.pem
/// openssl req -x509 -new -key key.pem -subj "/CN=<name>" -set_serial 0x0102 \
///     -not_before 20261221000000Z -not_after 20261222000000Z \
///     -outform DER -out certificate.der
/// base64 -w0 certificate.der
/// ```
const CERTIFICATES: [(&str, &str); 2] = [
    (
        "leaf.test",
        "MIIBKjCB3aADAgECAgIBAjAFBgMrZXAwFDESMBAGA1UEAwwJbGVhZi50ZXN0MB4XDTI2MTIyMTAwMDAwMFoXDTI2MTIyMjAwMDAwMFowFDESMBAGA1UEAwwJbGVhZi50ZXN0MCowBQYDK2VwAyEAS3MShFEL2nHj699epkhQglfrKy5ns8+Cqns0Iti3MnGjUzBRMB0GA1UdDgQWBBQxFzfeawelKmDo1sPLq2tOY5NGkjAfBgNVHSMEGDAWgBQxFzfeawelKmDo1sPLq2tOY5NGkjAPBgNVHRMBAf8EBTADAQH/MAUGAytlcANBAPMQMdNnXeIrVhAHBYweAFQgUW4mPOXrAkdGVnrpl3DE7pNo8BEBbTEAyye7nNGvRXfmK6D3s/LTpIUjUpLUuQs=",
    ),
    (
        "root.test",
        "MIIBKjCB3aADAgECAgIBAjAFBgMrZXAwFDESMBAGA1UEAwwJcm9vdC50ZXN0MB4XDTI2MTIyMTAwMDAwMFoXDTI2MTIyMjAwMDAwMFowFDESMBAGA1UEAwwJcm9vdC50ZXN0MCowBQYDK2VwAyEARYg7A5TxhCaXD/rUN2DE4uJ4+TWLEwmny0Xl1faNE9SjUzBRMB0GA1UdDgQWBBReiV/Rne1YdcN+qh0WPVMHHWeViTAfBgNVHSMEGDAWgBReiV/Rne1YdcN+qh0WPVMHHWeViTAPBgNVHRMBAf8EBTADAQH/MAUGAytlcANBAL40FAh2+uO29iaV0KJCioeVK/IxzzpnaS2uM99iKC2cn+JYHHsYvEA6YF0PpcNSb5/nydjAToYiS9g1ZfcS5gA=",
    ),
];

/// A self-signed certificate of `name`, as DER.
fn certificate(name: &str) -> Vec<u8> {
    let (_, base64) = CERTIFICATES
        .iter()
        .find(|(named, _)| *named == name)
        .expect("a frozen certificate of the name");
    atomos_cryptography::base64::decode(base64).expect("base64")
}

/// Verifies: REQ-IDS-26, REQ-IDS-30, REQ-IDS-31. Technique: scenario. Oracle: specification.
#[test]
fn tls_gives_the_hello_s_buffers_and_the_server_s_certificate_s() {
    let hello = ClientHello {
        legacy_version: 0x0303,
        random: [1; 32],
        session: Vec::new(),
        ciphers: vec![0xc02f],
        compressions: vec![0],
        extensions: vec![server_name(b"tls.test"), alpn(&[b"h2", b"http/1.1"])],
    };
    let answer = crate::tls::hello::ServerHello {
        legacy_version: 0x0303,
        random: [2; 32],
        session: Vec::new(),
        cipher: 0xc02f,
        compression: 0,
        extensions: Vec::new(),
    };
    let leaf = certificate("leaf.test");
    let root = certificate("root.test");
    let mut list = Vec::new();
    for der in [&leaf, &root] {
        list.extend_from_slice(&u32::try_from(der.len()).expect("short").to_be_bytes()[1..]);
        list.extend_from_slice(der);
    }
    let mut chain = u32::try_from(list.len()).expect("short").to_be_bytes()[1..].to_vec();
    chain.extend(list);
    let mut application = unbounded(Transport::Stream);
    let mut out = Output::default();
    application.read(
        Direction::ToServer,
        &handshake(1, &client(&hello)),
        &mut out,
    );
    application.read(
        Direction::ToClient,
        &handshake(2, &server(&answer)),
        &mut out,
    );
    application.read(Direction::ToClient, &handshake(11, &chain), &mut out);
    application.close(Direction::ToClient, &mut out);
    assert_eq!(application.protocol(), Some(Protocol::Tls));
    assert_eq!(buffers(&out, Buffer::TlsSni), [b"tls.test".to_vec()]);
    assert_eq!(
        buffers(&out, Buffer::TlsAlpn),
        [b"h2".to_vec(), b"http/1.1".to_vec()]
    );
    assert_eq!(
        buffers(&out, Buffer::Ja3String),
        [b"771,49199,0-16,,".to_vec()]
    );
    assert_eq!(buffers(&out, Buffer::Ja3sString), [b"771,49199,".to_vec()]);
    assert!(buffers(&out, Buffer::Ja4Hash)[0].starts_with(b"t12d0102h2_"));
    assert_eq!(
        buffers(&out, Buffer::TlsCertSubject),
        [b"CN=leaf.test".to_vec()]
    );
    assert_eq!(
        buffers(&out, Buffer::TlsCertIssuer),
        [b"CN=leaf.test".to_vec()]
    );
    assert_eq!(buffers(&out, Buffer::TlsCertSerial), [b"01:02".to_vec()]);
    assert_eq!(buffers(&out, Buffer::TlsCerts), [leaf, root]);
    assert_eq!(events(&out), []);
    // A hello without a server's name gives no `tls.sni`.
    let mut application = unbounded(Transport::Stream);
    let mut out = Output::default();
    let unnamed = ClientHello {
        extensions: Vec::new(),
        ..hello
    };
    application.read(
        Direction::ToServer,
        &handshake(1, &client(&unnamed)),
        &mut out,
    );
    assert_eq!(buffers(&out, Buffer::TlsSni), Vec::<Vec<u8>>::new());
}

/// Verifies: REQ-IDS-26, REQ-IDS-28. Technique: scenario. Oracle: specification.
#[test]
fn dns_over_udp_and_tcp_gives_its_queries_and_its_messages() {
    let mut application = unbounded(Transport::Datagram);
    let mut out = Output::default();
    application.read(Direction::ToServer, &dns(false), &mut out);
    application.read(Direction::ToClient, &dns(true), &mut out);
    application.read(Direction::ToClient, &[0; 3], &mut out);
    assert_eq!(application.protocol(), Some(Protocol::Dns));
    assert_eq!(buffers(&out, Buffer::DnsQuery), [b"a.test".to_vec()]);
    assert_eq!(out.dns.len(), 2);
    assert_eq!(events(&out), [Event::DnsMalformed]);
    let transactions: Vec<u64> = out
        .buffers
        .iter()
        .map(|inspected| inspected.transaction)
        .collect();
    assert_eq!(transactions, [0]);
    let mut application = unbounded(Transport::Stream);
    let mut out = Output::default();
    let mut framed = u16::try_from(dns(false).len())
        .expect("short")
        .to_be_bytes()
        .to_vec();
    framed.extend(dns(false));
    let (first, second) = framed.split_at(7);
    application.read(Direction::ToServer, first, &mut out);
    application.read(Direction::ToServer, second, &mut out);
    assert_eq!(application.protocol(), Some(Protocol::Dns));
    assert_eq!(buffers(&out, Buffer::DnsQuery), [b"a.test".to_vec()]);
    // Datagrams past the budget's work are read no further.
    let mut application = Application::new(
        Transport::Datagram,
        Budget::new(Limits {
            bytes: u64::MAX,
            work: 40,
        }),
        Bounds::STANDARD,
    );
    let mut out = Output::default();
    application.read(Direction::ToServer, &dns(false), &mut out);
    application.read(Direction::ToServer, &dns(false), &mut out);
    assert_eq!(events(&out), [Event::Exhausted]);
    assert!(application.unknown());
}

/// Verifies: REQ-IDS-26. Technique: exhaustive. Oracle: invariant.
#[test]
fn every_buffer_and_event_has_a_name_of_its_own() {
    let buffers = [
        Buffer::HttpMethod,
        Buffer::HttpUri,
        Buffer::HttpUriRaw,
        Buffer::HttpProtocol,
        Buffer::HttpRequestLine,
        Buffer::HttpHost,
        Buffer::HttpHostRaw,
        Buffer::HttpUserAgent,
        Buffer::HttpHeader,
        Buffer::HttpHeaderRaw,
        Buffer::HttpHeaderNames,
        Buffer::HttpCookie,
        Buffer::HttpContentType,
        Buffer::HttpContentLen,
        Buffer::HttpReferer,
        Buffer::HttpAccept,
        Buffer::HttpAcceptEnc,
        Buffer::HttpAcceptLang,
        Buffer::HttpConnection,
        Buffer::HttpStart,
        Buffer::HttpRequestHeader,
        Buffer::HttpResponseHeader,
        Buffer::HttpRequestBody,
        Buffer::HttpStatusCode,
        Buffer::HttpStatusMessage,
        Buffer::HttpResponseLine,
        Buffer::HttpServer,
        Buffer::HttpLocation,
        Buffer::HttpResponseBody,
        Buffer::FileData,
        Buffer::DnsQuery,
        Buffer::TlsSni,
        Buffer::TlsCertSubject,
        Buffer::TlsCertIssuer,
        Buffer::TlsCertSerial,
        Buffer::TlsCerts,
        Buffer::TlsAlpn,
        Buffer::Ja3String,
        Buffer::Ja3sString,
        Buffer::Ja4Hash,
    ];
    let events = [
        Event::Exhausted,
        Event::ProtocolsDisagree,
        Event::Http(atomos_http::observer::Ambiguity::Folded),
        Event::HttpBodyUndecoded,
        Event::HttpBodyCut,
        Event::HttpCodingUnknown,
        Event::DnsMalformed,
        Event::DnsReservedBit,
        Event::TlsVersion2Hello,
        Event::TlsRecordType,
        Event::TlsRecordVersion,
        Event::TlsRecordLength,
        Event::TlsDataBeforeHandshake,
        Event::TlsHeartbeatInClear,
        Event::TlsMessageLength,
        Event::TlsHelloMalformed,
        Event::TlsExtensionRepeated,
        Event::TlsServerNameMalformed,
        Event::TlsCertificateMalformed,
        Event::TlsCertificatesMany,
    ];
    let mut words: Vec<&str> = buffers.iter().map(|buffer| buffer.word()).collect();
    words.extend(events.iter().map(|event| event.word()));
    let count = words.len();
    words.sort_unstable();
    words.dedup();
    assert_eq!(words.len(), count);
    assert_eq!(Buffer::Ja4Hash.word(), "ja4.hash");
    assert_eq!(
        Event::Http(atomos_http::observer::Ambiguity::Folded).word(),
        "http_folded"
    );
}
