// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IDS-24, REQ-IDS-25, REQ-IDS-27, REQ-IDS-32. Technique: fuzz. Oracle: invariant, relation.
//! HTTP/1 as the intrusion detection engine observes both directions of a
//! connection (§7: every parser boundary; roadmap M5.258), by
//! `atomos_http::observer`: whatever a client and a server send, read as a
//! lenient server reads it. Anybody on a network may send it.
//!
//! The input's first two octets say how many of the bytes after them the
//! client sent; the rest the server sent. The client's are read in two
//! pieces, split where the octet after the length says, with the server's
//! between them, so that a reading split anywhere is reached. Each reading
//! ends in what was seen, never a panic; a content seen is never longer
//! than the bound it is kept to, nor longer than it says it was; and the
//! bytes held never pass what a head and a line may hold, and what was
//! handed beside it. The fourth octet's two lowest bits say the
//! personality the observer reads in, so that each personality is fuzzed.
//!
//! Where the fourth octet's third bit is set, the client's and the
//! server's bytes are not sent as they are but say messages that
//! `atomos-http`'s writers write -- a request's method, target and fields,
//! a response's status and fields, its content of a length or in chunks
//! with trailers after them -- so that the states behind valid heads are
//! reached: there the first request and response read back as written.
//!
//! The client's bytes are read, too, by the strict reader of
//! `atomos-http`, head after head as a server reads requests sent one
//! after another, and by an observer of RFC 9112's reading alone; the
//! server's first head likewise, as the answer to a `GET`. Every head the
//! strict reader takes -- of the requests, up to the first that frames a
//! content and at most the four the observer keeps waiting -- the
//! observer reads alike (method, target, version, status, reason, every
//! field) and says no deviation from the grammar of; whatever the strict
//! reader refuses, the observer says something of that very message --
//! its exchange, its sender -- but HTTP/1.0, a limit of the strict
//! reader's, and white space alone. Every deviation the observer may say
//! is classed by name as the grammar's or not (`deviates`). So
//! the two never read one message apart (decision 0336). Its seeds hold a
//! request line of an empty target, a head an empty field line ends
//! early, a status line of an empty status, a request line of HTTP/2.0,
//! a refused request line followed by a request of two hosts, and a
//! head not ended after a request read whole.
//!
//! Checksums: none.

use atomos_http::observer::{Ambiguity, Bounds, Field, Observed, Observer, Personality, Sender};
use atomos_http::{Error, Head as _, Limits, Request, RequestLine, Response, StatusLine};

/// The next octet of `rest`, none past its end.
fn next(rest: &mut &[u8]) -> u8 {
    let Some((&first, after)) = rest.split_first() else {
        return 0;
    };
    *rest = after;
    first
}

/// Up to a few fields of names a peer sends, their values of the bytes of
/// `rest`.
fn fields(rest: &mut &[u8]) -> Vec<(&'static str, String)> {
    const NAMES: [&str; 6] = ["Accept", "User-Agent", "Cookie", "X-A", "Server", "Vary"];
    (0..next(rest) % 4)
        .map(|_| {
            let name = NAMES[usize::from(next(rest)) % NAMES.len()];
            let value = (0..next(rest) % 16)
                .map(|_| char::from(b' ' + next(rest) % 95))
                .collect::<String>();
            (name, value.trim().to_owned())
        })
        .collect()
}

/// The request the bytes of `rest` say, as the writer writes it, and its
/// method and target; none where the writer refuses it.
fn request(rest: &mut &[u8]) -> Option<(Vec<u8>, String, String)> {
    const METHODS: [&str; 4] = ["GET", "POST", "PUT", "DELETE"];
    const TARGET: &[u8] = b"abz09/.-_~%2e?=&";
    let method = METHODS[usize::from(next(rest)) % METHODS.len()];
    let mut target = String::from("/");
    for _ in 0..next(rest) % 24 {
        target.push(char::from(TARGET[usize::from(next(rest)) % TARGET.len()]));
    }
    let mut written = Request::new(RequestLine::new(method, &target).ok()?);
    for (name, value) in fields(rest) {
        written = written.with(name, value).ok()?;
    }
    Some((written.written(), method.to_owned(), target))
}

/// The response the bytes of `rest` say, as the writer writes its head,
/// its content after it of a length or in chunks and trailers, and its
/// status; none where the writer refuses it.
fn response(rest: &mut &[u8]) -> Option<(Vec<u8>, u16)> {
    const STATUSES: [u16; 4] = [200, 302, 404, 500];
    let status = STATUSES[usize::from(next(rest)) % STATUSES.len()];
    let content: Vec<u8> = (0..next(rest) % 48).map(|_| next(rest)).collect();
    let chunked = next(rest) % 2 == 1;
    let mut written = Response::new(StatusLine::new(status).ok()?);
    for (name, value) in fields(rest) {
        written = written.with(name, value).ok()?;
    }
    written = if chunked {
        written.with("Transfer-Encoding", "chunked").ok()?
    } else {
        written
            .with("Content-Length", content.len().to_string())
            .ok()?
    };
    let mut bytes = written.written();
    if chunked {
        for chunk in content.chunks(usize::from(next(rest) % 16 + 1)) {
            bytes.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            bytes.extend_from_slice(chunk);
            bytes.extend_from_slice(b"\r\n");
        }
        bytes.extend_from_slice(b"0\r\nX-Trailer: t\r\n\r\n");
    } else {
        bytes.extend_from_slice(&content);
    }
    Some((bytes, status))
}

/// Whether `ambiguity` is a deviation from the grammar of a head that the
/// strict reader refuses the head for, so that it is never said of a head
/// the strict reader takes. Every variant is named, so that a new one is
/// classed here before the target builds: a target's escapes, two hosts,
/// a framing, a bound and a connection's course are no grammar of a head
/// the strict reader judges.
fn deviates(ambiguity: Ambiguity) -> bool {
    match ambiguity {
        Ambiguity::BareLineFeed
        | Ambiguity::BareCarriageReturn
        | Ambiguity::EmptyLinesBefore
        | Ambiguity::Folded
        | Ambiguity::FieldLineInvalid
        | Ambiguity::FieldNameWhiteSpace
        | Ambiguity::FieldNameInvalid
        | Ambiguity::FieldValueInvalid
        | Ambiguity::StartLineWhiteSpace
        | Ambiguity::TargetWhiteSpace
        | Ambiguity::TargetInvalid
        | Ambiguity::TargetFragment
        | Ambiguity::Backslash
        | Ambiguity::MethodInvalid
        | Ambiguity::VersionMissing
        | Ambiguity::VersionUnusual
        | Ambiguity::StatusLineInvalid
        | Ambiguity::StatusInvalid
        | Ambiguity::ReasonInvalid => true,
        Ambiguity::FieldsMany
        | Ambiguity::PercentNul
        | Ambiguity::PercentSeparator
        | Ambiguity::PercentU
        | Ambiguity::PercentInvalid
        | Ambiguity::HostRepeated
        | Ambiguity::HostsDiffer
        | Ambiguity::LengthAndChunked
        | Ambiguity::TransferCodingUnknown
        | Ambiguity::ChunkedTwice
        | Ambiguity::LengthInvalid
        | Ambiguity::LengthsDiffer
        | Ambiguity::LengthRepeated
        | Ambiguity::ChunkSizeWhiteSpace
        | Ambiguity::ChunkSizeInvalid
        | Ambiguity::ChunkEndMissing
        | Ambiguity::HeadLong
        | Ambiguity::ResponseUnasked
        | Ambiguity::RequestsMany
        | Ambiguity::ResponsesMany
        | Ambiguity::ContentShort
        | Ambiguity::HeadUnended => false,
    }
}

/// The strict reader's limits, inside [`BOUNDS`], so that no bound of the
/// observer's is reached by a head the strict reader takes.
const LIMITS: Limits = Limits {
    line: 192,
    fields: 12,
    head: 768,
};

/// The observer's bounds in the comparison with the strict reader.
const BOUNDS: Bounds = Bounds {
    line: 256,
    head: 1024,
    fields: 16,
    content: 64,
    pending: 4,
};

/// Whether the strict reader's `refusal` of `rest`, a message the
/// observer read as of `version`, is one the observer need say nothing
/// of: HTTP/1.0, which the strict reader refuses by its version and the
/// observer reads as it is -- every other version it says; a limit, which
/// is a server's choice and within the observer's bounds; and white
/// space alone before the connection's end, which holds no message for
/// either (`Observer::close`).
fn unsaid(refusal: &Error, version: Option<&[u8]>, rest: &[u8]) -> bool {
    matches!(refusal, Error::Version) && version == Some(b"HTTP/1.0")
        || matches!(
            refusal,
            Error::Long { .. } | Error::Large { .. } | Error::Crowded { .. }
        )
        || rest.iter().all(u8::is_ascii_whitespace)
}

/// That `ambiguity`, said of `head` the strict reader took, is none of
/// the grammar's deviations.
fn grammatical(ambiguity: Ambiguity, head: &dyn std::fmt::Debug) {
    assert!(!deviates(ambiguity), "{ambiguity:?} of {head:?}");
}

/// The heads of `client` as the strict reader takes them, one after
/// another, and as an observer of RFC 9112's reading reads them, up to
/// the first head that frames a content -- the bytes after it are that
/// content's, which the strict reader of heads does not read -- and at
/// most as many as the observer keeps waiting. The observer is handed
/// each head's bytes as the strict reader took them, and what it sees
/// then is that head's alone: it reads the head alike and says no
/// deviation from the grammar of it. Where the strict reader refuses the
/// bytes after them, the observer handed them says something of the
/// request they begin, the exchange after those taken -- never another's.
fn requested_alike(client: &[u8]) {
    let mut observer = Observer::new(Personality::Rfc, BOUNDS);
    let mut at = 0;
    for taken in 0..BOUNDS.pending {
        let whole = match Request::read(&client[at..], &LIMITS) {
            Ok(Some(whole)) => whole,
            Ok(None) => return,
            Err(refusal) => {
                let mut seen = Vec::new();
                observer.read(Sender::Client, &client[at..], &mut seen);
                observer.close(Sender::Client, &mut seen);
                let exchange = u64::try_from(taken).unwrap_or(u64::MAX);
                let said = seen.iter().any(|observed| {
                    matches!(
                        observed,
                        Observed::Ambiguity { exchange: of, sender: Sender::Client, .. }
                            if *of == exchange
                    )
                });
                let version = seen.iter().find_map(|observed| match observed {
                    Observed::Request { exchange: of, head } if *of == exchange => {
                        head.version.as_deref()
                    }
                    _ => None,
                });
                assert!(
                    said || unsaid(&refusal, version, &client[at..]),
                    "{refusal:?} unsaid of {:?}",
                    &client[at..]
                );
                return;
            }
        };
        let mut seen = Vec::new();
        observer.read(Sender::Client, &client[at..at + whole.length], &mut seen);
        at += whole.length;
        let strict = whole.head;
        let heads: Vec<_> = seen
            .iter()
            .filter_map(|observed| match observed {
                Observed::Request { head, .. } => Some(head),
                _ => None,
            })
            .collect();
        let [head] = heads[..] else {
            panic!("{strict:?} is {} requests to the observer", heads.len());
        };
        assert_eq!(head.method, strict.method().as_bytes());
        assert_eq!(head.target, strict.target().as_bytes());
        assert_eq!(head.version.as_deref(), Some(&b"HTTP/1.1"[..]));
        assert_eq!(
            named(&head.fields),
            strict
                .fields()
                .iter()
                .map(|field| (field.name().as_bytes(), field.value()))
                .collect::<Vec<_>>()
        );
        for observed in &seen {
            if let Observed::Ambiguity { ambiguity, .. } = observed {
                grammatical(*ambiguity, &strict);
            }
        }
        let framed = strict.fields().iter().any(|field| {
            field.name().eq_ignore_ascii_case("content-length")
                || field.name().eq_ignore_ascii_case("transfer-encoding")
        });
        if framed {
            return;
        }
    }
}

/// The first head of `server` as the strict reader takes it, and as an
/// observer of RFC 9112's reading reads it as the answer to a `GET`,
/// handed that head's bytes alone: status, reason and every field alike,
/// no deviation from the grammar said. Where the strict reader refuses
/// it, the observer handed the server's bytes says something of the
/// first exchange.
fn answered_alike(server: &[u8]) {
    let mut observer = Observer::new(Personality::Rfc, BOUNDS);
    let mut seen = Vec::new();
    observer.read(Sender::Client, b"GET / HTTP/1.1\r\n\r\n", &mut seen);
    match Response::read(server, &LIMITS) {
        Ok(Some(whole)) => {
            let mut seen = Vec::new();
            observer.read(Sender::Server, &server[..whole.length], &mut seen);
            let strict = whole.head;
            let heads: Vec<_> = seen
                .iter()
                .filter_map(|observed| match observed {
                    Observed::Response { head, .. } => Some(head),
                    _ => None,
                })
                .collect();
            let [head] = heads[..] else {
                panic!("{strict:?} is {} responses to the observer", heads.len());
            };
            assert_eq!(head.version, b"HTTP/1.1");
            assert_eq!(head.status, strict.status());
            assert_eq!(head.reason, strict.line().reason());
            assert_eq!(
                named(&head.fields),
                strict
                    .fields()
                    .iter()
                    .map(|field| (field.name().as_bytes(), field.value()))
                    .collect::<Vec<_>>()
            );
            for observed in &seen {
                if let Observed::Ambiguity { ambiguity, .. } = observed {
                    grammatical(*ambiguity, &strict);
                }
            }
        }
        Ok(None) => {}
        Err(refusal) => {
            observer.read(Sender::Server, server, &mut seen);
            observer.close(Sender::Server, &mut seen);
            let said = seen.iter().any(|observed| {
                matches!(
                    observed,
                    Observed::Ambiguity {
                        exchange: 0,
                        sender: Sender::Server,
                        ..
                    }
                )
            });
            let version = seen.iter().find_map(|observed| match observed {
                Observed::Response { exchange: 0, head } => Some(head.version.as_slice()),
                _ => None,
            });
            assert!(
                said || unsaid(&refusal, version, server),
                "{refusal:?} unsaid of {server:?}"
            );
        }
    }
}

/// The names and values of the observer's `fields`.
fn named(fields: &[Field]) -> Vec<(&[u8], &[u8])> {
    fields
        .iter()
        .map(|field| (field.name.as_slice(), field.value.as_slice()))
        .collect()
}

/// One run: the client's bytes, the server's, a split and a personality.
fn exercise(data: &[u8]) {
    let Some((&[high, low, split, personality], rest)) = data.split_first_chunk::<4>() else {
        return;
    };
    let length = usize::from(u16::from_be_bytes([high, low])).min(rest.len());
    let (client, server) = rest.split_at(length);
    let mut asked = None;
    let written;
    let (client, server) = if personality & 4 == 0 {
        (client, server)
    } else {
        let mut said = rest;
        let (Some(request), Some(response)) = (request(&mut said), response(&mut said)) else {
            return;
        };
        asked = Some((request.1, request.2, response.1));
        written = (request.0, response.0);
        (written.0.as_slice(), written.1.as_slice())
    };
    requested_alike(client);
    answered_alike(server);
    let at = usize::from(split).min(client.len());
    let personality = match personality % 4 {
        0 => Personality::Rfc,
        1 => Personality::Apache,
        2 => Personality::Nginx,
        _ => Personality::Iis,
    };
    let bounds = Bounds {
        line: 256,
        head: 1024,
        fields: 16,
        content: 64,
        pending: 4,
    };
    let mut observer = Observer::new(personality, bounds);
    let mut seen = Vec::new();
    observer.read(Sender::Client, &client[..at], &mut seen);
    observer.read(Sender::Server, server, &mut seen);
    observer.read(Sender::Client, &client[at..], &mut seen);
    assert!(
        observer.held() <= 4 * (bounds.head + bounds.content) + data.len() + 4096,
        "{} held",
        observer.held()
    );
    observer.close(Sender::Client, &mut seen);
    observer.close(Sender::Server, &mut seen);
    if let Some((method, target, status)) = asked
        && client.len() <= bounds.line
    {
        let first = seen.iter().find_map(|observed| match observed {
            Observed::Request { head, .. } => Some((head.method.clone(), head.target.clone())),
            _ => None,
        });
        assert_eq!(first, Some((method.into_bytes(), target.into_bytes())));
        let answered = seen.iter().find_map(|observed| match observed {
            Observed::Response { head, .. } => Some(head.status),
            _ => None,
        });
        assert!(server.len() > bounds.head || answered == Some(status));
    }
    for observed in seen {
        if let Observed::Content { bytes, length, .. } = observed {
            assert!(bytes.len() <= bounds.content);
            assert!(bytes.len() as u64 <= length);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
