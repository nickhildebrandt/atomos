// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IDS-24, REQ-IDS-25, REQ-IDS-27, REQ-IDS-32. Technique: fuzz. Oracle: invariant.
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
//! handed beside it.
//!
//! Where the fourth octet's third bit is set, the client's and the
//! server's bytes are not sent as they are but say messages that
//! `atomos-http`'s writers write -- a request's method, target and fields,
//! a response's status and fields, its content of a length or in chunks
//! with trailers after them -- so that the states behind valid heads are
//! reached: there the first request and response read back as written.
//!
//! Checksums: none.

use atomos_http::observer::{Bounds, Observed, Observer, Personality, Sender};
use atomos_http::{Head as _, Request, RequestLine, Response, StatusLine};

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
