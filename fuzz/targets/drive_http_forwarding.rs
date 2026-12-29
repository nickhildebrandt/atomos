// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-HTTP-25, REQ-HTTP-26, REQ-HTTP-27. Technique: property, partition.
//! Oracle: invariant (the laws below, over every request a server reads).
//!
//! An intermediary's rules (§7: every parser boundary; decision 0395 point
//! 7): the input's bytes up to its first `0xff` read by a proxy's server
//! machine as a request, the bytes after it, where there is one, read as
//! the next hop's answer to it. A request the server reads is forwarded or
//! refused for its reason alone -- content on a `GET`, `HEAD` or `OPTIONS`,
//! a `CONNECT` --; one forwarded is sent without a refusal, and what it
//! writes is read again by a server as one request of the same method and
//! framing, its target in the origin form or `*`, `Host` once and the
//! authority the proxy read, the proxy last in `Via`, none of the
//! connection's fields but the machine's own framing, expectation and
//! offer, the offer exactly where one was read. An answer passed back
//! holds none of the connection's fields nor its framing's, says the proxy
//! last in `Via`, and writes a head that reads back as itself. Its seeds
//! are the defects the forwarding machine had -- an `Upgrade` that lists
//! no protocol, which once made a forwarded request fail to send, and the
//! proxy's credentials and challenge passed on in the direction they do
//! not belong to -- the 49 inputs a first campaign found of them, and two
//! a review found of the laws themselves: a head of a hundred fields, which
//! the proxy's `Via` takes past the limit it was read by, and an `https`
//! target on port 80, whose `Host` the next hop reads by that scheme.
//!
//! Checksums: none.

use atomos_http::client::Idle;
use atomos_http::forwarding::{self, Forwarded, Pseudonym, Unforwardable};
use atomos_http::server::{Heard, Inbound, Receiving};
use atomos_http::{Fields, Framing, Head, Limits, MessageLimits, Response, Scheme, Target};

/// What the proxy is held to: the standard head, small contents.
const LIMITS: MessageLimits = MessageLimits {
    head: Limits::STANDARD,
    length: 1 << 16,
    extension: 256,
    trailers: 1 << 10,
    interim: 4,
};

/// The limits a head `written` is read again by: its own length, and a
/// field more than the proxy read, for the `Via` it adds -- the law is
/// that it reads as itself, not that it stays within the proxy's limits.
fn widened(written: &[u8]) -> Limits {
    Limits {
        line: written.len(),
        fields: Limits::STANDARD.fields + 1,
        head: written.len(),
    }
}

/// The pseudonym the proxy goes by.
const VIA: &str = "proxy";

/// The fields of the connection, which nothing forwarded or passed back
/// holds but as the machine writes them itself.
const CONNECTION: [&str; 11] = [
    "Connection",
    "Keep-Alive",
    "Proxy-Connection",
    "TE",
    "Trailer",
    "Upgrade",
    "Expect",
    "Transfer-Encoding",
    "Content-Length",
    "Proxy-Authorization",
    "Proxy-Authenticate",
];

/// Whether the field `name` is one of the connection's: of [`CONNECTION`],
/// in any case, or one a `Connection` of `named` names.
fn of_the_connection(name: &str, named: &Fields) -> bool {
    CONNECTION
        .iter()
        .any(|field| field.eq_ignore_ascii_case(name))
        || named.lists("Connection", name)
}

/// Whether the last `Via` of `fields` ends in the proxy's own.
fn said_last(fields: &Fields) -> bool {
    fields
        .all("Via")
        .last()
        .is_some_and(|via| via.ends_with(format!("1.1 {VIA}").as_bytes()))
}

/// `inbound`, forwarded by the proxy: held to the laws, or refused for its
/// reason.
fn forwarded(inbound: &Inbound, via: &Pseudonym) {
    let head = inbound.head();
    let forwarded = match Forwarded::request(inbound, via) {
        Ok(forwarded) => forwarded,
        Err(Unforwardable::Content) => {
            assert!(matches!(head.method(), "GET" | "HEAD" | "OPTIONS"));
            assert!(!inbound.framing().is_empty());
            return;
        }
        Err(Unforwardable::Tunnel) => {
            assert_eq!(head.method(), "CONNECT");
            return;
        }
    };
    assert_eq!(forwarded.framing(), inbound.framing());
    assert_eq!(forwarded.upgrade().is_some(), inbound.upgrade());
    #[expect(
        clippy::disallowed_methods,
        reason = "the fuzz target of atomos-http's forwarding machine, which sends on the client machine (decision 0405)"
    )]
    let idle = Idle::new(LIMITS);
    let Ok(requesting) = forwarded.send(idle) else {
        panic!("a request forwarded from one the server read was refused to be sent");
    };
    let mut out = Vec::new();
    let _sent = requesting.send(&mut out);
    // Read by the next hop as one of the scheme the proxy was asked for, by
    // which a port in `Host` is that scheme's default or not.
    let scheme = match inbound.target() {
        Target::Absolute { scheme, .. } => *scheme,
        Target::Origin | Target::Authority(_) | Target::Asterisk => Scheme::Http,
    };
    let next = MessageLimits {
        head: widened(&out),
        ..LIMITS
    };
    let Ok(Heard::Arrived(again)) = Receiving::new(next, scheme).read(&out) else {
        panic!(
            "{:?} does not read as a request",
            String::from_utf8_lossy(&out)
        );
    };
    assert_eq!(again.taken, out.len());
    let request = &again.request;
    let written = request.head();
    assert_eq!(written.method(), head.method());
    assert_eq!(request.framing(), inbound.framing());
    assert_eq!(request.expects(), inbound.expects());
    assert_eq!(request.upgrade(), inbound.upgrade());
    assert!(written.target().starts_with('/') || written.target() == "*");
    assert_eq!(written.fields().count("Host"), 1);
    assert_eq!(request.authority(), inbound.authority());
    assert!(said_last(written.fields()));
    for field in written.fields() {
        let name = field.name();
        // What the machine writes itself: the framing, the expectation and
        // the offer it read, and the authority and the proxy.
        let own = match name.to_ascii_lowercase().as_str() {
            "content-length" => matches!(inbound.framing(), Framing::Length(_)),
            "transfer-encoding" => inbound.framing() == Framing::Chunked,
            "expect" => inbound.expects(),
            "upgrade" | "connection" => inbound.upgrade(),
            "host" | "via" => true,
            _ => false,
        };
        assert!(
            own || !of_the_connection(name, head.fields()),
            "{name} forwarded in {:?}",
            String::from_utf8_lossy(&out)
        );
    }
}

/// `answer`, the next hop's to `inbound`, passed back by the proxy: held
/// to the laws where it reads.
fn passed(answer: &[u8], inbound: &Inbound, via: &Pseudonym) {
    let Ok(Some(whole)) = Response::read(answer, &Limits::STANDARD) else {
        return;
    };
    let named = whole.head.fields().clone();
    let Ok(passed) = forwarding::response(whole.head, inbound, via) else {
        return;
    };
    let head = passed.head();
    let written = head.written();
    let again = Response::read(&written, &widened(&written));
    assert!(matches!(&again, Ok(Some(read)) if &read.head == head && read.length == written.len()));
    assert!(said_last(head.fields()));
    // The proxy's own `Via` aside, which a `Connection` may name.
    for field in head.fields().iter().filter(|field| !field.named("Via")) {
        assert!(
            !of_the_connection(field.name(), &named),
            "{} passed back in {:?}",
            field.name(),
            String::from_utf8_lossy(&written)
        );
    }
}

/// One run: the request the bytes before the first `0xff` read as,
/// forwarded, and the answer after it passed back.
fn exercise(data: &[u8]) {
    let (request, answer) = match data.iter().position(|&byte| byte == 0xff) {
        Some(at) => (&data[..at], Some(&data[at + 1..])),
        None => (data, None),
    };
    let Ok(Heard::Arrived(arrival)) = Receiving::new(LIMITS, Scheme::Http).read(request) else {
        return;
    };
    let Ok(via) = Pseudonym::new(VIA) else {
        unreachable!("the pseudonym is a token");
    };
    forwarded(&arrival.request, &via);
    if let Some(answer) = answer {
        passed(answer, &arrival.request, &via);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
