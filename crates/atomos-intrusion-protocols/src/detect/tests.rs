// SPDX-License-Identifier: Apache-2.0

//! A flow's protocol found by its first bytes: each protocol's beginning
//! found, its every beginning waited on, and what begins otherwise not
//! taken for it.

use atomos_dns::message::{self, Flag, Flags, Message, Question};
use proptest::prelude::*;

use super::{Probed, Protocol, Transport, probe};
use crate::Direction;

/// A query for `a.test`'s address, or its answer, as DNS writes it.
fn dns(response: bool) -> Vec<u8> {
    Message {
        id: 1,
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

/// `message` after its two octets of length.
fn framed(message: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(message.len())
        .expect("short")
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(message);
    out
}

/// Verifies: REQ-IDS-23. Technique: partition. Oracle: specification.
#[test]
fn each_protocol_is_found_by_its_first_bytes_in_its_direction() {
    let stream = |direction, bytes: &[u8]| probe(Transport::Stream, direction, bytes);
    let found = Probed::Found;
    assert_eq!(
        stream(Direction::ToServer, b"GET / HTTP/1.1\r\n"),
        found(Protocol::Http)
    );
    assert_eq!(
        stream(Direction::ToServer, b"PROPFIND /x"),
        found(Protocol::Http)
    );
    // Empty lines before it, as a server passes them over; a method no
    // list names, by its whole request line.
    assert_eq!(
        stream(Direction::ToServer, b"\r\n\nGET / HTTP/1.1\r\n"),
        found(Protocol::Http)
    );
    assert_eq!(
        stream(Direction::ToServer, b"SEARCH /x HTTP/1.1\r\n"),
        found(Protocol::Http)
    );
    assert_eq!(
        stream(Direction::ToServer, b"PURGE /y HTTP/1.0\n"),
        found(Protocol::Http)
    );
    assert_eq!(
        stream(Direction::ToClient, b"HTTP/1.1 200 OK"),
        found(Protocol::Http)
    );
    assert_eq!(
        stream(Direction::ToClient, b"HTTP/1.0"),
        found(Protocol::Http)
    );
    assert_eq!(
        stream(Direction::ToServer, &[22, 3, 1, 0, 200, 1]),
        found(Protocol::Tls)
    );
    assert_eq!(
        stream(Direction::ToClient, &[22, 3, 3, 0, 90, 2]),
        found(Protocol::Tls)
    );
    assert_eq!(
        stream(Direction::ToServer, &framed(&dns(false))),
        found(Protocol::Dns)
    );
    assert_eq!(
        stream(Direction::ToClient, &framed(&dns(true))),
        found(Protocol::Dns)
    );
    assert_eq!(
        probe(Transport::Datagram, Direction::ToServer, &dns(false)),
        found(Protocol::Dns)
    );
    assert_eq!(
        probe(Transport::Datagram, Direction::ToClient, &dns(true)),
        found(Protocol::Dns)
    );
    assert_eq!(
        [Protocol::Http, Protocol::Tls, Protocol::Dns].map(Protocol::word),
        ["http", "tls", "dns"]
    );
}

/// Verifies: REQ-IDS-23. Technique: boundary. Oracle: specification.
#[test]
fn a_beginning_that_may_still_become_a_protocol_asks_for_more() {
    let stream = |direction, bytes: &[u8]| probe(Transport::Stream, direction, bytes);
    for (direction, bytes) in [
        (Direction::ToServer, &b""[..]),
        (Direction::ToServer, b"GE"),
        (Direction::ToServer, b"PROPPATCH"),
        (Direction::ToServer, b"\r\n"),
        (Direction::ToServer, b"SEARCH"),
        (Direction::ToServer, b"SEARCH /x HTTP/1.1"),
        (Direction::ToClient, b"HTTP/1"),
        (Direction::ToClient, b"H"),
        (Direction::ToServer, &[22, 3]),
        (Direction::ToServer, &[22, 3, 3, 0, 1]),
        (Direction::ToServer, &[0]),
        (Direction::ToServer, &[0, 40, 0, 1]),
    ] {
        assert_eq!(stream(direction, bytes), Probed::More, "{bytes:?}");
    }
}

/// Verifies: REQ-IDS-23. Technique: partition. Oracle: specification.
#[test]
fn what_begins_as_no_protocol_read_here_is_unknown() {
    let stream = |direction, bytes: &[u8]| probe(Transport::Stream, direction, bytes);
    let query = dns(false);
    let mut two_questions = query.clone();
    two_questions[5] = 2;
    let mut update = query.clone();
    update[2] |= 5 << 3;
    let mut empty = query.clone();
    empty[5] = 0;
    for (direction, bytes) in [
        // Another protocol's first bytes.
        (Direction::ToServer, b"SSH-2.0-OpenSSH_9.9\r\n".to_vec()),
        (Direction::ToClient, b"220 mail.test ESMTP\r\n".to_vec()),
        // A method without its space; a line of another protocol's
        // version, of nine bytes or of eight after a space; a line of no
        // method.
        (Direction::ToServer, b"GET/ HTTP/1.1\r\n".to_vec()),
        (Direction::ToServer, b"BREW /pot COFFEE/1.0\r\n".to_vec()),
        (Direction::ToServer, b"BREW /pot COFFEE/1\r\n".to_vec()),
        (Direction::ToServer, b"EHLO mail.test\r\n".to_vec()),
        (Direction::ToServer, b"SEARCH /x HTTP/1\r\n".to_vec()),
        (Direction::ToServer, b" GET / HTTP/1.1\r\n".to_vec()),
        // A response's version that is none.
        (Direction::ToClient, b"HTTP/x.1".to_vec()),
        (Direction::ToClient, b"HTTP/1x".to_vec()),
        // TLS: another record type, another version, a record version
        // above 3.4, the other party's hello -- each going on with two
        // zeros, which DNS over TCP would read as a count of no question.
        (Direction::ToServer, vec![23, 3, 3, 0, 1, 1, 0, 0]),
        (Direction::ToServer, vec![22, 2, 0, 0, 1, 1, 0, 0]),
        (Direction::ToServer, vec![22, 3, 5, 0, 1, 1, 0, 0]),
        (Direction::ToServer, vec![22, 3, 3, 0, 1, 2, 0, 0]),
        // DNS: a length shorter than a header; an answer sent to the
        // server; an operation DNS does not define; two questions or none.
        (Direction::ToServer, vec![0, 11, 0]),
        (Direction::ToServer, framed(&dns(true))),
        (
            Direction::ToServer,
            framed(&{
                let mut status = query.clone();
                status[2] |= 3 << 3;
                status
            }),
        ),
        (Direction::ToServer, framed(&two_questions)),
        (Direction::ToServer, framed(&empty)),
    ] {
        assert_eq!(stream(direction, &bytes), Probed::Unknown, "{bytes:?}");
    }
    // An update (operation 5) is DNS's own.
    assert_eq!(
        probe(Transport::Datagram, Direction::ToServer, &update),
        Probed::Found(Protocol::Dns)
    );
    // A datagram is probed for DNS alone, and whole.
    assert_eq!(
        probe(Transport::Datagram, Direction::ToServer, b"GET / HTTP/1.1"),
        Probed::Unknown
    );
    assert_eq!(
        probe(Transport::Datagram, Direction::ToServer, &query[..5]),
        Probed::Unknown
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-IDS-23. Technique: property. Oracle: invariant.
    /// A probe that asks for more of a beginning finds, of the beginning
    /// with more, what it finds of the whole or asks again: it never
    /// takes back what it found.
    #[test]
    fn a_found_protocol_stays_found_as_more_bytes_come(
        bytes in proptest::collection::vec(any::<u8>(), 0..64),
        cut in any::<prop::sample::Index>(),
        client in any::<bool>(),
    ) {
        let direction = if client { Direction::ToServer } else { Direction::ToClient };
        let at = cut.index(bytes.len() + 1);
        let first = probe(Transport::Stream, direction, &bytes[..at]);
        let whole = probe(Transport::Stream, direction, &bytes);
        if let Probed::Found(protocol) = first {
            prop_assert_eq!(whole, Probed::Found(protocol));
        }
        if first == Probed::Unknown {
            prop_assert_eq!(whole, Probed::Unknown);
        }
    }
}
