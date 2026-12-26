// SPDX-License-Identifier: Apache-2.0

//! Where a packet ends in a TLS stream (decision 0390; RFC 6614 section
//! 2.5; draft-ietf-radext-radiusdtls-bis-18 sections 3.12 and 4.1): by its
//! Length, whatever pieces it arrives in, and no byte past it read.
//!
//! Technique: state transitions of the reader over a stream -- whole
//! packets, a clean end, an end inside a header and inside a body, a
//! Length out of bounds, an interrupted and a failed read; oracle: bis-18
//! sections 3.12 and 4.1.

use std::io::{Cursor, ErrorKind, Read};

use atomos_radius::framing::{self, Unframed};
use atomos_radius::{Error, Fault};

/// A packet of `code` with `body` after a header of twenty bytes.
fn packet(code: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![code, 0];
    bytes.extend_from_slice(
        &u16::try_from(20 + body.len())
            .expect("a length")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(&[0; 16]);
    bytes.extend_from_slice(body);
    bytes
}

/// A stream that hands out one byte a read, and is interrupted before
/// each: what a TLS connection may do.
struct Trickle(Cursor<Vec<u8>>, bool);

impl Read for Trickle {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        self.1 = !self.1;
        if self.1 {
            return Err(std::io::Error::from(ErrorKind::Interrupted));
        }
        let end = into.len().min(1);
        self.0.read(&mut into[..end])
    }
}

/// A stream that fails.
struct Failing;

impl Read for Failing {
    fn read(&mut self, _into: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::from(ErrorKind::ConnectionReset))
    }
}

/// Verifies: bis-18 section 4.1 (packets back to back are told apart by
/// their Length, a piece at a time, and the stream's end between two is a
/// clean end).
#[test]
fn packets_back_to_back_are_told_apart_by_their_length_whatever_their_pieces() {
    let first = packet(12, &[]);
    let second = packet(1, &[1, 6, b'n', b'e', b'm', b'o']);
    let mut stream = Trickle(Cursor::new([first.clone(), second.clone()].concat()), false);
    assert_eq!(framing::next(&mut stream).expect("a packet"), Some(first));
    assert_eq!(framing::next(&mut stream).expect("a packet"), Some(second));
    assert_eq!(framing::next(&mut stream).expect("the end"), None);
}

/// Verifies: bis-18 section 4.1 (no byte after a packet is read with it).
#[test]
fn no_byte_past_a_packet_s_length_is_read() {
    let first = packet(12, &[]);
    let mut stream = Cursor::new([first.clone(), vec![0xff; 3]].concat());
    assert_eq!(framing::next(&mut stream).expect("a packet"), Some(first));
    assert_eq!(stream.position(), 20);
}

/// Verifies: bis-18 section 3.12 (a stream that ends inside a packet, or
/// says a Length no packet has, is refused).
#[test]
fn a_stream_cut_short_or_of_a_length_no_packet_has_is_refused() {
    let cut = |bytes: &[u8]| match framing::next(&mut Cursor::new(bytes.to_vec())) {
        Err(Unframed::CutShort { held }) => held,
        other => panic!("{other:?}"),
    };
    assert_eq!(cut(&[12, 0]), 2);
    assert_eq!(cut(&packet(12, &[1, 3, 9])[..21]), 21);
    for (length, fault) in [
        (19_u16, Fault::LengthBelowHeader(19)),
        (4097, Fault::LengthAboveLongest(4097)),
    ] {
        let mut bytes = vec![1, 0];
        bytes.extend_from_slice(&length.to_be_bytes());
        match framing::next(&mut Cursor::new(bytes)) {
            Err(Unframed::Malformed(error)) => assert_eq!(error, Error::new(2, fault)),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(
        framing::length(&[1, 0]),
        Err(Error::new(2, Fault::HeaderCutShort))
    );
    assert_eq!(framing::length(&packet(1, &[])), Ok(20));
}

/// Verifies: decision 0390 (a stream that fails is said as failed, and
/// never read as an end).
#[test]
fn a_stream_that_fails_is_said_failed() {
    match framing::next(&mut Failing) {
        Err(Unframed::Carried(error)) => assert_eq!(error.kind(), ErrorKind::ConnectionReset),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        Unframed::CutShort { held: 3 }.to_string(),
        "the stream ended after 3 bytes of a packet"
    );
}
