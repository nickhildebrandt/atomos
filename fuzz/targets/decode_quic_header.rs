// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-QUIC-1. Technique: fuzz, property. Oracle: specification.
//!
//! A datagram's first packet header, as `atomos-quic`'s one header parser
//! reads every datagram before anything else of it (RFC 9000 section 17):
//! long and short headers, Initial, 0-RTT, Handshake and Retry, Version
//! Negotiation, of the versions given and of others. Any bytes read or
//! refused, never a panic; a header read names a destination ID of at most
//! 20 bytes (16 for a short header, the endpoint's length), and the packet
//! it begins lies within the datagram, the rest of the datagram handed
//! back whole. The input's first byte chooses whether the fixed bit may be
//! greased (its low bit); the rest is the datagram, read as of QUIC
//! version 1 and of the link's kind of version alike.

use atomos_quic::{FixedLengthConnectionIdParser, PartialDecode};
use bytes::BytesMut;

/// The versions the parser is told it speaks: QUIC version 1 and a
/// version outside RFC 9000's reserved patterns, as the link's are.
const VERSIONS: [u32; 2] = [1, 0x5a3c_71e2];

fn exercise(data: &[u8]) {
    let Some((first, datagram)) = data.split_first() else {
        return;
    };
    let grease = first & 1 == 1;
    let parser = FixedLengthConnectionIdParser::new(16);
    let Ok((decode, rest)) =
        PartialDecode::new(BytesMut::from(datagram), &parser, &VERSIONS, grease)
    else {
        return;
    };
    assert!(
        decode.dst_cid().len() <= 20,
        "a destination ID past 20 bytes"
    );
    // A short header names no length: its ID is the endpoint's, 16 bytes.
    if datagram.first().is_some_and(|byte| byte & 0x80 == 0) {
        assert_eq!(
            decode.dst_cid().len(),
            16,
            "a short header's ID not of the endpoint's length"
        );
    }
    let rest = rest.map_or(0, |rest| rest.len());
    assert_eq!(
        decode.len() + rest,
        datagram.len(),
        "the packet and the rest are not the datagram"
    );
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        return;
    }
    exercise(&data);
}
