// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-QUIC-1. Technique: fuzz, property. Oracle: relation, specification.
//!
//! A peer's transport parameters (RFC 9000 section 18), as `atomos-quic`
//! reads them from the TLS handshake's extension: any bytes, as the
//! client's and as the server's, read or refused with the transport error
//! RFC 9000 names, never a panic. What reads is written again, and what
//! that writes reads as parameters that write the very same bytes: a
//! parameter the reader keeps is one the writer writes as it read it.
//! The input's first byte chooses the side whose parameters they are (its
//! low bit: 0 the client's, 1 the server's); the rest is the extension.

use atomos_quic::Side;
use atomos_quic::transport_parameters::TransportParameters;

fn exercise(data: &[u8]) {
    let Some((first, mut rest)) = data.split_first() else {
        return;
    };
    let side = if first & 1 == 0 {
        Side::Client
    } else {
        Side::Server
    };
    let Ok(read) = TransportParameters::read(side, &mut rest) else {
        return;
    };
    let mut written = Vec::new();
    read.write(&mut written);
    let again =
        TransportParameters::read(side, &mut &written[..]).expect("parameters written read again");
    let mut rewritten = Vec::new();
    again.write(&mut rewritten);
    assert_eq!(written, rewritten, "parameters written twice differ");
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
