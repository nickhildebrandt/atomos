// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-QUIC-1. Technique: fuzz, property. Oracle: specification.
//!
//! A packet's payload, as `atomos-quic` reads every packet a peer sends
//! once its protection is off (RFC 9000 sections 12.4 and 19): any bytes
//! read as frames or refused with the transport error RFC 9000 names,
//! never a panic; a payload read holds at least one frame and no more
//! frames than bytes, since every frame takes a byte at least.

fn exercise(data: &[u8]) {
    match atomos_quic::payload::read(data) {
        Ok(count) => assert!(
            (1..=data.len()).contains(&count),
            "a payload read holds a frame at least and no more frames than bytes"
        ),
        Err(error) => assert!(
            !error.code.to_string().is_empty(),
            "a refusal without its code"
        ),
    }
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
