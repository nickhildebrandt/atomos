// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-QUIC-1. Technique: fuzz, property. Oracle: specification.
//!
//! A packet's payload, as `atomos-quic` reads every packet a peer sends
//! once its protection is off (RFC 9000 sections 12.4 and 19; decision
//! 0382): any bytes read as frames or refused with the transport error
//! RFC 9000 names, never a panic; a payload read holds at least one
//! frame and no more frames than bytes, since every frame takes a byte
//! at least.
//!
//! Checksums: none.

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

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
