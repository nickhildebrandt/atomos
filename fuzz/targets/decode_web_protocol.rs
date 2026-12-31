// SPDX-License-Identifier: Apache-2.0

//! A message of the browser's seam protocol as `atomos-web-protocol` decodes
//! it (roadmap M22.701; CONTRIBUTING.md 7: every parser boundary): the
//! one decoder the surface reads the engine's events with, and the engine
//! host's commands where the Rust side reads them. The first byte's lowest
//! bit says which side's message the rest is: an event where it is set, a
//! command where it is not. What is checked: any bytes decode or are
//! refused, never a panic; a message decoded names its descriptors from 0
//! without a gap, and encodes again to the very bytes it came from, as the
//! protocol has one way of writing each value; and those bytes are within
//! the bound on a message.
//!
//! Verifies: REQ-WEBPROTOCOL-4, REQ-WEBPROTOCOL-5. Technique: fuzz. Oracle: invariant, relation.
//!
//! Its seeds are messages of ten kinds as the differential test's vectors hold
//! them, and four of the vectors the Rust codec refuses, each breaking the
//! schema one way.
//!
//! Checksums: none.

use atomos_web_protocol::wire::{Item, decode, encode};
use atomos_web_protocol::{Command, Event, MOST_MESSAGE};

/// Decodes `bytes` as a `T` and holds what is decoded to its bytes.
fn held<T: Item>(bytes: &[u8]) {
    let Ok(decoded) = decode::<T>(bytes) else {
        return;
    };
    let encoded = match encode(&decoded.value) {
        Ok(encoded) => encoded,
        Err(error) => panic!("a message decoded is not encoded again: {error}"),
    };
    assert_eq!(encoded.bytes, bytes, "encoded again to other bytes");
    assert_eq!(encoded.descriptors, decoded.descriptors, "the descriptors");
    assert!(
        bytes.len() <= MOST_MESSAGE,
        "decoded past the bound on a message"
    );
}

/// One run.
fn exercise(data: &[u8]) {
    let [choice, bytes @ ..] = data else {
        return;
    };
    if choice & 1 == 0 {
        held::<Command>(bytes);
    } else {
        held::<Event>(bytes);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
