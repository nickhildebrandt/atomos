// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-REPLICATION-22. Technique: fuzz. Oracle: invariant.
//!
//! A record the node agent's fence reads from its socket, and the byte its
//! caller reads back (`atomos_holder::fence`, §7: every parser boundary).
//! Whatever the bytes are, each reader refuses them or reads what, written
//! again, is exactly the input -- never a crash.

use atomos_holder::fence::{MOST_PODS, Reply, Request};

/// One run: read the record as a request and as a reply.
fn exercise(data: &[u8]) {
    if let Ok(request) = Request::read(data) {
        assert_eq!(request.written(), data);
        if let Request::Fence { uids, .. } = request {
            assert!(!uids.is_empty() && uids.len() <= MOST_PODS);
        }
    }
    if let Ok(reply) = Reply::read(data) {
        assert_eq!(reply.written().as_slice(), data);
    }
}

/// Under AFL -- `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_holder_fence_request: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
