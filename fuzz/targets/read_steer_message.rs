// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TIME-160. Technique: fuzz. Oracle: invariant.
//!
//! A message on the steerer's socket as the time service reads it (decision
//! 0207): a request as the steerer reads it from whoever opened the socket,
//! a reply as the synchronising process reads it.
//!
//! Checksums: none.

/// One run: the bytes as the input.
fn exercise(data: &[u8]) {
    use atomos_time::steering::{Reply, Request};
    if let Ok(request) = Request::read(data) {
        let _ = Request::read(&request.written());
    }
    if let Ok(reply) = Reply::read(data) {
        assert_eq!(Reply::read(&reply.written()), Ok(reply));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
