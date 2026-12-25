// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TIME-160. Technique: fuzz. Oracle: invariant.
//!
//! A message on the steerer's socket as the time service reads it (decision
//! 0207): a request as the steerer reads it from whoever opened the socket,
//! a reply as the synchronising process reads it.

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

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_steer_message: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
