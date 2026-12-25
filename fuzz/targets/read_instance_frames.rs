// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IDENTITY-309. Technique: syntax. Oracle: invariant.
//!
//! What the node's listener of the instance channel reads off a guest's
//! vsock connection, and what a guest reads of its answers (§7: every
//! parser boundary; roadmap M11.18: "the listener's parser fuzzed"): the
//! channel's frames (decision 0374). Any guest of the node may send them.
//!
//! The reading ends in a message or an error, never a panic; a header read
//! holds its body to its kind's bound; and whatever is read as a message is
//! that message's one frame, byte for byte -- the format is canonical.

use atomos_instance_channel::{Answer, Direction, HEADER, Header, Request};

/// One run: the bytes as a frame of every way.
fn exercise(data: &[u8]) {
    if let Some(header) = data.first_chunk::<HEADER>() {
        for way in [Direction::Request, Direction::Answer] {
            if let Ok(read) = Header::read(*header, way) {
                assert!(read.length <= read.kind.longest_body());
                assert_eq!(read.kind.direction(), way);
            }
        }
    }
    if let Ok(request) = Request::read(data) {
        assert_eq!(request.encoded(), data, "a request's one frame");
    }
    if let Ok(answer) = Answer::read(data) {
        assert_eq!(answer.encoded(), data, "an answer's one frame");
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
        eprintln!("read_instance_frames: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
