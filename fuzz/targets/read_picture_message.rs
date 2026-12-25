// SPDX-License-Identifier: GPL-3.0-or-later

//! The decode helper's messages, read by `atomos-picture` from a helper
//! that decoded a picture a program must not trust, and its requests, read
//! by the helper (decision 0247; CONTRIBUTING.md 7: every parser boundary
//! -- a helper the picture took over writes what it likes). What is
//! checked, and nothing more:
//!
//! - the bytes are a message or refused with a malformation that says
//!   itself, never a panic, and a message read is written back as exactly
//!   the bytes it was read from;
//! - a frame's header read holds to the protocol's bounds: each stored side
//!   1 to `LONGEST_SIDE`, the two at most `MOST_PIXELS`, the frame 1 to the
//!   stored size, a stride of exactly a row;
//! - the bytes read as a request are one written back as they were read,
//!   its box in bounds.
//!
//! Checksums: none.

use atomos_image_viewer_model::picture::{LONGEST_SIDE, MOST_PIXELS};
use atomos_picture::protocol::{self, LONGEST_MESSAGE, Message, Request, Size};

/// One run.
fn exercise(data: &[u8]) {
    match protocol::read(data) {
        Ok(message) => {
            assert_eq!(message.bytes(), data, "a message is written as it was read");
            assert!(data.len() <= LONGEST_MESSAGE, "no message past the longest");
            if let Message::Frame(header) = message {
                assert!(
                    (1..=LONGEST_SIDE).contains(&header.stored_width)
                        && (1..=LONGEST_SIDE).contains(&header.stored_height)
                        && u64::from(header.stored_width) * u64::from(header.stored_height)
                            <= MOST_PIXELS,
                    "a stored size in bounds"
                );
                assert!(
                    (1..=header.stored_width).contains(&header.width)
                        && (1..=header.stored_height).contains(&header.height),
                    "a frame within its picture"
                );
                assert_eq!(
                    u64::from(header.stride),
                    u64::from(header.width) * header.memory.pixel_bytes() as u64,
                    "a stride of a row"
                );
            }
        }
        Err(malformed) => assert!(
            !malformed.to_string().is_empty(),
            "a malformation says itself"
        ),
    }
    match Request::read(data) {
        Ok(request) => {
            assert_eq!(
                request.bytes()[..],
                *data,
                "a request is written as it was read"
            );
            if let Size::Fitted { width, height } = request.size() {
                assert!(
                    (1..=LONGEST_SIDE).contains(&width) && (1..=LONGEST_SIDE).contains(&height),
                    "a box in bounds"
                );
            }
        }
        Err(malformed) => assert!(
            !malformed.to_string().is_empty(),
            "a malformation says itself"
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
        eprintln!("read_picture_message: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
