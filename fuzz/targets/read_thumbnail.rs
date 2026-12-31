// SPDX-License-Identifier: GPL-3.0-or-later

//! The thumbnailer's answer, read as Files's model reads it from a helper
//! that decoded an image Files must not trust (decision 0139; CONTRIBUTING.md
//! 7: every parser boundary -- a helper the image took over writes what it
//! likes). What is checked, and nothing more:
//!
//! - the bytes are an answer or refused with a malformation that says
//!   itself, never a panic, and an answer read is written back as exactly
//!   the bytes it was read from;
//! - a thumbnail read holds to the protocol's bounds: each side 1 to
//!   `MAXIMUM_SIZE`, a stride of at least a row, its rows whole;
//! - the length every prefix of the bytes says is none, or the same one,
//!   never past `MAXIMUM_ANSWER_LENGTH` -- the client reads no byte past
//!   it;
//! - the bytes read as a request are one in bounds or refused.
//!
//! Checksums: none.

use atomos_files_thumbnailer_interface::{
    self as protocol, Answer, MAXIMUM_ANSWER_LENGTH, MAXIMUM_SIZE, Request,
};

/// One run.
fn exercise(data: &[u8]) {
    match protocol::read(data) {
        Ok(answer) => {
            assert_eq!(answer.bytes(), data, "an answer is written as it was read");
            if let Answer::Made(made) = &answer {
                assert!(
                    (1..=MAXIMUM_SIZE).contains(&made.width),
                    "a width in bounds"
                );
                assert!(
                    (1..=MAXIMUM_SIZE).contains(&made.height),
                    "a height in bounds"
                );
                assert!(made.stride >= made.width * 4, "a stride of a row at least");
                assert_eq!(
                    made.pixels.len(),
                    usize::try_from(made.stride * made.height).unwrap_or(usize::MAX),
                    "the rows whole"
                );
            }
        }
        Err(malformed) => assert!(
            !malformed.to_string().is_empty(),
            "a malformation says itself"
        ),
    }
    let mut said = None;
    for end in 0..=data.len().min(64) {
        match protocol::answer_length(&data[..end]) {
            Ok(Some(length)) => {
                assert!(
                    length <= MAXIMUM_ANSWER_LENGTH,
                    "no length past the longest"
                );
                assert!(
                    said.is_none_or(|said| said == length),
                    "one length for every prefix"
                );
                said = Some(length);
            }
            Ok(None) => assert!(said.is_none(), "a length once said stays said"),
            Err(_) => break,
        }
    }
    if let Ok(request) = Request::read(data) {
        assert!(
            (1..=MAXIMUM_SIZE).contains(&request.size()),
            "a size in bounds"
        );
        assert_eq!(
            request.bytes()[..],
            *data,
            "a request is written as it was read"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
