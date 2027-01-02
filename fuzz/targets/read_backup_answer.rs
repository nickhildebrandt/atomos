// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BACKUP-1, REQ-BACKUP-7, REQ-BACKUP-222. Technique: syntax.
//! Oracle: relation.
//!
//! The backup endpoint's first line to a request (Q-454), as the client
//! reads it before a list or a stream: `given`, or `refused <why>` --
//! written by the endpoint at the other end, which may be compromised
//! (section 7: every parser boundary). Read or refused, never a panic; an
//! answer read written again as the very line it was read from and read
//! back as itself; a refusal said in words. And the same input as what
//! follows `given`, frame by frame, until the frame of none: taken, or
//! refused as cut short or no frame, never a panic, never more than its
//! frames hold; and the input as one frame's length line.
//!
//! Checksums: none.

use std::io::Read as _;

use atomos_backup_endpoint_interface::Answer;
use atomos_backup_endpoint_interface::frame::{Taking, frame_length};

/// One run: the input read as the line an answer is, its line feed taken
/// off.
fn exercise(data: &[u8]) {
    let line = String::from_utf8_lossy(data);
    match Answer::read(&line) {
        Ok(answer) => {
            let written = answer.line();
            assert_eq!(
                written,
                format!("{line}\n"),
                "an answer is written as it was read"
            );
            assert_eq!(Answer::read(&line), Ok(answer));
        }
        Err(refusal) => assert!(!refusal.to_string().is_empty()),
    }
    if let Ok(length) = frame_length(&line) {
        assert_eq!(
            length.to_string(),
            line,
            "a length is written as it was read"
        );
    }
    let mut taking = Taking::new(data);
    let mut taken = Vec::new();
    match taking.read_to_end(&mut taken) {
        Ok(_) => assert!(taking.ended() && taken.len() < data.len()),
        Err(error) => assert!(matches!(
            error.kind(),
            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::InvalidData
        )),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
