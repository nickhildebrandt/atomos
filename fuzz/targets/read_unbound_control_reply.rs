// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-UNBOUND-4. Technique: fuzz. Oracle: invariant.
//!
//! What the threat feeds' loader reads of Unbound's control socket (§7:
//! every parser boundary, decision 0313): Unbound's answer to a command,
//! read as done, said or refused, or refused as no answer of Unbound's.
//!
//! What reads is the very text of the bytes, and `ok` alone is done; a
//! refusal begins with `error`.
//!
//! Checksums: none.

use atomos_unbound_control::reply::{MOST, Reply, read};

/// One run: read the input as an answer.
fn exercise(data: &[u8]) {
    match read(data) {
        Ok(Reply::Done) => assert_eq!(data, b"ok\n"),
        Ok(Reply::Said(text)) => assert_eq!(text.as_bytes(), data),
        Ok(Reply::Refused(text)) => {
            assert_eq!(text.as_bytes(), data);
            assert!(text.starts_with("error"));
        }
        Err(_) => {}
    }
    if data.len() > MOST {
        assert!(read(data).is_err());
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
