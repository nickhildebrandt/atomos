// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-UNBOUND-4, REQ-UNBOUND-22. Technique: fuzz. Oracle:
//! invariant.
//!
//! What the threat feeds' loader and the test daemon read of Unbound's
//! control socket (§7: every parser boundary, decision 0313): Unbound's
//! answer to a command, read as done, said or refused, or refused as no
//! answer of Unbound's; and what it said read as a list of its authority
//! zones, as `atomos-testd list-auth-zones` reads it.
//!
//! What reads is the very text of the bytes, and `ok` alone is done; a
//! refusal begins with `error`. A list is a zone for each line, or the
//! first line that is none.
//!
//! Checksums: none.

use atomos_unbound_control::reply::{MOST, Reply, auth_zones, read};

/// One run: read the input as an answer, and what it said as a list of
/// zones.
fn exercise(data: &[u8]) {
    match read(data) {
        Ok(Reply::Done) => assert_eq!(data, b"ok\n"),
        Ok(Reply::Said(text)) => {
            assert_eq!(text.as_bytes(), data);
            match auth_zones(&text) {
                Ok(zones) => assert_eq!(zones.len(), text.split_terminator('\n').count()),
                Err(refused) => assert_eq!(
                    text.split_terminator('\n').nth(refused.line - 1),
                    Some(refused.text.as_str())
                ),
            }
        }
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
