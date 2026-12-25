// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-TIME-134. Technique: fuzz. Oracle: invariant.
//!
//! An NTS key exchange server's answer as `atomos-ntp` reads it (RFC 8915
//! section 4, decision 0153): an answer read whole is one the test for a
//! whole message finds whole at its very end.
//!
//! Checksums: none.

/// One run: the bytes as the input.
fn exercise(data: &[u8]) {
    use atomos_ntp::key_exchange::{complete, read};

    let whole = complete(data);
    if let Ok(response) = read(data) {
        assert_eq!(whole.ok(), Some(Some(data.len())), "{response:?}");
        assert!(response.cookies.len() <= 8);
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
